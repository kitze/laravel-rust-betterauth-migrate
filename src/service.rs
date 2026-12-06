use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use laravel::db;
use laravel::hash::{MAX_PASSWORD_BYTES, PasswordHash};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use crate::config::BetterAuthMigrateConfig;
use crate::error::BetterAuthMigrateError;
use crate::importer::{
    BetterAuthAccountRecord, BetterAuthImportReport, BetterAuthUserRecord, ImportOptions,
    NormalizedUser, index_credential_hashes, normalize_user, sanitize_warning_ref, validate_id,
};
use crate::models::{LegacyPasswordHash, LegacyUserMapping};
use crate::password::{
    DEFAULT_SCRYPT_ACQUIRE_TIMEOUT, MAX_LEGACY_PASSWORD_BYTES, PasswordMatch, is_bcrypt_hash,
    is_better_auth_scrypt_hash, normalize_password_nfkc, sha256_hash_digest, verify_bcrypt_hash,
    verify_better_auth_scrypt_with_semaphore,
};

/// Result of [`BetterAuthMigrateService::verify_and_upgrade`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginVerification {
    /// Verified directly against the user's current Laravel bcrypt hash.
    VerifiedBcrypt,
    /// Verified against bcrypt and transparently re-hashed to match configured bcrypt rounds.
    VerifiedBcryptRehashed,
    /// Verified against legacy Better Auth scrypt, persisted a new Laravel bcrypt hash, and
    /// cleared `legacy_password_hashes.scrypt_hash`.
    UpgradedFromScrypt,
    /// Verified against legacy Better Auth scrypt without upgrading (either `auto_upgrade_scrypt`
    /// is disabled or the NFKC-normalized password exceeds bcrypt's 72-byte limit).
    VerifiedLegacyScrypt,
    /// Credentials did not match.
    Invalid,
}

impl LoginVerification {
    pub fn is_verified(self) -> bool {
        !matches!(self, Self::Invalid)
    }
}

/// Outcome returned by the application's user upsert callback during
/// [`BetterAuthMigrateService::import_users`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportedUserOutcome {
    Created {
        user_id: String,
        /// The placeholder bcrypt hash written to `users.password` for this newly imported user.
        /// Required for legacy scrypt fallback to verify that the user has not reset their
        /// password since import.
        placeholder_bcrypt_hash: Option<String>,
    },
    AlreadyExists {
        user_id: String,
        /// Optional placeholder bcrypt hash when explicitly opting into
        /// `ImportOptions::link_existing_unmapped_verified_passwords`.
        placeholder_bcrypt_hash: Option<String>,
    },
}

impl ImportedUserOutcome {
    pub fn created(
        user_id: impl Into<String>,
        placeholder_bcrypt_hash: impl Into<String>,
    ) -> Self {
        Self::Created {
            user_id: user_id.into(),
            placeholder_bcrypt_hash: Some(placeholder_bcrypt_hash.into()),
        }
    }

    pub fn created_without_password(user_id: impl Into<String>) -> Self {
        Self::Created {
            user_id: user_id.into(),
            placeholder_bcrypt_hash: None,
        }
    }

    pub fn already_exists(user_id: impl Into<String>) -> Self {
        Self::AlreadyExists {
            user_id: user_id.into(),
            placeholder_bcrypt_hash: None,
        }
    }

    pub fn user_id(&self) -> &str {
        match self {
            Self::Created { user_id, .. } | Self::AlreadyExists { user_id, .. } => user_id,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BetterAuthMigrateService {
    config: BetterAuthMigrateConfig,
    scrypt_semaphore: Arc<Semaphore>,
    scrypt_acquire_timeout: Duration,
}

impl BetterAuthMigrateService {
    pub fn new(config: BetterAuthMigrateConfig) -> Self {
        let permits = config.effective_max_concurrent_scrypt();
        Self {
            config,
            scrypt_semaphore: Arc::new(Semaphore::new(permits)),
            scrypt_acquire_timeout: DEFAULT_SCRYPT_ACQUIRE_TIMEOUT,
        }
    }

    /// Validates `config` and constructs a [`BetterAuthMigrateService`].
    pub fn try_new(config: BetterAuthMigrateConfig) -> Result<Self, BetterAuthMigrateError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// Overrides the timeout used when waiting for a scrypt concurrency permit.
    #[must_use]
    pub fn with_scrypt_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.scrypt_acquire_timeout = timeout;
        self
    }

    pub fn config(&self) -> &BetterAuthMigrateConfig {
        &self.config
    }

    /// Looks up a full migration record by the new Laravel `user_id`.
    pub async fn find_by_user_id(
        &self,
        user_id: &str,
    ) -> Result<Option<LegacyPasswordHash>, BetterAuthMigrateError> {
        let user_id = validate_id(user_id, "user_id")?;
        LegacyPasswordHash::first_where(LegacyPasswordHash::user_id.eq(user_id))
            .await
            .map_err(BetterAuthMigrateError::database)
    }

    /// Looks up a slim [`LegacyUserMapping`] (`user_id`, `legacy_id`, `migrated_at`) by the
    /// preserved Better Auth `legacy_id` (for Polar `external_customer_id`, webhooks, etc.).
    ///
    /// Intentionally excludes password hash columns so billing lookups never touch credentials.
    pub async fn find_by_legacy_id(
        &self,
        legacy_id: &str,
    ) -> Result<Option<LegacyUserMapping>, BetterAuthMigrateError> {
        let legacy_id = validate_id(legacy_id, "legacy_id")?;
        let record = LegacyPasswordHash::first_where(LegacyPasswordHash::legacy_id.eq(legacy_id))
            .await
            .map_err(BetterAuthMigrateError::database)?;
        Ok(record.map(LegacyUserMapping::from))
    }

    /// Idempotently records a migrated user's `(user_id, legacy_id, scrypt_hash,
    /// placeholder_hash_sha256)` mapping in `legacy_password_hashes`.
    ///
    /// - When `placeholder_bcrypt_hash` is provided, stores its SHA-256 hex digest so
    ///   [`Self::verify_and_upgrade`] can detect password resets and reject stale scrypt fallbacks.
    /// - Returns `Ok(true)` if a new row was inserted OR an existing unmigrated row with
    ///   `scrypt_hash IS NULL AND migrated_at IS NULL` was backfilled with a valid scrypt hash.
    /// - Returns `Ok(false)` if the exact `(user_id, legacy_id)` mapping already existed and no
    ///   backfill occurred (never overwrites an already-migrated row!).
    /// - Returns [`BetterAuthMigrateError::MappingConflict`] if `user_id` or `legacy_id` is
    ///   already mapped to a different counterpart (including under concurrent races).
    pub async fn register_legacy_hash(
        &self,
        user_id: &str,
        legacy_id: &str,
        scrypt_hash: Option<&str>,
        placeholder_bcrypt_hash: Option<&str>,
    ) -> Result<bool, BetterAuthMigrateError> {
        let user_id = validate_id(user_id, "user_id")?;
        let legacy_id = validate_id(legacy_id, "legacy_id")?;

        let validated_hash = match scrypt_hash.map(str::trim).filter(|h| !h.is_empty()) {
            Some(hash) if is_better_auth_scrypt_hash(hash) => Some(hash.to_owned()),
            Some(_) => {
                return Err(BetterAuthMigrateError::InvalidScryptHash(
                    "expected Better Auth `<salt>:<128-hex-chars>` scrypt hash".into(),
                ));
            }
            None => None,
        };

        let placeholder_sha256 = match placeholder_bcrypt_hash
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            Some(hash) => {
                if hash.bytes().any(|b| b.is_ascii_control()) {
                    return Err(BetterAuthMigrateError::InvalidInput(
                        "placeholder_bcrypt_hash must not contain control characters".into(),
                    ));
                }
                Some(sha256_hash_digest(hash))
            }
            None => None,
        };

        let now = laravel::now().timestamp();
        let migrated_at: Option<laravel::time::Timestamp> = None;

        let inserted = db::table("legacy_password_hashes")
            .insert_or_ignore(db::values! {
                user_id: user_id.as_str(),
                legacy_id: legacy_id.as_str(),
                scrypt_hash: validated_hash.as_deref(),
                placeholder_hash_sha256: placeholder_sha256.as_deref(),
                migrated_at: migrated_at,
                created_at: now,
                updated_at: now,
            })
            .await
            .map_err(BetterAuthMigrateError::database)?;

        if inserted > 0 {
            return Ok(true);
        }

        // Conflict or existing row: re-read BOTH directions and verify exact pair match!
        let by_user = self.find_by_user_id(&user_id).await?;
        let by_legacy = self.find_by_legacy_id(&legacy_id).await?;

        if let Some(ref existing) = by_user
            && existing.legacy_id != legacy_id
        {
            return Err(BetterAuthMigrateError::MappingConflict(
                "user_id is already mapped to a different legacy_id".into(),
            ));
        }
        if let Some(ref existing) = by_legacy
            && existing.user_id != user_id
        {
            return Err(BetterAuthMigrateError::MappingConflict(
                "legacy_id is already mapped to a different user_id".into(),
            ));
        }

        let Some(existing) = by_user else {
            return Err(BetterAuthMigrateError::MappingConflict(
                "concurrent modification on legacy_password_hashes mapping".into(),
            ));
        };

        // H2 backfill: ONLY backfill a missing scrypt hash when the row has NOT been migrated yet.
        if validated_hash.is_some()
            && existing.scrypt_hash.is_none()
            && existing.migrated_at.is_none()
        {
            let updated = db::query!(
                "UPDATE legacy_password_hashes
                 SET scrypt_hash = {validated_hash},
                     placeholder_hash_sha256 = COALESCE({placeholder_sha256}, placeholder_hash_sha256),
                     updated_at = {now}
                 WHERE user_id = {user_id}
                   AND legacy_id = {legacy_id}
                   AND scrypt_hash IS NULL
                   AND migrated_at IS NULL"
            )
            .update()
            .await
            .map_err(BetterAuthMigrateError::database)?;
            return Ok(updated > 0);
        }

        Ok(false)
    }

    /// Records a `legacy_id` mapping for an already-migrated or pre-existing Laravel user without
    /// attaching any legacy scrypt credential (`scrypt_hash = NULL`, `migrated_at = now`).
    ///
    /// Because `migrated_at` is stamped immediately, subsequent re-imports can never backfill a
    /// Better Auth password hash onto this user.
    async fn register_migrated_mapping_only(
        &self,
        user_id: &str,
        legacy_id: &str,
    ) -> Result<bool, BetterAuthMigrateError> {
        let user_id = validate_id(user_id, "user_id")?;
        let legacy_id = validate_id(legacy_id, "legacy_id")?;
        let now = laravel::now().timestamp();
        let null_text: Option<String> = None;

        let inserted = db::table("legacy_password_hashes")
            .insert_or_ignore(db::values! {
                user_id: user_id.as_str(),
                legacy_id: legacy_id.as_str(),
                scrypt_hash: null_text.as_deref(),
                placeholder_hash_sha256: null_text.as_deref(),
                migrated_at: now,
                created_at: now,
                updated_at: now,
            })
            .await
            .map_err(BetterAuthMigrateError::database)?;

        if inserted > 0 {
            return Ok(true);
        }

        let by_user = self.find_by_user_id(&user_id).await?;
        let by_legacy = self.find_by_legacy_id(&legacy_id).await?;
        if let Some(ref existing) = by_user
            && existing.legacy_id != legacy_id
        {
            return Err(BetterAuthMigrateError::MappingConflict(
                "user_id is already mapped to a different legacy_id".into(),
            ));
        }
        if let Some(ref existing) = by_legacy
            && existing.user_id != user_id
        {
            return Err(BetterAuthMigrateError::MappingConflict(
                "legacy_id is already mapped to a different user_id".into(),
            ));
        }
        Ok(false)
    }

    /// Explicitly revokes any pending legacy scrypt credential for `user_id` while preserving the
    /// `legacy_id` mapping permanently for billing/webhook lookups.
    ///
    /// Hosts MUST invoke this method on EVERY password reset, password change, and account
    /// recovery flow.
    pub async fn invalidate_legacy_hash(
        &self,
        user_id: &str,
    ) -> Result<bool, BetterAuthMigrateError> {
        let user_id = validate_id(user_id, "user_id")?;
        let now = laravel::now().timestamp();
        let cleared: Option<String> = None;

        let updated = db::query!(
            "UPDATE legacy_password_hashes
             SET scrypt_hash = {cleared},
                 placeholder_hash_sha256 = {cleared},
                 migrated_at = COALESCE(migrated_at, {now}),
                 updated_at = {now}
             WHERE user_id = {user_id}
               AND (scrypt_hash IS NOT NULL OR placeholder_hash_sha256 IS NOT NULL)"
        )
        .update()
        .await
        .map_err(BetterAuthMigrateError::database)?;

        if updated > 0 {
            tracing::info!(user_id = %user_id, "Invalidated legacy Better Auth scrypt hash");
        }
        Ok(updated > 0)
    }

    /// Permanently deletes the `legacy_password_hashes` row for `user_id`.
    ///
    /// Hosts MUST call this when deleting a local user so stale credentials and `legacy_id`
    /// mappings do not outlive the deleted user or bind to a recycled user ID.
    pub async fn delete_legacy_record(
        &self,
        user_id: &str,
    ) -> Result<bool, BetterAuthMigrateError> {
        let user_id = validate_id(user_id, "user_id")?;
        let deleted = db::query!(
            "DELETE FROM legacy_password_hashes WHERE user_id = {user_id}"
        )
        .delete()
        .await
        .map_err(BetterAuthMigrateError::database)?;

        if deleted > 0 {
            tracing::info!(user_id = %user_id, "Deleted legacy Better Auth record for user");
        }
        Ok(deleted > 0)
    }

    /// Dual-hash login verification with transparent scrypt -> bcrypt upgrade.
    ///
    /// For strict compare-and-swap protection against concurrent password resets during login,
    /// prefer [`Self::verify_and_upgrade_cas`] with an atomic `UPDATE users SET password = $new
    /// WHERE id = $user_id AND password = $current_bcrypt_hash` callback returning whether one row
    /// was updated.
    ///
    /// Security invariants:
    /// 1. Attempts verification against `current_bcrypt_hash` first (checking NFKC-normalized
    ///    bytes first, then raw bytes if `nfkc != raw` so native Laravel passwords stay 100%
    ///    compatible). Operational errors are propagated rather than swallowed.
    /// 2. Whenever `current_bcrypt_hash` succeeds, any lingering `scrypt_hash` /
    ///    `placeholder_hash_sha256` on `legacy_password_hashes` is cleared automatically.
    /// 3. On bcrypt mismatch, legacy scrypt fallback is permitted **ONLY** when:
    ///    - `scrypt_hash IS NOT NULL`, AND
    ///    - `placeholder_hash_sha256` matches `sha256(current_bcrypt_hash)` (if the user reset or
    ///      changed their password, the hash no longer matches the placeholder and the old scrypt
    ///      password is strictly rejected!).
    /// 4. Re-checks that `legacy_password_hashes` was not invalidated while scrypt/bcrypt ran, and
    ///    verifies the conditional invalidation updated a row before reporting
    ///    [`LoginVerification::UpgradedFromScrypt`].
    /// 5. Scrypt execution is bounded by the service's concurrency semaphore (`Overloaded` on
    ///    timeout), and when `auto_upgrade_scrypt == false` no replacement bcrypt hash is computed.
    /// 6. Replacement bcrypt hashes are generated from the NFKC-normalized password (checking the
    ///    72-byte limit on NFKC-normalized bytes) so Unicode equivalence is preserved after upgrade.
    pub async fn verify_and_upgrade<F, Fut>(
        &self,
        user_id: &str,
        plain: &str,
        current_bcrypt_hash: &str,
        persist_bcrypt: F,
    ) -> Result<LoginVerification, BetterAuthMigrateError>
    where
        F: FnOnce(PasswordHash) -> Fut,
        Fut: Future<Output = laravel::Result<()>>,
    {
        self.verify_and_upgrade_cas(user_id, plain, current_bcrypt_hash, |new_hash| async move {
            persist_bcrypt(new_hash).await?;
            Ok(true)
        })
        .await
    }

    /// Dual-hash login verification with atomic compare-and-swap (CAS) password persistence.
    ///
    /// Identical to [`Self::verify_and_upgrade`], except `persist_bcrypt_cas` returns `Ok(true)`
    /// ONLY when it atomically replaced `current_bcrypt_hash` (e.g.
    /// `UPDATE users SET password = $new WHERE id = $user_id AND password = $current_bcrypt_hash`
    /// affected 1 row) and `Ok(false)` when another operation (such as a concurrent password reset)
    /// already changed the stored hash. When `Ok(false)` is returned, this method rejects the
    /// upgrade with [`LoginVerification::Invalid`].
    pub async fn verify_and_upgrade_cas<F, Fut>(
        &self,
        user_id: &str,
        plain: &str,
        current_bcrypt_hash: &str,
        persist_bcrypt_cas: F,
    ) -> Result<LoginVerification, BetterAuthMigrateError>
    where
        F: FnOnce(PasswordHash) -> Fut,
        Fut: Future<Output = laravel::Result<bool>>,
    {
        let user_id = validate_id(user_id, "user_id")?;
        if plain.len() > MAX_LEGACY_PASSWORD_BYTES {
            return Err(BetterAuthMigrateError::PasswordTooLong {
                max_bytes: MAX_LEGACY_PASSWORD_BYTES,
            });
        }
        if plain.is_empty() {
            return Ok(LoginVerification::Invalid);
        }

        let normalized = normalize_password_nfkc(plain);

        // 1. Fast path: verify active Laravel bcrypt hash when password fits bcrypt's 72-byte cap.
        // Propagate operational errors (e.g. hashing/persist errors) instead of swallowing them.
        if is_bcrypt_hash(current_bcrypt_hash)
            && (normalized.len() <= MAX_PASSWORD_BYTES || plain.len() <= MAX_PASSWORD_BYTES)
        {
            match verify_bcrypt_hash(plain, &normalized, current_bcrypt_hash).await? {
                PasswordMatch::Matched => {
                    let _ = self.invalidate_legacy_hash(&user_id).await?;
                    return Ok(LoginVerification::VerifiedBcrypt);
                }
                PasswordMatch::MatchedNeedsRehash(new_hash) => {
                    let swapped = persist_bcrypt_cas(new_hash)
                        .await
                        .map_err(BetterAuthMigrateError::persist)?;
                    if !swapped {
                        tracing::info!(
                            user_id = %user_id,
                            "Aborted bcrypt rehash because stored password changed concurrently"
                        );
                        return Ok(LoginVerification::Invalid);
                    }
                    let _ = self.invalidate_legacy_hash(&user_id).await?;
                    return Ok(LoginVerification::VerifiedBcryptRehashed);
                }
                PasswordMatch::Invalid => {}
            }
        }

        // 2. Fallback path: verify legacy Better Auth scrypt ONLY if pending AND placeholder matches!
        let Some(legacy) = self.find_by_user_id(&user_id).await? else {
            return Ok(LoginVerification::Invalid);
        };
        let Some(scrypt_hash) = legacy.scrypt_hash.as_ref() else {
            return Ok(LoginVerification::Invalid);
        };
        let Some(expected_placeholder_sha256) = legacy.placeholder_hash_sha256.as_deref() else {
            return Ok(LoginVerification::Invalid);
        };

        let current_sha256 = sha256_hash_digest(current_bcrypt_hash.trim());
        if !placeholder_digest_matches(expected_placeholder_sha256, &current_sha256) {
            tracing::info!(
                user_id = %user_id,
                "Blocked legacy scrypt fallback because current password hash no longer matches import placeholder"
            );
            return Ok(LoginVerification::Invalid);
        }

        let matched = verify_better_auth_scrypt_with_semaphore(
            plain,
            scrypt_hash.as_str(),
            &self.scrypt_semaphore,
            self.scrypt_acquire_timeout,
        )
        .await?;

        if !matched {
            return Ok(LoginVerification::Invalid);
        }

        // Split verification from replacement bcrypt generation: never waste bcrypt work when
        // auto_upgrade_scrypt is disabled.
        if !self.config.auto_upgrade_scrypt {
            if !self
                .legacy_placeholder_still_active(&user_id, &current_sha256)
                .await?
            {
                return Ok(LoginVerification::Invalid);
            }
            return Ok(LoginVerification::VerifiedLegacyScrypt);
        }

        // Enforce bcrypt's 72-byte limit on the NFKC-normalized password bytes.
        if normalized.len() > MAX_PASSWORD_BYTES {
            if !self
                .legacy_placeholder_still_active(&user_id, &current_sha256)
                .await?
            {
                return Ok(LoginVerification::Invalid);
            }
            tracing::warn!(
                user_id = %user_id,
                "Matched legacy Better Auth password whose NFKC form exceeds 72-byte bcrypt limit; skipping automatic bcrypt upgrade"
            );
            return Ok(LoginVerification::VerifiedLegacyScrypt);
        }

        let new_bcrypt = laravel::hash::make(&normalized)
            .await
            .map_err(BetterAuthMigrateError::hash)?;

        // Guard against a password reset or invalidation that completed while scrypt/bcrypt ran.
        if !self
            .legacy_placeholder_still_active(&user_id, &current_sha256)
            .await?
        {
            tracing::info!(
                user_id = %user_id,
                "Blocked legacy scrypt upgrade because legacy hash was invalidated during verification"
            );
            return Ok(LoginVerification::Invalid);
        }

        let swapped = persist_bcrypt_cas(new_bcrypt)
            .await
            .map_err(BetterAuthMigrateError::persist)?;
        if !swapped {
            tracing::info!(
                user_id = %user_id,
                "Blocked legacy scrypt upgrade because compare-and-swap on stored password failed"
            );
            return Ok(LoginVerification::Invalid);
        }

        let now = laravel::now().timestamp();
        let cleared: Option<String> = None;
        let expected_placeholder = expected_placeholder_sha256.to_owned();
        let updated = db::query!(
            "UPDATE legacy_password_hashes
             SET scrypt_hash = {cleared},
                 placeholder_hash_sha256 = {cleared},
                 migrated_at = {now},
                 updated_at = {now}
             WHERE user_id = {user_id}
               AND scrypt_hash IS NOT NULL
               AND placeholder_hash_sha256 = {expected_placeholder}"
        )
        .update()
        .await
        .map_err(BetterAuthMigrateError::database)?;

        if updated == 0 {
            tracing::warn!(
                user_id = %user_id,
                "Legacy scrypt row was already invalidated before upgrade commit completed"
            );
            return Ok(LoginVerification::Invalid);
        }

        tracing::info!(
            user_id = %user_id,
            "Upgraded legacy Better Auth scrypt password to Laravel bcrypt"
        );
        Ok(LoginVerification::UpgradedFromScrypt)
    }

    async fn legacy_placeholder_still_active(
        &self,
        user_id: &str,
        current_sha256: &str,
    ) -> Result<bool, BetterAuthMigrateError> {
        let Some(latest) = self.find_by_user_id(user_id).await? else {
            return Ok(false);
        };
        if latest.scrypt_hash.is_none() {
            return Ok(false);
        }
        let Some(latest_placeholder) = latest.placeholder_hash_sha256.as_deref() else {
            return Ok(false);
        };
        Ok(placeholder_digest_matches(latest_placeholder, current_sha256))
    }

    /// Idempotently imports Better Auth user and credential-account records.
    ///
    /// Security invariants:
    /// - Surfaces unrecognized/malformed/conflicting credential hashes in
    ///   `report.invalid_credential_hashes` + warnings, and aborts when `options.skip_invalid == false`.
    /// - On `ImportedUserOutcome::AlreadyExists` for a pre-existing user with NO existing mapping
    ///   row, NEVER attaches an imported `scrypt_hash` unless
    ///   `options.link_existing_unmapped_verified_passwords == true` AND `email_verified == true`.
    ///   Unverified collisions against pre-existing unmapped users are skipped completely.
    /// - Increments `report.legacy_hashes_stored` ONLY when a non-null `scrypt_hash` was actually
    ///   stored or backfilled.
    pub async fn import_users<F, Fut>(
        &self,
        users: &[BetterAuthUserRecord],
        accounts: &[BetterAuthAccountRecord],
        options: &ImportOptions,
        upsert_user: F,
    ) -> Result<BetterAuthImportReport, BetterAuthMigrateError>
    where
        F: Fn(NormalizedUser) -> Fut,
        Fut: Future<Output = laravel::Result<ImportedUserOutcome>>,
    {
        let mut report = BetterAuthImportReport::default();
        let cred_index = index_credential_hashes(accounts);
        report.invalid_credential_hashes = cred_index.invalid_user_ids.len();
        for warning in cred_index.warnings {
            report.push_warning(warning);
        }

        if !options.skip_invalid && !cred_index.invalid_user_ids.is_empty() {
            return Err(BetterAuthMigrateError::InvalidScryptHash(format!(
                "{} credential row(s) contain unrecognized, malformed, or conflicting scrypt hashes",
                cred_index.invalid_user_ids.len()
            )));
        }

        let invalid_cred_users: HashSet<&str> = cred_index
            .invalid_user_ids
            .iter()
            .map(String::as_str)
            .collect();

        let mut seen_emails = HashSet::new();
        let mut seen_legacy_ids = HashSet::new();

        for record in users {
            let trimmed_id = record.id.trim();
            let credential_hash = cred_index.valid.get(trimmed_id).map(String::as_str);

            let normalized = match normalize_user(&self.config, record, credential_hash) {
                Ok(user) => user,
                Err(err) => {
                    if !options.skip_invalid {
                        return Err(err);
                    }
                    report.users_invalid += 1;
                    report.push_warning(format!(
                        "Skipped invalid user record '{}': {err}",
                        sanitize_warning_ref(&record.id)
                    ));
                    continue;
                }
            };

            // Check both dedup sets BEFORE mutating either set so a skipped row never reserves
            // an unrelated legacy_id or email.
            if seen_legacy_ids.contains(&normalized.legacy_id)
                || seen_emails.contains(&normalized.email)
            {
                report.users_skipped_existing += 1;
                report.push_warning(format!(
                    "Skipped duplicate user '{}' in import batch",
                    sanitize_warning_ref(&normalized.legacy_id)
                ));
                continue;
            }
            seen_legacy_ids.insert(normalized.legacy_id.clone());
            seen_emails.insert(normalized.email.clone());

            if options.dry_run {
                report.users_imported += 1;
                if normalized.scrypt_hash.is_some()
                    && !invalid_cred_users.contains(normalized.legacy_id.as_str())
                {
                    report.legacy_hashes_stored += 1;
                }
                continue;
            }

            let legacy_id = normalized.legacy_id.clone();
            let email_verified = normalized.email_verified;
            let scrypt_hash = if invalid_cred_users.contains(legacy_id.as_str()) {
                None
            } else {
                normalized.scrypt_hash.clone()
            };

            let outcome = upsert_user(normalized)
                .await
                .map_err(BetterAuthMigrateError::persist)?;

            match outcome {
                ImportedUserOutcome::Created {
                    user_id,
                    placeholder_bcrypt_hash,
                } => {
                    report.users_imported += 1;
                    let stored = self
                        .register_legacy_hash(
                            &user_id,
                            &legacy_id,
                            scrypt_hash.as_deref(),
                            placeholder_bcrypt_hash.as_deref(),
                        )
                        .await?;
                    if stored && scrypt_hash.is_some() {
                        report.legacy_hashes_stored += 1;
                    } else if scrypt_hash.is_some() {
                        report.legacy_hashes_skipped += 1;
                    }
                }
                ImportedUserOutcome::AlreadyExists {
                    user_id,
                    placeholder_bcrypt_hash,
                } => {
                    report.users_skipped_existing += 1;
                    let existing_mapping = self.find_by_user_id(&user_id).await?;

                    match existing_mapping {
                        Some(_) => {
                            // Re-run for an already-mapped imported user: verify exact mapping and
                            // allow safe unmigrated backfill (H2).
                            let stored = self
                                .register_legacy_hash(
                                    &user_id,
                                    &legacy_id,
                                    scrypt_hash.as_deref(),
                                    placeholder_bcrypt_hash.as_deref(),
                                )
                                .await?;
                            if stored && scrypt_hash.is_some() {
                                report.legacy_hashes_stored += 1;
                            } else if scrypt_hash.is_some() {
                                report.legacy_hashes_skipped += 1;
                            }
                        }
                        None => {
                            // H1: Pre-existing unrelated Laravel user (no prior migration mapping)!
                            // NEVER attach an imported scrypt hash by default.
                            let allow_password_attach = options
                                .link_existing_unmapped_verified_passwords
                                && email_verified;

                            if allow_password_attach {
                                let stored = self
                                    .register_legacy_hash(
                                        &user_id,
                                        &legacy_id,
                                        scrypt_hash.as_deref(),
                                        placeholder_bcrypt_hash.as_deref(),
                                    )
                                    .await?;
                                if stored && scrypt_hash.is_some() {
                                    report.legacy_hashes_stored += 1;
                                } else if scrypt_hash.is_some() {
                                    report.legacy_hashes_skipped += 1;
                                }
                            } else if email_verified {
                                // Safe legacy_id mapping only — strictly scrypt_hash = None and
                                // migrated_at = now so future re-imports can never backfill a
                                // legacy password onto this pre-existing Laravel account!
                                let _ = self
                                    .register_migrated_mapping_only(&user_id, &legacy_id)
                                    .await?;
                                if scrypt_hash.is_some() {
                                    report.legacy_hashes_skipped += 1;
                                    report.push_warning(format!(
                                        "Skipped attaching legacy password hash to pre-existing user for legacy user '{}'",
                                        sanitize_warning_ref(&legacy_id)
                                    ));
                                }
                            } else {
                                // Unverified legacy record colliding with an unmapped pre-existing
                                // Laravel user: refuse both password AND legacy_id attachment.
                                if scrypt_hash.is_some() {
                                    report.legacy_hashes_skipped += 1;
                                }
                                report.push_warning(format!(
                                    "Skipped linking unverified legacy user '{}' to pre-existing account",
                                    sanitize_warning_ref(&legacy_id)
                                ));
                            }
                        }
                    }
                }
            }
        }

        Ok(report)
    }
}

fn placeholder_digest_matches(expected: &str, actual: &str) -> bool {
    expected.len() == actual.len() && bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
}
