use std::sync::{Arc, LazyLock};
use std::time::Duration;

use laravel::hash::{MAX_PASSWORD_BYTES, PasswordHash};
use scrypt::{Params, scrypt};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use unicode_normalization::UnicodeNormalization;

use crate::config::{DEFAULT_MAX_CONCURRENT_SCRYPT, MAX_CONCURRENT_SCRYPT, MIN_CONCURRENT_SCRYPT};
use crate::error::BetterAuthMigrateError;

/// Better Auth scrypt `log2(N)` (`N = 16384 = 2^14`).
pub const BETTER_AUTH_SCRYPT_LOG_N: u8 = 14;
/// Better Auth scrypt block size parameter `r = 16`.
pub const BETTER_AUTH_SCRYPT_R: u32 = 16;
/// Better Auth scrypt parallelism parameter `p = 1`.
pub const BETTER_AUTH_SCRYPT_P: u32 = 1;
/// Better Auth scrypt derived key length in bytes (`dkLen = 64`, 128 hex chars).
pub const BETTER_AUTH_SCRYPT_DK_LEN: usize = 64;
/// Upper bound on plaintext password length accepted before running KDFs.
pub const MAX_LEGACY_PASSWORD_BYTES: usize = 1024;
/// Default admission timeout when waiting for a scrypt concurrency permit.
pub const DEFAULT_SCRYPT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_SALT_BYTES: usize = 128;
const SCRYPT_HEX_KEY_LEN: usize = BETTER_AUTH_SCRYPT_DK_LEN * 2;

static DEFAULT_SCRYPT_SEMAPHORE: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let permits = std::env::var("BETTERAUTH_MIGRATE_MAX_CONCURRENT_SCRYPT")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_CONCURRENT_SCRYPT)
        .clamp(MIN_CONCURRENT_SCRYPT, MAX_CONCURRENT_SCRYPT);
    Arc::new(Semaphore::new(permits))
});

/// Outcome of dual-hash password verification.
///
/// `PasswordHash` itself redacts `Debug` output to `PasswordHash([redacted])`, so deriving `Debug`
/// here never leaks hash material.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordMatch {
    /// Password matched and the stored hash does not need replacement.
    Matched,
    /// Password matched and should be upgraded to the freshly generated Laravel bcrypt hash.
    MatchedNeedsRehash(PasswordHash),
    /// Password did not match or the stored hash format was unrecognized.
    Invalid,
}

impl PasswordMatch {
    pub fn is_matched(&self) -> bool {
        matches!(self, Self::Matched | Self::MatchedNeedsRehash(_))
    }

    pub fn upgraded_hash(&self) -> Option<&PasswordHash> {
        match self {
            Self::MatchedNeedsRehash(hash) => Some(hash),
            Self::Matched | Self::Invalid => None,
        }
    }

    pub fn into_upgraded_hash(self) -> Option<PasswordHash> {
        match self {
            Self::MatchedNeedsRehash(hash) => Some(hash),
            Self::Matched | Self::Invalid => None,
        }
    }
}

/// Normalizes a plaintext password using Unicode NFKC, matching Better Auth's
/// `password.normalize("NFKC")`.
pub fn normalize_password_nfkc(plain: &str) -> String {
    plain.nfkc().collect()
}

/// Computes the lowercase hex SHA-256 digest of a stored password hash string.
///
/// Used to bind `legacy_password_hashes.placeholder_hash_sha256` to the import placeholder hash so
/// any subsequent password reset or change automatically invalidates legacy scrypt fallback.
pub fn sha256_hash_digest(password_hash: &str) -> String {
    hex::encode(Sha256::digest(password_hash.as_bytes()))
}

/// Returns `true` if `stored_hash` looks like a bcrypt hash (`$2a$`, `$2b$`, or `$2y$`).
pub fn is_bcrypt_hash(stored_hash: &str) -> bool {
    ["$2a$", "$2b$", "$2y$"]
        .iter()
        .any(|prefix| stored_hash.starts_with(prefix))
}

fn parse_better_auth_scrypt(stored_hash: &str) -> Option<(&str, [u8; BETTER_AUTH_SCRYPT_DK_LEN])> {
    let (salt, key_hex) = stored_hash.split_once(':')?;
    if salt.is_empty()
        || salt.len() > MAX_SALT_BYTES
        || !salt.is_ascii()
        || salt
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if key_hex.len() != SCRYPT_HEX_KEY_LEN || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let mut expected = [0u8; BETTER_AUTH_SCRYPT_DK_LEN];
    hex::decode_to_slice(key_hex, &mut expected).ok()?;
    Some((salt, expected))
}

/// Returns `true` if `stored_hash` matches Better Auth's `<salt>:<128-hex-chars>` scrypt format.
pub fn is_better_auth_scrypt_hash(stored_hash: &str) -> bool {
    parse_better_auth_scrypt(stored_hash).is_some()
}

fn derive_better_auth_scrypt_sync(
    plain: &str,
    salt: &str,
) -> Result<[u8; BETTER_AUTH_SCRYPT_DK_LEN], BetterAuthMigrateError> {
    // Better Auth runs `password.normalize("NFKC")` and passes the hex salt string directly as
    // UTF-8 bytes to `@noble/hashes/scrypt` with `{ N: 16384, r: 16, p: 1, dkLen: 64 }`.
    let normalized = normalize_password_nfkc(plain);
    let params = Params::new(
        BETTER_AUTH_SCRYPT_LOG_N,
        BETTER_AUTH_SCRYPT_R,
        BETTER_AUTH_SCRYPT_P,
    )
    .map_err(|err| {
        tracing::error!(error = %err, "Invalid scrypt parameters");
        BetterAuthMigrateError::Crypto("invalid scrypt parameters".into())
    })?;

    let mut dk = [0u8; BETTER_AUTH_SCRYPT_DK_LEN];
    scrypt(normalized.as_bytes(), salt.as_bytes(), &params, &mut dk).map_err(|err| {
        tracing::error!(error = %err, "Scrypt key derivation failed");
        BetterAuthMigrateError::Crypto("scrypt derivation failed".into())
    })?;
    Ok(dk)
}

/// Produces a Better Auth-compatible `<salt>:<128-hex-chars>` scrypt hash using the exact
/// Better Auth / `@noble/hashes` parameters (`N=16384, r=16, p=1, dkLen=64`, NFKC-normalized
/// password, UTF-8 salt string bytes).
pub async fn hash_better_auth_scrypt(
    plain: &str,
    salt: &str,
) -> Result<String, BetterAuthMigrateError> {
    if plain.len() > MAX_LEGACY_PASSWORD_BYTES {
        return Err(BetterAuthMigrateError::PasswordTooLong {
            max_bytes: MAX_LEGACY_PASSWORD_BYTES,
        });
    }
    if salt.is_empty()
        || salt.len() > MAX_SALT_BYTES
        || !salt.is_ascii()
        || salt
            .bytes()
            .any(|b| b == b':' || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(BetterAuthMigrateError::InvalidScryptHash(
            "salt must be 1..=128 printable ASCII bytes without ':' or whitespace".into(),
        ));
    }

    let permit = tokio::time::timeout(
        DEFAULT_SCRYPT_ACQUIRE_TIMEOUT,
        Arc::clone(&DEFAULT_SCRYPT_SEMAPHORE).acquire_owned(),
    )
    .await
    .map_err(|_| BetterAuthMigrateError::Overloaded)?
    .map_err(|_| BetterAuthMigrateError::Overloaded)?;

    let plain_owned = plain.to_owned();
    let salt_owned = salt.to_owned();
    let dk = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        derive_better_auth_scrypt_sync(&plain_owned, &salt_owned)
    })
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "Scrypt worker task failed");
        BetterAuthMigrateError::Crypto("scrypt worker failed".into())
    })??;

    Ok(format!("{salt}:{}", hex::encode(dk)))
}

/// Verifies `plain` against a Better Auth `<salt>:<128-hex-chars>` scrypt hash using the provided
/// concurrency semaphore and admission timeout.
///
/// The acquired [`tokio::sync::OwnedSemaphorePermit`] is moved into `spawn_blocking` so cancelling
/// or dropping the caller's future never releases the memory budget before scrypt completes.
pub async fn verify_better_auth_scrypt_with_semaphore(
    plain: &str,
    stored_hash: &str,
    semaphore: &Arc<Semaphore>,
    acquire_timeout: Duration,
) -> Result<bool, BetterAuthMigrateError> {
    if plain.len() > MAX_LEGACY_PASSWORD_BYTES {
        return Err(BetterAuthMigrateError::PasswordTooLong {
            max_bytes: MAX_LEGACY_PASSWORD_BYTES,
        });
    }
    if plain.is_empty() {
        return Ok(false);
    }

    let Some((salt, expected)) = parse_better_auth_scrypt(stored_hash) else {
        return Ok(false);
    };

    let permit = tokio::time::timeout(acquire_timeout, Arc::clone(semaphore).acquire_owned())
        .await
        .map_err(|_| BetterAuthMigrateError::Overloaded)?
        .map_err(|_| BetterAuthMigrateError::Overloaded)?;

    let plain_owned = plain.to_owned();
    let salt_owned = salt.to_owned();
    let derived = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        derive_better_auth_scrypt_sync(&plain_owned, &salt_owned)
    })
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "Scrypt worker task failed");
        BetterAuthMigrateError::Crypto("scrypt worker failed".into())
    })??;

    Ok(bool::from(derived.ct_eq(&expected)))
}

/// Verifies `plain` against a Better Auth `<salt>:<128-hex-chars>` scrypt hash on Tokio's blocking
/// pool using constant-time byte comparison and the global scrypt concurrency semaphore
/// (`BETTERAUTH_MIGRATE_MAX_CONCURRENT_SCRYPT`, default `4`, clamped `1..=64`).
///
/// Does NOT run bcrypt; callers deciding whether to upgrade should hash separately.
pub async fn verify_better_auth_scrypt(
    plain: &str,
    stored_hash: &str,
) -> Result<bool, BetterAuthMigrateError> {
    verify_better_auth_scrypt_with_semaphore(
        plain,
        stored_hash,
        &DEFAULT_SCRYPT_SEMAPHORE,
        DEFAULT_SCRYPT_ACQUIRE_TIMEOUT,
    )
    .await
}

/// Verifies `plain` against a bcrypt hash, checking the NFKC-normalized form first and falling
/// back to the raw spelling only when `nfkc != raw` (preserving compatibility with both upgraded
/// Better Auth passwords and native Laravel bcrypt passwords).
pub(crate) async fn verify_bcrypt_hash(
    plain: &str,
    normalized: &str,
    stored_hash: &str,
) -> Result<PasswordMatch, BetterAuthMigrateError> {
    if normalized.len() > MAX_PASSWORD_BYTES && plain.len() > MAX_PASSWORD_BYTES {
        return Err(BetterAuthMigrateError::PasswordTooLong {
            max_bytes: MAX_PASSWORD_BYTES,
        });
    }

    let matched_input = if normalized.len() <= MAX_PASSWORD_BYTES
        && laravel::hash::check(normalized, stored_hash).await
    {
        Some(normalized)
    } else if normalized != plain
        && plain.len() <= MAX_PASSWORD_BYTES
        && laravel::hash::check(plain, stored_hash).await
    {
        Some(plain)
    } else {
        None
    };

    let Some(matched) = matched_input else {
        return Ok(PasswordMatch::Invalid);
    };

    if laravel::hash::needs_rehash(stored_hash) {
        let upgraded = laravel::hash::make(matched)
            .await
            .map_err(BetterAuthMigrateError::hash)?;
        return Ok(PasswordMatch::MatchedNeedsRehash(upgraded));
    }

    Ok(PasswordMatch::Matched)
}

/// Verifies `plain` against either a Laravel bcrypt hash (`$2a$` / `$2b$` / `$2y$`) or a Better
/// Auth scrypt hash (`<salt>:<128-hex-chars>`).
///
/// - Rejects passwords longer than `MAX_LEGACY_PASSWORD_BYTES` (1024 bytes), and rejects passwords
///   whose NFKC-normalized and raw forms both exceed `laravel::hash::MAX_PASSWORD_BYTES` (72 bytes)
///   for bcrypt hashes to prevent silent bcrypt truncation.
/// - Checks the NFKC-normalized password first on bcrypt (falling back to raw when `nfkc != raw`)
///   and generates replacement bcrypt hashes from the NFKC-normalized bytes so Better Auth Unicode
///   equivalence (NFD vs NFC, ligatures, full-width) is preserved after upgrade.
/// - Returns [`PasswordMatch::MatchedNeedsRehash`] with a fresh Laravel `$2y$` bcrypt hash
///   whenever a Better Auth scrypt hash matches (and its NFKC-normalized form fits within bcrypt's
///   72-byte limit) or when an existing bcrypt hash fails `laravel::hash::needs_rehash`.
pub async fn verify_password(
    plain: &str,
    stored_hash: &str,
) -> Result<PasswordMatch, BetterAuthMigrateError> {
    if plain.len() > MAX_LEGACY_PASSWORD_BYTES {
        return Err(BetterAuthMigrateError::PasswordTooLong {
            max_bytes: MAX_LEGACY_PASSWORD_BYTES,
        });
    }
    if plain.is_empty() {
        return Ok(PasswordMatch::Invalid);
    }

    let normalized = normalize_password_nfkc(plain);

    if is_bcrypt_hash(stored_hash) {
        return verify_bcrypt_hash(plain, &normalized, stored_hash).await;
    }

    if is_better_auth_scrypt_hash(stored_hash) {
        if !verify_better_auth_scrypt(plain, stored_hash).await? {
            return Ok(PasswordMatch::Invalid);
        }
        if normalized.len() <= MAX_PASSWORD_BYTES {
            let upgraded = laravel::hash::make(&normalized)
                .await
                .map_err(BetterAuthMigrateError::hash)?;
            return Ok(PasswordMatch::MatchedNeedsRehash(upgraded));
        }

        tracing::warn!(
            "Matched legacy Better Auth password whose NFKC form exceeds 72-byte bcrypt limit; skipping automatic bcrypt upgrade"
        );
        return Ok(PasswordMatch::Matched);
    }

    Ok(PasswordMatch::Invalid)
}

/// Generates a random, unguessable Laravel bcrypt [`PasswordHash`] placeholder for imported users
/// whose real credentials still live in `legacy_password_hashes.scrypt_hash`.
pub async fn make_placeholder_bcrypt() -> Result<PasswordHash, BetterAuthMigrateError> {
    let secret = laravel::str::random(48);
    laravel::hash::make(secret)
        .await
        .map_err(BetterAuthMigrateError::hash)
}
