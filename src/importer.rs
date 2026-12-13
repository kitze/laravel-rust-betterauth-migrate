use std::collections::{HashMap, HashSet};
use std::fmt;

use laravel::time::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;
use url::Url;

use crate::apikey::is_canonical_api_key_hash;
use crate::config::{BetterAuthMigrateConfig, CompiledAllowlists};
use crate::error::BetterAuthMigrateError;
use crate::password::is_better_auth_scrypt_hash;

pub(crate) const MAX_ID_BYTES: usize = 128;
const MAX_EMAIL_BYTES: usize = 254;
const MAX_NAME_BYTES: usize = 255;
const MAX_URL_BYTES: usize = 2048;
const MAX_WARNING_REF_BYTES: usize = 64;
pub(crate) const MAX_REPORT_WARNINGS: usize = 500;

fn parse_lenient_bool_str(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "t" | "yes" => Some(true),
        "false" | "0" | "f" | "no" | "" => Some(false),
        _ => None,
    }
}

fn deserialize_lenient_opt_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptBoolVisitor;

    impl<'de> de::Visitor<'de> for OptBoolVisitor {
        type Value = Option<bool>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, 0/1 integer, boolean string, or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                other => Err(E::custom(format!("expected 0 or 1 for boolean, got {other}"))),
            }
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                other => Err(E::custom(format!("expected 0 or 1 for boolean, got {other}"))),
            }
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_lenient_bool_str(v)
                .map(Some)
                .ok_or_else(|| E::custom(format!("invalid boolean string '{v}'")))
        }
    }

    deserializer.deserialize_any(OptBoolVisitor)
}

fn deserialize_lenient_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(deserialize_lenient_opt_bool(deserializer)?.unwrap_or(false))
}

fn deserialize_lenient_timestamp<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct TimestampVisitor;

    impl<'de> de::Visitor<'de> for TimestampVisitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an ISO-8601 timestamp string, Unix epoch integer, or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(format_epoch_integer(v)))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            match i64::try_from(v) {
                Ok(i) => Ok(Some(format_epoch_integer(i))),
                Err(_) => Ok(Some(v.to_string())),
            }
        }
    }

    deserializer.deserialize_any(TimestampVisitor)
}

/// Controls how integer Unix epoch timestamps in Better Auth exports are interpreted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimestampUnit {
    /// Values with `|epoch| >= 1_000_000_000_000` are treated as milliseconds; smaller values as
    /// seconds.
    #[default]
    Auto,
    /// Interpret integer epochs strictly as seconds since the Unix epoch.
    Seconds,
    /// Interpret integer epochs strictly as milliseconds since the Unix epoch.
    Milliseconds,
}

/// Converts a signed Unix epoch integer into a canonical RFC 3339 UTC timestamp string using the
/// specified [`TimestampUnit`], rejecting out-of-range integers rather than returning raw decimals.
pub fn parse_epoch_timestamp(
    epoch: i64,
    unit: TimestampUnit,
) -> Result<String, BetterAuthMigrateError> {
    let ts = match unit {
        TimestampUnit::Seconds => Timestamp::from_second(epoch),
        TimestampUnit::Milliseconds => Timestamp::from_millisecond(epoch),
        TimestampUnit::Auto => {
            if epoch.unsigned_abs() >= 1_000_000_000_000 {
                Timestamp::from_millisecond(epoch)
            } else {
                Timestamp::from_second(epoch)
            }
        }
    };
    ts.map(|parsed| parsed.to_string()).map_err(|_| {
        BetterAuthMigrateError::InvalidInput(format!(
            "epoch timestamp {epoch} is out of representable range"
        ))
    })
}

/// Parses and canonicalizes an optional timestamp string into RFC 3339 UTC.
///
/// Rejects malformed dates, impossible calendar dates, arbitrary text, and unconverted integers
/// rather than silently passing them through.
pub fn normalize_timestamp(raw: Option<&str>) -> Result<Option<String>, BetterAuthMigrateError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(BetterAuthMigrateError::InvalidInput(
            "timestamp must not contain control characters".into(),
        ));
    }
    let parsed = trimmed.parse::<Timestamp>().map_err(|_| {
        BetterAuthMigrateError::InvalidInput(format!(
            "invalid timestamp '{}'",
            sanitize_warning_ref(trimmed)
        ))
    })?;
    Ok(Some(parsed.to_string()))
}

fn format_epoch_integer(epoch: i64) -> String {
    parse_epoch_timestamp(epoch, TimestampUnit::Auto).unwrap_or_else(|_| epoch.to_string())
}

fn deserialize_lenient_i64_or_zero<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.unwrap_or(0))
}

/// Better Auth `user` table export record (supports camelCase Prisma/JSON, snake_case SQL,
/// nullable `banned`, `0`/`1` booleans, and integer epoch timestamps).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BetterAuthUserRecord {
    #[serde(alias = "legacyId", alias = "legacy_id")]
    pub id: String,
    pub email: String,
    #[serde(
        default,
        alias = "emailVerified",
        deserialize_with = "deserialize_lenient_bool"
    )]
    pub email_verified: bool,
    pub name: Option<String>,
    #[serde(default, alias = "avatarUrl", alias = "avatar_url")]
    pub image: Option<String>,
    pub role: Option<String>,
    pub plan: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_bool")]
    pub banned: bool,
    #[serde(
        default,
        alias = "createdAt",
        deserialize_with = "deserialize_lenient_timestamp"
    )]
    pub created_at: Option<String>,
    #[serde(
        default,
        alias = "updatedAt",
        deserialize_with = "deserialize_lenient_timestamp"
    )]
    pub updated_at: Option<String>,
}

/// Better Auth `account` table export record.
///
/// Intentionally deserialize-only (does not implement `Serialize`) and redacts `password` and
/// OAuth tokens in `Debug` so raw credential material cannot be accidentally serialized or logged.
#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct BetterAuthAccountRecord {
    pub id: Option<String>,
    #[serde(alias = "userId")]
    pub user_id: String,
    #[serde(alias = "accountId")]
    pub account_id: String,
    #[serde(alias = "providerId")]
    pub provider_id: String,
    pub password: Option<String>,
    #[serde(default, alias = "accessToken")]
    pub access_token: Option<String>,
    #[serde(default, alias = "refreshToken")]
    pub refresh_token: Option<String>,
    #[serde(default, alias = "idToken")]
    pub id_token: Option<String>,
    pub scope: Option<String>,
    #[serde(
        default,
        alias = "createdAt",
        deserialize_with = "deserialize_lenient_timestamp"
    )]
    pub created_at: Option<String>,
}

impl fmt::Debug for BetterAuthAccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BetterAuthAccountRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("account_id", &self.account_id)
            .field("provider_id", &self.provider_id)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Better Auth `apikey` table export record.
///
/// Intentionally deserialize-only (does not implement `Serialize`) and redacts `key` in `Debug`.
/// Missing or `null` `enabled` is represented as `None` and fails closed (`false`) during
/// normalization rather than silently enabling keys.
#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct BetterAuthApiKeyRecord {
    pub id: Option<String>,
    #[serde(alias = "userId")]
    pub user_id: String,
    pub name: Option<String>,
    pub start: Option<String>,
    pub prefix: Option<String>,
    #[serde(alias = "keyHash", alias = "key_hash")]
    pub key: String,
    #[serde(default, deserialize_with = "deserialize_lenient_opt_bool")]
    pub enabled: Option<bool>,
    #[serde(
        default,
        alias = "rateLimitEnabled",
        deserialize_with = "deserialize_lenient_opt_bool"
    )]
    pub rate_limit_enabled: Option<bool>,
    #[serde(default, alias = "rateLimitMax")]
    pub rate_limit_max: Option<i32>,
    #[serde(default, alias = "rateLimitTimeWindow", alias = "rate_limit_time_window")]
    pub rate_limit_time_window_ms: Option<i64>,
    #[serde(
        default,
        alias = "requestCount",
        deserialize_with = "deserialize_lenient_i64_or_zero"
    )]
    pub request_count: i64,
    #[serde(default)]
    pub remaining: Option<i64>,
    #[serde(
        default,
        alias = "expiresAt",
        deserialize_with = "deserialize_lenient_timestamp"
    )]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub permissions: Option<Value>,
}

impl fmt::Debug for BetterAuthApiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BetterAuthApiKeyRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("name", &self.name)
            .field("start", &self.start)
            .field("prefix", &self.prefix)
            .field("key", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .field("rate_limit_enabled", &self.rate_limit_enabled)
            .field("rate_limit_max", &self.rate_limit_max)
            .field("rate_limit_time_window_ms", &self.rate_limit_time_window_ms)
            .field("request_count", &self.request_count)
            .field("remaining", &self.remaining)
            .field("expires_at", &self.expires_at)
            .field("permissions", &self.permissions)
            .finish()
    }
}

/// Convenience wrapper for full JSON exports from Better Auth databases.
///
/// Intentionally deserialize-only so embedded credential/API-key hashes are never accidentally
/// serialized out.
#[derive(Debug, Clone, Default, Deserialize)]
#[non_exhaustive]
pub struct BetterAuthExportBundle {
    #[serde(default)]
    pub users: Vec<BetterAuthUserRecord>,
    #[serde(default)]
    pub accounts: Vec<BetterAuthAccountRecord>,
    #[serde(default, alias = "apiKeys")]
    pub api_keys: Vec<BetterAuthApiKeyRecord>,
}

const RECOGNIZED_BUNDLE_KEYS: [&str; 4] = ["users", "accounts", "api_keys", "apiKeys"];

fn convert_json_timestamp_field(
    obj: &mut serde_json::Map<String, Value>,
    keys: &[&str],
    unit: TimestampUnit,
) -> Result<(), BetterAuthMigrateError> {
    if unit == TimestampUnit::Auto {
        return Ok(());
    }
    for key in keys {
        if let Some(val) = obj.get_mut(*key)
            && let Some(num) = val.as_number()
        {
            if let Some(epoch) = num.as_i64() {
                *val = Value::String(parse_epoch_timestamp(epoch, unit)?);
            } else {
                return Err(BetterAuthMigrateError::InvalidInput(format!(
                    "timestamp field '{key}' integer value is out of range"
                )));
            }
        }
    }
    Ok(())
}

impl BetterAuthExportBundle {
    /// Parses a Better Auth JSON export string while verifying that the root is a JSON object
    /// containing at least one recognized collection key (`users`, `accounts`, `api_keys`, or
    /// `apiKeys`).
    pub fn from_json_str_checked(json: &str) -> Result<Self, BetterAuthMigrateError> {
        Self::from_json_str_with_unit(json, TimestampUnit::Auto)
    }

    /// Parses a Better Auth JSON export string with checked root structure and an explicit
    /// [`TimestampUnit`] for integer epoch fields.
    pub fn from_json_str_with_unit(
        json: &str,
        unit: TimestampUnit,
    ) -> Result<Self, BetterAuthMigrateError> {
        let value: Value = serde_json::from_str(json).map_err(|err| {
            BetterAuthMigrateError::InvalidInput(format!("invalid Better Auth export JSON: {err}"))
        })?;
        Self::from_json_value_with_unit(value, unit)
    }

    /// Validates and deserializes a parsed JSON [`Value`] as a [`BetterAuthExportBundle`],
    /// rejecting empty/misshapen objects that lack any recognized collection key.
    pub fn from_json_value_checked(value: Value) -> Result<Self, BetterAuthMigrateError> {
        Self::from_json_value_with_unit(value, TimestampUnit::Auto)
    }

    /// Validates and deserializes a parsed JSON [`Value`] with an explicit [`TimestampUnit`] for
    /// integer epoch fields.
    pub fn from_json_value_with_unit(
        mut value: Value,
        unit: TimestampUnit,
    ) -> Result<Self, BetterAuthMigrateError> {
        let Some(map) = value.as_object_mut() else {
            return Err(BetterAuthMigrateError::InvalidInput(
                "Better Auth export bundle must be a JSON object containing at least one of: users, accounts, api_keys, apiKeys".into(),
            ));
        };

        let has_recognized = RECOGNIZED_BUNDLE_KEYS
            .iter()
            .any(|key| map.contains_key(*key));
        if !has_recognized {
            return Err(BetterAuthMigrateError::InvalidInput(
                "Better Auth export bundle does not contain any recognized collection key (expected at least one of: users, accounts, api_keys, apiKeys)".into(),
            ));
        }

        if unit != TimestampUnit::Auto {
            if let Some(users) = map.get_mut("users").and_then(Value::as_array_mut) {
                for row in users {
                    if let Some(obj) = row.as_object_mut() {
                        convert_json_timestamp_field(
                            obj,
                            &["created_at", "createdAt", "updated_at", "updatedAt"],
                            unit,
                        )?;
                    }
                }
            }
            if let Some(accounts) = map.get_mut("accounts").and_then(Value::as_array_mut) {
                for row in accounts {
                    if let Some(obj) = row.as_object_mut() {
                        convert_json_timestamp_field(obj, &["created_at", "createdAt"], unit)?;
                    }
                }
            }
            for api_key_collection in ["api_keys", "apiKeys"] {
                if let Some(keys) = map
                    .get_mut(api_key_collection)
                    .and_then(Value::as_array_mut)
                {
                    for row in keys {
                        if let Some(obj) = row.as_object_mut() {
                            convert_json_timestamp_field(
                                obj,
                                &["expires_at", "expiresAt"],
                                unit,
                            )?;
                        }
                    }
                }
            }
        }

        serde_json::from_value(value).map_err(|err| {
            BetterAuthMigrateError::InvalidInput(format!("invalid Better Auth export bundle: {err}"))
        })
    }
}

/// Validated, normalized user record ready to insert into an application's `users` table.
///
/// Preserves `legacy_id` so external billing references (such as Polar `external_customer_id`)
/// stay intact. `Debug` redacts `scrypt_hash`.
#[derive(Clone)]
#[non_exhaustive]
pub struct NormalizedUser {
    pub legacy_id: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub role: String,
    pub plan: String,
    pub banned: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub scrypt_hash: Option<String>,
}

impl fmt::Debug for NormalizedUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedUser")
            .field("legacy_id", &self.legacy_id)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("name", &self.name)
            .field("avatar_url", &self.avatar_url)
            .field("role", &self.role)
            .field("plan", &self.plan)
            .field("banned", &self.banned)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field(
                "scrypt_hash",
                &self.scrypt_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Validated, normalized OAuth account link (non-credential Better Auth `account` row).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NormalizedSocialAccount {
    pub legacy_user_id: String,
    pub provider: String,
    pub provider_user_id: String,
}

/// Validated, normalized Better Auth API key record. `Debug` redacts `key_hash`.
///
/// Preserves authorization policy (`enabled`, `permissions`, `rate_limit_enabled`,
/// `rate_limit_max`, `rate_limit_window_secs`, `remaining`, `expires_at`) so migrated keys never
/// silently widen privileges.
#[derive(Clone)]
#[non_exhaustive]
pub struct NormalizedApiKey {
    pub id: Option<String>,
    pub legacy_user_id: String,
    pub name: String,
    pub prefix: Option<String>,
    pub start: Option<String>,
    pub key_hash: String,
    pub enabled: bool,
    pub rate_limit_enabled: bool,
    pub rate_limit_max: Option<i32>,
    pub rate_limit_window_secs: Option<i32>,
    pub request_count: i64,
    pub remaining: Option<i64>,
    pub expires_at: Option<String>,
    pub permissions: Option<Value>,
}

impl fmt::Debug for NormalizedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedApiKey")
            .field("id", &self.id)
            .field("legacy_user_id", &self.legacy_user_id)
            .field("name", &self.name)
            .field("prefix", &self.prefix)
            .field("start", &self.start)
            .field("key_hash", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .field("rate_limit_enabled", &self.rate_limit_enabled)
            .field("rate_limit_max", &self.rate_limit_max)
            .field("rate_limit_window_secs", &self.rate_limit_window_secs)
            .field("request_count", &self.request_count)
            .field("remaining", &self.remaining)
            .field("expires_at", &self.expires_at)
            .field("permissions", &self.permissions)
            .finish()
    }
}

/// Result of indexing Better Auth `credential` account rows.
///
/// Separates valid scrypt hashes from malformed, unrecognized, or conflicting rows so broken
/// credentials are never silently dropped. `Debug` redacts all stored password hashes.
#[derive(Clone, Default)]
pub struct CredentialHashIndex {
    /// Valid Better Auth `<salt>:<128-hex-chars>` scrypt hashes keyed by trimmed `legacy_user_id`.
    pub valid: HashMap<String, String>,
    /// Unique legacy user IDs whose credential rows contained malformed, unrecognized, or
    /// conflicting hashes.
    pub invalid_user_ids: Vec<String>,
    /// Total number of structurally invalid, malformed, unrecognized, or conflicting credential
    /// rows encountered (including rows with invalid `user_id` and multiple bad rows for one user).
    pub invalid_rows: usize,
    /// Bounded, sanitized warnings for malformed or conflicting credential rows.
    pub warnings: Vec<String>,
    /// Number of warnings omitted after reaching the retention bound (`MAX_REPORT_WARNINGS`).
    pub warnings_suppressed: usize,
}

impl CredentialHashIndex {
    fn push_warning(&mut self, warning: String) {
        if self.warnings.len() < MAX_REPORT_WARNINGS {
            self.warnings.push(warning);
        } else {
            self.warnings_suppressed += 1;
        }
    }
}

impl fmt::Debug for CredentialHashIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialHashIndex")
            .field("valid_count", &self.valid.len())
            .field("invalid_user_ids", &self.invalid_user_ids)
            .field("invalid_rows", &self.invalid_rows)
            .field("warnings", &self.warnings)
            .field("warnings_suppressed", &self.warnings_suppressed)
            .finish()
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportOptions {
    pub dry_run: bool,
    pub skip_invalid: bool,
    /// Opt-in flag allowing an import to attach a legacy scrypt hash onto a pre-existing unmapped
    /// Laravel user returned via `ImportedUserOutcome::AlreadyExists`.
    ///
    /// Defaults to `false` (fail closed) to prevent pre-existing account takeover. Even when
    /// enabled, the legacy user record MUST have `email_verified == true`.
    pub link_existing_unmapped_verified_passwords: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            skip_invalid: true,
            link_existing_unmapped_verified_passwords: false,
        }
    }
}

impl ImportOptions {
    #[must_use]
    pub fn dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    #[must_use]
    pub fn skip_invalid(mut self, skip_invalid: bool) -> Self {
        self.skip_invalid = skip_invalid;
        self
    }

    #[must_use]
    pub fn link_existing_unmapped_verified_passwords(mut self, allow: bool) -> Self {
        self.link_existing_unmapped_verified_passwords = allow;
        self
    }
}

/// Summary counters returned by Better Auth import routines. Never contains hashes or tokens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BetterAuthImportReport {
    pub users_imported: usize,
    pub users_validated: usize,
    pub users_skipped_existing: usize,
    pub users_invalid: usize,
    pub legacy_hashes_stored: usize,
    pub legacy_hashes_eligible: usize,
    pub legacy_hashes_skipped: usize,
    pub invalid_credential_hashes: usize,
    pub invalid_credential_users: usize,
    pub social_accounts_imported: usize,
    pub social_accounts_skipped: usize,
    pub api_keys_imported: usize,
    pub api_keys_skipped: usize,
    pub warnings: Vec<String>,
    pub warnings_suppressed: usize,
}

impl BetterAuthImportReport {
    pub(crate) fn push_warning(&mut self, warning: String) {
        if self.warnings.len() < MAX_REPORT_WARNINGS {
            self.warnings.push(warning);
        } else {
            self.warnings_suppressed += 1;
        }
    }

    /// Returns `true` if one or more diagnostic warnings were suppressed due to the warning cap.
    #[must_use]
    pub fn warnings_truncated(&self) -> bool {
        self.warnings_suppressed > 0
    }
}

/// Validates and lowercases an email address for canonical user deduplication.
pub fn normalize_email(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > MAX_EMAIL_BYTES
        || normalized
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let (local, domain) = normalized.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain.contains('.')
    {
        return None;
    }
    Some(normalized)
}

pub(crate) fn validate_id(raw: &str, field: &str) -> Result<String, BetterAuthMigrateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ID_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(BetterAuthMigrateError::InvalidInput(format!(
            "{field} must be 1..={MAX_ID_BYTES} non-control bytes"
        )));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn sanitize_warning_ref(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if cleaned.is_empty() {
        return "<empty>".to_owned();
    }
    truncate_utf8_bytes(&cleaned, MAX_WARNING_REF_BYTES).to_owned()
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Sanitizes optional display text, rejecting ASCII control characters and truncating strictly at
/// a valid UTF-8 character boundary within `max_bytes` bytes.
pub fn sanitize_optional_text(raw: Option<&str>, max_bytes: usize) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let truncated = truncate_utf8_bytes(trimmed, max_bytes).trim_end();
    if truncated.is_empty() {
        None
    } else {
        Some(truncated.to_owned())
    }
}

/// Validates an imported avatar URL, allowing only `http://` or `https://` URLs with a host, no
/// embedded credentials, no control characters, and length <= 2048 bytes. Drops invalid or
/// over-length URLs cleanly rather than truncating them into broken URLs.
pub fn sanitize_avatar_url(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_URL_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return None;
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Indexes Better Auth `credential` account rows into valid scrypt hashes and explicitly tracked
/// invalid/malformed/conflicting credential rows.
pub fn index_credential_hashes(accounts: &[BetterAuthAccountRecord]) -> CredentialHashIndex {
    let mut index = CredentialHashIndex::default();
    let mut invalid_set: HashSet<String> = HashSet::new();

    for account in accounts {
        if !account.provider_id.trim().eq_ignore_ascii_case("credential") {
            continue;
        }
        let user_id = account.user_id.trim();
        if user_id.is_empty()
            || user_id.len() > MAX_ID_BYTES
            || user_id.bytes().any(|b| b.is_ascii_control())
        {
            index.invalid_rows += 1;
            index.push_warning(format!(
                "Skipped credential row with invalid user_id '{}'",
                sanitize_warning_ref(user_id)
            ));
            continue;
        }

        let Some(hash) = account.password.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };

        if !is_better_auth_scrypt_hash(hash) {
            index.invalid_rows += 1;
            index.valid.remove(user_id);
            if invalid_set.insert(user_id.to_owned()) {
                index.invalid_user_ids.push(user_id.to_owned());
            }
            index.push_warning(format!(
                "Unrecognized or malformed credential password hash for legacy user '{}'",
                sanitize_warning_ref(user_id)
            ));
            continue;
        }

        if invalid_set.contains(user_id) {
            continue;
        }

        match index.valid.get(user_id) {
            Some(existing) if existing != hash => {
                // Ambiguous multiple distinct credential hashes for the same user.
                index.invalid_rows += 1;
                index.valid.remove(user_id);
                if invalid_set.insert(user_id.to_owned()) {
                    index.invalid_user_ids.push(user_id.to_owned());
                }
                index.push_warning(format!(
                    "Conflicting duplicate credential password hashes for legacy user '{}'",
                    sanitize_warning_ref(user_id)
                ));
            }
            Some(_) => {}
            None => {
                index.valid.insert(user_id.to_owned(), hash.to_owned());
            }
        }
    }

    index
}

/// Normalizes and validates a [`BetterAuthUserRecord`] using `config` role/plan allowlists.
pub fn normalize_user(
    config: &BetterAuthMigrateConfig,
    record: &BetterAuthUserRecord,
    credential_hash: Option<&str>,
) -> Result<NormalizedUser, BetterAuthMigrateError> {
    let allowlists = config.compiled_allowlists();
    normalize_user_with_allowlists(&allowlists, record, credential_hash)
}

/// Normalizes and validates a [`BetterAuthUserRecord`] using precompiled role/plan allowlists.
pub fn normalize_user_with_allowlists(
    allowlists: &CompiledAllowlists,
    record: &BetterAuthUserRecord,
    credential_hash: Option<&str>,
) -> Result<NormalizedUser, BetterAuthMigrateError> {
    let legacy_id = validate_id(&record.id, "user.id")?;
    let email = normalize_email(&record.email)
        .ok_or_else(|| BetterAuthMigrateError::InvalidInput("invalid user email".into()))?;

    let scrypt_hash = match credential_hash.map(str::trim).filter(|h| !h.is_empty()) {
        Some(hash) if is_better_auth_scrypt_hash(hash) => Some(hash.to_owned()),
        Some(_) => {
            return Err(BetterAuthMigrateError::InvalidScryptHash(
                "credential password is not a valid Better Auth scrypt hash".into(),
            ));
        }
        None => None,
    };

    let created_at = normalize_timestamp(record.created_at.as_deref())?;
    let updated_at = normalize_timestamp(record.updated_at.as_deref())?;

    Ok(NormalizedUser {
        legacy_id,
        email,
        email_verified: record.email_verified,
        name: sanitize_optional_text(record.name.as_deref(), MAX_NAME_BYTES),
        avatar_url: sanitize_avatar_url(record.image.as_deref()),
        role: allowlists.normalize_role(record.role.as_deref()),
        plan: allowlists.normalize_plan(record.plan.as_deref()),
        banned: record.banned,
        created_at,
        updated_at,
        scrypt_hash,
    })
}

/// Normalizes non-credential Better Auth OAuth account records, skipping malformed rows.
pub fn normalize_social_accounts(
    accounts: &[BetterAuthAccountRecord],
) -> (Vec<NormalizedSocialAccount>, Vec<String>) {
    let mut normalized = Vec::new();
    let mut warnings = Vec::new();
    for account in accounts {
        let provider = account.provider_id.trim().to_ascii_lowercase();
        if provider == "credential" {
            continue;
        }
        let user_id = account.user_id.trim();
        let account_id = account.account_id.trim();
        if provider.is_empty()
            || user_id.is_empty()
            || account_id.is_empty()
            || provider.len() > 64
            || user_id.len() > MAX_ID_BYTES
            || account_id.len() > 255
            || provider.bytes().any(|b| b.is_ascii_control())
            || user_id.bytes().any(|b| b.is_ascii_control())
            || account_id.bytes().any(|b| b.is_ascii_control())
        {
            if warnings.len() < MAX_REPORT_WARNINGS {
                warnings.push(format!(
                    "Skipped invalid social account row for legacy user '{}'",
                    sanitize_warning_ref(user_id)
                ));
            }
            continue;
        }
        normalized.push(NormalizedSocialAccount {
            legacy_user_id: user_id.to_owned(),
            provider,
            provider_user_id: account_id.to_owned(),
        });
    }
    (normalized, warnings)
}

/// Normalizes Better Auth API key export rows, validating canonical 43-char base64url SHA-256
/// hashes, preserving authorization policy (`enabled`, `permissions`, `rate_limit_enabled`,
/// `remaining`, `expires_at`), and clamping overflowing millisecond windows to `i32::MAX` seconds.
///
/// Missing or `null` `enabled` fails closed (`false`).
pub fn normalize_api_keys(
    keys: &[BetterAuthApiKeyRecord],
) -> (Vec<NormalizedApiKey>, Vec<String>) {
    let mut normalized = Vec::new();
    let mut warnings = Vec::new();
    for record in keys {
        let user_id = record.user_id.trim();
        let key_hash = record.key.trim();
        if user_id.is_empty()
            || user_id.len() > MAX_ID_BYTES
            || user_id.bytes().any(|b| b.is_ascii_control())
            || !is_canonical_api_key_hash(key_hash)
        {
            if warnings.len() < MAX_REPORT_WARNINGS {
                warnings.push(format!(
                    "Skipped invalid API key row for legacy user '{}'",
                    sanitize_warning_ref(user_id)
                ));
            }
            continue;
        }

        let rate_limit_window_secs = record
            .rate_limit_time_window_ms
            .filter(|&ms| ms > 0)
            .map(|ms| {
                // Round up conservatively (ceil(ms / 1000)), minimum 1s, clamped to i32::MAX
                // rather than silently dropping to None on overflow.
                let secs = ms.saturating_add(999) / 1000;
                i32::try_from(secs.max(1)).unwrap_or(i32::MAX)
            });

        let rate_limit_max = record.rate_limit_max.filter(|&v| v > 0);
        let rate_limit_enabled = record
            .rate_limit_enabled
            .unwrap_or(rate_limit_max.is_some() || rate_limit_window_secs.is_some());

        let expires_at = match normalize_timestamp(record.expires_at.as_deref()) {
            Ok(ts) => ts,
            Err(_) => {
                if warnings.len() < MAX_REPORT_WARNINGS {
                    warnings.push(format!(
                        "Skipped API key row with invalid expires_at for legacy user '{}'",
                        sanitize_warning_ref(user_id)
                    ));
                }
                continue;
            }
        };

        normalized.push(NormalizedApiKey {
            id: sanitize_optional_text(record.id.as_deref(), MAX_ID_BYTES),
            legacy_user_id: user_id.to_owned(),
            name: sanitize_optional_text(record.name.as_deref(), 120)
                .unwrap_or_else(|| "Migrated key".to_owned()),
            prefix: sanitize_optional_text(record.prefix.as_deref(), 32),
            start: sanitize_optional_text(record.start.as_deref(), 32),
            key_hash: key_hash.to_owned(),
            // Fail closed when `enabled` is missing or null.
            enabled: record.enabled.unwrap_or(false),
            rate_limit_enabled,
            rate_limit_max,
            rate_limit_window_secs,
            request_count: record.request_count.max(0),
            remaining: record.remaining.map(|r| r.max(0)),
            expires_at,
            permissions: record.permissions.clone(),
        });
    }
    (normalized, warnings)
}
