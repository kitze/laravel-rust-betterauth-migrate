use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use laravel::db::{AnyRow, Decode, Nullable, Value};
use laravel::model::model;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

/// Redacting newtype for stored Better Auth scrypt hashes (`<salt>:<128-hex-chars>`).
///
/// Redacts `Debug` output and does not implement `Serialize`, preventing accidental leakage of
/// legacy password hash material.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacyScryptHash(String);

impl LegacyScryptHash {
    pub fn new(hash: impl Into<String>) -> Self {
        Self(hash.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for LegacyScryptHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LegacyScryptHash([REDACTED])")
    }
}

impl Deref for LegacyScryptHash {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for LegacyScryptHash {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Nullable for LegacyScryptHash {
    fn null() -> Value<'static> {
        Value::Text(None)
    }
}

impl From<LegacyScryptHash> for Value<'_> {
    fn from(value: LegacyScryptHash) -> Self {
        Self::Text(Some(Cow::Owned(value.0)))
    }
}

impl<'a> From<&'a LegacyScryptHash> for Value<'a> {
    fn from(value: &'a LegacyScryptHash) -> Self {
        Self::Text(Some(Cow::Borrowed(value.0.as_str())))
    }
}

impl<'a> From<&&'a LegacyScryptHash> for Value<'a> {
    fn from(value: &&'a LegacyScryptHash) -> Self {
        Self::Text(Some(Cow::Borrowed(value.0.as_str())))
    }
}

impl Decode for LegacyScryptHash {
    fn decode(row: &AnyRow, index: usize) -> laravel::Result<Self> {
        String::decode(row, index).map(Self)
    }
}

#[model(table = "legacy_password_hashes")]
pub struct LegacyPasswordHash {
    #[key]
    pub user_id: String,
    pub legacy_id: String,
    #[serde(skip)]
    pub scrypt_hash: Option<LegacyScryptHash>,
    #[serde(skip)]
    pub placeholder_hash_sha256: Option<String>,
    pub migrated_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Slim user identity mapping returned by [`crate::BetterAuthMigrateService::find_by_legacy_id`].
///
/// Intentionally omits `scrypt_hash` and `placeholder_hash_sha256` so billing and webhook lookups
/// never touch credential material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyUserMapping {
    pub user_id: String,
    pub legacy_id: String,
    pub migrated_at: Option<Timestamp>,
}

impl From<LegacyPasswordHash> for LegacyUserMapping {
    fn from(row: LegacyPasswordHash) -> Self {
        Self {
            user_id: row.user_id,
            legacy_id: row.legacy_id,
            migrated_at: row.migrated_at,
        }
    }
}
