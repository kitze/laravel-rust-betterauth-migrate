#![forbid(unsafe_code)]
//! Zero-lockout migration toolkit from Better Auth (Next.js / Prisma / Drizzle) to Laravel for
//! Rust.
//!
//! Provides byte-for-byte compatible Better Auth scrypt password verification with transparent
//! upgrade to Laravel bcrypt on login, Better Auth API key and mobile session hash compatibility,
//! and idempotent user/account normalization and import helpers.

pub mod apikey;
pub mod config;
pub mod error;
pub mod importer;
pub mod mobile;
pub mod models;
pub mod password;
pub mod service;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use crate::apikey::{
    BETTER_AUTH_API_KEY_HASH_LEN, hash_better_auth_api_key, is_canonical_api_key_hash,
    verify_better_auth_api_key,
};
pub use crate::config::{BetterAuthMigrateConfig, CompiledAllowlists};
pub use crate::error::BetterAuthMigrateError;
pub use crate::importer::{
    BetterAuthAccountRecord, BetterAuthApiKeyRecord, BetterAuthExportBundle,
    BetterAuthImportReport, BetterAuthUserRecord, CredentialHashIndex, ImportOptions,
    NormalizedApiKey, NormalizedSocialAccount, NormalizedUser, TimestampUnit,
    index_credential_hashes, normalize_api_keys, normalize_email, normalize_social_accounts,
    normalize_timestamp, normalize_user, normalize_user_with_allowlists, parse_epoch_timestamp,
    sanitize_avatar_url, sanitize_optional_text,
};
pub use crate::mobile::{
    MOBILE_STORED_PREFIX, MOBILE_TOKEN_PREFIX, hash_better_auth_mobile_token, parse_mobile_bearer,
    verify_better_auth_mobile_token,
};
pub use crate::models::{LegacyPasswordHash, LegacyScryptHash, LegacyUserMapping};
pub use crate::password::{
    BETTER_AUTH_SCRYPT_DK_LEN, BETTER_AUTH_SCRYPT_LOG_N, BETTER_AUTH_SCRYPT_P,
    BETTER_AUTH_SCRYPT_R, DEFAULT_SCRYPT_ACQUIRE_TIMEOUT, MAX_LEGACY_PASSWORD_BYTES, PasswordMatch,
    hash_better_auth_scrypt, is_bcrypt_hash, is_better_auth_scrypt_hash, make_placeholder_bcrypt,
    normalize_password_nfkc, sha256_hash_digest, verify_better_auth_scrypt,
    verify_better_auth_scrypt_with_semaphore, verify_password,
};
pub use crate::service::{
    BetterAuthMigrateService, ImportFailure, ImportedUserOutcome, LoginVerification,
};

laravel::db::migrations!(fn migrations = "database/migrations");

pub struct BetterAuthMigrateServiceProvider;

impl ServiceProvider for BetterAuthMigrateServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations()
            .add(migrations());

        app.singleton(async |app| {
            let config = app.config().section::<BetterAuthMigrateConfig>().clone();
            let service = BetterAuthMigrateService::try_new(config)?;
            Ok(service)
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<BetterAuthMigrateConfig>();
        config.validate()?;
        Ok(())
    }
}
