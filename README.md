# laravel-rust-betterauth-migrate

Zero-lockout migration toolkit for moving **Better Auth** (Next.js / Prisma / Drizzle) applications to **Laravel for Rust** (`laravel-rust = "0.1.6"`).

## Features

- **100% compatible Better Auth scrypt verification**: NFKC password normalization + UTF-8 salt bytes + `scrypt(N=16384, r=16, p=1, dkLen=64)` (matching Better Auth / `@noble/hashes/scrypt`) executed on `tokio::task::spawn_blocking` with constant-time comparison via `subtle::ConstantTimeEq`.
- **Bounded memory admission**: Scrypt derivations (~32 MiB working memory each) are gated by a `tokio::sync::Semaphore` (`BETTERAUTH_MIGRATE_MAX_CONCURRENT_SCRYPT`, default `4`, clamped `1..=64`) whose `OwnedSemaphorePermit` is held inside `spawn_blocking` until derivation finishes.
- **Placeholder-bound transparent password upgrade**: Keeps `users.password` as a real Laravel bcrypt `PasswordHash` (using an unguessable random bcrypt placeholder on import) while storing `scrypt_hash` and `placeholder_hash_sha256` (`SHA-256(placeholder)`) in `legacy_password_hashes`.
  - Legacy scrypt fallback is **strictly gated** on `placeholder_hash_sha256 == SHA-256(current_bcrypt_hash)` — if the user resets or changes their password before first login, the old Better Auth password is automatically rejected and can never overwrite the new password.
  - Any successful bcrypt login automatically clears lingering `scrypt_hash` / `placeholder_hash_sha256`.
  - Preserves NFKC Unicode password equivalence after upgrade (checks NFKC form first on bcrypt, falling back to raw bytes only when `nfkc != raw` so native Laravel passwords stay 100% compatible).
  - Never wastes a bcrypt call when `BETTERAUTH_MIGRATE_AUTO_UPGRADE_SCRYPT=false`.
- **Preserves `legacy_id` permanently**: `find_by_legacy_id` returns a slim `LegacyUserMapping { user_id, legacy_id, migrated_at }` with no credential columns exposed so external billing IDs (e.g. Polar `external_customer_id`) stay intact safely.
- **Account-takeover-resistant importer**:
  - Never attaches a Better Auth password hash onto a pre-existing unrelated Laravel account (`ImportedUserOutcome::AlreadyExists` with no prior mapping) unless explicitly opted in (`ImportOptions::link_existing_unmapped_verified_passwords(true)`) **and** `email_verified == true`.
  - Surfaces unrecognized, malformed, or conflicting credential hashes in `BetterAuthImportReport.invalid_credential_hashes` + warnings (and aborts when `skip_invalid == false`).
  - Supports lenient Better Auth exports (`banned: null`, `0`/`1` booleans, Unix epoch seconds/ms timestamps) and preserves API key `permissions`, `rate_limit_enabled`, `remaining`, and fail-closed `enabled`.
  - Raw secret-bearing export DTOs (`BetterAuthAccountRecord`, `BetterAuthApiKeyRecord`, `BetterAuthExportBundle`) are deserialize-only with redacted `Debug`.
- **Better Auth API key & mobile session compatibility**: Constant-time verifiers (`verify_better_auth_api_key`, `verify_better_auth_mobile_token`) and panic-free UTF-8 `parse_mobile_bearer`.
- `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust = { version = "0.1.6", features = ["database-postgres"] } # or database-sqlite / database-mysql
laravel-rust-betterauth-migrate = { git = "https://github.com/kitze/laravel-rust-betterauth-migrate" }
```

Register `BetterAuthMigrateServiceProvider` in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_betterauth_migrate::BetterAuthMigrateServiceProvider);
    })
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `BETTERAUTH_MIGRATE_ALLOWED_ROLES` | `user,admin` | Comma-separated role allowlist enforced during import. Must be non-empty. |
| `BETTERAUTH_MIGRATE_DEFAULT_ROLE` | `user` | Fallback role when missing or unlisted. Validated at boot to belong to `BETTERAUTH_MIGRATE_ALLOWED_ROLES`. |
| `BETTERAUTH_MIGRATE_ALLOWED_PLANS` | `free,pro` | Comma-separated plan allowlist enforced during import. Must be non-empty. |
| `BETTERAUTH_MIGRATE_DEFAULT_PLAN` | `free` | Fallback plan when missing or unlisted. Validated at boot to belong to `BETTERAUTH_MIGRATE_ALLOWED_PLANS`. |
| `BETTERAUTH_MIGRATE_AUTO_UPGRADE_SCRYPT` | `true` | Automatically replaces verified scrypt hashes with Laravel bcrypt on login. |
| `BETTERAUTH_MIGRATE_MAX_CONCURRENT_SCRYPT` | `4` | Max concurrent scrypt derivations (clamped `1..=64`); excess traffic returns `503 Overloaded` after timeout. |

## Usage

### Importing Users with Bound Placeholder Hashes

```rust
use laravel_rust_betterauth_migrate::{
    BetterAuthExportBundle, BetterAuthMigrateService, ImportOptions, ImportedUserOutcome,
    make_placeholder_bcrypt,
};

let report = migrate
    .import_users(&bundle.users, &bundle.accounts, &ImportOptions::default(), |user| async move {
        if let Some(existing_id) = find_user_id_by_email(&user.email).await? {
            return Ok(ImportedUserOutcome::already_exists(existing_id));
        }

        let placeholder = make_placeholder_bcrypt().await?;
        let new_id = insert_user(&user, &placeholder).await?;
        Ok(ImportedUserOutcome::created(new_id, placeholder.as_str()))
    })
    .await?;
```

### Dual-hash Login with Transparent Scrypt -> Bcrypt Upgrade

```rust
use laravel::container::Inject;
use laravel_rust_betterauth_migrate::BetterAuthMigrateService;

pub async fn authenticate(
    migrate: Inject<BetterAuthMigrateService>,
    user_id: &str,
    plain_password: &str,
    current_bcrypt: &str,
) -> laravel::Result<bool> {
    let result = migrate
        .verify_and_upgrade(user_id, plain_password, current_bcrypt, |new_bcrypt| async move {
            save_user_password(user_id, new_bcrypt).await
        })
        .await?;

    Ok(result.is_verified())
}
```

### Mandatory Password Reset & User Deletion Hooks

Always call `invalidate_legacy_hash` on **every** password reset, password change, and account recovery flow (preserves `legacy_id` for billing while revoking legacy scrypt):

```rust
migrate.invalidate_legacy_hash(&user_id).await?;
```

When deleting a local user, always delete their migration record so stale credentials and `legacy_id` mappings cannot outlive the user or bind to recycled IDs:

```rust
migrate.delete_legacy_record(&user_id).await?;
```

### API Key & Mobile Session Compatibility

```rust
use laravel_rust_betterauth_migrate::{
    hash_better_auth_api_key, verify_better_auth_api_key,
    hash_better_auth_mobile_token, verify_better_auth_mobile_token,
};

let api_hash = hash_better_auth_api_key("gif_live_secret");
assert!(verify_better_auth_api_key("gif_live_secret", &api_hash));
// Always enforce key ownership, `enabled`, `permissions`, `expires_at`, `remaining`, and rate limits.

let raw_mobile = format!("gms_{}", "a".repeat(43));
let mobile_hash = hash_better_auth_mobile_token(&raw_mobile);
assert!(verify_better_auth_mobile_token(&raw_mobile, &mobile_hash));
```

## License

MIT — see [LICENSE](LICENSE).
