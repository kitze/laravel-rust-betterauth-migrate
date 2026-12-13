use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::prelude::*;
use laravel_rust_betterauth_migrate::{
    BetterAuthAccountRecord, BetterAuthApiKeyRecord, BetterAuthExportBundle,
    BetterAuthMigrateConfig, BetterAuthMigrateError, BetterAuthMigrateService,
    BetterAuthMigrateServiceProvider, BetterAuthUserRecord, ImportOptions, ImportedUserOutcome,
    LegacyUserMapping, LoginVerification, PasswordMatch, TimestampUnit, hash_better_auth_api_key,
    hash_better_auth_mobile_token, hash_better_auth_scrypt, index_credential_hashes,
    make_placeholder_bcrypt, normalize_api_keys, normalize_password_nfkc,
    normalize_social_accounts, normalize_timestamp, normalize_user, parse_epoch_timestamp,
    parse_mobile_bearer, sanitize_avatar_url, sanitize_optional_text, verify_better_auth_api_key,
    verify_better_auth_mobile_token, verify_better_auth_scrypt,
    verify_better_auth_scrypt_with_semaphore, verify_password,
};
use tokio::sync::Semaphore;

// Golden vectors matching Better Auth's scrypt helper (`@noble/hashes/scrypt`: N=16384, r=16, p=1,
// dkLen=64, NFKC password) and `@better-auth/api-key` (`defaultKeyHasher`: base64url SHA-256).
const GOLDEN_SALT: &str = "0123456789abcdef0123456789abcdef";
const GOLDEN_ASCII_PASSWORD: &str = "correct horse battery staple";
const GOLDEN_ASCII_HASH: &str = "0123456789abcdef0123456789abcdef:e1034727d858e2fca8a705fe561781100520e78064f8d2bfa492937c58df02eb15d40233f809f179c7fb9863b8eb9dc5a8d2dc196c0b9733c05fa426f224856e";

const GOLDEN_NFKC_LIGATURE: &str = "ﬁancé\u{0301}";
const GOLDEN_NFKC_EQUIVALENT: &str = "fiancé\u{0301}";
const GOLDEN_NFKC_FULLWIDTH: &str = "ｆｉａｎｃｅ\u{0301}\u{0301}";
const GOLDEN_NFKC_HASH: &str = "0123456789abcdef0123456789abcdef:6281967190eca096901611706fe8bd4998fb91c8f5deea118dcf30785a92a1f98ad94dd609bb0526e44030745dc4104896ee1c68d19bbbb6e2faede47b9e549d";

const GOLDEN_API_KEY_RAW: &str = "gif_test_api_key_1234567890";
const GOLDEN_API_KEY_HASH: &str = "mGaNnQVLm_Ta2IoQBzAD0RfwIir86S-ul4j4OwA68Yg";

fn configure_app_with_upgrade(auto_upgrade: bool) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("BCRYPT_ROUNDS", "4"),
            ("BETTERAUTH_MIGRATE_ALLOWED_ROLES", "user,admin"),
            ("BETTERAUTH_MIGRATE_DEFAULT_ROLE", "user"),
            ("BETTERAUTH_MIGRATE_ALLOWED_PLANS", "free,pro"),
            ("BETTERAUTH_MIGRATE_DEFAULT_PLAN", "free"),
            (
                "BETTERAUTH_MIGRATE_AUTO_UPGRADE_SCRYPT",
                if auto_upgrade { "true" } else { "false" },
            ),
        ])
        .with_providers(|providers| {
            providers.add(BetterAuthMigrateServiceProvider);
        })
        .refresh_database()
}

fn create_app() -> Application {
    configure_app_with_upgrade(true).create()
}

fn create_app_no_upgrade() -> Application {
    configure_app_with_upgrade(false).create()
}

#[tokio::test]
async fn matches_real_better_auth_scrypt_golden_vectors_and_nfkc() {
    let computed_ascii = hash_better_auth_scrypt(GOLDEN_ASCII_PASSWORD, GOLDEN_SALT)
        .await
        .expect("scrypt hashing should succeed");
    assert_eq!(computed_ascii, GOLDEN_ASCII_HASH);
    assert!(
        verify_better_auth_scrypt(GOLDEN_ASCII_PASSWORD, GOLDEN_ASCII_HASH)
            .await
            .unwrap()
    );
    assert!(
        !verify_better_auth_scrypt("wrong horse battery staple", GOLDEN_ASCII_HASH)
            .await
            .unwrap()
    );

    // NFKC normalization matches Better Auth byte-for-byte.
    assert_eq!(
        normalize_password_nfkc(GOLDEN_NFKC_LIGATURE),
        normalize_password_nfkc(GOLDEN_NFKC_EQUIVALENT)
    );
    assert_eq!(
        normalize_password_nfkc(GOLDEN_NFKC_LIGATURE),
        normalize_password_nfkc(GOLDEN_NFKC_FULLWIDTH)
    );

    let computed_nfkc = hash_better_auth_scrypt(GOLDEN_NFKC_LIGATURE, GOLDEN_SALT)
        .await
        .expect("NFKC scrypt hashing should succeed");
    assert_eq!(computed_nfkc, GOLDEN_NFKC_HASH);
    assert!(
        verify_better_auth_scrypt(GOLDEN_NFKC_LIGATURE, GOLDEN_NFKC_HASH)
            .await
            .unwrap()
    );
    assert!(
        verify_better_auth_scrypt(GOLDEN_NFKC_EQUIVALENT, GOLDEN_NFKC_HASH)
            .await
            .unwrap()
    );

    // Malformed hashes fail safely.
    assert!(
        !verify_better_auth_scrypt(GOLDEN_ASCII_PASSWORD, "not-a-valid-hash")
            .await
            .unwrap()
    );
    assert!(
        !verify_better_auth_scrypt(GOLDEN_ASCII_PASSWORD, "salt:deadbeef")
            .await
            .unwrap()
    );
    assert!(
        !verify_better_auth_scrypt(GOLDEN_ASCII_PASSWORD, "salt:extra:colon")
            .await
            .unwrap()
    );

    // Passwords exceeding 1024 bytes are rejected before KDF execution.
    let oversized = "a".repeat(1025);
    let err = verify_better_auth_scrypt(&oversized, GOLDEN_ASCII_HASH)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        BetterAuthMigrateError::PasswordTooLong { max_bytes: 1024 }
    ));
}

#[tokio::test]
async fn h4_semaphore_gates_scrypt_and_rejects_overload() {
    let sem = Arc::new(Semaphore::new(1));
    let held_permit = Arc::clone(&sem).acquire_owned().await.unwrap();

    // While all permits are occupied, scrypt verification must time out with Overloaded.
    let err = verify_better_auth_scrypt_with_semaphore(
        GOLDEN_ASCII_PASSWORD,
        GOLDEN_ASCII_HASH,
        &sem,
        Duration::from_millis(25),
    )
    .await
    .expect_err("saturated semaphore must return Overloaded");
    assert!(matches!(err, BetterAuthMigrateError::Overloaded));

    // Releasing the permit allows verification to proceed cleanly.
    drop(held_permit);
    assert!(
        verify_better_auth_scrypt_with_semaphore(
            GOLDEN_ASCII_PASSWORD,
            GOLDEN_ASCII_HASH,
            &sem,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
    );
}

#[test]
fn h5_parse_mobile_bearer_never_panics_on_multibyte_utf8() {
    let raw_mobile = format!("gms_{}", "a".repeat(43));
    let mobile_hash = hash_better_auth_mobile_token(&raw_mobile);
    assert!(mobile_hash.starts_with("mobile:"));
    assert_eq!(mobile_hash.len(), "mobile:".len() + 43);
    assert!(verify_better_auth_mobile_token(&raw_mobile, &mobile_hash));
    assert!(!verify_better_auth_mobile_token("gms_wrong", &mobile_hash));

    assert_eq!(
        parse_mobile_bearer(&format!("bearer {raw_mobile}")),
        Some(raw_mobile.as_str())
    );
    assert_eq!(parse_mobile_bearer("Bearer gms_too_short"), None);
    assert_eq!(
        parse_mobile_bearer(&format!("Bearer other_{}", "a".repeat(43))),
        None
    );

    // Multibyte UTF-8 at bytes 5..8 previously panicked in `trimmed[..7]`.
    for hostile in [
        "Bearer\u{e9}x",
        "Beare\u{e9}x",
        "Bear\u{e9}\u{e9}x",
        "😀😀😀😀",
        "b\u{0301}earer gms_123",
        "\u{200b}Bearer gms_123",
        "Bearer \u{00a0}gms_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert_eq!(parse_mobile_bearer(hostile), None);
    }

    // API key golden check.
    let hashed = hash_better_auth_api_key(GOLDEN_API_KEY_RAW);
    assert_eq!(hashed, GOLDEN_API_KEY_HASH);
    assert!(verify_better_auth_api_key(
        GOLDEN_API_KEY_RAW,
        GOLDEN_API_KEY_HASH
    ));
    assert!(!verify_better_auth_api_key("wrong_key", GOLDEN_API_KEY_HASH));
    assert!(!verify_better_auth_api_key("", GOLDEN_API_KEY_HASH));
    assert!(!verify_better_auth_api_key(GOLDEN_API_KEY_RAW, "too-short"));
}

#[test]
fn validates_config_allowlists_sanitizes_utf8_and_avatar_urls() {
    // Config defaults must belong to their allowlists.
    let mut bad_role = BetterAuthMigrateConfig::default();
    bad_role.allowed_roles = "member,editor".into();
    bad_role.default_role = "admin".into();
    assert!(matches!(
        bad_role.validate(),
        Err(BetterAuthMigrateError::InvalidConfig(_))
    ));

    let mut bad_plan = BetterAuthMigrateConfig::default();
    bad_plan.allowed_plans = "starter,team".into();
    bad_plan.default_plan = "free".into();
    assert!(matches!(
        bad_plan.validate(),
        Err(BetterAuthMigrateError::InvalidConfig(_))
    ));

    // UTF-8 byte boundary truncation must never exceed `max_bytes` bytes.
    let emojis = "😀😀😀😀😀"; // 5 * 4 = 20 bytes
    let truncated = sanitize_optional_text(Some(emojis), 10).unwrap();
    assert!(truncated.len() <= 10);
    assert_eq!(truncated, "😀😀");

    // Avatar URL validation: allow http(s), drop javascript:/data:/over-length.
    assert_eq!(
        sanitize_avatar_url(Some("https://cdn.example.com/u/1.png")).as_deref(),
        Some("https://cdn.example.com/u/1.png")
    );
    assert_eq!(
        sanitize_avatar_url(Some("http://cdn.example.com/u/1.png")).as_deref(),
        Some("http://cdn.example.com/u/1.png")
    );
    assert!(sanitize_avatar_url(Some("javascript:alert(1)")).is_none());
    assert!(sanitize_avatar_url(Some("data:image/svg+xml,<svg/>")).is_none());
    let overlong_url = format!("https://cdn.example.com/{}", "a".repeat(2100));
    assert!(sanitize_avatar_url(Some(&overlong_url)).is_none());
}

#[tokio::test]
async fn invalid_config_fails_boot() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("BETTERAUTH_MIGRATE_ALLOWED_ROLES", "member,editor"),
            ("BETTERAUTH_MIGRATE_DEFAULT_ROLE", "superadmin"),
        ])
        .with_providers(|providers| {
            providers.add(BetterAuthMigrateServiceProvider);
        })
        .create();

    let err = app
        .boot()
        .await
        .expect_err("default_role outside allowed_roles must fail boot");
    assert!(
        err.to_string()
            .contains("Invalid Better Auth migration configuration"),
        "unexpected boot error: {err}"
    );
}

#[laravel::test(app = create_app)]
async fn c1_password_reset_invalidates_legacy_scrypt_and_prevents_overwrite(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    // 1. User imported with placeholder bcrypt + Better Auth scrypt hash bound to placeholder.
    let placeholder = make_placeholder_bcrypt().await?;
    let inserted = service
        .register_legacy_hash(
            "usr_reset",
            "ba_reset",
            Some(GOLDEN_ASCII_HASH),
            Some(placeholder.as_str()),
        )
        .await?;
    assert!(inserted);

    // 2. User resets their password BEFORE ever logging in with the old Better Auth password.
    // Even if the app forgot to call `invalidate_legacy_hash`, `users.password` is now a NEW hash!
    let reset_bcrypt = laravel::hash::make("brand-new-reset-password").await?;

    // 3. Attacker tries the OLD Better Auth password -> MUST BE STRICTLY REJECTED!
    let attacker_attempt = service
        .verify_and_upgrade(
            "usr_reset",
            GOLDEN_ASCII_PASSWORD,
            reset_bcrypt.as_str(),
            |_new_hash| async move {
                panic!("old Better Auth password MUST NEVER overwrite reset password!")
            },
        )
        .await?;
    assert_eq!(attacker_attempt, LoginVerification::Invalid);

    // 4. Legitimate user logs in with their NEW reset password -> succeeds AND clears lingering scrypt!
    let legit_login = service
        .verify_and_upgrade(
            "usr_reset",
            "brand-new-reset-password",
            reset_bcrypt.as_str(),
            |_new_hash| async move { Ok(()) },
        )
        .await?;
    assert_eq!(legit_login, LoginVerification::VerifiedBcrypt);

    let after_login = service.find_by_user_id("usr_reset").await?.unwrap();
    assert!(
        after_login.scrypt_hash.is_none(),
        "successful bcrypt login must clear lingering scrypt_hash"
    );
    assert!(after_login.placeholder_hash_sha256.is_none());
    assert!(after_login.migrated_at.is_some());

    // 5. Explicit `invalidate_legacy_hash` revokes pending scrypt while keeping `legacy_id` mapping.
    let placeholder2 = make_placeholder_bcrypt().await?;
    service
        .register_legacy_hash(
            "usr_inv",
            "ba_inv",
            Some(GOLDEN_ASCII_HASH),
            Some(placeholder2.as_str()),
        )
        .await?;
    assert!(service.invalidate_legacy_hash("usr_inv").await?);
    let mapping: LegacyUserMapping = service.find_by_legacy_id("ba_inv").await?.unwrap();
    assert_eq!(mapping.user_id, "usr_inv");
    assert_eq!(mapping.legacy_id, "ba_inv");
    assert!(mapping.migrated_at.is_some());

    let after_invalidate = service
        .verify_and_upgrade(
            "usr_inv",
            GOLDEN_ASCII_PASSWORD,
            placeholder2.as_str(),
            |_| async { panic!("invalidated legacy hash must not upgrade") },
        )
        .await?;
    assert_eq!(after_invalidate, LoginVerification::Invalid);

    // 6. `delete_legacy_record` removes the row cleanly on user deletion.
    assert!(service.delete_legacy_record("usr_inv").await?);
    assert!(service.find_by_user_id("usr_inv").await?.is_none());
    assert!(service.find_by_legacy_id("ba_inv").await?.is_none());

    Ok(())
}

#[laravel::test(app = create_app)]
async fn h3_nfkc_equivalent_passwords_continue_working_after_bcrypt_upgrade(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    let placeholder = make_placeholder_bcrypt().await?;
    service
        .register_legacy_hash(
            "usr_nfkc",
            "ba_nfkc",
            Some(GOLDEN_NFKC_HASH),
            Some(placeholder.as_str()),
        )
        .await?;

    let stored_bcrypt: Arc<Mutex<PasswordHash>> = Arc::new(Mutex::new(placeholder.clone()));
    let slot = Arc::clone(&stored_bcrypt);

    // First login with ligature form upgrades to bcrypt hashed from NFKC-normalized bytes.
    let upgraded = service
        .verify_and_upgrade(
            "usr_nfkc",
            GOLDEN_NFKC_LIGATURE,
            placeholder.as_str(),
            move |new_hash| async move {
                *slot.lock().unwrap() = new_hash;
                Ok(())
            },
        )
        .await?;
    assert_eq!(upgraded, LoginVerification::UpgradedFromScrypt);

    let new_hash = stored_bcrypt.lock().unwrap().as_str().to_owned();

    // After upgrade, ALL NFKC-equivalent spellings (NFD/NFC/full-width) MUST still work!
    for equivalent in [
        GOLDEN_NFKC_LIGATURE,
        GOLDEN_NFKC_EQUIVALENT,
        GOLDEN_NFKC_FULLWIDTH,
    ] {
        let res = service
            .verify_and_upgrade("usr_nfkc", equivalent, &new_hash, |_| async {
                panic!("no rehash expected")
            })
            .await?;
        assert_eq!(
            res,
            LoginVerification::VerifiedBcrypt,
            "NFKC-equivalent spelling '{equivalent}' must succeed after bcrypt upgrade"
        );
    }

    // Native Laravel user whose bcrypt hash was created directly from raw non-NFKC string still works!
    let native_raw_bcrypt = laravel::hash::make(GOLDEN_NFKC_LIGATURE).await?;
    let native_res = service
        .verify_and_upgrade(
            "usr_native_laravel",
            GOLDEN_NFKC_LIGATURE,
            native_raw_bcrypt.as_str(),
            |_| async { panic!("no rehash expected") },
        )
        .await?;
    assert_eq!(native_res, LoginVerification::VerifiedBcrypt);

    // Legacy 80-byte password still verifies against Better Auth scrypt without lockout.
    let legacy_80 = "p".repeat(80);
    let legacy_80_hash = hash_better_auth_scrypt(&legacy_80, GOLDEN_SALT).await?;
    let ph80 = make_placeholder_bcrypt().await?;
    service
        .register_legacy_hash("usr_80", "ba_80", Some(&legacy_80_hash), Some(ph80.as_str()))
        .await?;
    let res80 = service
        .verify_and_upgrade("usr_80", &legacy_80, ph80.as_str(), |_| async {
            panic!("80-byte password cannot be upgraded to bcrypt")
        })
        .await?;
    assert_eq!(res80, LoginVerification::VerifiedLegacyScrypt);

    // Standalone verify_password checks.
    let outcome = verify_password(GOLDEN_ASCII_PASSWORD, GOLDEN_ASCII_HASH).await?;
    assert!(matches!(outcome, PasswordMatch::MatchedNeedsRehash(_)));
    let long_73 = "x".repeat(73);
    let err = verify_password(&long_73, &new_hash).await.unwrap_err();
    assert!(matches!(
        err,
        BetterAuthMigrateError::PasswordTooLong { max_bytes: 72 }
    ));

    Ok(())
}

#[laravel::test(app = create_app_no_upgrade)]
async fn h4_auto_upgrade_disabled_skips_bcrypt_and_keeps_legacy_hash(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;
    let placeholder = make_placeholder_bcrypt().await?;
    service
        .register_legacy_hash(
            "usr_no_upg",
            "ba_no_upg",
            Some(GOLDEN_ASCII_HASH),
            Some(placeholder.as_str()),
        )
        .await?;

    let res = service
        .verify_and_upgrade(
            "usr_no_upg",
            GOLDEN_ASCII_PASSWORD,
            placeholder.as_str(),
            |_| async { panic!("persist_bcrypt must not run when auto_upgrade_scrypt=false") },
        )
        .await?;
    assert_eq!(res, LoginVerification::VerifiedLegacyScrypt);
    assert!(
        service
            .find_by_user_id("usr_no_upg")
            .await?
            .unwrap()
            .scrypt_hash
            .is_some()
    );

    Ok(())
}

#[laravel::test(app = create_app)]
async fn h1_pre_existing_laravel_user_never_receives_attackers_scrypt_hash(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    // Bundle contains:
    // 1. Unverified attacker claiming victim1@example.com with attacker's Better Auth password.
    // 2. Verified Better Auth user matching pre-existing victim2@example.com with a password.
    let bundle_json = serde_json::json!({
        "users": [
            {
                "id": "ba_attacker",
                "email": "victim1@example.com",
                "emailVerified": false,
                "banned": null
            },
            {
                "id": "ba_verified_collision",
                "email": "victim2@example.com",
                "emailVerified": 1,
                "banned": 0
            }
        ],
        "accounts": [
            {
                "userId": "ba_attacker",
                "accountId": "ba_attacker",
                "providerId": "credential",
                "password": GOLDEN_ASCII_HASH
            },
            {
                "userId": "ba_verified_collision",
                "accountId": "ba_verified_collision",
                "providerId": "credential",
                "password": GOLDEN_ASCII_HASH
            }
        ]
    });
    let bundle: BetterAuthExportBundle = serde_json::from_value(bundle_json)?;

    // Both emails already belong to pre-existing native Laravel accounts (NO migration mapping!).
    let report = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            |user| async move {
                let existing_id = match user.email.as_str() {
                    "victim1@example.com" => "laravel_victim_1",
                    "victim2@example.com" => "laravel_victim_2",
                    other => panic!("unexpected email {other}"),
                };
                Ok(ImportedUserOutcome::already_exists(existing_id))
            },
        )
        .await?;

    assert_eq!(report.users_imported, 0);
    assert_eq!(report.users_skipped_existing, 2);
    assert_eq!(report.legacy_hashes_stored, 0);
    assert_eq!(report.legacy_hashes_skipped, 2);

    // Victim 1 (unverified collision): NEITHER scrypt hash NOR legacy_id mapping created!
    assert!(service.find_by_user_id("laravel_victim_1").await?.is_none());
    assert!(service.find_by_legacy_id("ba_attacker").await?.is_none());

    // Victim 2 (verified collision, default opt-in=false): legacy_id mapped safely, scrypt_hash=None!
    let v2 = service.find_by_user_id("laravel_victim_2").await?.unwrap();
    assert_eq!(v2.legacy_id, "ba_verified_collision");
    assert!(v2.scrypt_hash.is_none());
    assert!(v2.migrated_at.is_some());

    // Re-running import MUST STILL keep scrypt_hash = None on Victim 2!
    let report2 = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            |user| async move {
                let existing_id = match user.email.as_str() {
                    "victim1@example.com" => "laravel_victim_1",
                    "victim2@example.com" => "laravel_victim_2",
                    _ => unreachable!(),
                };
                Ok(ImportedUserOutcome::already_exists(existing_id))
            },
        )
        .await?;
    assert_eq!(report2.legacy_hashes_stored, 0);
    assert!(
        service
            .find_by_user_id("laravel_victim_2")
            .await?
            .unwrap()
            .scrypt_hash
            .is_none()
    );

    Ok(())
}

#[laravel::test(app = create_app)]
async fn h2_reports_malformed_credentials_and_backfills_unmigrated_rows_only(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    let bad_bundle_json = serde_json::json!({
        "users": [
            { "id": "ba_custom_hash", "email": "custom@example.com", "emailVerified": true }
        ],
        "accounts": [
            {
                "userId": "ba_custom_hash",
                "accountId": "ba_custom_hash",
                "providerId": "credential",
                "password": "$argon2id$v=19$m=65536,t=3,p=4$notbetterauth"
            }
        ]
    });
    let bad_bundle: BetterAuthExportBundle = serde_json::from_value(bad_bundle_json)?;

    // Indexer explicitly tracks malformed credential hash.
    let idx = index_credential_hashes(&bad_bundle.accounts);
    assert!(idx.valid.is_empty());
    assert_eq!(idx.invalid_user_ids, vec!["ba_custom_hash"]);
    assert!(!idx.warnings.is_empty());

    // Strict mode (`skip_invalid = false`) MUST fail on malformed credential hash!
    let strict_err = service
        .import_users(
            &bad_bundle.users,
            &bad_bundle.accounts,
            &ImportOptions::default().skip_invalid(false),
            |_u| async move { panic!("must abort before upserting when strict") },
        )
        .await
        .expect_err("skip_invalid=false must reject malformed credential hashes");
    assert!(matches!(
        strict_err,
        BetterAuthMigrateError::InvalidScryptHash(_)
    ));

    // Lenient mode (`skip_invalid = true`) reports invalid_credential_hashes and creates user
    // without scrypt_hash (`migrated_at = NULL`).
    let placeholder = make_placeholder_bcrypt().await?;
    let ph_str = placeholder.as_str().to_owned();
    let lenient_report = service
        .import_users(
            &bad_bundle.users,
            &bad_bundle.accounts,
            &ImportOptions::default().skip_invalid(true),
            move |_u| {
                let ph = ph_str.clone();
                async move { Ok(ImportedUserOutcome::created("usr_custom", ph)) }
            },
        )
        .await?;
    assert_eq!(lenient_report.invalid_credential_hashes, 1);
    assert_eq!(lenient_report.legacy_hashes_stored, 0);
    assert!(!lenient_report.warnings.is_empty());

    let row_before = service.find_by_user_id("usr_custom").await?.unwrap();
    assert!(row_before.scrypt_hash.is_none());
    assert!(row_before.migrated_at.is_none());

    // Backfill repair succeeds when `scrypt_hash IS NULL AND migrated_at IS NULL`!
    let backfilled = service
        .register_legacy_hash(
            "usr_custom",
            "ba_custom_hash",
            Some(GOLDEN_ASCII_HASH),
            Some(placeholder.as_str()),
        )
        .await?;
    assert!(backfilled);
    assert!(
        service
            .find_by_user_id("usr_custom")
            .await?
            .unwrap()
            .scrypt_hash
            .is_some()
    );

    // After migration/invalidation (`migrated_at IS NOT NULL`), register_legacy_hash MUST NEVER
    // overwrite or restore a cleared hash!
    service.invalidate_legacy_hash("usr_custom").await?;
    let restored = service
        .register_legacy_hash(
            "usr_custom",
            "ba_custom_hash",
            Some(GOLDEN_ASCII_HASH),
            Some(placeholder.as_str()),
        )
        .await?;
    assert!(!restored);
    assert!(
        service
            .find_by_user_id("usr_custom")
            .await?
            .unwrap()
            .scrypt_hash
            .is_none()
    );

    Ok(())
}

#[laravel::test(app = create_app)]
async fn imports_lenient_exports_preserves_api_key_policy_and_redacts_secrets(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    // Mix camelCase Prisma JSON, snake_case SQL, banned: null, 0/1 booleans, integer epochs,
    // permissions, remaining, rateLimitEnabled, overflowing rate window, and missing `enabled`.
    let bundle_json = serde_json::json!({
        "users": [
            {
                "id": "ba_u1",
                "email": "  Alice@Example.com ",
                "emailVerified": 1,
                "name": "Alice",
                "image": "https://cdn.example.com/alice.png",
                "role": "ADMIN",
                "plan": "PRO",
                "banned": null,
                "createdAt": 1735689600,
                "updatedAt": 1735689600000_i64
            },
            {
                "id": "ba_u2",
                "email": "bob@example.com",
                "email_verified": 0,
                "name": "Bob",
                "image": "javascript:alert(1)",
                "role": "superroot_untrusted",
                "plan": "infinite_untrusted",
                "banned": 1
            },
            {
                "id": "ba_u3_bad",
                "email": "not-an-email"
            }
        ],
        "accounts": [
            {
                "userId": "ba_u1",
                "accountId": "ba_u1",
                "providerId": "credential",
                "password": GOLDEN_ASCII_HASH
            },
            {
                "user_id": "ba_u2",
                "account_id": "gh_222",
                "provider_id": "github",
                "access_token": "secret-gh-token"
            }
        ],
        "apiKeys": [
            {
                "id": "key_1",
                "userId": "ba_u1",
                "name": "Scoped CLI key",
                "prefix": "gif_",
                "start": "gif_test",
                "key": GOLDEN_API_KEY_HASH,
                "enabled": 1,
                "rateLimitEnabled": true,
                "rateLimitMax": 60,
                "rateLimitTimeWindow": 60000,
                "requestCount": 12,
                "remaining": 48,
                "expiresAt": 1900000000,
                "permissions": { "gifs": ["read", "write"] }
            },
            {
                "id": "key_2_omitted_enabled_overflow_window",
                "userId": "ba_u1",
                "name": "Restricted key",
                "key": GOLDEN_API_KEY_HASH,
                "rateLimitTimeWindow": 9_000_000_000_000_i64
            }
        ]
    });

    let bundle: BetterAuthExportBundle = serde_json::from_value(bundle_json)?;
    assert_eq!(bundle.users.len(), 3);
    assert!(!bundle.users[0].banned);
    assert!(bundle.users[0].email_verified);
    assert!(bundle.users[1].banned);
    assert!(!bundle.users[1].email_verified);

    // Epoch timestamps converted cleanly to ISO-8601 strings!
    let alice_norm = normalize_user(service.config(), &bundle.users[0], Some(GOLDEN_ASCII_HASH))?;
    assert_eq!(
        alice_norm.created_at.as_deref(),
        Some("2025-01-01T00:00:00Z")
    );
    assert_eq!(
        alice_norm.updated_at.as_deref(),
        Some("2025-01-01T00:00:00Z")
    );
    let bob_norm = normalize_user(service.config(), &bundle.users[1], None)?;
    assert!(
        bob_norm.avatar_url.is_none(),
        "javascript: avatar URL must be dropped"
    );

    // Ensure Debug redacts all secrets on raw export structs.
    assert!(!format!("{:?}", bundle.accounts[0]).contains(GOLDEN_ASCII_HASH));
    assert!(!format!("{:?}", bundle.accounts[1]).contains("secret-gh-token"));
    assert!(!format!("{:?}", bundle.api_keys[0]).contains(GOLDEN_API_KEY_HASH));

    // Dry run validates and counts accurately (1 user has a scrypt hash).
    let dry_report = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default().dry_run(true),
            |_u| async move { panic!("dry_run must not invoke upsert_user") },
        )
        .await?;
    assert_eq!(dry_report.users_imported, 2);
    assert_eq!(dry_report.users_invalid, 1);
    assert_eq!(dry_report.legacy_hashes_stored, 1);
    assert!(service.find_by_legacy_id("ba_u1").await?.is_none());

    // Real import #1: `legacy_hashes_stored` == 1 (matches dry run! Social-only Bob NOT counted!).
    type ImportedUsersMap = Arc<Mutex<HashMap<String, (String, String, String)>>>;
    let users_by_email: ImportedUsersMap = Arc::new(Mutex::new(HashMap::new()));
    let placeholder = make_placeholder_bcrypt().await?;

    let store_ref = Arc::clone(&users_by_email);
    let ph_for_cb = placeholder.as_str().to_owned();
    let report1 = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            move |user| {
                let store = Arc::clone(&store_ref);
                let ph = ph_for_cb.clone();
                async move {
                    assert!(!format!("{user:?}").contains(GOLDEN_ASCII_HASH));
                    let mut map = store.lock().unwrap();
                    if let Some((existing_id, _, _)) = map.get(&user.email) {
                        return Ok(ImportedUserOutcome::already_exists(existing_id.clone()));
                    }
                    let new_id = format!("laravel_{}", user.legacy_id);
                    map.insert(
                        user.email.clone(),
                        (new_id.clone(), user.role.clone(), user.plan.clone()),
                    );
                    if user.scrypt_hash.is_some() {
                        Ok(ImportedUserOutcome::created(new_id, ph))
                    } else {
                        Ok(ImportedUserOutcome::created_without_password(new_id))
                    }
                }
            },
        )
        .await?;

    assert_eq!(report1.users_imported, 2);
    assert_eq!(report1.users_skipped_existing, 0);
    assert_eq!(report1.users_invalid, 1);
    assert_eq!(report1.legacy_hashes_stored, 1);
    assert_eq!(report1.legacy_hashes_skipped, 0);

    // Re-run #2 is 100% idempotent.
    let store_ref2 = Arc::clone(&users_by_email);
    let report2 = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            move |user| {
                let store = Arc::clone(&store_ref2);
                async move {
                    let map = store.lock().unwrap();
                    let (existing_id, _, _) = &map[&user.email];
                    Ok(ImportedUserOutcome::already_exists(existing_id.clone()))
                }
            },
        )
        .await?;
    assert_eq!(report2.users_imported, 0);
    assert_eq!(report2.users_skipped_existing, 2);
    assert_eq!(report2.legacy_hashes_stored, 0);
    assert_eq!(report2.legacy_hashes_skipped, 1);

    // Social accounts normalizer.
    let (socials, social_warnings) = normalize_social_accounts(&bundle.accounts);
    assert!(social_warnings.is_empty());
    assert_eq!(socials.len(), 1);
    assert_eq!(socials[0].legacy_user_id, "ba_u2");
    assert_eq!(socials[0].provider, "github");
    assert_eq!(socials[0].provider_user_id, "gh_222");

    // API key normalizer preserves permissions, rate_limit_enabled, remaining, clamps window,
    // and fails closed (`enabled == false`) when `enabled` is omitted!
    let (api_keys, key_warnings) = normalize_api_keys(&bundle.api_keys);
    assert!(key_warnings.is_empty());
    assert_eq!(api_keys.len(), 2);

    assert_eq!(api_keys[0].id.as_deref(), Some("key_1"));
    assert!(api_keys[0].enabled);
    assert!(api_keys[0].rate_limit_enabled);
    assert_eq!(api_keys[0].rate_limit_max, Some(60));
    assert_eq!(api_keys[0].rate_limit_window_secs, Some(60));
    assert_eq!(api_keys[0].request_count, 12);
    assert_eq!(api_keys[0].remaining, Some(48));
    assert_eq!(
        api_keys[0].permissions,
        Some(serde_json::json!({ "gifs": ["read", "write"] }))
    );
    assert!(api_keys[0].expires_at.is_some());
    assert!(!format!("{:?}", api_keys[0]).contains(GOLDEN_API_KEY_HASH));

    assert!(
        !api_keys[1].enabled,
        "omitted `enabled` on API key must fail closed (`false`)"
    );
    assert!(api_keys[1].rate_limit_enabled);
    assert_eq!(
        api_keys[1].rate_limit_window_secs,
        Some(i32::MAX),
        "overflowing rate_limit_window_secs must clamp to i32::MAX instead of dropping to None"
    );

    // Sanity check standalone type aliases compile cleanly.
    let _: &[BetterAuthUserRecord] = &bundle.users;
    let _: &[BetterAuthAccountRecord] = &bundle.accounts;
    let _: &[BetterAuthApiKeyRecord] = &bundle.api_keys;

    Ok(())
}

#[laravel::test(app = create_app)]
async fn rejects_conflicting_mappings_and_propagates_persist_errors(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;
    let placeholder = make_placeholder_bcrypt().await?;

    assert!(
        service
            .register_legacy_hash(
                "usr_10",
                "ba_10",
                Some(GOLDEN_ASCII_HASH),
                Some(placeholder.as_str()),
            )
            .await?
    );
    // Exact duplicate is idempotent (`false`).
    assert!(
        !service
            .register_legacy_hash(
                "usr_10",
                "ba_10",
                Some(GOLDEN_ASCII_HASH),
                Some(placeholder.as_str()),
            )
            .await?
    );

    // Same user_id with a different legacy_id returns MappingConflict.
    let err1 = service
        .register_legacy_hash("usr_10", "ba_other", None, None)
        .await
        .unwrap_err();
    assert!(matches!(err1, BetterAuthMigrateError::MappingConflict(_)));

    // Same legacy_id with a different user_id returns MappingConflict.
    let err2 = service
        .register_legacy_hash("usr_other", "ba_10", None, None)
        .await
        .unwrap_err();
    assert!(matches!(err2, BetterAuthMigrateError::MappingConflict(_)));

    // Malformed scrypt hash is rejected.
    let err3 = service
        .register_legacy_hash("usr_11", "ba_11", Some("not-scrypt"), None)
        .await
        .unwrap_err();
    assert!(matches!(err3, BetterAuthMigrateError::InvalidScryptHash(_)));

    // `persist_bcrypt` returning Err propagates as `BetterAuthMigrateError::Persist` and keeps
    // `scrypt_hash` intact (not cleared on failed persist!).
    let persist_err = service
        .verify_and_upgrade(
            "usr_10",
            GOLDEN_ASCII_PASSWORD,
            placeholder.as_str(),
            |_| async { Err(laravel::Error::msg("simulated db outage")) },
        )
        .await
        .expect_err("persist failure must propagate");
    assert!(matches!(persist_err, BetterAuthMigrateError::Persist(_)));
    assert!(!persist_err.to_string().contains("simulated db outage"));
    assert!(
        service
            .find_by_user_id("usr_10")
            .await?
            .unwrap()
            .scrypt_hash
            .is_some(),
        "scrypt_hash must remain intact when persist_bcrypt fails"
    );

    Ok(())
}

#[laravel::test(app = create_app)]
async fn credential_index_redacts_debug_and_cas_blocks_concurrent_password_reset_overwrite(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    // 1. CredentialHashIndex Debug output must never leak scrypt password hashes.
    let accounts: Vec<BetterAuthAccountRecord> = serde_json::from_value(serde_json::json!([
        {
            "userId": "ba_dbg_1",
            "accountId": "ba_dbg_1",
            "providerId": "credential",
            "password": GOLDEN_ASCII_HASH
        }
    ]))?;
    let index = index_credential_hashes(&accounts);
    assert_eq!(index.valid.len(), 1);
    let dbg = format!("{index:?}");
    assert!(!dbg.contains(GOLDEN_ASCII_HASH));
    assert!(!dbg.contains(GOLDEN_SALT));
    assert!(dbg.contains("valid_count: 1"));

    // 2. Atomic CAS callback returning `Ok(false)` (password concurrently reset) rejects upgrade.
    let placeholder = make_placeholder_bcrypt().await?;
    service
        .register_legacy_hash(
            "usr_cas_race",
            "ba_cas_race",
            Some(GOLDEN_ASCII_HASH),
            Some(placeholder.as_str()),
        )
        .await?;

    let cas_outcome = service
        .verify_and_upgrade_cas(
            "usr_cas_race",
            GOLDEN_ASCII_PASSWORD,
            placeholder.as_str(),
            |_new_hash| async move { Ok(false) },
        )
        .await?;
    assert_eq!(cas_outcome, LoginVerification::Invalid);
    assert!(
        service
            .find_by_user_id("usr_cas_race")
            .await?
            .unwrap()
            .scrypt_hash
            .is_some(),
        "aborted CAS must not mark legacy row migrated"
    );

    // 3. Even if `invalidate_legacy_hash` races inside persist, upgrade must not report success.
    let service_for_cb = service.clone();
    let raced_outcome = service
        .verify_and_upgrade(
            "usr_cas_race",
            GOLDEN_ASCII_PASSWORD,
            placeholder.as_str(),
            move |_new_hash| async move {
                service_for_cb
                    .invalidate_legacy_hash("usr_cas_race")
                    .await
                    .map_err(laravel::Error::from)?;
                Ok(())
            },
        )
        .await?;
    assert_eq!(raced_outcome, LoginVerification::Invalid);

    Ok(())
}

#[laravel::test(app = create_app)]
async fn atomic_import_rolls_back_user_insert_when_mapping_registration_fails(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    // Create a real destination `app_users` table in the same SQLite database.
    db::query!(
        "CREATE TABLE app_users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE
        )"
    )
    .statement()
    .await?;

    // Seed an existing mapping on user_id = "usr_conflict" -> legacy_id = "ba_other"
    // so that registering ("usr_conflict", "ba_atomic") will fail with MappingConflict!
    service
        .register_legacy_hash("usr_conflict", "ba_other", None, None)
        .await?;

    let bundle = BetterAuthExportBundle::from_json_value_checked(serde_json::json!({
        "users": [
            { "id": "ba_atomic", "email": "atomic@example.com", "emailVerified": true }
        ],
        "accounts": [
            {
                "userId": "ba_atomic",
                "accountId": "ba_atomic",
                "providerId": "credential",
                "password": GOLDEN_ASCII_HASH
            }
        ]
    }))?;
    let placeholder = make_placeholder_bcrypt().await?;

    // Attempt 1: callback inserts a real row into `app_users`, then mapping registration fails
    // with MappingConflict. The per-user transaction MUST roll back the `app_users` insert!
    let ph1 = placeholder.as_str().to_owned();
    let err = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            move |user| {
                let ph = ph1.clone();
                async move {
                    let uid = "usr_conflict";
                    let email = user.email.as_str();
                    db::query!("INSERT INTO app_users (id, email) VALUES ({uid}, {email})")
                        .insert()
                        .await?;
                    Ok(ImportedUserOutcome::created(uid, ph))
                }
            },
        )
        .await
        .expect_err("conflicting mapping must fail and roll back user insert");
    assert!(matches!(err, BetterAuthMigrateError::MappingConflict(_)));

    // Neither the `app_users` row nor a `ba_atomic` mapping may exist after rollback!
    let count: i64 = db::query!("SELECT COUNT(*) FROM app_users WHERE email = 'atomic@example.com'")
        .scalar()
        .await?
        .unwrap_or(0);
    assert_eq!(count, 0, "user insert must be rolled back atomically");
    assert!(service.find_by_legacy_id("ba_atomic").await?.is_none());

    // Attempt 2: retry with a non-conflicting user ID succeeds cleanly with 1 user + 1 mapping.
    let ph2 = placeholder.as_str().to_owned();
    let report = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            move |user| {
                let ph = ph2.clone();
                async move {
                    let uid = "usr_atomic_ok";
                    let email = user.email.as_str();
                    db::query!("INSERT INTO app_users (id, email) VALUES ({uid}, {email})")
                        .insert()
                        .await?;
                    Ok(ImportedUserOutcome::created(uid, ph))
                }
            },
        )
        .await?;
    assert_eq!(report.users_imported, 1);
    assert_eq!(report.legacy_hashes_stored, 1);

    let final_count: i64 =
        db::query!("SELECT COUNT(*) FROM app_users WHERE email = 'atomic@example.com'")
            .scalar()
            .await?
            .unwrap_or(0);
    assert_eq!(final_count, 1);
    assert_eq!(
        service.find_by_legacy_id("ba_atomic").await?.unwrap().user_id,
        "usr_atomic_ok"
    );

    Ok(())
}

#[laravel::test(app = create_app)]
async fn strict_mode_validates_all_users_and_invalid_account_user_ids_before_first_write(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;

    // 1. User #1 valid, user #2 invalid email: strict mode fails with ZERO callback invocations.
    let bundle = BetterAuthExportBundle::from_json_value_checked(serde_json::json!({
        "users": [
            { "id": "ba_good", "email": "good@example.com", "emailVerified": true },
            { "id": "ba_bad", "email": "not-an-email", "emailVerified": true }
        ],
        "accounts": []
    }))?;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    let err = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default().skip_invalid(false),
            move |_user| {
                let calls_inner = Arc::clone(&calls_cb);
                async move {
                    calls_inner.fetch_add(1, Ordering::SeqCst);
                    Ok(ImportedUserOutcome::created_without_password("usr_should_not_run"))
                }
            },
        )
        .await
        .expect_err("strict mode must fail on second user before persisting first");
    assert!(matches!(err, BetterAuthMigrateError::InvalidInput(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Credential account with empty user_id fails strict mode before any callback runs,
    //    and is counted in lenient mode.
    let bad_acct_bundle = BetterAuthExportBundle::from_json_value_checked(serde_json::json!({
        "users": [
            { "id": "ba_ok", "email": "ok@example.com", "emailVerified": true }
        ],
        "accounts": [
            {
                "userId": "   ",
                "accountId": "acc_empty",
                "providerId": "credential",
                "password": GOLDEN_ASCII_HASH
            }
        ]
    }))?;
    let strict_acct_err = service
        .import_users(
            &bad_acct_bundle.users,
            &bad_acct_bundle.accounts,
            &ImportOptions::default().skip_invalid(false),
            |_u| async move { panic!("must fail before callback on empty account user_id") },
        )
        .await
        .expect_err("strict mode must reject empty credential user_id");
    assert!(matches!(
        strict_acct_err,
        BetterAuthMigrateError::InvalidScryptHash(_)
    ));

    let lenient_acct = service
        .import_users(
            &bad_acct_bundle.users,
            &bad_acct_bundle.accounts,
            &ImportOptions::default().skip_invalid(true),
            |_u| async move { Ok(ImportedUserOutcome::created_without_password("usr_ok")) },
        )
        .await?;
    assert_eq!(lenient_acct.invalid_credential_hashes, 1);
    assert_eq!(lenient_acct.invalid_credential_users, 0);

    // 3. Three malformed credential rows for one user distinguish 3 rows from 1 affected user.
    let multi_bad: Vec<BetterAuthAccountRecord> = serde_json::from_value(serde_json::json!([
        { "userId": "ba_dup", "accountId": "a1", "providerId": "credential", "password": "bad1" },
        { "userId": "ba_dup", "accountId": "a2", "providerId": "credential", "password": "bad2" },
        { "userId": "ba_dup", "accountId": "a3", "providerId": "credential", "password": "bad3" }
    ]))?;
    let idx = index_credential_hashes(&multi_bad);
    assert_eq!(idx.invalid_rows, 3);
    assert_eq!(idx.invalid_user_ids, vec!["ba_dup"]);

    Ok(())
}

#[test]
fn timestamp_unit_conversion_normalization_and_checked_bundle_parsing() {
    // Explicit TimestampUnit conversions including historical milliseconds (< 1e12),
    // contemporary seconds & milliseconds, negative epochs, and out-of-range integers.
    assert_eq!(
        parse_epoch_timestamp(86_400_000, TimestampUnit::Milliseconds).unwrap(),
        "1970-01-02T00:00:00Z"
    );
    assert_eq!(
        parse_epoch_timestamp(946_684_800_000, TimestampUnit::Milliseconds).unwrap(),
        "2000-01-01T00:00:00Z"
    );
    assert_eq!(
        parse_epoch_timestamp(1_735_689_600, TimestampUnit::Seconds).unwrap(),
        "2025-01-01T00:00:00Z"
    );
    assert_eq!(
        parse_epoch_timestamp(1_735_689_600_000, TimestampUnit::Milliseconds).unwrap(),
        "2025-01-01T00:00:00Z"
    );
    assert_eq!(
        parse_epoch_timestamp(-86_400, TimestampUnit::Seconds).unwrap(),
        "1969-12-31T00:00:00Z"
    );
    assert!(parse_epoch_timestamp(i64::MAX, TimestampUnit::Seconds).is_err());

    // Bundle parsing with explicit Milliseconds unit converts 86_400_000 properly.
    let ms_bundle = BetterAuthExportBundle::from_json_value_with_unit(
        serde_json::json!({
            "users": [
                {
                    "id": "ba_hist",
                    "email": "hist@example.com",
                    "createdAt": 86_400_000_i64,
                    "updatedAt": 946_684_800_000_i64
                }
            ]
        }),
        TimestampUnit::Milliseconds,
    )
    .unwrap();
    let cfg = BetterAuthMigrateConfig::default();
    let hist_norm = normalize_user(&cfg, &ms_bundle.users[0], None).unwrap();
    assert_eq!(hist_norm.created_at.as_deref(), Some("1970-01-02T00:00:00Z"));
    assert_eq!(hist_norm.updated_at.as_deref(), Some("2000-01-01T00:00:00Z"));

    // Timestamp string normalization: valid UTC, offset, fractional seconds vs invalid dates.
    assert_eq!(
        normalize_timestamp(Some("2025-01-01T00:00:00Z")).unwrap().as_deref(),
        Some("2025-01-01T00:00:00Z")
    );
    assert_eq!(
        normalize_timestamp(Some("2025-01-01T02:00:00+02:00"))
            .unwrap()
            .as_deref(),
        Some("2025-01-01T00:00:00Z")
    );
    assert_eq!(
        normalize_timestamp(Some("2025-01-01T00:00:00.123456Z"))
            .unwrap()
            .as_deref(),
        Some("2025-01-01T00:00:00.123456Z")
    );
    for bad_ts in [
        "2026-02-30T00:00:00Z",
        "not-a-timestamp",
        "999999999999999999999999",
    ] {
        assert!(
            normalize_timestamp(Some(bad_ts)).is_err(),
            "expected invalid timestamp {bad_ts:?} to fail normalization"
        );
    }

    // Overflowing integer in JSON export is rejected during normalization, not persisted as raw text.
    let overflow_bundle: BetterAuthExportBundle = serde_json::from_value(serde_json::json!({
        "users": [
            { "id": "ba_ovf", "email": "ovf@example.com", "createdAt": 18_446_744_073_709_551_615_u64 }
        ]
    }))
    .unwrap();
    assert!(normalize_user(&cfg, &overflow_bundle.users[0], None).is_err());

    // Checked bundle parsing accepts explicitly empty recognized collections + extra tables,
    // and rejects misshapen / unrecognized root structures.
    let empty_ok = BetterAuthExportBundle::from_json_str_checked(r#"{"users":[]}"#).unwrap();
    assert!(empty_ok.users.is_empty());
    let extra_ok =
        BetterAuthExportBundle::from_json_str_checked(r#"{"users":[],"sessions":[]}"#).unwrap();
    assert!(extra_ok.users.is_empty());

    for bad_shape in [
        r#"{}"#,
        r#"{"user":[{"id":"1","email":"a@b.com"}]}"#,
        r#"{"data":{"users":[]}}"#,
        r#"{"sessions":[]}"#,
        r#"[]"#,
    ] {
        assert!(
            BetterAuthExportBundle::from_json_str_checked(bad_shape).is_err(),
            "expected misshapen export {bad_shape} to fail checked parsing"
        );
    }
}

#[laravel::test(app = create_app)]
async fn destination_aware_dry_run_partial_failure_checkpoints_and_warning_truncation(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<BetterAuthMigrateService>().await;
    let placeholder = make_placeholder_bcrypt().await?;

    // 1. Destination-aware dry-run (`plan_import_users`) + `import_users(..., dry_run(true))`.
    let bundle = BetterAuthExportBundle::from_json_value_checked(serde_json::json!({
        "users": [
            { "id": "ba_d1", "email": "d1@example.com", "emailVerified": true },
            { "id": "ba_d2", "email": "d2@example.com", "emailVerified": true }
        ],
        "accounts": [
            {
                "userId": "ba_d1",
                "accountId": "ba_d1",
                "providerId": "credential",
                "password": GOLDEN_ASCII_HASH
            }
        ]
    }))?;

    let existing_users: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));

    let lookup_before = Arc::clone(&existing_users);
    let plan_before = service
        .plan_import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            move |u| {
                let map = Arc::clone(&lookup_before);
                let email = u.email.clone();
                async move { Ok(map.lock().unwrap().get(&email).cloned()) }
            },
        )
        .await?;
    assert_eq!(plan_before.users_imported, 0);
    assert_eq!(plan_before.legacy_hashes_stored, 0);
    assert_eq!(plan_before.users_validated, 2);
    assert_eq!(plan_before.legacy_hashes_eligible, 1);

    // Perform real import.
    let store = Arc::clone(&existing_users);
    let ph = placeholder.as_str().to_owned();
    let real = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            move |u| {
                let map = Arc::clone(&store);
                let ph_inner = ph.clone();
                async move {
                    let mut m = map.lock().unwrap();
                    if let Some(id) = m.get(&u.email) {
                        return Ok(ImportedUserOutcome::already_exists(id.clone()));
                    }
                    let id = format!("usr_{}", u.legacy_id);
                    m.insert(u.email.clone(), id.clone());
                    if u.scrypt_hash.is_some() {
                        Ok(ImportedUserOutcome::created(id, ph_inner))
                    } else {
                        Ok(ImportedUserOutcome::created_without_password(id))
                    }
                }
            },
        )
        .await?;
    assert_eq!(real.users_imported, plan_before.users_validated);
    assert_eq!(real.legacy_hashes_stored, plan_before.legacy_hashes_eligible);

    // Re-running dry-run after migration reports 0 new users and matches subsequent real import!
    let lookup_after = Arc::clone(&existing_users);
    let plan_after = service
        .plan_import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default(),
            move |u| {
                let map = Arc::clone(&lookup_after);
                let email = u.email.clone();
                async move { Ok(map.lock().unwrap().get(&email).cloned()) }
            },
        )
        .await?;
    assert_eq!(plan_after.users_imported, 0);
    assert_eq!(plan_after.users_validated, 0);
    assert_eq!(plan_after.users_skipped_existing, 2);
    assert_eq!(plan_after.legacy_hashes_eligible, 0);
    assert_eq!(plan_after.legacy_hashes_skipped, 1);

    let dry_after = service
        .import_users(
            &bundle.users,
            &bundle.accounts,
            &ImportOptions::default().dry_run(true),
            |_u| async move { panic!("dry_run must not invoke upsert") },
        )
        .await?;
    assert_eq!(dry_after.users_imported, 0);
    assert_eq!(dry_after.users_validated, 0);
    assert_eq!(dry_after.users_skipped_existing, 2);
    assert_eq!(dry_after.legacy_hashes_stored, 0);

    // 2. Partial-progress checkpoint on mid-batch failure (succeeds for 3, fails on 4th).
    let four_users = BetterAuthExportBundle::from_json_value_checked(serde_json::json!({
        "users": [
            { "id": "ba_p0", "email": "p0@example.com" },
            { "id": "ba_p1", "email": "p1@example.com" },
            { "id": "ba_p2", "email": "p2@example.com" },
            { "id": "ba_p3", "email": "p3@example.com" }
        ]
    }))?;
    let failure = service
        .import_users_checked(
            &four_users.users,
            &[],
            &ImportOptions::default(),
            |u| async move {
                if u.legacy_id == "ba_p3" {
                    return Err(laravel::Error::msg("disk full on 4th user"));
                }
                Ok(ImportedUserOutcome::created_without_password(format!(
                    "usr_{}",
                    u.legacy_id
                )))
            },
        )
        .await
        .expect_err("4th user must fail");
    assert_eq!(failure.failed_index, 3);
    assert_eq!(failure.failed_legacy_id.as_deref(), Some("ba_p3"));
    assert_eq!(failure.report.users_imported, 3);
    assert!(matches!(failure.error, BetterAuthMigrateError::Persist(_)));

    // 3. Warning truncation accounting across 750 invalid records.
    let mut bad_users_json = Vec::with_capacity(750);
    for i in 0..750 {
        bad_users_json.push(serde_json::json!({
            "id": format!("ba_inv_{i}"),
            "email": "invalid-email"
        }));
    }
    let bad_750 = BetterAuthExportBundle::from_json_value_checked(serde_json::json!({
        "users": bad_users_json
    }))?;
    let trunc_report = service
        .import_users(
            &bad_750.users,
            &[],
            &ImportOptions::default().skip_invalid(true),
            |_u| async move { panic!("all records invalid") },
        )
        .await?;
    assert_eq!(trunc_report.users_invalid, 750);
    assert_eq!(trunc_report.warnings.len(), 500);
    assert_eq!(trunc_report.warnings_suppressed, 250);
    assert!(trunc_report.warnings_truncated());

    Ok(())
}

#[test]
fn compiled_allowlists_match_config_normalization_identically() {
    let mut cfg = BetterAuthMigrateConfig::default();
    cfg.allowed_roles = " User , ADMIN , user , moderator ".into();
    cfg.default_role = " USER ".into();
    cfg.allowed_plans = " Free , PRO , pro , Enterprise ".into();
    cfg.default_plan = " FREE ".into();

    let compiled = cfg.compiled_allowlists();
    for raw_role in [
        None,
        Some(""),
        Some("   "),
        Some("ADMIN"),
        Some("  Moderator "),
        Some("superroot"),
    ] {
        assert_eq!(
            compiled.normalize_role(raw_role),
            cfg.normalize_role(raw_role)
        );
    }
    for raw_plan in [
        None,
        Some(""),
        Some("   "),
        Some("PRO"),
        Some(" enterprise "),
        Some("unlimited"),
    ] {
        assert_eq!(
            compiled.normalize_plan(raw_plan),
            cfg.normalize_plan(raw_plan)
        );
    }
}
