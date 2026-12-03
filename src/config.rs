use laravel::config::Section;

use crate::error::BetterAuthMigrateError;

pub const DEFAULT_MAX_CONCURRENT_SCRYPT: usize = 4;
pub const MIN_CONCURRENT_SCRYPT: usize = 1;
pub const MAX_CONCURRENT_SCRYPT: usize = 64;

#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct BetterAuthMigrateConfig {
    /// Comma-separated allowlist of user roles permitted during import. Unlisted roles fall back
    /// to `default_role`.
    #[env("BETTERAUTH_MIGRATE_ALLOWED_ROLES", default = "user,admin")]
    pub allowed_roles: String,

    /// Default role assigned when an imported user's role is missing or not in `allowed_roles`.
    /// Must belong to `allowed_roles`.
    #[env("BETTERAUTH_MIGRATE_DEFAULT_ROLE", default = "user")]
    pub default_role: String,

    /// Comma-separated allowlist of billing plans permitted during import. Unlisted plans fall
    /// back to `default_plan`.
    #[env("BETTERAUTH_MIGRATE_ALLOWED_PLANS", default = "free,pro")]
    pub allowed_plans: String,

    /// Default plan assigned when an imported user's plan is missing or not in `allowed_plans`.
    /// Must belong to `allowed_plans`.
    #[env("BETTERAUTH_MIGRATE_DEFAULT_PLAN", default = "free")]
    pub default_plan: String,

    /// When `true` (default), transparently re-hashes matched Better Auth scrypt passwords to
    /// Laravel bcrypt on login and clears `legacy_password_hashes.scrypt_hash`.
    #[env("BETTERAUTH_MIGRATE_AUTO_UPGRADE_SCRYPT", default = true)]
    pub auto_upgrade_scrypt: bool,

    /// Maximum number of concurrent Better Auth scrypt derivations (~32 MiB working memory each).
    /// Clamped to `1..=64` (default `4`).
    #[env("BETTERAUTH_MIGRATE_MAX_CONCURRENT_SCRYPT", default = 4)]
    pub max_concurrent_scrypt: usize,
}

impl BetterAuthMigrateConfig {
    fn parse_csv(raw: &str) -> Vec<String> {
        let mut items = Vec::new();
        for part in raw
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            if !items.iter().any(|existing| existing == &part) {
                items.push(part);
            }
        }
        items
    }

    /// Validates that role/plan allowlists are non-empty and that `default_role` and
    /// `default_plan` belong to their respective allowlists.
    pub fn validate(&self) -> Result<(), BetterAuthMigrateError> {
        let roles = self.allowed_role_list();
        if roles.is_empty() {
            return Err(BetterAuthMigrateError::InvalidConfig(
                "BETTERAUTH_MIGRATE_ALLOWED_ROLES must contain at least one role.".into(),
            ));
        }
        let default_role = self.default_role.trim().to_ascii_lowercase();
        if default_role.is_empty() || !roles.iter().any(|r| r == &default_role) {
            return Err(BetterAuthMigrateError::InvalidConfig(format!(
                "BETTERAUTH_MIGRATE_DEFAULT_ROLE ('{default_role}') must be present in BETTERAUTH_MIGRATE_ALLOWED_ROLES."
            )));
        }

        let plans = self.allowed_plan_list();
        if plans.is_empty() {
            return Err(BetterAuthMigrateError::InvalidConfig(
                "BETTERAUTH_MIGRATE_ALLOWED_PLANS must contain at least one plan.".into(),
            ));
        }
        let default_plan = self.default_plan.trim().to_ascii_lowercase();
        if default_plan.is_empty() || !plans.iter().any(|p| p == &default_plan) {
            return Err(BetterAuthMigrateError::InvalidConfig(format!(
                "BETTERAUTH_MIGRATE_DEFAULT_PLAN ('{default_plan}') must be present in BETTERAUTH_MIGRATE_ALLOWED_PLANS."
            )));
        }

        Ok(())
    }

    pub fn effective_max_concurrent_scrypt(&self) -> usize {
        self.max_concurrent_scrypt
            .clamp(MIN_CONCURRENT_SCRYPT, MAX_CONCURRENT_SCRYPT)
    }

    pub fn allowed_role_list(&self) -> Vec<String> {
        Self::parse_csv(&self.allowed_roles)
    }

    pub fn allowed_plan_list(&self) -> Vec<String> {
        Self::parse_csv(&self.allowed_plans)
    }

    /// Normalizes an imported role against the strict allowlist, falling back to `default_role`
    /// (constrained to the allowlist).
    pub fn normalize_role(&self, raw: Option<&str>) -> String {
        let allowed = self.allowed_role_list();
        let default_candidate = self.default_role.trim().to_ascii_lowercase();
        let fallback = if !default_candidate.is_empty()
            && (allowed.is_empty() || allowed.iter().any(|r| r == &default_candidate))
        {
            default_candidate
        } else {
            allowed
                .first()
                .cloned()
                .unwrap_or_else(|| "user".to_owned())
        };

        let Some(candidate) = raw
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            return fallback;
        };
        if allowed.iter().any(|r| r == &candidate) {
            candidate
        } else {
            fallback
        }
    }

    /// Normalizes an imported plan against the strict allowlist, falling back to `default_plan`
    /// (constrained to the allowlist).
    pub fn normalize_plan(&self, raw: Option<&str>) -> String {
        let allowed = self.allowed_plan_list();
        let default_candidate = self.default_plan.trim().to_ascii_lowercase();
        let fallback = if !default_candidate.is_empty()
            && (allowed.is_empty() || allowed.iter().any(|p| p == &default_candidate))
        {
            default_candidate
        } else {
            allowed
                .first()
                .cloned()
                .unwrap_or_else(|| "free".to_owned())
        };

        let Some(candidate) = raw
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            return fallback;
        };
        if allowed.iter().any(|p| p == &candidate) {
            candidate
        } else {
            fallback
        }
    }
}
