use std::collections::HashSet;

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

    /// Pre-parses role and plan allowlists once for repeated high-throughput user normalization.
    #[must_use]
    pub fn compiled_allowlists(&self) -> CompiledAllowlists {
        CompiledAllowlists::from_config(self)
    }

    /// Normalizes an imported role against the strict allowlist, falling back to `default_role`
    /// (constrained to the allowlist).
    pub fn normalize_role(&self, raw: Option<&str>) -> String {
        self.compiled_allowlists().normalize_role(raw)
    }

    /// Normalizes an imported plan against the strict allowlist, falling back to `default_plan`
    /// (constrained to the allowlist).
    pub fn normalize_plan(&self, raw: Option<&str>) -> String {
        self.compiled_allowlists().normalize_plan(raw)
    }
}

/// Precomputed, immutable role and plan allowlists built once from [`BetterAuthMigrateConfig`].
#[derive(Debug, Clone)]
pub struct CompiledAllowlists {
    allowed_roles: HashSet<String>,
    default_role: String,
    allowed_plans: HashSet<String>,
    default_plan: String,
}

impl CompiledAllowlists {
    #[must_use]
    pub fn from_config(config: &BetterAuthMigrateConfig) -> Self {
        let role_list = config.allowed_role_list();
        let default_role_candidate = config.default_role.trim().to_ascii_lowercase();
        let default_role = if !default_role_candidate.is_empty()
            && (role_list.is_empty() || role_list.iter().any(|r| r == &default_role_candidate))
        {
            default_role_candidate
        } else {
            role_list
                .first()
                .cloned()
                .unwrap_or_else(|| "user".to_owned())
        };
        let allowed_roles: HashSet<String> = role_list.into_iter().collect();

        let plan_list = config.allowed_plan_list();
        let default_plan_candidate = config.default_plan.trim().to_ascii_lowercase();
        let default_plan = if !default_plan_candidate.is_empty()
            && (plan_list.is_empty() || plan_list.iter().any(|p| p == &default_plan_candidate))
        {
            default_plan_candidate
        } else {
            plan_list
                .first()
                .cloned()
                .unwrap_or_else(|| "free".to_owned())
        };
        let allowed_plans: HashSet<String> = plan_list.into_iter().collect();

        Self {
            allowed_roles,
            default_role,
            allowed_plans,
            default_plan,
        }
    }

    #[must_use]
    pub fn normalize_role(&self, raw: Option<&str>) -> String {
        let Some(candidate) = raw
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            return self.default_role.clone();
        };
        if self.allowed_roles.contains(&candidate) {
            candidate
        } else {
            self.default_role.clone()
        }
    }

    #[must_use]
    pub fn normalize_plan(&self, raw: Option<&str>) -> String {
        let Some(candidate) = raw
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            return self.default_plan.clone();
        };
        if self.allowed_plans.contains(&candidate) {
            candidate
        } else {
            self.default_plan.clone()
        }
    }
}
