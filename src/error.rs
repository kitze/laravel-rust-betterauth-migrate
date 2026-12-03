use laravel::errors::Status;

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum BetterAuthMigrateError {
    #[error("Password exceeds maximum allowed length of {max_bytes} bytes.")]
    #[status(422)]
    PasswordTooLong { max_bytes: usize },

    #[error("Invalid Better Auth scrypt hash: {0}")]
    #[status(422)]
    InvalidScryptHash(String),

    #[error("Invalid migration input: {0}")]
    #[status(422)]
    InvalidInput(String),

    #[error("Legacy user mapping conflict: {0}")]
    #[status(409)]
    MappingConflict(String),

    #[error("Invalid Better Auth migration configuration.")]
    #[status(500)]
    InvalidConfig(String),

    #[error("Authentication service is temporarily busy; please retry.")]
    #[status(503)]
    Overloaded,

    #[error("Password hashing operation failed.")]
    #[status(500)]
    Hash(String),

    #[error("Credential persistence callback failed.")]
    #[status(500)]
    Persist(String),

    #[error("Cryptographic operation failed.")]
    #[status(500)]
    Crypto(String),

    #[error("Database operation failed.")]
    #[status(500)]
    Database(laravel::Error),
}

impl BetterAuthMigrateError {
    pub(crate) fn database(err: laravel::Error) -> Self {
        tracing::error!(error = %err, "Better Auth migration database operation failed");
        Self::Database(err)
    }

    pub(crate) fn hash(err: laravel::Error) -> Self {
        tracing::error!(error = %err, "Better Auth migration password hashing failed");
        Self::Hash(err.to_string())
    }

    pub(crate) fn persist(err: laravel::Error) -> Self {
        tracing::error!(error = %err, "Better Auth migration persistence callback failed");
        Self::Persist(err.to_string())
    }
}
