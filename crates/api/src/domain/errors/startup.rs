use std::env::VarError;
use thiserror::Error;

/// Failures while bringing the server up.
#[derive(Error, Debug)]
pub enum StartupError {
    #[error("environment variable {name} is not set or not valid unicode")]
    MissingEnv {
        name: &'static str,
        #[source]
        source: VarError,
    },

    #[error("redis error: {0}")]
    Redis(#[from] redis::RedisError),

    #[error("postgres error: {0}")]
    Postgres(#[from] sqlx::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Read a required environment variable.
pub fn required_env(name: &'static str) -> Result<String, StartupError> {
    std::env::var(name).map_err(|source| StartupError::MissingEnv { name, source })
}
