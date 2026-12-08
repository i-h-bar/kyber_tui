use crate::domain::errors::routes::DomainError;
use crate::domain::errors::startup::{StartupError, required_env};
use crate::domain::session::Session;
use crate::ports::services::cache::Cache;
use async_trait::async_trait;
use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands, Client, SetExpiry, SetOptions};
use uuid::Uuid;

pub struct RedisCache {
    connection: MultiplexedConnection,
}

impl RedisCache {}

#[async_trait]
impl Cache for RedisCache {
    async fn create() -> Result<Self, StartupError> {
        let url = required_env("REDIS_URL")?;
        let client = Client::open(url)?;
        let connection = client.get_multiplexed_async_connection().await?;
        Ok(Self { connection })
    }
    async fn save_session(&self, session: &Session) -> Result<(), DomainError> {
        let session_str = serde_json::to_string(&session).map_err(|error| {
            log::warn!("Session serialisation error: {error}");
            DomainError::Serialisation("Failed to serialise session".to_string())
        })?;
        self.get_connection()
            .set_options::<String, String, ()>(
                session.id.to_string(),
                session_str,
                SetOptions::default().with_expiration(SetExpiry::EX(60)),
            )
            .await
            .map_err(|error| {
                log::warn!("Session save error: {error}");
                DomainError::Session("Failed to save session".to_string())
            })?;

        Ok(())
    }

    async fn load_session(&self, session_id: &Uuid) -> Result<Session, DomainError> {
        Ok(serde_json::from_str(
            &self
                .get_connection()
                .get::<String, String>((*session_id).into())
                .await
                .map_err(|error| {
                    log::warn!("Session load error: {error}");
                    DomainError::Permission("Failed to load session".to_string())
                })?,
        )
        .map_err(|error| {
            log::warn!("Session load deserialisation error: {error}");
            DomainError::Deserialisation("Failed to deserialise session".to_string())
        })?)
    }
}

impl RedisCache {
    fn get_connection(&self) -> MultiplexedConnection {
        self.connection.clone()
    }
}
