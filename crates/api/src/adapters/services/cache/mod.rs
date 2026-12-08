use crate::adapters::services::cache::redis::RedisCache;
use crate::domain::errors::startup::StartupError;
use crate::ports::services::cache::Cache;

pub mod redis;

pub async fn create_cache() -> Result<impl Cache, StartupError> {
    RedisCache::create().await
}
