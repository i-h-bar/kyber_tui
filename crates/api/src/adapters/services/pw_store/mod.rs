use crate::adapters::services::pw_store::postgres::psql::Postgres;
use crate::domain::errors::startup::StartupError;
use crate::ports::services::pw_store::PWStore;

mod postgres;

pub async fn create_pw_store() -> Result<impl PWStore, StartupError> {
    Postgres::create().await
}
