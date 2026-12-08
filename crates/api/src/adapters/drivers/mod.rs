use crate::adapters::drivers::portal::axum::AxumPortal;
use crate::domain::Application;
use crate::domain::errors::startup::StartupError;
use crate::ports::drivers::portal::Portal;
use crate::ports::services::cache::Cache;
use crate::ports::services::pw_store::PWStore;

pub mod portal;

pub async fn create_portal<C, PW>(
    bind_addr: Option<&str>,
    application: Application<C, PW>,
) -> Result<impl Portal<C, PW>, StartupError>
where
    C: Cache + Send + Sync + 'static,
    PW: PWStore + Send + Sync + 'static,
{
    AxumPortal::new(bind_addr, application).await
}
