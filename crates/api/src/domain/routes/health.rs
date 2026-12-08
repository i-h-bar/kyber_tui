use crate::domain::Application;
use crate::ports::services::cache::Cache;
use crate::ports::services::pw_store::PWStore;

impl<C, PW> Application<C, PW>
where
    C: Cache + Send + Sync,
    PW: PWStore + Send + Sync,
{
    #[expect(
        clippy::unused_self,
        reason = "placeholder until health checks cache and db"
    )]
    pub const fn health(&self) -> &'static str {
        "Ready"
    }
}
