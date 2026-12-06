//! sluice: an API gateway that authenticates tenants with JWTs, rate-limits
//! each tenant by plan, and forwards traffic to upstream services.

pub mod app;
pub mod auth;
pub mod config;
pub mod limiter;
pub mod proxy;

pub use app::{AppState, admin_router, router};
pub use config::Config;
