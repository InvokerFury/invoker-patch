//! Invoker Patch API server library: router, handlers and middleware.

pub mod agent_channel;
pub mod bootstrap;
pub mod error;
pub mod hashing;
pub mod live;
pub mod maintenance;
pub mod middleware;
pub mod oidc;
pub mod openapi;
pub mod principal;
pub mod rate_limit;
pub mod release_cli;
pub mod routes;
pub mod state;
pub mod syslog;

pub use routes::router;
pub use state::AppState;
