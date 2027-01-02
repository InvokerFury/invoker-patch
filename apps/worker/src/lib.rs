//! Background worker: scheduled CVE intelligence synchronisation.
//!
//! Each provider is claimed atomically in `cve_sources`, so several worker
//! replicas can run without double-processing. A run downloads the feed,
//! validates it, and applies it in one transaction; any failure leaves the
//! previously synchronised data in place and is recorded on the source.
//!
//! The worker also assesses hosts against the synchronised advisories
//! ([`assess`]), rolls out approved patch jobs ([`patching`]), records the
//! daily compliance history ([`compliance`]) and applies data retention to
//! historical tables.

pub mod ai;
pub mod alerting;
pub mod assess;
pub mod audit_forward;
pub mod benchmarks;
pub mod clock;
pub mod compliance;
pub mod exceptions;
pub mod external;
pub mod fleet_metrics;
pub mod forecast;
pub mod frameworks;
pub mod health;
pub mod hostwatch;
pub mod incidents;
pub mod integrations;
pub mod network;
pub mod notify;
pub mod patch_schedules;
pub mod patching;
pub mod proxy;
pub mod reports;
pub mod resources;
pub mod restarts;
pub mod retention;
pub mod runbooks;
pub mod sync;
pub mod updates;

pub use sync::{Feed, RunOutcome, Syncer};
pub mod watchdog;
