//! Agent ↔ server wire protocol.
//!
//! Design rules (ADR-0004):
//! - The agent only ever executes [`jobs::Operation`] variants. There is no
//!   variant that carries a command line or script.
//! - Every string the agent will hand to a package manager is a validated
//!   newtype ([`jobs::PackageName`], [`jobs::AdvisoryId`],
//!   [`services::ServiceName`] for systemd).
//! - Jobs are signed by the server (Ed25519) and bound to one agent and an
//!   expiry; agents refuse unsigned, expired or misaddressed jobs.
//! - Requests carry a timestamp and nonce ([`replay`]) on top of mTLS.
//! - Everything received from an agent is untrusted: call `validate()`.

pub mod benchmark;
pub mod docker;
pub mod enroll;
pub mod facts;
pub mod health;
pub mod identity;
pub mod jobs;
pub mod monitor;
pub mod release;
pub mod replay;
pub mod runbook;
pub mod services;
pub mod telemetry;

pub use enroll::*;
pub use facts::*;
pub use identity::{HostIdentity, Instance, PreviousIdentity};

/// Protocol version. Bumped on incompatible changes; the server rejects
/// agents speaking an unsupported major version.
pub const PROTOCOL_VERSION: u32 = 1;

/// HTTP header names used on the agent channel.
pub mod headers {
    pub const PROTOCOL: &str = "x-invoker-protocol";
    pub const TIMESTAMP: &str = "x-invoker-timestamp";
    pub const NONCE: &str = "x-invoker-nonce";
    /// An [`crate::Instance`]. Agents before 0.11 do not send it.
    pub const INSTANCE: &str = "x-invoker-instance";
}

/// Paths on the agent (mTLS) listener.
pub mod paths {
    pub const HEARTBEAT: &str = "/agent/v1/heartbeat";
    pub const INVENTORY: &str = "/agent/v1/inventory";
    /// POST a [`crate::telemetry::MetricsReport`]. Only when the server set
    /// [`crate::AgentConfig::metrics_interval_secs`].
    pub const METRICS: &str = "/agent/v1/metrics";
    pub const RENEW: &str = "/agent/v1/certificate/renew";
    /// POST, empty body: returns the next signed job or `null`.
    pub const JOBS_NEXT: &str = "/agent/v1/jobs/next";
    /// POST a [`crate::jobs::JobResult`].
    pub const JOB_RESULT: &str = "/agent/v1/jobs/result";
    /// GET the binary of a signed agent release (route pattern).
    pub const RELEASE_BINARY: &str = "/agent/v1/releases/{id}/binary";

    pub fn release_binary(id: uuid::Uuid) -> String {
        RELEASE_BINARY.replace("{id}", &id.to_string())
    }
    /// Enrollment happens on the public API (no client certificate yet).
    pub const ENROLL: &str = "/api/v1/agents/enroll";
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {field}: {reason}")]
pub struct ValidationError {
    pub field: &'static str,
    pub reason: String,
}

pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> ValidationError {
    ValidationError {
        field,
        reason: reason.into(),
    }
}

/// Reject strings that are too long or contain control characters.
pub(crate) fn check_text(field: &'static str, s: &str, max: usize) -> Result<(), ValidationError> {
    if s.len() > max {
        return Err(invalid(field, format!("longer than {max} bytes")));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(invalid(field, "contains control characters"));
    }
    Ok(())
}
