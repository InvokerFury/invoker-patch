use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::{Instance, PreviousIdentity, valid_machine_id};
use crate::{ValidationError, check_text, invalid};

/// Sent once over the public HTTPS API with a one-time enrollment token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub protocol_version: u32,
    /// One-time enrollment token issued by an administrator.
    pub token: String,
    /// PEM PKCS#10 CSR for the agent's key; the private key never leaves the host.
    pub csr_pem: String,
    pub hostname: String,
    /// `/etc/machine-id`. Cloned machines share it, so it says nothing about
    /// which host this is.
    pub machine_id: String,
    pub agent_version: String,
    /// The running system. Agents before 0.11 leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<Instance>,
    /// To continue the host that this machine was before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<PreviousIdentity>,
}

impl EnrollRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_text("token", &self.token, 128)?;
        check_text("hostname", &self.hostname, 253)?;
        check_text("agent_version", &self.agent_version, 64)?;
        if self.hostname.is_empty() {
            return Err(invalid("hostname", "empty"));
        }
        if !valid_machine_id(&self.machine_id) {
            return Err(invalid("machine_id", "must be 32 hex characters"));
        }
        if self.csr_pem.len() > 8192 || !self.csr_pem.contains("BEGIN CERTIFICATE REQUEST") {
            return Err(invalid("csr_pem", "not a PEM certificate request"));
        }
        if let Some(i) = &self.instance {
            i.validate()?;
        }
        if let Some(p) = &self.previous
            && (p.certificate_pem.len() > 8192 || p.proof_pem.len() > 8192)
        {
            return Err(invalid("previous", "too long"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: Uuid,
    /// Client certificate for mTLS, signed by the platform's agent CA.
    pub certificate_pem: String,
    /// Agent CA certificate. The agent trusts only this CA on the agent channel.
    pub ca_certificate_pem: String,
    /// Base URL of the mTLS agent listener, e.g. `https://patch.example.com:8443`.
    pub agent_endpoint: String,
    pub config: AgentConfig,
    /// The host keeps its history; otherwise it is a new one. Servers before
    /// 0.11 leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RenewRequest {
    pub csr_pem: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewResponse {
    pub certificate_pem: String,
}

/// Server-controlled agent settings, refreshed on every heartbeat.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentConfig {
    pub heartbeat_interval_secs: u32,
    pub inventory_interval_secs: u32,
    /// Seconds between two metric samples; 0 turns them off. Servers before
    /// 0.7 leave it out and do not take metrics.
    #[serde(default)]
    pub metrics_interval_secs: u32,
    /// Ed25519 public key (base64) that signs jobs for this agent.
    pub job_signing_key: Option<String>,
}

impl AgentConfig {
    /// Clamp intervals so a bad server value cannot make agents spin.
    pub fn sanitized(mut self) -> Self {
        self.heartbeat_interval_secs = self.heartbeat_interval_secs.clamp(15, 3600);
        self.inventory_interval_secs = self.inventory_interval_secs.clamp(300, 86_400);
        if self.metrics_interval_secs > 0 {
            self.metrics_interval_secs = self.metrics_interval_secs.clamp(15, 3600);
        }
        self
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: 60,
            inventory_interval_secs: 3600,
            metrics_interval_secs: 0,
            job_signing_key: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> EnrollRequest {
        EnrollRequest {
            protocol_version: 1,
            token: "ipe_abc".into(),
            csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----"
                .into(),
            hostname: "web01".into(),
            machine_id: "0123456789abcdef0123456789abcdef".into(),
            agent_version: "0.1.0".into(),
            instance: None,
            previous: None,
        }
    }

    #[test]
    fn valid_request_passes() {
        assert!(req().validate().is_ok());
    }

    #[test]
    fn rejects_bad_fields() {
        let mut r = req();
        r.machine_id = "../../etc".into();
        assert!(r.validate().is_err());
        let mut r = req();
        r.hostname = "web\n01".into();
        assert!(r.validate().is_err());
        let mut r = req();
        r.csr_pem = "garbage".into();
        assert!(r.validate().is_err());
    }

    #[test]
    fn config_is_clamped() {
        let c = AgentConfig {
            heartbeat_interval_secs: 0,
            inventory_interval_secs: 10,
            metrics_interval_secs: 1,
            job_signing_key: None,
        }
        .sanitized();
        assert_eq!(
            (
                c.heartbeat_interval_secs,
                c.inventory_interval_secs,
                c.metrics_interval_secs
            ),
            (15, 300, 15)
        );
        // An older server says nothing about metrics: they stay off.
        let old: AgentConfig = serde_json::from_str(
            r#"{"heartbeat_interval_secs":60,"inventory_interval_secs":3600,"job_signing_key":null}"#,
        )
        .expect("config of an older server");
        assert_eq!(old.sanitized().metrics_interval_secs, 0);
    }
}
