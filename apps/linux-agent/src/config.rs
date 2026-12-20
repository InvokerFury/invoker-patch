use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Local agent settings. Intervals are controlled by the server.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfigFile {
    /// Where keys, certificates and the offline spool live (mode 0700).
    pub state_dir: PathBuf,
    /// Upper bound for a single collector command.
    pub command_timeout_secs: u64,
}

impl Default for AgentConfigFile {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/invoker-agent"),
            command_timeout_secs: 300,
        }
    }
}

impl AgentConfigFile {
    pub fn command_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.command_timeout_secs.clamp(10, 3600))
    }

    /// Load the file if it exists; otherwise use defaults.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => Ok(toml::from_str(&s)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
}
