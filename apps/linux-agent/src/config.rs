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
    /// Base64 Ed25519 public keys trusted to sign agent releases. Empty
    /// disables self-update. The server cannot change this list.
    pub release_keys: Vec<String>,
    /// The installed agent executable that self-update replaces.
    pub binary_path: PathBuf,
    /// Proxy to the Invoker Patch server, `http://proxy.example.com:3128`.
    pub proxy: Option<String>,
    /// Proxy for the package manager. The settings of dnf and apt win.
    pub package_proxy: Option<String>,
    /// Names, addresses and networks reached without either proxy.
    pub no_proxy: Vec<String>,
    /// Directories in which service checks may look into files. The server
    /// cannot change this list; empty turns such checks off.
    pub log_dirs: Vec<PathBuf>,
}

impl Default for AgentConfigFile {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/invoker-agent"),
            command_timeout_secs: 300,
            release_keys: Vec::new(),
            binary_path: PathBuf::from("/usr/local/bin/invoker-agent"),
            proxy: None,
            package_proxy: None,
            no_proxy: Vec::new(),
            log_dirs: vec![PathBuf::from("/var/log")],
        }
    }
}

impl AgentConfigFile {
    pub fn command_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.command_timeout_secs.clamp(10, 3600))
    }

    /// The proxy to the server; `None` leaves it to the environment.
    pub fn server_proxy(&self) -> anyhow::Result<Option<invoker_egress::Proxy>> {
        self.check("proxy", self.proxy.as_deref())
    }

    /// Environment of the package manager.
    pub fn package_env(&self) -> anyhow::Result<Vec<(&'static str, String)>> {
        let Some(url) = self.package_proxy.as_deref() else {
            return Ok(vec![]);
        };
        self.check("package_proxy", Some(url))?;
        Ok(vec![
            ("http_proxy", url.trim().to_owned()),
            ("https_proxy", url.trim().to_owned()),
            ("no_proxy", {
                // libcurl and apt know `.example.com`, not `*.example.com`.
                let list = self.no_proxy.iter().map(|d| match d.trim() {
                    "*" => "*",
                    d => d.strip_prefix('*').unwrap_or(d),
                });
                list.collect::<Vec<_>>().join(",")
            }),
        ])
    }

    /// Networks in `no_proxy`, which old versions of libcurl and apt ignore.
    pub fn networks_for_packages(&self) -> impl Iterator<Item = &str> {
        let list = self.package_proxy.as_ref().map(|_| self.no_proxy.iter());
        list.into_iter()
            .flatten()
            .map(String::as_str)
            .filter(|d| d.contains('/'))
    }

    fn check(&self, key: &str, url: Option<&str>) -> anyhow::Result<Option<invoker_egress::Proxy>> {
        url.map(|u| invoker_egress::Proxy::new(u, None, &self.no_proxy))
            .transpose()
            .map_err(|e| anyhow::anyhow!("{key} in agent.toml: {e}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies_come_from_the_local_file() {
        let cfg: AgentConfigFile = toml::from_str(
            r#"
            proxy = "http://proxy:3128"
            package_proxy = "http://u:hunter2@proxy:3128"
            no_proxy = ["localhost", "10.0.0.0/8", "*.lan"]
            "#,
        )
        .expect("config");
        let p = cfg.server_proxy().expect("valid").expect("set");
        assert_eq!(p.address().as_deref(), Some("proxy:3128"));
        assert_eq!(
            cfg.package_env().expect("env"),
            [
                ("http_proxy", "http://u:hunter2@proxy:3128".to_owned()),
                ("https_proxy", "http://u:hunter2@proxy:3128".to_owned()),
                ("no_proxy", "localhost,10.0.0.0/8,.lan".to_owned()),
            ]
        );
        assert_eq!(
            cfg.networks_for_packages().collect::<Vec<_>>(),
            ["10.0.0.0/8"]
        );
        let none = AgentConfigFile::default();
        assert!(none.server_proxy().expect("valid").is_none());
        assert!(none.package_env().expect("env").is_empty());
        let bad: AgentConfigFile =
            toml::from_str(r#"package_proxy = "u:hunter2@proxy""#).expect("config");
        let e = bad.package_env().expect_err("no scheme").to_string();
        assert!(e.contains("package_proxy") && !e.contains("hunter2"), "{e}");
    }
}
