//! One-time enrollment with an enrollment token.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use invoker_agent_protocol::{
    EnrollRequest, EnrollResponse, PROTOCOL_VERSION, PreviousIdentity, paths,
};

use crate::client::error_chain;
use crate::collect::system;
use crate::config::AgentConfigFile;
use crate::state::{Identity, State};

pub async fn enroll(
    cfg: &AgentConfigFile,
    server: &str,
    token: &str,
    ca_fingerprint: Option<&str>,
    api_ca_file: Option<&Path>,
    force: bool,
    new_identity: bool,
) -> anyhow::Result<()> {
    let _lock = State::lock(&cfg.state_dir)?;
    if State::exists(&cfg.state_dir) && !force {
        bail!(
            "this host is already enrolled (state in {}); pass --force to enroll again",
            cfg.state_dir.display()
        );
    }
    let base = check_server_url(server)?;
    let token = token.trim();
    if !token.starts_with("ipe_") {
        bail!("enrollment tokens start with ipe_");
    }
    let expected_fp = ca_fingerprint.map(normalize_fingerprint).transpose()?;

    let hostname = system::hostname();
    let machine_id = system::machine_id().context("reading /etc/machine-id")?;
    let (key_pem, csr_pem) = invoker_pki::generate_agent_key_and_csr(&hostname)?;

    let previous = if new_identity {
        None
    } else {
        previous_identity(&cfg.state_dir, token, &csr_pem)
    };

    let mut builder = reqwest::Client::builder()
        .tls_backend_rustls()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("invoker-agent/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = cfg.server_proxy()? {
        builder = builder.proxy(p.into_reqwest());
    }
    if let Some(path) = api_ca_file {
        let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
    }
    let http = builder.build()?;

    let req = EnrollRequest {
        protocol_version: PROTOCOL_VERSION,
        token: token.to_owned(),
        csr_pem,
        hostname: hostname.clone(),
        machine_id,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        instance: system::instance(),
        previous,
    };
    req.validate()?;
    let resp = http
        .post(format!("{base}{}", paths::ENROLL))
        .json(&req)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("contacting {base}: {}", error_chain(&e)))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "enrollment refused (HTTP {}): {}",
            status.as_u16(),
            body.chars().take(500).collect::<String>()
        );
    }
    let enrolled: EnrollResponse = resp.json().await.context("parsing enrollment response")?;

    let actual_fp = invoker_pki::pem_fingerprint(&enrolled.ca_certificate_pem)?;
    match expected_fp {
        Some(fp) if fp != actual_fp => {
            bail!(
                "agent CA fingerprint mismatch: expected {fp}, server sent {actual_fp}. Not saving anything."
            )
        }
        Some(_) => {}
        None => tracing::warn!(
            fingerprint = %actual_fp,
            "no --ca-fingerprint given; trusting the agent CA delivered over the verified HTTPS API"
        ),
    }
    check_agent_endpoint(&enrolled.agent_endpoint)?;
    let not_after = invoker_pki::not_after(&enrolled.certificate_pem)
        .context("server sent an invalid certificate")?;

    let state = State {
        dir: cfg.state_dir.clone(),
        identity: Identity {
            agent_id: enrolled.agent_id,
            agent_endpoint: enrolled.agent_endpoint,
            server_url: base,
            config: enrolled.config.sanitized(),
        },
        key_pem,
        cert_pem: enrolled.certificate_pem,
        ca_pem: enrolled.ca_certificate_pem,
    };
    state.save()?;
    // A report that was waiting may come from the machine this one was cloned from.
    if let Err(e) = crate::state::spool::clear(&state.spool_path()) {
        tracing::warn!(error = %e, "could not remove the waiting report");
    }
    println!("Enrolled {hostname} as agent {}", state.identity.agent_id);
    match enrolled.continued {
        Some(true) => println!("This host was enrolled before and keeps its history."),
        Some(false) => println!("This is a new host on the server."),
        None => {}
    }
    println!("Agent endpoint: {}", state.identity.agent_endpoint);
    println!("Certificate valid until {not_after}");
    println!("Start the service with: systemctl enable --now invoker-agent");
    Ok(())
}

/// Shows the server which host this machine was, so that it keeps its history.
/// The server decides: a clone has the same files. `None` when there are none
/// or they cannot be used.
fn previous_identity(dir: &Path, token: &str, csr_pem: &str) -> Option<PreviousIdentity> {
    if !State::exists(dir) {
        return None;
    }
    let proof = State::load(dir).and_then(|st| {
        let binding = invoker_agent_protocol::identity::proof_binding(token, csr_pem);
        Ok(PreviousIdentity {
            agent_id: st.identity.agent_id,
            proof_pem: invoker_pki::prove_key(&st.key_pem, &binding)?,
            certificate_pem: st.cert_pem,
        })
    });
    proof
        .inspect_err(|e| {
            tracing::warn!(error = %format!("{e:#}"), "the earlier identity cannot be used; enrolling as a new host");
        })
        .ok()
}

/// The public API must be HTTPS. Plain HTTP is allowed only to loopback,
/// for development against a local server.
pub fn check_server_url(server: &str) -> anyhow::Result<String> {
    let url = reqwest::Url::parse(server.trim())
        .context("server must be a URL like https://patch.example.com")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("server URL must not contain credentials");
    }
    let loopback = matches!(url.host(), Some(url::Host::Domain("localhost")))
        || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    match url.scheme() {
        "https" => {}
        "http" if loopback => {
            tracing::warn!("using plain HTTP to a loopback server (development only)")
        }
        _ => bail!("server must use https://"),
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("server URL must not have a query or fragment");
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn check_agent_endpoint(endpoint: &str) -> anyhow::Result<()> {
    let url = reqwest::Url::parse(endpoint).context("server sent an invalid agent endpoint")?;
    if url.scheme() != "https" {
        bail!("server sent a non-HTTPS agent endpoint");
    }
    Ok(())
}

/// Accept `AB:CD:..`, `abcd..` or `sha256:abcd..`.
fn normalize_fingerprint(fp: &str) -> anyhow::Result<String> {
    let fp = fp.trim();
    let fp = fp
        .strip_prefix("sha256:")
        .or_else(|| fp.strip_prefix("SHA256:"))
        .unwrap_or(fp);
    let hex: String = fp
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("--ca-fingerprint must be a SHA-256 hex fingerprint");
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_url_rules() {
        assert_eq!(
            check_server_url("https://patch.example.com/").expect("ok"),
            "https://patch.example.com"
        );
        assert!(check_server_url("http://127.0.0.1:8080").is_ok());
        assert!(check_server_url("http://localhost:8080").is_ok());
        assert!(check_server_url("http://patch.example.com").is_err());
        assert!(check_server_url("https://u:p@patch.example.com").is_err());
        assert!(check_server_url("ftp://patch.example.com").is_err());
        assert!(check_server_url("patch.example.com").is_err());
    }

    #[test]
    fn fingerprint_forms() {
        let hex = "ab".repeat(32);
        let colon = vec!["AB"; 32].join(":");
        assert_eq!(normalize_fingerprint(&hex).expect("hex"), hex);
        assert_eq!(normalize_fingerprint(&colon).expect("colon"), hex);
        assert_eq!(
            normalize_fingerprint(&format!("sha256:{hex}")).expect("prefixed"),
            hex
        );
        assert!(normalize_fingerprint("abcd").is_err());
    }
}
