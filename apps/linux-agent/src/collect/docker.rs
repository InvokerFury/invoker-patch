//! Docker containers and images, read from the local Docker Engine API.
//!
//! Only three fixed GET requests are made. Nothing is ever started, stopped,
//! pulled or removed. Environment variables, commands and labels stay on
//! the host, except for the name of the Compose project.

use std::collections::BTreeSet;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use invoker_agent_protocol::docker::{
    Container, ContainerHealth, ContainerImage, ContainerState, DockerReport, MAX_CONTAINERS,
    MAX_IMAGES, MAX_PORTS, MAX_TAGS,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

const SOCKETS: &[&str] = &["/run/docker.sock", "/var/run/docker.sock"];
const MAX_ANSWER: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiVersion {
    version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiContainer {
    id: String,
    #[serde(default)]
    names: Option<Vec<String>>,
    #[serde(default)]
    image: String,
    #[serde(rename = "ImageID", default)]
    image_id: String,
    #[serde(default)]
    created: i64,
    #[serde(default)]
    ports: Option<Vec<ApiPort>>,
    #[serde(default)]
    labels: Option<Labels>,
    state: String,
    #[serde(default)]
    status: String,
}

/// The only label that is read; the others are not even kept in memory.
#[derive(Deserialize)]
struct Labels {
    #[serde(rename = "com.docker.compose.project", default)]
    project: Option<String>,
}

#[derive(Deserialize)]
struct ApiPort {
    #[serde(rename = "IP", default)]
    ip: Option<String>,
    #[serde(rename = "PrivatePort")]
    private: u16,
    #[serde(rename = "PublicPort", default)]
    public: Option<u16>,
    #[serde(rename = "Type", default)]
    protocol: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiImage {
    id: String,
    #[serde(default)]
    repo_tags: Option<Vec<String>>,
    #[serde(default)]
    created: i64,
    #[serde(default)]
    size: i64,
}

/// `None` when the host has no Docker.
pub async fn report(timeout: Duration) -> Option<DockerReport> {
    let socket = SOCKETS
        .iter()
        .map(Path::new)
        .find(|p| std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket()))?;
    let result = tokio::time::timeout(timeout, query(socket))
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer within {timeout:?}")));
    Some(result.unwrap_or_else(|e| {
        tracing::warn!(error = %format!("{e:#}"), "Docker query failed");
        DockerReport {
            error: Some(clean(&format!("{e:#}"), 500)),
            ..DockerReport::default()
        }
    }))
}

/// Containers with a problem in a report, to notice a change.
pub fn problems(r: &DockerReport) -> BTreeSet<String> {
    r.containers
        .iter()
        .filter(|c| c.has_problem())
        .map(|c| c.id.clone())
        .collect()
}

async fn query(socket: &Path) -> anyhow::Result<DockerReport> {
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .build()
        .context("Docker client")?;
    let version: ApiVersion = get(&client, "version").await?;
    let containers: Vec<ApiContainer> = get(
        &client,
        &format!("containers/json?all=true&limit={MAX_CONTAINERS}"),
    )
    .await?;
    let images: Vec<ApiImage> = get(&client, "images/json").await?;
    Ok(convert(version, containers, images))
}

async fn get<T: DeserializeOwned>(client: &reqwest::Client, path: &str) -> anyhow::Result<T> {
    let mut resp = client
        .get(format!("http://docker/{path}"))
        .send()
        .await
        .context("Docker does not answer")?;
    if !resp.status().is_success() {
        bail!("Docker answered {}", resp.status());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("reading Docker's answer")? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_ANSWER {
            bail!("Docker's answer is too large");
        }
    }
    serde_json::from_slice(&body).context("unexpected answer from Docker")
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn convert(v: ApiVersion, containers: Vec<ApiContainer>, images: Vec<ApiImage>) -> DockerReport {
    let mut containers: Vec<Container> = containers.into_iter().filter_map(container).collect();
    containers.truncate(MAX_CONTAINERS);
    let mut images: Vec<ContainerImage> = images
        .into_iter()
        .filter(|i| !i.id.is_empty())
        .map(|i| {
            let mut tags: Vec<String> = i
                .repo_tags
                .unwrap_or_default()
                .iter()
                .filter(|t| !t.starts_with("<none>"))
                .map(|t| clean(t, 500))
                .collect();
            tags.sort();
            tags.truncate(MAX_TAGS);
            ContainerImage {
                id: clean(&i.id, 100),
                tags,
                size_bytes: i.size.max(0),
                created_at: i.created,
            }
        })
        .collect();
    images.truncate(MAX_IMAGES);
    DockerReport {
        version: clean(&v.version, 60),
        error: None,
        containers,
        images,
    }
}

fn container(c: ApiContainer) -> Option<Container> {
    let state = match c.state.as_str() {
        "created" => ContainerState::Created,
        "running" => ContainerState::Running,
        "paused" => ContainerState::Paused,
        "restarting" => ContainerState::Restarting,
        "removing" => ContainerState::Removing,
        "exited" => ContainerState::Exited,
        "dead" => ContainerState::Dead,
        other => {
            tracing::warn!(state = other, "unknown container state");
            return None;
        }
    };
    // The list has no field for it before API 1.52, only the status text:
    // `Up 5 minutes (unhealthy)`.
    let health = if c.status.ends_with("(unhealthy)") {
        Some(ContainerHealth::Unhealthy)
    } else if c.status.ends_with("(healthy)") {
        Some(ContainerHealth::Healthy)
    } else if c.status.ends_with("(health: starting)") {
        Some(ContainerHealth::Starting)
    } else {
        None
    };
    let mut ports: Vec<String> = c
        .ports
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| {
            let host = p.ip.unwrap_or_default();
            let host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host
            };
            let text = format!("{host}:{}->{}/{}", p.public?, p.private, p.protocol);
            Some(clean(&text, 100))
        })
        .collect();
    ports.sort();
    ports.dedup();
    ports.truncate(MAX_PORTS);
    let id = clean(&c.id, 64);
    // A linked container also has names such as `/web/db`.
    let name = c
        .names
        .unwrap_or_default()
        .iter()
        .map(|n| n.trim_start_matches('/'))
        .find(|n| !n.is_empty() && !n.contains('/'))
        .map_or_else(|| id.chars().take(12).collect(), |n| clean(n, 200));
    (!id.is_empty()).then_some(Container {
        name,
        image: clean(&c.image, 500),
        image_id: clean(&c.image_id, 100),
        state,
        health,
        project: c
            .labels
            .and_then(|l| l.project)
            .map(|p| clean(&p, 200))
            .filter(|p| !p.is_empty()),
        ports,
        created_at: c.created,
        id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HTTP client wants a provider even for a socket.
    fn tls() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    const CONTAINERS: &str = r#"[
      {"Id":"aa11","Names":["/web/db","/shop-db-1"],"Image":"postgres:17-alpine","ImageID":"sha256:01",
       "Command":"postgres --password=hunter2","Created":1766600000,"State":"running",
       "Status":"Up 5 minutes (unhealthy)",
       "Labels":{"com.docker.compose.project":"shop","secret.token":"hunter2"},
       "Ports":[{"IP":"0.0.0.0","PrivatePort":5432,"PublicPort":5433,"Type":"tcp"},
                {"IP":"::","PrivatePort":5432,"PublicPort":5433,"Type":"tcp"},
                {"PrivatePort":9000,"Type":"tcp"}],
       "Mounts":[{"Source":"/srv/hunter2"}]},
      {"Id":"bb22","Names":null,"Image":"sha256:02","ImageID":"sha256:02","Created":1,"State":"exited",
       "Status":"Exited (1) 2 hours ago","Labels":null,"Ports":null},
      {"Id":"cc33","Names":["/loop"],"Image":"loop","ImageID":"sha256:02","Created":1,"State":"restarting",
       "Status":"Restarting (1) 3 seconds ago","Labels":{},"Ports":[]},
      {"Id":"dd44","Names":["/odd"],"State":"teleporting"}
    ]"#;
    const IMAGES: &str = r#"[
      {"Id":"sha256:01","RepoTags":["postgres:17-alpine"],"Created":1766000000,"Size":278000000,
       "Labels":{"secret":"hunter2"}},
      {"Id":"sha256:02","RepoTags":["<none>:<none>"],"Created":-62135596800,"Size":5}
    ]"#;

    #[test]
    fn keeps_the_state_and_leaves_secrets_on_the_host() {
        let r = convert(
            serde_json::from_str(r#"{"Version":"29.1.3","Os":"linux"}"#).expect("version"),
            serde_json::from_str(CONTAINERS).expect("containers"),
            serde_json::from_str(IMAGES).expect("images"),
        );
        r.validate().expect("valid");
        assert!(!format!("{r:?}").contains("hunter2"));
        assert_eq!(r.version, "29.1.3");
        let c = &r.containers[0];
        assert_eq!(
            (c.name.as_str(), c.project.as_deref(), c.health),
            ("shop-db-1", Some("shop"), Some(ContainerHealth::Unhealthy))
        );
        assert_eq!(
            c.ports,
            ["0.0.0.0:5433->5432/tcp", "[::]:5433->5432/tcp"],
            "ports that are not published are left out"
        );
        assert_eq!(
            (r.containers.len(), r.containers[1].name.as_str()),
            (3, "bb22")
        );
        assert_eq!(
            problems(&r),
            BTreeSet::from(["aa11".to_owned(), "cc33".to_owned()])
        );
        assert!(r.images[1].tags.is_empty());
    }

    /// Runs against the real engine when asked to.
    #[tokio::test]
    #[ignore = "needs Docker"]
    async fn reads_a_real_engine() {
        tls();
        let r = report(Duration::from_secs(10)).await.expect("no Docker");
        r.validate().expect("valid");
        println!("{r:#?}");
        assert_eq!(r.error, None);
    }

    #[tokio::test]
    async fn an_engine_that_does_not_answer_is_an_error() {
        tls();
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("docker.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        drop(listener);
        assert!(query(&path).await.is_err());
    }
}
