//! Docker containers and images of a host. Only what is listed here leaves
//! the host: no environment variables, commands or labels, because those
//! often hold credentials.

use serde::{Deserialize, Serialize};

use crate::{ValidationError, check_text, invalid};

pub const MAX_CONTAINERS: usize = 1_000;
pub const MAX_IMAGES: usize = 1_000;
pub const MAX_PORTS: usize = 50;
pub const MAX_TAGS: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Restarting,
    Removing,
    Exited,
    Dead,
}

impl ContainerState {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerState::Created => "created",
            ContainerState::Running => "running",
            ContainerState::Paused => "paused",
            ContainerState::Restarting => "restarting",
            ContainerState::Removing => "removing",
            ContainerState::Exited => "exited",
            ContainerState::Dead => "dead",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerHealth {
    Starting,
    Healthy,
    Unhealthy,
}

impl ContainerHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerHealth::Starting => "starting",
            ContainerHealth::Healthy => "healthy",
            ContainerHealth::Unhealthy => "unhealthy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    /// 64 hexadecimal digits.
    pub id: String,
    pub name: String,
    /// As given when it was created; an image id once the tag has moved.
    pub image: String,
    pub image_id: String,
    pub state: ContainerState,
    /// `None` when the image has no health check.
    pub health: Option<ContainerHealth>,
    /// Docker Compose project.
    pub project: Option<String>,
    /// Published ports, such as `0.0.0.0:8080->80/tcp`.
    pub ports: Vec<String>,
    /// Unix time.
    pub created_at: i64,
}

impl Container {
    /// Restarting in a loop, or failing its own health check.
    pub fn has_problem(&self) -> bool {
        self.state == ContainerState::Restarting
            || (self.state == ContainerState::Running
                && self.health == Some(ContainerHealth::Unhealthy))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerImage {
    pub id: String,
    pub tags: Vec<String>,
    pub size_bytes: i64,
    /// When the image was built (Unix time).
    pub created_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerReport {
    pub version: String,
    /// Set when Docker is there but did not answer; the lists are then empty
    /// and say nothing.
    pub error: Option<String>,
    pub containers: Vec<Container>,
    pub images: Vec<ContainerImage>,
}

impl DockerReport {
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_text("docker.version", &self.version, 64)?;
        if let Some(e) = &self.error {
            check_text("docker.error", e, 2048)?;
        }
        if self.containers.len() > MAX_CONTAINERS {
            return Err(invalid("docker.containers", "too many entries"));
        }
        if self.images.len() > MAX_IMAGES {
            return Err(invalid("docker.images", "too many entries"));
        }
        for c in &self.containers {
            if c.id.is_empty() || c.name.is_empty() {
                return Err(invalid("docker.containers", "empty id or name"));
            }
            check_text("docker.containers.id", &c.id, 64)?;
            check_text("docker.containers.name", &c.name, 256)?;
            check_text("docker.containers.image", &c.image, 512)?;
            check_text("docker.containers.image_id", &c.image_id, 128)?;
            if let Some(p) = &c.project {
                check_text("docker.containers.project", p, 256)?;
            }
            if c.ports.len() > MAX_PORTS {
                return Err(invalid("docker.containers.ports", "too many entries"));
            }
            for p in &c.ports {
                check_text("docker.containers.ports", p, 128)?;
            }
        }
        for i in &self.images {
            if i.id.is_empty() {
                return Err(invalid("docker.images", "empty id"));
            }
            check_text("docker.images.id", &i.id, 128)?;
            if i.size_bytes < 0 {
                return Err(invalid("docker.images.size_bytes", "negative"));
            }
            if i.tags.len() > MAX_TAGS {
                return Err(invalid("docker.images.tags", "too many entries"));
            }
            for t in &i.tags {
                check_text("docker.images.tags", t, 512)?;
            }
        }
        Ok(())
    }
}
