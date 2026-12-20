//! Running local package-manager query tools.
//!
//! Only fixed program names with fixed arguments are executed. Nothing from
//! the network ever reaches a command line. The environment is cleared and
//! the locale forced to C so output is parseable.

use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::process::Command;

pub const SEARCH_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Absolute path of a system program, if installed.
pub fn which(program: &str) -> Option<std::path::PathBuf> {
    SEARCH_PATH
        .split(':')
        .map(|d| std::path::Path::new(d).join(program))
        .find(|p| p.is_file())
}

pub struct Output {
    pub status: i32,
    pub stdout: String,
}

pub async fn run(
    program: &'static str,
    args: &[&'static str],
    timeout: Duration,
) -> anyhow::Result<Output> {
    let path = which(program).with_context(|| format!("{program} not found"))?;
    let child = Command::new(&path)
        .args(args)
        .env_clear()
        .env("PATH", SEARCH_PATH)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let out = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(r) => r.with_context(|| format!("running {program}"))?,
        Err(_) => bail!("{program} timed out after {}s", timeout.as_secs()),
    };
    Ok(Output {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
    })
}
