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
    /// Exit status, or -1 when a signal ended the program.
    pub status: i32,
    pub signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// The exit status with the last line of the error output, for messages.
    pub fn failure(&self) -> String {
        match last_line(&self.stderr) {
            _ if self.signal == Some(9) => {
                "was killed; the memory limit of the agent or the host may be too low".into()
            }
            l if l.is_empty() => format!("exited with {}", self.status),
            l => format!("exited with {}: {l}", self.status),
        }
    }
}

static PACKAGE_ENV: std::sync::OnceLock<Vec<(&'static str, String)>> = std::sync::OnceLock::new();

/// Extra environment (the proxy) for package managers, set once at the start.
pub fn set_package_env(env: Vec<(&'static str, String)>) {
    let _ = PACKAGE_ENV.set(env);
}

fn package_env(program: &str) -> &'static [(&'static str, String)] {
    match program {
        "dnf" | "yum" | "apt-get" => PACKAGE_ENV.get().map_or(&[], Vec::as_slice),
        _ => &[],
    }
}

/// Last non-empty line of a command's output, shortened.
pub fn last_line(s: &str) -> String {
    s.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect()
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
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let out = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(r) => r.with_context(|| format!("running {program}"))?,
        Err(_) => bail!("{program} timed out after {}s", timeout.as_secs()),
    };
    Ok(Output {
        status: out.status.code().unwrap_or(-1),
        signal: std::os::unix::process::ExitStatusExt::signal(&out.status),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// One argument of a package-manager command. Only string literals and
/// values that passed type validation exist, so nothing received from the
/// network can become an option, a glob or a shell word (there is no shell).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    Lit(&'static str),
    /// Validated package name; never starts with `-`.
    Package(invoker_agent_protocol::jobs::PackageName),
    /// `--advisories=ID,ID`, from validated advisory ids.
    Advisories(Vec<invoker_agent_protocol::jobs::AdvisoryId>),
    /// A number, e.g. minutes for `shutdown -r +N`.
    PlusMinutes(u32),
    /// `invoker-agent-exec@<job id>.service`.
    ExecUnit(uuid::Uuid),
    /// How many lines, for `journalctl --lines`.
    Lines(invoker_agent_protocol::runbook::LogLines),
    /// `<name>.service`, from a validated service name.
    Service(invoker_agent_protocol::services::ServiceName),
    /// `<name>.socket`, likewise.
    Socket(invoker_agent_protocol::services::ServiceName),
}

impl Arg {
    fn render(&self) -> String {
        match self {
            Arg::Lit(s) => (*s).to_owned(),
            Arg::Package(p) => p.as_str().to_owned(),
            Arg::Advisories(ids) => format!(
                "--advisories={}",
                ids.iter().map(|i| i.as_str()).collect::<Vec<_>>().join(",")
            ),
            Arg::PlusMinutes(n) => format!("+{n}"),
            Arg::ExecUnit(id) => format!("invoker-agent-exec@{id}.service"),
            Arg::Lines(n) => format!("--lines={}", u16::from(*n)),
            Arg::Service(s) => format!("{}.service", s.as_str()),
            Arg::Socket(s) => format!("{}.socket", s.as_str()),
        }
    }
}

pub fn render(args: &[Arg]) -> Vec<String> {
    args.iter().map(Arg::render).collect()
}

pub struct FullOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run a package-manager command with typed arguments and fixed extra
/// environment. With `timeout: None` the command is never killed: stopping
/// rpm or dpkg in the middle of a transaction can leave the package database
/// inconsistent, so applies run to completion.
pub async fn run_typed(
    program: &'static str,
    args: &[Arg],
    env: &[(&'static str, &'static str)],
    timeout: Option<Duration>,
) -> anyhow::Result<FullOutput> {
    let path = which(program).with_context(|| format!("{program} not found"))?;
    let mut cmd = Command::new(&path);
    cmd.args(render(args))
        .env_clear()
        .env("PATH", SEARCH_PATH)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    for (k, v) in package_env(program) {
        cmd.env(k, v);
    }
    // Killed on timeout only when a timeout is given.
    cmd.kill_on_drop(timeout.is_some());
    let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
    let out = match timeout {
        Some(t) => match tokio::time::timeout(t, child.wait_with_output()).await {
            Ok(r) => r.with_context(|| format!("running {program}"))?,
            Err(_) => bail!("{program} timed out after {}s", t.as_secs()),
        },
        None => child
            .wait_with_output()
            .await
            .with_context(|| format!("running {program}"))?,
    };
    Ok(FullOutput {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use invoker_agent_protocol::jobs::{AdvisoryId, PackageName};

    #[test]
    fn typed_arguments_render_without_interpretation() {
        let args = [
            Arg::Lit("upgrade"),
            Arg::Package(PackageName::try_from("openssl-libs".to_owned()).expect("name")),
            Arg::Advisories(vec![
                AdvisoryId::try_from("RHSA-2024:1234".to_owned()).expect("id"),
                AdvisoryId::try_from("RLSA-2024:9".to_owned()).expect("id"),
            ]),
            Arg::PlusMinutes(2),
        ];
        assert_eq!(
            render(&args),
            [
                "upgrade",
                "openssl-libs",
                "--advisories=RHSA-2024:1234,RLSA-2024:9",
                "+2"
            ]
        );
    }

    #[test]
    fn a_killed_program_is_named_as_killed() {
        let out = |status, signal, stderr: &str| Output {
            status,
            signal,
            stdout: String::new(),
            stderr: stderr.into(),
        };
        assert!(out(-1, Some(9), "").failure().contains("memory limit"));
        assert_eq!(
            out(1, None, "no repos\n").failure(),
            "exited with 1: no repos"
        );
    }
}
