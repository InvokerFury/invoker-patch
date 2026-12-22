//! Running and failed systemd services, from `systemctl list-units`.

use std::collections::BTreeSet;
use std::time::Duration;

use invoker_agent_protocol::{MAX_SERVICES, Service, ServiceState};

use crate::exec;

const DESCRIPTION_CHARS: usize = 200;

/// `None` when the host does not run systemd or the query fails.
pub async fn services(timeout: Duration) -> Option<Vec<Service>> {
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        return None;
    }
    let args = [
        "list-units",
        "--type=service",
        "--state=running,failed",
        "--plain",
        "--full",
        "--no-legend",
        "--no-pager",
    ];
    match exec::run("systemctl", &args, timeout).await {
        Ok(out) if out.status == 0 => Some(parse(&out.stdout)),
        Ok(out) => {
            tracing::warn!(status = out.status, "systemctl list-units failed");
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "systemctl list-units failed");
            None
        }
    }
}

/// Names of the failed services in a report, to notice a change.
pub fn failed_names(list: &[Service]) -> BTreeSet<String> {
    list.iter()
        .filter(|s| s.state == ServiceState::Failed)
        .map(|s| s.name.clone())
        .collect()
}

/// Lines are `UNIT LOAD ACTIVE SUB DESCRIPTION`. Older systemd versions put a
/// marker in front of failed units even with `--plain`.
fn parse(out: &str) -> Vec<Service> {
    let mut list: Vec<Service> = out
        .lines()
        .filter_map(|line| {
            let mut words = line
                .trim_start_matches(['●', '×', '*', ' '])
                .split_whitespace();
            let name = words.next()?.strip_suffix(".service")?;
            let (_load, active, sub) = (words.next()?, words.next()?, words.next()?);
            let state = match (active, sub) {
                ("failed", _) => ServiceState::Failed,
                (_, "running") => ServiceState::Running,
                _ => return None,
            };
            // `systemd-run` uses the whole command line as the description,
            // which can hold credentials.
            let description = if name.starts_with("run-") {
                String::new()
            } else {
                words
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(DESCRIPTION_CHARS)
                    .collect()
            };
            Some(Service {
                name: name.to_owned(),
                description,
                state,
                outdated_files: None,
            })
        })
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list.dedup_by(|a, b| a.name == b.name);
    list.truncate(MAX_SERVICES);
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_running_and_failed_units() {
        let out = "\
sshd.service                loaded active running OpenSSH server daemon
● kdump.service             loaded failed failed  Crash recovery kernel arming
getty@tty1.service          loaded active running Getty on tty1
run-r12ab.service           loaded active running /usr/bin/tool --password=hunter2
auditd.service              loaded active exited  Not running any more
dbus.socket                 loaded active running D-Bus socket
";
        let list = parse(out);
        let short: Vec<_> = list
            .iter()
            .map(|s| (s.name.as_str(), s.state, s.description.as_str()))
            .collect();
        assert_eq!(
            short,
            [
                ("getty@tty1", ServiceState::Running, "Getty on tty1"),
                (
                    "kdump",
                    ServiceState::Failed,
                    "Crash recovery kernel arming"
                ),
                ("run-r12ab", ServiceState::Running, ""),
                ("sshd", ServiceState::Running, "OpenSSH server daemon"),
            ]
        );
        assert_eq!(failed_names(&list), BTreeSet::from(["kdump".to_owned()]));
        assert!(parse("").is_empty());
    }
}
