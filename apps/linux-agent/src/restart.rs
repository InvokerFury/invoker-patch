//! Restart services that still run code an update replaced.
//!
//! The server only names candidates. What is restarted is decided here: a
//! service must still use replaced files by the agent's own check, and must
//! not be one the running system depends on.

use std::time::Duration;

use invoker_agent_protocol::jobs::JobOutcome;
use invoker_agent_protocol::services::{RestartResult, ServiceName, ServiceRestart, protected};

use crate::collect::stale::{self, Outdated};
use crate::exec::{self, Arg};
use crate::patch::Outcome;

/// A service may take long to stop, for example a database.
pub const RESTART_TIMEOUT: Duration = Duration::from_secs(300);
/// A service with a wrong configuration often ends moments after its start.
pub const SETTLE: Duration = Duration::from_secs(5);

pub async fn run(services: &[ServiceName], timeout: Duration) -> Outcome {
    let outdated = match stale::check(timeout).await {
        Ok(o) => o,
        Err(e) => {
            return Outcome {
                outcome: Some(JobOutcome::Failed),
                error: Some(format!("nothing was restarted: {e:#}")),
                ..Default::default()
            };
        }
    };
    let mut restarts = Vec::with_capacity(services.len());
    let mut started = false;
    for s in services {
        let (result, detail) = match decide(s, &outdated) {
            Some((result, why)) => (result, Some(why.to_owned())),
            // Restarting the ones before took time.
            None if state(s).await.is_ok_and(|s| s == "inactive") => (
                RestartResult::NotNeeded,
                Some("it was stopped meanwhile".to_owned()),
            ),
            None => match restart(s).await {
                Ok(()) => {
                    started = true;
                    (RestartResult::Restarted, None)
                }
                Err(e) => (RestartResult::Failed, Some(format!("{e:#}"))),
            },
        };
        restarts.push(ServiceRestart {
            service: s.clone(),
            result,
            detail,
        });
    }
    if started {
        tokio::time::sleep(SETTLE).await;
        for r in &mut restarts {
            if r.result == RestartResult::Restarted
                && let Err(e) = running(&r.service).await
            {
                r.result = RestartResult::Failed;
                r.detail = Some(format!("{e:#}"));
            }
        }
    }
    for r in &mut restarts {
        r.detail = r
            .detail
            .take()
            .map(|d| d.chars().filter(|c| !c.is_control()).take(250).collect());
    }
    summary(restarts)
}

/// What to report without restarting, or `None` when it has to restart.
fn decide(s: &ServiceName, outdated: &Outdated) -> Option<(RestartResult, &'static str)> {
    if let Some(why) = protected(s.as_str()) {
        Some((RestartResult::Refused, why))
    } else if !outdated.contains_key(s.as_str()) {
        Some((
            RestartResult::NotNeeded,
            "it does not use replaced files, or it does not run",
        ))
    } else {
        None
    }
}

fn summary(restarts: Vec<ServiceRestart>) -> Outcome {
    let bad: Vec<&str> = restarts
        .iter()
        .filter(|r| matches!(r.result, RestartResult::Failed | RestartResult::Refused))
        .map(|r| r.service.as_str())
        .collect();
    Outcome {
        outcome: Some(if bad.is_empty() {
            JobOutcome::Succeeded
        } else {
            JobOutcome::Failed
        }),
        error: (!bad.is_empty()).then(|| format!("not restarted: {}", bad.join(", "))),
        restarts,
        ..Default::default()
    }
}

async fn restart(s: &ServiceName) -> anyhow::Result<()> {
    // try-restart: a service that was stopped meanwhile stays stopped.
    let args = [
        Arg::Lit("--no-ask-password"),
        Arg::Lit("try-restart"),
        Arg::Service(s.clone()),
    ];
    let out = exec::run_typed("systemctl", &args, &[], Some(RESTART_TIMEOUT)).await?;
    if out.status != 0 {
        anyhow::bail!(
            "systemctl exited with {}: {}",
            out.status,
            out.stderr.trim().replace('\n', " ")
        );
    }
    Ok(())
}

async fn state(s: &ServiceName) -> anyhow::Result<String> {
    let args = [Arg::Lit("is-active"), Arg::Service(s.clone())];
    let out = exec::run_typed("systemctl", &args, &[], Some(Duration::from_secs(30))).await?;
    Ok(out.stdout.trim().to_owned())
}

pub async fn running(s: &ServiceName) -> anyhow::Result<()> {
    match state(s).await?.as_str() {
        "active" | "reloading" => Ok(()),
        state => anyhow::bail!(
            "it was restarted but is now {state:?}; `journalctl -u` on the host shows why"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> ServiceName {
        ServiceName::try_from(s.to_owned()).expect("name")
    }

    /// The server cannot make the agent restart whatever it likes.
    #[test]
    fn only_outdated_unprotected_services_restart() {
        let files = std::collections::BTreeSet::from(["/usr/lib64/libssl.so.3".to_owned()]);
        let outdated: Outdated = ["nginx", "dbus", "docker"]
            .map(|s| (s.to_owned(), files.clone()))
            .into();
        assert_eq!(decide(&name("nginx"), &outdated), None);
        for (service, want) in [
            ("dbus", RestartResult::Refused),
            ("docker", RestartResult::Refused),
            ("invoker-agent", RestartResult::Refused),
            ("postgresql", RestartResult::NotNeeded),
        ] {
            let got = decide(&name(service), &outdated).map(|d| d.0);
            assert_eq!(got, Some(want), "{service}");
        }
    }

    #[test]
    fn one_failure_makes_the_job_fail() {
        let one = |s: &str, result| ServiceRestart {
            service: name(s),
            result,
            detail: None,
        };
        let ok = summary(vec![
            one("a", RestartResult::Restarted),
            one("b", RestartResult::NotNeeded),
        ]);
        assert_eq!((ok.outcome, ok.error), (Some(JobOutcome::Succeeded), None));
        let bad = summary(vec![
            one("a", RestartResult::Restarted),
            one("b", RestartResult::Failed),
        ]);
        assert_eq!(bad.outcome, Some(JobOutcome::Failed));
        assert_eq!(bad.error.as_deref(), Some("not restarted: b"));
        assert_eq!(bad.restarts.len(), 2);
    }
}
