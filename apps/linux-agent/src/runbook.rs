//! Carries out the steps of a runbook. Every step maps to one program with
//! fixed arguments; the only values from the server are a checked service
//! name and a number of lines.

use std::time::Duration;

use invoker_agent_protocol::jobs::{JobOutcome, tail};
use invoker_agent_protocol::runbook::{Directory, MAX_STEP_OUTPUT, Program, Step, StepResult};
use invoker_agent_protocol::services::{ServiceName, refused_in_runbook, refused_to_turn_off};

use crate::collect::metrics;
use crate::exec::{self, Arg, FullOutput};
use crate::patch::Outcome;
use crate::restart::{RESTART_TIMEOUT, SETTLE, running};

const READ: Duration = Duration::from_secs(30);
/// Large directories on slow disks.
const MEASURE: Duration = Duration::from_secs(300);
const TOP: usize = 20;
/// Between two looks at the processes.
const SAMPLE: Duration = Duration::from_secs(2);

pub async fn run(steps: &[Step]) -> Outcome {
    let mut results: Vec<StepResult> = Vec::with_capacity(steps.len());
    for step in steps {
        let r = match carry_out(step).await {
            Ok(output) => StepResult {
                ok: true,
                output: kept(&output),
                detail: None,
            },
            Err(Failed { output, why }) => StepResult {
                ok: false,
                output: kept(&output),
                detail: Some(why.chars().filter(|c| !c.is_control()).take(250).collect()),
            },
        };
        let stop = !r.ok && step.stops_on_failure();
        results.push(r);
        if stop {
            break;
        }
    }
    summary(steps.len(), results)
}

/// The end of a long output, from the start of a line: half a line could hold
/// a secret without the word that marks it.
fn kept(output: &str) -> String {
    let end = tail(output, MAX_STEP_OUTPUT);
    // Only the note of a cut makes it longer than this.
    if end.len() <= MAX_STEP_OUTPUT {
        return end;
    }
    // The first line says that something is missing, the second is cut.
    let mut lines = end.splitn(3, '\n');
    let note = lines.next().unwrap_or_default();
    format!("{note}\n{}", lines.nth(1).unwrap_or_default())
}

/// A run is good when every step was carried out and worked.
fn summary(asked: usize, steps: Vec<StepResult>) -> Outcome {
    let failed = steps.iter().position(|s| !s.ok);
    let error = failed.map(|i| {
        let left = asked - steps.len();
        let why = steps[i].detail.as_deref().unwrap_or("no reason was given");
        match left {
            0 => format!("step {} failed: {why}", i + 1),
            n => format!("step {} failed, {n} left out: {why}", i + 1),
        }
    });
    Outcome {
        outcome: Some(match error {
            None => JobOutcome::Succeeded,
            Some(_) => JobOutcome::Failed,
        }),
        error,
        steps,
        ..Default::default()
    }
}

struct Failed {
    output: String,
    why: String,
}

impl From<anyhow::Error> for Failed {
    fn from(e: anyhow::Error) -> Self {
        why(format!("{e:#}"))
    }
}

fn why(why: impl Into<String>) -> Failed {
    Failed {
        output: String::new(),
        why: why.into(),
    }
}

async fn carry_out(step: &Step) -> Result<String, Failed> {
    match step {
        Step::ServiceStatus { service } => status(service).await,
        Step::ServiceLog { service, lines } => {
            let args = [
                Arg::Lit("--no-pager"),
                Arg::Lit("--quiet"),
                Arg::Lit("--output=short-iso"),
                Arg::Lines(*lines),
                Arg::Lit("--unit"),
                Arg::Service(service.clone()),
            ];
            let log = read("journalctl", &args, READ).await?;
            Ok(if log.trim().is_empty() {
                "The journal has no lines of this service.".into()
            } else {
                log
            })
        }
        Step::TopProcesses {} => {
            let top = metrics::busiest(SAMPLE, TOP).await;
            if top.is_empty() {
                return Err(why("the processes could not be read"));
            }
            Ok(top)
        }
        Step::DiskUsage { directory } => disk_usage(*directory).await,
        Step::TestConfig { program } => test_config(*program).await,
        Step::RestartService { service } => restart(service).await,
        Step::TurnOffService { service } => turn_off(service).await,
        Step::Check { check } => {
            let r = crate::health::wait(std::slice::from_ref(check)).await;
            match r.into_iter().next() {
                Some(r) if r.ok => Ok(format!("{check} works.")),
                r => {
                    let detail = r.and_then(|r| r.detail).unwrap_or_default();
                    Err(why(format!("{check} does not work: {detail}")))
                }
            }
        }
    }
}

async fn read(program: &'static str, args: &[Arg], timeout: Duration) -> Result<String, Failed> {
    let out = exec::run_typed(program, args, &[], Some(timeout)).await?;
    if out.status != 0 {
        return Err(failure(program, out));
    }
    Ok(out.stdout)
}

fn failure(program: &str, out: FullOutput) -> Failed {
    let why = format!(
        "{program} exited with {}: {}",
        out.status,
        exec::last_line(&out.stderr)
    );
    Failed {
        output: both(&out),
        why,
    }
}

fn both(out: &FullOutput) -> String {
    [out.stdout.trim_end(), out.stderr.trim_end()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

async fn status(service: &ServiceName) -> Result<String, Failed> {
    let args = [
        Arg::Lit("show"),
        Arg::Lit(
            "--property=Description,LoadState,UnitFileState,ActiveState,SubState,Result,ExecMainStatus,\
             NRestarts,ActiveEnterTimestamp,InactiveEnterTimestamp,MemoryCurrent,TasksCurrent",
        ),
        Arg::Service(service.clone()),
    ];
    let shown = read("systemctl", &args, READ).await?;
    if shown.lines().any(|l| l == "LoadState=not-found") {
        return Err(why(format!("there is no service {}", service.as_str())));
    }
    Ok(shown)
}

async fn disk_usage(directory: Directory) -> Result<String, Failed> {
    let args = [
        Arg::Lit("--one-file-system"),
        Arg::Lit("--block-size=1M"),
        Arg::Lit("--max-depth=3"),
        Arg::Lit(directory.as_str()),
    ];
    let out = exec::run_typed("du", &args, &[], Some(MEASURE)).await?;
    // Files that vanish while it counts make it exit with 1.
    let largest = largest(&out.stdout);
    if largest.is_empty() {
        return Err(failure("du", out));
    }
    Ok(largest)
}

/// The largest directories first, from lines of `MiB<tab>path`.
fn largest(du: &str) -> String {
    let mut all: Vec<(u64, &str)> = du
        .lines()
        .filter_map(|l| {
            let (size, path) = l.split_once('\t')?;
            Some((size.parse().ok()?, path))
        })
        .collect();
    all.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
    all.iter()
        .take(TOP)
        .map(|(size, path)| format!("{size:>9} MiB  {path}"))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn test_config(program: Program) -> Result<String, Failed> {
    const T: &[Arg] = &[Arg::Lit("-t")];
    // Debian names some programs differently.
    let (names, args): (&[&'static str], &[Arg]) = match program {
        Program::Nginx => (&["nginx"], T),
        Program::Apache => (&["httpd", "apache2ctl"], T),
        Program::Haproxy => (
            &["haproxy"],
            &[
                Arg::Lit("-c"),
                Arg::Lit("-f"),
                Arg::Lit("/etc/haproxy/haproxy.cfg"),
            ],
        ),
        Program::PhpFpm => (
            &[
                "php-fpm",
                "php-fpm8.5",
                "php-fpm8.4",
                "php-fpm8.3",
                "php-fpm8.2",
                "php-fpm8.1",
                "php-fpm8.0",
                "php-fpm7.4",
            ],
            T,
        ),
        Program::Sshd => (&["sshd"], T),
    };
    let mut installed = names.iter().copied().filter(|n| exec::which(n).is_some());
    let Some(first) = installed.next() else {
        return Err(why(format!("{} is not installed", names[0])));
    };
    // Several versions of PHP can be installed side by side. All are tested,
    // because the step does not know which one a service uses.
    let mut found = vec![format!("{first}: {}", test(first, args).await?)];
    if program == Program::PhpFpm {
        for name in installed {
            found.push(format!("{name}: {}", test(name, args).await?));
        }
    }
    Ok(found.join("\n"))
}

async fn test(name: &'static str, args: &[Arg]) -> Result<String, Failed> {
    let out = exec::run_typed(name, args, &[], Some(READ)).await?;
    if out.status != 0 {
        return Err(failure(name, out));
    }
    let said = both(&out);
    Ok(if said.is_empty() {
        "The configuration is valid.".into()
    } else {
        said
    })
}

/// One property of what `systemctl show` printed.
fn property<'a>(shown: &'a str, key: &str) -> &'a str {
    shown
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_default()
}

/// Why this is no installed service under its own name, or which of its names
/// `never` refuses.
fn refused_name(
    service: &str,
    shown: &str,
    never: fn(&str) -> Option<&'static str>,
) -> Option<String> {
    let of = |key: &str| property(shown, key);
    let plain = |s: &str| s.strip_suffix(".service").unwrap_or(s).to_owned();
    if of("LoadState") != "loaded" {
        return Some("it is not installed, or its unit file is wrong".into());
    }
    // The server judged the risk by this name, so it must be the real one.
    let id = plain(of("Id"));
    if id != service {
        return Some(format!("it is another name of {id}"));
    }
    let mut names = of("Names").split_whitespace().map(plain);
    names.find_map(|n| never(&n)).map(str::to_owned)
}

/// Why the service is not restarted, from its name and from what
/// `systemctl show` says about it.
fn refused(service: &str, shown: &str) -> Option<String> {
    let of = |key: &str| property(shown, key);
    if let Some(reason) = refused_name(service, shown, refused_in_runbook) {
        return Some(reason);
    }
    if of("Type") == "oneshot" || of("TriggeredBy").contains(".timer") {
        return Some("it is a task that ends by itself, not a running service".into());
    }
    if of("ActiveState") == "inactive" && !of("UnitFileState").starts_with("enabled") {
        return Some("it is stopped and not enabled, so somebody does not want it to run".into());
    }
    None
}

/// Why the service is not turned off. Only one that has failed is: turning
/// off never stops anything that runs.
fn refused_off(service: &str, shown: &str) -> Option<String> {
    let of = |key: &str| property(shown, key);
    if let Some(reason) = refused_name(service, shown, refused_to_turn_off) {
        return Some(reason);
    }
    if of("ActiveState") != "failed" {
        return Some("it has not failed".into());
    }
    if !of("TriggeredBy").is_empty() {
        return Some(format!("{} would start it again", of("TriggeredBy")));
    }
    if !matches!(of("UnitFileState"), "enabled" | "disabled") {
        return Some("it is not switched on by itself, something else starts it".into());
    }
    None
}

const SHOWN: Arg =
    Arg::Lit("--property=Id,Names,LoadState,Type,TriggeredBy,ActiveState,UnitFileState");

async fn turn_off(service: &ServiceName) -> Result<String, Failed> {
    let name = service.as_str();
    let no = |reason: &str| why(format!("{name} is not turned off: {reason}"));
    if let Some(reason) = refused_to_turn_off(name) {
        return Err(no(reason));
    }
    let show = [Arg::Lit("show"), SHOWN, Arg::Service(service.clone())];
    let shown = read("systemctl", &show, READ).await?;
    if let Some(reason) = refused_off(name, &shown) {
        return Err(no(&reason));
    }
    // Without --now: if it recovered meanwhile, it keeps running.
    let disable = [
        Arg::Lit("--no-ask-password"),
        Arg::Lit("disable"),
        Arg::Service(service.clone()),
    ];
    let out = exec::run_typed("systemctl", &disable, &[], Some(READ)).await?;
    if out.status != 0 {
        return Err(failure("systemctl", out));
    }
    let reset = [Arg::Lit("reset-failed"), Arg::Service(service.clone())];
    read("systemctl", &reset, READ).await?;
    let after = read("systemctl", &show, READ).await?;
    let state = property(&after, "ActiveState");
    let file = property(&after, "UnitFileState");
    if state != "inactive" || file != "disabled" {
        return Err(why(format!(
            "{name} is {state} and {file} after it was turned off"
        )));
    }
    let done = format!(
        "{name} is off: it no longer starts at boot and no longer counts as failed.\n\
         To turn it on again, run on the host: systemctl enable --now {name}"
    );
    // systemctl names every link that it removed.
    Ok(match both(&out) {
        said if said.is_empty() => done,
        said => format!("{said}\n{done}"),
    })
}

async fn restart(service: &ServiceName) -> Result<String, Failed> {
    let no = |reason: &str| why(format!("{} is not restarted: {reason}", service.as_str()));
    if let Some(reason) = refused_in_runbook(service.as_str()) {
        return Err(no(reason));
    }
    let args = [Arg::Lit("show"), SHOWN, Arg::Service(service.clone())];
    let shown = read("systemctl", &args, READ).await?;
    if let Some(reason) = refused(service.as_str(), &shown) {
        return Err(no(&reason));
    }
    // systemd refuses to start what failed too often, until this is reset.
    let reset = [Arg::Lit("reset-failed"), Arg::Service(service.clone())];
    let _ = exec::run_typed("systemctl", &reset, &[], Some(READ)).await;
    let args = [
        Arg::Lit("--no-ask-password"),
        Arg::Lit("restart"),
        Arg::Service(service.clone()),
    ];
    read("systemctl", &args, RESTART_TIMEOUT).await?;
    tokio::time::sleep(SETTLE).await;
    running(service).await?;
    Ok(format!("{} was restarted and runs.", service.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(v: serde_json::Value) -> Step {
        serde_json::from_value(v).expect("step")
    }

    #[tokio::test]
    async fn a_protected_service_stops_the_run() {
        let steps = [
            step(serde_json::json!({"step": "restart_service", "service": "docker"})),
            step(serde_json::json!({"step": "top_processes"})),
        ];
        let out = run(&steps).await;
        assert_eq!(out.outcome, Some(JobOutcome::Failed));
        assert_eq!(out.steps.len(), 1, "nothing runs after it");
        let error = out.error.expect("error");
        assert!(error.starts_with("step 1 failed, 1 left out: docker is not restarted"));
    }

    #[test]
    fn only_real_services_are_restarted_by_their_own_name() {
        let shown = |id: &str, names: &str, more: &str| {
            format!("Id={id}.service\nNames={names}\nLoadState=loaded\n{more}")
        };
        let runs = "Type=notify\nTriggeredBy=\nActiveState=active\nUnitFileState=enabled";
        let nginx = |more: &str| refused("nginx", &shown("nginx", "nginx.service", more));
        assert_eq!(nginx(runs), None);
        assert_eq!(
            nginx("Type=simple\nActiveState=failed\nUnitFileState=disabled"),
            None
        );
        assert_eq!(
            nginx("Type=simple\nActiveState=inactive\nUnitFileState=enabled"),
            None
        );
        for bad in [
            "Type=simple\nActiveState=inactive\nUnitFileState=disabled",
            "Type=oneshot\nActiveState=active\nUnitFileState=enabled",
            "Type=simple\nTriggeredBy=nginx.timer\nActiveState=active",
        ] {
            assert!(nginx(bad).is_some(), "{bad}");
        }
        let alias = shown("postgresql", "db.service postgresql.service", runs);
        assert_eq!(
            refused("db", &alias).as_deref(),
            Some("it is another name of postgresql")
        );
        let hidden = shown("login", "login.service systemd-logind.service", runs);
        assert!(refused("login", &hidden).is_some());
        assert!(refused("nginx", "Id=nginx.service\nLoadState=not-found").is_some());
        assert!(refused("nginx", "").is_some());
    }

    #[test]
    fn only_failed_services_are_turned_off() {
        let shown = |id: &str, names: &str, more: &str| {
            format!("Id={id}.service\nNames={names}\nLoadState=loaded\n{more}")
        };
        let mcelog = |more: &str| refused_off("mcelog", &shown("mcelog", "mcelog.service", more));
        for good in ["enabled", "disabled"] {
            let state = format!("TriggeredBy=\nActiveState=failed\nUnitFileState={good}");
            assert_eq!(mcelog(&state), None);
        }
        for bad in [
            "TriggeredBy=\nActiveState=active\nUnitFileState=enabled",
            "TriggeredBy=\nActiveState=activating\nUnitFileState=enabled",
            "TriggeredBy=\nActiveState=inactive\nUnitFileState=enabled",
            "TriggeredBy=mcelog.timer\nActiveState=failed\nUnitFileState=enabled",
            "TriggeredBy=\nActiveState=failed\nUnitFileState=static",
            "",
        ] {
            assert!(mcelog(bad).is_some(), "{bad}");
        }
        let failed = "TriggeredBy=\nActiveState=failed\nUnitFileState=enabled";
        let hidden = shown("guard", "guard.service firewalld.service", failed);
        assert!(refused_off("guard", &hidden).is_some());
        let alias = shown("mcelog", "mce.service mcelog.service", failed);
        assert_eq!(
            refused_off("mce", &alias).as_deref(),
            Some("it is another name of mcelog")
        );
        assert!(refused_off("mcelog", "Id=mcelog.service\nLoadState=not-found").is_some());
    }

    #[tokio::test]
    async fn a_service_the_host_needs_is_never_turned_off() {
        let sshd = serde_json::json!({"step": "turn_off_service", "service": "sshd"});
        let out = run(&[step(sshd)]).await;
        assert_eq!(out.outcome, Some(JobOutcome::Failed));
        let error = out.error.expect("error");
        assert!(error.contains("sshd is not turned off"), "{error}");
    }

    #[test]
    fn a_long_output_starts_with_a_whole_line() {
        let long = format!(
            "password=hunter2-{}\nlast line\n",
            "x".repeat(MAX_STEP_OUTPUT)
        );
        assert_eq!(kept(&long), "[… earlier output truncated]\nlast line\n");
        assert_eq!(kept("a\nb"), "a\nb");
        assert!(kept(&"y".repeat(MAX_STEP_OUTPUT + 1)).ends_with("truncated]\n"));
    }

    #[tokio::test]
    async fn processes_are_listed_by_present_use_and_by_memory() {
        let top = metrics::busiest(Duration::from_millis(50), 3).await;
        assert!(top.contains("Highest memory use"), "{top}");
        assert!(top.lines().count() >= 4, "{top}");
    }

    #[test]
    fn a_step_that_only_reads_may_fail() {
        let r = |ok| StepResult {
            ok,
            output: String::new(),
            detail: (!ok).then(|| "gone".into()),
        };
        let out = summary(3, vec![r(true), r(false), r(true)]);
        assert_eq!(out.outcome, Some(JobOutcome::Failed));
        assert_eq!(out.error.as_deref(), Some("step 2 failed: gone"));
        assert_eq!(
            summary(1, vec![r(true)]).outcome,
            Some(JobOutcome::Succeeded)
        );
    }

    #[test]
    fn the_largest_directories_come_first() {
        let du = "5\t/var/log\n300\t/var/lib/my app\nx\t/bad\n305\t/var\n";
        let lines: Vec<String> = largest(du)
            .lines()
            .map(|l| l.trim_start().to_owned())
            .collect();
        assert_eq!(
            lines,
            [
                "305 MiB  /var",
                "300 MiB  /var/lib/my app",
                "5 MiB  /var/log"
            ]
        );
        assert_eq!(largest(""), "");
    }
}
