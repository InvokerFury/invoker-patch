//! Carries out the steps of a runbook. Every step maps to one program with
//! fixed arguments; the only values from the server are a checked service
//! name and a number of lines.

use std::time::Duration;

use invoker_agent_protocol::PackageManager;
use invoker_agent_protocol::jobs::{JobOutcome, tail};
use invoker_agent_protocol::runbook::{Directory, MAX_STEP_OUTPUT, Program, Step, StepResult};
use invoker_agent_protocol::services::{ServiceName, kept_on, refused_in_runbook};

use crate::collect::metrics;
use crate::collect::os;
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
        Step::TurnOnService { service } => turn_on(service).await,
        Step::CleanPackageCache {} => clean_package_cache().await,
        Step::TrimJournal {} => trim_journal().await,
        Step::SyncClock {} => sync_clock().await,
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

/// Only what the package manager downloaded itself, by its own command.
async fn clean_package_cache() -> Result<String, Failed> {
    let manager = os::detect_package_manager(&os::read_os_release())
        .ok_or_else(|| why("no supported package manager (DNF, YUM or APT) found"))?;
    let (program, args): (_, &[Arg]) = match manager {
        PackageManager::Dnf => ("dnf", &[Arg::Lit("clean"), Arg::Lit("packages")]),
        PackageManager::Yum => ("yum", &[Arg::Lit("clean"), Arg::Lit("packages")]),
        PackageManager::Apt => ("apt-get", &[Arg::Lit("clean")]),
    };
    let said = read(program, args, MEASURE).await?;
    Ok(
        format!("{}\nThe downloaded packages were deleted.", said.trim())
            .trim_start()
            .to_owned(),
    )
}

/// journald keeps the lines of the files that are in use.
async fn trim_journal() -> Result<String, Failed> {
    let out = exec::run_typed(
        "journalctl",
        &[Arg::Lit("--vacuum-size=500M")],
        &[],
        Some(MEASURE),
    )
    .await?;
    if out.status != 0 {
        return Err(failure("journalctl", out));
    }
    // One line for each file, on the error output.
    let said = both(&out);
    let freed: Vec<&str> = said.lines().filter(|l| l.contains("freed")).collect();
    Ok(if freed.is_empty() {
        "The system log was not longer than 500 MB.".into()
    } else {
        freed.join("\n")
    })
}

/// Time servers answer within seconds; chrony wants a few answers.
const CLOCK_TRIES: u32 = 18;
const CLOCK_PAUSE: Duration = Duration::from_secs(5);
const NO_TIME: &str = "synchronization is on, but no time server confirmed the time in 90 seconds: check that one is set up and that the host reaches it on UDP port 123";

/// A time service that already runs corrects a wrong clock only slowly, so
/// both are told to set it now.
async fn sync_clock() -> Result<String, Failed> {
    let on = [
        Arg::Lit("--no-ask-password"),
        Arg::Lit("set-ntp"),
        Arg::Lit("true"),
    ];
    read("timedatectl", &on, READ).await?;
    if active("chronyd.service").await || active("chrony.service").await {
        // 18 tries, any correction, any skew, every 5 seconds.
        let wait = ["waitsync", "18", "0", "0", "5"].map(Arg::Lit);
        if exec::run_typed("chronyc", &wait, &[], Some(MEASURE))
            .await?
            .status
            != 0
        {
            return Err(why(NO_TIME));
        }
        read("chronyc", &[Arg::Lit("makestep")], READ).await?;
        return Ok(CLOCK_SET.into());
    }
    if active(TIMESYNCD).await {
        read(
            "systemctl",
            &[Arg::Lit("restart"), Arg::Lit(TIMESYNCD)],
            READ,
        )
        .await?;
    }
    for _ in 0..CLOCK_TRIES {
        // First, because the state from before the restart stays a moment.
        tokio::time::sleep(CLOCK_PAUSE).await;
        if synchronized(&read("timedatectl", &[Arg::Lit("status")], READ).await?) {
            return Ok(CLOCK_SET.into());
        }
    }
    Err(why(NO_TIME))
}

const TIMESYNCD: &str = "systemd-timesyncd.service";
const CLOCK_SET: &str = "The host follows a time server and has set its clock.";

async fn active(unit: &'static str) -> bool {
    let args = [Arg::Lit("is-active"), Arg::Lit("--quiet"), Arg::Lit(unit)];
    exec::run_typed("systemctl", &args, &[], Some(READ))
        .await
        .is_ok_and(|o| o.status == 0)
}

/// "NTP synchronized" with old versions of systemd, "System clock
/// synchronized" with newer ones.
fn synchronized(status: &str) -> bool {
    status
        .lines()
        .any(|l| l.trim().ends_with("synchronized: yes"))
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

/// One property from what `systemctl show` printed.
fn property<'a>(shown: &'a str, key: &str) -> &'a str {
    shown
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_default()
}

/// Why a runbook leaves the service alone, from its name and from what
/// `systemctl show` says about it.
fn untouchable(service: &str, shown: &str) -> Option<String> {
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
    let names = of("Names").split_whitespace().map(plain);
    if let Some(reason) = names.into_iter().find_map(|n| refused_in_runbook(&n)) {
        return Some(reason.into());
    }
    if of("Type") == "oneshot" || of("TriggeredBy").contains(".timer") {
        return Some("it is a task that ends by itself, not a running service".into());
    }
    None
}

/// Why the service is not restarted.
fn refused(service: &str, shown: &str) -> Option<String> {
    let of = |key: &str| property(shown, key);
    if let Some(why) = untouchable(service, shown) {
        return Some(why);
    }
    if of("ActiveState") == "inactive" && !of("UnitFileState").starts_with("enabled") {
        return Some("it is stopped and not enabled, so somebody does not want it to run".into());
    }
    None
}

/// Why the service is not turned on or off, whatever its state. Its other names
/// count too: `sshd` may be one of a unit with a name of its own.
fn fixed(service: &str, shown: &str) -> Option<String> {
    let mut names = property(shown, "Names").split_whitespace();
    untouchable(service, shown).or_else(|| {
        names
            .find_map(|n| kept_on(n.strip_suffix(".service").unwrap_or(n)))
            .map(str::to_owned)
    })
}

/// Why the service is not turned off. One that runs is in use: this is for
/// what is broken, not a way to stop a working service.
fn stays_on(service: &str, shown: &str) -> Option<String> {
    if let Some(why) = fixed(service, shown) {
        return Some(why);
    }
    let by = property(shown, "TriggeredBy");
    if !by.is_empty() {
        return Some(format!("{by} would start it again"));
    }
    // Between two tries of a service that fails again and again.
    let retrying = property(shown, "SubState") == "auto-restart";
    if !matches!(property(shown, "ActiveState"), "failed" | "inactive") && !retrying {
        return Some("it runs, and only a service that failed or is stopped is turned off".into());
    }
    match property(shown, "UnitFileState") {
        "enabled" | "enabled-runtime" | "disabled" => None,
        state => Some(format!(
            "it does not start by a setting of its own (its unit file is {state:?})"
        )),
    }
}

/// Why the service is not turned on.
fn stays_off(service: &str, shown: &str) -> Option<String> {
    if let Some(why) = fixed(service, shown) {
        return Some(why);
    }
    match property(shown, "UnitFileState") {
        "enabled" | "enabled-runtime" | "disabled" => None,
        state => Some(format!("its unit file is {state:?}")),
    }
}

const SWITCHED: &str =
    "--property=Id,Names,LoadState,Type,TriggeredBy,ActiveState,SubState,UnitFileState";

async fn shown(service: &ServiceName) -> Result<String, Failed> {
    let args = [
        Arg::Lit("show"),
        Arg::Lit(SWITCHED),
        Arg::Service(service.clone()),
    ];
    read("systemctl", &args, READ).await
}

/// `enable` or `disable`, both now and for the next start of the host.
async fn switch(service: &ServiceName, verb: &'static str) -> Result<(), Failed> {
    let args = [
        Arg::Lit("--no-ask-password"),
        Arg::Lit(verb),
        Arg::Lit("--now"),
        Arg::Service(service.clone()),
    ];
    read("systemctl", &args, RESTART_TIMEOUT).await?;
    Ok(())
}

async fn turn_off(service: &ServiceName) -> Result<String, Failed> {
    let name = service.as_str();
    let no = |reason: &str| why(format!("{name} is not turned off: {reason}"));
    if let Some(reason) = kept_on(name) {
        return Err(no(reason));
    }
    if let Some(reason) = stays_on(name, &shown(service).await?) {
        return Err(no(&reason));
    }
    switch(service, "disable").await?;
    // Otherwise systemd reports the old failure until the next reboot.
    let reset = [Arg::Lit("reset-failed"), Arg::Service(service.clone())];
    let _ = exec::run_typed("systemctl", &reset, &[], Some(READ)).await;
    let after = shown(service).await?;
    let (state, file) = (
        property(&after, "ActiveState"),
        property(&after, "UnitFileState"),
    );
    if state != "inactive" || file != "disabled" {
        return Err(why(format!(
            "{name} was turned off but is now {state:?}, and its unit file is {file:?}"
        )));
    }
    Ok(format!(
        "{name} is off and no longer starts with the host. Nothing was removed."
    ))
}

async fn turn_on(service: &ServiceName) -> Result<String, Failed> {
    let name = service.as_str();
    let no = |reason: &str| why(format!("{name} is not turned on: {reason}"));
    if let Some(reason) = kept_on(name) {
        return Err(no(reason));
    }
    if let Some(reason) = stays_off(name, &shown(service).await?) {
        return Err(no(&reason));
    }
    // systemd refuses to start what failed too often, until this is reset.
    let reset = [Arg::Lit("reset-failed"), Arg::Service(service.clone())];
    let _ = exec::run_typed("systemctl", &reset, &[], Some(READ)).await;
    switch(service, "enable").await?;
    tokio::time::sleep(SETTLE).await;
    running(service).await?;
    Ok(format!("{name} runs and starts with the host."))
}

async fn restart(service: &ServiceName) -> Result<String, Failed> {
    let no = |reason: &str| why(format!("{} is not restarted: {reason}", service.as_str()));
    if let Some(reason) = refused_in_runbook(service.as_str()) {
        return Err(no(reason));
    }
    let args = [
        Arg::Lit("show"),
        Arg::Lit("--property=Id,Names,LoadState,Type,TriggeredBy,ActiveState,UnitFileState"),
        Arg::Service(service.clone()),
    ];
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
    fn only_a_service_that_does_not_run_is_turned_off() {
        let off = |more: &str| {
            let shown =
                format!("Id=mcelog.service\nNames=mcelog.service\nLoadState=loaded\n{more}");
            stays_on("mcelog", &shown)
        };
        for good in [
            "Type=simple\nActiveState=failed\nSubState=failed\nUnitFileState=enabled",
            "Type=simple\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled",
            "Type=simple\nActiveState=activating\nSubState=auto-restart\nUnitFileState=enabled",
            "Type=simple\nActiveState=failed\nSubState=failed\nUnitFileState=disabled",
        ] {
            assert_eq!(off(good), None, "{good}");
        }
        for bad in [
            "Type=simple\nActiveState=active\nSubState=running\nUnitFileState=enabled",
            "Type=simple\nActiveState=activating\nSubState=start\nUnitFileState=enabled",
            "Type=simple\nActiveState=failed\nSubState=failed\nUnitFileState=static",
            "Type=simple\nActiveState=failed\nSubState=failed\nUnitFileState=masked",
            "Type=oneshot\nActiveState=failed\nSubState=failed\nUnitFileState=enabled",
            "Type=simple\nTriggeredBy=mcelog.socket\nActiveState=failed\nSubState=failed\nUnitFileState=enabled",
            "",
        ] {
            assert!(off(bad).is_some(), "{bad}");
        }
        let failed = "Type=simple\nActiveState=failed\nUnitFileState=enabled";
        let alias = format!(
            "Id=mcelog.service\nNames=mce.service mcelog.service\nLoadState=loaded\n{failed}"
        );
        assert!(stays_on("mce", &alias).is_some(), "another name");
        let own = format!(
            "Id=remote.service\nNames=remote.service sshd.service\nLoadState=loaded\n{failed}\nType=simple"
        );
        assert!(stays_on("remote", &own).is_some(), "sshd by another name");
        assert!(stays_off("remote", &own).is_some(), "sshd by another name");
    }

    #[tokio::test]
    async fn what_protects_the_host_is_not_turned_off() {
        for (kind, service) in [
            ("turn_off_service", "sshd"),
            ("turn_off_service", "firewalld"),
            ("turn_off_service", "invoker-agent"),
            ("turn_on_service", "docker"),
        ] {
            let steps = [step(serde_json::json!({"step": kind, "service": service}))];
            let out = run(&steps).await;
            assert_eq!(out.outcome, Some(JobOutcome::Failed), "{kind} {service}");
            assert!(out.error.expect("error").contains("is not turned o"));
        }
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

    #[test]
    fn the_state_of_the_clock_is_read() {
        assert!(synchronized(
            "  Universal time: x\nSystem clock synchronized: yes\n  NTP service: active"
        ));
        assert!(synchronized(
            "     NTP enabled: yes\nNTP synchronized: yes\n"
        ));
        assert!(!synchronized(
            "System clock synchronized: no\nNTP service: active"
        ));
        assert!(!synchronized(""));
    }
}
