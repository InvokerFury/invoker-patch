//! How to fix a problem: what it means, what to do, and what the platform can
//! do about it.
//!
//! The advice is written here and depends only on the kind of alert, the names
//! in it and what the host's agent can do. No model writes it. An action is a
//! runbook of the platform: it is shown first, and one that changes the host
//! still waits for a second person. This route starts nothing.

use axum::Json;
use axum::extract::{Path, State};
use invoker_agent_protocol::services::{ServiceName, kept_on, refused_in_runbook};
use invoker_database::repo::alerts::{self, Problem};
use invoker_database::repo::runbooks::{self, Able};
use invoker_rbac::Permission;
use serde::Serialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Fix {
    /// What the problem means, in one or two sentences.
    pub meaning: String,
    /// What to do, in this order.
    pub steps: Vec<FixStep>,
    /// What the platform can do, the most useful first. Empty if you may not
    /// run runbooks on the host.
    pub actions: Vec<FixAction>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FixStep {
    pub text: String,
    /// A command for a terminal on the host.
    pub command: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FixAction {
    pub label: &'static str,
    /// What happens.
    pub effect: &'static str,
    pub runbook_id: Uuid,
    /// The service that the runbook is for.
    pub service: Option<String>,
    /// It changes the host, so somebody else has to approve it.
    pub changes_host: bool,
    /// Why it cannot run on this host now.
    pub unavailable: Option<&'static str>,
}

fn step(text: impl Into<String>) -> FixStep {
    FixStep {
        text: text.into(),
        command: None,
    }
}

fn run(text: impl Into<String>, command: impl Into<String>) -> FixStep {
    FixStep {
        text: text.into(),
        command: Some(command.into()),
    }
}

/// Names in alerts come from hosts. Only plain ones go into a command that
/// somebody may paste into a terminal.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-@:+".contains(&b))
}

const READ_LOG: FixAction = FixAction {
    label: "Read its log",
    effect: "Reads the state of the service and its last 200 log lines. Changes nothing.",
    runbook_id: runbooks::LOOK,
    service: None,
    changes_host: false,
    unavailable: None,
};
const RESTART: FixAction = FixAction {
    label: "Restart it",
    effect: "Keeps the log, restarts the service and checks that it runs. The host refuses this for a task that a timer starts.",
    runbook_id: runbooks::RECOVER,
    service: None,
    changes_host: true,
    unavailable: None,
};
const TURN_OFF: FixAction = FixAction {
    label: "Turn it off",
    effect: "Stops the service from starting with the host. Nothing is removed, and it can be turned on again. The host refuses this for a service that runs, and for a task that a timer starts.",
    runbook_id: runbooks::TURN_OFF,
    service: None,
    changes_host: true,
    unavailable: None,
};
const BUSY: FixAction = FixAction {
    label: "See what is busy",
    effect: "Lists the processes that use the most processor time and memory. Changes nothing.",
    runbook_id: runbooks::BUSY,
    service: None,
    changes_host: false,
    unavailable: None,
};
const SPACE: FixAction = FixAction {
    label: "See what takes the space",
    effect: "Measures the largest directories in /var and /home. Changes nothing.",
    runbook_id: runbooks::SPACE,
    service: None,
    changes_host: false,
    unavailable: None,
};

/// Services that often fail for a reason that a restart does not change.
fn known(service: &str) -> Option<&'static str> {
    match service {
        "mcelog" => Some(
            "mcelog records errors of the hardware and does not support every processor: it refuses many AMD processors and most virtual machines. It then fails at each start and a restart does not help. If its log says that the processor is not supported, turn it off.",
        ),
        _ => None,
    }
}

fn service_failed(name: &str) -> Fix {
    let shown = if plain(name) { name } else { "SERVICE" };
    let restart = match refused_in_runbook(name) {
        None => run(
            "Correct what the log names, then start the service again.",
            format!("sudo systemctl restart {shown}"),
        ),
        Some(why) => step(format!("Do not simply restart it: {why}.")),
    };
    let off = run(
        "If this host does not need the service, turn it off. The alert then closes by itself.",
        format!("sudo systemctl disable --now {shown} && sudo systemctl reset-failed {shown}"),
    );
    let known = known(name);
    let mut ways = vec![(restart, RESTART, refused_in_runbook(name).is_none())];
    if kept_on(name).is_none() {
        ways.push((off, TURN_OFF, true));
    }
    if known.is_some() {
        ways.reverse();
    }
    let mut steps = vec![run(
        "Read why it stopped. The last lines of the log usually name the cause.",
        format!("journalctl -u {shown} -n 100 --no-pager"),
    )];
    let mut actions = vec![];
    for (step, action, offered) in ways {
        steps.push(step);
        if offered {
            actions.push(action);
        }
    }
    // Read first, unless the cause is known already.
    actions.insert(if known.is_some() { actions.len() } else { 0 }, READ_LOG);
    fix(
        known.unwrap_or(
            "The service stopped with an error, and systemd does not start it again by itself.",
        ),
        steps,
        actions,
    )
}

fn fix(
    meaning: &str,
    steps: impl IntoIterator<Item = FixStep>,
    actions: impl IntoIterator<Item = FixAction>,
) -> Fix {
    Fix {
        meaning: meaning.into(),
        steps: steps.into_iter().collect(),
        actions: actions.into_iter().collect(),
    }
}

/// The advice for a kind of alert, `None` for one that is not about whether
/// something works now.
fn advice(kind: &str, details: &serde_json::Value) -> Option<Fix> {
    let of = |key: &str| details[key].as_str().unwrap_or_default();
    let mount = of("mount_point");
    let mount = if plain(mount) { mount } else { "MOUNT_POINT" };
    // The runbook measures these two only.
    let measured = ["/", "/var", "/var/log", "/home"].contains(&mount);
    let largest = format!("sudo du -xh --max-depth=2 {mount} | sort -rh | head -20");
    Some(match kind {
        "host.service_failed" => service_failed(of("service")),
        "host.offline" => fix(
            "The agent of this host stopped reporting. The host may be off, without network, or only its agent stopped.",
            [
                step(
                    "Check in your virtualization or cloud console that the host is on, and start it if it is not.",
                ),
                run(
                    "Sign in to the host and look at the agent.",
                    "sudo systemctl status invoker-agent",
                ),
                run(
                    "Start the agent again if it stopped.",
                    "sudo systemctl restart invoker-agent",
                ),
                run(
                    "If it runs but does not report, its log names the reason, such as a blocked port or a wrong clock.",
                    "sudo journalctl -u invoker-agent -n 50 --no-pager",
                ),
            ],
            [],
        ),
        "host.check_failed" => fix(
            "A check that you set up for this host does not pass.",
            [
                step("Open the check to see what it found and since when."),
                step("Repair what it names, or change the check if it expects the wrong thing."),
                step("The alert closes by itself after the next check that passes."),
            ],
            [],
        ),
        "host.container_unhealthy" => fix(
            "A container stopped with an error, restarts again and again, or fails its own health check.",
            [
                run("Find the container and its state.", "sudo docker ps -a"),
                run(
                    "Read its last log lines, with the name from the list.",
                    "sudo docker logs --tail 100 CONTAINER",
                ),
                run(
                    "Correct the cause, then start it again.",
                    "sudo docker restart CONTAINER",
                ),
            ],
            [],
        ),
        "host.cpu_high" | "host.load_high" => fix(
            "The host has more work than its processors can do at once, so everything on it becomes slower.",
            [
                run(
                    "See which processes use the most processor time.",
                    "ps aux --sort=-%cpu | head -15",
                ),
                step(
                    "If one of them should not be this busy, read its log and restart its service.",
                ),
                step(
                    "If the work is normal, spread it over the day, or give the host more processors.",
                ),
            ],
            [BUSY],
        ),
        "host.memory_high" | "host.swap_high" => fix(
            "Memory is almost used up. When it runs out, the host becomes very slow or the kernel stops a process.",
            [
                run(
                    "See which processes use the most memory.",
                    "ps aux --sort=-%mem | head -15",
                ),
                step("If one keeps growing, restart its service and look for an update of it."),
                step(
                    "If the use is normal, lower the memory limits of the applications, or give the host more memory.",
                ),
            ],
            [BUSY],
        ),
        "host.limit_near" => fix(
            "The host is close to a limit of the kernel, such as open files or processes. At the limit, programs can no longer open files or start.",
            [
                step("Read in the alert which limit it is."),
                run(
                    "See which processes run, and whether one of them has many copies.",
                    "ps -eo comm= | sort | uniq -c | sort -rn | head -15",
                ),
                step(
                    "Restart the service that uses too much. Raise the limit only if the use is normal.",
                ),
            ],
            [BUSY],
        ),
        "host.disk_full" | "host.disk_filling" => fix(
            "The filesystem is almost full. When it is full, databases and services stop writing and can fail.",
            [
                run("Find the largest directories.", largest),
                step(
                    "Remove what you do not need, such as old backups, or move it elsewhere. Look before you delete.",
                ),
                run(
                    "Old system logs can be shortened safely.",
                    "sudo journalctl --vacuum-size=500M",
                ),
                step("If everything on it is needed, make the filesystem larger."),
            ],
            measured.then_some(SPACE),
        ),
        "host.inodes_low" => fix(
            "The filesystem has almost no room for more files, even if there is free space. Usually a program left a very large number of small files.",
            [
                run(
                    "Find the directories with the most files.",
                    format!("sudo du -x --inodes --max-depth=3 {mount} | sort -rn | head -20"),
                ),
                step(
                    "Remove files that are no longer needed, such as old sessions or cache files. Look before you delete.",
                ),
                step("Correct the program that leaves them, or the problem comes back."),
            ],
            [],
        ),
        "host.disk_slow" => fix(
            "Reading and writing on this disk takes long, so services on it wait.",
            [
                step(
                    "Compare the disk history of the host with the time of backups and other large jobs.",
                ),
                step(
                    "On a virtual machine, ask your provider whether the disk has reached its limit.",
                ),
                run(
                    "On a physical server, look for errors of the disk.",
                    "sudo dmesg --level=err,warn | tail -30",
                ),
            ],
            [BUSY],
        ),
        "host.disk_read_only" => fix(
            "The filesystem can no longer be written. The kernel does this to protect the data after an error.",
            [
                run(
                    "Read the error first.",
                    "sudo dmesg --level=err,warn | tail -30",
                ),
                step("Make sure that you have a backup before you repair anything."),
                step(
                    "Check the filesystem while it is not in use, for example in the rescue mode of your provider. Do not only mount it again: the error is still there.",
                ),
            ],
            [],
        ),
        "host.interface_down" => fix(
            "A network card of this host has no connection.",
            [
                run("See the state of all network cards.", "ip -brief link"),
                step("Check the cable and the switch port, or the network of the virtual machine."),
                step(
                    "If the card is no longer used, turn it off in the network settings of the host.",
                ),
            ],
            [],
        ),
        "host.interface_busy" => fix(
            "A network card carries almost as much as it can, so connections become slower.",
            [
                step(
                    "Compare the network history of the host with the time of backups and large copies.",
                ),
                run(
                    "See the connections that are open now.",
                    "sudo ss -tnp state established | head -30",
                ),
                step("Move large copies to a quiet time, or use a faster connection."),
            ],
            [],
        ),
        "host.interface_errors" => fix(
            "A network card receives or sends damaged packets.",
            [
                run("See the counters of each card.", "ip -s link"),
                step(
                    "Replace the cable or try another switch port first. These are the usual causes.",
                ),
                step("Check that both sides use the same speed and duplex."),
            ],
            [],
        ),
        "host.clock_off" => fix(
            "The clock of this host is wrong. Logins, certificates and logs depend on the right time.",
            [
                run("See whether the clock is synchronized.", "timedatectl"),
                run("Turn synchronization on.", "sudo timedatectl set-ntp true"),
                step("If it stays wrong, allow the host to reach a time server on UDP port 123."),
            ],
            [],
        ),
        "external.unavailable" => fix(
            "The address does not answer as expected when this server asks for it.",
            [
                step("Open the address yourself, from another network too."),
                step("Check the web server or service behind it, and the host that it runs on."),
                step("If it works for you, check that a firewall does not block this server."),
            ],
            [],
        ),
        "external.certificate" => fix(
            "The certificate of this address ends soon, has ended or is not valid. Browsers then warn visitors.",
            [
                run(
                    "If it comes from Let's Encrypt, see whether renewing works.",
                    "sudo certbot renew --dry-run",
                ),
                step("Otherwise order a new certificate and install it with its complete chain."),
                step("Reload the web server afterwards: it keeps the old certificate until then."),
            ],
            [],
        ),
        "external.domain" => fix(
            "The registration of this domain ends soon. After that, the website and mail of the domain stop working.",
            [
                step("Sign in at the registrar of the domain and renew it."),
                step(
                    "Turn on automatic renewal, and check that the payment method and the mail address are still right.",
                ),
                step(
                    "The alert closes by itself once the registry shows the new date. That can take a day.",
                ),
            ],
            [],
        ),
        "network.device_down" => fix(
            "The device does not answer over SNMP. It may be off, not reachable, or refuse the request.",
            [
                step("Check its power and its connection."),
                step(
                    "If it works, check that SNMP is on, that the community or user is right, and that it allows this server.",
                ),
                step("What is reached through this device waits for it. Repair this one first."),
            ],
            [],
        ),
        "network.port_down" => fix(
            "A port of this device lost its connection.",
            [
                step("Check the cable and the device at the other end."),
                step(
                    "If the port is no longer used, turn it off on the device: a port that is turned off raises no alert.",
                ),
            ],
            [],
        ),
        "network.port_errors" => fix(
            "A port of this device receives or sends damaged packets.",
            [
                step("Replace the cable or the optical module first. These are the usual causes."),
                step("Check that both sides use the same speed and duplex."),
            ],
            [],
        ),
        _ => return None,
    })
}

/// What the platform can really do for this person on this host.
fn offered(actions: Vec<FixAction>, p: &Problem, able: Option<Able>, may: bool) -> Vec<FixAction> {
    let Some(able) = able.filter(|_| may && p.state != "resolved") else {
        return vec![];
    };
    let service = p.details["service"]
        .as_str()
        .and_then(|s| ServiceName::try_from(s.to_owned()).ok());
    actions
        .into_iter()
        .filter_map(|mut a| {
            let needs_service =
                [runbooks::LOOK, runbooks::RECOVER, runbooks::TURN_OFF].contains(&a.runbook_id);
            if needs_service {
                a.service = Some(service.clone()?.into());
            }
            a.unavailable = able.refuses(a.runbook_id == runbooks::TURN_OFF);
            Some(a)
        })
        .collect()
}

/// How to fix the problem of an alert. Changes nothing.
#[utoipa::path(get, path = "/api/v1/alerts/{id}/fix", tag = "notifications",
    params(("id" = i64, Path)),
    responses((status = 200, body = Option<Fix>, description = "`null` for an alert that has no steps"),
        (status = 403), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<String>,
) -> ApiResult<Json<Option<Fix>>> {
    principal.require(Permission::NotificationsRead)?;
    let id: i64 = id.parse().map_err(|_| ApiError::NotFound)?;
    let mut conn = state.pool.acquire().await?;
    let p = alerts::problem(&mut conn, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let Some(mut fix) = advice(&p.kind, &p.details) else {
        return Ok(Json(None));
    };
    let may = p
        .agent_id
        .is_some_and(|h| principal.require_host(Permission::RunbooksRun, h).is_ok());
    let able = match p.agent_id {
        Some(h) if may => runbooks::able(&mut conn, h).await?,
        _ => None,
    };
    fix.actions = offered(fix.actions, &p, able, may);
    Ok(Json(Some(fix)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn labels(f: &Fix) -> Vec<&str> {
        f.actions.iter().map(|a| a.label).collect()
    }

    #[test]
    fn every_monitoring_alert_has_steps() {
        for kind in alerts::MONITORING {
            let f = advice(kind, &json!({})).expect(kind);
            assert!(!f.meaning.is_empty() && f.steps.len() >= 2, "{kind}");
        }
        assert!(advice("vulnerability.kev", &json!({})).is_none());
    }

    #[test]
    fn a_service_is_offered_what_suits_it() {
        let of = |s: &str| advice("host.service_failed", &json!({ "service": s })).expect("fix");
        assert_eq!(
            labels(&of("nginx")),
            ["Read its log", "Restart it", "Turn it off"]
        );
        // A restart cannot help this one, so it is not what comes first.
        let f = of("mcelog");
        assert_eq!(labels(&f), ["Turn it off", "Restart it", "Read its log"]);
        assert!(
            f.steps[1]
                .command
                .as_deref()
                .expect("command")
                .contains("disable --now mcelog")
        );
        assert_eq!(labels(&of("sshd")), ["Read its log", "Restart it"]);
        assert_eq!(labels(&of("dbus")), ["Read its log"]);
        for s in ["sshd", "firewalld", "dbus"] {
            let all = format!("{:?}", of(s).steps);
            assert!(!all.contains("disable"), "{s}: {all}");
        }
        assert!(!format!("{:?}", of("dbus").steps).contains("systemctl restart"));
    }

    /// A host chooses the names in its alerts, and people paste commands.
    #[test]
    fn a_name_from_a_host_is_no_command() {
        for bad in [
            "$(reboot)",
            "a; reboot",
            "`id`",
            "a b",
            "-rf",
            "a\nreboot",
            "x'y",
            "a\\x2d",
        ] {
            for (kind, key) in [
                ("host.service_failed", "service"),
                ("host.disk_full", "mount_point"),
                ("host.inodes_low", "mount_point"),
            ] {
                let f = advice(kind, &json!({ key: bad })).expect("fix");
                for c in f.steps.iter().filter_map(|s| s.command.as_deref()) {
                    assert!(!c.contains(bad), "{kind}: {c}");
                }
            }
        }
        let f = advice("host.disk_full", &json!({"mount_point": "/var/lib"})).expect("fix");
        assert!(
            f.steps[0]
                .command
                .as_deref()
                .expect("command")
                .contains(" /var/lib ")
        );
        assert!(f.actions.is_empty(), "the runbook does not measure it");
        let f = advice("host.disk_full", &json!({"mount_point": "/var"})).expect("fix");
        assert_eq!(labels(&f), ["See what takes the space"]);
        let f = advice("host.disk_full", &json!({"mount_point": "/mnt/My Data"})).expect("fix");
        let c = f.steps[0].command.as_deref().expect("command");
        assert!(c.contains(" MOUNT_POINT "), "{c}");
    }
}
