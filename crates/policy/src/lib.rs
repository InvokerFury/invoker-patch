//! Decides how an action on hosts is approved. No database and no clock: the
//! caller brings the facts, so every rule here can be tested on its own.
//!
//! The default is a person. A policy can be stricter (nothing is carried out)
//! or, for an action whose risk is not high, approve in place of a person.
//! Text that a host, a log or a model wrote is never an input.

use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Medium,
    High,
}

impl Risk {
    pub const fn as_str(self) -> &'static str {
        match self {
            Risk::Medium => "medium",
            Risk::High => "high",
        }
    }
}

/// What a policy says about an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Requests and plans can be made, nothing is carried out.
    Recommend,
    /// A person approves.
    Approval,
    /// The policy approves within its limits.
    Autonomous,
}

impl Mode {
    pub const ALL: &'static [&'static str] = &["recommend", "approval", "autonomous"];

    /// `None` for anything unknown, which callers treat as [`Mode::Approval`].
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "recommend" => Some(Mode::Recommend),
            "approval" => Some(Mode::Approval),
            "autonomous" => Some(Mode::Autonomous),
            _ => None,
        }
    }
}

/// Actions a policy can be about.
pub const POLICY_ACTIONS: &[&str] = &["service.restart", "patch.apply", "runbook.run"];

/// Whether a policy may ever approve this action. Installing packages can
/// replace a kernel and always needs a person.
pub fn can_be_autonomous(action: &str) -> bool {
    matches!(action, "service.restart" | "runbook.run")
}

/// What is known about a host that an action touches.
#[derive(Clone, Debug, Default)]
pub struct Host {
    pub environment: Option<String>,
    /// `low`, `medium`, `high` or `critical`.
    pub criticality: String,
    pub groups: Vec<Uuid>,
}

/// An active policy for the action.
#[derive(Clone, Debug)]
pub struct Rule {
    pub id: Uuid,
    pub name: String,
    pub mode: Mode,
    /// `None`: every group.
    pub group: Option<Uuid>,
    /// `None`: every environment.
    pub environment: Option<String>,
    /// Whether its maintenance window is open now; true without a window.
    pub window_open: bool,
    /// When that window closes; `None` without a window.
    pub closes_at: Option<OffsetDateTime>,
    pub max_per_day: i64,
    /// Approved by this policy in the last 24 hours.
    pub used_today: i64,
}

impl Rule {
    fn covers(&self, h: &Host) -> bool {
        self.group.is_none_or(|g| h.groups.contains(&g))
            && (self.environment.is_none() || self.environment == h.environment)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// This policy approves, for an action that starts before `until`.
    Policy {
        id: Uuid,
        name: String,
        until: Option<OffsetDateTime>,
    },
    /// A person decides. The text says why no policy did, if there is one.
    Person { why: Option<String> },
    /// This policy lets nothing be carried out.
    Blocked { name: String },
}

/// Names of environments where a mistake costs most: any part of the name
/// counts, as in `eu_prod` or `live-2`, except after `non` or `pre`.
pub fn is_production(environment: &str) -> bool {
    let e = environment.to_ascii_lowercase();
    let mut before = "";
    e.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| {
        let word = part.trim_matches(|c: char| c.is_ascii_digit());
        let negated = |w: &str| w.starts_with("non") || w.starts_with("pre");
        let found = matches!(word, "live" | "dr")
            || ["prod", "prd", "disaster"]
                .iter()
                .any(|p| word.starts_with(p))
            || (["prod", "prd", "production"]
                .iter()
                .any(|p| word.ends_with(p))
                && !negated(word));
        let counts = found && !matches!(before, "non" | "pre");
        before = word;
        counts
    })
}

/// Databases, directories, remote access, clusters and firewalls: an
/// interruption loses work or locks people out. Any name that contains one of
/// these words counts, which is right for `snap.mysql.mysqld` and at worst
/// asks a person once too often.
fn sensitive_service(name: &str) -> bool {
    const WORDS: &[&str] = &[
        "sql",
        "postgres",
        "pgbouncer",
        "pgpool",
        "patroni",
        "maria",
        "percona",
        "mongo",
        "redis",
        "valkey",
        "memcache",
        "oracle",
        "db2",
        "influxdb",
        "clickhouse",
        "cassandra",
        "scylla",
        "cockroach",
        "couch",
        "neo4j",
        "elasticsearch",
        "opensearch",
        "etcd",
        "consul",
        "zookeeper",
        "kafka",
        "rabbitmq",
        "activemq",
        "slapd",
        "ldap",
        "dirsrv",
        "krb5",
        "kadmin",
        "sssd",
        "winbind",
        "ssh",
        "dropbear",
        "vpn",
        "wireguard",
        "wg-quick",
        "strongswan",
        "ipsec",
        "tailscale",
        "firewall",
        "nftables",
        "iptables",
        "ip6tables",
        "ufw",
        "shorewall",
        "fail2ban",
        "keepalived",
        "corosync",
        "pacemaker",
    ];
    let name = name.to_ascii_lowercase();
    WORDS.iter().any(|w| name.contains(w))
}

/// The risk of restarting services on a host, and what makes it high.
pub fn restart_risk(host: &Host, services: &[String]) -> (Risk, Option<String>) {
    let high = |why: String| (Risk::High, Some(why));
    match host.environment.as_deref() {
        None => return high("the host has no environment, so it counts as production".into()),
        Some(e) if is_production(e) => return high(format!("the host is in {e}")),
        Some(_) => {}
    }
    // Unknown words count as critical.
    if !matches!(host.criticality.as_str(), "low" | "medium") {
        return high(format!("the host has {} criticality", host.criticality));
    }
    if let Some(s) = services.iter().find(|s| sensitive_service(s)) {
        return high(format!("{s} is a database, access or cluster service"));
    }
    (Risk::Medium, None)
}

/// The rules for a runbook that restarts services: its own, and those for
/// restarts as far as they forbid or ask a person. So a runbook is no way
/// around them, and a policy that approves restarts does not approve it.
pub fn runbook_rules(mut runbooks: Vec<Rule>, restarts: Vec<Rule>) -> Vec<Rule> {
    runbooks.extend(restarts.into_iter().filter(|r| r.mode != Mode::Autonomous));
    runbooks
}

/// The policy that forbids the action on any of the hosts.
pub fn blocked<'a>(rules: &'a [Rule], hosts: &[Host]) -> Option<&'a Rule> {
    rules
        .iter()
        .find(|r| r.mode == Mode::Recommend && hosts.iter().any(|h| r.covers(h)))
}

/// How an action on one host is approved. The strictest policy that covers
/// the host wins, and high risk always needs a person.
pub fn decide(risk: Risk, high_because: Option<&str>, host: &Host, rules: &[Rule]) -> Verdict {
    if let Some(r) = blocked(rules, std::slice::from_ref(host)) {
        return Verdict::Blocked {
            name: r.name.clone(),
        };
    }
    let covering: Vec<&Rule> = rules.iter().filter(|r| r.covers(host)).collect();
    let person = |why: String| Verdict::Person { why: Some(why) };
    if covering.iter().all(|r| r.mode != Mode::Autonomous) {
        return Verdict::Person { why: None };
    }
    if risk == Risk::High {
        return person(format!(
            "The risk is high: {}.",
            high_because.unwrap_or("this action always needs a person")
        ));
    }
    if let Some(r) = covering.iter().find(|r| r.mode == Mode::Approval) {
        return person(format!("The policy \"{}\" asks for a person.", r.name));
    }
    let mut why = String::new();
    for r in covering {
        if !r.window_open {
            why = format!(
                "The maintenance window of the policy \"{}\" is closed.",
                r.name
            );
        } else if r.used_today >= r.max_per_day {
            why = format!(
                "The policy \"{}\" has approved {} in the last 24 hours, which is its limit.",
                r.name, r.used_today
            );
        } else {
            return Verdict::Policy {
                id: r.id,
                name: r.name.clone(),
                until: r.closes_at,
            };
        }
    }
    person(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(environment: Option<&str>, criticality: &str) -> Host {
        Host {
            environment: environment.map(str::to_owned),
            criticality: criticality.into(),
            groups: vec![Uuid::from_u128(7)],
        }
    }

    fn rule(name: &str, mode: Mode) -> Rule {
        Rule {
            id: Uuid::from_u128(1),
            name: name.into(),
            mode,
            group: None,
            environment: Some("staging".into()),
            window_open: true,
            closes_at: None,
            max_per_day: 2,
            used_today: 0,
        }
    }

    fn verdict(h: &Host, services: &[&str], rules: &[Rule]) -> Verdict {
        let services: Vec<String> = services.iter().map(|s| (*s).to_owned()).collect();
        let (risk, why) = restart_risk(h, &services);
        decide(risk, why.as_deref(), h, rules)
    }

    fn by_policy(v: &Verdict) -> bool {
        matches!(v, Verdict::Policy { .. })
    }

    #[test]
    fn without_a_policy_a_person_decides() {
        let v = verdict(&host(Some("staging"), "low"), &["nginx"], &[]);
        assert_eq!(v, Verdict::Person { why: None });
    }

    #[test]
    fn high_risk_is_never_approved_by_a_policy() {
        let mut any = rule("all", Mode::Autonomous);
        any.environment = None;
        let rules = [any];
        for (h, s) in [
            (host(None, "low"), "nginx"),
            (host(Some("production"), "low"), "nginx"),
            (host(Some("prod-eu"), "low"), "nginx"),
            (host(Some("eu-prod"), "low"), "nginx"),
            (host(Some("dr"), "low"), "nginx"),
            (host(Some("staging"), "high"), "nginx"),
            (host(Some("staging"), "critical"), "nginx"),
            (host(Some("staging"), "unheard-of"), "nginx"),
            (host(Some("staging"), "low"), "postgresql@16-main"),
            (host(Some("staging"), "low"), "redis-server"),
            (host(Some("staging"), "low"), "sshd"),
        ] {
            let v = verdict(&h, &["crond", s], &rules);
            assert!(
                matches!(v, Verdict::Person { why: Some(_) }),
                "{h:?} {s}: {v:?}"
            );
        }
        assert!(by_policy(&verdict(
            &host(Some("staging"), "medium"),
            &["nginx"],
            &rules
        )));
    }

    #[test]
    fn production_is_recognised_in_any_part_of_the_name() {
        for e in [
            "prod",
            "production",
            "prd",
            "live",
            "dr",
            "eu_prod",
            "eu-prd",
            "eu-live",
            "eu-prod-1",
            "prod1",
            "live2",
            "euprod",
            "disaster-recovery",
            "nonprod-dr",
        ] {
            assert!(is_production(e), "{e}");
        }
        for e in [
            "staging",
            "test",
            "dev",
            "non-prod",
            "nonprod",
            "pre-prod",
            "preprod",
            "preproduction",
            "delivery",
            "drill",
        ] {
            assert!(!is_production(e), "{e}");
        }
    }

    #[test]
    fn databases_and_access_services_are_recognised() {
        for s in [
            "mongodb",
            "mongod",
            "oracle-xe",
            "zookeeper",
            "memcached",
            "slapd",
            "snap.mysql.mysqld",
            "mssql-server",
            "etcd",
            "ssh",
            "confluent-kafka",
            "openvpn-server@office",
            "postgresql@16-main",
        ] {
            assert!(sensitive_service(s), "{s}");
        }
        for s in [
            "nginx", "httpd", "php-fpm", "crond", "chronyd", "rsyslog", "postfix",
        ] {
            assert!(!sensitive_service(s), "{s}");
        }
    }

    #[test]
    fn the_strictest_policy_wins() {
        let h = host(Some("staging"), "low");
        let auto = rule("auto", Mode::Autonomous);
        let ask = rule("ask", Mode::Approval);
        let stop = rule("freeze", Mode::Recommend);
        assert!(by_policy(&verdict(
            &h,
            &["nginx"],
            std::slice::from_ref(&auto)
        )));
        let v = verdict(&h, &["nginx"], &[auto.clone(), ask.clone()]);
        assert!(matches!(v, Verdict::Person { why: Some(_) }));
        let v = verdict(&h, &["nginx"], &[auto, ask, stop]);
        assert_eq!(
            v,
            Verdict::Blocked {
                name: "freeze".into()
            }
        );
    }

    #[test]
    fn a_runbook_is_no_way_around_the_rules_for_restarts() {
        let h = host(Some("staging"), "low");
        let auto = || vec![rule("runbooks", Mode::Autonomous)];
        let with = |restarts| verdict(&h, &["nginx"], &runbook_rules(auto(), restarts));
        assert!(by_policy(&with(vec![])));
        assert!(!by_policy(&with(vec![rule("ask", Mode::Approval)])));
        assert!(matches!(
            with(vec![rule("freeze", Mode::Recommend)]),
            Verdict::Blocked { .. }
        ));
        let only = runbook_rules(vec![], vec![rule("restarts", Mode::Autonomous)]);
        assert!(!by_policy(&verdict(&h, &["nginx"], &only)));
    }

    #[test]
    fn a_policy_covers_only_its_group_and_environment() {
        let mut r = rule("auto", Mode::Autonomous);
        assert!(!by_policy(&verdict(
            &host(Some("test"), "low"),
            &["nginx"],
            &[r.clone()]
        )));
        r.group = Some(Uuid::from_u128(8));
        assert!(!by_policy(&verdict(
            &host(Some("staging"), "low"),
            &["nginx"],
            &[r.clone()]
        )));
        r.group = Some(Uuid::from_u128(7));
        assert!(by_policy(&verdict(
            &host(Some("staging"), "low"),
            &["nginx"],
            &[r]
        )));
    }

    #[test]
    fn limits_hand_over_to_a_person() {
        let h = host(Some("staging"), "low");
        let mut r = rule("auto", Mode::Autonomous);
        r.used_today = 2;
        assert!(!by_policy(&verdict(&h, &["nginx"], &[r.clone()])));
        r.used_today = 1;
        r.window_open = false;
        assert!(!by_policy(&verdict(&h, &["nginx"], &[r.clone()])));
        // Another policy still has room.
        assert!(by_policy(&verdict(
            &h,
            &["nginx"],
            &[r, rule("b", Mode::Autonomous)]
        )));
    }

    #[test]
    fn a_freeze_on_one_host_blocks_the_whole_job() {
        let rules = [rule("freeze", Mode::Recommend)];
        let hosts = [host(Some("test"), "low"), host(Some("staging"), "low")];
        assert!(blocked(&rules, &hosts).is_some());
        assert!(blocked(&rules, &hosts[..1]).is_none());
    }
}
