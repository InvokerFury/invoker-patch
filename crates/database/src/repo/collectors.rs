//! Evidence that the platform collects by itself: figures of one moment,
//! taken from what it really has. A collector without data gives nothing,
//! and no figure says that a control is met.

use invoker_compliance::{Collector, Framework};
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::frameworks::{Fact, NewEvidence, insert};
use crate::DbResult;

/// Evidence is collected again after so many days.
const EVERY_DAYS: i32 = 7;
/// And counts for so many: a week or two without a worker leaves no gap.
const VALID_DAYS: i64 = 30;
/// One collection at a time, also when somebody asks for it.
const LOCK: &str = "frameworks.collect";

const ALL: [Collector; 14] = [
    Collector::Accounts,
    Collector::AuditLog,
    Collector::Benchmarks,
    Collector::Capacity,
    Collector::Certificates,
    Collector::Changes,
    Collector::Incidents,
    Collector::Inventory,
    Collector::Monitoring,
    Collector::NetworkDevices,
    Collector::Patching,
    Collector::Risks,
    Collector::SecurityEvents,
    Collector::Vulnerabilities,
];

struct Source {
    title: &'static str,
    note: &'static str,
    /// How much there is to report about. Nothing is collected at 0.
    any: &'static str,
    /// Label and figure of each line, in this order.
    facts: &'static [(&'static str, &'static str)],
}

const fn source(c: Collector) -> Source {
    match c {
        Collector::Accounts => Source {
            title: "Accounts of this platform",
            note: "Covers users of Invoker only, not accounts on hosts or in other systems.",
            any: "SELECT count(*) FROM users",
            facts: &[
                ("Active users", "SELECT count(*) FROM users WHERE is_active"),
                (
                    "Disabled users",
                    "SELECT count(*) FROM users WHERE NOT is_active",
                ),
                (
                    "Active administrators",
                    "SELECT count(DISTINCT u.id) FROM users u JOIN user_roles r ON r.user_id = u.id \
                     JOIN roles o ON o.id = r.role_id WHERE u.is_active AND o.name = 'administrator'",
                ),
                (
                    "Active users with a password and two-factor sign-in",
                    "SELECT count(*) FROM users u WHERE u.is_active AND u.has_password AND EXISTS \
                     (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)",
                ),
                (
                    "Active users with a password only",
                    "SELECT count(*) FROM users u WHERE u.is_active AND u.has_password AND NOT EXISTS \
                     (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)",
                ),
                (
                    "Active users without a sign-in for 90 days",
                    "SELECT count(*) FROM users WHERE is_active \
                     AND COALESCE(last_login_at, created_at) < now() - interval '90 days'",
                ),
            ],
        },
        Collector::AuditLog => Source {
            title: "Audit log of this platform",
            note: "Covers actions in Invoker only, not logs of hosts or other systems.",
            any: "SELECT count(*) FROM (SELECT 1 FROM audit_logs LIMIT 1) a",
            facts: &[
                (
                    "Entries in the last 30 days",
                    "SELECT count(*) FROM audit_logs WHERE occurred_at > now() - interval '30 days'",
                ),
                (
                    "Of these, refused or failed",
                    "SELECT count(*) FROM audit_logs WHERE occurred_at > now() - interval '30 days' \
                     AND outcome <> 'success'",
                ),
                (
                    "Oldest entry (UTC)",
                    "SELECT to_char(min(occurred_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD') FROM audit_logs",
                ),
            ],
        },
        Collector::Benchmarks => Source {
            title: "CIS benchmark results",
            note: "The latest result of each host and profile.",
            any: "SELECT count(*) FROM benchmark_scans WHERE status = 'completed'",
            facts: &[
                (
                    "Active hosts",
                    "SELECT count(*) FROM agents WHERE status = 'active'",
                ),
                (
                    "Active hosts with a result from the last 90 days",
                    "SELECT count(DISTINCT s.agent_id) FROM benchmark_scans s JOIN agents a ON a.id = s.agent_id \
                     WHERE a.status = 'active' AND s.status = 'completed' AND s.finished_at > now() - interval '90 days'",
                ),
                (
                    "Average score (0 to 100)",
                    "SELECT round(avg(score)::numeric, 1) FROM (SELECT DISTINCT ON (s.agent_id, s.profile) s.score \
                     FROM benchmark_scans s JOIN agents a ON a.id = s.agent_id WHERE a.status = 'active' \
                     AND s.status = 'completed' ORDER BY s.agent_id, s.profile, s.finished_at DESC) l",
                ),
                (
                    "Failed rules",
                    "SELECT COALESCE(sum(failed), 0) FROM (SELECT DISTINCT ON (s.agent_id, s.profile) s.failed \
                     FROM benchmark_scans s JOIN agents a ON a.id = s.agent_id WHERE a.status = 'active' \
                     AND s.status = 'completed' ORDER BY s.agent_id, s.profile, s.finished_at DESC) l",
                ),
            ],
        },
        Collector::Capacity => Source {
            title: "Capacity of hosts",
            note: "Average use over the last 7 days, and the forecast of disks.",
            any: "SELECT count(*) FROM host_metrics_hourly WHERE hour > now() - interval '7 days'",
            facts: &[
                (
                    "Hosts measured in the last 7 days",
                    "SELECT count(DISTINCT agent_id) FROM host_metrics_hourly WHERE hour > now() - interval '7 days'",
                ),
                (
                    "Average processor use (percent)",
                    "SELECT round((sum(cpu_sum) / NULLIF(sum(samples), 0))::numeric, 1) FROM host_metrics_hourly \
                     WHERE hour > now() - interval '7 days'",
                ),
                (
                    "Average memory use (percent)",
                    "SELECT round((sum(memory_sum) / NULLIF(sum(samples), 0))::numeric, 1) FROM host_metrics_hourly \
                     WHERE hour > now() - interval '7 days'",
                ),
                (
                    "Filesystems that are full, or expected to be within 30 days",
                    "SELECT count(*) FROM host_filesystem_forecast f JOIN agents a ON a.id = f.agent_id WHERE a.status = 'active' \
                     AND (f.status = 'full' OR f.full_at < now() + interval '30 days')",
                ),
            ],
        },
        Collector::Certificates => Source {
            title: "TLS certificates under watch",
            note: "Covers the addresses and files that have a check, and no others.",
            any: "SELECT (SELECT count(*) FROM external_checks WHERE enabled AND target->>'kind' = 'certificate' AND checked_at IS NOT NULL) \
                  + (SELECT count(*) FROM service_check_results r JOIN service_checks c ON c.id = r.check_id \
                     JOIN agents a ON a.id = r.agent_id WHERE c.enabled AND a.status = 'active' AND c.probe->>'kind' = 'certificate')",
            facts: &[
                (
                    "Certificates checked from the server",
                    "SELECT count(*) FROM external_checks WHERE enabled AND target->>'kind' = 'certificate' AND checked_at IS NOT NULL",
                ),
                (
                    "Certificates checked on hosts",
                    "SELECT count(*) FROM service_check_results r JOIN service_checks c ON c.id = r.check_id \
                     JOIN agents a ON a.id = r.agent_id WHERE c.enabled AND a.status = 'active' AND c.probe->>'kind' = 'certificate'",
                ),
                (
                    "Checks that fail now",
                    "SELECT (SELECT count(*) FROM external_checks WHERE enabled AND target->>'kind' = 'certificate' AND state = 'failing') \
                     + (SELECT count(*) FROM service_check_results r JOIN service_checks c ON c.id = r.check_id \
                        JOIN agents a ON a.id = r.agent_id WHERE c.enabled AND a.status = 'active' AND c.probe->>'kind' = 'certificate' AND NOT r.ok)",
                ),
                (
                    "Certificates that end within 30 days, or have ended",
                    "SELECT (SELECT count(*) FROM external_checks WHERE enabled AND target->>'kind' = 'certificate' \
                       AND expires_at < now() + interval '30 days') \
                     + (SELECT count(*) FROM service_check_results r JOIN service_checks c ON c.id = r.check_id \
                        JOIN agents a ON a.id = r.agent_id WHERE c.enabled AND a.status = 'active' AND c.probe->>'kind' = 'certificate' AND r.expires_at < now() + interval '30 days')",
                ),
            ],
        },
        Collector::Changes => Source {
            title: "Approved changes",
            note: "Changes made through Invoker in the last 30 days. Changes made by hand are not in it.",
            any: "SELECT count(*) FROM decisions WHERE decided_at > now() - interval '30 days'",
            facts: &[
                (
                    "Decisions",
                    "SELECT count(*) FROM decisions WHERE decided_at > now() - interval '30 days'",
                ),
                (
                    "Approved by a person",
                    "SELECT count(*) FROM decisions WHERE decided_at > now() - interval '30 days' \
                     AND outcome = 'approved' AND basis = 'person'",
                ),
                (
                    "Approved by the person who asked",
                    "SELECT count(*) FROM decisions WHERE decided_at > now() - interval '30 days' \
                     AND outcome = 'approved' AND basis = 'person' AND decided_by = requested_by",
                ),
                (
                    "Approved by a policy",
                    "SELECT count(*) FROM decisions WHERE decided_at > now() - interval '30 days' \
                     AND outcome = 'approved' AND basis = 'policy'",
                ),
                (
                    "Rejected",
                    "SELECT count(*) FROM decisions WHERE decided_at > now() - interval '30 days' AND outcome = 'rejected'",
                ),
            ],
        },
        Collector::Incidents => Source {
            title: "Security incidents",
            note: "Incidents kept in Invoker, of the last 90 days.",
            any: "SELECT count(*) FROM security_incidents WHERE created_at > now() - interval '90 days'",
            facts: &[
                (
                    "Opened",
                    "SELECT count(*) FROM security_incidents WHERE created_at > now() - interval '90 days'",
                ),
                (
                    "Closed with a verdict",
                    "SELECT count(*) FROM security_incidents WHERE closed_at > now() - interval '90 days'",
                ),
                (
                    "Open now",
                    "SELECT count(*) FROM security_incidents WHERE status <> 'closed'",
                ),
                (
                    "Open for more than 7 days",
                    "SELECT count(*) FROM security_incidents WHERE status <> 'closed' AND created_at < now() - interval '7 days'",
                ),
            ],
        },
        Collector::Inventory => Source {
            title: "Inventory of hosts",
            note: "Covers hosts with an agent only.",
            any: "SELECT count(*) FROM agents WHERE status = 'active'",
            facts: &[
                (
                    "Active hosts",
                    "SELECT count(*) FROM agents WHERE status = 'active'",
                ),
                (
                    "With an inventory from the last 7 days",
                    "SELECT count(*) FROM agents WHERE status = 'active' AND last_inventory_at > now() - interval '7 days'",
                ),
                (
                    "Without an environment",
                    "SELECT count(*) FROM agents WHERE status = 'active' AND environment IS NULL",
                ),
                (
                    "Installed packages known",
                    "SELECT count(*) FROM package_inventory p JOIN agents a ON a.id = p.agent_id WHERE a.status = 'active'",
                ),
            ],
        },
        Collector::Monitoring => Source {
            title: "Monitoring of hosts and services",
            note: "What is watched now, and the alerts of the last 30 days.",
            any: "SELECT count(*) FROM host_metrics_latest m JOIN agents a ON a.id = m.agent_id WHERE a.status = 'active' AND m.sampled_at > now() - interval '1 day'",
            facts: &[
                (
                    "Active hosts",
                    "SELECT count(*) FROM agents WHERE status = 'active'",
                ),
                (
                    "Hosts that sent metrics in the last day",
                    "SELECT count(*) FROM host_metrics_latest m JOIN agents a ON a.id = m.agent_id WHERE a.status = 'active' AND m.sampled_at > now() - interval '1 day'",
                ),
                (
                    "Service checks",
                    "SELECT count(*) FROM service_checks WHERE enabled",
                ),
                (
                    "Websites, ports, certificates and domains checked",
                    "SELECT count(*) FROM external_checks WHERE enabled",
                ),
                (
                    "Alerts in the last 30 days",
                    "SELECT count(*) FROM alert_events WHERE recovery_of IS NULL AND created_at > now() - interval '30 days'",
                ),
                (
                    "Alerts not resolved",
                    "SELECT count(*) FROM alert_events WHERE recovery_of IS NULL AND state <> 'resolved'",
                ),
            ],
        },
        Collector::NetworkDevices => Source {
            title: "Network devices",
            note: "Devices read over SNMP. Their rules and settings are not read.",
            any: "SELECT count(*) FROM snmp_devices WHERE enabled AND answered_at IS NOT NULL",
            facts: &[
                (
                    "Devices watched",
                    "SELECT count(*) FROM snmp_devices WHERE enabled",
                ),
                (
                    "That answer now",
                    "SELECT count(*) FROM snmp_devices WHERE enabled AND state = 'ok'",
                ),
                (
                    "Read with SNMP version 3",
                    "SELECT count(*) FROM snmp_devices WHERE enabled AND access->'login'->>'version' = 'v3'",
                ),
            ],
        },
        Collector::Patching => Source {
            title: "Patching of hosts",
            note: "Pending updates now, and patching through Invoker in the last 30 days.",
            any: "SELECT count(*) FROM agents WHERE status = 'active' AND updates_refreshed_at IS NOT NULL",
            facts: &[
                (
                    "Active hosts",
                    "SELECT count(*) FROM agents WHERE status = 'active'",
                ),
                (
                    "Hosts with pending security updates",
                    "SELECT count(*) FROM agents WHERE status = 'active' AND security_update_count > 0",
                ),
                (
                    "Hosts whose updates are not known",
                    "SELECT count(*) FROM agents WHERE status = 'active' AND updates_refreshed_at IS NULL",
                ),
                (
                    "Hosts that need a reboot",
                    "SELECT count(*) FROM agents WHERE status = 'active' AND reboot_required",
                ),
                (
                    "Hosts patched and verified in the last 30 days",
                    "SELECT count(DISTINCT agent_id) FROM patch_job_targets WHERE status = 'verified' \
                     AND finished_at > now() - interval '30 days'",
                ),
            ],
        },
        Collector::Risks => Source {
            title: "Risk register",
            note: "The register as people keep it. It does not show that every risk was found.",
            any: "SELECT count(*) FROM risks",
            facts: &[
                (
                    "Open risks",
                    "SELECT count(*) FROM risks WHERE closed_at IS NULL",
                ),
                // From 10 on, as in `risks::level`.
                (
                    "High or critical with the measures of today",
                    "SELECT count(*) FROM risks WHERE closed_at IS NULL \
                     AND COALESCE(residual_likelihood * residual_impact, likelihood * impact) >= 10",
                ),
                (
                    "Without a decision",
                    "SELECT count(*) FROM risks WHERE closed_at IS NULL AND treatment IS NULL",
                ),
                (
                    "Accepted, with the agreement of a second person",
                    "SELECT count(*) FROM risks WHERE closed_at IS NULL AND approved_at IS NOT NULL",
                ),
                (
                    "Accepted, but nobody else has agreed yet",
                    "SELECT count(*) FROM risks WHERE closed_at IS NULL AND treatment = 'accept' AND approved_at IS NULL",
                ),
                (
                    "With an overdue review",
                    "SELECT count(*) FROM risks WHERE closed_at IS NULL AND review_on < current_date",
                ),
            ],
        },
        Collector::SecurityEvents => Source {
            title: "Security events",
            note: "Events received from connected sources in the last 7 days.",
            any: "SELECT count(*) FROM (SELECT 1 FROM security_events WHERE occurred_at > now() - interval '7 days' LIMIT 1) e",
            facts: &[
                (
                    "Sources that sent events in the last day",
                    "SELECT count(*) FROM security_sources WHERE deleted_at IS NULL AND last_event_at > now() - interval '1 day'",
                ),
                (
                    "Sources that are turned on",
                    "SELECT count(*) FROM security_sources WHERE deleted_at IS NULL AND enabled",
                ),
                (
                    "Events",
                    "SELECT count(*) FROM security_events WHERE occurred_at > now() - interval '7 days'",
                ),
                (
                    "Of these, high or critical",
                    "SELECT count(*) FROM security_events WHERE occurred_at > now() - interval '7 days' \
                     AND severity IN ('high', 'critical')",
                ),
            ],
        },
        Collector::Vulnerabilities => Source {
            title: "Known vulnerabilities on hosts",
            note: "Packages of the distribution compared with its advisories. Not a network scan and not an ASV scan.",
            any: "SELECT count(*) FROM agents WHERE status = 'active' AND assessment_state = 'ok'",
            facts: &[
                (
                    "Active hosts",
                    "SELECT count(*) FROM agents WHERE status = 'active'",
                ),
                (
                    "Hosts assessed in the last 7 days",
                    "SELECT count(*) FROM agents WHERE status = 'active' AND assessment_state = 'ok' \
                     AND assessed_at > now() - interval '7 days'",
                ),
                (
                    "Open findings",
                    "SELECT count(*) FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
                     WHERE a.status = 'active' AND v.resolved_at IS NULL AND v.exception_id IS NULL",
                ),
                (
                    "Of these, past their target date",
                    "SELECT count(*) FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
                     WHERE a.status = 'active' AND v.resolved_at IS NULL AND v.exception_id IS NULL AND v.sla_due_at < now()",
                ),
                (
                    "Of these, known to be exploited (CISA KEV)",
                    "SELECT count(*) FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
                     JOIN cves c ON c.id = v.cve_id WHERE a.status = 'active' AND v.resolved_at IS NULL \
                     AND v.exception_id IS NULL AND c.kev",
                ),
                (
                    "Accepted with an approved exception",
                    "SELECT count(*) FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
                     WHERE a.status = 'active' AND v.resolved_at IS NULL AND v.exception_id IS NOT NULL",
                ),
            ],
        },
    }
}

/// A piece that was collected.
pub struct Stored {
    pub id: Uuid,
    pub title: &'static str,
    pub sha256: String,
}

/// Collect evidence for the customer of the current scope. Only what is due,
/// or with `now` everything. The caller records what was stored in the audit
/// log, in the same transaction.
pub async fn collect(conn: &mut PgConnection, now: bool) -> DbResult<Vec<Stored>> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext($1), hashtext(COALESCE(invoker_tenant_id()::text, '')))",
    )
    .bind(LOCK)
    .execute(&mut *conn)
    .await?;
    let mut stored = vec![];
    for collector in ALL {
        let s = source(collector);
        let id = serde_json::to_value(collector).unwrap_or_default();
        // Somebody who presses twice gets one piece.
        let recent: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM evidence WHERE collector = $1 \
             AND collected_at > now() - CASE WHEN $2 THEN interval '1 hour' ELSE make_interval(days => $3) END)",
        )
        .bind(id.as_str())
        .bind(now)
        .bind(EVERY_DAYS)
        .fetch_one(&mut *conn)
        .await?;
        if recent {
            continue;
        }
        let any: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT ({})::bigint", s.any)))
                .fetch_one(&mut *conn)
                .await?;
        if any == 0 {
            continue;
        }
        let mut facts = Vec::with_capacity(s.facts.len());
        for (label, sql) in s.facts {
            let value: Option<String> =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT ({sql})::text")))
                    .fetch_one(&mut *conn)
                    .await?;
            facts.push(Fact {
                label: (*label).into(),
                value: value.unwrap_or_else(|| "not known".into()),
            });
        }
        let controls: Vec<(Framework, &'static str)> =
            collector.controls().map(|(f, c)| (f, c.number)).collect();
        let e = NewEvidence {
            title: s.title.into(),
            kind: "technical",
            collector: Some(collector),
            note: s.note.into(),
            link: None,
            facts: Some(facts),
            file: None,
            expires_on: (OffsetDateTime::now_utc() + Duration::days(VALID_DAYS)).date(),
            restricted: false,
            creator: (None, "Invoker".into()),
            controls,
        };
        let (id, sha256) = insert(&mut *conn, &e).await?;
        stored.push(Stored {
            id,
            title: s.title,
            sha256,
        });
    }
    Ok(stored)
}
