//! Forwarding of the audit log to a syslog server: the setting, the records
//! that wait, and how one record looks on the wire.

use invoker_database::DbResult;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::AuditRecord;

/// Longer messages lose their details: many receivers cut them anyway.
const MAX_BYTES: usize = 32 * 1024;
/// UDP has to fit into one datagram.
const MAX_BYTES_UDP: usize = 8 * 1024;
/// Facility 13, "log audit".
const FACILITY: u8 = 13;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub enabled: bool,
    /// Name or IP address.
    pub host: String,
    pub port: i32,
    /// `tls`, `tcp` or `udp`.
    pub transport: String,
    /// `json` or `cef`.
    pub format: String,
    /// `newline` or `octet` (RFC 5425 octet counting); not used for UDP.
    pub framing: String,
    /// CA certificates in PEM form, trusted in addition to the system's.
    #[serde(default)]
    pub ca_pem: Option<String>,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Status {
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_sent_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub failing_since: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    /// Records that wait.
    pub waiting: i64,
}

impl Destination {
    pub fn validate(&self) -> Result<(), String> {
        let host_ok = !self.host.is_empty()
            && self.host.len() <= 253
            && self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'));
        if !host_ok {
            return Err("host must be a name or an IP address, without scheme or port".into());
        }
        if !(1..=65535).contains(&self.port) {
            return Err("port must be between 1 and 65535".into());
        }
        for (what, value, known) in [
            ("transport", &self.transport, &["tls", "tcp", "udp"][..]),
            ("format", &self.format, &["json", "cef"]),
            ("framing", &self.framing, &["newline", "octet"]),
        ] {
            if !known.contains(&value.as_str()) {
                return Err(format!("{what} must be one of {}", known.join(", ")));
            }
        }
        if self.ca_pem.as_ref().is_some_and(|p| p.len() > 65536) {
            return Err("the CA certificates are larger than 64 KB".into());
        }
        Ok(())
    }

    pub fn udp(&self) -> bool {
        self.transport == "udp"
    }
}

pub async fn get<'e>(db: impl PgExecutor<'e>) -> DbResult<Option<Destination>> {
    Ok(sqlx::query_as(
        "SELECT enabled, host, port, transport, format, framing, ca_pem FROM audit_forwarding",
    )
    .fetch_optional(db)
    .await?)
}

pub async fn status<'e>(db: impl PgExecutor<'e>) -> DbResult<Option<Status>> {
    Ok(sqlx::query_as(
        "SELECT last_sent_at, failing_since, last_error, \
           (SELECT count(*) FROM audit_outbox) AS waiting FROM audit_forwarding",
    )
    .fetch_optional(db)
    .await?)
}

pub async fn set<'e>(db: impl PgExecutor<'e>, d: &Destination) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO audit_forwarding (enabled, host, port, transport, format, framing, ca_pem) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled, host = EXCLUDED.host, \
           port = EXCLUDED.port, transport = EXCLUDED.transport, format = EXCLUDED.format, \
           framing = EXCLUDED.framing, ca_pem = EXCLUDED.ca_pem, updated_at = now(), \
           failing_since = NULL, last_error = NULL, alerted = FALSE",
    )
    .bind(d.enabled)
    .bind(&d.host)
    .bind(d.port)
    .bind(&d.transport)
    .bind(&d.format)
    .bind(&d.framing)
    .bind(&d.ca_pem)
    .execute(db)
    .await?;
    Ok(())
}

/// Lock the setting, so that one worker sends at a time. `None` while
/// another one does, or without a setting.
pub async fn claim(conn: &mut PgConnection) -> DbResult<Option<Destination>> {
    Ok(sqlx::query_as(
        "SELECT enabled, host, port, transport, format, framing, ca_pem FROM audit_forwarding \
         FOR NO KEY UPDATE SKIP LOCKED",
    )
    .fetch_optional(conn)
    .await?)
}

/// The oldest records that wait, and the ids to remove once they are sent
/// (also of records that retention has deleted meanwhile).
pub async fn waiting(
    conn: &mut PgConnection,
    limit: i64,
) -> DbResult<(Vec<i64>, Vec<AuditRecord>)> {
    let ids: Vec<i64> =
        sqlx::query_scalar("SELECT audit_id FROM audit_outbox ORDER BY audit_id LIMIT $1")
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
    let records = sqlx::query_as(
        "SELECT id, occurred_at, actor_type, actor_id, actor_name, action, target_type, target_id, \
         outcome, host(client_ip) AS client_ip, request_id, details FROM audit_logs \
         WHERE id = ANY($1) ORDER BY id",
    )
    .bind(&ids)
    .fetch_all(conn)
    .await?;
    Ok((ids, records))
}

pub async fn sent(conn: &mut PgConnection, ids: &[i64]) -> DbResult<()> {
    sqlx::query("DELETE FROM audit_outbox WHERE audit_id = ANY($1)")
        .bind(ids)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE audit_forwarding SET last_sent_at = now(), failing_since = NULL, \
           last_error = NULL, alerted = FALSE",
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a failure. True once per outage, when it has lasted `alert_after`.
pub async fn failed(
    conn: &mut PgConnection,
    error: &str,
    alert_after: time::Duration,
) -> DbResult<bool> {
    let error: String = error.chars().take(500).collect();
    let alert: Option<bool> = sqlx::query_scalar(
        "UPDATE audit_forwarding f SET last_error = $1, failing_since = COALESCE(f.failing_since, now()), \
           alerted = f.alerted OR COALESCE(f.failing_since <= now() - $2, FALSE) \
         FROM (SELECT alerted FROM audit_forwarding) old \
         RETURNING f.alerted AND NOT old.alerted",
    )
    .bind(error)
    .bind(alert_after)
    .fetch_optional(conn)
    .await?
    .flatten();
    Ok(alert.unwrap_or(false))
}

/// After forwarding was turned off, records from before are still tried for
/// a day. Returns how many were given up.
pub async fn give_up<'e>(db: impl PgExecutor<'e>) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM audit_outbox WHERE EXISTS (SELECT 1 FROM audit_forwarding \
           WHERE NOT enabled AND updated_at < now() - interval '1 day')",
    )
    .execute(db)
    .await?
    .rows_affected())
}

/// Printable ASCII without spaces, for the syslog header.
fn token(s: &str, max: usize) -> String {
    let t: String = s.chars().filter(char::is_ascii_graphic).take(max).collect();
    if t.is_empty() { "-".into() } else { t }
}

/// One RFC 5424 message, on one line.
pub fn message(r: &AuditRecord, d: &Destination, hostname: &str, version: &str) -> String {
    // Informational, or a warning for what failed or was refused.
    let severity = if r.outcome == "success" { 6 } else { 4 };
    let header = format!(
        "<{}>1 {} {} invoker-patch - {} -",
        FACILITY * 8 + severity,
        r.occurred_at
            .format(&Rfc3339)
            .unwrap_or_else(|_| "-".into()),
        token(hostname, 255),
        token(&r.action, 32),
    );
    let body = |details: bool| {
        if d.format == "cef" {
            cef(r, version, details)
        } else {
            json(r, details)
        }
    };
    let max = if d.udp() { MAX_BYTES_UDP } else { MAX_BYTES };
    let full = body(true);
    let text = if header.len() + 1 + full.len() <= max {
        full
    } else {
        body(false)
    };
    format!("{header} {text}")
}

fn json(r: &AuditRecord, details: bool) -> String {
    let mut v = serde_json::to_value(r).unwrap_or_default();
    if !details {
        v["details"] = serde_json::json!({ "omitted": "too long" });
    }
    // serde_json escapes control characters, so this is one line.
    v.to_string()
}

/// ArcSight Common Event Format.
fn cef(r: &AuditRecord, version: &str, details: bool) -> String {
    // In the header `|` and `\` are escaped, in the extension `=` and `\`.
    let head = |s: &str| one_line(s).replace('\\', "\\\\").replace('|', "\\|");
    let ext = |s: &str| one_line(s).replace('\\', "\\\\").replace('=', "\\=");
    let severity = if r.outcome == "success" { 3 } else { 6 };
    let mut out = format!(
        "CEF:0|Invoker|Invoker Patch|{}|{}|{}|{severity}|rt={} externalId={} outcome={} act={}",
        head(version),
        head(&r.action),
        head(&r.action),
        r.occurred_at.unix_timestamp_nanos() / 1_000_000,
        r.id,
        ext(&r.outcome),
        ext(&r.action),
    );
    let text = if details {
        r.details.to_string()
    } else {
        "omitted: too long".into()
    };
    for (label, key, value) in [
        ("", "suser", r.actor_name.as_deref()),
        ("", "src", r.client_ip.as_deref()),
        ("actorType", "cs1", Some(r.actor_type.as_str())),
        ("targetType", "cs2", r.target_type.as_deref()),
        ("targetId", "cs3", r.target_id.as_deref()),
        ("requestId", "cs4", r.request_id.as_deref()),
        ("", "msg", Some(text.as_str())),
    ] {
        if let Some(value) = value {
            if !label.is_empty() {
                out.push_str(&format!(" {key}Label={label}"));
            }
            out.push_str(&format!(" {key}={}", ext(value)));
        }
    }
    out
}

fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(details: serde_json::Value) -> AuditRecord {
        AuditRecord {
            id: 42,
            occurred_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
            actor_type: "user".into(),
            actor_id: None,
            actor_name: Some("eve\n<13>1 forged|a=b\\".into()),
            action: "patch_job.approve".into(),
            target_type: Some("patch_job".into()),
            target_id: Some("7".into()),
            outcome: "denied".into(),
            client_ip: Some("10.0.0.9".into()),
            request_id: None,
            details,
        }
    }

    fn to(transport: &str, format: &str) -> Destination {
        Destination {
            enabled: true,
            host: "siem.example.com".into(),
            port: 6514,
            transport: transport.into(),
            format: format.into(),
            framing: "newline".into(),
            ca_pem: None,
        }
    }

    #[test]
    fn a_name_cannot_forge_a_second_message() {
        let r = record(serde_json::json!({ "note": "line\nbreak" }));
        for format in ["json", "cef"] {
            let m = message(&r, &to("tcp", format), "patch 01\n", "0.6.0");
            assert!(!m.contains(char::is_control), "{m:?}");
            let head = "<108>1 2027-01-15T08:00:00Z patch01 invoker-patch - patch_job.approve - ";
            assert!(m.starts_with(head), "{m}");
        }
        let m = message(&r, &to("tcp", "json"), "h", "1");
        let v: serde_json::Value =
            serde_json::from_str(m.splitn(8, ' ').last().expect("body")).expect("json");
        assert_eq!(v["actor_name"], "eve\n<13>1 forged|a=b\\");
        let m = message(&r, &to("tcp", "cef"), "h", "1|2");
        assert!(m.contains("CEF:0|Invoker|Invoker Patch|1\\|2|patch_job.approve|"));
        assert!(
            m.contains("suser=eve <13>1 forged|a\\=b\\\\ src=10.0.0.9"),
            "{m}"
        );
    }

    #[test]
    fn long_details_are_left_out() {
        let r = record(serde_json::json!({ "x": "y".repeat(10_000) }));
        assert!(message(&r, &to("tcp", "json"), "h", "1").len() > 10_000);
        for format in ["json", "cef"] {
            let m = message(&r, &to("udp", format), "h", "1");
            assert!(m.len() < 1000 && m.contains("too long"), "{m}");
        }
    }
}
