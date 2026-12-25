//! Forwarding of the audit log to a syslog server: the setting, the records
//! that wait, and how one record looks on the wire.

use invoker_database::DbResult;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{Actor, AuditEvent, AuditRecord};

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

const COLUMNS: &str = "enabled, host, port, transport, format, framing, ca_pem";

pub async fn get<'e>(db: impl PgExecutor<'e>) -> DbResult<Option<Destination>> {
    let sql = format!("SELECT {COLUMNS} FROM audit_forwarding WHERE current");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_optional(db)
        .await?)
}

pub async fn status<'e>(db: impl PgExecutor<'e>) -> DbResult<Option<Status>> {
    Ok(sqlx::query_as(
        "SELECT last_sent_at, failing_since, last_error, \
           (SELECT count(*) FROM audit_outbox o WHERE o.destination_id = f.id) AS waiting \
         FROM audit_forwarding f WHERE current",
    )
    .fetch_optional(db)
    .await?)
}

/// Change the destination and record `event`. The record goes to the old
/// destination if that was in use, and to the new one if that is.
pub async fn change(
    conn: &mut PgConnection,
    new: &Destination,
    actor: &Actor,
    event: &AuditEvent,
) -> DbResult<()> {
    // Waits for transactions that have just written an audit record.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('audit_forwarding'))")
        .execute(&mut *conn)
        .await?;
    let old = get(&mut *conn).await?;
    let was_enabled = old.as_ref().is_some_and(|o| o.enabled);
    if was_enabled {
        crate::record(&mut *conn, actor, event).await?;
    }
    let same_place = old.as_ref().is_some_and(|o| {
        Destination {
            enabled: new.enabled,
            ..o.clone()
        } == *new
    });
    if same_place {
        sqlx::query(
            "UPDATE audit_forwarding SET enabled = $1, updated_at = now(), \
               failing_since = NULL, last_error = NULL, alerted = FALSE WHERE current",
        )
        .bind(new.enabled)
        .execute(&mut *conn)
        .await?;
    } else {
        let retired: Option<i64> = sqlx::query_scalar(
            "UPDATE audit_forwarding SET current = FALSE, updated_at = now() WHERE current \
             RETURNING id",
        )
        .fetch_optional(&mut *conn)
        .await?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO audit_forwarding (enabled, host, port, transport, format, framing, ca_pem) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
        )
        .bind(new.enabled)
        .bind(&new.host)
        .bind(new.port)
        .bind(&new.transport)
        .bind(&new.format)
        .bind(&new.framing)
        .bind(&new.ca_pem)
        .fetch_one(&mut *conn)
        .await?;
        if new.enabled {
            // The old address may be wrong: what waits goes to both.
            sqlx::query(
                "INSERT INTO audit_outbox (destination_id, audit_id) \
                 SELECT $1, audit_id FROM audit_outbox WHERE destination_id = $2",
            )
            .bind(id)
            .bind(retired)
            .execute(&mut *conn)
            .await?;
        }
    }
    if !was_enabled {
        crate::record(&mut *conn, actor, event).await?;
    }
    Ok(())
}

/// A destination for which this transaction is the only sender.
#[derive(FromRow)]
pub struct Claimed {
    pub id: i64,
    #[sqlx(flatten)]
    pub destination: Destination,
}

/// The current destination, or the earlier one that was tried longest ago.
/// `None` without one, or while another worker sends. No row is locked, so
/// the setting can be changed during a slow delivery.
pub async fn claim(conn: &mut PgConnection, current: bool) -> DbResult<Option<Claimed>> {
    let free: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext('audit_sender'), $1)")
            .bind(i32::from(current))
            .fetch_one(&mut *conn)
            .await?;
    if !free {
        return Ok(None);
    }
    let sql = format!(
        "SELECT id, {COLUMNS} FROM audit_forwarding f WHERE current = $1 \
           AND EXISTS (SELECT 1 FROM audit_outbox o WHERE o.destination_id = f.id) \
         ORDER BY last_tried_at NULLS FIRST LIMIT 1"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(current)
        .fetch_optional(conn)
        .await?)
}

/// The oldest records that wait, and the ids to remove once they are sent
/// (also of records that retention has deleted meanwhile).
pub async fn waiting(
    conn: &mut PgConnection,
    destination: i64,
    limit: i64,
) -> DbResult<(Vec<i64>, Vec<AuditRecord>)> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT audit_id FROM audit_outbox WHERE destination_id = $1 ORDER BY audit_id LIMIT $2",
    )
    .bind(destination)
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

pub async fn sent(conn: &mut PgConnection, destination: i64, ids: &[i64]) -> DbResult<()> {
    sqlx::query("DELETE FROM audit_outbox WHERE destination_id = $1 AND audit_id = ANY($2)")
        .bind(destination)
        .bind(ids)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE audit_forwarding SET last_sent_at = now(), last_tried_at = now(), \
           failing_since = NULL, last_error = NULL, alerted = FALSE WHERE id = $1",
    )
    .bind(destination)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a failure. True once per outage of the destination in use, when it
/// has lasted `alert_after`.
pub async fn failed(
    conn: &mut PgConnection,
    destination: i64,
    error: &str,
    alert_after: time::Duration,
) -> DbResult<bool> {
    let error: String = error.chars().take(500).collect();
    sqlx::query(
        "UPDATE audit_forwarding SET last_error = $2, last_tried_at = now(), \
           failing_since = COALESCE(failing_since, now()) WHERE id = $1",
    )
    .bind(destination)
    .bind(error)
    .execute(&mut *conn)
    .await?;
    let alert = sqlx::query(
        "UPDATE audit_forwarding SET alerted = TRUE WHERE id = $1 AND current AND enabled \
           AND NOT alerted AND failing_since <= now() - $2",
    )
    .bind(destination)
    .bind(alert_after)
    .execute(conn)
    .await?;
    Ok(alert.rows_affected() == 1)
}

/// A destination that is no longer used is still tried for a day. Returns how
/// many records were given up.
pub async fn give_up(conn: &mut PgConnection) -> DbResult<u64> {
    let lost = sqlx::query(
        "DELETE FROM audit_outbox o USING audit_forwarding f WHERE f.id = o.destination_id \
           AND NOT (f.current AND f.enabled) AND f.updated_at < now() - interval '1 day'",
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query(
        "DELETE FROM audit_forwarding f WHERE NOT current \
           AND NOT EXISTS (SELECT 1 FROM audit_outbox o WHERE o.destination_id = f.id)",
    )
    .execute(conn)
    .await?;
    Ok(lost)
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
        // The RFC allows six digits after the second.
        r.occurred_at
            .replace_microsecond(r.occurred_at.microsecond())
            .unwrap_or(r.occurred_at)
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
    fn the_time_has_at_most_six_digits() {
        let mut r = record(serde_json::Value::Null);
        r.occurred_at += time::Duration::nanoseconds(123_456_789);
        let m = message(&r, &to("tcp", "json"), "h", "1");
        assert!(m.starts_with("<108>1 2027-01-15T08:00:00.123456Z "), "{m}");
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
