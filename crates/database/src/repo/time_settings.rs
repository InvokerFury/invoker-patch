//! How times are written, and the comparison of the clock with time servers.

use serde::{Deserialize, Serialize};
use sqlx::PgExecutor;
use time::OffsetDateTime;

use crate::DbResult;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct TimeDisplay {
    /// IANA name, such as `Asia/Jakarta`.
    pub timezone: String,
    /// `iso` (2026-12-28), `dmy` (28/12/2026) or `text` (28 Dec 2026).
    pub date_format: String,
    /// 2:30 PM instead of 14:30.
    pub hour12: bool,
}

#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
pub struct TimeSettings {
    #[sqlx(flatten)]
    pub display: TimeDisplay,
    /// system, custom or off.
    pub ntp_source: String,
    pub ntp_servers: Vec<String>,
    pub poll_minutes: i32,
    pub check_asked_at: OffsetDateTime,
}

/// The last comparison on one machine.
#[derive(Clone, Debug, Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct ClockCheck {
    pub machine: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub checked_at: OffsetDateTime,
    /// Milliseconds that the clock is ahead; negative: behind; `null` when no
    /// time server answered.
    pub offset_ms: Option<f64>,
    /// For each server: `server`, `offset_ms`, `delay_ms`, `stratum`, `error`.
    pub answers: serde_json::Value,
}

pub async fn get<'e>(ex: impl PgExecutor<'e>) -> DbResult<TimeSettings> {
    Ok(sqlx::query_as(
        "SELECT timezone, date_format, hour12, ntp_source, ntp_servers, poll_minutes, check_asked_at \
         FROM time_settings",
    )
    .fetch_one(ex)
    .await?)
}

/// Replaces the settings and asks for a comparison.
pub async fn set<'e>(ex: impl PgExecutor<'e>, s: &TimeSettings) -> DbResult<()> {
    sqlx::query(
        "UPDATE time_settings SET timezone = $1, date_format = $2, hour12 = $3, ntp_source = $4, \
           ntp_servers = $5, poll_minutes = $6, check_asked_at = now(), updated_at = now()",
    )
    .bind(&s.display.timezone)
    .bind(&s.display.date_format)
    .bind(s.display.hour12)
    .bind(&s.ntp_source)
    .bind(&s.ntp_servers)
    .bind(s.poll_minutes)
    .execute(ex)
    .await?;
    Ok(())
}

/// Every worker compares its clock within seconds.
pub async fn ask_check<'e>(ex: impl PgExecutor<'e>) -> DbResult<()> {
    sqlx::query("UPDATE time_settings SET check_asked_at = now()")
        .execute(ex)
        .await?;
    Ok(())
}

pub async fn checks<'e>(ex: impl PgExecutor<'e>) -> DbResult<Vec<ClockCheck>> {
    Ok(sqlx::query_as(
        "SELECT machine, checked_at, offset_ms, answers FROM clock_checks ORDER BY machine",
    )
    .fetch_all(ex)
    .await?)
}

pub async fn record<'e>(
    ex: impl PgExecutor<'e>,
    machine: &str,
    offset_ms: Option<f64>,
    answers: &serde_json::Value,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO clock_checks (machine, offset_ms, answers) VALUES ($1, $2, $3) \
         ON CONFLICT (machine) DO UPDATE SET checked_at = now(), offset_ms = EXCLUDED.offset_ms, \
           answers = EXCLUDED.answers",
    )
    .bind(machine)
    .bind(offset_ms)
    .bind(answers)
    .execute(ex)
    .await?;
    Ok(())
}

/// Forget machines that have no worker any more: nothing for three
/// intervals, or all of them when nothing is compared. After a change, which
/// may have made the interval shorter, each has some minutes to compare.
pub async fn forget<'e>(ex: impl PgExecutor<'e>, s: &TimeSettings) -> DbResult<()> {
    sqlx::query(
        "DELETE FROM clock_checks WHERE $1 OR (checked_at < now() - make_interval(mins => 3 * $2 + 5) \
           AND (SELECT check_asked_at FROM time_settings) < now() - interval '5 minutes')",
    )
    .bind(s.ntp_source == "off")
    .bind(s.poll_minutes)
    .execute(ex)
    .await?;
    Ok(())
}

/// Read the settings and write times that way in this process.
pub async fn apply<'e>(ex: impl PgExecutor<'e>) -> DbResult<TimeSettings> {
    let s = get(ex).await?;
    let d = &s.display;
    match invoker_localtime::Format::new(&d.timezone, &d.date_format, d.hour12) {
        Some(f) => invoker_localtime::set(f),
        None => tracing::error!(zone = %d.timezone, "the stored time zone is not known"),
    }
    Ok(s)
}
