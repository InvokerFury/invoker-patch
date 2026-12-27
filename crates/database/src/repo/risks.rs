//! Risk register. People rate and decide; accepting a risk needs a second
//! person, and holds until its review.

use invoker_compliance::Framework;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use super::frameworks::{Link, day};
use crate::{DbError, DbResult};

/// Open risks of one customer. A register that nobody can read helps nobody.
pub const MAX_OPEN: i64 = 1000;

/// Likelihood times impact, in words. Also in docs/operations/risks.md.
pub fn level(score: i16) -> &'static str {
    match score {
        ..=4 => "low",
        5..=9 => "medium",
        10..=15 => "high",
        _ => "critical",
    }
}

#[derive(Clone, Debug, Serialize, FromRow)]
struct Row {
    id: Uuid,
    number: i32,
    title: String,
    asset: String,
    threat: String,
    vulnerability: String,
    likelihood: i16,
    impact: i16,
    measures: String,
    residual_likelihood: Option<i16>,
    residual_impact: Option<i16>,
    treatment: Option<String>,
    reason: String,
    plan: String,
    owner_id: Option<Uuid>,
    owner_name: Option<String>,
    review_on: Option<Date>,
    creator_name: String,
    created_at: OffsetDateTime,
    judge_id: Option<Uuid>,
    judge_name: String,
    judged_at: OffsetDateTime,
    deciders: Vec<Uuid>,
    approver_name: Option<String>,
    closed_reason: Option<String>,
    closed_at: Option<OffsetDateTime>,
    controls: Json<Vec<Link>>,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct Risk {
    pub id: Uuid,
    pub number: i32,
    pub title: String,
    pub asset: String,
    pub threat: String,
    pub vulnerability: String,
    /// 1 (rare) to 5 (almost certain), before any measure.
    pub likelihood: i16,
    /// 1 (hardly any) to 5 (threatens the organization).
    pub impact: i16,
    /// What is already done about it.
    pub measures: String,
    pub residual_likelihood: Option<i16>,
    pub residual_impact: Option<i16>,
    /// Likelihood times impact with the measures, or before them while
    /// nobody has said what is left.
    pub score: i16,
    /// `low`, `medium`, `high` or `critical`, from `score`.
    pub level: &'static str,
    /// Of the risk before any measure.
    pub inherent_level: &'static str,
    /// `mitigate`, `avoid`, `transfer` or `accept`. Empty: not decided.
    pub treatment: Option<String>,
    pub reason: String,
    pub plan: String,
    pub owner_id: Option<Uuid>,
    pub owner_name: Option<String>,
    #[serde(with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub review_on: Option<Date>,
    pub creator_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    pub judge_id: Option<Uuid>,
    pub judge_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub judged_at: OffsetDateTime,
    /// Who cannot agree to accept it.
    #[serde(skip)]
    pub deciders: Vec<Uuid>,
    /// Who agreed to accept it.
    pub approver_name: Option<String>,
    pub closed_reason: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub closed_at: Option<OffsetDateTime>,
    pub controls: Vec<Link>,
    /// Open, and the day of its review has passed.
    pub overdue: bool,
    /// `closed`, `undecided`, `waiting` (a second person has not agreed),
    /// `needs_review`, `accepted` or `in_treatment`.
    pub state: &'static str,
}

fn state(r: &Row, late: bool) -> &'static str {
    match r.treatment.as_deref() {
        _ if r.closed_at.is_some() => "closed",
        None => "undecided",
        Some("accept") if r.approver_name.is_none() => "waiting",
        Some(_) if late => "needs_review",
        Some("accept") => "accepted",
        Some(_) => "in_treatment",
    }
}

fn risk(r: Row, today: Date) -> Risk {
    let inherent = r.likelihood * r.impact;
    let left = r.residual_likelihood.zip(r.residual_impact);
    let score = left.map_or(inherent, |(l, i)| l * i);
    let overdue = r.closed_at.is_none() && r.review_on.is_some_and(|d| d < today);
    Risk {
        state: state(&r, overdue),
        overdue,
        score,
        level: level(score),
        inherent_level: level(inherent),
        id: r.id,
        number: r.number,
        title: r.title,
        asset: r.asset,
        threat: r.threat,
        vulnerability: r.vulnerability,
        likelihood: r.likelihood,
        impact: r.impact,
        measures: r.measures,
        residual_likelihood: r.residual_likelihood,
        residual_impact: r.residual_impact,
        treatment: r.treatment,
        reason: r.reason,
        plan: r.plan,
        owner_id: r.owner_id,
        owner_name: r.owner_name,
        review_on: r.review_on,
        creator_name: r.creator_name,
        created_at: r.created_at,
        judge_id: r.judge_id,
        judge_name: r.judge_name,
        judged_at: r.judged_at,
        deciders: r.deciders,
        approver_name: r.approver_name,
        closed_reason: r.closed_reason,
        closed_at: r.closed_at,
        controls: r.controls.0,
    }
}

#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct RiskFilter {
    pub framework: Option<Framework>,
    pub control: Option<String>,
    /// Closed ones too.
    #[serde(default)]
    pub closed: bool,
    /// One risk, for the server only.
    #[serde(skip)]
    #[param(ignore)]
    pub id: Option<Uuid>,
}

/// Risks, open ones first and the highest score on top.
pub async fn list(pool: &PgPool, f: &RiskFilter, limit: i64) -> DbResult<Vec<Risk>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT r.id, r.number, r.title, r.asset, r.threat, r.vulnerability, r.likelihood, r.impact, r.measures, \
           r.residual_likelihood, r.residual_impact, r.treatment, r.reason, r.plan, r.owner_id, \
           COALESCE(NULLIF(o.display_name, ''), o.username) AS owner_name, r.review_on, r.creator_name, r.created_at, \
           r.judge_id, r.judge_name, r.judged_at, r.deciders, r.approver_name, r.closed_reason, r.closed_at, \
           (SELECT COALESCE(jsonb_agg(jsonb_build_object('framework', l.framework, 'control', l.control) \
              ORDER BY l.framework, l.control), '[]') FROM risk_controls l WHERE l.risk_id = r.id) AS controls \
         FROM risks r LEFT JOIN users o ON o.id = r.owner_id \
         WHERE ($1::uuid IS NULL OR r.id = $1) AND ($2 OR r.closed_at IS NULL) \
           AND (($3::text IS NULL AND $4::text IS NULL) OR EXISTS (SELECT 1 FROM risk_controls l WHERE l.risk_id = r.id \
             AND ($3 IS NULL OR l.framework = $3) AND ($4 IS NULL OR l.control = $4))) \
         ORDER BY r.closed_at IS NOT NULL, COALESCE(r.residual_likelihood * r.residual_impact, r.likelihood * r.impact) DESC, \
           r.number LIMIT $5",
    )
    .bind(f.id)
    .bind(f.closed || f.id.is_some())
    .bind(f.framework.map(Framework::id))
    .bind(f.control.as_deref())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let today = OffsetDateTime::now_utc().date();
    Ok(rows.into_iter().map(|r| risk(r, today)).collect())
}

pub async fn one(pool: &PgPool, id: Uuid) -> DbResult<Risk> {
    let f = RiskFilter {
        id: Some(id),
        ..RiskFilter::default()
    };
    list(pool, &f, 1).await?.pop().ok_or(DbError::NotFound)
}

pub async fn count(db: impl PgExecutor<'_>, closed: bool) -> DbResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM risks WHERE $1 OR closed_at IS NULL")
            .bind(closed)
            .fetch_one(db)
            .await?,
    )
}

#[derive(Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct RiskStep {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub at: OffsetDateTime,
    pub actor_name: String,
    /// A second person agreed to accept it.
    pub approved: bool,
    /// The entry as it was then.
    #[schema(value_type = Object)]
    pub entry: serde_json::Value,
}

/// Ratings and decisions, the latest first.
pub async fn history(pool: &PgPool, id: Uuid) -> DbResult<Vec<RiskStep>> {
    Ok(sqlx::query_as(
        "SELECT at, actor_name, approved, entry FROM risk_history WHERE risk_id = $1 ORDER BY id DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(pool)
    .await?)
}

#[derive(Clone, Debug)]
pub struct RiskEdit {
    pub title: String,
    pub asset: String,
    pub threat: String,
    pub vulnerability: String,
    pub likelihood: i16,
    pub impact: i16,
    pub measures: String,
    pub residual: Option<(i16, i16)>,
    pub treatment: Option<&'static str>,
    pub reason: String,
    pub plan: String,
    pub owner_id: Option<Uuid>,
    pub review_on: Option<Date>,
    pub closed_reason: Option<String>,
    pub controls: Vec<(Framework, &'static str)>,
}

impl RiskEdit {
    /// Nothing changes that somebody decided or agreed to. As in `update`.
    pub fn same_decision(&self, r: &Risk) -> bool {
        (&self.title, &self.asset, &self.threat, &self.vulnerability)
            == (&r.title, &r.asset, &r.threat, &r.vulnerability)
            && (self.likelihood, self.impact) == (r.likelihood, r.impact)
            && self.residual == r.residual_likelihood.zip(r.residual_impact)
            && (&self.measures, &self.reason) == (&r.measures, &r.reason)
            && self.treatment == r.treatment.as_deref()
            && self.review_on == r.review_on
            && self.closed_reason == r.closed_reason
    }
}

/// One at a time adds or opens a risk, for its number and the limit.
pub async fn lock(conn: &mut PgConnection) -> DbResult<()> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('risks.number'), hashtext(COALESCE(invoker_tenant_id()::text, '')))",
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Add a risk, and return its id and number. Numbers have no gaps. Needs
/// `lock`.
pub async fn add(
    conn: &mut PgConnection,
    e: &RiskEdit,
    user: (Uuid, &str),
) -> DbResult<(Uuid, i32)> {
    let new: (Uuid, i32) = sqlx::query_as(
        "INSERT INTO risks (number, title, asset, threat, vulnerability, likelihood, impact, measures, \
           residual_likelihood, residual_impact, treatment, reason, plan, owner_id, review_on, creator_name, judge_id, judge_name, deciders) \
         SELECT 1 + COALESCE((SELECT max(number) FROM risks), 0), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, \
           $13, $14, $16, $15::uuid, $16, ARRAY[$15::uuid] RETURNING id, number",
    )
    .bind(&e.title)
    .bind(&e.asset)
    .bind(&e.threat)
    .bind(&e.vulnerability)
    .bind(e.likelihood)
    .bind(e.impact)
    .bind(&e.measures)
    .bind(e.residual.map(|r| r.0))
    .bind(e.residual.map(|r| r.1))
    .bind(e.treatment)
    .bind(&e.reason)
    .bind(&e.plan)
    .bind(e.owner_id)
    .bind(e.review_on)
    .bind(user.0)
    .bind(user.1)
    .fetch_one(&mut *conn)
    .await
    .map_err(DbError::classify)?;
    link(conn, new.0, &e.controls).await?;
    Ok(new)
}

/// Change a risk. Another rating or decision is a new judgement, and has to
/// be agreed to again. The plan, the owner and the controls are not part of
/// what was agreed to.
pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    e: &RiskEdit,
    user: (Uuid, &str),
) -> DbResult<()> {
    let done = sqlx::query(
        "UPDATE risks r SET title = $2, asset = $3, threat = $4, vulnerability = $5, likelihood = $6, impact = $7, \
           measures = $8, residual_likelihood = $9, residual_impact = $10, treatment = $11, reason = $12, plan = $13, \
           owner_id = $14, review_on = $15, closed_reason = $16, \
           closed_at = CASE WHEN $16 IS NULL THEN NULL ELSE COALESCE(r.closed_at, now()) END, \
           judged_at = CASE WHEN n.same THEN r.judged_at ELSE now() END, \
           judge_id = CASE WHEN n.same THEN r.judge_id ELSE $17 END, \
           judge_name = CASE WHEN n.same THEN r.judge_name ELSE $18 END, \
           deciders = CASE WHEN n.same THEN r.deciders \
             WHEN r.treatment = 'accept' AND $11 = 'accept' THEN array_append(array_remove(r.deciders, $17), $17) \
             ELSE ARRAY[$17::uuid] END, \
           approver_id = CASE WHEN n.same THEN r.approver_id END, \
           approver_name = CASE WHEN n.same THEN r.approver_name END, \
           approved_at = CASE WHEN n.same THEN r.approved_at END \
         FROM (SELECT (title, asset, threat, vulnerability, likelihood, impact, measures, residual_likelihood, \
             residual_impact, treatment, reason, review_on, closed_reason) IS NOT DISTINCT FROM \
             ($2::text, $3::text, $4::text, $5::text, $6::smallint, $7::smallint, $8::text, $9::smallint, \
             $10::smallint, $11::text, $12::text, $15::date, $16::text) AS same \
           FROM risks WHERE id = $1 FOR UPDATE) n WHERE r.id = $1",
    )
    .bind(id)
    .bind(&e.title)
    .bind(&e.asset)
    .bind(&e.threat)
    .bind(&e.vulnerability)
    .bind(e.likelihood)
    .bind(e.impact)
    .bind(&e.measures)
    .bind(e.residual.map(|r| r.0))
    .bind(e.residual.map(|r| r.1))
    .bind(e.treatment)
    .bind(&e.reason)
    .bind(&e.plan)
    .bind(e.owner_id)
    .bind(e.review_on)
    .bind(&e.closed_reason)
    .bind(user.0)
    .bind(user.1)
    .execute(&mut *conn)
    .await
    .map_err(DbError::classify)?;
    if done.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    link(conn, id, &e.controls).await
}

async fn link(
    conn: &mut PgConnection,
    id: Uuid,
    controls: &[(Framework, &'static str)],
) -> DbResult<()> {
    sqlx::query("DELETE FROM risk_controls WHERE risk_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let of = |f: fn(&(Framework, &'static str)) -> &'static str| -> Vec<&str> {
        controls.iter().map(f).collect()
    };
    sqlx::query(
        "INSERT INTO risk_controls (risk_id, framework, version, control) \
         SELECT DISTINCT $1::uuid, * FROM unnest($2::text[], $3::text[], $4::text[])",
    )
    .bind(id)
    .bind(of(|c| c.0.id()))
    .bind(of(|c| c.0.version()))
    .bind(of(|c| c.1))
    .execute(conn)
    .await?;
    Ok(())
}

/// Who decided to accept the risk. `None` when there is nothing to agree to,
/// when its review is overdue, or when it was changed after `seen`. Locks the
/// risk.
pub async fn waiting(
    conn: &mut PgConnection,
    id: Uuid,
    seen: OffsetDateTime,
) -> DbResult<Option<Vec<Uuid>>> {
    Ok(sqlx::query_scalar(
        "SELECT deciders FROM risks WHERE id = $1 AND treatment = 'accept' AND approved_at IS NULL \
           AND closed_at IS NULL AND review_on >= current_date AND judged_at = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(seen)
    .fetch_optional(conn)
    .await?)
}

pub async fn approve(conn: &mut PgConnection, id: Uuid, user: (Uuid, &str)) -> DbResult<()> {
    sqlx::query(
        "UPDATE risks SET approver_id = $2, approver_name = $3, approved_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(user.0)
    .bind(user.1)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        let of = |scores: &[i16]| scores.iter().map(|s| level(*s)).collect::<Vec<_>>();
        assert_eq!(of(&[1, 4]), ["low", "low"]);
        assert_eq!(of(&[5, 9]), ["medium", "medium"]);
        assert_eq!(of(&[10, 15]), ["high", "high"]);
        assert_eq!(of(&[16, 25]), ["critical", "critical"]);
    }
}
