//! Security frameworks: what people judged about each control, and the
//! evidence for it. See docs/architecture/adr/0019-frameworks.md.

use std::collections::HashMap;

use invoker_compliance::{Collector, Control, Framework};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::{DbError, DbResult, Page, PageRequest};

time::serde::format_description!(pub day, Date, "[year]-[month]-[day]");

/// Evidence that ends within so many days is shown as such.
pub const SOON_DAYS: i32 = 30;

// ---------------------------------------------------------------- controls

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Judgement {
    pub control: String,
    /// `not_assessed`, `not_applicable`, `not_implemented`, `partial`, `implemented` or `needs_review`.
    pub status: String,
    pub statement: String,
    pub plan: String,
    pub owner_id: Option<Uuid>,
    pub owner_name: Option<String>,
    #[serde(with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub tested_on: Option<Date>,
    #[serde(with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub review_on: Option<Date>,
    pub judge_id: Option<Uuid>,
    pub judge_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub judged_at: OffsetDateTime,
    /// Who agreed that the control does not apply.
    pub approver_name: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, FromRow, utoipa::ToSchema)]
pub struct EvidenceCount {
    /// Not expired and not rejected.
    pub valid: i64,
    /// Of these, those that nobody has looked at.
    pub unreviewed: i64,
    pub expired: i64,
    pub rejected: i64,
    /// Valid, and ends within 30 days.
    pub ending: i64,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct ControlState {
    #[serde(flatten)]
    pub control: Control,
    pub judgement: Option<Judgement>,
    pub evidence: EvidenceCount,
    pub open_findings: i64,
    /// What counts: a judgement holds only as long as what it rests on.
    pub counts_as: &'static str,
    /// Why it counts as something else than what was judged.
    pub because: Option<&'static str>,
}

const JUDGEMENTS: &str = "SELECT c.control, c.status, c.statement, c.plan, c.owner_id, \
    COALESCE(NULLIF(o.display_name, ''), o.username) AS owner_name, c.tested_on, c.review_on, c.judge_id, \
    c.judge_name, c.judged_at, c.approver_name \
    FROM framework_controls c LEFT JOIN users o ON o.id = c.owner_id \
    WHERE c.framework = $1 AND c.version = $2 AND ($3::text IS NULL OR c.control = $3)";

fn state(
    control: Control,
    judgement: Option<Judgement>,
    evidence: EvidenceCount,
    open_findings: i64,
    today: Date,
) -> ControlState {
    let (counts_as, because) = match &judgement {
        None => ("not_assessed", None),
        Some(j) => match j.status.as_str() {
            "not_assessed" => ("not_assessed", None),
            "not_implemented" => ("not_implemented", None),
            "not_applicable" if j.approver_name.is_none() => (
                "needs_review",
                Some("a second person has not agreed that it does not apply"),
            ),
            _ if j.review_on.is_some_and(|d| d < today) => {
                ("needs_review", Some("the review is overdue"))
            }
            "not_applicable" => ("not_applicable", None),
            "partial" => ("partial", None),
            "implemented" if evidence.valid == 0 => {
                ("needs_review", Some("there is no valid evidence any more"))
            }
            "implemented" => ("implemented", None),
            _ => ("needs_review", None),
        },
    };
    ControlState {
        control,
        judgement,
        evidence,
        open_findings,
        counts_as,
        because,
    }
}

/// All controls of a framework, or one, with what was judged and how much
/// evidence there is.
pub async fn controls(
    pool: &PgPool,
    f: Framework,
    only: Option<&str>,
) -> DbResult<Vec<ControlState>> {
    let judged: Vec<Judgement> = sqlx::query_as(JUDGEMENTS)
        .bind(f.id())
        .bind(f.version())
        .bind(only)
        .fetch_all(pool)
        .await?;
    let mut judged: HashMap<String, Judgement> =
        judged.into_iter().map(|j| (j.control.clone(), j)).collect();
    let counted: Vec<(String, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT l.control, count(*) FILTER (WHERE ok), count(*) FILTER (WHERE ok AND e.review IS NULL), \
           count(*) FILTER (WHERE e.expires_on < t.today), count(*) FILTER (WHERE e.review = 'rejected'), \
           count(*) FILTER (WHERE ok AND e.expires_on < t.today + $4) \
         FROM (SELECT (now() AT TIME ZONE 'UTC')::date AS today) t, evidence_controls l \
         JOIN evidence e ON e.id = l.evidence_id, \
         LATERAL (SELECT e.expires_on >= t.today AND e.review IS DISTINCT FROM 'rejected' AS ok) x \
         WHERE l.framework = $1 AND l.version = $2 AND ($3::text IS NULL OR l.control = $3) GROUP BY 1",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(only)
    .bind(SOON_DAYS)
    .fetch_all(pool)
    .await?;
    let counted: HashMap<String, EvidenceCount> = counted
        .into_iter()
        .map(|(control, valid, unreviewed, expired, rejected, ending)| {
            let n = EvidenceCount {
                valid,
                unreviewed,
                expired,
                rejected,
                ending,
            };
            (control, n)
        })
        .collect();
    let open: Vec<(String, i64)> = sqlx::query_as(
        "SELECT control, count(*) FROM framework_findings WHERE framework = $1 AND version = $2 \
           AND ($3::text IS NULL OR control = $3) AND resolved_at IS NULL GROUP BY 1",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(only)
    .fetch_all(pool)
    .await?;
    let open: HashMap<String, i64> = open.into_iter().collect();
    let today = OffsetDateTime::now_utc().date();
    Ok(f.controls()
        .iter()
        .filter(|c| only.is_none_or(|o| o == c.number))
        .map(|c| {
            let evidence = counted.get(c.number).copied().unwrap_or_default();
            let findings = open.get(c.number).copied().unwrap_or(0);
            state(*c, judged.remove(c.number), evidence, findings, today)
        })
        .collect())
}

#[derive(Debug, Serialize, FromRow, utoipa::ToSchema)]
#[schema(as = ControlStep)]
pub struct Step {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub at: OffsetDateTime,
    pub status: String,
    pub statement: String,
    pub actor_name: String,
    /// The second person agreed that it does not apply.
    pub approved: bool,
}

/// Judgements of a control, the latest first.
pub async fn history(pool: &PgPool, f: Framework, control: &str) -> DbResult<Vec<Step>> {
    Ok(sqlx::query_as(
        "SELECT at, status, statement, actor_name, approved FROM framework_control_history \
         WHERE framework = $1 AND version = $2 AND control = $3 ORDER BY id DESC LIMIT 100",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(control)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Change {
    pub control: String,
    /// Status at the end of the earlier day.
    pub before: String,
    pub now: String,
}

/// Controls that were judged differently at the end of an earlier day.
pub async fn changes_since(pool: &PgPool, f: Framework, day: Date) -> DbResult<Vec<Change>> {
    Ok(sqlx::query_as(
        "SELECT c.control, COALESCE(b.status, 'not_assessed') AS before, c.status AS now \
         FROM framework_controls c LEFT JOIN LATERAL ( \
           SELECT h.status FROM framework_control_history h WHERE h.tenant_id = c.tenant_id AND h.framework = c.framework \
             AND h.version = c.version AND h.control = c.control \
             AND h.at < ($3::date + 1)::timestamp AT TIME ZONE 'UTC' ORDER BY h.id DESC LIMIT 1) b ON true \
         WHERE c.framework = $1 AND c.version = $2 AND c.status <> COALESCE(b.status, 'not_assessed')",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(day)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone)]
pub struct NewJudgement<'a> {
    pub status: &'a str,
    pub statement: &'a str,
    pub plan: &'a str,
    pub owner_id: Option<Uuid>,
    pub tested_on: Option<Date>,
    pub review_on: Option<Date>,
}

/// Judge a control. Another status, statement or date is a new judgement
/// with its own name in the history, and has to be agreed to again.
pub async fn judge(
    conn: &mut PgConnection,
    f: Framework,
    control: &str,
    j: &NewJudgement<'_>,
    user: (Uuid, &str),
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO framework_controls AS c (framework, version, control, status, statement, plan, owner_id, \
           tested_on, review_on, judge_id, judge_name) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (tenant_id, framework, version, control) DO UPDATE SET status = $4, statement = $5, plan = $6, \
           owner_id = $7, tested_on = $8, review_on = $9, \
           judged_at = CASE WHEN (c.status, c.statement, c.tested_on, c.review_on) IS NOT DISTINCT FROM ($4, $5, $8, $9) THEN c.judged_at ELSE now() END, \
           judge_id = CASE WHEN (c.status, c.statement, c.tested_on, c.review_on) IS NOT DISTINCT FROM ($4, $5, $8, $9) THEN c.judge_id ELSE $10 END, \
           judge_name = CASE WHEN (c.status, c.statement, c.tested_on, c.review_on) IS NOT DISTINCT FROM ($4, $5, $8, $9) THEN c.judge_name ELSE $11 END, \
           approver_id = CASE WHEN (c.status, c.statement, c.tested_on, c.review_on) IS NOT DISTINCT FROM ($4, $5, $8, $9) THEN c.approver_id END, \
           approver_name = CASE WHEN (c.status, c.statement, c.tested_on, c.review_on) IS NOT DISTINCT FROM ($4, $5, $8, $9) THEN c.approver_name END, \
           approved_at = CASE WHEN (c.status, c.statement, c.tested_on, c.review_on) IS NOT DISTINCT FROM ($4, $5, $8, $9) THEN c.approved_at END",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(control)
    .bind(j.status)
    .bind(j.statement)
    .bind(j.plan)
    .bind(j.owner_id)
    .bind(j.tested_on)
    .bind(j.review_on)
    .bind(user.0)
    .bind(user.1)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// Who judged that the control does not apply, and why. `None` when there is
/// nothing to agree to, or when it was judged again after `seen`. Locks the
/// control.
pub async fn waiting(
    conn: &mut PgConnection,
    f: Framework,
    control: &str,
    seen: OffsetDateTime,
) -> DbResult<Option<(Option<Uuid>, String)>> {
    Ok(sqlx::query_as(
        "SELECT judge_id, statement FROM framework_controls WHERE framework = $1 AND version = $2 AND control = $3 \
           AND status = 'not_applicable' AND approved_at IS NULL AND judged_at = $4 FOR UPDATE",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(control)
    .bind(seen)
    .fetch_optional(conn)
    .await?)
}

pub async fn approve(
    conn: &mut PgConnection,
    f: Framework,
    control: &str,
    user: (Uuid, &str),
) -> DbResult<()> {
    sqlx::query(
        "UPDATE framework_controls SET approver_id = $4, approver_name = $5, approved_at = now() \
         WHERE framework = $1 AND version = $2 AND control = $3",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(control)
    .bind(user.0)
    .bind(user.1)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Owner {
    pub id: Uuid,
    pub name: String,
}

/// Who can own a control: everybody who sees it.
pub async fn owners(pool: &PgPool, tenant: Uuid) -> DbResult<Vec<Owner>> {
    Ok(sqlx::query_as(
        "SELECT u.id, COALESCE(NULLIF(u.display_name, ''), u.username) AS name FROM users u \
         WHERE u.is_active AND u.tenant_id = $1 AND NOT u.restricted_to_groups AND EXISTS ( \
           SELECT 1 FROM user_roles r JOIN role_permissions p ON p.role_id = r.role_id \
           WHERE r.user_id = u.id AND p.permission_code = 'reports.read') ORDER BY 2 LIMIT 500",
    )
    .bind(tenant)
    .fetch_all(pool)
    .await?)
}

// ---------------------------------------------------------------- evidence

/// One thing that the platform found, in words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = ControlFact)]
pub struct Fact {
    pub label: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct NewEvidence {
    pub title: String,
    pub kind: &'static str,
    pub collector: Option<Collector>,
    pub note: String,
    pub link: Option<String>,
    pub facts: Option<Vec<Fact>>,
    pub file: Option<(String, Vec<u8>)>,
    pub expires_on: Date,
    pub restricted: bool,
    pub creator: (Option<Uuid>, String),
    pub controls: Vec<(Framework, &'static str)>,
}

fn collector_id(c: Collector) -> String {
    serde_json::to_value(c)
        .ok()
        .and_then(|v| v.as_str().map(Into::into))
        .unwrap_or_default()
}

/// SHA-256 of the content. Every part comes with its length, so that no two
/// contents look the same.
fn digest(parts: [Option<&[u8]>; 10]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        match p {
            None => h.update([0]),
            Some(p) => {
                h.update([1]);
                h.update((p.len() as u64).to_be_bytes());
                h.update(p);
            }
        }
    }
    hex::encode(h.finalize())
}

fn stamp(at: OffsetDateTime) -> [u8; 8] {
    ((at.unix_timestamp_nanos() / 1000) as i64).to_be_bytes()
}

fn day_number(d: Date) -> [u8; 4] {
    d.to_julian_day().to_be_bytes()
}

/// Store evidence, and return its id and digest.
pub async fn insert(conn: &mut PgConnection, e: &NewEvidence) -> DbResult<(Uuid, String)> {
    let now = OffsetDateTime::now_utc();
    // The database keeps microseconds.
    let at = now
        .replace_nanosecond(now.microsecond() * 1000)
        .unwrap_or(now);
    let collector = e.collector.map(collector_id);
    let facts = e.facts.as_ref().map(serde_json::to_value).transpose();
    let facts = facts.map_err(|e| DbError::from(sqlx::Error::Encode(Box::new(e))))?;
    let digest = digest([
        Some(e.title.as_bytes()),
        collector.as_deref().map(str::as_bytes),
        Some(e.note.as_bytes()),
        e.link.as_deref().map(str::as_bytes),
        facts
            .as_ref()
            .map(ToString::to_string)
            .as_deref()
            .map(str::as_bytes),
        e.file.as_ref().map(|f| f.0.as_bytes()),
        e.file.as_ref().map(|f| f.1.as_slice()),
        Some(&stamp(at)),
        Some(e.kind.as_bytes()),
        Some(&day_number(e.expires_on)),
    ]);
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (title, kind, collector, note, link, facts, file_name, file, digest, collected_at, \
           expires_on, restricted, owner_id, creator_id, creator_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13, $14) RETURNING id",
    )
    .bind(&e.title)
    .bind(e.kind)
    .bind(collector)
    .bind(&e.note)
    .bind(&e.link)
    .bind(facts)
    .bind(e.file.as_ref().map(|f| &f.0))
    .bind(e.file.as_ref().map(|f| &f.1))
    .bind(&digest)
    .bind(at)
    .bind(e.expires_on)
    .bind(e.restricted)
    .bind(e.creator.0)
    .bind(&e.creator.1)
    .fetch_one(&mut *conn)
    .await
    .map_err(DbError::classify)?;
    link(conn, id, &e.controls).await?;
    Ok((id, digest))
}

/// Say which controls a piece of evidence is for, instead of what was said.
pub async fn link(
    conn: &mut PgConnection,
    id: Uuid,
    controls: &[(Framework, &'static str)],
) -> DbResult<()> {
    sqlx::query("DELETE FROM evidence_controls WHERE evidence_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let of = |f: fn(&(Framework, &'static str)) -> &'static str| -> Vec<&str> {
        controls.iter().map(f).collect()
    };
    sqlx::query(
        "INSERT INTO evidence_controls (evidence_id, framework, version, control) \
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

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Link {
    pub framework: String,
    pub control: String,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
#[schema(as = ControlEvidence)]
pub struct Evidence {
    pub id: Uuid,
    pub title: String,
    /// `technical`, `organizational` or `external`.
    pub kind: String,
    /// What collected it. Empty when a person added it.
    pub collector: Option<String>,
    pub note: String,
    pub link: Option<String>,
    #[schema(value_type = Option<Vec<Fact>>)]
    pub facts: Option<Json<Vec<Fact>>>,
    pub file_name: Option<String>,
    pub file_bytes: Option<i32>,
    pub digest: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub collected_at: OffsetDateTime,
    #[serde(with = "day")]
    #[schema(value_type = String)]
    pub expires_on: Date,
    pub expired: bool,
    pub restricted: bool,
    pub creator_name: String,
    /// `accepted` or `rejected`.
    pub review: Option<String>,
    pub reviewer_name: Option<String>,
    #[schema(value_type = Vec<Link>)]
    pub controls: Json<Vec<Link>>,
}

#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct EvidenceFilter {
    pub framework: Option<Framework>,
    pub control: Option<String>,
    /// `valid`, `expired`, `ending` (within 30 days), `unreviewed` or `rejected`.
    pub state: Option<String>,
    /// Limited to one piece, for the server only.
    #[serde(skip)]
    #[param(ignore)]
    pub id: Option<Uuid>,
}

const FROM_EVIDENCE: &str = "FROM (SELECT (now() AT TIME ZONE 'UTC')::date AS today) t, evidence e \
    WHERE ($1::text IS NULL OR EXISTS (SELECT 1 FROM evidence_controls l WHERE l.evidence_id = e.id \
        AND l.framework = $1 AND ($2::text IS NULL OR l.control = $2))) \
    AND ($3 OR NOT e.restricted) AND ($4::uuid IS NULL OR e.id = $4) \
    AND CASE $5::text WHEN 'valid' THEN e.expires_on >= t.today AND e.review IS DISTINCT FROM 'rejected' \
        WHEN 'expired' THEN e.expires_on < t.today \
        WHEN 'ending' THEN e.expires_on >= t.today AND e.expires_on < t.today + $6 \
        WHEN 'unreviewed' THEN e.review IS NULL AND e.expires_on >= t.today \
        WHEN 'rejected' THEN e.review = 'rejected' ELSE true END";

/// Evidence, the newest first. `all` includes what is restricted.
pub async fn evidence(
    pool: &PgPool,
    f: &EvidenceFilter,
    all: bool,
    page: PageRequest,
) -> DbResult<Page<Evidence>> {
    let page = page.clamped();
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT e.id, e.title, e.kind, e.collector, e.note, e.link, e.facts, e.file_name, \
           octet_length(e.file) AS file_bytes, e.digest, e.collected_at, e.expires_on, \
           e.expires_on < t.today AS expired, e.restricted, e.creator_name, e.review, e.reviewer_name, \
           COALESCE((SELECT jsonb_agg(jsonb_build_object('framework', l.framework, 'control', l.control) \
             ORDER BY l.framework, l.control) FROM evidence_controls l WHERE l.evidence_id = e.id), '[]') AS controls \
         {FROM_EVIDENCE} ORDER BY e.collected_at DESC, e.id LIMIT $7 OFFSET $8"
    )))
    .bind(f.framework.map(Framework::id))
    .bind(f.control.as_deref())
    .bind(all)
    .bind(f.id)
    .bind(f.state.as_deref())
    .bind(SOON_DAYS)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) {FROM_EVIDENCE}"
    )))
    .bind(f.framework.map(Framework::id))
    .bind(f.control.as_deref())
    .bind(all)
    .bind(f.id)
    .bind(f.state.as_deref())
    .bind(SOON_DAYS)
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

pub async fn one(pool: &PgPool, id: Uuid, all: bool) -> DbResult<Evidence> {
    let f = EvidenceFilter {
        id: Some(id),
        ..EvidenceFilter::default()
    };
    let mut found = evidence(pool, &f, all, PageRequest::default()).await?;
    found.items.pop().ok_or(DbError::NotFound)
}

pub struct Content {
    pub file: Option<(String, Vec<u8>)>,
    /// The content is still what the digest was made of.
    pub intact: bool,
}

#[derive(FromRow)]
struct Stored {
    title: String,
    kind: String,
    expires_on: Date,
    collector: Option<String>,
    note: String,
    link: Option<String>,
    facts: Option<serde_json::Value>,
    file_name: Option<String>,
    file: Option<Vec<u8>>,
    collected_at: OffsetDateTime,
    digest: String,
}

/// The file of a piece of evidence, after checking its digest.
pub async fn content(pool: &PgPool, id: Uuid, all: bool) -> DbResult<Content> {
    let s: Stored = sqlx::query_as(
        "SELECT title, kind, expires_on, collector, note, link, facts, file_name, file, collected_at, digest FROM evidence \
         WHERE id = $1 AND ($2 OR NOT restricted)",
    )
    .bind(id)
    .bind(all)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::NotFound)?;
    let facts = s.facts.map(|f| f.to_string());
    let now = digest([
        Some(s.title.as_bytes()),
        s.collector.as_deref().map(str::as_bytes),
        Some(s.note.as_bytes()),
        s.link.as_deref().map(str::as_bytes),
        facts.as_deref().map(str::as_bytes),
        s.file_name.as_deref().map(str::as_bytes),
        s.file.as_deref(),
        Some(&stamp(s.collected_at)),
        Some(s.kind.as_bytes()),
        Some(&day_number(s.expires_on)),
    ]);
    Ok(Content {
        intact: now == s.digest,
        file: s.file_name.zip(s.file),
    })
}

pub async fn review(conn: &mut PgConnection, id: Uuid, review: &str, user: &str) -> DbResult<()> {
    let done = sqlx::query(
        "UPDATE evidence SET review = $2, reviewer_name = $3, reviewed_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(review)
    .bind(user)
    .execute(conn)
    .await?;
    if done.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let done = sqlx::query("DELETE FROM evidence WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    if done.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Bytes of all files of the customer.
pub async fn file_bytes(db: impl PgExecutor<'_>) -> DbResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT COALESCE(sum(octet_length(file)), 0)::bigint FROM evidence")
            .fetch_one(db)
            .await?,
    )
}

/// Delete evidence that expired more than `days` ago.
pub async fn purge(pool: &PgPool, days: u32) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM evidence WHERE expires_on < (now() AT TIME ZONE 'UTC')::date - $1::int",
    )
    // More than a century is forever, and dates have an end.
    .bind(days.min(36_500) as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

// ---------------------------------------------------------------- findings

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
#[schema(as = ControlFinding)]
pub struct Finding {
    pub id: Uuid,
    pub framework: String,
    pub control: String,
    pub title: String,
    pub severity: String,
    pub plan: String,
    pub owner_id: Option<Uuid>,
    pub owner_name: Option<String>,
    #[serde(with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub due_on: Option<Date>,
    pub overdue: bool,
    pub creator_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    pub resolution: Option<String>,
    pub resolver_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub resolved_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct FindingFilter {
    pub framework: Option<Framework>,
    pub control: Option<String>,
    /// Those that were resolved too.
    #[serde(default)]
    pub resolved: bool,
}

/// Findings, open ones first by due date. At most 500.
pub async fn findings(pool: &PgPool, f: &FindingFilter) -> DbResult<Vec<Finding>> {
    Ok(sqlx::query_as(
        "SELECT f.id, f.framework, f.control, f.title, f.severity, f.plan, f.owner_id, \
           COALESCE(NULLIF(o.display_name, ''), o.username) AS owner_name, f.due_on, \
           (f.resolved_at IS NULL AND COALESCE(f.due_on < (now() AT TIME ZONE 'UTC')::date, false)) AS overdue, \
           f.creator_name, f.created_at, f.resolution, f.resolver_name, f.resolved_at \
         FROM framework_findings f LEFT JOIN users o ON o.id = f.owner_id \
         WHERE ($1::text IS NULL OR f.framework = $1) AND ($2::text IS NULL OR f.control = $2) \
           AND ($3 OR f.resolved_at IS NULL) \
         ORDER BY f.resolved_at IS NOT NULL, f.due_on NULLS LAST, f.created_at DESC LIMIT 500",
    )
    .bind(f.framework.map(Framework::id))
    .bind(f.control.as_deref())
    .bind(f.resolved)
    .fetch_all(pool)
    .await?)
}

pub struct FindingEdit<'a> {
    pub title: &'a str,
    pub severity: &'a str,
    pub plan: &'a str,
    pub owner_id: Option<Uuid>,
    pub due_on: Option<Date>,
}

pub async fn add_finding(
    conn: &mut PgConnection,
    f: Framework,
    control: &str,
    e: &FindingEdit<'_>,
    user: &str,
) -> DbResult<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO framework_findings (framework, version, control, title, severity, plan, owner_id, due_on, creator_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
    )
    .bind(f.id())
    .bind(f.version())
    .bind(control)
    .bind(e.title)
    .bind(e.severity)
    .bind(e.plan)
    .bind(e.owner_id)
    .bind(e.due_on)
    .bind(user)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

/// Change a finding. With a `resolution` it is resolved, without one open.
pub async fn update_finding(
    conn: &mut PgConnection,
    id: Uuid,
    e: &FindingEdit<'_>,
    resolution: Option<&str>,
    user: &str,
) -> DbResult<()> {
    let done = sqlx::query(
        "UPDATE framework_findings SET title = $2, severity = $3, plan = $4, owner_id = $5, due_on = $6, \
           resolver_name = CASE WHEN $7::text IS NULL THEN NULL WHEN resolution = $7 THEN resolver_name ELSE $8 END, \
           resolved_at = CASE WHEN $7::text IS NULL THEN NULL WHEN resolution = $7 THEN resolved_at ELSE now() END, \
           resolution = $7 WHERE id = $1",
    )
    .bind(id)
    .bind(e.title)
    .bind(e.severity)
    .bind(e.plan)
    .bind(e.owner_id)
    .bind(e.due_on)
    .bind(resolution)
    .bind(user)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    if done.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Who owns a finding.
pub async fn finding_owner(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<Option<Uuid>> {
    sqlx::query_scalar("SELECT owner_id FROM framework_findings WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}
