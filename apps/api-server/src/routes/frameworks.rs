//! PCI DSS and ISO/IEC 27001: what people judged about each control, what
//! shows it, and what is missing. Reading needs `reports.read`, everything
//! else `frameworks.write`. Users limited to host groups see none of it:
//! the figures cover all hosts.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderName, StatusCode, header};
use axum::response::IntoResponse;
use base64::Engine;
use invoker_audit::AuditEvent;
use invoker_compliance::{Control, Framework};
use invoker_database::repo::frameworks::{
    self as repo, Change, ControlState, Evidence, EvidenceFilter, Finding, FindingEdit,
    FindingFilter, Link, NewEvidence, NewJudgement, Owner, Step, day,
};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

pub const FILE_MAX_BYTES: usize = 10 * 1024 * 1024;
/// All files of one customer: they are in the database and its backups.
const FILES_MAX_BYTES: i64 = 1024 * 1024 * 1024;
const STATUSES: [&str; 6] = [
    "not_assessed",
    "not_applicable",
    "not_implemented",
    "partial",
    "implemented",
    "needs_review",
];
const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// Text of a person. Card numbers and passwords do not belong here, so what
/// looks like one is refused instead of kept.
pub(super) fn text(s: &str, what: &str, min: usize, max: usize) -> ApiResult<String> {
    let s = s.trim();
    let n = s.chars().count();
    if n < min || n > max {
        return Err(ApiError::validation(if min == 0 {
            format!("{what} must have at most {max} characters")
        } else {
            format!("{what} must have {min} to {max} characters")
        }));
    }
    if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(ApiError::validation(format!(
            "{what} must not contain control characters"
        )));
    }
    if invoker_redact::secrets(s).1 > 0 {
        return Err(ApiError::validation(format!(
            "{what} seems to contain a card number, password or key; leave it out"
        )));
    }
    Ok(s.to_owned())
}

fn known(f: &str, control: &str) -> ApiResult<(Framework, &'static Control)> {
    let f = framework(f)?;
    Ok((f, f.control(control).ok_or(ApiError::NotFound)?))
}

fn framework(id: &str) -> ApiResult<Framework> {
    let mut all = Framework::ALL.into_iter();
    all.find(|f| f.id() == id).ok_or(ApiError::NotFound)
}

pub(super) fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

/// A date that somebody plans with.
pub(super) fn planned(d: Option<Date>, what: &str) -> ApiResult<Option<Date>> {
    let years = today() + Duration::days(3660);
    if d.is_some_and(|d| d < today() - Duration::days(3660) || d > years) {
        return Err(ApiError::validation(format!(
            "{what} must be within ten years"
        )));
    }
    Ok(d)
}

/// An owner who has left stays until somebody names another.
pub(super) async fn owner(
    state: &AppState,
    principal: &Principal,
    id: Option<Uuid>,
    before: Option<Uuid>,
) -> ApiResult<Option<Uuid>> {
    if let Some(id) = id
        && before != Some(id)
    {
        let all = repo::owners(&state.pool, principal.user.tenant_id).await?;
        if !all.iter().any(|o| o.id == id) {
            return Err(ApiError::validation(
                "the owner must be an active user who may read reports",
            ));
        }
    }
    Ok(id)
}

// ---------------------------------------------------------------- controls

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Overview {
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    pub controls: usize,
    pub implemented: usize,
    pub partial: usize,
    pub not_implemented: usize,
    pub not_applicable: usize,
    pub needs_review: usize,
    pub not_assessed: usize,
    /// Implemented, of the controls that apply. Null while nothing is judged.
    pub ready_percent: Option<f64>,
    pub overdue_reviews: usize,
    pub open_findings: i64,
    /// Controls with evidence that expired or was rejected, and none that is
    /// valid.
    pub without_valid_evidence: usize,
    /// Controls with evidence that ends within 30 days.
    pub evidence_ending: usize,
}

fn count(f: Framework, controls: &[ControlState]) -> Overview {
    let of = |s: &str| controls.iter().filter(|c| c.counts_as == s).count();
    let applies = controls.len() - of("not_applicable");
    let judged = controls.len() - of("not_assessed");
    Overview {
        id: f.id(),
        name: f.name(),
        version: f.version(),
        controls: controls.len(),
        implemented: of("implemented"),
        partial: of("partial"),
        not_implemented: of("not_implemented"),
        not_applicable: of("not_applicable"),
        needs_review: of("needs_review"),
        not_assessed: of("not_assessed"),
        ready_percent: (judged > 0 && applies > 0)
            .then(|| (of("implemented") as f64 * 1000.0 / applies as f64).floor() / 10.0),
        overdue_reviews: controls
            .iter()
            .filter_map(|c| c.judgement.as_ref()?.review_on)
            .filter(|d| *d < today())
            .count(),
        open_findings: controls.iter().map(|c| c.open_findings).sum(),
        without_valid_evidence: controls
            .iter()
            .filter(|c| c.evidence.valid == 0 && c.evidence.expired + c.evidence.rejected > 0)
            .count(),
        evidence_ending: controls.iter().filter(|c| c.evidence.ending > 0).count(),
    }
}

/// The frameworks, and how far each one is. These are figures of an own
/// assessment, never a certification.
#[utoipa::path(get, path = "/api/v1/compliance/frameworks", tag = "frameworks",
    responses((status = 200, body = Vec<Overview>), (status = 403)))]
pub async fn overview(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Overview>>> {
    principal.require(Permission::ReportsRead)?;
    Ok(Json(counts(&state).await?))
}

pub(crate) async fn counts(state: &AppState) -> ApiResult<Vec<Overview>> {
    let mut all = vec![];
    for f in Framework::ALL {
        all.push(count(f, &repo::controls(&state.pool, f, None).await?));
    }
    Ok(all)
}

/// Every control of a framework, in the order of the standard.
#[utoipa::path(get, path = "/api/v1/compliance/frameworks/{framework}/controls", tag = "frameworks",
    responses((status = 200, body = Vec<ControlState>), (status = 403), (status = 404)))]
pub async fn controls(
    State(state): State<AppState>,
    principal: Principal,
    Path(f): Path<String>,
) -> ApiResult<Json<Vec<ControlState>>> {
    principal.require(Permission::ReportsRead)?;
    Ok(Json(
        repo::controls(&state.pool, framework(&f)?, None).await?,
    ))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ControlDetail {
    #[serde(flatten)]
    pub state: ControlState,
    pub history: Vec<Step>,
    /// The reader may agree that the control does not apply.
    pub may_approve: bool,
}

async fn detail(
    state: &AppState,
    principal: &Principal,
    f: Framework,
    control: &'static Control,
) -> ApiResult<Json<ControlDetail>> {
    let one = repo::controls(&state.pool, f, Some(control.number)).await?;
    let one = one.into_iter().next().ok_or(ApiError::NotFound)?;
    let may_approve = one.judgement.as_ref().is_some_and(|j| {
        j.status == "not_applicable"
            && j.approver_name.is_none()
            && principal.require(Permission::FrameworksWrite).is_ok()
            && j.judge_id != Some(principal.user.id)
    });
    Ok(Json(ControlDetail {
        state: one,
        history: repo::history(&state.pool, f, control.number).await?,
        may_approve,
    }))
}

/// One control with its earlier judgements.
#[utoipa::path(get, path = "/api/v1/compliance/frameworks/{framework}/controls/{control}", tag = "frameworks",
    responses((status = 200, body = ControlDetail), (status = 403), (status = 404)))]
pub async fn control(
    State(state): State<AppState>,
    principal: Principal,
    Path((f, c)): Path<(String, String)>,
) -> ApiResult<Json<ControlDetail>> {
    principal.require(Permission::ReportsRead)?;
    let (f, c) = known(&f, &c)?;
    detail(&state, &principal, f, c).await
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgeBody {
    pub status: String,
    /// How it is met, or why it does not apply.
    #[serde(default)]
    pub statement: String,
    #[serde(default)]
    pub plan: String,
    pub owner_id: Option<Uuid>,
    #[serde(default, with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub tested_on: Option<Date>,
    #[serde(default, with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub review_on: Option<Date>,
}

/// Judge a control. `implemented` needs valid evidence, and
/// `not_applicable` a reason and the agreement of a second person.
#[utoipa::path(put, path = "/api/v1/compliance/frameworks/{framework}/controls/{control}", tag = "frameworks",
    request_body = JudgeBody,
    responses((status = 200, body = ControlDetail), (status = 403), (status = 404), (status = 422)))]
pub async fn judge(
    State(state): State<AppState>,
    principal: Principal,
    Path((f, c)): Path<(String, String)>,
    Json(b): Json<JudgeBody>,
) -> ApiResult<Json<ControlDetail>> {
    principal.require(Permission::FrameworksWrite)?;
    let (f, c) = known(&f, &c)?;
    if !STATUSES.contains(&b.status.as_str()) {
        return Err(ApiError::validation("unknown status"));
    }
    let least = match b.status.as_str() {
        "not_applicable" | "implemented" => 10,
        _ => 0,
    };
    let statement = text(&b.statement, "the statement", least, 4000)?;
    let plan = text(&b.plan, "the plan", 0, 4000)?;
    if b.tested_on.is_some_and(|d| d > today()) {
        return Err(ApiError::validation("the test cannot be in the future"));
    }
    let before = repo::controls(&state.pool, f, Some(c.number)).await?;
    let before = before.into_iter().next().ok_or(ApiError::NotFound)?;
    if b.status == "implemented" && before.evidence.valid == 0 {
        return Err(ApiError::validation(
            "there is no valid evidence for this control; add some first",
        ));
    }
    let before = before.judgement.and_then(|j| j.owner_id);
    let new = NewJudgement {
        status: &b.status,
        statement: &statement,
        plan: &plan,
        owner_id: owner(&state, &principal, b.owner_id, before).await?,
        tested_on: planned(b.tested_on, "the test")?,
        review_on: planned(b.review_on, "the review")?,
    };
    let user = (principal.user.id, principal.user.username.as_str());
    let mut tx = state.pool.begin().await?;
    repo::judge(&mut tx, f, c.number, &new, user).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("framework.judge")
            .target("control", format!("{} {}", f.id(), c.number))
            .details(serde_json::json!({
                "version": f.version(), "status": b.status, "statement": statement, "owner_id": b.owner_id,
                "tested_on": b.tested_on.map(|d| d.to_string()), "review_on": b.review_on.map(|d| d.to_string()),
            })),
    )
    .await?;
    tx.commit().await?;
    detail(&state, &principal, f, c).await
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveBody {
    /// `judged_at` of the judgement that was read.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub judged_at: OffsetDateTime,
}

/// Agree that a control does not apply. Whoever judged it cannot, also where
/// people may approve their own patch jobs.
#[utoipa::path(post, path = "/api/v1/compliance/frameworks/{framework}/controls/{control}/approve", tag = "frameworks",
    request_body = ApproveBody,
    responses((status = 200, body = ControlDetail), (status = 403), (status = 404), (status = 409)))]
pub async fn approve(
    State(state): State<AppState>,
    principal: Principal,
    Path((f, c)): Path<(String, String)>,
    Json(b): Json<ApproveBody>,
) -> ApiResult<Json<ControlDetail>> {
    principal.require(Permission::FrameworksWrite)?;
    let (f, c) = known(&f, &c)?;
    let mut tx = state.pool.begin().await?;
    let Some((judge, statement)) = repo::waiting(&mut tx, f, c.number, b.judged_at).await? else {
        return Err(ApiError::Conflict(
            "there is nothing to agree to, or the control was judged again; reload the page".into(),
        ));
    };
    if judge == Some(principal.user.id) {
        return Err(ApiError::Denied(
            "somebody else has to agree that this control does not apply".into(),
        ));
    }
    let user = (principal.user.id, principal.user.username.as_str());
    repo::approve(&mut tx, f, c.number, user).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("framework.approve")
            .target("control", format!("{} {}", f.id(), c.number))
            .details(serde_json::json!({ "version": f.version(), "statement": statement })),
    )
    .await?;
    tx.commit().await?;
    detail(&state, &principal, f, c).await
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct Since {
    /// The state at the end of this day (UTC) is compared with now.
    /// `YYYY-MM-DD`.
    pub since: Option<String>,
}

/// Controls that were judged differently at the end of an earlier day.
#[utoipa::path(get, path = "/api/v1/compliance/frameworks/{framework}/changes", tag = "frameworks", params(Since),
    responses((status = 200, body = Vec<Change>), (status = 403), (status = 404)))]
pub async fn changes(
    State(state): State<AppState>,
    principal: Principal,
    Path(f): Path<String>,
    Query(q): Query<Since>,
) -> ApiResult<Json<Vec<Change>>> {
    principal.require(Permission::ReportsRead)?;
    let f = framework(&f)?;
    let since = q.since.as_deref().unwrap_or_default();
    let since = Date::parse(since, format_description!("[year]-[month]-[day]"))
        .map_err(|_| ApiError::validation("since must be YYYY-MM-DD"))?;
    planned(Some(since), "the day")?;
    Ok(Json(repo::changes_since(&state.pool, f, since).await?))
}

/// Who can own a control or a finding.
#[utoipa::path(get, path = "/api/v1/compliance/owners", tag = "frameworks",
    responses((status = 200, body = Vec<Owner>), (status = 403)))]
pub async fn owners(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Owner>>> {
    principal.require(Permission::FrameworksWrite)?;
    Ok(Json(
        repo::owners(&state.pool, principal.user.tenant_id).await?,
    ))
}

// ---------------------------------------------------------------- findings

/// What is missing, open ones first by due date.
#[utoipa::path(get, path = "/api/v1/compliance/findings", tag = "frameworks", params(FindingFilter),
    responses((status = 200, body = Vec<Finding>), (status = 403)))]
pub async fn findings(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<FindingFilter>,
) -> ApiResult<Json<Vec<Finding>>> {
    principal.require(Permission::ReportsRead)?;
    Ok(Json(repo::findings(&state.pool, &f).await?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingBody {
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub plan: String,
    pub owner_id: Option<Uuid>,
    #[serde(default, with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub due_on: Option<Date>,
    /// What was done. Resolves the finding; without it the finding is open.
    pub resolution: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewFinding {
    pub framework: Framework,
    pub control: String,
    pub finding: FindingBody,
}

struct Checked {
    title: String,
    plan: String,
    owner_id: Option<Uuid>,
    resolution: Option<String>,
}

async fn checked(
    state: &AppState,
    principal: &Principal,
    b: &FindingBody,
    before: Option<Uuid>,
) -> ApiResult<Checked> {
    if !SEVERITIES.contains(&b.severity.as_str()) {
        return Err(ApiError::validation("unknown severity"));
    }
    planned(b.due_on, "the due date")?;
    Ok(Checked {
        title: text(&b.title, "the title", 1, 200)?,
        plan: text(&b.plan, "the plan", 0, 4000)?,
        owner_id: owner(state, principal, b.owner_id, before).await?,
        resolution: match &b.resolution {
            Some(r) => Some(text(r, "the resolution", 1, 4000)?),
            None => None,
        },
    })
}

fn finding_audit(action: &'static str, id: Uuid, c: &Checked, b: &FindingBody) -> AuditEvent {
    AuditEvent::new(action)
        .target("framework_finding", id.to_string())
        .details(serde_json::json!({
            "title": c.title, "severity": b.severity, "owner_id": c.owner_id,
            "due_on": b.due_on.map(|d| d.to_string()), "resolution": c.resolution,
        }))
}

/// Record that something is missing for a control.
#[utoipa::path(post, path = "/api/v1/compliance/findings", tag = "frameworks", request_body = NewFinding,
    responses((status = 201), (status = 403), (status = 404), (status = 422)))]
pub async fn add_finding(
    State(state): State<AppState>,
    principal: Principal,
    Json(n): Json<NewFinding>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    principal.require(Permission::FrameworksWrite)?;
    let control = n
        .framework
        .control(&n.control)
        .ok_or_else(|| ApiError::validation("unknown control"))?;
    let b = &n.finding;
    let c = checked(&state, &principal, b, None).await?;
    if c.resolution.is_some() {
        return Err(ApiError::validation("a new finding is open"));
    }
    let edit = FindingEdit {
        title: &c.title,
        severity: &b.severity,
        plan: &c.plan,
        owner_id: c.owner_id,
        due_on: b.due_on,
    };
    let mut tx = state.pool.begin().await?;
    let user = &principal.user.username;
    let id = repo::add_finding(&mut tx, n.framework, control.number, &edit, user).await?;
    let event = finding_audit("framework.finding_add", id, &c, b);
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// Change, resolve or open a finding again.
#[utoipa::path(put, path = "/api/v1/compliance/findings/{id}", tag = "frameworks", request_body = FindingBody,
    responses((status = 204), (status = 403), (status = 404), (status = 422)))]
pub async fn update_finding(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<FindingBody>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::FrameworksWrite)?;
    let before = repo::finding_owner(&state.pool, id).await?;
    let c = checked(&state, &principal, &b, before).await?;
    let mut tx = state.pool.begin().await?;
    let edit = FindingEdit {
        title: &c.title,
        severity: &b.severity,
        plan: &c.plan,
        owner_id: c.owner_id,
        due_on: b.due_on,
    };
    let user = &principal.user.username;
    repo::update_finding(&mut tx, id, &edit, c.resolution.as_deref(), user).await?;
    let event = finding_audit("framework.finding_update", id, &c, &b);
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- evidence

/// Whether the reader sees restricted evidence.
fn sees_all(principal: &Principal) -> ApiResult<bool> {
    principal.require(Permission::ReportsRead)?;
    Ok(principal.require(Permission::FrameworksWrite).is_ok())
}

/// Evidence, the newest first.
#[utoipa::path(get, path = "/api/v1/compliance/evidence", tag = "frameworks", params(EvidenceFilter, PageRequest),
    responses((status = 200, body = Page<Evidence>), (status = 403), (status = 422)))]
pub async fn evidence(
    State(state): State<AppState>,
    principal: Principal,
    Query(mut f): Query<EvidenceFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<Evidence>>> {
    let all = sees_all(&principal)?;
    f.state = f.state.filter(|s| !s.is_empty());
    f.control = f.control.filter(|s| !s.is_empty());
    let states = ["valid", "expired", "ending", "unreviewed", "rejected"];
    if f.state.as_deref().is_some_and(|s| !states.contains(&s)) {
        return Err(ApiError::validation("unknown state"));
    }
    if f.control.is_some() && f.framework.is_none() {
        return Err(ApiError::validation("a control needs its framework"));
    }
    Ok(Json(repo::evidence(&state.pool, &f, all, page).await?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FileBody {
    pub name: String,
    pub base64: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBody {
    pub title: String,
    /// `technical`, `organizational` or `external`.
    pub kind: String,
    #[serde(default)]
    pub note: String,
    /// Where the original is. Shown, never opened by the server.
    pub link: Option<String>,
    pub file: Option<FileBody>,
    #[serde(with = "day")]
    #[schema(value_type = String)]
    pub expires_on: Date,
    #[serde(default)]
    pub restricted: bool,
    pub controls: Vec<Link>,
}

fn links(all: &[Link]) -> ApiResult<Vec<(Framework, &'static str)>> {
    if all.is_empty() {
        return Err(ApiError::validation("choose 1 to 200 controls"));
    }
    control_links(all)
}

pub(super) fn control_links(all: &[Link]) -> ApiResult<Vec<(Framework, &'static str)>> {
    if all.len() > 200 {
        return Err(ApiError::validation("choose at most 200 controls"));
    }
    all.iter()
        .map(|l| known(&l.framework, &l.control).map(|(f, c)| (f, c.number)))
        .collect::<ApiResult<_>>()
        .map_err(|_| ApiError::validation("unknown control"))
}

fn link_text(link: Option<&str>) -> ApiResult<Option<String>> {
    let Some(l) = link.map(str::trim).filter(|l| !l.is_empty()) else {
        return Ok(None);
    };
    let l = text(l, "the link", 1, 1000)?;
    if !(l.starts_with("https://") || l.starts_with("http://")) {
        return Err(ApiError::validation(
            "the link must start with https:// or http://",
        ));
    }
    Ok(Some(l))
}

/// Endings of evidence files and how their content begins. Text has no such
/// mark: it is UTF-8 without NUL. Web pages and programs are not evidence.
const FILE_TYPES: &[(&[&str], &[u8])] = &[
    (&["pdf"], b"%PDF-"),
    (&["png"], b"\x89PNG\r\n\x1a\n"),
    (&["jpg", "jpeg"], b"\xff\xd8\xff"),
    (&["docx", "xlsx", "pptx", "odt", "ods", "odp", "zip"], b"PK"),
    (
        &["txt", "csv", "log", "json", "xml", "md", "yaml", "yml"],
        b"",
    ),
];

fn is_what_it_says(name: &str, bytes: &[u8]) -> bool {
    let end = name.rsplit_once('.').map_or("", |(_, e)| e);
    FILE_TYPES
        .iter()
        .find(|(ends, _)| ends.iter().any(|e| end.eq_ignore_ascii_case(e)))
        .is_some_and(|(_, start)| {
            bytes.starts_with(start)
                && (!start.is_empty()
                    || std::str::from_utf8(bytes).is_ok_and(|t| !t.contains('\0')))
        })
}

/// Add evidence: a note with a link, a file, or both. The content cannot be
/// changed afterwards.
#[utoipa::path(post, path = "/api/v1/compliance/evidence", tag = "frameworks", request_body = EvidenceBody,
    responses((status = 201, body = Evidence), (status = 403), (status = 409), (status = 413), (status = 422)))]
pub async fn add_evidence(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<EvidenceBody>,
) -> ApiResult<(StatusCode, Json<Evidence>)> {
    principal.require(Permission::FrameworksWrite)?;
    let kind = ["technical", "organizational", "external"]
        .into_iter()
        .find(|k| *k == b.kind)
        .ok_or_else(|| ApiError::validation("unknown kind"))?;
    if b.expires_on < today() || planned(Some(b.expires_on), "the last day").is_err() {
        return Err(ApiError::validation(
            "the last day must be between today and ten years from now",
        ));
    }
    let note = text(&b.note, "the note", 0, 4000)?;
    let link = link_text(b.link.as_deref())?;
    let file = match b.file {
        None => None,
        Some(f) => {
            let name = invoker_reporting::safe_filename(&text(&f.name, "the file name", 1, 200)?);
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(f.base64.trim())
                .map_err(|_| ApiError::validation("the file is not base64"))?;
            if bytes.is_empty() || bytes.len() > FILE_MAX_BYTES {
                return Err(ApiError::validation("the file must have 1 byte to 10 MB"));
            }
            if !is_what_it_says(&name, &bytes) {
                return Err(ApiError::validation(format!(
                    "the file must be one of {} and contain what its name says",
                    FILE_TYPES
                        .iter()
                        .flat_map(|(ends, _)| *ends)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            Some((name, bytes))
        }
    };
    if note.is_empty() && link.is_none() && file.is_none() {
        return Err(ApiError::validation("add a note, a link or a file"));
    }
    let new = NewEvidence {
        title: text(&b.title, "the title", 1, 200)?,
        kind,
        collector: None,
        note,
        link,
        facts: None,
        expires_on: b.expires_on,
        restricted: b.restricted,
        creator: (Some(principal.user.id), principal.user.username.clone()),
        controls: links(&b.controls)?,
        file,
    };
    let mut tx = state.pool.begin().await?;
    if let Some((_, bytes)) = &new.file
        && repo::file_bytes(&mut *tx).await? + bytes.len() as i64 > FILES_MAX_BYTES
    {
        return Err(ApiError::Conflict(
            "the files of all evidence would be larger than 1 GB; delete old ones or use a link"
                .into(),
        ));
    }
    let (id, digest) = repo::insert(&mut tx, &new).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("evidence.add")
            .target("evidence", id.to_string())
            .details(serde_json::json!({
                "title": new.title, "kind": kind, "sha256": digest, "restricted": b.restricted,
                "file": new.file.as_ref().map(|f| &f.0), "controls": b.controls,
            })),
    )
    .await?;
    tx.commit().await?;
    let e = repo::one(&state.pool, id, true).await?;
    Ok((StatusCode::CREATED, Json(e)))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Collected {
    /// Pieces of evidence that were stored.
    pub stored: usize,
}

/// Collect what the platform can show now. At most once an hour for each
/// kind of data.
#[utoipa::path(post, path = "/api/v1/compliance/evidence/collect", tag = "frameworks",
    responses((status = 200, body = Collected), (status = 403)))]
pub async fn collect(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Collected>> {
    principal.require(Permission::FrameworksWrite)?;
    let mut tx = state.pool.begin().await?;
    let stored = invoker_database::repo::collectors::collect(&mut tx, true).await?;
    for e in &stored {
        let event = AuditEvent::new("evidence.collect")
            .target("evidence", e.id.to_string())
            .details(serde_json::json!({ "title": e.title, "sha256": e.sha256 }));
        invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    }
    tx.commit().await?;
    Ok(Json(Collected {
        stored: stored.len(),
    }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkBody {
    pub controls: Vec<Link>,
}

/// Say which controls a piece of evidence is for.
#[utoipa::path(put, path = "/api/v1/compliance/evidence/{id}", tag = "frameworks", request_body = LinkBody,
    responses((status = 200, body = Evidence), (status = 403), (status = 404), (status = 422)))]
pub async fn link(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<LinkBody>,
) -> ApiResult<Json<Evidence>> {
    principal.require(Permission::FrameworksWrite)?;
    let new = links(&b.controls)?;
    let before = repo::one(&state.pool, id, true).await?;
    let mut tx = state.pool.begin().await?;
    repo::link(&mut tx, id, &new).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("evidence.link")
            .target("evidence", id.to_string())
            .details(serde_json::json!({
                "title": before.title, "before": before.controls.0, "controls": b.controls,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(repo::one(&state.pool, id, true).await?))
}

/// Delete evidence. Its title and digest stay in the audit log.
#[utoipa::path(delete, path = "/api/v1/compliance/evidence/{id}", tag = "frameworks",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete_evidence(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::FrameworksWrite)?;
    let e = repo::one(&state.pool, id, true).await?;
    let mut tx = state.pool.begin().await?;
    repo::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("evidence.delete")
            .target("evidence", id.to_string())
            .details(serde_json::json!({
                "title": e.title, "sha256": e.digest, "controls": e.controls.0,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Check {
    /// The content is still what the digest was made of.
    pub intact: bool,
}

/// Compute the digest of a piece of evidence again.
#[utoipa::path(get, path = "/api/v1/compliance/evidence/{id}/check", tag = "frameworks",
    responses((status = 200, body = Check), (status = 403), (status = 404)))]
pub async fn check(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Check>> {
    let all = sees_all(&principal)?;
    let intact = repo::content(&state.pool, id, all).await?.intact;
    Ok(Json(Check { intact }))
}

/// Download the file of a piece of evidence. Refused when it was changed.
#[utoipa::path(get, path = "/api/v1/compliance/evidence/{id}/file", tag = "frameworks",
    responses((status = 200, content_type = "application/octet-stream", body = String),
        (status = 403), (status = 404), (status = 409)))]
pub async fn file(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let all = sees_all(&principal)?;
    let c = repo::content(&state.pool, id, all).await?;
    let (name, bytes) = c.file.ok_or(ApiError::NotFound)?;
    if !c.intact {
        return Err(ApiError::Conflict(
            "the content does not match its SHA-256 any more; somebody changed the database".into(),
        ));
    }
    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("evidence.download")
            .target("evidence", id.to_string())
            .details(serde_json::json!({ "file": name })),
    )
    .await?;
    let name = invoker_reporting::safe_filename(&name);
    Ok((
        [
            // Never shown by the browser, whatever is in it.
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (
                HeaderName::from_static("x-content-type-options"),
                "nosniff".to_owned(),
            ),
        ],
        bytes,
    ))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReviewBody {
    /// `accepted` or `rejected`. Rejected evidence does not count.
    pub review: String,
}

/// Say whether a piece of evidence is good enough.
#[utoipa::path(post, path = "/api/v1/compliance/evidence/{id}/review", tag = "frameworks", request_body = ReviewBody,
    responses((status = 200, body = Evidence), (status = 403), (status = 404), (status = 422)))]
pub async fn review(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<ReviewBody>,
) -> ApiResult<Json<Evidence>> {
    principal.require(Permission::FrameworksWrite)?;
    if !["accepted", "rejected"].contains(&b.review.as_str()) {
        return Err(ApiError::validation("review must be accepted or rejected"));
    }
    let mut tx = state.pool.begin().await?;
    repo::review(&mut tx, id, &b.review, &principal.user.username).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("evidence.review")
            .target("evidence", id.to_string())
            .details(serde_json::json!({ "review": b.review })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(repo::one(&state.pool, id, true).await?))
}

#[cfg(test)]
mod tests {
    use super::is_what_it_says;

    #[test]
    fn a_file_is_what_its_name_says() {
        for (name, bytes) in [
            ("scan.PDF", &b"%PDF-1.7"[..]),
            ("a.b.png", b"\x89PNG\r\n\x1a\nx"),
            ("photo.jpeg", b"\xff\xd8\xff\xe0"),
            ("list.xlsx", b"PK\x03\x04"),
            ("notes.txt", "Besprechung für Juli".as_bytes()),
        ] {
            assert!(is_what_it_says(name, bytes), "{name}");
        }
        for (name, bytes) in [
            ("scan.pdf", &b"MZ\x90"[..]),
            ("page.html", b"<script>"),
            ("logo.svg", b"<svg>"),
            ("run.sh", b"#!/bin/sh"),
            ("scan.pdf.exe", b"%PDF-1.7"),
            ("notes.txt", b"a\0b"),
            ("notes.txt", b"\xff\xfe"),
            ("pdf", b"%PDF-1.7"),
            ("", b""),
        ] {
            assert!(!is_what_it_says(name, bytes), "{name}");
        }
    }
}
