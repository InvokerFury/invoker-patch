//! Risk register. Reading needs `reports.read`, everything else
//! `frameworks.write`. Users limited to host groups see none of it.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::frameworks::{Link, day};
use invoker_database::repo::risks::{self as repo, Risk, RiskEdit, RiskFilter, RiskStep};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::Date;
use uuid::Uuid;

use super::frameworks::{ApproveBody, control_links, owner, planned, text, today};
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

const TREATMENTS: [&str; 4] = ["mitigate", "avoid", "transfer", "accept"];
/// An accepted risk is looked at again at least once a year.
const ACCEPT_DAYS: i64 = 366;
const NO_REVIEW: &str = "an accepted risk needs a review within a year";

/// The register, open risks with the highest score first, at most 2000.
#[utoipa::path(get, path = "/api/v1/compliance/risks", tag = "frameworks", params(RiskFilter),
    responses((status = 200, body = Vec<Risk>), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<RiskFilter>,
) -> ApiResult<Json<Vec<Risk>>> {
    principal.require(Permission::ReportsRead)?;
    Ok(Json(repo::list(&state.pool, &f, 2 * repo::MAX_OPEN).await?))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RiskDetail {
    #[serde(flatten)]
    pub risk: Risk,
    pub history: Vec<RiskStep>,
    /// The reader may agree to accept the risk.
    pub may_approve: bool,
}

async fn detail(state: &AppState, principal: &Principal, id: Uuid) -> ApiResult<Json<RiskDetail>> {
    let risk = repo::one(&state.pool, id).await?;
    let may_approve = risk.state == "waiting"
        && !risk.overdue
        && !risk.deciders.contains(&principal.user.id)
        && principal.require(Permission::FrameworksWrite).is_ok();
    Ok(Json(RiskDetail {
        history: repo::history(&state.pool, id).await?,
        may_approve,
        risk,
    }))
}

/// One risk with its earlier ratings and decisions.
#[utoipa::path(get, path = "/api/v1/compliance/risks/{id}", tag = "frameworks",
    responses((status = 200, body = RiskDetail), (status = 403), (status = 404)))]
pub async fn one(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RiskDetail>> {
    principal.require(Permission::ReportsRead)?;
    detail(&state, &principal, id).await
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RiskBody {
    pub title: String,
    pub asset: String,
    pub threat: String,
    #[serde(default)]
    pub vulnerability: String,
    /// 1 to 5.
    pub likelihood: i16,
    /// 1 to 5.
    pub impact: i16,
    #[serde(default)]
    pub measures: String,
    /// With the measures: both or none, and not above the values before them.
    pub residual_likelihood: Option<i16>,
    pub residual_impact: Option<i16>,
    /// `mitigate`, `avoid`, `transfer` or `accept`.
    pub treatment: Option<String>,
    /// Needed to accept a risk.
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub plan: String,
    pub owner_id: Option<Uuid>,
    /// Needed to accept a risk, at most a year ahead.
    #[serde(default, with = "day::option")]
    #[schema(value_type = Option<String>)]
    pub review_on: Option<Date>,
    /// Controls that treat it.
    #[serde(default)]
    pub controls: Vec<Link>,
    /// Why it is no risk any more. Closes it; without a reason it is open.
    pub closed_reason: Option<String>,
}

async fn checked(
    state: &AppState,
    principal: &Principal,
    b: &RiskBody,
    before: Option<&Risk>,
) -> ApiResult<RiskEdit> {
    let scale = |n: i16| (1..=5).contains(&n);
    if !scale(b.likelihood) || !scale(b.impact) {
        return Err(ApiError::validation("likelihood and impact go from 1 to 5"));
    }
    let residual = match (b.residual_likelihood, b.residual_impact) {
        (None, None) => None,
        (Some(l), Some(i)) if scale(l) && scale(i) && l <= b.likelihood && i <= b.impact => {
            Some((l, i))
        }
        (Some(_), Some(_)) => {
            return Err(ApiError::validation(
                "what is left must be from 1 to 5 and not above the values before the measures",
            ));
        }
        _ => {
            return Err(ApiError::validation(
                "give both likelihood and impact of what is left, or none",
            ));
        }
    };
    let measures = text(&b.measures, "the measures", 0, 4000)?;
    if measures.is_empty() && residual.is_some_and(|r| r != (b.likelihood, b.impact)) {
        return Err(ApiError::validation(
            "say which measures make the risk smaller",
        ));
    }
    let treatment = match b.treatment.as_deref().filter(|t| !t.is_empty()) {
        None => None,
        Some(t) => Some(
            TREATMENTS
                .into_iter()
                .find(|k| *k == t)
                .ok_or_else(|| ApiError::validation("unknown treatment"))?,
        ),
    };
    let closed_reason = match &b.closed_reason {
        Some(r) => Some(text(r, "the reason to close it", 1, 4000)?),
        None => None,
    };
    let accept = treatment == Some("accept");
    let review_on = planned(b.review_on, "the review")?;
    if accept && review_on.is_none() {
        return Err(ApiError::validation(NO_REVIEW));
    }
    let e = RiskEdit {
        title: text(&b.title, "the title", 1, 200)?,
        asset: text(&b.asset, "the asset", 1, 200)?,
        threat: text(&b.threat, "the threat", 1, 2000)?,
        vulnerability: text(&b.vulnerability, "the weakness", 0, 2000)?,
        likelihood: b.likelihood,
        impact: b.impact,
        measures,
        residual,
        treatment,
        reason: text(&b.reason, "the reason", if accept { 10 } else { 0 }, 4000)?,
        plan: text(&b.plan, "the plan", 0, 4000)?,
        owner_id: owner(
            state,
            principal,
            b.owner_id,
            before.and_then(|r| r.owner_id),
        )
        .await?,
        review_on,
        closed_reason,
        controls: control_links(&b.controls)?,
    };
    // A date that has passed since holds only for what was decided then.
    let kept = e.closed_reason.is_some() || before.is_some_and(|r| e.same_decision(r));
    let last = today() + time::Duration::days(ACCEPT_DAYS);
    if accept && !kept && e.review_on.is_some_and(|d| d < today() || d > last) {
        return Err(ApiError::validation(NO_REVIEW));
    }
    Ok(e)
}

/// More open risks than the limit are refused, and nothing is stored.
async fn room(tx: &mut sqlx::PgConnection) -> ApiResult<()> {
    if repo::count(tx, false).await? > repo::MAX_OPEN {
        return Err(ApiError::Conflict(
            "the register has 1000 open risks; close or join some first".into(),
        ));
    }
    Ok(())
}

fn audit(action: &'static str, id: Uuid, number: i32, e: &RiskEdit) -> AuditEvent {
    AuditEvent::new(action)
        .target("risk", id.to_string())
        .details(serde_json::json!({
            "number": number, "title": e.title, "likelihood": e.likelihood, "impact": e.impact,
            "residual": e.residual, "treatment": e.treatment, "reason": e.reason, "owner_id": e.owner_id,
            "review_on": e.review_on.map(|d| d.to_string()), "closed_reason": e.closed_reason,
        }))
}

/// Add a risk.
#[utoipa::path(post, path = "/api/v1/compliance/risks", tag = "frameworks", request_body = RiskBody,
    responses((status = 201, body = RiskDetail), (status = 403), (status = 409), (status = 422)))]
pub async fn add(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<RiskBody>,
) -> ApiResult<(StatusCode, Json<RiskDetail>)> {
    principal.require(Permission::FrameworksWrite)?;
    let e = checked(&state, &principal, &b, None).await?;
    if e.closed_reason.is_some() {
        return Err(ApiError::validation("a new risk is open"));
    }
    let user = (principal.user.id, principal.user.username.as_str());
    let mut tx = state.pool.begin().await?;
    repo::lock(&mut tx).await?;
    let (id, number) = repo::add(&mut tx, &e, user).await?;
    room(&mut tx).await?;
    let event = audit("risk.add", id, number, &e);
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, detail(&state, &principal, id).await?))
}

/// Change, close or open a risk again.
#[utoipa::path(put, path = "/api/v1/compliance/risks/{id}", tag = "frameworks", request_body = RiskBody,
    responses((status = 200, body = RiskDetail), (status = 403), (status = 404), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<RiskBody>,
) -> ApiResult<Json<RiskDetail>> {
    principal.require(Permission::FrameworksWrite)?;
    let before = repo::one(&state.pool, id).await?;
    let e = checked(&state, &principal, &b, Some(&before)).await?;
    let user = (principal.user.id, principal.user.username.as_str());
    let mut tx = state.pool.begin().await?;
    let opens = before.state == "closed" && e.closed_reason.is_none();
    if opens {
        repo::lock(&mut tx).await?;
    }
    repo::update(&mut tx, id, &e, user).await?;
    if opens {
        room(&mut tx).await?;
    }
    let event = audit("risk.update", id, before.number, &e);
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    detail(&state, &principal, id).await
}

/// Agree to accept a risk. Whoever worked on that decision cannot, also where people may
/// approve their own patch jobs.
#[utoipa::path(post, path = "/api/v1/compliance/risks/{id}/approve", tag = "frameworks",
    request_body = ApproveBody,
    responses((status = 200, body = RiskDetail), (status = 403), (status = 404), (status = 409)))]
pub async fn approve(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<ApproveBody>,
) -> ApiResult<Json<RiskDetail>> {
    principal.require(Permission::FrameworksWrite)?;
    let risk = repo::one(&state.pool, id).await?;
    let mut tx = state.pool.begin().await?;
    let Some(deciders) = repo::waiting(&mut tx, id, b.judged_at).await? else {
        return Err(ApiError::Conflict(
            "there is nothing to agree to, the review is overdue, or the risk was changed; reload the page".into(),
        ));
    };
    if deciders.contains(&principal.user.id) {
        return Err(ApiError::Denied(
            "somebody else has to agree to accept this risk".into(),
        ));
    }
    let user = (principal.user.id, principal.user.username.as_str());
    repo::approve(&mut tx, id, user).await?;
    // The lock and `judged_at` make sure that this is what was agreed to.
    let event = AuditEvent::new("risk.approve")
        .target("risk", id.to_string())
        .details(serde_json::json!({
            "number": risk.number, "title": risk.title, "score": risk.score, "reason": risk.reason,
            "review_on": risk.review_on.map(|d| d.to_string()),
        }));
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    detail(&state, &principal, id).await
}
