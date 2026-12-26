//! Where the audit log is sent: a syslog server or SIEM.

use axum::Json;
use axum::extract::State;
use invoker_audit::forward::{self, Destination, Status};
use invoker_audit::{Actor, AuditEvent, AuditRecord};
use invoker_database::scope;
use invoker_notification::syslog::{self, Syslog};
use invoker_rbac::Permission;
use serde::Serialize;
use time::OffsetDateTime;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ForwardingView {
    /// `null` until it is set up.
    pub destination: Option<Destination>,
    pub status: Option<Status>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ForwardingTest {
    pub sent: bool,
    pub error: Option<String>,
}

/// The destination gets every audit record, so reading them is needed too.
fn allowed(principal: &Principal) -> ApiResult<()> {
    principal.require_platform(Permission::SettingsWrite)?;
    principal.require(Permission::AuditRead)
}

#[utoipa::path(get, path = "/api/v1/audit-forwarding", tag = "audit",
    responses((status = 200, body = ForwardingView), (status = 403)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<ForwardingView>> {
    allowed(&principal)?;
    // It covers the records of all customers.
    scope::platform(async {
        Ok(Json(ForwardingView {
            destination: forward::get(&state.pool).await?,
            status: forward::status(&state.pool).await?,
        }))
    })
    .await
}

/// The cleaned destination, and the fingerprints of its CA certificates.
fn checked(mut d: Destination) -> ApiResult<(Destination, Vec<String>)> {
    d.host = d.host.trim().to_owned();
    d.ca_pem = d
        .ca_pem
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty() && d.transport == "tls");
    d.validate().map_err(ApiError::Validation)?;
    let ca = match &d.ca_pem {
        Some(pem) => syslog::check_ca(pem).map_err(ApiError::Validation)?,
        None => vec![],
    };
    Ok((d, ca))
}

/// Replace the destination, or turn forwarding on or off. Records from
/// before it was turned on are not sent.
#[utoipa::path(put, path = "/api/v1/audit-forwarding", tag = "audit", request_body = Destination,
    responses((status = 200, body = ForwardingView), (status = 403), (status = 422)))]
pub async fn set(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<Destination>,
) -> ApiResult<Json<ForwardingView>> {
    allowed(&principal)?;
    let (new, ca) = checked(body)?;
    let event = AuditEvent::new("audit_forwarding.update")
        .target("audit_forwarding", "audit_forwarding")
        .details(serde_json::json!({
            "enabled": new.enabled, "host": new.host, "port": new.port,
            "transport": new.transport, "format": new.format, "framing": new.framing,
            "ca_sha256": ca,
        }));
    scope::platform(async {
        let mut tx = state.pool.begin().await?;
        forward::change(&mut tx, &new, &principal.actor(), &event).await?;
        ApiResult::Ok(tx.commit().await?)
    })
    .await?;
    get(State(state), principal).await
}

/// Send one message to the destination in the body, without storing it.
#[utoipa::path(post, path = "/api/v1/audit-forwarding/test", tag = "audit",
    request_body = Destination,
    responses((status = 200, body = ForwardingTest), (status = 403), (status = 422)))]
pub async fn test(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<Destination>,
) -> ApiResult<Json<ForwardingTest>> {
    allowed(&principal)?;
    let (d, _) = checked(body)?;
    let error = send_test(&d, &principal.actor()).await.err();
    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("audit_forwarding.test")
            .target("audit_forwarding", "audit_forwarding")
            .details(serde_json::json!({
                "host": d.host, "port": d.port, "sent": error.is_none(), "error": error,
            })),
    )
    .await?;
    Ok(Json(ForwardingTest {
        sent: error.is_none(),
        error,
    }))
}

async fn send_test(d: &Destination, actor: &Actor) -> Result<(), String> {
    let record = AuditRecord {
        id: 0,
        occurred_at: OffsetDateTime::now_utc(),
        actor_type: "user".into(),
        actor_id: actor.id,
        actor_name: actor.name.clone(),
        action: "audit_forwarding.test".into(),
        target_type: None,
        target_id: None,
        outcome: "success".into(),
        client_ip: None,
        request_id: actor.request_id.clone(),
        details: serde_json::json!({ "message": "Test message from Invoker Patch" }),
    };
    let text = forward::message(&record, d, &syslog::hostname(), env!("CARGO_PKG_VERSION"));
    let mut c = Syslog::open(
        &d.host,
        d.port,
        &d.transport,
        &d.framing,
        d.ca_pem.as_deref(),
    )
    .await?;
    c.send(&[text]).await
}
