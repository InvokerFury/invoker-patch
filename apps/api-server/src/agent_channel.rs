//! Agent channel: public enrollment endpoint and the mTLS agent listener.
//!
//! Enrollment (`POST /api/v1/agents/enroll`) runs on the normal API port
//! because the agent has no certificate yet; it is authorised by a one-time
//! token. Everything afterwards goes over a separate listener that requires
//! a client certificate issued by the agent CA. Each request is checked
//! against the database (certificate not revoked, agent active) and for
//! replay (timestamp + nonce).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration as StdDuration, Instant};

use anyhow::Context;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::routing::post;
use axum::{Extension, Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use invoker_agent_protocol::identity::{proof_binding, usable_vm_uuid};
use invoker_agent_protocol::replay::{self, ReplayError};
use invoker_agent_protocol::{
    AgentConfig, EnrollRequest, EnrollResponse, Heartbeat, HeartbeatResponse, Instance,
    InventoryReport, PROTOCOL_VERSION, RenewRequest, RenewResponse, headers,
    jobs::{self as agent_jobs, Job, JobResult, SignedJob},
    telemetry::{MetricsAck, MetricsReport},
};
use invoker_audit::{Actor, ActorType, AuditEvent, Outcome};
use invoker_auth::token::{self, TokenKind};
use invoker_database::repo::{
    agents, checks, enrollment_tokens, identity, inventory, metrics as host_metrics, patches,
};
use invoker_database::scope;
use invoker_pki::ClientIdentity;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use time::{Duration, OffsetDateTime};
use tokio::sync::{Semaphore, watch};
use tower::{ServiceBuilder, ServiceExt};
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::RequestContext;
use crate::rate_limit::address_key;
use crate::state::{AgentRuntime, AppState};

fn runtime(state: &AppState) -> ApiResult<&AgentRuntime> {
    state
        .agents
        .as_deref()
        .ok_or_else(|| ApiError::Unavailable("agent channel is disabled on this server".into()))
}

fn agent_config(state: &AppState, rt: &AgentRuntime) -> AgentConfig {
    AgentConfig {
        heartbeat_interval_secs: state.cfg.agent.heartbeat_interval_secs,
        inventory_interval_secs: state.cfg.agent.inventory_interval_secs,
        metrics_interval_secs: state.cfg.agent.metrics_interval_secs,
        job_signing_key: Some(rt.ca.job_verifying_key_b64()),
    }
    .sanitized()
}

fn agent_actor(agent_id: Uuid, name: &str, ctx: &RequestContext) -> Actor {
    Actor {
        kind: ActorType::Agent,
        id: Some(agent_id),
        name: Some(name.to_owned()),
        client_ip: ctx.client_ip,
        request_id: ctx.request_id.clone(),
    }
}

/// Enroll a host with a one-time token and receive a client certificate.
#[utoipa::path(post, path = "/api/v1/agents/enroll", tag = "agents",
    request_body(content = Object, description = "EnrollRequest from crates/agent-protocol"),
    responses((status = 200, description = "Enrolled"), (status = 401, body = crate::error::ErrorBody)))]
pub async fn enroll(
    State(state): State<AppState>,
    ctx: RequestContext,
    Json(req): Json<EnrollRequest>,
) -> ApiResult<Json<EnrollResponse>> {
    let rt = runtime(&state)?;
    let ip_key = address_key(ctx.client_ip);
    if let Err(wait) = rt.enroll_limiter.check(&ip_key) {
        return Err(ApiError::RateLimited(wait.as_secs().max(1)));
    }
    if req.protocol_version != PROTOCOL_VERSION {
        return Err(ApiError::validation(format!(
            "unsupported protocol version {}",
            req.protocol_version
        )));
    }
    req.validate()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    if !token::looks_valid(TokenKind::Enrollment, &req.token) {
        rt.enroll_limiter.fail(&ip_key);
        return Err(ApiError::InvalidCredentials);
    }

    let mut tx = state.pool.begin().await?;
    let Some(used) = enrollment_tokens::consume(&mut *tx, &token::hash_token(&req.token)).await?
    else {
        drop(tx);
        rt.enroll_limiter.fail(&ip_key);
        invoker_audit::record_detached(
            &state.pool,
            &ctx.anonymous_actor(Some(req.hostname.clone())),
            &AuditEvent::new("agents.enroll").outcome(Outcome::Failure),
        )
        .await;
        return Err(ApiError::InvalidCredentials);
    };
    // The host belongs to the customer that issued the token.
    scope::within(&mut tx, used.tenant_id).await?;
    let instance = req.instance.clone().map(|i| Instance {
        machine_id: req.machine_id.to_lowercase(),
        vm_uuid: i.vm_uuid.and_then(usable_vm_uuid),
        ..i
    });
    let me = agents::Enrolling {
        machine_id: &req.machine_id.to_lowercase(),
        hostname: &req.hostname,
        agent_version: &req.agent_version,
        vm_uuid: instance.as_ref().and_then(|i| i.vm_uuid),
        token_id: used.id,
    };
    let host = match used.agent_id {
        // An administrator chose the host.
        Some(id) => Some(id),
        None => earlier_host(&state, &mut tx, &req, instance.as_ref()).await?,
    };
    let reenrolled = host.is_some();
    let agent_id = match host {
        Some(id) => {
            agents::continue_enrolled(&mut tx, id, &me).await?;
            id
        }
        None => agents::insert_enrolled(&mut tx, &me).await?,
    };
    let issued = rt
        .ca
        .sign_agent_csr(
            &req.csr_pem,
            agent_id,
            Duration::days(state.cfg.agent.cert_validity_days),
        )
        .map_err(|e| match e {
            invoker_pki::PkiError::BadCsr => {
                ApiError::validation("invalid certificate signing request")
            }
            other => ApiError::Internal(other.into()),
        })?;
    agents::insert_certificate(
        &mut *tx,
        agent_id,
        &agents::NewCertificate {
            serial_hex: &issued.serial_hex,
            fingerprint_sha256: &issued.fingerprint_sha256,
            not_before: issued.not_before,
            not_after: issued.not_after,
        },
    )
    .await?;
    if let Some(i) = &instance {
        let ip = ctx.client_ip.map(|ip| ip.to_string());
        identity::enrolled(&mut tx, agent_id, i, ip.as_deref(), &issued.serial_hex).await?;
    }
    identity::note_certificate(&mut *tx, agent_id, &issued.fingerprint_sha256).await?;
    invoker_audit::record(
        &mut *tx,
        &agent_actor(agent_id, &req.hostname, &ctx),
        &AuditEvent::new("agents.enroll")
            .target("agent", agent_id)
            .details(serde_json::json!({
                "hostname": req.hostname,
                "enrollment_token": used.id,
                "reenrolled": reenrolled,
                "recovery": used.agent_id.is_some(),
                "machine_id": me.machine_id,
                "vm_uuid": me.vm_uuid,
                "certificate_serial": issued.serial_hex,
            })),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(EnrollResponse {
        agent_id,
        certificate_pem: issued.pem,
        ca_certificate_pem: rt.ca.ca_pem().to_owned(),
        agent_endpoint: state.cfg.agent.public_endpoint.clone(),
        config: agent_config(&state, rt),
        continued: Some(reenrolled),
    }))
}

/// The host that this machine was before, if it proves that it has the key
/// of that host and is not a clone of it.
async fn earlier_host(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    req: &EnrollRequest,
    instance: Option<&Instance>,
) -> ApiResult<Option<Uuid>> {
    let Some(p) = &req.previous else {
        return Ok(None);
    };
    let binding = proof_binding(&req.token, &req.csr_pem);
    let Ok(fingerprint) = invoker_pki::check_key_proof(&p.certificate_pem, &p.proof_pem, &binding)
    else {
        tracing::warn!(agent = %p.agent_id, "enrollment without a valid proof of the earlier identity");
        return Ok(None);
    };
    let same = identity::may_continue(
        tx,
        p.agent_id,
        &fingerprint,
        instance,
        state.cfg.agent.silent_secs(),
    )
    .await?;
    Ok(same.then_some(p.agent_id))
}

/// Tell people about a machine that uses the identity of another one.
async fn report_copy(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent_id: Uuid,
    i: &Instance,
    ctx: &RequestContext,
) -> ApiResult<()> {
    tracing::warn!(agent = %agent_id, boot_id = %i.boot_id, hostname = i.hostname.as_deref(),
        ip = ?ctx.client_ip, "a second machine reports with the identity of this host; refused");
    metrics::counter!("invoker_agent_identity_conflicts_total").increment(1);
    invoker_audit::record(
        &mut **tx,
        &agent_actor(agent_id, "agent", ctx),
        &AuditEvent::new("agents.identity_conflict")
            .target("agent", agent_id)
            .outcome(Outcome::Failure)
            .details(serde_json::json!({
                "hostname": i.hostname, "machine_id": i.machine_id, "vm_uuid": i.vm_uuid, "boot_id": i.boot_id,
            })),
    )
    .await?;
    Ok(())
}

/// An authenticated agent on the mTLS channel.
#[derive(Clone, Debug)]
pub struct AgentPrincipal {
    pub agent_id: Uuid,
    pub serial_hex: String,
    /// The system it runs on; none before 0.11.
    pub instance: Option<Instance>,
    /// Seconds that its clock is ahead of ours.
    pub clock_offset: i32,
    pub ctx: RequestContext,
}

impl FromRequestParts<AppState> for AgentPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let rt = runtime(state)?;
        // Set per connection by the TLS listener after rustls verified the chain.
        let ident = parts
            .extensions
            .get::<ClientIdentity>()
            .cloned()
            .ok_or(ApiError::Unauthenticated)?;
        let header = |n: &str| parts.headers.get(n).and_then(|v| v.to_str().ok());
        if header(headers::PROTOCOL).and_then(|v| v.parse::<u32>().ok()) != Some(PROTOCOL_VERSION) {
            return Err(ApiError::validation(
                "unsupported or missing protocol version",
            ));
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let replay_err = |e: ReplayError| ApiError::Denied(format!("replay protection: {e}"));
        let sent = replay::check_timestamp(header(headers::TIMESTAMP), now).map_err(replay_err)?;
        let nonce = replay::check_nonce_format(header(headers::NONCE)).map_err(replay_err)?;
        let instance = header(headers::INSTANCE)
            .map(Instance::from_header)
            .transpose()
            .map_err(|e| ApiError::validation(e.to_string()))?;
        let mut ctx = RequestContext::from_parts(parts, 0);
        if let Some(peer) = parts.extensions.get::<PeerAddr>() {
            ctx.client_ip = Some(peer.0.ip());
        }
        let ip = ctx.client_ip.map(|ip| ip.to_string());
        let host = scope::platform(agents::authenticate_certificate(
            &state.pool,
            ident.agent_id,
            &ident.serial_hex,
            instance.as_ref(),
        ))
        .await?;
        let Some((tenant, known)) = host else {
            tracing::warn!(agent = %ident.agent_id, serial = %ident.serial_hex, "rejected revoked or unknown agent certificate");
            if let Some(i) = &instance {
                // Perhaps a clone whose certificate the original has replaced.
                let noted: ApiResult<()> = scope::platform(async {
                    let mut tx = state.pool.begin().await?;
                    let (id, serial) = (ident.agent_id, &ident.serial_hex);
                    if identity::note_outdated(&mut tx, id, serial, i, ip.as_deref()).await? {
                        report_copy(&mut tx, id, i, &ctx).await?;
                    }
                    Ok(tx.commit().await?)
                })
                .await;
                if let Err(e) = noted {
                    tracing::error!(error = ?e, "could not record an outdated certificate");
                }
            }
            return Err(ApiError::Unauthenticated);
        };
        // An agent reaches only the data of its customer.
        scope::enter(tenant);
        rt.nonces
            .check_and_insert(&ident.agent_id.to_string(), nonce, now)
            .map_err(replay_err)?;
        if let Some(i) = instance.as_ref().filter(|_| !known) {
            let mut tx = state.pool.begin().await?;
            let window = state.cfg.agent.silent_secs();
            let answer = identity::admit(
                &mut tx,
                ident.agent_id,
                i,
                ip.as_deref(),
                &ident.serial_hex,
                window,
            )
            .await?;
            if answer == (identity::Admission::Refused { new: true }) {
                report_copy(&mut tx, ident.agent_id, i, &ctx).await?;
            }
            tx.commit().await?;
            if answer != identity::Admission::Admitted {
                return Err(ApiError::IdentityInUse);
            }
        }
        Ok(AgentPrincipal {
            agent_id: ident.agent_id,
            serial_hex: ident.serial_hex,
            instance,
            // The check above keeps it small.
            clock_offset: i32::try_from(sent - now).unwrap_or(0),
            ctx,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

async fn heartbeat(
    State(state): State<AppState>,
    agent: AgentPrincipal,
    Json(hb): Json<Heartbeat>,
) -> ApiResult<Json<HeartbeatResponse>> {
    let rt = runtime(&state)?;
    hb.validate()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    let health = serde_json::to_value(&hb.health).map_err(|e| ApiError::Internal(e.into()))?;
    let superseded =
        agents::supersede_older_certificates(&state.pool, agent.agent_id, &agent.serial_hex)
            .await?;
    if superseded > 0 {
        tracing::info!(agent = %agent.agent_id, count = superseded, "revoked certificates superseded by renewal");
    }
    let needs_inventory = agents::record_heartbeat(
        &state.pool,
        agent.agent_id,
        &hb.agent_version,
        hb.reboot_required,
        &health,
        hb.checks.is_some(),
        hb.checks.as_ref().is_some_and(|c| c.reads_logs),
    )
    .await?;
    let checks = match &hb.checks {
        Some(report) => checks::exchange(&state.pool, agent.agent_id, report).await?,
        None => None,
    };
    Ok(Json(HeartbeatResponse {
        server_time: OffsetDateTime::now_utc().unix_timestamp(),
        config: agent_config(&state, rt),
        inventory_requested: needs_inventory,
        jobs_pending: patches::has_queued(&state.pool, agent.agent_id).await?,
        checks,
    }))
}

#[derive(serde::Serialize)]
struct InventoryAck {
    unchanged: bool,
    changes: usize,
    packages: usize,
}

async fn inventory_report(
    State(state): State<AppState>,
    agent: AgentPrincipal,
    Json(report): Json<InventoryReport>,
) -> ApiResult<Json<InventoryAck>> {
    report
        .validate()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    let rt = runtime(&state)?;
    let Ok(Ok(_slot)) = tokio::time::timeout(
        StdDuration::from_secs(5),
        rt.inventory_slots.clone().acquire_owned(),
    )
    .await
    else {
        metrics::counter!("invoker_inventory_backpressure_total").increment(1);
        return Err(ApiError::RateLimited(30));
    };
    let mut tx = state.pool.begin().await?;
    let out =
        inventory::apply_report(&mut tx, agent.agent_id, &report, agent.instance.as_ref()).await?;
    if !out.unchanged && out.changes > 0 {
        invoker_audit::record(
            &mut *tx,
            &agent_actor(agent.agent_id, &report.facts.hostname, &agent.ctx),
            &AuditEvent::new("inventory.changed")
                .target("agent", agent.agent_id)
                .details(serde_json::json!({ "changes": out.changes, "packages": out.packages })),
        )
        .await?;
    }
    tx.commit().await?;
    metrics::counter!("invoker_inventory_reports_total", "unchanged" => out.unchanged.to_string())
        .increment(1);
    Ok(Json(InventoryAck {
        unchanged: out.unchanged,
        changes: out.changes,
        packages: out.packages,
    }))
}

/// Store resource metrics. No audit record: they are measurements, and a
/// host sends them every minute.
async fn metrics_report(
    State(state): State<AppState>,
    agent: AgentPrincipal,
    Json(report): Json<MetricsReport>,
) -> ApiResult<Json<MetricsAck>> {
    let rt = runtime(&state)?;
    report
        .validate()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    // Turned off since the agent last heard from the server.
    if state.cfg.agent.metrics_interval_secs == 0 {
        return Ok(Json(MetricsAck {
            stored: 0,
            skipped: report.samples.len(),
        }));
    }
    let Ok(Ok(_slot)) =
        tokio::time::timeout(StdDuration::from_secs(5), rt.metrics_slots.acquire()).await
    else {
        metrics::counter!("invoker_metrics_backpressure_total").increment(1);
        return Err(ApiError::RateLimited(30));
    };
    let mut tx = state.pool.begin().await?;
    let ack = host_metrics::store(&mut tx, agent.agent_id, &report.samples).await?;
    host_metrics::note_clock(&mut tx, agent.agent_id, agent.clock_offset).await?;
    tx.commit().await?;
    metrics::counter!("invoker_metric_samples_total", "result" => "stored")
        .increment(ack.stored as u64);
    metrics::counter!("invoker_metric_samples_total", "result" => "skipped")
        .increment(ack.skipped as u64);
    Ok(Json(ack))
}

async fn renew(
    State(state): State<AppState>,
    agent: AgentPrincipal,
    Json(req): Json<RenewRequest>,
) -> ApiResult<Json<RenewResponse>> {
    let rt = runtime(&state)?;
    if req.csr_pem.len() > 8192 {
        return Err(ApiError::validation("CSR too large"));
    }
    let issued = rt
        .ca
        .sign_agent_csr(
            &req.csr_pem,
            agent.agent_id,
            Duration::days(state.cfg.agent.cert_validity_days),
        )
        .map_err(|_| ApiError::validation("invalid certificate signing request"))?;
    let mut tx = state.pool.begin().await?;
    agents::insert_certificate(
        &mut *tx,
        agent.agent_id,
        &agents::NewCertificate {
            serial_hex: &issued.serial_hex,
            fingerprint_sha256: &issued.fingerprint_sha256,
            not_before: issued.not_before,
            not_after: issued.not_after,
        },
    )
    .await?;
    identity::note_certificate(&mut *tx, agent.agent_id, &issued.fingerprint_sha256).await?;
    invoker_audit::record(
        &mut *tx,
        &agent_actor(agent.agent_id, "agent", &agent.ctx),
        &AuditEvent::new("agents.certificate_renew")
            .target("agent", agent.agent_id)
            .details(serde_json::json!({
                "previous_serial": agent.serial_hex,
                "new_serial": issued.serial_hex,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RenewResponse {
        certificate_pem: issued.pem,
    }))
}

/// Hand the agent its next queued job, signed with the job key it pinned
/// at enrollment. `null` when nothing is queued.
async fn next_job(
    State(state): State<AppState>,
    agent: AgentPrincipal,
) -> ApiResult<Json<Option<SignedJob>>> {
    let rt = runtime(&state)?;
    let mut tx = state.pool.begin().await?;
    let Some((id, operation, deadline)) = patches::take_next(&mut tx, agent.agent_id).await? else {
        tx.commit().await?;
        return Ok(Json(None));
    };
    let job = Job {
        id,
        agent_id: agent.agent_id,
        operation,
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        expires_at: deadline.unix_timestamp(),
    };
    let signed = agent_jobs::sign(job, rt.ca.job_signing_key())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("signing job: {e}")))?;
    invoker_audit::record(
        &mut *tx,
        &agent_actor(agent.agent_id, "agent", &agent.ctx),
        &AuditEvent::new("agent_job.delivered")
            .target("agent_job", id)
            .details(serde_json::json!({ "operation": signed.job.operation.kind() })),
    )
    .await?;
    tx.commit().await?;
    metrics::counter!("invoker_agent_jobs_delivered_total").increment(1);
    Ok(Json(Some(signed)))
}

#[derive(serde::Serialize)]
struct ResultAck {
    accepted: bool,
}

/// Store a job result. Unknown or already reported jobs get 409, which
/// tells the agent to drop the result instead of retrying forever.
async fn job_result(
    State(state): State<AppState>,
    agent: AgentPrincipal,
    Json(mut result): Json<JobResult>,
) -> ApiResult<Json<ResultAck>> {
    result
        .validate()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    if !result.steps.is_empty() {
        // Logs can hold passwords and tokens: they are not stored.
        let clean = |s: &mut String| *s = invoker_ai::redact::text(s).0;
        for s in &mut result.steps {
            clean(&mut s.output);
            s.detail.as_mut().map(clean);
        }
        result.error.as_mut().map(clean);
    }
    let mut tx = state.pool.begin().await?;
    let Some(done) = patches::complete(&mut tx, agent.agent_id, &result).await? else {
        return Err(ApiError::Conflict(
            "unknown job, or its result was already recorded".into(),
        ));
    };
    let outcome = match result.outcome {
        agent_jobs::JobOutcome::Succeeded => Outcome::Success,
        _ => Outcome::Failure,
    };
    invoker_audit::record(
        &mut *tx,
        &agent_actor(agent.agent_id, "agent", &agent.ctx),
        &AuditEvent::new("agent_job.completed")
            .target("agent_job", result.job_id)
            .outcome(outcome)
            .details(serde_json::json!({
                "kind": done.kind,
                "outcome": result.outcome.as_str(),
                "patch_job": done.job_id,
                "target": done.target_id,
                "target_status": done.target_status,
                "exit_code": result.exit_code,
                "changes": result.transaction.len(),
            })),
    )
    .await?;
    tx.commit().await?;
    metrics::counter!("invoker_agent_job_results_total", "kind" => done.kind, "outcome" => result.outcome.as_str())
        .increment(1);
    Ok(Json(ResultAck { accepted: true }))
}

/// Binary of a signed release, only for an agent with an update job for it.
/// The agent verifies the bytes against the signed manifest in its job.
async fn release_binary(
    State(state): State<AppState>,
    agent: AgentPrincipal,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse;
    let Some(bytes) =
        invoker_database::repo::agent_releases::binary_for_agent(&state.pool, id, agent.agent_id)
            .await?
    else {
        return Err(ApiError::NotFound);
    };
    metrics::counter!("invoker_agent_release_downloads_total").increment(1);
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
        bytes,
    )
        .into_response())
}

/// Routes served on the mTLS listener.
pub fn agent_router(state: AppState) -> Router {
    let max_body = state.cfg.agent.max_body_bytes;
    Router::new()
        .route(invoker_agent_protocol::paths::HEARTBEAT, post(heartbeat))
        .route(
            invoker_agent_protocol::paths::INVENTORY,
            post(inventory_report),
        )
        .route(invoker_agent_protocol::paths::METRICS, post(metrics_report))
        .route(invoker_agent_protocol::paths::RENEW, post(renew))
        .route(invoker_agent_protocol::paths::JOBS_NEXT, post(next_job))
        .route(invoker_agent_protocol::paths::JOB_RESULT, post(job_result))
        .route(
            invoker_agent_protocol::paths::RELEASE_BINARY,
            axum::routing::get(release_binary),
        )
        .fallback(crate::routes::health::not_found)
        .with_state(state)
        // Limit applies to the decompressed body (gzip bombs).
        .layer(
            ServiceBuilder::new()
                .layer(RequestDecompressionLayer::new())
                .layer(RequestBodyLimitLayer::new(max_body)),
        )
        .layer(axum::middleware::from_fn(crate::middleware::host_scope))
}

const SERVER_CERT_VALIDITY: Duration = Duration::days(90);
/// How often a running server replaces its certificate. Far below the
/// validity, so that a failed try has many more before agents notice.
const SERVER_CERT_RENEWAL: StdDuration = StdDuration::from_secs(24 * 3600);

/// Build the rustls server config: our server cert, client certs required
/// and verified against the agent CA.
pub fn tls_config(state: &AppState) -> anyhow::Result<rustls::ServerConfig> {
    let rt = state.agents.as_deref().context("agent channel disabled")?;
    // ring keeps the build free of a C toolchain dependency and matches the
    // agent; it lacks post-quantum key exchange (tracked for Sprint 10).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(rt.ca.ca_der().to_vec()))?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let (chain_pem, key_pem) = rt
        .ca
        .issue_server_cert(&state.cfg.agent.server_names, SERVER_CERT_VALIDITY)?;
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(chain_pem.as_bytes()).collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Per-connection request tracking for the idle timeout.
struct Activity {
    in_flight: AtomicUsize,
    last: std::sync::Mutex<Instant>,
}

/// Run the mTLS listener until `shutdown` flips to true.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_renewing(listener, state, shutdown, SERVER_CERT_RENEWAL).await
}

/// [`serve`] with a server certificate that is replaced every `renew_every`.
/// Open connections keep the one they started with.
pub async fn serve_renewing(
    listener: tokio::net::TcpListener,
    state: AppState,
    mut shutdown: watch::Receiver<bool>,
    renew_every: StdDuration,
) -> anyhow::Result<()> {
    let mut renewal = tokio::time::interval(renew_every);
    renewal.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    renewal.tick().await;
    let mut acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config(&state)?));
    let app = agent_router(state.clone());
    let permits = Arc::new(Semaphore::new(state.cfg.agent.max_connections));
    let idle_timeout = StdDuration::from_secs(state.cfg.agent.idle_timeout_secs.max(1));
    loop {
        let (tcp, peer) = tokio::select! {
            res = listener.accept() => match res {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "agent listener accept failed");
                    tokio::time::sleep(StdDuration::from_millis(100)).await;
                    continue;
                }
            },
            _ = renewal.tick() => {
                match tls_config(&state) {
                    Ok(c) => acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(c)),
                    Err(e) => tracing::error!(error = %format!("{e:#}"),
                        "could not renew the certificate of the agent listener; trying again later"),
                }
                continue;
            }
            _ = shutdown.changed() => break,
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "agent connection limit reached; dropping connection");
            continue;
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        let mut conn_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls = match tokio::time::timeout(StdDuration::from_secs(10), acceptor.accept(tcp))
                .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, error = %e, "agent TLS handshake failed");
                    return;
                }
                Err(_) => return,
            };
            let ident = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| invoker_pki::client_identity(c.as_ref()));
            let ident = match ident {
                Some(Ok(i)) => i,
                _ => {
                    tracing::warn!(%peer, "agent connection without a usable client certificate");
                    return;
                }
            };
            let svc = app.layer(Extension(ident)).layer(Extension(PeerAddr(peer)));
            let activity = Arc::new(Activity {
                in_flight: AtomicUsize::new(0),
                last: std::sync::Mutex::new(Instant::now()),
            });
            let act = activity.clone();
            let hyper_svc =
                hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let act = act.clone();
                    act.in_flight.fetch_add(1, Ordering::Relaxed);
                    let fut = svc.clone().oneshot(req.map(axum::body::Body::new));
                    async move {
                        let res = fut.await;
                        if let Ok(mut t) = act.last.lock() {
                            *t = Instant::now();
                        }
                        act.in_flight.fetch_sub(1, Ordering::Relaxed);
                        res
                    }
                });
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), hyper_svc);
            tokio::pin!(conn);
            // Close idle keep-alive connections: an agent talks once a minute,
            // and holding its socket in between only uses up connection slots.
            let mut idle_check = tokio::time::interval(StdDuration::from_secs(5));
            idle_check.tick().await;
            loop {
                tokio::select! {
                    res = conn.as_mut() => {
                        if let Err(e) = res {
                            tracing::debug!(%peer, error = %e, "agent connection ended with error");
                        }
                        break;
                    }
                    _ = conn_shutdown.changed() => {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                        break;
                    }
                    _ = idle_check.tick() => {
                        if activity.in_flight.load(Ordering::Relaxed) == 0
                            && activity.last.lock().map(|t| t.elapsed() >= idle_timeout).unwrap_or(true)
                        {
                            // Graceful: finishes a request that races with this.
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                            break;
                        }
                    }
                }
            }
        });
    }
    tracing::info!("agent listener stopped");
    Ok(())
}
