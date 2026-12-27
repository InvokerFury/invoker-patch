//! AI providers, the limits of a customer, every request to a provider and
//! the questions people ask. The sealed key is only read by [`usable`] and
//! [`stored`], never selected into listings.

use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::channels::SecretChange;
use crate::{DbError, DbResult};

/// Waiting or running questions of one person, and of one customer.
const MAX_OPEN_USER: i64 = 3;
const MAX_OPEN_TENANT: i64 = 20;
/// Questions of one customer answered at the same time.
const MAX_RUNNING_TENANT: i64 = 2;
/// Failures in a row before a provider is left alone for a while.
const FAILURES_BEFORE_PAUSE: i32 = 3;

// ---------------------------------------------------------------- settings

#[derive(Debug, Clone, PartialEq, Serialize, FromRow, utoipa::ToSchema)]
pub struct AiSettings {
    pub enabled: bool,
    /// Tokens for each calendar month (UTC).
    pub monthly_tokens: i64,
    /// Millionths of a US dollar for each calendar month; null for no limit.
    pub monthly_cost: Option<i64>,
    pub requests_per_minute: i32,
    /// Whether a model may read what runbooks printed, such as lines of a log.
    pub share_output: bool,
    pub updater_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub updated_at: Option<OffsetDateTime>,
}

const SETTINGS: &str = "SELECT enabled, monthly_tokens, monthly_cost, requests_per_minute, share_output, updater_name, \
    CASE WHEN updater_name IS NOT NULL THEN updated_at END AS updated_at FROM ai_settings WHERE tenant_id = $1";

pub async fn settings(conn: &mut PgConnection, tenant: Uuid) -> DbResult<AiSettings> {
    let row = sqlx::query_as(SETTINGS)
        .bind(tenant)
        .fetch_optional(conn)
        .await?;
    Ok(row.unwrap_or(AiSettings {
        enabled: false,
        monthly_tokens: 2_000_000,
        monthly_cost: None,
        requests_per_minute: 30,
        share_output: false,
        updater_name: None,
        updated_at: None,
    }))
}

/// The settings, locked until the transaction ends. Everything that counts
/// against a limit takes this lock first.
pub async fn lock_settings(conn: &mut PgConnection, tenant: Uuid) -> DbResult<AiSettings> {
    sqlx::query("INSERT INTO ai_settings (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(tenant)
        .execute(&mut *conn)
        .await?;
    Ok(
        sqlx::query_as(sqlx::AssertSqlSafe(format!("{SETTINGS} FOR UPDATE")))
            .bind(tenant)
            .fetch_one(conn)
            .await?,
    )
}

pub struct SettingsInput {
    pub enabled: bool,
    pub monthly_tokens: i64,
    pub monthly_cost: Option<i64>,
    pub requests_per_minute: i32,
    pub share_output: bool,
}

pub async fn save_settings(
    conn: &mut PgConnection,
    tenant: Uuid,
    s: &SettingsInput,
    updater: &str,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE ai_settings SET enabled = $2, monthly_tokens = $3, monthly_cost = $4, \
           requests_per_minute = $5, updater_name = $6, share_output = $7, updated_at = now() WHERE tenant_id = $1",
    )
    .bind(tenant)
    .bind(s.enabled)
    .bind(s.monthly_tokens)
    .bind(s.monthly_cost)
    .bind(s.requests_per_minute)
    .bind(updater)
    .bind(s.share_output)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

// --------------------------------------------------------------- providers

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct AiProvider {
    pub id: Uuid,
    pub name: String,
    /// Kind, model, address and limits.
    #[schema(value_type = Object)]
    pub settings: Json<serde_json::Value>,
    /// Whether a key is stored. Its value is never returned.
    pub has_secret: bool,
    pub secret_hint: Option<String>,
    pub enabled: bool,
    /// The lowest is asked first.
    pub position: i32,
    /// Millionths of a US dollar for a million tokens; null when not known.
    pub input_price: Option<i64>,
    pub output_price: Option<i64>,
    /// `new` (never used), `ok`, `failing` or `paused` (left alone after
    /// several failures).
    pub state: String,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub paused_until: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_error_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_success_at: Option<OffsetDateTime>,
}

const PROVIDER: &str = "SELECT id, name, settings, secret IS NOT NULL AS has_secret, secret_hint, enabled, \
    position, input_price, output_price, \
    CASE WHEN paused_until > now() THEN 'paused' WHEN failures > 0 THEN 'failing' \
      WHEN last_success_at IS NOT NULL THEN 'ok' ELSE 'new' END AS state, \
    CASE WHEN paused_until > now() THEN paused_until END AS paused_until, \
    CASE WHEN failures > 0 THEN last_error END AS last_error, last_error_at, last_success_at FROM ai_providers";

pub async fn providers<'e>(db: impl PgExecutor<'e>) -> DbResult<Vec<AiProvider>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{PROVIDER} ORDER BY position, lower(name), id"
    )))
    .fetch_all(db)
    .await?)
}

pub async fn provider<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<AiProvider> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{PROVIDER} WHERE id = $1")))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

/// What is needed to ask a provider.
#[derive(Debug, Clone, FromRow)]
pub struct StoredProvider {
    pub id: Uuid,
    pub name: String,
    pub settings: Json<serde_json::Value>,
    pub secret: Option<String>,
    pub input_price: Option<i64>,
    pub output_price: Option<i64>,
}

const STORED: &str =
    "SELECT id, name, settings, secret, input_price, output_price FROM ai_providers";

/// Locked for update, so that a change starts from what is there.
pub async fn stored(conn: &mut PgConnection, id: Uuid) -> DbResult<StoredProvider> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{STORED} WHERE id = $1 FOR UPDATE"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

/// Providers of a customer that may be asked now, in their order.
pub async fn usable(pool: &PgPool, tenant: Uuid) -> DbResult<Vec<StoredProvider>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{STORED} WHERE tenant_id = $1 AND enabled AND (paused_until IS NULL OR paused_until <= now()) \
         ORDER BY position, lower(name), id"
    )))
    .bind(tenant)
    .fetch_all(pool)
    .await?)
}

pub struct ProviderInput<'a> {
    pub name: &'a str,
    pub settings: serde_json::Value,
    pub enabled: bool,
    pub position: i32,
    pub input_price: Option<i64>,
    pub output_price: Option<i64>,
    pub secret: SecretChange,
}

/// Add a provider, or change it. A change forgets earlier failures.
pub async fn save_provider(
    conn: &mut PgConnection,
    id: Uuid,
    p: &ProviderInput<'_>,
) -> DbResult<()> {
    let (set, sealed, hint) = match &p.secret {
        SecretChange::Keep => (false, None, None),
        SecretChange::Clear => (true, None, None),
        SecretChange::Set { sealed, hint } => (true, Some(sealed.as_str()), Some(hint.as_str())),
    };
    sqlx::query(
        "INSERT INTO ai_providers (id, name, settings, enabled, position, input_price, output_price, secret, secret_hint) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $9, $10) \
         ON CONFLICT (id) DO UPDATE SET name = $2, settings = $3, enabled = $4, position = $5, \
           input_price = $6, output_price = $7, \
           secret = CASE WHEN $8 THEN $9 ELSE ai_providers.secret END, \
           secret_hint = CASE WHEN $8 THEN $10 ELSE ai_providers.secret_hint END, \
           failures = 0, paused_until = NULL",
    )
    .bind(id)
    .bind(p.name)
    .bind(Json(&p.settings))
    .bind(p.enabled)
    .bind(p.position)
    .bind(p.input_price)
    .bind(p.output_price)
    .bind(set)
    .bind(sealed)
    .bind(hint)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

pub async fn count_providers(conn: &mut PgConnection) -> DbResult<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM ai_providers")
        .fetch_one(conn)
        .await?)
}

pub async fn delete_provider(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    match sqlx::query("DELETE FROM ai_providers WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected()
    {
        0 => Err(DbError::NotFound),
        _ => Ok(()),
    }
}

pub async fn provider_worked(pool: &PgPool, id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE ai_providers SET failures = 0, paused_until = NULL, last_success_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// When a provider that failed is left alone for a while.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pause {
    /// Only a change of the settings can help.
    Now,
    AfterSeveral,
    /// The failure says nothing about the next request.
    No,
}

/// Record a failure. A pause lasts 5 minutes, then twice as long each time,
/// up to an hour.
pub async fn provider_failed(pool: &PgPool, id: Uuid, error: &str, pause: Pause) -> DbResult<()> {
    sqlx::query(
        "UPDATE ai_providers SET failures = CASE WHEN $5 THEN GREATEST(failures, 1) ELSE failures + 1 END, last_error = left($2, 500), last_error_at = now(), \
           paused_until = CASE WHEN $3 OR (NOT $5 AND failures + 1 >= $4) THEN now() + make_interval(mins => \
             LEAST(60, 5 * power(2, LEAST(10, GREATEST(0, failures + 1 - $4))))::int) ELSE paused_until END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(error)
    .bind(pause == Pause::Now)
    .bind(FAILURES_BEFORE_PAUSE)
    .bind(pause == Pause::No)
    .execute(pool)
    .await?;
    Ok(())
}

/// Keys sealed with a master key other than `key_id` (rotation).
pub async fn sealed_with_other_key(pool: &PgPool, key_id: &str) -> DbResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT id, secret FROM ai_providers WHERE secret IS NOT NULL AND split_part(secret, '.', 2) <> $1",
    )
    .bind(key_id)
    .fetch_all(pool)
    .await?)
}

pub async fn replace_sealed<'e>(
    db: impl PgExecutor<'e>,
    id: Uuid,
    old: &str,
    new: &str,
) -> DbResult<bool> {
    Ok(
        sqlx::query("UPDATE ai_providers SET secret = $3 WHERE id = $1 AND secret = $2")
            .bind(id)
            .bind(old)
            .bind(new)
            .execute(db)
            .await?
            .rows_affected()
            > 0,
    )
}

// ------------------------------------------------------- requests and limits

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Question,
    /// The connection test of an administrator. It works while AI is off,
    /// because it sends nothing of the customer.
    Test,
}

pub struct Reservation<'a> {
    pub tenant: Uuid,
    pub run: Option<Uuid>,
    pub provider: &'a StoredProvider,
    pub model: &'a str,
    pub purpose: Purpose,
    /// The most the request can use.
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Why a request must not be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("AI is turned off")]
    Off,
    #[error("the limit of tokens for this month is reached")]
    Tokens,
    #[error("the limit of costs for this month is reached")]
    Cost,
    #[error("costs are limited, and the price of this provider is not known")]
    NoPrice,
    #[error("too many requests in the last minute")]
    Rate,
    #[error("the provider was removed or turned off")]
    Gone,
}

/// Millionths of a US dollar, rounded up.
fn cost(p: &StoredProvider, input: u64, output: u64) -> Option<i64> {
    let (i, o) = (p.input_price?, p.output_price?);
    let sum = u128::from(input) * u128::from(i.unsigned_abs())
        + u128::from(output) * u128::from(o.unsigned_abs());
    Some(i64::try_from(sum.div_ceil(1_000_000)).unwrap_or(i64::MAX))
}

/// Count a request against the limits before it is sent. Returns the id to
/// give to [`settle`].
pub async fn reserve(pool: &PgPool, r: &Reservation<'_>) -> DbResult<Result<i64, Refusal>> {
    let mut tx = pool.begin().await?;
    let s = lock_settings(&mut tx, r.tenant).await?;
    if !s.enabled && r.purpose != Purpose::Test {
        return Ok(Err(Refusal::Off));
    }
    // Changes of providers take the same lock.
    let there: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM ai_providers WHERE id = $1 AND tenant_id = $2 AND (enabled OR $3))",
    )
    .bind(r.provider.id)
    .bind(r.tenant)
    .bind(r.purpose == Purpose::Test)
    .fetch_one(&mut *tx)
    .await?;
    if !there {
        return Ok(Err(Refusal::Gone));
    }
    let (tokens, spent, recent): (i64, i64, i64) = sqlx::query_as(
        "SELECT COALESCE(sum(input_tokens + output_tokens), 0)::bigint, COALESCE(sum(cost), 0)::bigint, \
           count(*) FILTER (WHERE created_at > now() - interval '1 minute') \
         FROM ai_calls WHERE tenant_id = $1 \
           AND created_at >= LEAST(date_trunc('month', now(), 'UTC'), now() - interval '1 minute')",
    )
    .bind(r.tenant)
    .fetch_one(&mut *tx)
    .await?;
    if recent >= i64::from(s.requests_per_minute) {
        return Ok(Err(Refusal::Rate));
    }
    let most = i64::try_from(r.input_tokens.saturating_add(r.output_tokens)).unwrap_or(i64::MAX);
    if tokens.saturating_add(most) > s.monthly_tokens {
        return Ok(Err(Refusal::Tokens));
    }
    let price = cost(r.provider, r.input_tokens, r.output_tokens);
    if let Some(limit) = s.monthly_cost {
        match price {
            None => return Ok(Err(Refusal::NoPrice)),
            Some(p) if spent.saturating_add(p) > limit => return Ok(Err(Refusal::Cost)),
            Some(_) => {}
        }
    }
    let id = sqlx::query_scalar(
        "INSERT INTO ai_calls (tenant_id, run_id, provider_id, provider_name, model, purpose, \
           input_tokens, output_tokens, cost) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
    )
    .bind(r.tenant)
    .bind(r.run)
    .bind(r.provider.id)
    .bind(&r.provider.name)
    .bind(r.model)
    .bind(match r.purpose {
        Purpose::Question => "question",
        Purpose::Test => "test",
    })
    .bind(i64::try_from(r.input_tokens).unwrap_or(i64::MAX))
    .bind(i64::try_from(r.output_tokens).unwrap_or(i64::MAX))
    .bind(price)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Ok(id))
}

/// Replace the reservation by what was used, `(input, output)` tokens.
/// `None` leaves it: the provider may have worked without saying how much.
pub async fn settle(
    pool: &PgPool,
    id: i64,
    provider: &StoredProvider,
    outcome: &str,
    used: Option<(u64, u64)>,
    duration_ms: i64,
) -> DbResult<()> {
    let (input, output) = used.unwrap_or_default();
    sqlx::query(
        "UPDATE ai_calls SET outcome = $2, duration_ms = $3, estimated = NOT $4, \
           input_tokens = CASE WHEN $4 THEN $5 ELSE input_tokens END, \
           output_tokens = CASE WHEN $4 THEN $6 ELSE output_tokens END, \
           cost = CASE WHEN $4 THEN $7 ELSE cost END WHERE id = $1",
    )
    .bind(id)
    .bind(outcome)
    .bind(duration_ms)
    .bind(used.is_some())
    .bind(i64::try_from(input).unwrap_or(i64::MAX))
    .bind(i64::try_from(output).unwrap_or(i64::MAX))
    .bind(cost(provider, input, output))
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct AiUse {
    pub provider_name: String,
    pub model: String,
    pub requests: i64,
    pub failed: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    /// Millionths of a US dollar, of the requests with a known price.
    pub cost: i64,
    /// Requests without a known price.
    pub without_price: i64,
}

/// Use in the present month (UTC), by provider and model.
pub async fn usage<'e>(db: impl PgExecutor<'e>) -> DbResult<Vec<AiUse>> {
    Ok(sqlx::query_as(
        "SELECT provider_name, model, count(*) AS requests, \
           count(*) FILTER (WHERE outcome NOT IN ('ok', 'sent')) AS failed, \
           sum(input_tokens)::bigint AS input_tokens, sum(output_tokens)::bigint AS output_tokens, \
           COALESCE(sum(cost), 0)::bigint AS cost, count(*) FILTER (WHERE cost IS NULL) AS without_price \
         FROM ai_calls WHERE created_at >= date_trunc('month', now(), 'UTC') \
         GROUP BY 1, 2 ORDER BY sum(input_tokens + output_tokens) DESC, 1, 2",
    )
    .fetch_all(db)
    .await?)
}

// --------------------------------------------------------------- questions

/// A record that an answer names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiEvidence {
    /// As written in the answer, like `R3`.
    #[serde(rename = "ref")]
    pub reference: String,
    pub label: String,
    /// Page of the dashboard that shows it.
    pub path: String,
}

/// One use of a tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiStep {
    pub tool: String,
    #[schema(value_type = Object)]
    pub input: serde_json::Value,
    /// `ok`, `denied` (not allowed to the person), `refused` (not a valid
    /// call) or `failed`.
    pub outcome: String,
    pub records: usize,
}

/// A sentence of a diagnosis with the records behind it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiStatement {
    pub text: String,
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiCause {
    pub text: String,
    /// `low`, `medium` or `high`: what the model says, but no more than the
    /// number of records behind it allows.
    pub confidence: String,
    pub refs: Vec<String>,
    /// What speaks against it.
    pub against: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiAdvice {
    pub text: String,
    pub side_effects: Option<String>,
    pub refs: Vec<String>,
    /// A runbook that does this. A person has to start it.
    #[serde(default)]
    pub runbook: Option<AiRunbook>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiRunbook {
    pub id: Uuid,
    pub name: String,
    /// Set when the runbook needs one.
    pub service: Option<String>,
}

/// The result of a diagnosis. Its summary is the answer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiDiagnosis {
    /// Each names at least one record.
    pub facts: Vec<AiStatement>,
    /// Assumptions, the most likely first.
    pub causes: Vec<AiCause>,
    /// What could not be found out.
    pub unknown: Vec<String>,
    pub advice: Vec<AiAdvice>,
    /// Said as a fact by the model, but no record shows it.
    pub unproven: Vec<String>,
}

/// What the AI makes of a security incident. Its summary is the answer. Only
/// a person decides what the incident is.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AiTriage {
    /// Events that the incident had when it was looked up. Later ones are
    /// not part of this.
    pub events: Option<i64>,
    /// `true_positive`, `false_positive`, `benign`, or `needs_person`.
    pub verdict: String,
    /// What the model said, when the platform does not accept it as a
    /// suggestion. Then `verdict` is `needs_person`.
    pub leaning: Option<String>,
    /// Why not: `no_event` (no event of the incident shows it),
    /// `low_confidence`, or `only_reported` (it would be harmless, but only
    /// reports that an attacker could have written say so).
    pub why: Option<String>,
    /// `low`, `medium` or `high`: no more than the records allow.
    pub confidence: String,
    /// Each names at least one record.
    pub facts: Vec<AiStatement>,
    /// What speaks against the verdict.
    pub against: Option<String>,
    pub unknown: Vec<String>,
    pub advice: Vec<AiAdvice>,
    /// Said as a fact by the model, but no record shows it.
    pub unproven: Vec<String>,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct AiQuestion {
    pub id: Uuid,
    /// `question`, `diagnosis` or `triage`.
    pub kind: String,
    /// The security incident that a triage is about.
    pub incident_id: Option<Uuid>,
    #[schema(value_type = Option<AiTriage>)]
    pub triage: Option<Json<AiTriage>>,
    /// Who asked.
    pub requester_name: String,
    /// The host that a diagnosis is about; null when it no longer exists.
    pub agent_id: Option<Uuid>,
    pub hostname: Option<String>,
    pub question: String,
    /// `waiting`, `running`, `answered` or `failed`.
    pub status: String,
    pub answer: Option<String>,
    #[schema(value_type = Option<AiDiagnosis>)]
    pub diagnosis: Option<Json<AiDiagnosis>>,
    /// Records that the answer names. Empty: nothing supports it.
    #[schema(value_type = Vec<AiEvidence>)]
    pub evidence: Json<Vec<AiEvidence>>,
    #[schema(value_type = Vec<AiStep>)]
    pub steps: Json<Vec<AiStep>>,
    /// Why there is no answer.
    pub error: Option<String>,
    /// The person may no longer see what the answer is based on, so it is
    /// left out.
    #[sqlx(default)]
    pub hidden: bool,
    /// Hosts whose data was looked up.
    #[serde(skip)]
    pub host_ids: Vec<Uuid>,
    pub provider_name: Option<String>,
    pub model: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub finished_at: Option<OffsetDateTime>,
}

const QUESTION: &str = "SELECT id, kind, incident_id, triage, requester_name, agent_id, (SELECT a.hostname FROM agents a WHERE a.id = agent_id) AS hostname, question, status, answer, diagnosis, evidence, steps, error, host_ids, provider_name, model, \
    created_at, finished_at FROM ai_runs";

/// The newest questions of one person. A triage is shown with its incident.
pub async fn questions(pool: &PgPool, user: Uuid, limit: i64) -> DbResult<Vec<AiQuestion>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{QUESTION} WHERE user_id = $1 AND kind <> 'triage' ORDER BY created_at DESC, id LIMIT $2"
    )))
    .bind(user)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// A question of this person; somebody else's looks like none.
pub async fn question<'e>(db: impl PgExecutor<'e>, id: Uuid, user: Uuid) -> DbResult<AiQuestion> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{QUESTION} WHERE id = $1 AND user_id = $2"
    )))
    .bind(id)
    .bind(user)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

/// The newest triages of one incident, whoever asked for them.
pub async fn triages(pool: &PgPool, incident: Uuid, limit: i64) -> DbResult<Vec<AiQuestion>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{QUESTION} WHERE incident_id = $1 ORDER BY created_at DESC, id LIMIT $2"
    )))
    .bind(incident)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// What a run is about, if it is not a question.
#[derive(Debug, Clone, Copy)]
pub enum Subject {
    /// A diagnosis.
    Host { host: Uuid, alert: Option<i64> },
    /// A triage of a security incident.
    Incident(Uuid),
}

/// Queue a question, or what `subject` says. Call [`lock_settings`] before, in the same transaction.
pub async fn ask(
    conn: &mut PgConnection,
    user: Uuid,
    requester: &str,
    permissions: &[&str],
    question: &str,
    subject: Option<Subject>,
) -> DbResult<Uuid> {
    let (mine, all): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE user_id = $1), count(*) FROM ai_runs \
         WHERE status IN ('waiting', 'running') \
           AND tenant_id = (SELECT u.tenant_id FROM users u WHERE u.id = $1)",
    )
    .bind(user)
    .fetch_one(&mut *conn)
    .await?;
    if mine >= MAX_OPEN_USER || all >= MAX_OPEN_TENANT {
        return Err(DbError::Conflict(
            "other questions are still being answered; wait for them first".into(),
        ));
    }
    let (kind, host, alert, incident) = match subject {
        None => ("question", None, None, None),
        Some(Subject::Host { host, alert }) => ("diagnosis", Some(host), alert, None),
        Some(Subject::Incident(i)) => ("triage", None, None, Some(i)),
    };
    if let Some(i) = incident {
        let open: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM ai_runs WHERE incident_id = $1 AND status IN ('waiting', 'running'))",
        )
        .bind(i)
        .fetch_one(&mut *conn)
        .await?;
        if open {
            return Err(DbError::Conflict(
                "the AI is already looking at this incident".into(),
            ));
        }
    }
    sqlx::query_scalar(
        "INSERT INTO ai_runs (user_id, requester_name, permissions, question, kind, agent_id, alert_id, incident_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(user)
    .bind(requester)
    .bind(permissions)
    .bind(question)
    .bind(kind)
    .bind(host)
    .bind(alert)
    .bind(incident)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

#[derive(Debug, Clone, FromRow)]
pub struct Run {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub requester_name: String,
    pub permissions: Vec<String>,
    pub question: String,
    /// `question`, `diagnosis` or `triage`.
    pub kind: String,
    pub agent_id: Option<Uuid>,
    pub alert_id: Option<i64>,
    pub incident_id: Option<Uuid>,
}

/// Take the oldest question whose customer has a free place.
pub async fn claim(pool: &PgPool) -> DbResult<Option<Run>> {
    let mut tx = pool.begin().await?;
    // One worker at a time counts what is running.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('invoker.ai_runs'))")
        .execute(&mut *tx)
        .await?;
    let run = sqlx::query_as(
        "UPDATE ai_runs SET status = 'running', started_at = now() WHERE id = ( \
           SELECT r.id FROM ai_runs r JOIN tenants t ON t.id = r.tenant_id AND t.is_active \
           WHERE r.status = 'waiting' \
             AND (SELECT count(*) FROM ai_runs o WHERE o.tenant_id = r.tenant_id AND o.status = 'running') < $1 \
           ORDER BY r.created_at, r.id LIMIT 1) \
         RETURNING id, tenant_id, user_id, requester_name, permissions, question, kind, agent_id, alert_id, incident_id",
    )
    .bind(MAX_RUNNING_TENANT)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(run)
}

/// Show what has been looked up so far.
pub async fn progress(pool: &PgPool, id: Uuid, steps: &[AiStep]) -> DbResult<()> {
    sqlx::query("UPDATE ai_runs SET steps = $2 WHERE id = $1 AND status = 'running'")
        .bind(id)
        .bind(Json(steps))
        .execute(pool)
        .await?;
    Ok(())
}

pub struct Finished<'a> {
    pub result: Result<(&'a str, &'a [AiEvidence]), &'a str>,
    pub diagnosis: Option<&'a AiDiagnosis>,
    pub triage: Option<&'a AiTriage>,
    pub steps: &'a [AiStep],
    pub host_ids: &'a [Uuid],
    pub provider_name: Option<&'a str>,
    pub model: Option<&'a str>,
}

/// Returns whether the run was still open.
pub async fn finish(conn: &mut PgConnection, id: Uuid, f: &Finished<'_>) -> DbResult<bool> {
    let (answer, evidence, error) = match f.result {
        Ok((a, e)) => (Some(a), e, None),
        Err(e) => (None, &[][..], Some(e)),
    };
    Ok(sqlx::query(
        "UPDATE ai_runs SET status = CASE WHEN $2::text IS NULL THEN 'failed' ELSE 'answered' END, \
           answer = $2, evidence = $3, error = $4, steps = $5, provider_name = $6, model = $7, host_ids = $8, diagnosis = $9, triage = $10, \
           finished_at = now() \
         WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(answer)
    .bind(Json(evidence))
    .bind(error)
    .bind(Json(f.steps))
    .bind(f.provider_name)
    .bind(f.model)
    .bind(f.host_ids)
    .bind(f.diagnosis.map(Json))
    .bind(f.triage.map(Json))
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// End runs whose worker is gone, and questions that nobody took. They are
/// not started again, because that would cost a second time.
pub async fn give_up(pool: &PgPool, running_secs: i64, waiting_secs: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "UPDATE ai_runs SET status = 'failed', finished_at = now(), \
           error = CASE status WHEN 'running' THEN 'The server was restarted meanwhile. Ask again.' \
             ELSE 'Nobody took the question in time. Ask again.' END \
         WHERE (status = 'running' AND started_at < now() - make_interval(secs => $1)) \
            OR (status = 'waiting' AND created_at < now() - make_interval(secs => $2))",
    )
    .bind(running_secs as f64)
    .bind(waiting_secs as f64)
    .execute(pool)
    .await?
    .rows_affected())
}

pub async fn purge_runs_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM ai_runs WHERE created_at < now() - make_interval(days => $1) \
           AND status IN ('answered', 'failed')",
    )
    .bind(i32::try_from(days).unwrap_or(i32::MAX))
    .execute(pool)
    .await?
    .rows_affected())
}

pub async fn purge_calls_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(
        sqlx::query("DELETE FROM ai_calls WHERE created_at < now() - make_interval(days => $1)")
            .bind(i32::try_from(days).unwrap_or(i32::MAX))
            .execute(pool)
            .await?
            .rows_affected(),
    )
}
