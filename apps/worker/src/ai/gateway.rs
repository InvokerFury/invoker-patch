//! Asks the providers of one customer in their order. Every try is counted
//! against the limits first. A provider that fails is left for the next one,
//! and a run does not come back to it.

use std::time::{Duration, Instant};

use invoker_ai::provider::{
    Error, Provider, Reply, Request, Settings, Stop, ToolDef, Turn, key_context,
};
use invoker_database::repo::ai::{
    self as repo, Pause, Purpose, Refusal, Reservation, StoredProvider,
};
use invoker_egress::Reach;
use invoker_secrets::SecretBox;
use sqlx::PgPool;
use uuid::Uuid;

/// Tries of one request with one provider.
const TRIES: u32 = 2;
/// The longest a provider may ask us to wait; otherwise the next one is asked.
const MAX_WAIT: Duration = Duration::from_secs(20);
/// How long to wait for a free place in the requests per minute.
const RATE_WAIT: Duration = Duration::from_secs(65);

pub struct Gateway<'a> {
    pub pool: &'a PgPool,
    pub secrets: &'a SecretBox,
    pub tenant: Uuid,
    pub run: Uuid,
    pub reach: Reach,
    providers: Vec<StoredProvider>,
    /// The one in use: its name and model are shown with the answer.
    pub used: Option<(String, String)>,
}

impl<'a> Gateway<'a> {
    pub async fn new(
        pool: &'a PgPool,
        secrets: &'a SecretBox,
        tenant: Uuid,
        run: Uuid,
        reach: Reach,
    ) -> anyhow::Result<Self> {
        let mut providers = repo::usable(pool, tenant).await?;
        providers.reverse();
        Ok(Self {
            pool,
            secrets,
            tenant,
            run,
            reach,
            providers,
            used: None,
        })
    }

    /// The answer and who gave it, or why there is none, in words for the
    /// person who asked. Details are for administrators, with the provider.
    pub async fn complete(
        &mut self,
        system: &str,
        tools: &[ToolDef],
        turns: &[Turn],
    ) -> anyhow::Result<Result<(Reply, Uuid), String>> {
        let request = Request {
            system,
            tools,
            turns,
        };
        let mut why =
            "No AI provider is available. An administrator can see why under AI settings.";
        while let Some(p) = self.providers.last() {
            // It may have been changed, turned off or removed meanwhile.
            let now = repo::usable(self.pool, self.tenant).await?;
            let Some(p) = now.into_iter().find(|n| n.id == p.id) else {
                self.providers.pop();
                continue;
            };
            match self.ask(&p, &request).await? {
                Ok(r) if r.stop == Stop::Refused => {
                    why = "The AI provider declined this question.";
                }
                Ok(r) if r.stop == Stop::Length => {
                    why = "The answer was longer than the provider's limit of tokens per answer.";
                }
                Ok(r) => return Ok(Ok((r, p.id))),
                Err(Failed::Provider) => {}
                Err(Failed::Limit(Refusal::NoPrice)) => {
                    why = "Costs are limited, and the price of the AI provider is not entered.";
                }
                // Another one may be cheaper, or write shorter answers.
                Err(Failed::Limit(Refusal::Cost)) => {
                    why = "The limit of costs for this month is reached.";
                }
                Err(Failed::Limit(Refusal::Tokens)) => {
                    why = "The limit of tokens for this month is reached.";
                }
                Err(Failed::Limit(Refusal::Gone)) => {}
                Err(Failed::Limit(Refusal::Off)) => return Ok(Err("AI was turned off.".into())),
                Err(Failed::Limit(Refusal::Rate)) => {
                    return Ok(Err(
                        "Too many requests in the last minute. Ask again later.".into(),
                    ));
                }
            }
            self.providers.pop();
        }
        Ok(Err(why.into()))
    }

    async fn ask(
        &mut self,
        p: &StoredProvider,
        request: &Request<'_>,
    ) -> anyhow::Result<Result<Reply, Failed>> {
        let (connection, settings) = match self.connect(p) {
            Ok(c) => c,
            Err(e) => {
                repo::provider_failed(self.pool, p.id, &e, Pause::Now).await?;
                return Ok(Err(Failed::Provider));
            }
        };
        self.used = Some((p.name.clone(), settings.model.clone()));
        for attempt in 1..=TRIES {
            let id = match self.reserve(p, &settings, request).await? {
                Ok(id) => id,
                Err(r) => return Ok(Err(Failed::Limit(r))),
            };
            let started = Instant::now();
            let result = connection.complete(request).await;
            let ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
            let (outcome, used) = match &result {
                Ok(r) => ("ok", r.usage.map(|u| (u.input, u.output))),
                Err(e) if e.may_cost() => (e.kind(), None),
                Err(e) => (e.kind(), Some((0, 0))),
            };
            repo::settle(self.pool, id, p, outcome, used, ms).await?;
            metrics::counter!("invoker_ai_requests_total", "outcome" => outcome).increment(1);
            let e = match result {
                Ok(r) => {
                    repo::provider_worked(self.pool, p.id).await?;
                    return Ok(Ok(r));
                }
                Err(e) => e,
            };
            tracing::warn!(provider = %p.id, kind = e.kind(), attempt, "AI provider failed");
            let wait = match &e {
                Error::RateLimited {
                    retry_after: Some(s),
                    ..
                } => Duration::from_secs(*s),
                _ => Duration::from_secs(2),
            };
            if attempt == TRIES || !e.is_transient() || wait > MAX_WAIT {
                let pause = match e {
                    Error::Auth(_) | Error::NotFound(_) => Pause::Now,
                    // This conversation did not suit it, others may.
                    Error::Rejected(_) => Pause::No,
                    _ => Pause::AfterSeveral,
                };
                repo::provider_failed(self.pool, p.id, &e.to_string(), pause).await?;
                break;
            }
            tokio::time::sleep(wait).await;
        }
        Ok(Err(Failed::Provider))
    }

    fn connect(&self, p: &StoredProvider) -> Result<(Provider, Settings), String> {
        let settings: Settings = serde_json::from_value(p.settings.0.clone())
            .map_err(|e| format!("the stored settings are not valid: {e}"))?;
        let key = p
            .secret
            .as_deref()
            .map(|s| self.secrets.open(&key_context(p.id), s))
            .transpose()
            .map_err(|e| format!("the key cannot be decrypted: {e}"))?;
        Ok((
            Provider::new(p.id, settings.clone(), key, self.reach)?,
            settings,
        ))
    }

    async fn reserve(
        &self,
        p: &StoredProvider,
        s: &Settings,
        request: &Request<'_>,
    ) -> anyhow::Result<Result<i64, Refusal>> {
        let r = Reservation {
            tenant: self.tenant,
            run: Some(self.run),
            provider: p,
            model: &s.model,
            purpose: Purpose::Question,
            input_tokens: request.most_input_tokens(),
            output_tokens: s.max_output_tokens.into(),
        };
        let started = Instant::now();
        loop {
            match repo::reserve(self.pool, &r).await? {
                Err(Refusal::Rate) if started.elapsed() < RATE_WAIT => {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                other => return Ok(other),
            }
        }
    }
}

enum Failed {
    /// Recorded with the provider.
    Provider,
    Limit(Refusal),
}
