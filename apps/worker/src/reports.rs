//! Sends scheduled reports by email.
//!
//! A due schedule is claimed with `FOR UPDATE SKIP LOCKED`, so several
//! workers can run. Temporary failures are retried with backoff; when a
//! run is given up, the schedule shows why and a `report.failed` alert is
//! raised, and the next regular run is planned. Runs missed while no
//! worker was up are sent once.

use std::sync::Arc;
use std::time::Duration;

use invoker_audit::{Actor, AuditEvent, Outcome};
use invoker_config::NotificationConfig;
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::channels;
use invoker_database::repo::compliance::Scope;
use invoker_database::repo::report_schedules::{self as repo, Schedule};
use invoker_database::repo::reports::ReportFilter;
use invoker_database::scope;
use invoker_notification::{Attachment, ChannelSettings, Mail, SendError, Sender, backoff};
use invoker_reporting::build;
use invoker_secrets::SecretBox;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;

pub const TICK: Duration = Duration::from_secs(20);
/// Rows in an emailed CSV.
const CSV_LIMIT: i64 = 50_000;
/// Many mail servers refuse messages over 10 to 25 MB, and base64 adds a third.
const MAX_ATTACHMENT: usize = 7 * 1024 * 1024;
/// A claim outlives building and sending a large report.
const LOCK_SECS: i64 = 900;

pub struct Mailer {
    pool: PgPool,
    secrets: Arc<SecretBox>,
    sender: Sender,
    public_url: String,
    stale_after_intervals: i32,
    max_attempts: u32,
    base_backoff: Duration,
    max_backoff: Duration,
    private_destinations: bool,
}

impl Mailer {
    pub fn new(
        pool: PgPool,
        cfg: &NotificationConfig,
        stale_after_intervals: u32,
        secrets: Arc<SecretBox>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            pool,
            secrets,
            sender: Sender::new(
                &cfg.telegram_api_url,
                Duration::from_secs(cfg.send_timeout_secs),
            )
            .map_err(anyhow::Error::msg)?,
            public_url: cfg.public_url.trim_end_matches('/').to_owned(),
            stale_after_intervals: i32::try_from(stale_after_intervals).unwrap_or(i32::MAX),
            max_attempts: cfg.max_attempts,
            base_backoff: Duration::from_secs(cfg.base_backoff_secs),
            max_backoff: Duration::from_secs(cfg.max_backoff_secs),
            private_destinations: false,
        })
    }

    /// Let customers name addresses of private networks.
    pub fn private_destinations(mut self, allowed: bool) -> Self {
        self.private_destinations = allowed;
        self
    }

    /// Send every report that is due. Returns how many were sent.
    pub async fn tick(&self) -> anyhow::Result<usize> {
        let mut sent = 0;
        while let Some(s) = repo::claim_due(&self.pool, LOCK_SECS).await? {
            // The report holds the hosts of its customer only.
            if scope::tenant(s.tenant_id, self.run_one(&s)).await? {
                sent += 1;
            }
        }
        Ok(sent)
    }

    async fn run_one(&self, s: &Schedule) -> anyhow::Result<bool> {
        let attempts = u32::try_from(s.attempts).unwrap_or(u32::MAX);
        let result = if attempts > self.max_attempts {
            // The worker died each time before it could record a result.
            Err(SendError::permanent(
                "the report could not be built or sent; see the worker log",
            ))
        } else {
            self.send(s).await
        };
        let mut tx = self.pool.begin().await?;
        match result {
            Ok((recipients, rows)) => {
                repo::finish(&mut tx, s.id, None, None).await?;
                invoker_audit::record(
                    &mut *tx,
                    &Actor::system(),
                    &AuditEvent::new("report.send")
                        .target("report_schedule", s.id.to_string())
                        .details(serde_json::json!({ "name": s.name, "kind": s.kind,
                                "format": s.format, "recipients": recipients, "rows": rows })),
                )
                .await?;
                tx.commit().await?;
                metrics::counter!("invoker_scheduled_reports_total", "status" => "sent")
                    .increment(1);
                tracing::info!(schedule = %s.name, "scheduled report sent");
                Ok(true)
            }
            Err(e) => {
                let retry = e.retryable && attempts < self.max_attempts;
                let retry_at = retry.then(|| {
                    let wait = backoff(attempts, self.base_backoff, self.max_backoff, 0.5);
                    OffsetDateTime::now_utc() + wait
                });
                repo::finish(&mut tx, s.id, Some(&e.message), retry_at).await?;
                if !retry {
                    give_up(&mut tx, s, &e.message).await?;
                }
                tx.commit().await?;
                let status = if retry { "retrying" } else { "failed" };
                metrics::counter!("invoker_scheduled_reports_total", "status" => status)
                    .increment(1);
                tracing::warn!(schedule = %s.name, attempts, retry, error = %e.message, "scheduled report not sent");
                Ok(false)
            }
        }
    }

    async fn send(&self, s: &Schedule) -> Result<(Vec<String>, usize), SendError> {
        let db = |e: invoker_database::DbError| SendError::retry(format!("database: {e}"));
        let channel = channels::get(&self.pool, s.channel_id).await.map_err(db)?;
        if !channel.enabled {
            return Err(SendError::permanent("the email channel is disabled"));
        }
        let (kind, settings, sealed) = channels::secret(&self.pool, s.channel_id)
            .await
            .map_err(db)?;
        let settings = ChannelSettings::from_stored(&kind, &settings.0)
            .map_err(|e| SendError::permanent(format!("channel settings are invalid: {e}")))?;
        let ChannelSettings::Email(email) = settings else {
            return Err(SendError::permanent("the channel is not an email channel"));
        };
        let secret = sealed
            .map(|x| {
                self.secrets
                    .open(&crate::notify::channel_context(s.channel_id), &x)
            })
            .transpose()
            .map_err(|e| {
                SendError::permanent(format!("the channel credential cannot be decrypted: {e}"))
            })?;

        let now = OffsetDateTime::now_utc();
        let pdf = s.format == "pdf";
        let filter = ReportFilter {
            scope: Scope {
                allowed: None,
                group_id: s.group_id,
                environment: s.environment.clone(),
                ..Scope::default()
            },
            // An availability report has whole days, and today is one of them.
            from: s.period_days.map(|d| {
                now - time::Duration::days(i64::from(d - i32::from(s.kind == "availability")))
            }),
            severity: s.severity.clone(),
            target: s.target,
            ..ReportFilter::default()
        };
        let limit = if pdf { build::PDF_LIMIT } else { CSV_LIMIT };
        let report = build::build(
            &self.pool,
            self.stale_after_intervals,
            &s.kind,
            &filter,
            limit,
            pdf,
        )
        .await
        .map_err(db)?;
        let mut text = format!("{}\n{}\n\n", s.name, report.title);
        for (k, v) in &report.summary {
            text.push_str(&format!("{k}: {v}\n"));
        }
        text.push('\n');
        for line in &report.context {
            text.push_str(line);
            text.push('\n');
        }
        if report.omitted_rows > 0 {
            text.push_str(&format!(
                "The attachment leaves out {} rows. Export the report in the dashboard for all of them.\n",
                report.omitted_rows
            ));
        }
        if !self.public_url.is_empty() {
            text.push_str(&format!("\n{}/reports\n", self.public_url));
        }
        text.push_str(
            "\n-- \nInvoker Unified Platform. Manage scheduled reports in the dashboard under Reports.\n",
        );

        let rows = report.rows.len();
        let (body, content_type) = if pdf {
            let brand = invoker_database::repo::branding::get(&self.pool)
                .await
                .map_err(db)?
                .into();
            (
                invoker_reporting::to_pdf(&report, &build::short(now), &brand),
                "application/pdf",
            )
        } else {
            (
                invoker_reporting::to_csv(&report).into_bytes(),
                "text/csv; charset=utf-8",
            )
        };
        if body.len() > MAX_ATTACHMENT {
            return Err(SendError::permanent(
                "the report is over 7 MB; limit it to a group, environment, severity or period",
            ));
        }
        let to = if s.recipients.is_empty() {
            email.to.clone()
        } else {
            s.recipients.clone()
        };
        let mail = Mail {
            subject: format!("[Invoker Patch] {}: {}", s.name, report.title),
            text,
            attachment: Attachment {
                name: invoker_reporting::safe_filename(&format!(
                    "invoker-{}-{}.{}",
                    s.kind,
                    now.date(),
                    s.format
                )),
                content_type,
                body,
            },
        };
        self.sender
            .reaching(scope::reach(s.tenant_id, self.private_destinations))
            .send_mail(&email, secret.as_deref(), &to, mail)
            .await?;
        Ok((to, rows))
    }
}

async fn give_up(
    conn: &mut sqlx::PgConnection,
    s: &Schedule,
    error: &str,
) -> invoker_database::DbResult<()> {
    invoker_audit::record(
        &mut *conn,
        &Actor::system(),
        &AuditEvent::new("report.send")
            .target("report_schedule", s.id.to_string())
            .outcome(Outcome::Failure)
            .details(serde_json::json!({ "name": s.name, "error": error })),
    )
    .await?;
    alerts::emit(
        conn,
        &NewEvent {
            kind: "report.failed".into(),
            severity: "high".into(),
            dedup_key: format!("report:{}", s.id),
            title: format!("Scheduled report {} was not sent", s.name),
            summary: error.to_owned(),
            details: serde_json::json!({ "schedule": s.id }),
            informational: true,
            ..NewEvent::default()
        },
    )
    .await?;
    Ok(())
}

pub async fn run_loop(m: Mailer, mut stop: watch::Receiver<bool>) {
    loop {
        if let Err(e) = m.tick().await {
            tracing::error!(error = %e, "scheduled reports failed");
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}
