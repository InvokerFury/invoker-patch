//! Notification messages and the channels that carry them.
//!
//! - [`Message`] turns an alert event into a plain-text and a Telegram
//!   (HTML subset) body. Event text partly comes from external data (CVE
//!   descriptions, package and host names): it is escaped, stripped of
//!   control characters and truncated, never interpreted.
//! - [`ChannelSettings`] are the non-secret settings of a channel; the
//!   credential (bot token, SMTP password, webhook URL) is passed separately and never
//!   appears in errors or logs.
//! - [`Sender`] delivers one message and says whether a failure is worth
//!   retrying ([`SendError::retryable`]).
//! - [`backoff`] is the retry schedule.

use std::sync::Arc;
use std::time::Duration;

use invoker_egress::{PublicDns, Reach};

use serde::{Deserialize, Serialize};

mod chat;
mod email;
pub mod syslog;
pub mod telegram;
mod ticket;

pub use chat::{HookSettings, NtfySettings, WebhookAuth, WebhookSettings};
pub use email::{Attachment, EmailSettings, Mail};
pub use telegram::TelegramSettings;
pub use ticket::{JiraSettings, ServiceNowSettings, Subject, Ticket};

// ---------------------------------------------------------------- messages

/// What a message is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Purpose {
    Notify,
    Escalation,
    Recovery,
}

#[derive(Clone, Debug)]
pub struct Message {
    /// Alert event the message is about; receivers can use it to deduplicate.
    pub event_id: Option<i64>,
    pub purpose: Purpose,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub hostname: Option<String>,
    pub cve_id: Option<String>,
    pub kev: bool,
    pub occurrences: i32,
    /// Link to the dashboard page about the event, when a public URL is set.
    pub link: Option<String>,
}

/// Remove control characters (keeps newlines and tabs) so external text
/// cannot inject headers or terminal sequences.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn one_line(s: &str) -> String {
    clean(s).replace(['\n', '\t'], " ")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

impl Message {
    fn prefix(&self) -> &'static str {
        match self.purpose {
            Purpose::Notify => "",
            Purpose::Escalation => "ESCALATED: ",
            Purpose::Recovery => "RESOLVED: ",
        }
    }

    /// One-line subject, e.g. `[Invoker Patch] CRITICAL web01: …`.
    pub fn subject(&self) -> String {
        let sev = if self.purpose == Purpose::Recovery {
            "OK".to_owned()
        } else {
            self.severity.to_uppercase()
        };
        truncate(
            &format!(
                "[Invoker Patch] {}{sev} {}",
                self.prefix(),
                one_line(&self.title)
            ),
            200,
        )
    }

    fn facts(&self) -> Vec<(&'static str, String)> {
        let mut f = vec![];
        if let Some(h) = &self.hostname {
            f.push(("Host", one_line(h)));
        }
        if let Some(c) = &self.cve_id {
            f.push(("CVE", one_line(c)));
        }
        if self.kev {
            f.push(("CISA KEV", "known exploited".to_owned()));
        }
        if self.occurrences > 1 {
            f.push(("Seen", format!("{} times", self.occurrences)));
        }
        f
    }

    /// Plain-text body (email).
    pub fn text(&self) -> String {
        let mut out = format!(
            "{}\n\n{}\n",
            self.subject(),
            truncate(&clean(&self.summary), 3000)
        );
        let facts = self.facts();
        if !facts.is_empty() {
            out.push('\n');
            for (k, v) in facts {
                out.push_str(&format!("{k}: {v}\n"));
            }
        }
        if let Some(l) = &self.link {
            out.push_str(&format!("\n{}\n", one_line(l)));
        }
        out.push_str(
            "\n-- \nInvoker Unified Platform. Manage alert rules in the dashboard under Notifications.\n",
        );
        out
    }

    /// Telegram HTML body. Telegram allows 4096 characters, counted without
    /// tags and with each entity as one, so each text is cut before it is
    /// escaped: cutting the HTML would leave half a tag, which Telegram refuses.
    pub fn telegram_html(&self) -> String {
        let mut out = format!(
            "<b>{}</b>\n\n{}",
            html_escape(&self.subject()),
            html_escape(&truncate(&clean(&self.summary), 2500))
        );
        let facts = self.facts();
        if !facts.is_empty() {
            out.push('\n');
            for (k, v) in facts {
                out.push_str(&format!(
                    "\n<b>{k}:</b> {}",
                    html_escape(&truncate(&v, 250))
                ));
            }
        }
        if let Some(l) = &self.link {
            out.push_str(&format!(
                "\n\n<a href=\"{}\">Open in Invoker Unified Platform</a>",
                html_escape(&one_line(l))
            ));
        }
        out
    }
}

// ---------------------------------------------------------------- channels

/// Non-secret settings of a channel, as stored in `notification_channels.settings`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChannelSettings {
    Telegram(TelegramSettings),
    Email(EmailSettings),
    Slack(HookSettings),
    Teams(HookSettings),
    Discord(HookSettings),
    Ntfy(NtfySettings),
    Webhook(WebhookSettings),
    Jira(JiraSettings),
    #[serde(rename = "servicenow")]
    ServiceNow(ServiceNowSettings),
}

impl ChannelSettings {
    pub fn kind(&self) -> &'static str {
        match self {
            ChannelSettings::Telegram(_) => "telegram",
            ChannelSettings::Email(_) => "email",
            ChannelSettings::Slack(_) => "slack",
            ChannelSettings::Teams(_) => "teams",
            ChannelSettings::Discord(_) => "discord",
            ChannelSettings::Ntfy(_) => "ntfy",
            ChannelSettings::Webhook(_) => "webhook",
            ChannelSettings::Jira(_) => "jira",
            ChannelSettings::ServiceNow(_) => "servicenow",
        }
    }

    /// The service whose webhook URL is this channel's credential.
    fn hook(&self) -> Option<chat::Service> {
        match self {
            ChannelSettings::Slack(_) => Some(chat::Service::Slack),
            ChannelSettings::Teams(_) => Some(chat::Service::Teams),
            ChannelSettings::Discord(_) => Some(chat::Service::Discord),
            _ => None,
        }
    }

    /// Check the form of a new credential. The error never repeats it.
    pub fn check_secret(&self, secret: &str) -> Result<(), String> {
        if secret.len() > 4096 || secret.chars().any(char::is_control) {
            return Err("the credential is not valid".into());
        }
        if let Some(service) = self.hook() {
            return service.check_url(secret).map(|_| ());
        }
        if matches!(self, ChannelSettings::Telegram(_)) && !telegram::valid_token(secret) {
            return Err(
                "the bot token does not look like a Telegram bot token (123456:ABC...)".into(),
            );
        }
        Ok(())
    }

    /// Validate before saving. `has_secret` says whether a credential is set.
    pub fn validate(&self, has_secret: bool) -> Result<(), String> {
        match self {
            ChannelSettings::Telegram(t) => {
                t.validate()?;
                if !has_secret {
                    return Err("a Telegram channel needs the bot token".into());
                }
                Ok(())
            }
            ChannelSettings::Email(e) => e.validate(has_secret),
            ChannelSettings::Ntfy(n) => n.validate(),
            ChannelSettings::Webhook(w) => w.validate(has_secret),
            ChannelSettings::Jira(j) => j.validate(has_secret),
            ChannelSettings::ServiceNow(s) => s.validate(has_secret),
            ChannelSettings::Slack(_) | ChannelSettings::Teams(_) | ChannelSettings::Discord(_) => {
                if has_secret {
                    Ok(())
                } else {
                    Err("the channel needs the webhook URL".into())
                }
            }
        }
    }

    /// Whether `new` hands the credential of these settings to the same
    /// server in the same way. Otherwise it has to be entered again, so that
    /// nobody can have a stored credential sent to a server of their own.
    pub fn same_destination(&self, new: &Self) -> bool {
        use ChannelSettings::{Email, Jira, Ntfy, ServiceNow, Webhook};
        match (self, new) {
            (Email(a), Email(b)) => a.host.trim() == b.host.trim() && a.port == b.port,
            (Ntfy(a), Ntfy(b)) => a.server == b.server,
            (Webhook(a), Webhook(b)) => a.url == b.url && a.auth == b.auth,
            (Jira(a), Jira(b)) => a.url == b.url && a.username == b.username,
            (ServiceNow(a), ServiceNow(b)) => a.url == b.url && a.username == b.username,
            // Telegram has one server; the others keep the address in the
            // credential.
            _ => self.kind() == new.kind(),
        }
    }

    /// For a ticket system: where its tickets are. A ticket of another place
    /// is not used again.
    pub fn ticket_server(&self) -> Option<String> {
        match self {
            ChannelSettings::Jira(j) => Some(format!("{} {}", j.url, j.project)),
            ChannelSettings::ServiceNow(s) => Some(format!("{} {:?}", s.url, s.table)),
            _ => None,
        }
    }

    /// Settings from the stored JSON (without the `kind` tag) and kind.
    pub fn from_stored(kind: &str, settings: &serde_json::Value) -> Result<Self, String> {
        let mut v = settings.clone();
        if let Some(o) = v.as_object_mut() {
            o.insert("kind".into(), serde_json::Value::String(kind.to_owned()));
        }
        serde_json::from_value(v).map_err(|e| format!("invalid channel settings: {e}"))
    }

    /// JSON to store (without the `kind` tag).
    pub fn to_stored(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_default();
        if let Some(o) = v.as_object_mut() {
            o.remove("kind");
        }
        v
    }
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct SendError {
    pub message: String,
    /// Worth retrying later (network, rate limit, server error). Permanent
    /// failures (bad token, unknown chat, rejected recipient) are not.
    pub retryable: bool,
    /// Wait at least this long before retrying (e.g. Telegram `retry_after`).
    pub retry_after: Option<Duration>,
}

impl SendError {
    pub fn retry(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
            retry_after: None,
        }
    }

    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
            retry_after: None,
        }
    }
}

/// Sends messages over the configured channel kinds.
#[derive(Clone)]
pub struct Sender {
    http: reqwest::Client,
    /// For addresses that a customer entered.
    http_public: reqwest::Client,
    reach: Reach,
    telegram_api: String,
    timeout: Duration,
}

impl Sender {
    pub fn new(telegram_api: &str, timeout: Duration) -> Result<Self, String> {
        // reqwest is built without a default TLS provider; make sure one is
        // installed (no-op when the process already did it).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let builder = || {
            reqwest::Client::builder()
                .user_agent(concat!("invoker-patch/", env!("CARGO_PKG_VERSION")))
                .timeout(timeout)
                .connect_timeout(Duration::from_secs(15))
                // A redirect would take the credential to another address.
                .redirect(reqwest::redirect::Policy::none())
                .proxy(invoker_egress::proxy())
                // An open connection keeps its way out: a new one each time.
                .pool_max_idle_per_host(0)
                .tls_backend_rustls()
        };
        let http = builder().build().map_err(|e| e.to_string())?;
        let http_public = builder()
            .dns_resolver(Arc::new(PublicDns))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            http,
            http_public,
            reach: Reach::Anywhere,
            telegram_api: telegram_api.trim_end_matches('/').to_owned(),
            timeout,
        })
    }

    /// The same sender, limited in where it may connect to.
    pub fn reaching(&self, reach: Reach) -> Self {
        Self {
            reach,
            ..self.clone()
        }
    }

    /// The client for `url`, once it is clear that it may go there.
    async fn client_for(&self, url: &str) -> Result<&reqwest::Client, SendError> {
        if self.reach == Reach::Anywhere {
            return Ok(&self.http);
        }
        let url = reqwest::Url::parse(url.trim())
            .map_err(|_| SendError::permanent("the address is not valid"))?;
        invoker_egress::check(self.reach, &url)
            .await
            .map_err(SendError::permanent)?;
        Ok(&self.http_public)
    }

    /// Send an email with an attachment to `to`, through the server of `s`.
    pub async fn send_mail(
        &self,
        s: &EmailSettings,
        secret: Option<&str>,
        to: &[String],
        mail: Mail,
    ) -> Result<String, SendError> {
        email::send_mail(s, secret, to, mail, self.timeout, self.reach).await
    }

    /// Open a ticket for `msg` or add to the open one of the same `subject`.
    /// Without a subject (a test) it always opens one.
    pub async fn send_ticket(
        &self,
        settings: &ChannelSettings,
        secret: Option<&str>,
        msg: &Message,
        subject: Option<Subject<'_>>,
    ) -> Result<Option<Ticket>, SendError> {
        let (system, server) = match settings {
            ChannelSettings::Jira(j) => (ticket::System::Jira(j), &j.url),
            ChannelSettings::ServiceNow(s) => (ticket::System::ServiceNow(s), &s.url),
            _ => return Err(SendError::permanent("this channel has no tickets")),
        };
        ticket::Client {
            http: self.client_for(server).await?,
            system,
            secret: secret.ok_or_else(|| SendError::permanent("the credential is not set"))?,
        }
        .deliver(msg, subject)
        .await
    }

    /// Deliver `msg`. `secret` is the decrypted credential. Returns what the
    /// service said when it accepted the message: for email that is the mail
    /// server, not the mailbox.
    pub async fn send(
        &self,
        settings: &ChannelSettings,
        secret: Option<&str>,
        msg: &Message,
    ) -> Result<String, SendError> {
        match settings {
            ChannelSettings::Telegram(t) => {
                let token =
                    secret.ok_or_else(|| SendError::permanent("the bot token is not set"))?;
                telegram::send(&self.http, &self.telegram_api, token, t, msg).await
            }
            ChannelSettings::Email(e) => {
                email::send(e, secret, msg, self.timeout, self.reach).await
            }
            ChannelSettings::Ntfy(n) => {
                chat::send_ntfy(self.client_for(&n.server).await?, n, secret, msg).await
            }
            ChannelSettings::Webhook(w) => {
                chat::send_webhook(self.client_for(&w.url).await?, w, secret, msg).await
            }
            ChannelSettings::Jira(_) | ChannelSettings::ServiceNow(_) => self
                .send_ticket(settings, secret, msg, None)
                .await
                .map(|t| t.map_or_else(String::new, |t| format!("Ticket {}", t.label))),
            ChannelSettings::Slack(_) | ChannelSettings::Teams(_) | ChannelSettings::Discord(_) => {
                match (settings.hook(), secret) {
                    (Some(service), Some(url)) => {
                        chat::send_hook(self.client_for(url).await?, service, url, msg).await
                    }
                    _ => Err(SendError::permanent("the webhook URL is not set")),
                }
            }
        }
    }
}

// ---------------------------------------------------------------- backoff

/// Delay before retry number `attempt` (1-based): doubling from `base`,
/// capped at `max`, with up to 20% jitter so retries of many deliveries
/// do not arrive together. `jitter` is a value in 0..1.
pub fn backoff(attempt: u32, base: Duration, max: Duration, jitter: f64) -> Duration {
    let exp = 2u64.saturating_pow(attempt.saturating_sub(1).min(32));
    let d = base
        .saturating_mul(u32::try_from(exp).unwrap_or(u32::MAX))
        .min(max);
    let extra = d.as_secs_f64() * 0.2 * jitter.clamp(0.0, 1.0);
    (d + Duration::from_secs_f64(extra)).min(max + max / 5)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn msg() -> Message {
        Message {
            event_id: Some(42),
            purpose: Purpose::Notify,
            severity: "critical".into(),
            title: "web01: CVE-2024-3094 <xz>\r\nBcc: evil@example.com".into(),
            summary: "Backdoor in xz & liblzma \u{1b}[31m".into(),
            hostname: Some("web01".into()),
            cve_id: Some("CVE-2024-3094".into()),
            kev: true,
            occurrences: 3,
            link: Some("https://patch.example.com/cves/CVE-2024-3094".into()),
        }
    }

    #[test]
    fn external_text_is_neutralised() {
        let m = msg();
        let subject = m.subject();
        assert!(
            !subject.contains('\n') && !subject.contains('\r'),
            "{subject}"
        );
        assert!(subject.starts_with("[Invoker Patch] CRITICAL web01"));
        let html = m.telegram_html();
        assert!(
            html.contains("&lt;xz&gt;") && html.contains("xz &amp; liblzma"),
            "{html}"
        );
        assert!(!html.contains('\u{1b}'));
        assert!(html.contains("<b>CISA KEV:</b> known exploited"));
        assert!(html.contains("Seen:</b> 3 times"));
        let text = m.text();
        assert!(text.contains("https://patch.example.com/cves/CVE-2024-3094"));
        let long = Message {
            summary: "x".repeat(10_000),
            ..msg()
        };
        assert!(long.telegram_html().chars().count() <= 4000);

        // Escaping makes this text five times as long.
        let amps = Message {
            summary: "&".repeat(10_000),
            hostname: Some("&".repeat(5_000)),
            ..msg()
        };
        let html = amps.telegram_html();
        assert!(html.ends_with("Open in Invoker Unified Platform</a>"));
        assert_eq!(html.matches("<b>").count(), html.matches("</b>").count());
        let shown = html.replace("&amp;", "&");
        assert!(shown.chars().count() <= 4096, "{}", shown.chars().count());
    }

    #[test]
    fn recovery_and_escalation_subjects() {
        let mut m = msg();
        m.purpose = Purpose::Recovery;
        assert!(m.subject().starts_with("[Invoker Patch] RESOLVED: OK "));
        m.purpose = Purpose::Escalation;
        assert!(
            m.subject()
                .starts_with("[Invoker Patch] ESCALATED: CRITICAL ")
        );
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let b = Duration::from_secs(30);
        let max = Duration::from_secs(3600);
        assert_eq!(backoff(1, b, max, 0.0), Duration::from_secs(30));
        assert_eq!(backoff(2, b, max, 0.0), Duration::from_secs(60));
        assert_eq!(backoff(5, b, max, 0.0), Duration::from_secs(480));
        assert_eq!(backoff(20, b, max, 0.0), max);
        assert!(backoff(3, b, max, 1.0) <= Duration::from_secs(144));
    }

    #[test]
    fn settings_round_trip() {
        let s =
            ChannelSettings::from_stored("telegram", &serde_json::json!({"chat_id": "-1001234"}))
                .expect("settings");
        assert_eq!(s.kind(), "telegram");
        assert!(s.validate(true).is_ok());
        assert!(s.validate(false).is_err());
        assert!(s.to_stored().get("kind").is_none());
    }

    #[test]
    fn sender_builds_without_a_preinstalled_tls_provider() {
        // Regression: the API process had no provider and the test-send
        // endpoint panicked inside reqwest.
        assert!(Sender::new("https://api.telegram.org", Duration::from_secs(5)).is_ok());
    }
}
