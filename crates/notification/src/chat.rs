//! Slack, Microsoft Teams, Discord, ntfy and generic webhooks: one JSON
//! POST per message.
//!
//! The Slack, Teams and Discord webhook URL *is* the credential, so it is
//! stored sealed like a token and must point to the service's own host.
//! Alert text partly comes from external data: it goes into fields that
//! these services show as plain text, and mentions are switched off.

use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use reqwest::Url;
use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Message, Purpose, SendError, clean, one_line, truncate};

/// Slack, Teams and Discord have no settings besides the webhook URL.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSettings {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtfySettings {
    #[serde(default = "ntfy_sh")]
    pub server: String,
    pub topic: String,
}

fn ntfy_sh() -> String {
    "https://ntfy.sh".into()
}

impl NtfySettings {
    pub fn validate(&self) -> Result<(), String> {
        let url = endpoint(&self.server)?;
        if url.query().is_some() {
            return Err("the ntfy server address must not have a query".into());
        }
        let ok = (1..=64).contains(&self.topic.len())
            && self
                .topic
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !ok {
            return Err("the topic must be 1-64 letters, digits, dashes or underscores".into());
        }
        Ok(())
    }
}

/// How the receiver of a generic webhook knows that a message is genuine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookAuth {
    #[default]
    None,
    /// HMAC-SHA256 over timestamp and body, keyed with the credential.
    Signature,
    /// The credential as `Authorization: Bearer`.
    Bearer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookSettings {
    pub url: String,
    #[serde(default)]
    pub auth: WebhookAuth,
}

impl WebhookSettings {
    pub fn validate(&self, has_secret: bool) -> Result<(), String> {
        endpoint(&self.url)?;
        match self.auth {
            WebhookAuth::None if has_secret => {
                Err("remove the credential, or choose signature or bearer token".into())
            }
            WebhookAuth::None => Ok(()),
            _ if has_secret => Ok(()),
            WebhookAuth::Signature => Err("a signed webhook needs the signing key".into()),
            WebhookAuth::Bearer => Err("a webhook with a bearer token needs the token".into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Service {
    Slack,
    Teams,
    Discord,
}

impl Service {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Service::Slack => "Slack",
            Service::Teams => "Microsoft Teams",
            Service::Discord => "Discord",
        }
    }

    /// Check a webhook URL. The error never repeats the URL.
    pub(crate) fn check_url(self, raw: &str) -> Result<Url, String> {
        let url = endpoint(raw)?;
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        let path = url.path();
        let ok = url.scheme() == "https"
            && match self {
                Service::Slack => {
                    matches!(host.as_str(), "hooks.slack.com" | "hooks.slack-gov.com")
                        && path.len() > "/services/".len()
                        && (path.starts_with("/services/") || path.starts_with("/workflows/"))
                }
                // "Post to a channel when a webhook request is received" in
                // the Workflows app (Power Automate).
                Service::Teams => [
                    ".logic.azure.com",
                    ".logic.azure.us",
                    ".api.powerplatform.com",
                    ".api.powerplatform.us",
                ]
                .iter()
                .any(|s| host.ends_with(s)),
                Service::Discord => {
                    matches!(host.as_str(), "discord.com" | "discordapp.com")
                        && path.starts_with("/api/webhooks/")
                }
            };
        if ok {
            return Ok(url);
        }
        Err(match self {
            Service::Slack => "the webhook URL must look like https://hooks.slack.com/services/...",
            Service::Teams => {
                "the webhook URL must come from the Teams Workflows app \
                 (a logic.azure.com or api.powerplatform.com address); \
                 the older Office 365 connectors were retired by Microsoft"
            }
            Service::Discord => {
                "the webhook URL must look like https://discord.com/api/webhooks/..."
            }
        }
        .into())
    }

    fn payload(self, msg: &Message) -> Value {
        match self {
            Service::Slack => slack(msg),
            Service::Teams => teams(msg),
            Service::Discord => discord(msg),
        }
    }
}

/// An absolute https URL without a user name or password. Plain http is
/// accepted only to this machine.
pub(crate) fn endpoint(raw: &str) -> Result<Url, String> {
    let raw = raw.trim();
    if raw.len() > 2048 {
        return Err("the URL is too long".into());
    }
    let url = Url::parse(raw).map_err(|e| format!("invalid URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("put credentials in the credential field, not in the URL".into());
    }
    let host = url.host_str().unwrap_or_default();
    if host.is_empty() {
        return Err("the URL has no host".into());
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let local = bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => Ok(url),
        "http" if local => Ok(url),
        _ => Err("use https (plain http is only allowed to localhost)".into()),
    }
}

// ---------------------------------------------------------------- payloads

fn summary(msg: &Message, max: usize) -> String {
    let s = truncate(clean(&msg.summary).trim(), max);
    // Some services refuse empty text.
    if s.is_empty() { "-".into() } else { s }
}

fn slack(msg: &Message) -> Value {
    let plain = |t: String| json!({"type": "plain_text", "text": t, "emoji": false});
    let mut blocks = vec![
        json!({"type": "header", "text": plain(truncate(&msg.subject(), 150))}),
        json!({"type": "section", "text": plain(summary(msg, 2900))}),
    ];
    let facts = msg.facts();
    if !facts.is_empty() {
        let fields: Vec<Value> = facts
            .into_iter()
            .map(|(k, v)| plain(truncate(&format!("{k}: {v}"), 1900)))
            .collect();
        blocks.push(json!({"type": "section", "fields": fields}));
    }
    if let Some(l) = &msg.link {
        let l = slack_escape(&one_line(l)).replace('|', "%7C");
        blocks.push(json!({"type": "section",
            "text": {"type": "mrkdwn", "text": format!("<{l}|Open in Invoker Unified Platform>")}}));
    }
    // `text` is what notifications and screen readers show; it is mrkdwn,
    // where escaping also disables mentions such as <!channel>.
    json!({"text": slack_escape(&msg.subject()), "blocks": blocks, "unfurl_links": false})
}

fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn teams(msg: &Message) -> Value {
    // TextBlock and FactSet interpret Markdown, a TextRun does not.
    let block = |run: Value| json!({"type": "RichTextBlock", "inlines": [run]});
    let color = match (&msg.purpose, msg.severity.as_str()) {
        (Purpose::Recovery, _) => "Good",
        (_, "critical" | "high") => "Attention",
        (_, "medium") => "Warning",
        _ => "Default",
    };
    let mut body = vec![
        block(
            json!({"type": "TextRun", "text": msg.subject(), "weight": "Bolder",
            "size": "Medium", "color": color}),
        ),
        block(json!({"type": "TextRun", "text": summary(msg, 3000)})),
    ];
    for (k, v) in msg.facts() {
        body.push(
            json!({"type": "RichTextBlock", "spacing": "Small", "inlines": [
                {"type": "TextRun", "text": format!("{k}: "), "weight": "Bolder"},
                {"type": "TextRun", "text": v},
            ]}),
        );
    }
    let mut card = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.2",
        "body": body,
    });
    if let Some(l) = &msg.link {
        card["actions"] = json!([{"type": "Action.OpenUrl", "title": "Open in Invoker Unified Platform",
            "url": one_line(l)}]);
    }
    json!({"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "contentUrl": null,
        "content": card,
    }]})
}

fn discord(msg: &Message) -> Value {
    let color = match (&msg.purpose, msg.severity.as_str()) {
        (Purpose::Recovery, _) => 0x2e_a0_43,
        (_, "critical") => 0xda_36_33,
        (_, "high") => 0xe3_6b_14,
        (_, "medium") => 0xd2_99_22,
        _ => 0x38_8b_fd,
    };
    let mut embed = json!({
        "title": truncate(&discord_escape(&msg.subject()), 250),
        "description": truncate(&discord_escape(&summary(msg, 3000)), 4000),
        "color": color,
        "fields": msg.facts().into_iter().map(|(k, v)| json!({
            "name": k, "value": truncate(&discord_escape(&v), 1000), "inline": true
        })).collect::<Vec<_>>(),
    });
    if let Some(l) = &msg.link {
        embed["url"] = one_line(l).into();
    }
    json!({"embeds": [embed], "allowed_mentions": {"parse": []}})
}

fn discord_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '*' | '_' | '~' | '`' | '|' | '>' | '#' | '[' | ']' | '(' | ')' | '<'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn ntfy(s: &NtfySettings, msg: &Message) -> Value {
    let priority = match (&msg.purpose, msg.severity.as_str()) {
        (Purpose::Recovery, _) => 3,
        (_, "critical") => 5,
        (_, "high") => 4,
        (_, "medium") => 3,
        _ => 2,
    };
    let mut text = summary(msg, 2500);
    for (k, v) in msg.facts() {
        text.push_str(&format!("\n{k}: {v}"));
    }
    // ntfy turns messages over 4,096 bytes into an attachment.
    while text.len() > 4000 {
        text.pop();
    }
    let mut v = json!({"topic": s.topic, "title": msg.subject(), "message": text,
        "priority": priority});
    if let Some(l) = &msg.link {
        v["click"] = one_line(l).into();
    }
    v
}

/// Body of a generic webhook. Fields are only ever added.
fn webhook_body(msg: &Message) -> Value {
    json!({
        "version": 1,
        "event_id": msg.event_id,
        "purpose": match msg.purpose {
            Purpose::Notify => "alert",
            Purpose::Escalation => "escalation",
            Purpose::Recovery => "recovery",
        },
        "severity": msg.severity,
        "title": one_line(&msg.title),
        "summary": clean(&msg.summary),
        "host": msg.hostname,
        "cve_id": msg.cve_id,
        "kev": msg.kev,
        "occurrences": msg.occurrences,
        "link": msg.link,
    })
}

/// `v1=` and the hex HMAC-SHA256 of `<timestamp>.<body>`.
fn signature(key: &str, timestamp: i64, body: &[u8]) -> Result<String, SendError> {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes())
        .map_err(|_| SendError::permanent("the signing key is not usable"))?;
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    Ok(format!("v1={}", hex::encode(mac.finalize().into_bytes())))
}

// ---------------------------------------------------------------- sending

pub(crate) async fn send_hook(
    http: &reqwest::Client,
    service: Service,
    url: &str,
    msg: &Message,
) -> Result<String, SendError> {
    let url = service.check_url(url).map_err(SendError::permanent)?;
    let req = http.post(url).json(&service.payload(msg));
    // The answers of these fixed hosts say what is wrong with the channel.
    post(req, service.name(), true).await
}

pub(crate) async fn send_ntfy(
    http: &reqwest::Client,
    s: &NtfySettings,
    token: Option<&str>,
    msg: &Message,
) -> Result<String, SendError> {
    let url = endpoint(&s.server).map_err(SendError::permanent)?;
    let mut req = http.post(url).json(&ntfy(s, msg));
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    post(req, "ntfy", false).await
}

pub(crate) async fn send_webhook(
    http: &reqwest::Client,
    s: &WebhookSettings,
    secret: Option<&str>,
    msg: &Message,
) -> Result<String, SendError> {
    let url = endpoint(&s.url).map_err(SendError::permanent)?;
    let body = webhook_body(msg).to_string();
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    let need = || secret.ok_or_else(|| SendError::permanent("the credential is not set"));
    let mut req = http.post(url);
    match s.auth {
        WebhookAuth::None => {}
        WebhookAuth::Bearer => req = req.bearer_auth(need()?),
        WebhookAuth::Signature => {
            let ts = time::OffsetDateTime::now_utc().unix_timestamp();
            let sig = signature(need()?, ts, body.as_bytes())?;
            let sig = HeaderValue::from_str(&sig)
                .map_err(|_| SendError::permanent("the signature is not a header value"))?;
            headers.insert("x-invoker-timestamp", HeaderValue::from(ts));
            headers.insert("x-invoker-signature", sig);
        }
    }
    post(req.headers(headers).body(body), "The webhook", false).await
}

/// Send and classify the answer. `show_answer` is only for fixed hosts: the
/// answer of an address that a user typed could be from an internal system,
/// so only its status is reported.
async fn post(
    req: reqwest::RequestBuilder,
    name: &str,
    show_answer: bool,
) -> Result<String, SendError> {
    let resp = req
        .send()
        .await
        .map_err(|e| SendError::retry(format!("{name} is unreachable: {}", e.without_url())))?;
    let status = resp.status();
    if status.is_success() {
        return Ok(format!("HTTP {}", resp.status().as_u16()));
    }
    let retry_after = retry_after(&resp);
    let mut desc = format!("HTTP {}", status.as_u16());
    if show_answer
        && let Ok(Some(first)) = { resp }.chunk().await
        && let text = one_line(&String::from_utf8_lossy(&first))
        && !text.trim().is_empty()
    {
        desc = format!("{desc}: {}", truncate(text.trim(), 200));
    }
    Err(classify(name, status, retry_after, &desc))
}

/// How long the service asks to wait.
pub(crate) fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|s| (0.0..=86_400.0).contains(s))
        .map(Duration::from_secs_f64)
}

/// The error for an answer that is not a success.
pub(crate) fn classify(
    name: &str,
    status: reqwest::StatusCode,
    retry_after: Option<Duration>,
    desc: &str,
) -> SendError {
    if status.is_redirection() {
        return SendError::permanent(format!(
            "{name} answered with a redirect ({desc}); enter the final address"
        ));
    }
    match status.as_u16() {
        429 => SendError {
            message: format!("{name} rate limit: {desc}"),
            retryable: true,
            retry_after,
        },
        408 | 425 | 500..=599 => SendError {
            message: format!("{name} error: {desc}"),
            retryable: true,
            retry_after,
        },
        _ => SendError::permanent(format!("{name} refused: {desc}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::msg;
    use std::sync::{Arc, Mutex};

    #[test]
    fn webhook_urls_must_belong_to_the_service() {
        let ok = |s: Service, u: &str| s.check_url(u).is_ok();
        assert!(ok(
            Service::Slack,
            "https://hooks.slack.com/services/T0/B0/x"
        ));
        assert!(!ok(Service::Slack, "https://hooks.slack.com/"));
        assert!(!ok(
            Service::Slack,
            "http://hooks.slack.com/services/T0/B0/x"
        ));
        assert!(!ok(
            Service::Slack,
            "https://hooks.slack.com.evil.example/services/x"
        ));
        assert!(!ok(
            Service::Slack,
            "https://hooks.slack.com@evil.example/services/x"
        ));
        assert!(ok(
            Service::Teams,
            "https://prod-01.westeurope.logic.azure.com:443/workflows/a/triggers/manual/paths/invoke?sig=s"
        ));
        assert!(ok(
            Service::Teams,
            "https://default1.2.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/a?sig=s"
        ));
        assert!(!ok(Service::Teams, "https://evil-logic.azure.com.example/"));
        assert!(!ok(
            Service::Teams,
            "https://x.webhook.office.com/webhookb2/a"
        ));
        assert!(ok(
            Service::Discord,
            "https://discord.com/api/webhooks/1/abc"
        ));
        assert!(!ok(Service::Discord, "https://discord.com/channels/1"));
        // The credential is not repeated in the error.
        let e = Service::Slack
            .check_url("https://example.com/services/SECRET")
            .expect_err("refused");
        assert!(!e.contains("SECRET"));
    }

    #[test]
    fn addresses_and_topics() {
        for bad in [
            "http://ntfy.example.com",
            "ftp://x",
            "https://user:pw@ntfy.example.com",
            "file:///etc/passwd",
            "http://169.254.169.254/latest",
            "nonsense",
        ] {
            assert!(endpoint(bad).is_err(), "{bad}");
        }
        assert!(endpoint("https://ntfy.example.com").is_ok());
        assert!(endpoint("http://[::1]:8080/x").is_ok());
        let n = |topic: &str| NtfySettings {
            server: ntfy_sh(),
            topic: topic.into(),
        };
        assert!(n("patch-alerts_1").validate().is_ok());
        assert!(n("a/b").validate().is_err());
        assert!(n("").validate().is_err());
    }

    #[test]
    fn external_text_stays_text() {
        let mut m = msg();
        m.title = "<!channel> @everyone [x](https://evil.example)".into();
        m.summary = "**bold** <@U1> [click](https://evil.example)\u{1b}".into();
        let s = slack(&m);
        assert!(
            !s["text"].as_str().expect("text").contains("<!"),
            "{}",
            s["text"]
        );
        assert_eq!(s["blocks"][0]["text"]["type"], "plain_text");
        assert_eq!(s["blocks"][1]["text"]["type"], "plain_text");
        let d = discord(&m);
        assert_eq!(d["allowed_mentions"], json!({"parse": []}));
        let desc = d["embeds"][0]["description"].as_str().expect("text");
        assert!(
            desc.contains("\\[click\\]\\(https") && !desc.contains('\u{1b}'),
            "{desc}"
        );
        let t = teams(&m).to_string();
        assert!(!t.contains("\"TextBlock\"") && !t.contains("FactSet"));
    }

    #[test]
    fn long_and_empty_messages_fit_the_limits() {
        let mut m = msg();
        m.title = "é".repeat(500);
        m.summary = "é*".repeat(10_000);
        let len = |v: &Value| v.as_str().map_or(0, |s| s.chars().count());
        let s = slack(&m);
        assert!(len(&s["blocks"][0]["text"]["text"]) <= 150);
        assert!(len(&s["blocks"][1]["text"]["text"]) <= 3000);
        let d = discord(&m);
        assert!(len(&d["embeds"][0]["title"]) <= 256);
        assert!(len(&d["embeds"][0]["description"]) <= 4096);
        // Teams accepts about 28 KB.
        assert!(teams(&m).to_string().len() < 25_000);
        let n = NtfySettings {
            server: ntfy_sh(),
            topic: "t".into(),
        };
        assert!(ntfy(&n, &m)["message"].as_str().expect("text").len() <= 4096);
        m.summary = String::new();
        assert_eq!(slack(&m)["blocks"][1]["text"]["text"], "-");
    }

    #[test]
    fn signature_is_hmac_sha256() {
        // printf '1700000000.{}' | openssl dgst -sha256 -hmac key
        assert_eq!(
            signature("key", 1_700_000_000, b"{}").expect("signed"),
            SIGNATURE
        );
    }
    const SIGNATURE: &str = "v1=9d713ed406bb7076d4123f0dc2c39d2df5c654ed4b0cd56b52c8b4c940bd63ae";

    async fn answer(
        status: u16,
        headers: &'static [(&'static str, &'static str)],
        body: &'static str,
        show: bool,
    ) -> Result<String, SendError> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let app = axum::Router::new().fallback(move || async move {
            let mut r = axum::http::Response::builder().status(status);
            for (k, v) in headers {
                r = r.header(*k, *v);
            }
            r.body(axum::body::Body::from(body)).expect("response")
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/hook/SECRET", l.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(l, app).await });
        let sender =
            crate::Sender::new("https://api.telegram.org", Duration::from_secs(5)).expect("sender");
        post(sender.http.post(url).body("{}"), "Slack", show).await
    }

    #[tokio::test]
    async fn answers_are_classified() {
        assert!(answer(200, &[], "ok", true).await.is_ok());
        assert!(answer(202, &[], "", true).await.is_ok());
        assert!(answer(204, &[], "", true).await.is_ok());
        let e = answer(404, &[], "no_service\n", true)
            .await
            .expect_err("refused");
        assert!(!e.retryable && e.message == "Slack refused: HTTP 404: no_service");
        let e = answer(403, &[], "internal page", false)
            .await
            .expect_err("refused");
        assert_eq!(e.message, "Slack refused: HTTP 403");
        let e = answer(429, &[("retry-after", "7")], "", true)
            .await
            .expect_err("limited");
        assert!(e.retryable && e.retry_after == Some(Duration::from_secs(7)));
        assert!(
            answer(503, &[], "", true)
                .await
                .expect_err("error")
                .retryable
        );
        // Not followed: the credential would go to another address.
        let e = answer(307, &[("location", "http://127.0.0.1:1/")], "", true)
            .await
            .expect_err("redirect");
        assert!(!e.retryable && e.message.contains("redirect"), "{e}");
    }

    #[tokio::test]
    async fn generic_webhook_is_signed_and_ntfy_gets_the_token() {
        type Seen = Arc<Mutex<Vec<(axum::http::HeaderMap, String)>>>;
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let app = axum::Router::new().fallback(move |h: axum::http::HeaderMap, body: String| {
            log.lock().expect("lock").push((h, body));
            async { "ok" }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", l.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(l, app).await });
        let sender =
            crate::Sender::new("https://api.telegram.org", Duration::from_secs(5)).expect("sender");
        let hook = crate::ChannelSettings::Webhook(WebhookSettings {
            url: format!("{base}/in"),
            auth: WebhookAuth::Signature,
        });
        sender.send(&hook, Some("key"), &msg()).await.expect("sent");
        assert!(sender.send(&hook, None, &msg()).await.is_err());
        let ntfy = crate::ChannelSettings::Ntfy(NtfySettings {
            server: base,
            topic: "alerts".into(),
        });
        sender
            .send(&ntfy, Some("tk_abc"), &msg())
            .await
            .expect("sent");
        let seen = seen.lock().expect("lock");
        assert_eq!(seen.len(), 2);
        let (h, body) = &seen[0];
        let ts: i64 = h["x-invoker-timestamp"]
            .to_str()
            .expect("text")
            .parse()
            .expect("number");
        assert_eq!(
            h["x-invoker-signature"],
            signature("key", ts, body.as_bytes()).expect("signed")
        );
        let v: Value = serde_json::from_str(body).expect("json");
        assert_eq!(
            (&v["event_id"], &v["purpose"], &v["host"]),
            (&json!(42), &json!("alert"), &json!("web01"))
        );
        let (h, body) = &seen[1];
        assert_eq!(h["authorization"], "Bearer tk_abc");
        let v: Value = serde_json::from_str(body).expect("json");
        assert_eq!((&v["topic"], &v["priority"]), (&json!("alerts"), &json!(5)));
    }
}
