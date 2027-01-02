//! Telegram Bot API (`sendMessage`).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{Message, SendError};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramSettings {
    /// Numeric chat id (groups are negative, e.g. `-1001234567890`) or a
    /// public channel `@name`.
    pub chat_id: String,
    /// Forum topic in a group, if any.
    #[serde(default)]
    pub message_thread_id: Option<i64>,
}

impl TelegramSettings {
    pub fn validate(&self) -> Result<(), String> {
        let c = self.chat_id.trim();
        let numeric = c
            .strip_prefix('-')
            .unwrap_or(c)
            .chars()
            .all(|ch| ch.is_ascii_digit())
            && c.len() > 1
            && c.len() <= 20;
        let channel = c.len() >= 6
            && c.len() <= 33
            && c.starts_with('@')
            && c[1..]
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if numeric || channel {
            Ok(())
        } else {
            Err("chat_id must be a numeric chat id or a @channel name".into())
        }
    }
}

/// Bot tokens look like `123456789:AA…`; anything else is refused before it
/// is put in a URL.
pub fn valid_token(token: &str) -> bool {
    let Some((id, key)) = token.split_once(':') else {
        return false;
    };
    !id.is_empty()
        && id.len() <= 20
        && id.chars().all(|c| c.is_ascii_digit())
        && key.len() >= 20
        && key.len() <= 100
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
    description: Option<String>,
    parameters: Option<Params>,
    result: Option<Posted>,
}

#[derive(Deserialize)]
struct Posted {
    message_id: Option<i64>,
}

#[derive(Deserialize)]
struct Params {
    retry_after: Option<u64>,
}

pub(crate) async fn send(
    http: &reqwest::Client,
    api: &str,
    token: &str,
    s: &TelegramSettings,
    msg: &Message,
) -> Result<String, SendError> {
    if !valid_token(token) {
        return Err(SendError::permanent("the stored bot token is malformed"));
    }
    let mut body = serde_json::json!({
        "chat_id": s.chat_id.trim(),
        "text": msg.telegram_html(),
        "parse_mode": "HTML",
        "link_preview_options": { "is_disabled": true },
    });
    if let Some(t) = s.message_thread_id {
        body["message_thread_id"] = t.into();
    }
    // The token is part of the URL: errors are reported without it.
    let resp = http
        .post(format!("{api}/bot{token}/sendMessage"))
        .json(&body)
        .send()
        .await
        .map_err(|e| SendError::retry(format!("Telegram unreachable: {}", e.without_url())))?;
    let status = resp.status();
    let reply: Option<Reply> = resp.json().await.ok();
    if status.is_success()
        && let Some(r) = reply.as_ref().filter(|r| r.ok)
    {
        // Telegram gives every message that it put into the chat a number.
        return Ok(match r.result.as_ref().and_then(|m| m.message_id) {
            Some(id) => format!("Telegram message {id}"),
            None => "Telegram accepted it".into(),
        });
    }
    let desc = reply
        .as_ref()
        .and_then(|r| r.description.clone())
        .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    let desc = crate::truncate(&crate::one_line(&desc), 300);
    match status.as_u16() {
        429 => Err(SendError {
            message: format!("Telegram rate limit: {desc}"),
            retryable: true,
            retry_after: reply
                .and_then(|r| r.parameters)
                .and_then(|p| p.retry_after)
                .map(Duration::from_secs),
        }),
        // Bad token, unknown chat, bot removed from the chat, bad request:
        // retrying will not help until someone fixes the channel.
        400 | 401 | 403 | 404 => Err(SendError::permanent(format!("Telegram refused: {desc}"))),
        _ => Err(SendError::retry(format!("Telegram error: {desc}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_ids_and_tokens() {
        let ok = |c: &str| {
            TelegramSettings {
                chat_id: c.into(),
                message_thread_id: None,
            }
            .validate()
            .is_ok()
        };
        assert!(ok("-1001234567890"));
        assert!(ok("123456"));
        assert!(ok("@sec_alerts"));
        assert!(!ok("1; drop"));
        assert!(!ok("@a"));
        assert!(valid_token("123456789:AAEhBOweik6ad6PsVMRxjeQKVA4b2Xyz"));
        assert!(!valid_token("123456789:short"));
        assert!(!valid_token("../../x:AAEhBOweik6ad6PsVMRxjeQKVA4b2Xyz"));
    }
}
