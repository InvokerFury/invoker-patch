//! One request to a language model, whoever offers it.
//!
//! The four formats are written out here instead of using a library for each
//! provider: every connection has to go through the outbound proxy, keep
//! customers away from internal addresses and accept a private CA, and none
//! may retry by itself, because each try counts against the customer's limit.

use std::time::Duration;

use invoker_egress::Reach;
use invoker_integrations::{clean, http, validate_url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

/// Largest answer accepted.
const MAX_BODY: usize = 8 * 1024 * 1024;
const ANTHROPIC_VERSION: &str = "2026-10-21";
/// A provider that hangs must leave time for the next one within a run.
pub const MAX_TIMEOUT_SECS: u16 = 300;

/// Marks ids of tool calls that the provider did not name.
const LOCAL_ID: &str = "local-";

/// Unique in the whole conversation, which another provider may continue.
fn local_id() -> String {
    format!("{LOCAL_ID}{}", Uuid::new_v4().simple())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Anthropic,
    Openai,
    Gemini,
    Ollama,
    /// Any other server with the Chat Completions format.
    OpenaiCompatible,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Anthropic => "anthropic",
            Kind::Openai => "openai",
            Kind::Gemini => "gemini",
            Kind::Ollama => "ollama",
            Kind::OpenaiCompatible => "openai_compatible",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        serde_json::from_value(Value::String(s.to_owned())).ok()
    }

    /// The address when none is given. `None`: it has to be given.
    pub const fn default_url(self) -> Option<&'static str> {
        match self {
            Kind::Anthropic => Some("https://api.anthropic.com"),
            Kind::Openai => Some("https://api.openai.com"),
            Kind::Gemini => Some("https://generativelanguage.googleapis.com"),
            Kind::Ollama | Kind::OpenaiCompatible => None,
        }
    }

    pub const fn needs_key(self) -> bool {
        matches!(self, Kind::Anthropic | Kind::Openai | Kind::Gemini)
    }
}

/// Encryption context that binds a sealed key to its provider.
pub fn key_context(provider: Uuid) -> String {
    format!("ai_provider:{provider}")
}

/// How to reach a model. The key is kept apart.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AiProviderSettings)]
pub struct Settings {
    pub kind: Kind,
    /// Name of the model as the provider spells it.
    pub model: String,
    /// Address without the path, for example `https://llm.example.com`. May
    /// be left out for Anthropic, OpenAI and Gemini.
    #[serde(default)]
    pub url: Option<String>,
    /// Extra trusted CA certificate(s), PEM.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// The most one answer may use, including what the model thinks.
    #[serde(default = "default_output")]
    pub max_output_tokens: u32,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u16,
}

const fn default_output() -> u32 {
    16_000
}

const fn default_timeout() -> u16 {
    180
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        let model = self.model.as_str();
        let allowed = |c: char| c.is_ascii_alphanumeric() || "-_.:/@".contains(c);
        if model.is_empty()
            || model.len() > 200
            || !model.chars().all(allowed)
            || model.contains("..")
        {
            return Err("the model name is not valid".into());
        }
        if !(256..=128_000).contains(&self.max_output_tokens) {
            return Err("tokens per answer must be 256 to 128000".into());
        }
        if !(10..=MAX_TIMEOUT_SECS).contains(&self.timeout_secs) {
            return Err("the time limit must be 10 to 300 seconds".into());
        }
        if self.ca_pem.as_ref().is_some_and(|c| c.len() > 64 * 1024) {
            return Err("the CA certificate is too long".into());
        }
        self.base()?;
        Ok(())
    }

    /// The address, without a path that belongs to the format.
    fn base(&self) -> Result<reqwest::Url, String> {
        let raw = match self.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            Some(u) => u,
            None => self
                .kind
                .default_url()
                .ok_or("the address of the server is missing")?,
        };
        let mut url = validate_url(raw)?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err("the address must not have a query".into());
        }
        let path = url.path().trim_end_matches('/');
        let path = path
            .strip_suffix("/v1beta")
            .or_else(|| path.strip_suffix("/v1"))
            .unwrap_or(path)
            .to_owned();
        url.set_path(&path);
        Ok(url)
    }

    /// Scheme, host, port and path that receive the key.
    pub fn destination(&self) -> Result<String, String> {
        self.base().map(|u| u.to_string())
    }

    fn endpoint(&self, path: &str) -> Result<reqwest::Url, String> {
        let base = self.base()?;
        let full = format!("{}{path}", base.path().trim_end_matches('/'));
        let mut url = base;
        url.set_path(&full);
        Ok(url)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub schema: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub input: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolResult {
    pub call_id: String,
    pub name: String,
    pub content: String,
    pub is_error: bool,
}

/// One turn of a conversation. Turns are only ever appended: some providers
/// refuse a conversation whose earlier part changed.
#[derive(Clone, Debug, PartialEq)]
pub enum Turn {
    User(String),
    Model {
        text: String,
        calls: Vec<ToolCall>,
        /// The provider that wrote it, and the turn in its own format. The
        /// same provider needs it back unchanged; another one cannot read it.
        by: Uuid,
        raw: Value,
    },
    Tools(Vec<ToolResult>),
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub system: &'a str,
    pub tools: &'a [ToolDef],
    pub turns: &'a [Turn],
}

impl Request<'_> {
    /// More tokens than the request has, for a reservation. Two characters
    /// to a token is less than any language in use needs.
    pub fn most_input_tokens(&self) -> u64 {
        let tools: usize = self
            .tools
            .iter()
            .map(|t| t.name.len() + t.description.len() + t.schema.to_string().len())
            .sum();
        let turns: usize = self
            .turns
            .iter()
            .map(|t| match t {
                Turn::User(s) => s.len(),
                Turn::Model {
                    text, calls, raw, ..
                } => raw.to_string().len().max(
                    text.len()
                        + calls
                            .iter()
                            .map(|c| c.input.to_string().len())
                            .sum::<usize>(),
                ),
                Turn::Tools(r) => r.iter().map(|r| r.content.len()).sum(),
            })
            .sum();
        ((self.system.len() + tools + turns) / 2 + 500) as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Finished,
    Tools,
    /// The answer was cut off.
    Length,
    /// The provider or the model declined.
    Refused,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// With what came from the provider's cache.
    pub input: u64,
    /// With what the model thought.
    pub output: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    pub text: String,
    /// Empty unless [`Reply::stop`] is [`Stop::Tools`].
    pub calls: Vec<ToolCall>,
    pub stop: Stop,
    /// `None` when the provider does not say.
    pub usage: Option<Usage>,
    pub raw: Value,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("no connection: {0}")]
    Connect(String),
    /// It broke after the request was sent.
    #[error("the connection broke before the answer was there: {0}")]
    Interrupted(String),
    #[error("no answer in time")]
    Timeout,
    #[error("the provider refused the key or the account: {0}")]
    Auth(String),
    #[error("the provider does not know the model or the address: {0}")]
    NotFound(String),
    #[error("the provider did not accept the request: {0}")]
    Rejected(String),
    #[error("the provider limits the number of requests: {message}")]
    RateLimited {
        message: String,
        retry_after: Option<u64>,
    },
    #[error("the provider has a problem: {0}")]
    Unavailable(String),
    #[error("the answer was not understood: {0}")]
    Protocol(String),
}

impl Error {
    pub const fn kind(&self) -> &'static str {
        match self {
            Error::Connect(_) => "connect",
            Error::Interrupted(_) => "interrupted",
            Error::Timeout => "timeout",
            Error::Auth(_) => "auth",
            Error::NotFound(_) => "not_found",
            Error::Rejected(_) => "rejected",
            Error::RateLimited { .. } => "rate_limited",
            Error::Unavailable(_) => "unavailable",
            Error::Protocol(_) => "protocol",
        }
    }

    /// Trying again soon can help.
    pub const fn is_transient(&self) -> bool {
        matches!(
            self,
            Error::Connect(_)
                | Error::Interrupted(_)
                | Error::RateLimited { .. }
                | Error::Unavailable(_)
        )
    }

    /// The provider may have worked on the request, and charge for it.
    pub const fn may_cost(&self) -> bool {
        matches!(
            self,
            Error::Interrupted(_) | Error::Timeout | Error::Protocol(_)
        )
    }
}

/// A connection to one provider.
pub struct Provider {
    id: Uuid,
    settings: Settings,
    key: Option<String>,
    http: reqwest::Client,
    reach: Reach,
}

impl Provider {
    pub fn new(
        id: Uuid,
        settings: Settings,
        key: Option<String>,
        reach: Reach,
    ) -> Result<Self, String> {
        settings.validate()?;
        let timeout = Duration::from_secs(settings.timeout_secs.into());
        let http = http::connector(settings.ca_pem.as_deref(), timeout, reach)?;
        Ok(Self {
            id,
            settings,
            key,
            http,
            reach,
        })
    }

    /// Send a request once.
    pub async fn complete(&self, r: &Request<'_>) -> Result<Reply, Error> {
        let (path, body) = match self.settings.kind {
            Kind::Anthropic => ("/v1/messages".to_owned(), self.anthropic(r)),
            Kind::Openai => ("/v1/responses".to_owned(), self.responses(r)),
            Kind::Gemini => (
                format!("/v1beta/models/{}:generateContent", self.settings.model),
                self.gemini(r),
            ),
            Kind::Ollama | Kind::OpenaiCompatible => {
                ("/v1/chat/completions".to_owned(), self.chat(r))
            }
        };
        let url = self.settings.endpoint(&path).map_err(Error::Connect)?;
        let v = self.send(self.http.post(url).json(&body)).await?;
        read_reply(self.settings.kind, v)
    }

    /// Names of the models that the provider offers to this key.
    pub async fn models(&self) -> Result<Vec<String>, Error> {
        let (path, list, name) = match self.settings.kind {
            Kind::Gemini => ("/v1beta/models", "models", "name"),
            _ => ("/v1/models", "data", "id"),
        };
        let url = self.settings.endpoint(path).map_err(Error::Connect)?;
        let v = self.send(self.http.get(url)).await?;
        Ok(array(&v[list])
            .iter()
            .filter_map(|m| m[name].as_str())
            .map(|m| clean(m.strip_prefix("models/").unwrap_or(m), 200))
            .take(200)
            .collect())
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<Value, Error> {
        let req = match (&self.key, self.settings.kind) {
            (Some(k), Kind::Anthropic) => req.header("x-api-key", k),
            (Some(k), Kind::Gemini) => req.header("x-goog-api-key", k),
            (Some(k), _) => req.bearer_auth(k),
            (None, _) => req,
        };
        let req = match self.settings.kind {
            Kind::Anthropic => req.header("anthropic-version", ANTHROPIC_VERSION),
            _ => req,
        };
        let failed = |e: reqwest::Error| {
            if e.is_timeout() && !e.is_connect() {
                Error::Timeout
            } else if e.is_connect() || e.is_builder() {
                Error::Connect(clean(&http::without_url(&e), 300))
            } else {
                Error::Interrupted(clean(&http::without_url(&e), 300))
            }
        };
        let (client, req) = req.build_split();
        let req = req.map_err(failed)?;
        invoker_egress::check(self.reach, req.url())
            .await
            .map_err(Error::Connect)?;
        let mut resp = client.execute(req).await.map_err(failed)?;
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(Error::Protocol("it is too long".into()));
            }
            body.extend_from_slice(&chunk);
        }
        let parsed = serde_json::from_slice::<Value>(&body);
        if (200..300).contains(&status) {
            return parsed.map_err(|_| Error::Protocol("it is not JSON".into()));
        }
        let message = self.message(status, parsed.ok());
        Err(match status {
            401..=403 => Error::Auth(message),
            404 => Error::NotFound(message),
            408 | 409 | 500..=599 => Error::Unavailable(message),
            429 => Error::RateLimited {
                message,
                retry_after,
            },
            _ => Error::Rejected(message),
        })
    }

    /// The provider's own words about an error, without the key.
    fn message(&self, status: u16, body: Option<Value>) -> String {
        let said = body.as_ref().and_then(|b| {
            b["error"]["message"]
                .as_str()
                .or_else(|| b["error"].as_str())
                .or_else(|| b["message"].as_str())
        });
        let Some(said) = said else {
            return format!("HTTP {status}");
        };
        let mut said = said.to_owned();
        if let Some(k) = self.key.as_deref().filter(|k| !k.is_empty()) {
            said = said.replace(k, "[key]");
        }
        format!(
            "HTTP {status}, {}",
            clean(&crate::redact::text(&said).0, 300)
        )
    }

    /// The turn as this provider wrote it, if it did.
    fn own<'v>(&self, by: Uuid, raw: &'v Value) -> Option<&'v Value> {
        (by == self.id && !raw.is_null()).then_some(raw)
    }

    // ------------------------------------------------- Anthropic Messages

    fn anthropic(&self, r: &Request<'_>) -> Value {
        let messages: Vec<Value> = r
            .turns
            .iter()
            .map(|t| match t {
                Turn::User(s) => json!({ "role": "user", "content": s }),
                Turn::Model {
                    text,
                    calls,
                    by,
                    raw,
                } => {
                    let content = self.own(*by, raw).cloned().unwrap_or_else(|| {
                        let mut c = vec![];
                        if !text.trim().is_empty() {
                            c.push(json!({ "type": "text", "text": text }));
                        }
                        c.extend(calls.iter().map(|c| {
                            json!({ "type": "tool_use", "id": anthropic_id(&c.id), "name": c.name, "input": c.input })
                        }));
                        Value::Array(c)
                    });
                    json!({ "role": "assistant", "content": content })
                }
                Turn::Tools(results) => json!({
                    "role": "user",
                    "content": results.iter().map(|r| json!({
                        "type": "tool_result", "tool_use_id": anthropic_id(&r.call_id),
                        "content": r.content, "is_error": r.is_error,
                    })).collect::<Vec<_>>(),
                }),
            })
            .collect();
        let mut body = json!({
            "model": self.settings.model,
            "max_tokens": self.settings.max_output_tokens,
            "system": r.system,
            "messages": messages,
        });
        if !r.tools.is_empty() {
            body["tools"] = r
                .tools
                .iter()
                .map(|t| json!({ "name": t.name, "description": t.description, "input_schema": t.schema }))
                .collect();
        }
        body
    }

    // --------------------------------------------------- OpenAI Responses

    fn responses(&self, r: &Request<'_>) -> Value {
        let mut input = vec![];
        for t in r.turns {
            match t {
                Turn::User(s) => input.push(json!({ "role": "user", "content": s })),
                Turn::Model {
                    text,
                    calls,
                    by,
                    raw,
                } => match self.own(*by, raw).and_then(Value::as_array) {
                    Some(items) => input.extend(items.iter().cloned()),
                    None => {
                        if !text.trim().is_empty() {
                            input.push(json!({ "role": "assistant", "content": text }));
                        }
                        input.extend(calls.iter().map(|c| {
                            json!({
                                "type": "function_call", "call_id": c.id, "name": c.name,
                                "arguments": c.input.to_string(),
                            })
                        }));
                    }
                },
                Turn::Tools(results) => input.extend(results.iter().map(|r| {
                    json!({ "type": "function_call_output", "call_id": r.call_id, "output": r.content })
                })),
            }
        }
        let mut body = json!({
            "model": self.settings.model,
            "instructions": r.system,
            "input": input,
            "max_output_tokens": self.settings.max_output_tokens,
            // The provider keeps no copy that a later request could refer to.
            "store": false,
            // So the model's reasoning has to come back with the next request.
            "include": ["reasoning.encrypted_content"],
        });
        if !r.tools.is_empty() {
            body["tools"] = r
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function", "name": t.name, "description": t.description,
                        "parameters": t.schema, "strict": false,
                    })
                })
                .collect();
        }
        body
    }

    // --------------------------------------------- Gemini generateContent

    fn gemini(&self, r: &Request<'_>) -> Value {
        let contents: Vec<Value> = r
            .turns
            .iter()
            .map(|t| match t {
                Turn::User(s) => json!({ "role": "user", "parts": [{ "text": s }] }),
                Turn::Model {
                    text,
                    calls,
                    by,
                    raw,
                } => self.own(*by, raw).cloned().unwrap_or_else(|| {
                    let mut parts = vec![];
                    if !text.trim().is_empty() {
                        parts.push(json!({ "text": text }));
                    }
                    parts.extend(calls.iter().enumerate().map(|(i, c)| {
                        let mut f = json!({ "name": c.name, "args": c.input });
                        gemini_id(&mut f, &c.id);
                        let mut part = json!({ "functionCall": f });
                        if i == 0 {
                            part["thoughtSignature"] = json!(GEMINI_UNSIGNED);
                        }
                        part
                    }));
                    json!({ "role": "model", "parts": parts })
                }),
                Turn::Tools(results) => json!({
                    "role": "user",
                    "parts": results.iter().map(|r| {
                        let key = if r.is_error { "error" } else { "result" };
                        let mut f = json!({ "name": r.name, "response": { key: r.content } });
                        gemini_id(&mut f, &r.call_id);
                        json!({ "functionResponse": f })
                    }).collect::<Vec<_>>(),
                }),
            })
            .collect();
        let mut body = json!({
            "systemInstruction": { "parts": [{ "text": r.system }] },
            "contents": contents,
            "generationConfig": { "maxOutputTokens": self.settings.max_output_tokens },
        });
        if !r.tools.is_empty() {
            let tools: Vec<Value> = r
                .tools
                .iter()
                .map(|t| {
                    let mut schema = t.schema.clone();
                    without_additional(&mut schema);
                    json!({ "name": t.name, "description": t.description, "parameters": schema })
                })
                .collect();
            body["tools"] = json!([{ "functionDeclarations": tools }]);
        }
        body
    }

    // --------------------------------------------------- Chat Completions

    fn chat(&self, r: &Request<'_>) -> Value {
        let mut messages = vec![json!({ "role": "system", "content": r.system })];
        for t in r.turns {
            match t {
                Turn::User(s) => messages.push(json!({ "role": "user", "content": s })),
                Turn::Model { text, calls, .. } => {
                    let mut m = json!({ "role": "assistant", "content": text });
                    if !calls.is_empty() {
                        m["tool_calls"] = calls
                            .iter()
                            .map(|c| {
                                json!({
                                    "id": c.id, "type": "function",
                                    "function": { "name": c.name, "arguments": c.input.to_string() },
                                })
                            })
                            .collect();
                    }
                    messages.push(m);
                }
                Turn::Tools(results) => messages.extend(results.iter().map(
                    |r| json!({ "role": "tool", "tool_call_id": r.call_id, "content": r.content }),
                )),
            }
        }
        let mut body = json!({
            "model": self.settings.model,
            "messages": messages,
            "max_tokens": self.settings.max_output_tokens,
            "stream": false,
        });
        if !r.tools.is_empty() {
            body["tools"] = r
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": { "name": t.name, "description": t.description, "parameters": t.schema },
                    })
                })
                .collect();
        }
        body
    }
}

/// Ids of another provider may have characters that Anthropic refuses.
fn anthropic_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Newer Gemini models refuse a turn whose first call has no signature. This
/// is the documented value for calls that another model made.
const GEMINI_UNSIGNED: &str = "skip_thought_signature_validator";

fn gemini_id(f: &mut Value, id: &str) {
    if !id.starts_with(LOCAL_ID) {
        f["id"] = json!(id);
    }
}

/// Gemini's schemas do not have this keyword. Our own check stays strict.
fn without_additional(v: &mut Value) {
    match v {
        Value::Object(o) => {
            o.remove("additionalProperties");
            o.values_mut().for_each(without_additional);
        }
        Value::Array(a) => a.iter_mut().for_each(without_additional),
        _ => {}
    }
}

fn array(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn owned(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

/// Tool calls count only when the turn ended because of them: a turn that
/// was cut off or declined can hold half a call.
fn reply(
    text: String,
    mut calls: Vec<ToolCall>,
    stop: Stop,
    usage: Option<Usage>,
    raw: Value,
) -> Result<Reply, Error> {
    if stop != Stop::Tools {
        calls.clear();
    } else if calls.is_empty() {
        return Err(Error::Protocol("it announces a tool but names none".into()));
    }
    if stop == Stop::Finished && text.trim().is_empty() {
        return Err(Error::Protocol("it is empty".into()));
    }
    Ok(Reply {
        text,
        calls,
        stop,
        usage,
        raw,
    })
}

/// Read the answer of a provider. Nothing in it is trusted.
pub fn read_reply(kind: Kind, v: Value) -> Result<Reply, Error> {
    match kind {
        Kind::Anthropic => read_anthropic(v),
        Kind::Openai => read_responses(v),
        Kind::Gemini => read_gemini(v),
        Kind::Ollama | Kind::OpenaiCompatible => read_chat(v),
    }
}

fn read_anthropic(v: Value) -> Result<Reply, Error> {
    let blocks = array(&v["content"]);
    let text = blocks
        .iter()
        .filter(|b| b["type"] == "text")
        .filter_map(|b| b["text"].as_str())
        .collect();
    let calls = blocks
        .iter()
        .filter(|b| b["type"] == "tool_use")
        .map(|b| ToolCall {
            id: owned(&b["id"]),
            name: owned(&b["name"]),
            input: b["input"].clone(),
        })
        .collect();
    let stop = match v["stop_reason"].as_str() {
        Some("end_turn" | "stop_sequence") => Stop::Finished,
        Some("tool_use") => Stop::Tools,
        Some("max_tokens" | "model_context_window_exceeded") => Stop::Length,
        Some("refusal") => Stop::Refused,
        _ => return Err(Error::Protocol("it ended for an unknown reason".into())),
    };
    let u = &v["usage"];
    let n = |k: &str| u[k].as_u64().unwrap_or(0);
    let usage = u["output_tokens"].as_u64().map(|output| Usage {
        input: n("input_tokens") + n("cache_read_input_tokens") + n("cache_creation_input_tokens"),
        output,
    });
    reply(text, calls, stop, usage, v["content"].clone())
}

/// Arguments arrive as text. What is not JSON is passed on as it is, and the
/// check of the tool's input refuses it.
fn arguments(v: &Value) -> Value {
    match v.as_str() {
        Some("") => json!({}),
        Some(s) => serde_json::from_str(s).unwrap_or_else(|_| v.clone()),
        None => v.clone(),
    }
}

fn read_responses(v: Value) -> Result<Reply, Error> {
    let items = array(&v["output"]);
    let mut text = String::new();
    let mut refused = false;
    for part in items
        .iter()
        .filter(|i| i["type"] == "message")
        .flat_map(|i| array(&i["content"]))
    {
        refused |= part["type"] == "refusal";
        text.push_str(part["text"].as_str().unwrap_or_default());
    }
    let calls: Vec<ToolCall> = items
        .iter()
        .filter(|i| i["type"] == "function_call")
        .map(|i| ToolCall {
            id: owned(&i["call_id"]),
            name: owned(&i["name"]),
            input: arguments(&i["arguments"]),
        })
        .collect();
    let stop = match v["status"].as_str() {
        _ if refused => Stop::Refused,
        Some("completed") if !calls.is_empty() => Stop::Tools,
        Some("completed") => Stop::Finished,
        Some("incomplete") if v["incomplete_details"]["reason"] == "content_filter" => {
            Stop::Refused
        }
        Some("incomplete") => Stop::Length,
        Some("failed") => {
            return Err(Error::Unavailable(clean(
                v["error"]["message"].as_str().unwrap_or("failed"),
                300,
            )));
        }
        _ => return Err(Error::Protocol("it ended for an unknown reason".into())),
    };
    let usage = v["usage"]["output_tokens"].as_u64().map(|output| Usage {
        input: v["usage"]["input_tokens"].as_u64().unwrap_or(0),
        output,
    });
    reply(text, calls, stop, usage, v["output"].clone())
}

fn read_gemini(v: Value) -> Result<Reply, Error> {
    let usage = v["usageMetadata"].as_object().map(|u| {
        let n = |k: &str| u.get(k).and_then(Value::as_u64).unwrap_or(0);
        Usage {
            input: n("promptTokenCount") + n("toolUsePromptTokenCount"),
            output: n("candidatesTokenCount") + n("thoughtsTokenCount"),
        }
    });
    if v["promptFeedback"]["blockReason"].is_string() {
        return reply(String::new(), vec![], Stop::Refused, usage, Value::Null);
    }
    let c = &v["candidates"][0];
    let parts = array(&c["content"]["parts"]);
    let text = parts
        .iter()
        .filter(|p| p["thought"] != true)
        .filter_map(|p| p["text"].as_str())
        .collect();
    let calls: Vec<ToolCall> = parts
        .iter()
        .filter(|p| p["functionCall"].is_object())
        .map(|p| {
            let f = &p["functionCall"];
            ToolCall {
                id: f["id"].as_str().map_or_else(local_id, str::to_owned),
                name: owned(&f["name"]),
                input: match &f["args"] {
                    Value::Null => json!({}),
                    a => a.clone(),
                },
            }
        })
        .collect();
    let stop = match c["finishReason"].as_str() {
        Some("STOP") if !calls.is_empty() => Stop::Tools,
        Some("STOP") => Stop::Finished,
        Some("MAX_TOKENS") => Stop::Length,
        Some("SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII") => {
            Stop::Refused
        }
        _ => return Err(Error::Protocol("it ended for an unknown reason".into())),
    };
    reply(text, calls, stop, usage, c["content"].clone())
}

fn read_chat(v: Value) -> Result<Reply, Error> {
    let c = &v["choices"][0];
    let m = &c["message"];
    let calls: Vec<ToolCall> = array(&m["tool_calls"])
        .iter()
        .map(|t| ToolCall {
            id: t["id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map_or_else(local_id, str::to_owned),
            name: owned(&t["function"]["name"]),
            input: arguments(&t["function"]["arguments"]),
        })
        .collect();
    let stop = match c["finish_reason"].as_str() {
        _ if m["refusal"].is_string() => Stop::Refused,
        Some("length") => Stop::Length,
        Some("content_filter") => Stop::Refused,
        // Some servers say `stop` although they call a tool.
        Some("tool_calls" | "stop") if !calls.is_empty() => Stop::Tools,
        Some("stop") => Stop::Finished,
        _ => return Err(Error::Protocol("it ended for an unknown reason".into())),
    };
    let usage = v["usage"]["completion_tokens"]
        .as_u64()
        .map(|output| Usage {
            input: v["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
            output,
        });
    reply(owned(&m["content"]), calls, stop, usage, Value::Null)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode, Uri};

    use super::*;

    type Seen = Arc<Mutex<Vec<(String, HeaderMap, Value)>>>;

    /// A server that gives the same answer to everything.
    async fn server(status: u16, answer: Value) -> (String, Seen) {
        let seen: Seen = Seen::default();
        let app = axum::Router::new()
            .fallback(
                move |State(seen): State<Seen>, uri: Uri, h: HeaderMap, body: String| {
                    let answer = answer.clone();
                    async move {
                        let body = serde_json::from_str(&body).unwrap_or(Value::Null);
                        seen.lock()
                            .expect("lock")
                            .push((uri.path().to_owned(), h, body));
                        (
                            StatusCode::from_u16(status).expect("status"),
                            [("retry-after", "7")],
                            axum::Json(answer),
                        )
                    }
                },
            )
            .with_state(seen.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", l.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(l, app).await });
        (url, seen)
    }

    fn settings(kind: Kind, url: &str) -> Settings {
        Settings {
            kind,
            model: "m-1".into(),
            url: Some(url.into()),
            ca_pem: None,
            max_output_tokens: 1000,
            timeout_secs: 10,
        }
    }

    const ME: Uuid = Uuid::from_u128(1);
    const KEY: &str = "key-0123456789";

    fn provider(kind: Kind, url: &str) -> Provider {
        Provider::new(ME, settings(kind, url), Some(KEY.into()), Reach::Anywhere).expect("provider")
    }

    fn tools() -> Vec<ToolDef> {
        vec![ToolDef {
            name: "look".into(),
            description: "Look".into(),
            schema: json!({"type": "object", "properties": {"id": {"type": "string"}}, "additionalProperties": false}),
        }]
    }

    /// What each provider answers when it wants a tool, and where the turn
    /// has to come back unchanged.
    fn answers() -> Vec<(Kind, &'static str, Value)> {
        vec![
            (
                Kind::Anthropic,
                "/v1/messages",
                json!({
                    "content": [
                        {"type": "thinking", "thinking": "", "signature": "sig"},
                        {"type": "text", "text": "hm"},
                        {"type": "tool_use", "id": "c1", "name": "look", "input": {"id": "a"}},
                    ],
                    "stop_reason": "tool_use",
                    "usage": {"input_tokens": 60, "cache_read_input_tokens": 40, "output_tokens": 20},
                }),
            ),
            (
                Kind::Openai,
                "/v1/responses",
                json!({
                    "status": "completed",
                    "output": [
                        {"type": "reasoning", "id": "r", "encrypted_content": "sig"},
                        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "hm"}]},
                        {"type": "function_call", "id": "f", "call_id": "c1", "name": "look", "arguments": "{\"id\":\"a\"}"},
                    ],
                    "usage": {"input_tokens": 100, "output_tokens": 20},
                }),
            ),
            (
                Kind::Gemini,
                "/v1beta/models/m-1:generateContent",
                json!({
                    "candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [
                        {"text": "private", "thought": true},
                        {"text": "hm"},
                        {"functionCall": {"id": "c1", "name": "look", "args": {"id": "a"}}, "thoughtSignature": "sig"},
                    ]}}],
                    "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 15, "thoughtsTokenCount": 5},
                }),
            ),
            (
                Kind::Ollama,
                "/v1/chat/completions",
                json!({
                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "hm", "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "look", "arguments": "{\"id\":\"a\"}"}},
                    ]}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                }),
            ),
        ]
    }

    #[tokio::test]
    async fn every_format_asks_for_a_tool_and_takes_the_result() {
        for (kind, path, answer) in answers() {
            let (url, seen) = server(200, answer).await;
            let p = provider(kind, &url);
            let tools = tools();
            let mut turns = vec![Turn::User("hello".into())];
            let ask = |turns: &[Turn]| {
                let turns = turns.to_vec();
                let (p, tools) = (&p, &tools);
                async move {
                    p.complete(&Request {
                        system: "rules",
                        tools,
                        turns: &turns,
                    })
                    .await
                }
            };
            let r = ask(&turns).await.expect("reply");
            assert_eq!((r.text.as_str(), r.stop), ("hm", Stop::Tools), "{kind:?}");
            if kind == Kind::Openai {
                let seen = seen.lock().expect("lock");
                assert_eq!(seen[0].2["include"][0], "reasoning.encrypted_content");
            }
            assert_eq!(
                r.calls,
                [ToolCall {
                    id: "c1".into(),
                    name: "look".into(),
                    input: json!({"id": "a"}),
                }]
            );
            assert_eq!(
                r.usage,
                Some(Usage {
                    input: 100,
                    output: 20
                }),
                "{kind:?}"
            );
            for by in [ME, Uuid::from_u128(2)] {
                turns.truncate(1);
                turns.push(Turn::Model {
                    text: r.text.clone(),
                    calls: r.calls.clone(),
                    by,
                    raw: r.raw.clone(),
                });
                turns.push(Turn::Tools(vec![ToolResult {
                    call_id: "c1".into(),
                    name: "look".into(),
                    content: "found it".into(),
                    is_error: false,
                }]));
                ask(&turns).await.expect("second reply");
            }
            let seen = seen.lock().expect("lock");
            assert!(seen.iter().all(|(p, ..)| p == path), "{kind:?}");
            let sent: Vec<String> = seen.iter().map(|(_, _, b)| b.to_string()).collect();
            for part in ["rules", "hello", "look", "m-1"] {
                assert!(
                    sent[0].contains(part) || path.contains(part),
                    "{kind:?} {part}"
                );
            }
            assert!(sent[1].contains("found it") && sent[2].contains("found it"));
            // Its own turn returns whole; another provider's without the
            // parts that only that one can read.
            if kind != Kind::Ollama {
                assert!(sent[1].contains("\"sig\""), "{kind:?}: {}", sent[1]);
            }
            assert!(!sent[2].contains("\"sig\""), "{kind:?}: {}", sent[2]);
            assert!(sent[2].contains("c1"), "{kind:?}: {}", sent[2]);
            assert_eq!(sent[2].contains(GEMINI_UNSIGNED), kind == Kind::Gemini);
            let header = match kind {
                Kind::Anthropic => "x-api-key",
                Kind::Gemini => "x-goog-api-key",
                _ => "authorization",
            };
            let key = seen[0].1[header].to_str().expect("header");
            assert!(key.ends_with(KEY));
            assert_eq!(
                seen[0].1.contains_key("anthropic-version"),
                kind == Kind::Anthropic
            );
        }
    }

    #[tokio::test]
    async fn errors_say_what_to_do_and_hide_the_key() {
        for (status, kind, transient) in [
            (400, "rejected", false),
            (401, "auth", false),
            (402, "auth", false),
            (404, "not_found", false),
            (429, "rate_limited", true),
            (500, "unavailable", true),
            (529, "unavailable", true),
        ] {
            let said = json!({"error": {"message": format!("no: {KEY} or password=hunter2")}});
            let (url, _) = server(status, said).await;
            let e = provider(Kind::Anthropic, &url)
                .complete(&Request {
                    system: "",
                    tools: &[],
                    turns: &[Turn::User("x".into())],
                })
                .await
                .expect_err("error");
            assert_eq!((e.kind(), e.is_transient()), (kind, transient), "{status}");
            let text = e.to_string();
            assert!(text.contains(&format!("HTTP {status}, no:")), "{text}");
            assert!(!text.contains(KEY) && !text.contains("hunter2"), "{text}");
            if let Error::RateLimited { retry_after, .. } = e {
                assert_eq!(retry_after, Some(7));
            }
        }
    }

    /// The provider may charge for what it did until the connection broke.
    #[tokio::test]
    async fn a_broken_connection_counts_after_the_request_was_sent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", l.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.expect("accept");
            let mut buf = [0; 4096];
            let _ = c.read(&mut buf).await;
            let _ = c
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{")
                .await;
        });
        let request = Request {
            system: "s",
            tools: &[],
            turns: &[Turn::User("q".into())],
        };
        let p = provider(Kind::Ollama, &url);
        let e = p.complete(&request).await.expect_err("broken");
        assert_eq!((e.kind(), e.may_cost()), ("interrupted", true), "{e}");
        server.await.expect("server");
        // Nobody listens any more, so nothing was sent.
        let e = p.complete(&request).await.expect_err("closed");
        assert_eq!((e.kind(), e.may_cost()), ("connect", false), "{e}");
    }

    #[test]
    fn calls_in_a_cut_off_or_declined_answer_do_not_count() {
        for (reason, stop) in [("max_tokens", Stop::Length), ("refusal", Stop::Refused)] {
            let r = read_anthropic(json!({
                "content": [{"type": "tool_use", "id": "c", "name": "look", "input": {}}],
                "stop_reason": reason,
            }))
            .expect("reply");
            assert_eq!((r.stop, r.calls.len(), r.usage), (stop, 0, None));
        }
        for v in [
            json!({}),
            json!([]),
            json!({"content": [], "stop_reason": "end_turn"}),
            json!({"content": [], "stop_reason": "tool_use"}),
            json!({"content": [{"type": "text", "text": "x"}], "stop_reason": "schema_enforcement_failed"}),
        ] {
            assert!(read_anthropic(v.clone()).is_err(), "{v}");
            assert!(read_responses(v.clone()).is_err());
            assert!(read_gemini(v.clone()).is_err());
            assert!(read_chat(v).is_err());
        }
    }

    #[test]
    fn addresses_and_names() {
        let ok = |url: &str| settings(Kind::OpenaiCompatible, url).endpoint("/v1/models");
        for (given, used) in [
            (
                "https://llm.example.com",
                "https://llm.example.com/v1/models",
            ),
            (
                "https://llm.example.com/v1/",
                "https://llm.example.com/v1/models",
            ),
            (
                "https://example.com/llm/v1",
                "https://example.com/llm/v1/models",
            ),
            ("http://localhost:11434", "http://localhost:11434/v1/models"),
        ] {
            assert_eq!(ok(given).expect("url").as_str(), used);
        }
        for bad in [
            "http://llm.example.com",
            "https://a:b@example.com",
            "ftp://x",
            "",
            "https://x.example/?a=b",
        ] {
            assert!(ok(bad).is_err(), "{bad}");
        }
        for (model, valid) in [
            ("claude-opus-5-6", true),
            ("library/qwen3:32b", true),
            ("", false),
            ("../../v1/files", false),
            ("m?key=1", false),
        ] {
            let mut s = settings(Kind::Gemini, "https://x.example");
            s.model = model.into();
            assert_eq!(s.validate().is_ok(), valid, "{model}");
        }
    }

    #[tokio::test]
    async fn a_customer_cannot_reach_internal_addresses() {
        let (url, seen) = server(200, json!({})).await;
        let p = Provider::new(ME, settings(Kind::Ollama, &url), None, Reach::Public).expect("new");
        assert!(matches!(p.models().await, Err(Error::Connect(_))));
        assert!(seen.lock().expect("lock").is_empty());
    }

    #[test]
    fn a_reservation_covers_the_request() {
        let turns = [Turn::User("a".repeat(4000))];
        let r = Request {
            system: "",
            tools: &tools(),
            turns: &turns,
        };
        assert!(r.most_input_tokens() > 2400);
    }
}
