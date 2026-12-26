//! Jira and ServiceNow: an alert opens a ticket. What follows for the same
//! problem or patch job is added as a comment while the ticket is open.
//! People close tickets: this module never changes a status.

use reqwest::{RequestBuilder, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::chat::{classify, endpoint, retry_after};
use crate::{Message, Purpose, SendError, one_line, truncate};

/// More than any answer that is read here.
const MAX_ANSWER: usize = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JiraSettings {
    /// `https://example.atlassian.net`, `https://api.atlassian.com/ex/jira/<cloud id>`
    /// for a token with scopes, or the address of a Data Center server.
    pub url: String,
    /// Project key.
    pub project: String,
    #[serde(default = "task")]
    pub issue_type: String,
    /// Cloud: the email of the token's account. Empty for a personal access
    /// token of Data Center.
    #[serde(default)]
    pub username: Option<String>,
}

fn task() -> String {
    "Task".into()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceNowTable {
    #[default]
    Incident,
    ChangeRequest,
}

impl ServiceNowTable {
    fn name(self) -> &'static str {
        match self {
            Self::Incident => "incident",
            Self::ChangeRequest => "change_request",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceNowSettings {
    /// `https://example.service-now.com`.
    pub url: String,
    #[serde(default)]
    pub table: ServiceNowTable,
    /// Empty when the credential is an API key instead of a password.
    #[serde(default)]
    pub username: Option<String>,
    /// `sys_id` of a group.
    #[serde(default)]
    pub assignment_group: Option<String>,
}

fn base(raw: &str) -> Result<Url, String> {
    let url = endpoint(raw)?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err("the address must not have a query".into());
    }
    Ok(url)
}

fn user(name: &Option<String>) -> Result<Option<&str>, String> {
    let name = name.as_deref().map(str::trim).filter(|u| !u.is_empty());
    if name.is_some_and(|u| u.len() > 200 || u.contains(':') || u.chars().any(char::is_control)) {
        return Err("the user is not valid".into());
    }
    Ok(name)
}

fn cloud(url: &Url) -> bool {
    url.host_str()
        .is_some_and(|h| h.ends_with(".atlassian.net") || h == "api.atlassian.com")
}

impl JiraSettings {
    pub fn validate(&self, has_secret: bool) -> Result<(), String> {
        let url = base(&self.url)?;
        let key = self.project.as_bytes();
        if !(2..=100).contains(&key.len())
            || !key[0].is_ascii_uppercase()
            || !key
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        {
            return Err("the project must be its key, such as OPS".into());
        }
        if self.issue_type.trim().is_empty() || self.issue_type.len() > 100 {
            return Err("enter the issue type, such as Task".into());
        }
        if user(&self.username)?.is_none() && cloud(&url) {
            return Err("Jira Cloud needs the email address of the token's account".into());
        }
        if !has_secret {
            return Err("a Jira channel needs an API token".into());
        }
        Ok(())
    }
}

impl ServiceNowSettings {
    pub fn validate(&self, has_secret: bool) -> Result<(), String> {
        base(&self.url)?;
        user(&self.username)?;
        let id_ok = |g: &String| {
            g.is_empty() || (g.len() == 32 && g.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        if !self.assignment_group.iter().all(id_ok) {
            return Err("the assignment group must be its sys_id (32 characters)".into());
        }
        if !has_secret {
            return Err("a ServiceNow channel needs the password or an API key".into());
        }
        Ok(())
    }
}

/// A ticket that was opened or added to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    /// What the API needs to find it again.
    pub reference: String,
    /// What people call it.
    pub label: String,
    pub url: Option<String>,
}

/// What a message is about, for finding its ticket.
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    /// The same for every message about one problem or patch job.
    pub key: &'a str,
    /// `reference` of the ticket that was used last.
    pub known: Option<&'a str>,
    /// The problem has ended meanwhile: do not open a ticket for it.
    pub over: bool,
}

/// The ticket system with its credential.
pub(crate) enum System<'a> {
    Jira(&'a JiraSettings),
    ServiceNow(&'a ServiceNowSettings),
}

pub(crate) struct Client<'a> {
    pub http: &'a reqwest::Client,
    pub system: System<'a>,
    pub secret: &'a str,
}

/// A short mark on the ticket, by which it is found again when the answer to
/// its creation was lost.
fn mark(key: &str) -> String {
    format!("invoker-{}", &hex::encode(Sha256::digest(key))[..20])
}

fn permanent(e: String) -> SendError {
    SendError::permanent(e)
}

impl Client<'_> {
    fn name(&self) -> &'static str {
        match self.system {
            System::Jira(_) => "Jira",
            System::ServiceNow(_) => "ServiceNow",
        }
    }

    fn url(&self, path: &str) -> Result<Url, SendError> {
        let raw = match self.system {
            System::Jira(s) => &s.url,
            System::ServiceNow(s) => &s.url,
        };
        let base = base(raw).map_err(permanent)?;
        let base = base.as_str().trim_end_matches('/');
        Url::parse(&format!("{base}{path}")).map_err(|e| permanent(e.to_string()))
    }

    /// Send and read the JSON answer; `None` for 404.
    async fn call(&self, req: RequestBuilder) -> Result<Option<Value>, SendError> {
        let name = self.name();
        let username = match self.system {
            System::Jira(s) => user(&s.username),
            System::ServiceNow(s) => user(&s.username),
        }
        .map_err(permanent)?;
        let req = match (username, &self.system) {
            (Some(u), _) => req.basic_auth(u, Some(self.secret)),
            (None, System::Jira(_)) => req.bearer_auth(self.secret),
            (None, System::ServiceNow(_)) => {
                let mut key = reqwest::header::HeaderValue::from_str(self.secret)
                    .map_err(|_| permanent("the API key is not a header value".into()))?;
                key.set_sensitive(true);
                req.header("x-sn-apikey", key)
            }
        };
        let mut resp = req
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| SendError::retry(format!("{name} is unreachable: {}", e.without_url())))?;
        let (status, wait) = (resp.status(), retry_after(&resp));
        let mut body = Vec::new();
        while let Some(part) = resp
            .chunk()
            .await
            .map_err(|e| SendError::retry(format!("{name}: {}", e.without_url())))?
        {
            body.extend_from_slice(&part);
            if body.len() > MAX_ANSWER {
                return Err(permanent(format!("{name} sent too long an answer")));
            }
        }
        let json: Option<Value> = serde_json::from_slice(&body).ok();
        if status.is_success() {
            // A login page also comes with 200.
            return match json {
                Some(v) => Ok(Some(v)),
                None if status.as_u16() == 204 => Ok(Some(Value::Null)),
                None => Err(permanent(format!(
                    "{name} did not answer with JSON; check the address"
                ))),
            };
        }
        if status.as_u16() == 404 {
            return Ok(None);
        }
        let mut desc = format!("HTTP {}", status.as_u16());
        if let Some(why) = json.as_ref().and_then(reason) {
            desc = format!("{desc}: {why}");
        }
        Err(classify(name, status, wait, &desc))
    }

    fn missing(&self) -> SendError {
        permanent(match self.system {
            System::Jira(_) => {
                "Jira refused: HTTP 404; check the address, the project and the account's access"
                    .into()
            }
            System::ServiceNow(_) => {
                "ServiceNow refused: HTTP 404; check the address and the account's roles".into()
            }
        })
    }

    /// Open a ticket for `msg`, or add to the one that is open. `None` when
    /// there is nothing to do: the end of a problem without an open ticket.
    pub async fn deliver(
        &self,
        msg: &Message,
        subject: Option<Subject<'_>>,
    ) -> Result<Option<Ticket>, SendError> {
        let Some(subject) = subject else {
            return self.create(msg, None).await.map(Some);
        };
        let mark = mark(subject.key);
        let mut open = None;
        if let Some(known) = subject.known {
            open = self.still_open(known).await?;
        }
        if open.is_none() {
            open = self.find(&mark).await?;
        }
        match open {
            Some(t) => {
                self.comment(&t, msg).await?;
                Ok(Some(t))
            }
            None if subject.over || msg.purpose == Purpose::Recovery => Ok(None),
            None => self.create(msg, Some(&mark)).await.map(Some),
        }
    }

    fn jira_ticket(&self, issue: &Value) -> Option<Ticket> {
        let key = issue["key"].as_str()?;
        let own = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if key.is_empty() || key.len() > 100 || !key.chars().all(own) {
            return None;
        }
        // The address for tokens with scopes has no pages for people.
        let url = self
            .url(&format!("/browse/{key}"))
            .ok()
            .filter(|u| u.host_str() != Some("api.atlassian.com"));
        Some(Ticket {
            reference: key.to_owned(),
            label: key.to_owned(),
            url: url.map(String::from),
        })
    }

    fn snow_ticket(&self, table: ServiceNowTable, row: &Value) -> Option<Ticket> {
        let id = row["sys_id"].as_str()?;
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let label = truncate(&one_line(row["number"].as_str().unwrap_or(id)), 100);
        let url = self.url(&format!(
            "/nav_to.do?uri={}.do%3Fsys_id%3D{id}",
            table.name()
        ));
        Some(Ticket {
            reference: id.to_owned(),
            label,
            url: url.ok().map(String::from),
        })
    }

    fn unexpected(&self) -> SendError {
        permanent(format!(
            "{} sent an unexpected answer; check the address",
            self.name()
        ))
    }

    async fn still_open(&self, reference: &str) -> Result<Option<Ticket>, SendError> {
        match self.system {
            System::Jira(_) => {
                let url = self.url(&format!("/rest/api/2/issue/{reference}?fields=status"))?;
                let Some(issue) = self.call(self.http.get(url)).await? else {
                    return Ok(None);
                };
                let done = issue["fields"]["status"]["statusCategory"]["key"] == "done";
                Ok((!done).then(|| self.jira_ticket(&issue)).flatten())
            }
            System::ServiceNow(s) => self.snow_find(s.table, "sys_id", reference).await,
        }
    }

    async fn find(&self, mark: &str) -> Result<Option<Ticket>, SendError> {
        match self.system {
            System::Jira(s) => {
                let url = self.url("")?;
                let path = if cloud(&url) {
                    "/rest/api/2/search/jql"
                } else {
                    "/rest/api/2/search"
                };
                let query = json!({
                    "jql": format!("project = \"{}\" AND labels = \"{mark}\" AND statusCategory != Done",
                        s.project),
                    "fields": ["status"], "maxResults": 1,
                });
                let found = self
                    .call(self.http.post(self.url(path)?).json(&query))
                    .await?
                    .ok_or_else(|| self.missing())?;
                Ok(self.jira_ticket(&found["issues"][0]))
            }
            System::ServiceNow(s) => self.snow_find(s.table, "correlation_id", mark).await,
        }
    }

    /// The open ticket whose `field` is `value`.
    async fn snow_find(
        &self,
        table: ServiceNowTable,
        field: &str,
        value: &str,
    ) -> Result<Option<Ticket>, SendError> {
        // A resolved incident stays active until it is closed days later.
        let unresolved = match table {
            ServiceNowTable::Incident => "^state!=6",
            ServiceNowTable::ChangeRequest => "",
        };
        let query = format!("{field}={value}^active=true{unresolved}");
        let mut url = self.url(&format!("/api/now/table/{}", table.name()))?;
        url.query_pairs_mut()
            .append_pair("sysparm_query", &query)
            .append_pair("sysparm_fields", "sys_id,number,correlation_id")
            .append_pair("sysparm_limit", "1");
        // "No record found" is a 404 on some versions.
        let found = self.call(self.http.get(url)).await?.unwrap_or_default();
        let row = &found["result"][0];
        // ServiceNow leaves out a condition on a field that the account may
        // not read, and then answers with any other ticket.
        if !row.is_null() && row[field] != value {
            return Err(permanent(format!(
                "the ServiceNow account cannot search by {field}; give it read access to that field"
            )));
        }
        Ok(self.snow_ticket(table, row))
    }

    async fn create(&self, msg: &Message, mark: Option<&str>) -> Result<Ticket, SendError> {
        let title = truncate(&title(msg), 160);
        match self.system {
            System::Jira(s) => {
                let mut labels = vec!["invoker-patch"];
                labels.extend(mark);
                let body = json!({"fields": {
                    "project": {"key": s.project},
                    "issuetype": {"name": s.issue_type.trim()},
                    "summary": title,
                    "description": jira_text(msg),
                    "labels": labels,
                }});
                let url = self.url("/rest/api/2/issue")?;
                let made = self
                    .call(self.http.post(url).json(&body))
                    .await?
                    .ok_or_else(|| self.missing())?;
                self.jira_ticket(&made).ok_or_else(|| self.unexpected())
            }
            System::ServiceNow(s) => {
                let mut body = json!({
                    "short_description": title,
                    "description": snow_text(msg),
                    "correlation_display": "Invoker Patch",
                });
                if let Some(mark) = mark {
                    body["correlation_id"] = mark.into();
                }
                if let Some(g) = s.assignment_group.as_deref().filter(|g| !g.is_empty()) {
                    body["assignment_group"] = g.into();
                }
                if s.table == ServiceNowTable::Incident {
                    // 1 is high and 3 low. Both at 1 would be a major outage.
                    let (impact, urgency) = match msg.severity.as_str() {
                        "critical" => ("2", "1"),
                        "high" => ("2", "2"),
                        "medium" => ("3", "2"),
                        _ => ("3", "3"),
                    };
                    body["impact"] = impact.into();
                    body["urgency"] = urgency.into();
                }
                let mut url = self.url(&format!("/api/now/table/{}", s.table.name()))?;
                url.query_pairs_mut()
                    .append_pair("sysparm_fields", "sys_id,number");
                let made = self
                    .call(self.http.post(url).json(&body))
                    .await?
                    .ok_or_else(|| self.missing())?;
                self.snow_ticket(s.table, &made["result"])
                    .ok_or_else(|| self.unexpected())
            }
        }
    }

    async fn comment(&self, t: &Ticket, msg: &Message) -> Result<(), SendError> {
        let reference = &t.reference;
        let req = match self.system {
            System::Jira(_) => {
                let url = self.url(&format!("/rest/api/2/issue/{reference}/comment"))?;
                self.http.post(url).json(&json!({"body": jira_text(msg)}))
            }
            System::ServiceNow(s) => {
                let url = self.url(&format!(
                    "/api/now/table/{}/{reference}?sysparm_fields=sys_id",
                    s.table.name()
                ))?;
                self.http
                    .patch(url)
                    .json(&json!({"work_notes": snow_text(msg)}))
            }
        };
        self.call(req).await?.ok_or_else(|| self.missing())?;
        Ok(())
    }
}

/// The error text of the two APIs, and nothing else: the answer of an
/// address that a user typed could be from an internal system.
fn reason(v: &Value) -> Option<String> {
    let mut parts: Vec<String> = vec![];
    for m in v["errorMessages"].as_array().into_iter().flatten() {
        parts.extend(m.as_str().map(str::to_owned));
    }
    for (field, m) in v["errors"].as_object().into_iter().flatten() {
        parts.extend(m.as_str().map(|m| format!("{field}: {m}")));
    }
    parts.extend(v["error"]["message"].as_str().map(str::to_owned));
    let text = one_line(&parts.join("; "));
    (!text.trim().is_empty()).then(|| truncate(text.trim(), 300))
}

/// `CRITICAL web01: ...`, without the product's name in front.
fn title(msg: &Message) -> String {
    let subject = msg.subject();
    subject
        .strip_prefix("[Invoker Patch] ")
        .unwrap_or(&subject)
        .to_owned()
}

/// Title, text and facts without the link.
fn content(msg: &Message) -> String {
    let mut out = format!(
        "{}\n\n{}",
        title(msg),
        truncate(&crate::clean(&msg.summary), 3000)
    );
    for (k, v) in msg.facts() {
        out.push_str(&format!("\n{k}: {v}"));
    }
    out
}

/// Jira reads wiki markup, except in this block. Without braces nothing in
/// the text can end the block, mention people or load pictures.
fn jira_text(msg: &Message) -> String {
    let plain = content(msg).replace('{', "(").replace('}', ")");
    let mut out = format!("{{noformat}}\n{plain}\n{{noformat}}");
    if let Some(l) = &msg.link {
        out.push_str(&format!("\n{}", one_line(l)));
    }
    out
}

/// ServiceNow shows HTML in a journal only between `[code]` marks.
fn snow_text(msg: &Message) -> String {
    let mut out = content(msg).replace('[', "(").replace(']', ")");
    if let Some(l) = &msg.link {
        out.push_str(&format!("\n\n{}", one_line(l)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::msg;
    use crate::{ChannelSettings, Sender};
    use axum::extract::{Request, State};
    use axum::response::IntoResponse;
    use std::sync::{Arc, Mutex};

    /// Requests as `METHOD path?query`, authentication and body.
    type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

    /// A small ticket system: knows one ticket, open or not.
    #[derive(Clone, Default)]
    struct Fake {
        seen: Seen,
        /// What a search or a look at the ticket finds.
        open: Arc<Mutex<bool>>,
        /// ServiceNow: `correlation_id` of the ticket that a search finds.
        correlation: Arc<Mutex<String>>,
    }

    const SYS_ID: &str = "0123456789abcdef0123456789abcdef";

    async fn answer(State(f): State<Fake>, req: Request) -> axum::response::Response {
        let line = format!("{} {}", req.method(), req.uri());
        let headers = req.headers().clone();
        let head = |n: &str| {
            let v = headers.get(n).and_then(|v| v.to_str().ok());
            v.map(str::to_owned)
        };
        let auth = head("authorization")
            .or_else(|| head("x-sn-apikey").map(|k| format!("key {k}")))
            .unwrap_or_default();
        let body = axum::body::to_bytes(req.into_body(), 100_000)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        f.seen
            .lock()
            .expect("lock")
            .push((line.clone(), auth, body.clone()));
        let open = *f.open.lock().expect("lock");
        let row = json!({"sys_id": SYS_ID, "number": "INC0001",
            "correlation_id": *f.correlation.lock().expect("lock")});
        let v = if line.contains("/search") {
            json!({"issues": if open { json!([{"key": "OPS-1"}]) } else { json!([]) }})
        } else if line.starts_with("GET /jira/rest/api/2/issue/") {
            let category = if open { "indeterminate" } else { "done" };
            json!({"key": "OPS-1", "fields": {"status": {"statusCategory": {"key": category}}}})
        } else if line == "POST /jira/rest/api/2/issue"
            && body["fields"]["issuetype"]["name"] == "Epic"
        {
            let e = json!({"errorMessages": [], "errors": {"customfield_1": "Epic Name is required."},
                "internal": "not shown"});
            return (axum::http::StatusCode::BAD_REQUEST, axum::Json(e)).into_response();
        } else if line.starts_with("POST /jira") {
            json!({"id": "1", "key": "OPS-1"})
        } else if line.starts_with("GET /api/now") {
            json!({"result": if open { json!([row]) } else { json!([]) }})
        } else {
            json!({"result": row})
        };
        axum::Json(v).into_response()
    }

    async fn fake() -> (String, Fake) {
        let f = Fake::default();
        let app = axum::Router::new().fallback(answer).with_state(f.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", l.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(l, app).await });
        (base, f)
    }

    fn channel(kind: &str, settings: Value) -> ChannelSettings {
        let s = ChannelSettings::from_stored(kind, &settings).expect("settings");
        s.validate(true).expect("valid");
        s
    }

    fn sender() -> Sender {
        Sender::new("https://unused.example", std::time::Duration::from_secs(5)).expect("sender")
    }

    fn lines(f: &Fake) -> Vec<String> {
        f.seen
            .lock()
            .expect("lock")
            .drain(..)
            .map(|(l, ..)| l)
            .collect()
    }

    #[tokio::test]
    async fn jira_opens_one_ticket_and_adds_to_it() {
        let (base, f) = fake().await;
        let s = channel(
            "jira",
            json!({"url": format!("{base}/jira/"), "project": "OPS"}),
        );
        let sender = sender();
        let about = |known| {
            Some(Subject {
                key: "problem",
                known,
                over: false,
            })
        };
        let t = sender
            .send_ticket(&s, Some("tok"), &msg(), about(None))
            .await
            .expect("sent")
            .expect("ticket");
        assert_eq!(t.label, "OPS-1");
        assert_eq!(t.url, Some(format!("{base}/jira/browse/OPS-1")));
        {
            let seen = f.seen.lock().expect("lock");
            assert_eq!(seen[0].0, "POST /jira/rest/api/2/search");
            assert_eq!(seen[1].1, "Bearer tok");
            let fields = &seen[1].2["fields"];
            assert_eq!(fields["issuetype"]["name"], "Task");
            let label = fields["labels"][1].as_str().expect("label");
            assert!(seen[0].2["jql"].as_str().expect("jql").contains(label));
            let summary = fields["summary"].as_str().expect("summary");
            assert!(summary.starts_with("CRITICAL web01") && !summary.contains('\n'));
        }
        lines(&f);

        // Open: a comment. Closed by a person: a new ticket.
        *f.open.lock().expect("lock") = true;
        sender
            .send_ticket(&s, Some("tok"), &msg(), about(Some("OPS-1")))
            .await
            .expect("sent");
        assert_eq!(
            lines(&f),
            [
                "GET /jira/rest/api/2/issue/OPS-1?fields=status",
                "POST /jira/rest/api/2/issue/OPS-1/comment"
            ]
        );
        *f.open.lock().expect("lock") = false;
        sender
            .send_ticket(&s, Some("tok"), &msg(), about(Some("OPS-1")))
            .await
            .expect("sent");
        assert_eq!(
            lines(&f).last().expect("last"),
            "POST /jira/rest/api/2/issue"
        );

        // The end of a problem opens nothing.
        let mut over = msg();
        over.purpose = Purpose::Recovery;
        let none = sender
            .send_ticket(&s, Some("tok"), &over, about(Some("OPS-1")))
            .await
            .expect("sent");
        assert_eq!(none, None);

        let late = Subject {
            key: "problem",
            known: None,
            over: true,
        };
        let none = sender
            .send_ticket(&s, Some("tok"), &msg(), Some(late))
            .await
            .expect("sent");
        assert_eq!(none, None, "a late retry of a problem that has ended");

        // Jira's reason helps with the setup; the rest is not shown.
        let s = channel(
            "jira",
            json!({"url": format!("{base}/jira"), "project": "OPS",
            "issue_type": "Epic", "username": "a@example.com"}),
        );
        let e = sender
            .send_ticket(&s, Some("tok"), &msg(), None)
            .await
            .expect_err("refused");
        assert!(!e.retryable);
        assert!(e.message.contains("Epic Name is required"), "{}", e.message);
        assert!(!e.message.contains("not shown"), "{}", e.message);
        assert!(
            f.seen
                .lock()
                .expect("lock")
                .last()
                .expect("seen")
                .1
                .starts_with("Basic ")
        );
    }

    #[tokio::test]
    async fn servicenow_opens_one_ticket_and_adds_to_it() {
        let (base, f) = fake().await;
        let s = channel(
            "servicenow",
            json!({"url": base, "assignment_group": SYS_ID}),
        );
        let sender = sender();
        let about = |known| {
            Some(Subject {
                key: "p",
                known,
                over: false,
            })
        };
        let t = sender
            .send_ticket(&s, Some("tok"), &msg(), about(None))
            .await
            .expect("sent")
            .expect("ticket");
        assert_eq!(
            (t.reference.as_str(), t.label.as_str()),
            (SYS_ID, "INC0001")
        );
        {
            let seen = f.seen.lock().expect("lock");
            let made = seen.last().expect("created");
            assert_eq!(made.1, "key tok");
            assert_eq!(made.2["urgency"], "1");
            assert_eq!(made.2["assignment_group"], SYS_ID);
            let mark = made.2["correlation_id"].as_str().expect("mark");
            assert!(seen[0].0.contains(mark), "{}", seen[0].0);
        }
        lines(&f);
        *f.open.lock().expect("lock") = true;
        sender
            .send_ticket(&s, Some("tok"), &msg(), about(Some(SYS_ID)))
            .await
            .expect("sent");
        let l = lines(&f);
        assert_eq!(l.len(), 2, "{l:?}");
        assert!(l[0].contains("state%21%3D6"), "{}", l[0]);
        assert!(l[1].starts_with(&format!("PATCH /api/now/table/incident/{SYS_ID}")));

        // The search condition was ignored: this is somebody else's ticket.
        *f.correlation.lock().expect("lock") = "other".into();
        let e = sender
            .send_ticket(&s, Some("tok"), &msg(), about(None))
            .await
            .expect_err("not ours");
        assert!(e.message.contains("correlation_id"), "{}", e.message);
        assert_eq!(lines(&f).len(), 1, "nothing was written");
    }

    #[test]
    fn text_from_outside_is_not_markup() {
        let mut m = msg();
        m.summary = "{noformat} !http://evil.example/x.png! [~admin] [code]<b>x</b>[/code]".into();
        let text = jira_text(&m);
        assert_eq!(text.matches("{noformat}").count(), 2, "{text}");
        assert!(text.ends_with("{noformat}\nhttps://patch.example.com/cves/CVE-2024-3094"));
        assert!(!snow_text(&m).contains('['));
    }

    #[test]
    fn settings_are_checked() {
        let jira = |v: Value| {
            ChannelSettings::from_stored("jira", &v).and_then(|s| s.validate(true).map(|()| s))
        };
        let ok = json!({"url": "https://x.atlassian.net", "project": "OPS", "username": "a@b.c"});
        assert!(jira(ok.clone()).is_ok());
        for (field, bad) in [
            ("url", json!("http://x.atlassian.net")),
            ("url", json!("https://x.atlassian.net/?a=1")),
            ("project", json!("OPS\" OR 1=1")),
            ("project", json!("ops")),
            ("issue_type", json!(" ")),
            ("username", json!("")),
            ("extra", json!(1)),
        ] {
            let mut v = ok.clone();
            v[field] = bad;
            assert!(jira(v).is_err(), "{field}");
        }
        let a = jira(ok.clone()).expect("ok");
        let mut v = ok;
        v["project"] = json!("SEC");
        assert!(a.same_destination(&jira(v.clone()).expect("ok")));
        v["url"] = json!("https://evil.example");
        assert!(!a.same_destination(&jira(v.clone()).expect("ok")));
        v["url"] = json!("https://x.atlassian.net");
        v["username"] = json!("other@b.c");
        assert!(!a.same_destination(&jira(v).expect("ok")));
        let snow =
            |v| ChannelSettings::from_stored("servicenow", &v).and_then(|s| s.validate(true));
        assert!(snow(json!({"url": "https://x.service-now.com"})).is_ok());
        let stored = |url: &str, user: &str| {
            ChannelSettings::from_stored("servicenow", &json!({"url": url, "username": user}))
                .expect("settings")
        };
        let a = stored("https://x.service-now.com", "u");
        assert!(a.same_destination(&stored("https://x.service-now.com", "u")));
        assert!(!a.same_destination(&stored("https://evil.example", "u")));
        assert!(!a.same_destination(&stored("https://x.service-now.com", "")));
        assert!(snow(json!({"url": "https://x.service-now.com", "table": "sys_user"})).is_err());
        assert!(
            snow(json!({"url": "https://x.service-now.com", "assignment_group": "Ops"})).is_err()
        );
    }
}
