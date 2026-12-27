//! Questions to the AI, and the settings of its providers. Answers are
//! shown as plain text: no link or image that a model writes is followed.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_location, use_navigate, use_query_map};
use serde_json::{Value, json};
use wasm_bindgen::JsCast;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, Icon, PageHeader, StatCard, ago, badge,
    capital, error_box, loading_block, table_rows, thousands, use_toasts,
};
use crate::live::every;
use crate::pages::incidents::verdict_name;
use crate::pages::runbooks::run_href;
use crate::types::{
    AiAdvice, AiDiagnosis, AiEvidence, AiProvider, AiQuestion, AiSettings, AiStatement, AiStatus,
    AiStep, AiTest, AiTool, AiUse, HostDetail,
};

const KINDS: &[(&str, &str)] = &[
    ("anthropic", "Anthropic"),
    ("openai", "OpenAI"),
    ("gemini", "Google Gemini"),
    ("ollama", "Ollama"),
    ("openai_compatible", "Other server (OpenAI format)"),
];

const EXAMPLES: &[&str] = &[
    "Which hosts need attention first, and why?",
    "Which hosts have vulnerabilities that are known to be exploited?",
    "Which filesystems are nearly full?",
];

/// Questions that fit the open page, if the AI can look them up.
fn examples(path: &str) -> &'static [&'static str] {
    let on = |p: &str| path == p || path.starts_with(p) && path[p.len()..].starts_with('/');
    if on("/soc") {
        &[
            "Which open security incidents are the most urgent, and why?",
            "What do the security events of today have in common?",
        ]
    } else if on("/vulnerabilities") || on("/cves") || on("/intel") || on("/exceptions") {
        &[
            "Which hosts have vulnerabilities that are known to be exploited?",
            "Which hosts have the most critical vulnerabilities?",
        ]
    } else if on("/aiops") {
        &[
            "Which hosts are short of CPU, memory or disk space?",
            "Which service checks fail, and since when?",
        ]
    } else if on("/patching") || on("/packages") || on("/patch-schedules") {
        &[
            "Which hosts had package changes this week?",
            "Which hosts need attention first, and why?",
        ]
    } else if on("/notifications") {
        &["Which open alerts belong together?"]
    } else {
        EXAMPLES
    }
}

/// The host whose page is open.
fn host_in(path: &str) -> Option<String> {
    let id = path.strip_prefix("/hosts/")?;
    (!id.is_empty() && !id.contains('/')).then(|| id.to_owned())
}

fn kind_label(kind: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or("Unknown", |(_, l)| *l)
}

/// Millionths of a dollar as text.
fn dollars(micros: i64) -> String {
    let cents = micros as f64 / 1e6;
    if micros > 0 && micros < 10_000 {
        return "< $0.01".into();
    }
    format!("${cents:.2}")
}

/// An amount in a form field. Empty is `None`.
fn to_micros(s: &str) -> Result<Option<i64>, String> {
    let s = s.trim().replace(',', ".");
    if s.is_empty() {
        return Ok(None);
    }
    match s.parse::<f64>() {
        Ok(v) if (0.0..=1_000_000.0).contains(&v) => Ok(Some((v * 1e6).round() as i64)),
        _ => Err(format!("{s} is not an amount in US dollars.")),
    }
}

fn from_micros(m: Option<i64>) -> String {
    m.map(|m| (m as f64 / 1e6).to_string()).unwrap_or_default()
}

// --------------------------------------------------------------- questions

fn step_line(s: &AiStep) -> String {
    let what = s.tool.replace('_', " ");
    let with: Vec<String> = s
        .input
        .as_object()
        .map(|o| {
            o.iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| {
                    let v = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
                    format!("{}: {v}", k.replace('_', " "))
                })
                .collect()
        })
        .unwrap_or_default();
    let with = if with.is_empty() {
        String::new()
    } else {
        format!(" ({})", with.join(", "))
    };
    let result = match s.outcome.as_str() {
        "ok" if s.records == 1 => "1 record".to_owned(),
        "ok" => format!("{} records", s.records),
        "denied" => "not allowed for you".into(),
        "refused" => "not a valid request".into(),
        _ => "could not be read".into(),
    };
    format!("{}{with}: {result}", capital(&what))
}

/// References after a sentence, each a link to its record.
fn ref_tags(refs: &[String], evidence: &[AiEvidence]) -> AnyView {
    refs.iter()
        .filter_map(|r| evidence.iter().find(|e| e.reference == *r))
        .map(|e| {
            let tag = e.reference.clone();
            let label = e.label.clone();
            view! { " "{if is_inside(&e.path) {
                view! { <a class="tag" href=e.path.clone() title=label>{tag}</a> }.into_any()
            } else {
                view! { <span class="tag" title=label>{tag}</span> }.into_any()
            }} }
        })
        .collect_view()
        .into_any()
}

/// Paths are made by the server; anything else is not a link.
fn is_inside(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//")
}

fn facts(facts: &[AiStatement], evidence: &[AiEvidence]) -> impl IntoView + use<> {
    view! {
        {(!facts.is_empty()).then(|| view! {
            <h3>"What the records show"</h3>
            <ul>{facts.iter().map(|f| view! { <li>{f.text.clone()}{ref_tags(&f.refs, evidence)}</li> }).collect_view()}</ul>
        })}
    }
}

/// What is not known, what a person can do, and what nothing shows.
fn next_steps(
    unknown: &[String],
    advice: &[AiAdvice],
    unproven: &[String],
    evidence: &[AiEvidence],
    host: Option<&str>,
    can_run: bool,
) -> impl IntoView + use<> {
    view! {
        {(!unknown.is_empty()).then(|| view! {
            <h3>"What is not known"</h3>
            <ul>{unknown.iter().map(|u| view! { <li>{u.clone()}</li> }).collect_view()}</ul>
        })}
        {(!advice.is_empty()).then(|| view! {
            <h3>"What you can do"</h3>
            <ol>{advice.iter().map(|a| view! { <li>{a.text.clone()}{ref_tags(&a.refs, evidence)}
                {a.side_effects.clone().map(|e| view! { <div class="muted small">{format!("Side effects: {e}")}</div> })}
                {a.runbook.clone().filter(|_| can_run).map(|r| view! { <div>
                    <a class="button ghost small" href=run_href(host, Some(&r.id), r.service.as_deref())><Icon name="play" class="icon sm"/>{match &r.service {
                        Some(s) => format!("Prepare {}: {s}", r.name),
                        None => format!("Prepare {}", r.name),
                    }}</a></div> })}</li> }).collect_view()}</ol>
        })}
        {(!unproven.is_empty()).then(|| view! {
            <div class="notice warn">"The AI also said this, but named no record that shows it:"
                <ul>{unproven.iter().map(|u| view! { <li>{u.clone()}</li> }).collect_view()}</ul></div>
        })}
    }
}

/// What is known, what is assumed and what to do, each under its own title.
fn diagnosis(
    d: AiDiagnosis,
    evidence: &[AiEvidence],
    host: Option<&str>,
    can_run: bool,
) -> impl IntoView + use<> {
    let nothing = d.facts.is_empty() && d.causes.is_empty() && !evidence.is_empty();
    view! {
        {nothing.then(|| view! { <div class="notice">"No record shows a problem or its cause."</div> })}
        {facts(&d.facts, evidence)}
        {(!d.causes.is_empty()).then(|| view! {
            <h3>"Possible causes"</h3>
            <p class="muted small">"Assumptions of the AI, the most likely first. The more records speak for one, the more confidence it can have."</p>
            <ol>{d.causes.iter().map(|c| {
                let class = if c.confidence == "high" { "badge info" } else { "badge" };
                view! { <li>{c.text.clone()}" "{badge(class, format!("{} confidence", capital(&c.confidence)))}{ref_tags(&c.refs, evidence)}
                    {c.against.clone().map(|a| view! { <div class="muted small">{format!("Against it: {a}")}</div> })}</li> }
            }).collect_view()}</ol>
        })}
        {next_steps(&d.unknown, &d.advice, &d.unproven, evidence, host, can_run)}
    }
}

/// The records behind an answer, what was looked up, and who wrote it.
fn sources(q: &AiQuestion) -> impl IntoView + use<> {
    let by = q
        .provider_name
        .clone()
        .zip(q.model.clone())
        .filter(|_| q.status == "answered")
        .map(|(p, m)| format!("{p}, {m}"));
    let steps = q.steps.clone();
    view! {
            {(!q.evidence.is_empty()).then(|| view! {
                <h3>"Records behind it"</h3>
                <ul class="plain-list">
                    {q.evidence.iter().map(|e| {
                        let inside = is_inside(&e.path);
                        let label = e.label.clone();
                        view! { <li><span class="tag">{e.reference.clone()}</span>" "
                            {if inside { view! { <a href=e.path.clone()>{label}</a> }.into_any() } else { label.into_any() }}</li> }
                    }).collect_view()}
                </ul>
            })}
            {(!steps.is_empty()).then(|| view! {
                <details class="table-view">
                    <summary>{format!("What was looked up ({})", steps.len())}</summary>
                    <ul>{steps.iter().map(|s| view! { <li>{step_line(s)}</li> }).collect_view()}</ul>
                </details>
            })}
            {by.map(|b| view! { <p class="muted small">{format!("Written by AI ({b}). It can be wrong.")}</p> })}
    }
}

/// What the AI makes of a security incident. The verdict comes first, and
/// that it is only a suggestion.
pub fn triage(q: &AiQuestion, host: Option<&str>, can_run: bool) -> impl IntoView + use<> {
    let answered = q.triage.clone().map(|t| {
        let leaning = t.leaning.as_deref().map(|l| verdict_name(l).to_lowercase());
        let head = match t.verdict.as_str() {
            "needs_person" => badge("badge warn", "Needs a person"),
            v => badge("badge info", format!("Suggests: {}", verdict_name(v))),
        };
        // Only what it leans to has a confidence.
        let sure = (t.verdict != "needs_person")
            .then(|| badge("badge", format!("{} confidence", capital(&t.confidence))));
        let why = leaning.map(|l| {
            let because = match t.why.as_deref() {
                Some("no_event") => "it named no event of this incident that shows it",
                Some("only_reported") => {
                    "only the events and the host say so. Whoever controls the host could have written that. \
                     It would need an earlier incident like this that a person closed the same way"
                }
                _ => "it is not sure enough",
            };
            view! { <div class="notice warn">{format!("The AI leans towards {l}, but {because}.")}</div> }
        });
        view! {
            <p>{head}" "{sure}</p>
            {why}
            {q.answer.clone().map(|a| view! { <p class="pre-wrap">{a}</p> })}
            {facts(&t.facts, &q.evidence)}
            {t.against.clone().map(|a| view! { <h3>"What speaks against it"</h3><p class="pre-wrap">{a}</p> })}
            {next_steps(&t.unknown, &t.advice, &t.unproven, &q.evidence, host, can_run)}
        }
    });
    view! {
        {state(q)}
        {answered}
        {sources(q)}
    }
}

/// Whether it is still open, failed or hidden.
fn state(q: &AiQuestion) -> impl IntoView + use<> {
    let open = matches!(q.status.as_str(), "waiting" | "running");
    view! {
            {open.then(|| view! {
                <p role="status" class="muted">{if q.status == "waiting" { "Waiting for its turn." } else { "Looking it up. This can take a few minutes." }}</p>
            })}
            {q.error.clone().map(|e| view! { <div class="notice warn">{format!("No answer. {e}")}</div> })}
            {(q.hidden && q.status == "answered").then(|| view! {
                <div class="notice">"You may not see everything that this answer is based on, so it is hidden."</div>
            })}
    }
}

fn question_card(q: AiQuestion, can_run: bool) -> impl IntoView {
    let title = match (q.kind.as_str(), &q.hostname) {
        ("diagnosis", Some(h)) => format!("Diagnosis of {h}"),
        ("diagnosis", None) if q.hidden => "Diagnosis".into(),
        ("diagnosis", None) => "Diagnosis of a host that was removed".into(),
        _ => q.question.clone(),
    };
    let asked = (q.kind == "diagnosis").then(|| q.question.clone());
    let unsupported = q.status == "answered" && !q.hidden && q.evidence.is_empty();
    view! {
        <article class="card">
            <div class="card-head">
                <h2 class="pre-wrap">{title}</h2>
                <span class="muted small">{ago(Some(&q.created_at))}</span>
            </div>
            {asked.map(|a| view! { <p class="muted pre-wrap">{a}</p> })}
            {state(&q)}
            {unsupported.then(|| view! {
                <div class="notice warn">"This answer names no record. Check it before you rely on it."</div>
            })}
            {q.answer.clone().map(|a| view! { <p class="pre-wrap">{a}</p> })}
            {q.diagnosis.clone().map(|d| diagnosis(d, &q.evidence, q.agent_id.as_deref(), can_run))}
            {sources(&q)}
        </article>
    }
}

#[component]
pub fn AskPage() -> impl IntoView {
    // `?host=` and `?alert=` come from the button "Diagnose".
    let query = use_query_map();
    let host = Memo::new(move |_| query.with(|q| q.get("host")).filter(|h| !h.is_empty()));
    let alert = Memo::new(move |_| {
        query
            .with(|q| q.get("alert"))
            .and_then(|a| a.parse::<i64>().ok())
    });
    let navigate = use_navigate();
    view! {
        <PageHeader title="Ask AI" subtitle="Ask about your hosts in your own language. The AI only reads, and only what you may see. It cannot change anything."/>
        <Assistant host=host alert=alert text=RwSignal::new(String::new())
            on_general=Callback::new(move |()| navigate("/ai", Default::default()))/>
    }
}

/// The assistant beside the open page. On the page of a host it starts with
/// that host. The page itself is never sent: the AI looks things up.
#[component]
pub fn AssistantPanel() -> impl IntoView {
    let open = RwSignal::new(false);
    let path = use_location().pathname;
    // Kept while the panel is closed.
    let text = RwSignal::new(String::new());
    let general = RwSignal::new(false);
    Effect::new(move || {
        path.track();
        general.set(false);
        open.set(false);
    });
    // What was written about one host is not about the next one.
    let page_host = Memo::new(move |_| path.with(|p| host_in(p)));
    Effect::new(move |before: Option<Option<String>>| {
        let now = page_host.get();
        if before.is_some_and(|b| b != now) {
            text.set(String::new());
        }
        now
    });
    // A record can be on the open page itself, where only the tab changes.
    let followed = move |e: leptos::ev::MouseEvent| {
        let link = e
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .and_then(|t| t.closest("a[href]").ok().flatten());
        if link.is_some() {
            open.set(false);
        }
    };
    let host = Memo::new(move |_| page_host.get().filter(|_| !general.get()));
    let alert = Memo::new(|_| None::<i64>);
    view! {
        <button type="button" class="icon-btn" aria-label="Ask AI" title="Ask AI" aria-haspopup="dialog"
            on:click=move |_| open.set(true)><Icon name="sparkle"/></button>
        <DetailPanel open=open title="Ask AI">
            <div on:click=followed>
            <p class="muted small">"The AI only reads, and only what you may see. It cannot change anything."</p>
            <Assistant host=host alert=alert text=text stay=true limit=3
                on_general=Callback::new(move |()| general.set(true))/>
            <p><a href="/ai">"All your questions"</a></p>
            </div>
        </DetailPanel>
    }
}

/// The form to ask, and the last questions of the user.
#[component]
fn Assistant(
    /// Diagnose this host instead of asking freely.
    host: Memo<Option<String>>,
    alert: Memo<Option<i64>>,
    text: RwSignal<String>,
    /// Keep the host after a diagnosis was asked for.
    #[prop(optional)]
    stay: bool,
    /// Questions to list.
    #[prop(default = usize::MAX)]
    limit: usize,
    /// Leave the host and ask freely.
    on_general: Callback<()>,
) -> impl IntoView {
    let path = use_location().pathname;
    let session = use_session();
    let toasts = use_toasts();
    let can_run = session.can("runbooks.run");
    let status = LocalResource::new(|| async { api::get::<AiStatus>("/ai/status").await });
    let reload = RwSignal::new(0u32);
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<AiQuestion>>("/ai/questions").await }
    });
    // Ask again only while something is open.
    every(3, move || {
        let open = list.with_untracked(|l| {
            matches!(l, Some(Ok(l)) if l.iter().any(|q| matches!(q.status.as_str(), "waiting" | "running")))
        });
        if open {
            reload.update(|n| *n += 1);
        }
    });
    let detail = LocalResource::new(move || {
        let id = host.get();
        async move {
            match id {
                Some(id) => api::get::<HostDetail>(&format!("/hosts/{}", api::enc(&id)))
                    .await
                    .map(Some),
                None => Ok(None),
            }
        }
    });
    // Apart from the form, so that a late answer does not build it again
    // while somebody types.
    let failed =
        Memo::new(move |_| detail.with(|d| d.as_ref().and_then(|d| d.as_ref().err().cloned())));
    let name = Memo::new(move |_| {
        detail.with(|d| match d {
            Some(Ok(Some(d))) => d.host.hostname.clone(),
            _ => String::new(),
        })
    });
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let question = text.get_untracked().trim().to_owned();
        let host = host.get_untracked();
        if busy.get_untracked() || (question.is_empty() && host.is_none()) {
            return;
        }
        busy.set(true);
        let (path, body) = match &host {
            Some(h) => (
                "/ai/diagnoses",
                json!({ "host_id": h, "alert_id": alert.get_untracked(), "question": question }),
            ),
            None => ("/ai/questions", json!({ "question": question })),
        };
        spawn_local(async move {
            match api::post::<AiQuestion, _>(path, &body).await {
                Ok(_) => {
                    text.set(String::new());
                    if host.is_some() && !stay {
                        on_general.run(());
                    }
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
            busy.set(false);
        });
    };
    let settings_link = move || {
        session
            .can("settings.read")
            .then(|| view! { <a class="button" href="/ai/settings">"AI settings"</a> })
    };
    view! {
        {move || match status.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(s)) if !s.enabled => view! {
                <EmptyState icon="sparkle" title="AI is turned off" text="Everything else works without it. An administrator can add a provider and turn it on.">
                    {settings_link()}
                </EmptyState>
            }.into_any(),
            Some(Ok(s)) if !s.ready => view! {
                <EmptyState icon="alert" title="No AI provider can be asked" text="None is set up, or all of them failed the last times. An administrator can see the reason.">
                    {settings_link()}
                </EmptyState>
            }.into_any(),
            Some(Ok(s)) => view! {
                <form class="card" on:submit=submit>
                    {move || match (host.get(), failed.get()) {
                        (None, _) => view! {
                            <label>"Your question"
                                <textarea required maxlength="2000" rows="3" prop:value=move || text.get()
                                    on:input=move |e| text.set(event_target_value(&e))></textarea></label>
                            <div class="toolbar">
                                {examples(&path.get_untracked()).iter().map(|x| view! {
                                    <button type="button" class="ghost small" on:click=move |_| text.set((*x).to_owned())>{*x}</button>
                                }).collect_view()}
                            </div>
                        }.into_any(),
                        (Some(_), Some(e)) => error_box(&e),
                        (Some(_), None) => {
                            view! {
                                <h2>{move || format!("Diagnose {}", name.get())}</h2>
                                <p class="muted">{if alert.get().is_some() {
                                    "The AI explains the alert that you came from, with the figures, services, package changes, patch jobs and alerts of this host."
                                } else {
                                    "The AI looks at the figures, services, package changes, patch jobs and alerts of this host."
                                }}</p>
                                <label>"What did you notice? (optional)"
                                    <textarea maxlength="2000" rows="2" placeholder="For example: the website has been slow since this morning" prop:value=move || text.get()
                                        on:input=move |e| text.set(event_target_value(&e))></textarea></label>
                                <p class="muted small">"The result comes in the language that you write in."</p>
                            }.into_any()
                        }
                    }}
                    <p class="muted small">{format!(
                        "The question and what is looked up for it, such as host names and addresses, are sent to {}. Passwords, tokens, email addresses and card numbers are removed first, as far as they can be recognised.",
                        s.destinations.join(" or "))}</p>
                    <div class="page-actions">
                        <button type="submit" disabled=move || busy.get() || (host.get().is_some() && failed.get().is_some())><Icon name="send" class="icon sm"/>{move || if host.get().is_some() { "Diagnose" } else { "Ask" }}</button>
                        {move || host.get().map(|_| view! { <button type="button" class="ghost" on:click=move |_| on_general.run(())>"Ask something else"</button> })}
                    </div>
                </form>
            }.into_any(),
        }}
        {move || match list.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(l)) if l.is_empty() => ().into_any(),
            Some(Ok(l)) => view! {
                <h2 class="section-title">"Your questions"</h2>
                {l.into_iter().take(limit).map(|q| question_card(q, can_run)).collect_view()}
            }.into_any(),
        }}
    }
}

// ---------------------------------------------------------------- settings

fn provider_state(p: &AiProvider) -> AnyView {
    if !p.enabled {
        return badge("badge", "Off");
    }
    match p.state.as_str() {
        "ok" => badge("badge ok", "Working"),
        "failing" => badge("badge warn", "Failed last time"),
        "paused" => badge("badge bad", "Paused after failures"),
        _ => badge("badge", "Not used yet"),
    }
}

#[component]
pub fn AiSettingsPage() -> impl IntoView {
    let toasts = use_toasts();
    let can_write = use_session().can("ai.write");
    let reload = RwSignal::new(0u32);
    every(30, move || reload.update(|n| *n += 1));
    let settings = LocalResource::new(move || {
        reload.track();
        async { api::get::<AiSettings>("/ai/settings").await }
    });
    let providers = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<AiProvider>>("/ai/providers").await }
    });
    let usage = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<AiUse>>("/ai/usage").await }
    });
    let tools = LocalResource::new(|| async { api::get::<Vec<AiTool>>("/ai/tools").await });
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<AiProvider>);
    let limits = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let target = RwSignal::new(None::<AiProvider>);
    let testing = RwSignal::new(None::<String>);
    let remove = move |()| {
        let Some(p) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("/ai/providers/{}", api::enc(&p.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", p.name)),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    let test = move |id: String| {
        if testing.get_untracked().is_some() {
            return;
        }
        testing.set(Some(id.clone()));
        spawn_local(async move {
            let path = format!("/ai/providers/{}/test", api::enc(&id));
            match api::send::<AiTest, ()>("POST", &path, None).await {
                Ok(t) if t.ok => toasts.ok(format!(
                    "The model answered in {:.1} seconds.",
                    t.duration_ms as f64 / 1000.0
                )),
                Ok(t) => {
                    let offers = match t.models.len() {
                        0 => String::new(),
                        _ => format!(
                            " It offers: {}.",
                            t.models
                                .iter()
                                .take(10)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    };
                    toasts.error(format!(
                        "Test failed: {}.{offers}",
                        t.error.unwrap_or_default().trim_end_matches('.')
                    ));
                }
                Err(e) => toasts.error(e.message),
            }
            testing.set(None);
            reload.update(|n| *n += 1);
        });
    };
    let used = move || {
        let u = usage.get().and_then(Result::ok)?;
        let tokens: i64 = u.iter().map(|u| u.input_tokens + u.output_tokens).sum();
        let cost: i64 = u.iter().map(|u| u.cost).sum();
        let unknown: i64 = u.iter().map(|u| u.without_price).sum();
        Some((tokens, cost, unknown))
    };
    view! {
        <PageHeader title="AI settings" subtitle="Optional. Monitoring, vulnerabilities and patching work the same without AI.">
            <Show when=move || can_write>
                <button type="button" class="ghost" on:click=move |_| limits.set(true)>"Turn on and limits"</button>
                <button type="button" on:click=move |_| { editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Add provider"</button>
            </Show>
        </PageHeader>
        {move || match settings.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(s)) => {
                let u = used();
                let near = |used: i64, limit: i64| if limit == 0 || used * 10 >= limit * 9 { "bad" } else { "" };
                let tokens = u.map(|u| u.0);
                let cost = u.map(|u| u.1);
                view! {
                    <div class="tiles">
                        <StatCard icon="sparkle" label="AI" value=Some(if s.enabled { "On" } else { "Off" }.to_owned())
                            tone=if s.enabled { "ok" } else { "" }
                            hint=s.updater_name.as_ref().map_or("Nobody turned it on yet".to_owned(), |n| format!("Last changed by {n}"))/>
                        <StatCard icon="layers" label="Tokens this month" value=tokens.map(thousands)
                            tone=tokens.map_or("", |t| near(t, s.monthly_tokens))
                            hint=format!("of {}", thousands(s.monthly_tokens))/>
                        <StatCard icon="chart" label="Costs this month" value=cost.map(dollars)
                            tone=cost.zip(s.monthly_cost).map_or("", |(c, l)| near(c, l))
                            hint=match (u.map_or(0, |u| u.2), s.monthly_cost) {
                                (n, _) if n > 0 => format!("without {} requests of unknown price", thousands(n)),
                                (_, Some(l)) => format!("of {}, from the prices you entered", dollars(l)),
                                _ => "from the prices you entered, no limit".into(),
                            }/>
                        <StatCard icon="clock" label="Requests per minute" value=Some(thousands(s.requests_per_minute)) hint="at most"/>
                    </div>
                }.into_any()
            }
        }}
        <h2 class="section-title">"Providers"</h2>
        <p class="muted small">"The first one that works is asked. When it fails, the next one takes over."</p>
        <DataTable label="Providers">
            <thead><tr><th scope="col">"Provider"</th><th scope="col">"State"</th>
                <th scope="col" class="hide-md">"Price per million tokens"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(providers.get(), 4, "No provider yet. Add one of a company, or a model on your own server.", move |p| {
                    let row = StoredValue::new(p.clone());
                    let id = StoredValue::new(p.id.clone());
                    view! {
                        <tr>
                            <td class="desc"><strong>{format!("{}. {}", p.position, p.name)}</strong>
                                <div class="muted small">{format!("{}, {}", kind_label(&p.settings.kind), p.settings.model)}</div>
                                {p.settings.url.clone().map(|u| view! { <div class="muted small">{u}</div> })}</td>
                            <td>{provider_state(&p)}
                                {p.last_error.clone().filter(|_| p.enabled).map(|e| view! { <div class="small">{capital(&e)}</div> })}
                                <div class="muted small">"Last answer "{ago(p.last_success_at.as_deref())}</div></td>
                            <td class="hide-md">{match p.input_price.zip(p.output_price) {
                                Some((i, o)) => format!("${} read, ${} written", from_micros(Some(i)), from_micros(Some(o))),
                                None => "Not entered".into(),
                            }}</td>
                            <td class="right">{can_write.then(|| view! {
                                <button type="button" class="ghost small" disabled=move || testing.get().is_some() on:click=move |_| test(id.get_value())>
                                    {move || if testing.get() == Some(id.get_value()) { "Testing" } else { "Test" }}</button>" "
                                <button type="button" class="ghost small" on:click=move |_| { editing.set(Some(row.get_value())); form.set(true); }>"Edit"</button>" "
                                <button type="button" class="ghost small" on:click=move |_| { target.set(Some(row.get_value())); deleting.set(true); }>"Delete"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <h2 class="section-title">"Use this month"</h2>
        <DataTable label="Use this month">
            <thead><tr><th scope="col">"Model"</th><th scope="col">"Requests"</th><th scope="col">"Tokens"</th>
                <th scope="col" class="hide-sm">"Costs"</th></tr></thead>
            <tbody>
                {move || table_rows(usage.get(), 4, "Nothing was sent this month.", |u| view! {
                    <tr>
                        <td class="desc">{u.model.clone()}<div class="muted small">{u.provider_name.clone()}</div></td>
                        <td>{thousands(u.requests)}{(u.failed > 0).then(|| view! { <div class="muted small">{format!("{} failed", thousands(u.failed))}</div> })}</td>
                        <td>{thousands(u.input_tokens + u.output_tokens)}
                            <div class="muted small">{format!("{} read, {} written", thousands(u.input_tokens), thousands(u.output_tokens))}</div></td>
                        <td class="hide-sm">{if u.without_price == u.requests { "Price not entered".into() } else { dollars(u.cost) }}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
        <h2 class="section-title">"What the AI can do"</h2>
        <p class="muted small">"This list is part of the program. There is no tool that changes something, and each needs the permission of the person who asks."</p>
        <DataTable label="What the AI can do">
            <thead><tr><th scope="col">"Tool"</th><th scope="col">"Permission"</th><th scope="col" class="hide-sm">"Effect"</th></tr></thead>
            <tbody>
                {move || table_rows(tools.get(), 3, "No tools.", |t| view! {
                    <tr>
                        <td class="desc"><strong>{capital(&t.name.replace('_', " "))}</strong><div class="muted small">{t.description.clone()}</div></td>
                        <td><code>{t.permission.clone()}</code></td>
                        <td class="hide-sm">{if t.risk == "read" { "Only reads".to_owned() } else { capital(&t.risk) }}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this provider?" confirm="Delete provider" danger=true on_confirm=remove>
            <p>{move || target.get().map(|p| p.name)}" and its key are removed. What it used this month still counts."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit provider".to_owned() } else { "Add provider".to_owned() })>
            {move || form.get().then(|| view! {
                <ProviderForm provider=editing.get_untracked() next=providers.get_untracked().and_then(Result::ok).map_or(0, |p| p.len()) + 1 on_saved=move |p: AiProvider| {
                    form.set(false);
                    toasts.ok(format!("Saved {}. Test shows whether it works.", p.name));
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
        <DetailPanel open=limits title=Signal::derive(|| "Turn on and limits".to_owned())>
            {move || limits.get().then(|| settings.get_untracked().and_then(Result::ok)).flatten().map(|s| view! {
                <LimitsForm settings=s on_saved=move |s: AiSettings| {
                    limits.set(false);
                    toasts.ok(if s.enabled { "Saved. AI is on." } else { "Saved. AI is off." });
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
    }
}

#[component]
fn LimitsForm(settings: AiSettings, #[prop(into)] on_saved: Callback<AiSettings>) -> impl IntoView {
    let enabled = RwSignal::new(settings.enabled);
    let tokens = RwSignal::new(settings.monthly_tokens.to_string());
    let cost = RwSignal::new(from_micros(settings.monthly_cost));
    let share = RwSignal::new(settings.share_output);
    let rate = RwSignal::new(settings.requests_per_minute.to_string());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let number = |s: RwSignal<String>| s.get_untracked().trim().parse::<i64>().ok();
        let cost = match to_micros(&cost.get_untracked()) {
            Ok(c) => c,
            Err(e) => return err.set(Some(e)),
        };
        let body = json!({
            "enabled": enabled.get_untracked(), "monthly_tokens": number(tokens),
            "monthly_cost": cost, "requests_per_minute": number(rate),
            "share_output": share.get_untracked(),
        });
        busy.set(true);
        spawn_local(async move {
            let r = api::send::<AiSettings, _>("PUT", "/ai/settings", Some(&body)).await;
            busy.set(false);
            match r {
                Ok(s) => on_saved.run(s),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"AI is on"</label>
            <p class="muted small">"When it is on, questions and what is looked up for them are sent to the providers: host names, addresses, versions, alerts and measurements. Passwords, tokens, email addresses and card numbers are removed first, as far as they can be recognised."</p>
            <label class="check"><input type="checkbox" prop:checked=move || share.get()
                on:change=move |e| share.set(event_target_checked(&e))/>"The AI may read what runbooks printed"</label>
            <p class="muted small">"This sends lines of service logs, names of processes and directories to the providers. Without it the AI only sees whether a step worked."</p>
            <label>"Tokens per month"<input type="number" min="0" max="1000000000000" required prop:value=move || tokens.get()
                on:input=move |e| tokens.set(event_target_value(&e))/></label>
            <label>"Costs per month in US dollars (empty for no limit)"<input inputmode="decimal" prop:value=move || cost.get()
                on:input=move |e| cost.set(event_target_value(&e))/></label>
            <p class="muted small">"Costs are calculated from the prices you enter with each provider. With a limit, providers without a price are not asked. The bill of the provider is what counts."</p>
            <label>"Requests per minute"<input type="number" min="1" max="1000" required prop:value=move || rate.get()
                on:input=move |e| rate.set(event_target_value(&e))/></label>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}

#[component]
fn ProviderForm(
    provider: Option<AiProvider>,
    /// Place of a new one: after all others.
    next: usize,
    #[prop(into)] on_saved: Callback<AiProvider>,
) -> impl IntoView {
    let id = StoredValue::new(provider.as_ref().map(|p| p.id.clone()));
    let stored = provider
        .as_ref()
        .filter(|p| p.has_secret)
        .map(|p| p.secret_hint.clone().unwrap_or_default());
    let has_key = stored.is_some();
    let p = provider.as_ref();
    let s = p.map(|p| &p.settings);
    let text = |v: Option<String>, default: &str| RwSignal::new(v.unwrap_or(default.to_owned()));
    let kind = text(s.map(|s| s.kind.clone()), "anthropic");
    let name = text(p.map(|p| p.name.clone()), "");
    let model = text(s.map(|s| s.model.clone()), "");
    let url = text(s.and_then(|s| s.url.clone()), "");
    let ca = text(s.and_then(|s| s.ca_pem.clone()), "");
    let output = text(s.map(|s| s.max_output_tokens.to_string()), "16000");
    let timeout = text(s.map(|s| s.timeout_secs.to_string()), "180");
    let position = text(
        p.map(|p| p.position.to_string()),
        &next.min(100).to_string(),
    );
    let input_price = text(p.map(|p| from_micros(p.input_price)), "");
    let output_price = text(p.map(|p| from_micros(p.output_price)), "");
    let enabled = RwSignal::new(p.is_none_or(|p| p.enabled));
    let secret = RwSignal::new(String::new());
    let clear = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let company = move || matches!(kind.get().as_str(), "anthropic" | "openai" | "gemini");
    // Only a server of one's own has a certificate that nobody else knows.
    let own_address = move || !company() || !url.get().trim().is_empty();
    let example = move || match kind.get().as_str() {
        "anthropic" => "claude-opus-5-6",
        "ollama" => "The name that ollama list shows",
        _ => "The name as the provider writes it",
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let optional = |s: RwSignal<String>| {
            let v = s.get_untracked();
            let v = v.trim();
            if v.is_empty() { Value::Null } else { json!(v) }
        };
        let number = |s: RwSignal<String>| s.get_untracked().trim().parse::<i64>().ok();
        let prices = to_micros(&input_price.get_untracked())
            .and_then(|i| Ok((i, to_micros(&output_price.get_untracked())?)));
        let (input_price, output_price) = match prices {
            Ok(p) => p,
            Err(e) => return err.set(Some(e)),
        };
        let mut body = json!({
            "name": name.get_untracked().trim(), "enabled": enabled.get_untracked(), "position": number(position),
            "input_price": input_price, "output_price": output_price, "clear_secret": clear.get_untracked(),
            "settings": {
                "kind": kind.get_untracked(), "model": model.get_untracked().trim(), "url": optional(url),
                "ca_pem": if own_address() { optional(ca) } else { Value::Null }, "max_output_tokens": number(output), "timeout_secs": number(timeout),
            },
        });
        if !clear.get_untracked() {
            body["secret"] = optional(secret);
        }
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("/ai/providers/{}", api::enc(&id));
                    api::send::<AiProvider, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<AiProvider, _>("/ai/providers", &body).await,
            };
            busy.set(false);
            match r {
                Ok(p) => on_saved.run(p),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let key_label = match &stored {
        Some(h) => format!("API key (stored: {h}; leave empty to keep)"),
        None => "API key".to_owned(),
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"Provider"
                <select prop:value=move || kind.get() on:change=move |e| kind.set(event_target_value(&e))>
                    {KINDS.iter().map(|(k, l)| view! { <option value=*k selected=move || kind.get() == *k>{*l}</option> }).collect_view()}
                </select></label>
            <label>"Name"<input required maxlength="100" placeholder="Main model" prop:value=move || name.get()
                on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"Model"<input required maxlength="200" placeholder=example prop:value=move || model.get()
                on:input=move |e| model.set(event_target_value(&e))/></label>
            <label>{move || if company() { "Address (empty for the usual one)" } else { "Address of the server" }}
                <input type="url" maxlength="500" required=move || !company() placeholder="https://llm.example.com"
                    prop:value=move || url.get() on:input=move |e| url.set(event_target_value(&e))/></label>
            <Show when=move || !company()>
                <p class="muted small">"The model must be able to call tools. Without TLS only a server on this machine can be used."</p>
            </Show>
            <Show when=own_address>
                <label>"CA certificate, PEM (optional)"<textarea rows="3" prop:value=move || ca.get()
                    on:input=move |e| ca.set(event_target_value(&e))></textarea></label>
            </Show>
            <label>{key_label}
                <input type="password" autocomplete="new-password" required=move || company() && !has_key disabled=move || clear.get()
                    prop:value=move || secret.get() on:input=move |e| secret.set(event_target_value(&e))/></label>
            {has_key.then(|| view! {
                <Show when=move || !company()>
                    <label class="check"><input type="checkbox" prop:checked=move || clear.get()
                        on:change=move |e| clear.set(event_target_checked(&e))/>"Remove the stored key"</label>
                </Show>
            })}
            <label>"Order (the lowest is asked first)"<input type="number" min="1" max="100" required prop:value=move || position.get()
                on:input=move |e| position.set(event_target_value(&e))/></label>
            <label>"US dollars per million tokens read (optional)"<input inputmode="decimal" prop:value=move || input_price.get()
                on:input=move |e| input_price.set(event_target_value(&e))/></label>
            <label>"US dollars per million tokens written (optional)"<input inputmode="decimal" prop:value=move || output_price.get()
                on:input=move |e| output_price.set(event_target_value(&e))/></label>
            <label>"Most tokens per answer"<input type="number" min="256" max="128000" required prop:value=move || output.get()
                on:input=move |e| output.set(event_target_value(&e))/></label>
            <label>"Time limit for an answer, in seconds"<input type="number" min="10" max="300" required prop:value=move || timeout.get()
                on:input=move |e| timeout.set(event_target_value(&e))/></label>
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"In use"</label>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
