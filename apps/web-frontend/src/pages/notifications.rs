//! Notifications: the alert feed, channels (Telegram, email), alert rules
//! and delivery history. The server enforces every permission; the UI only
//! hides actions the user cannot take. Channel credentials are write-only:
//! the server never sends them back, only a masked hint.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::use_query_map;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, FilterCheck, FilterDropdown, Icon, Pager, SearchInput,
    StatCard, ago, alert_href, badge, capital, humanize, kev_badge, options, severity_badge,
    stat_skeletons, table_rows, thousands, use_shell, use_toasts,
};
use crate::live::{self, every, use_live};
use crate::pages::fix::FixSteps;
use crate::pages::short_time;
use crate::types::{
    AlertEvent, AlertHealth, AlertKind, AlertRule, CHANNEL_KINDS, Channel, Delivery, HostGroup,
    Page, RuleCheck, TestResult, Trace,
};

const PAGE: i64 = 25;
const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

#[component]
pub(crate) fn SubNav(
    subtitle: &'static str,
    /// Counts up when a channel or rule changed, to look at the warnings again.
    #[prop(default = RwSignal::new(0))]
    changed: RwSignal<u32>,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    let session = use_session();
    view! {
        <div class="page-head">
            <div><h1>"Notifications"</h1><p>{subtitle}</p></div>
            {children.map(|c| view! { <div class="page-actions">{c()}</div> })}
        </div>
        <nav class="tabs" aria-label="Notifications">
            <A href="/notifications" exact=true attr:class="tab">"Alerts"</A>
            <A href="/notifications/channels" attr:class="tab">"Channels"</A>
            <A href="/notifications/rules" attr:class="tab">"Alert rules"</A>
            <Show when=move || session.can("notifications.read")>
                <A href="/notifications/limits" attr:class="tab">"Alert limits"</A>
                <A href="/notifications/dependencies" attr:class="tab">"Dependencies"</A>
            </Show>
            <Show when=move || session.can("notifications.read")>
                <A href="/notifications/deliveries" attr:class="tab">"Delivery history"</A>
            </Show>
        </nav>
        <AlertingProblems everything=true changed=changed/>
    }
}

/// Says so when alerts cannot reach anybody. `everything` adds what is worth
/// knowing but not urgent.
#[component]
pub(crate) fn AlertingProblems(
    #[prop(optional)] everything: bool,
    #[prop(default = RwSignal::new(0))] changed: RwSignal<u32>,
) -> impl IntoView {
    let session = use_session();
    let tick = RwSignal::new(0u32);
    every(60, move || tick.update(|n| *n += 1));
    let health = LocalResource::new(move || {
        tick.track();
        changed.track();
        let allowed = session.can("notifications.read");
        async move {
            if allowed {
                api::get::<AlertHealth>("/notifications/health").await.ok()
            } else {
                None
            }
        }
    });
    let health = Memo::new(move |_| health.get().flatten());
    move || {
        let h = health.get()?;
        let lines = h
            .problems
            .iter()
            .filter(|p| everything || !matches!(p.as_str(), "unmatched" | "delivery_off"))
            .filter_map(|p| problem_line(p, &h))
            .map(|(text, href, link)| {
                view! { <p>{text}" "{(!href.is_empty()).then(|| view! { <a href=href>{link}</a> })}</p> }
            })
            .collect_view();
        (!lines.is_empty()).then(|| view! { <div class="notice warn" role="status">{lines}</div> })
    }
}

/// What is wrong, and the page where it is put right.
fn problem_line(problem: &str, h: &AlertHealth) -> Option<(String, &'static str, &'static str)> {
    let count = |n: i64, one: &str, many: &str| {
        if n == 1 {
            one.to_owned()
        } else {
            format!("{} {many}", thousands(n))
        }
    };
    Some(match problem {
        "delivery_off" => (
            "Messages are turned off in the configuration of the server (notifications.enabled). Alerts are recorded only.".to_owned(),
            "",
            "",
        ),
        "no_channel" => (
            "Nobody is told about alerts: there is no enabled channel.".to_owned(),
            "/notifications/channels",
            "Add a channel",
        ),
        "no_rule" => (
            "Nobody is told about alerts: no alert rule sends to an enabled channel. A test message arrives without a rule, an alert does not. Edit the channel and turn on \u{201c}Send every alert to this channel\u{201d}.".to_owned(),
            "/notifications/channels",
            "Open channels",
        ),
        "worker_stuck" => (
            "Alerts are late: the worker has not finished a pass for some minutes. Check the service invoker-worker on the server.".to_owned(),
            "",
            "",
        ),
        "late" => (
            format!(
                "{} due for more than 15 minutes.",
                count(h.overdue, "One message is", "messages are")
            ),
            "/notifications/deliveries",
            "Open the delivery history",
        ),
        "channel_failing" => (
            format!("Messages are not delivered to: {}.", h.failing_channels.join(", ")),
            "/notifications/channels",
            "Open channels",
        ),
        "unmatched" => (
            format!(
                "{} sent to nobody, because no alert rule matches.",
                count(
                    h.unmatched,
                    "One open alert of high or critical severity was",
                    "open alerts of high or critical severity were"
                )
            ),
            "/notifications/rules",
            "Open alert rules",
        ),
        _ => return None,
    })
}

/// How far the messages of an alert, or one message, got.
fn stage_badge(stage: &str) -> AnyView {
    let (class, label) = match stage {
        "generated" => ("badge info", "Recorded"),
        "unmatched" => ("badge warn", "Sent to nobody"),
        "queued" => ("badge info", "Queued"),
        "processing" => ("badge info", "Being sent"),
        "retrying" => ("badge warn", "Retrying"),
        "held" => ("badge info", "Held back"),
        "suppressed" => ("badge", "Suppressed"),
        "delivered" => ("badge ok", "Delivered"),
        "dead_letter" => ("badge bad", "Not delivered"),
        other => return badge("badge", capital(&humanize(other))),
    };
    badge(class, label)
}

/// Why a rule does not send an alert, in words.
fn rule_result(r: &RuleCheck) -> String {
    let why: Vec<String> = r
        .unmet
        .iter()
        .map(|u| match u.as_str() {
            "kind" => "does not include this kind of alert".to_owned(),
            "severity" => format!("sends {} and above", r.min_severity),
            "criticality" => "is for hosts of another criticality".to_owned(),
            "host" => "is for other hosts".to_owned(),
            "group" => "is for other host groups".to_owned(),
            "environment" => "is for other environments".to_owned(),
            "kev" => "sends only vulnerabilities that are known to be exploited".to_owned(),
            other => humanize(other),
        })
        .collect();
    if !r.enabled {
        "is disabled".to_owned()
    } else if !why.is_empty() {
        why.join(", ")
    } else if r.muted {
        "matches, but is muted".to_owned()
    } else if r.channels.is_empty() {
        "matches, but none of its channels is enabled".to_owned()
    } else {
        format!("matches, sends to {}", r.channels.join(", "))
    }
}

/// The way of an alert from the event to each channel, and where it stopped.
#[component]
fn TraceView(id: i64) -> impl IntoView {
    let tick = RwSignal::new(0u32);
    every(10, move || tick.update(|n| *n += 1));
    let loaded = LocalResource::new(move || {
        tick.track();
        async move { api::get::<Trace>(&format!("/alerts/{id}/trace")).await }
    });
    let trace = Memo::new(move |_| loaded.get());
    view! {
        <h3 class="section-title">"Way to the channels"</h3>
        {move || match trace.get() {
            None => view! { <p class="muted small">"Loading"</p> }.into_any(),
            Some(Err(e)) => view! { <p class="error small">{e.message}</p> }.into_any(),
            Some(Ok(t)) => trace_steps(&t),
        }}
    }
}

fn step(class: &'static str, title: &str, text: impl IntoView + 'static) -> AnyView {
    view! { <li class=class><strong>{title.to_owned()}</strong><div class="muted small">{text}</div></li> }
        .into_any()
}

fn trace_steps(t: &Trace) -> AnyView {
    let mut steps = vec![
        step("done", "Event generated", ago(Some(&t.generated_at))),
        step(
            "done",
            "Stored in the queue",
            "In the same transaction as the event",
        ),
    ];
    let rules = |matched: bool| {
        t.rules
            .iter()
            .filter(|r| (r.enabled && r.unmet.is_empty()) == matched)
            .map(|r| view! { <div>{r.name.clone()}" "{rule_result(r)}</div> })
            .collect_view()
    };
    let told = !t.deliveries.is_empty();
    steps.push(match (&t.routed_at, told) {
        (None, _) => step(
            "now",
            "Waits for the worker",
            "Compared with the alert rules within seconds",
        ),
        (_, true) if t.recovery => step(
            "done",
            "Recovery",
            "Goes to the channels that got the problem",
        ),
        (_, false) if t.recovery => step(
            "",
            "Recovery",
            "Nobody was told of the problem, or the rule sends no recoveries",
        ),
        (_, true) => step("done", "Rule matched", rules(true)),
        (_, false) if t.rules.is_empty() => step(
            "stopped",
            "Stopped: no alert rule",
            "Alerts are recorded but sent to nobody. Turn on sending every alert at a channel, or add a rule.",
        ),
        (_, false) => step(
            "stopped",
            "Stopped: no rule sent it",
            view! { {rules(true)}{rules(false)} },
        ),
    });
    let messages = t.deliveries.iter().map(delivery_steps).collect_view();
    view! {
        <ol class="timeline">{steps}</ol>
        {messages}
    }
    .into_any()
}

/// One message: queued, taken by the worker, asked, answered.
fn delivery_steps(d: &Delivery) -> impl IntoView + use<> {
    let mut steps = vec![step("done", "Message created", ago(Some(&d.created_at)))];
    match d.status.as_str() {
        "held" => steps.push(step(
            "now",
            "Held back",
            "Waits for the end of maintenance, or for what the host is reached through",
        )),
        "suppressed" => steps.push(step(
            "stopped",
            "Suppressed",
            d.last_error.clone().unwrap_or_else(|| {
                "The rule was muted, or the problem was over before the message went out".to_owned()
            }),
        )),
        _ if d.attempts == 0 && d.claimed_at.is_none() => {
            steps.push(step(
                "now",
                "Waits for the worker",
                format!("Due {} UTC", short_time(&d.next_attempt_at)),
            ));
        }
        _ => {
            steps.push(step(
                "done",
                "Taken by the worker",
                ago(d.claimed_at.as_deref()),
            ));
            match d.status.as_str() {
                "sent" => {
                    steps.push(step("done", "Accepted by the service", d.response.clone().unwrap_or_else(|| "No answer was recorded".to_owned())));
                    steps.push(step("done", "Delivery completed", view! {
                        {ago(d.sent_at.as_deref())}
                        {(d.channel_kind == "email").then_some(". The mail server took the message. Whether it reached the mailbox is not known here; check the spam folder if it is missing.")}
                    }));
                }
                "sending" => steps.push(step("now", "Asking the service", "No answer yet")),
                "pending" => steps.push(step("now", "Queued again", format!("Due {} UTC", short_time(&d.next_attempt_at)))),
                _ => steps.push(step(if d.status == "dead" { "stopped" } else { "now" }, if d.status == "dead" { "Stopped: the service refused it" } else { "The service did not take it" }, view! {
                    <span class="error">{d.last_error.clone().unwrap_or_default()}</span>
                    {(d.status == "failed").then(|| format!(" Next try {} UTC", short_time(&d.next_attempt_at)))}
                })),
            }
        }
    }
    let attempts = (d.attempts > 1).then(|| format!(", {} attempts", d.attempts));
    view! {
        <p><strong>{d.channel_name.clone()}</strong>" "{stage_badge(&d.stage)}<span class="muted small">{attempts}</span></p>
        <ol class="timeline">{steps}</ol>
    }
}

/// An alert kind such as `host.end_of_life` in words.
fn kind_label(kind: &str) -> String {
    capital(&humanize(kind).replace('.', ": "))
        .replace("kev", "KEV")
        .replace("epss", "EPSS")
        .replace("sla", "SLA")
}

fn alert_state(a: &AlertEvent) -> AnyView {
    if a.recovery_of.is_some() {
        badge("badge ok", "Recovery")
    } else {
        match a.state.as_str() {
            "open" if a.behind.is_some() => badge("badge info", "Open, message waits"),
            "open" if a.held => badge("badge info", "Open, in maintenance"),
            "open" => badge("badge warn", "Open"),
            "acknowledged" => badge("badge info", "Acknowledged"),
            "resolved" => badge("badge ok", "Resolved"),
            other => badge("badge", capital(&humanize(other))),
        }
    }
}

// ------------------------------------------------------------------ alerts

#[component]
pub fn AlertsPage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let toasts = use_toasts();
    let query = use_query_map();
    let state = RwSignal::new("open".to_owned());
    let min = RwSignal::new(String::new());
    let category = RwSignal::new(String::new());
    let search = RwSignal::new(String::new());
    let unread = RwSignal::new(false);
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let panel = RwSignal::new(false);
    let chosen = RwSignal::new(None::<AlertEvent>);
    Effect::new(move || {
        query.with(|q| {
            let get = |k: &str| q.get(k).unwrap_or_default();
            unread.set(get("unread") == "1");
            category.set(get("category"));
            min.set(get("severity"));
            state.set(match get("state").as_str() {
                "all" => String::new(),
                "" if unread.get_untracked() => String::new(),
                "" => "open".into(),
                s => s.to_owned(),
            });
            offset.set(0);
        });
    });
    let loaded = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/alerts?limit={PAGE}&offset={}", offset.get());
        for (k, v) in [
            ("state", state.get()),
            ("min_severity", min.get()),
            ("category", category.get()),
            ("search", search.get()),
        ] {
            if !v.trim().is_empty() {
                url.push_str(&format!("&{k}={}", api::enc(v.trim())));
            }
        }
        if unread.get() {
            url.push_str("&unread=true");
        }
        async move { api::get::<Page<AlertEvent>>(&url).await }
    });
    // Redraw only when the list changed.
    let alerts = Memo::new(move |_| loaded.get());
    let refresh = move || {
        reload.update(|n| *n += 1);
        shell.refresh_alerts();
    };
    let live = use_live();
    live.on(&[live::ALERTS], 2, move || reload.update(|n| *n += 1));
    live.fallback(30, move || reload.update(|n| *n += 1));
    let can_ack = move || session.can("vulnerabilities.triage") || session.can("patches.execute");
    let ack = move |id: i64| {
        spawn_local(async move {
            match api::send::<(), ()>("POST", &format!("/alerts/{id}/acknowledge"), None).await {
                Ok(()) => {
                    toasts.ok("Acknowledged. Escalation stops.");
                    panel.set(false);
                    refresh();
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let mark_read = move |id: i64| {
        spawn_local(async move {
            match api::send::<(), ()>("POST", &format!("/alerts/{id}/read"), None).await {
                Ok(()) => refresh(),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let show = move |a: AlertEvent| {
        if !a.read {
            mark_read(a.id);
        }
        chosen.set(Some(a));
        panel.set(true);
    };
    // A link to one alert opens it.
    let wanted = Memo::new(move |_| query.with(|q| q.get("alert")?.parse::<i64>().ok()));
    Effect::new(move || {
        let Some(id) = wanted.get() else { return };
        spawn_local(async move {
            match api::get::<Page<AlertEvent>>(&format!("/alerts?id={id}")).await {
                Ok(p) => match p.items.into_iter().next() {
                    Some(a) => show(a),
                    None => toasts.error("This alert does not exist any more."),
                },
                Err(e) => toasts.error(e.message),
            }
        });
    });
    let read_all = move |_| {
        spawn_local(async move {
            // The newest alert of all, not of the filtered page.
            let newest = api::get::<Page<AlertEvent>>("/alerts?limit=1").await;
            let id = match newest {
                Ok(p) => p.items.first().map(|a| a.id),
                Err(e) => return toasts.error(e.message),
            };
            let Some(id) = id else { return };
            match api::post::<(), _>("/alerts/read-all", &json!({"through_id": id})).await {
                Ok(()) => {
                    toasts.ok("All alerts marked as read.");
                    refresh();
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let none_unread = move || shell.alerts.get().is_none_or(|a| a.unread == 0);
    let total = Signal::derive(move || alerts.get().and_then(Result::ok).map_or(0, |p| p.total));

    view! {
        <SubNav subtitle="Every alert the platform raised, whether or not a rule sent it. A problem stays open until it is resolved.">
            <button type="button" class="ghost" disabled=none_unread on:click=read_all><Icon name="check" class="icon sm"/>"Mark all as read"</button>
        </SubNav>
        {move || match shell.alerts.get() {
            None => stat_skeletons(6),
            Some(a) => {
                let card = |icon, label: &str, n: i64, tone: &'static str, hint: &str, q: &str| view! {
                    <StatCard icon=icon label=label value=Some(thousands(n)) tone={if n > 0 { tone } else { "" }}
                        hint=hint href=format!("/notifications?{q}")/>
                };
                view! {
                    <div class="tiles">
                        {card("bell", "Unread", a.unread, "accent", "For you", "unread=1")}
                        {card("alert", "Open", a.open, "warn", "All severities", "")}
                        {card("shield-alert", "Critical", a.critical, "bad", "Open", "severity=critical")}
                        {card("bug", "Vulnerability alerts", a.vulnerability, "high", "Open", "category=vulnerability")}
                        {card("wrench", "Patch alerts", a.patch, "info", "Open", "category=patch")}
                        {card("server", "Host and agent alerts", a.host, "info", "Open", "category=host")}
                    </div>
                }.into_any()
            }
        }}
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search alerts"/>
            <FilterDropdown label="Category" value=category offset=offset options=options(&[
                ("", "All categories"), ("monitoring", "Monitoring"), ("vulnerability", "Vulnerabilities"), ("patch", "Patch jobs"), ("host", "Hosts and agents")])/>
            <FilterDropdown label="Lowest severity" value=min offset=offset options=options(&[
                ("", "Any severity"), ("critical", "Critical"), ("high", "High and above"), ("medium", "Medium and above"), ("low", "Low and above")])/>
            <FilterDropdown label="State" value=state offset=offset options=options(&[
                ("open", "Open"), ("unresolved", "Open and acknowledged"), ("acknowledged", "Acknowledged"), ("resolved", "Resolved and one-off"), ("", "Any state")])/>
            <FilterCheck label="Unread only" value=unread offset=offset/>
        </div>
        <DataTable label="Alerts" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Severity"</th><th scope="col">"Alert"</th><th scope="col" class="hide-md">"Category"</th>
                <th scope="col">"State"</th><th scope="col">"Raised"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(alerts.get().map(|r| r.map(|p| p.items)), 6, "No alerts match.", move |a| {
                    let open = a.state == "open" && a.recovery_of.is_none();
                    let (id, read) = (a.id, a.read);
                    let sv = StoredValue::new(a.clone());
                    view! {
                        <tr class=if read { "" } else { "unread" }>
                            <td class="nowrap"><span class=if read { "unread-dot read" } else { "unread-dot" }>{(!read).then(|| view! { <span class="sr-only">"Unread"</span> })}</span>
                                {severity_badge(Some(&a.severity))}{a.kev.then(|| view! { " "{kev_badge()} })}</td>
                            <td><button type="button" class="link title" on:click=move |_| show(sv.get_value())>{a.title.clone()}</button>
                                <div class="muted small clip2">{a.summary.clone()}</div></td>
                            <td class="hide-md">{kind_label(&a.kind)}</td>
                            <td>{alert_state(&a)}
                                {(a.recovery_of.is_none() && ["unmatched", "retrying", "dead_letter"].contains(&a.delivery_stage.as_str()))
                                    .then(|| view! { " "{stage_badge(&a.delivery_stage)} })}</td>
                            <td class="nowrap">{ago(Some(&a.created_at))}</td>
                            <td class="right nowrap">
                                {(open && can_ack()).then(|| view! { <button type="button" class="ghost small" on:click=move |_| ack(id)>"Acknowledge"</button> })}
                            </td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=panel title=Signal::derive(move || chosen.with(|c| c.as_ref().map(|a| a.title.clone()).unwrap_or_default()))>
            {move || chosen.get().map(|a| {
                let id = a.id;
                let open = a.state == "open" && a.recovery_of.is_none();
                let href = alert_href(&a);
                let about = match (&a.patch_job_id, &a.hostname, &a.cve_id) {
                    (Some(_), _, _) => Some("Open patch job".to_owned()),
                    (_, Some(h), _) => Some(format!("Open {h}")),
                    (_, _, Some(c)) => Some(format!("Open {c}")),
                    _ if !href.starts_with("/notifications") => Some("Show the cause".to_owned()),
                    _ => None,
                };
                view! {
                    <p>{severity_badge(Some(&a.severity))}" "{alert_state(&a)}{a.kev.then(|| view! { " "{kev_badge()} })}</p>
                    <p>{a.summary.clone()}</p>
                    <dl>
                        <dt>"Category"</dt><dd>{kind_label(&a.kind)}</dd>
                        <dt>"Raised"</dt><dd>{ago(Some(&a.created_at))}{(a.occurrences > 1).then(|| format!(", seen {} times", a.occurrences))}</dd>
                        {a.hostname.clone().map(|h| view! { <dt>"Host"</dt><dd>{h}</dd> })}
                        {a.cve_id.clone().map(|c| view! { <dt>"CVE"</dt><dd><a href=format!("/cves/{c}")>{c.clone()}</a></dd> })}
                        {a.acknowledged_at.clone().map(|t| view! { <dt>"Acknowledged"</dt><dd>{ago(Some(&t))}{a.acknowledged_by_name.clone().map(|n| format!(" by {n}"))}</dd> })}
                        {a.escalated_at.clone().map(|t| view! { <dt>"Escalated"</dt><dd>{ago(Some(&t))}</dd> })}
                        {(!a.tickets.is_empty()).then(|| view! { <dt>"Tickets"</dt><dd>{a.tickets.iter().map(|t| view! { {ticket_link(&t.label, t.url.as_deref())}" " }).collect_view()}</dd> })}
                        {a.behind.clone().map(|b| view! { <dt>"Reached through"</dt>
                            <dd>{b}". It is down, came back a moment ago or was not checked yet, so messages wait."</dd> })}
                        <dt>"Messages"</dt><dd>{format!("{} sent", a.deliveries_sent)}
                            {(a.deliveries_failed > 0).then(|| view! { " "{badge("badge bad", format!("{} failed", a.deliveries_failed))} })}</dd>
                    </dl>
                    {session.can("notifications.read").then(|| view! { <TraceView id=id/> })}
                    {(a.state != "resolved" && a.recovery_of.is_none()).then(|| view! { <FixSteps id=id host=a.agent_id.clone()/> })}
                    <div class="page-actions section-title">
                        {(open && can_ack()).then(|| view! { <button type="button" on:click=move |_| ack(id)>"Acknowledge"</button> })}
                        {about.map(|t| view! { <a class="button" href=href>{t}</a> })}
                        {a.agent_id.clone().filter(|_| session.can("ai.use")).map(|h| view! {
                            <a class="button" href=format!("/ai?host={h}&alert={id}")><Icon name="sparkle" class="icon sm"/>"Diagnose"</a>
                        })}
                    </div>
                }
            })}
        </DetailPanel>
    }
}

// ------------------------------------------------------------------ channels

const TICKET_HINT: &str = "Alert rules decide what becomes a ticket. Later news about the same problem or patch job is added as a comment. Tickets are never closed automatically.";

/// A link to another system, only when it is a web address.
fn ticket_link(label: &str, url: Option<&str>) -> AnyView {
    let label = label.to_owned();
    match url.filter(|u| u.starts_with("https://") || u.starts_with("http://")) {
        Some(u) => {
            view! { <a href=u.to_owned() target="_blank" rel="noopener noreferrer">{label}</a> }
                .into_any()
        }
        None => view! { <span>{label}</span> }.into_any(),
    }
}

/// Channels that open a ticket for each problem.
fn opens_tickets(kind: &str) -> bool {
    matches!(kind, "jira" | "servicenow")
}

#[component]
pub fn ChannelsPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let err = RwSignal::new(None::<String>);
    let form = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
    let reload = RwSignal::new(0u32);
    let channels = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Channel>>("/notification-channels").await }
    });
    // Form (create, or edit when `editing` is set).
    let editing = RwSignal::new(None::<Channel>);
    let kind = RwSignal::new("telegram".to_owned());
    let name = RwSignal::new(String::new());
    let enabled = RwSignal::new(true);
    let all_alerts = RwSignal::new(true);
    let secret = RwSignal::new(String::new());
    let chat = RwSignal::new(String::new());
    let thread = RwSignal::new(String::new());
    let host = RwSignal::new(String::new());
    let port = RwSignal::new("587".to_owned());
    let tls = RwSignal::new("starttls".to_owned());
    let user = RwSignal::new(String::new());
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());
    let server = RwSignal::new("https://ntfy.sh".to_owned());
    let topic = RwSignal::new(String::new());
    let url = RwSignal::new(String::new());
    let auth = RwSignal::new("signature".to_owned());
    let project = RwSignal::new(String::new());
    let issue_type = RwSignal::new("Task".to_owned());
    let table = RwSignal::new("incident".to_owned());
    let group = RwSignal::new(String::new());

    let reset = move || {
        editing.set(None);
        name.set(String::new());
        enabled.set(true);
        all_alerts.set(!opens_tickets(&kind.get_untracked()));
        secret.set(String::new());
        chat.set(String::new());
        thread.set(String::new());
        host.set(String::new());
        port.set("587".into());
        tls.set("starttls".into());
        user.set(String::new());
        from.set(String::new());
        to.set(String::new());
        server.set("https://ntfy.sh".into());
        topic.set(String::new());
        url.set(String::new());
        auth.set("signature".into());
        project.set(String::new());
        issue_type.set("Task".into());
        table.set("incident".into());
        group.set(String::new());
    };
    let edit = move |c: Channel| {
        let s = &c.settings;
        kind.set(c.kind.clone());
        name.set(c.name.clone());
        enabled.set(c.enabled);
        all_alerts.set(c.all_alerts);
        secret.set(String::new());
        chat.set(s["chat_id"].as_str().unwrap_or_default().to_owned());
        thread.set(
            s["message_thread_id"]
                .as_i64()
                .map(|t| t.to_string())
                .unwrap_or_default(),
        );
        host.set(s["host"].as_str().unwrap_or_default().to_owned());
        port.set(
            s["port"]
                .as_u64()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "587".into()),
        );
        tls.set(s["tls"].as_str().unwrap_or("starttls").to_owned());
        user.set(s["username"].as_str().unwrap_or_default().to_owned());
        from.set(s["from"].as_str().unwrap_or_default().to_owned());
        let recipients: Vec<&str> = s["to"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        to.set(recipients.join(", "));
        let text = |key: &str, default: &str| s[key].as_str().unwrap_or(default).to_owned();
        server.set(text("server", "https://ntfy.sh"));
        topic.set(text("topic", ""));
        url.set(text("url", ""));
        auth.set(text("auth", "none"));
        project.set(text("project", ""));
        issue_type.set(text("issue_type", "Task"));
        table.set(text("table", "incident"));
        group.set(text("assignment_group", ""));
        err.set(None);
        editing.set(Some(c));
        form.set(true);
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let k = kind.get();
        let settings = if matches!(k.as_str(), "slack" | "teams" | "discord") {
            json!({"kind": k})
        } else if k == "ntfy" {
            json!({"kind": k, "server": server.get().trim(), "topic": topic.get().trim()})
        } else if k == "webhook" {
            json!({"kind": k, "url": url.get().trim(), "auth": auth.get()})
        } else if k == "jira" {
            json!({"kind": k, "url": url.get().trim(), "project": project.get().trim().to_uppercase(),
                "issue_type": issue_type.get().trim(), "username": user.get().trim()})
        } else if k == "servicenow" {
            json!({"kind": k, "url": url.get().trim(), "table": table.get(),
                "username": user.get().trim(), "assignment_group": group.get().trim()})
        } else if k == "telegram" {
            let t = thread.get();
            let t = t.trim();
            let thread_id = if t.is_empty() {
                Value::Null
            } else if let Ok(n) = t.parse::<i64>() {
                json!(n)
            } else {
                err.set(Some("The topic id must be a number.".into()));
                return;
            };
            json!({"kind": "telegram", "chat_id": chat.get().trim(), "message_thread_id": thread_id})
        } else {
            let Ok(p) = port.get().trim().parse::<u16>() else {
                err.set(Some("The port must be a number.".into()));
                return;
            };
            let u = user.get();
            let recipients: Vec<String> = to
                .get()
                .split([',', ';', ' ', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            json!({"kind": "email", "host": host.get().trim(), "port": p, "tls": tls.get(),
                "username": if u.trim().is_empty() { Value::Null } else { json!(u.trim()) },
                "from": from.get().trim(), "to": recipients})
        };
        let s = secret.get();
        let mut body = json!({"name": name.get().trim(), "enabled": enabled.get(), "settings": settings,
                "all_alerts": all_alerts.get()});
        if !s.is_empty() {
            body["secret"] = json!(s);
        } else if k == "webhook"
            && auth.get() == "none"
            && editing.with(|c| c.as_ref().is_some_and(|c| c.has_secret))
        {
            body["clear_secret"] = json!(true);
        }
        let current = editing.get();
        spawn_local(async move {
            let res = match &current {
                Some(c) => {
                    api::send::<Channel, _>(
                        "PUT",
                        &format!("/notification-channels/{}", api::enc(&c.id)),
                        Some(&body),
                    )
                    .await
                }
                None => api::post::<Channel, _>("/notification-channels", &body).await,
            };
            match res {
                Ok(c) => {
                    toasts.ok(if c.all_alerts {
                        format!(
                            "Saved {}. Every alert is sent there. Use Test to check it.",
                            c.name
                        )
                    } else if c.rules > 0 {
                        format!("Saved {}. Use Test to check it.", c.name)
                    } else {
                        format!(
                            "Saved {}. It gets no alerts until an alert rule sends to it.",
                            c.name
                        )
                    });
                    form.set(false);
                    reset();
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let test = move |id: String, ticket: bool| {
        toasts.ok(if ticket {
            "Opening a test ticket."
        } else {
            "Sending a test message."
        });
        spawn_local(async move {
            match api::send::<TestResult, ()>(
                "POST",
                &format!("/notification-channels/{}/test", api::enc(&id)),
                None,
            )
            .await
            {
                Ok(r) if r.sent && r.rules == 0 => toasts.error(
                    "The test was accepted, but alerts are not sent to this channel. Edit it and turn on \u{201c}Send every alert to this channel\u{201d}, or add an alert rule.",
                ),
                Ok(r) if r.sent && ticket => toasts.ok("Test ticket opened. You can close it."),
                Ok(r) if r.sent => toasts.ok(format!(
                    "Test message accepted. {}",
                    r.response.unwrap_or_default()
                )),
                Ok(r) => toasts.error(format!("Test failed: {}", r.error.unwrap_or_default())),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/notification-channels/{}", api::enc(&id))).await {
                Ok(()) => {
                    toasts.ok("Channel deleted.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let can_write = move || session.can("notifications.write");
    let needs_secret = move || !(kind.get() == "webhook" && auth.get() == "none");
    let secret_label = move || {
        let what = match kind.get().as_str() {
            "telegram" => "Bot token",
            "email" => "SMTP password",
            "ntfy" => "Access token (optional)",
            "webhook" if auth.get() == "bearer" => "Bearer token",
            "webhook" => "Signing key",
            "jira" => "API token",
            "servicenow" if user.get().trim().is_empty() => "API key",
            "servicenow" => "Password",
            _ => "Webhook URL",
        };
        match editing.get() {
            Some(c) if c.has_secret => format!(
                "{what} (stored: {}; leave empty to keep)",
                c.secret_hint.unwrap_or_default()
            ),
            _ => what.to_owned(),
        }
    };

    view! {
        <SubNav changed=reload subtitle="Where alerts are sent. Credentials are encrypted on the server and never shown again.">
            <Show when=can_write>
                <button type="button" on:click=move |_| { reset(); err.set(None); form.set(true); }><Icon name="plus" class="icon sm"/>"New channel"</button>
            </Show>
        </SubNav>
        <DataTable label="Channels">
            <thead><tr><th scope="col">"Channel"</th><th scope="col">"Sends to"</th>
                <th scope="col" class="hide-md">"Credential"</th><th scope="col">"Last alert"</th><th scope="col">"Queue"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(channels.get(), 6, "No channels yet. Alerts are recorded here but not sent anywhere.", move |c| {
                    let id = c.id.clone();
                    let which = (c.id.clone(), c.name.clone());
                    let c2 = c.clone();
                    let ticket = matches!(c.kind.as_str(), "jira" | "servicenow");
                    let (kind_label, icon) = c.kind_display();
                    let last = match (&c.last_success_at, &c.last_failure_at) {
                        (_, Some(f)) if c.last_success_at.as_ref().is_none_or(|s| s < f) => view! {
                            {badge("badge bad", "Failing")}" "<span class="muted small">{ago(Some(f))}</span>
                            <div class="error small">{c.last_error.clone().unwrap_or_default()}</div>
                        }.into_any(),
                        (Some(s), _) => view! { {badge("badge ok", "Sent")}" "<span class="muted small">{ago(Some(s))}</span> }.into_any(),
                        _ => view! { <span class="muted">"No alert yet"</span> }.into_any(),
                    };
                    let tested = c.last_test_at.clone().map(|t| view! {
                        <div class="muted small">{if c.last_test_error.is_some() { "Test failed " } else { "Test accepted " }}{ago(Some(&t))}</div>
                    });
                    view! {
                        <tr>
                            <td><div class="person"><span class="avatar" aria-hidden="true"><Icon name=icon class="icon sm"/></span>
                                <div><strong>{c.name.clone()}</strong>{(!c.enabled).then(|| view! { " "{badge("badge", "Disabled")} })}
                                    <div class="muted small">{kind_label}</div></div></div></td>
                            <td class="desc">{c.target()}</td>
                            <td class="hide-md">{c.secret_hint.clone().unwrap_or_else(|| "None".into())}</td>
                            <td>{last}{tested}
                                {c.all_alerts.then(|| view! { <div class="muted small">"Gets every alert"</div> })}
                                {(c.enabled && c.rules == 0).then(|| view! { <div><a href="/notifications/rules">{badge("badge warn", "Gets no alerts")}</a></div> })}</td>
                            <td class="nowrap">{format!("{} waiting", c.pending)}
                                {(c.dead > 0).then(|| view! { " "<a href="/notifications/deliveries">{badge("badge bad", format!("{} not delivered", c.dead))}</a> })}</td>
                            <td class="right"><div class="row-actions">{can_write().then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| test(id.clone(), ticket)>"Test"</button>
                                <button type="button" class="ghost small" on:click=move |_| edit(c2.clone())>"Edit"</button>
                                <button type="button" class="ghost small" on:click=move |_| { doomed.set(which.clone()); deleting.set(true); }>"Delete"</button>
                            })}</div></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this channel?" confirm="Delete channel" danger=true
            on_confirm=move |()| remove(doomed.get_untracked().0)>
            <p>{move || doomed.get().1}" stops receiving alerts, and its stored credential is removed."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit channel".to_owned() } else { "New channel".to_owned() })>
            <ErrorBanner err=err/>
                <form on:submit=submit class="form-grid" autocomplete="off">
                    <label>"Kind"
                        <select prop:value=move || kind.get() disabled=move || editing.get().is_some()
                            on:change=move |e| { kind.set(event_target_value(&e)); secret.set(String::new()); all_alerts.set(!opens_tickets(&kind.get_untracked())); }>
                            {CHANNEL_KINDS.iter().map(|(k, label, _)| view! { <option value=*k>{*label}</option> }).collect_view()}
                        </select>
                    </label>
                    <label>"Name" <input required maxlength="100" placeholder="SecOps on-call"
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    {move || match kind.get().as_str() {
                        "telegram" => view! {
                        <label>"Chat id" <input required placeholder="-1001234567890 or @channel" prop:value=move || chat.get()
                            on:input=move |e| chat.set(event_target_value(&e))/></label>
                        <label>"Topic id (optional)" <input inputmode="numeric" prop:value=move || thread.get()
                            on:input=move |e| thread.set(event_target_value(&e))/></label>
                        }.into_any(),
                        "email" => view! {
                        <div class="form-row">
                            <label>"SMTP server" <input required placeholder="smtp.example.com" prop:value=move || host.get()
                                on:input=move |e| host.set(event_target_value(&e))/></label>
                            <label>"Port" <input type="number" min="1" max="65535" required prop:value=move || port.get()
                                on:input=move |e| port.set(event_target_value(&e))/></label>
                            <label>"Security"
                                <select prop:value=move || tls.get() on:change=move |e| tls.set(event_target_value(&e))>
                                    <option value="starttls">"STARTTLS"</option>
                                    <option value="tls">"TLS"</option>
                                    <option value="none">"None (localhost relay only)"</option>
                                </select>
                            </label>
                        </div>
                        <label>"Username (optional)" <input prop:value=move || user.get()
                            on:input=move |e| user.set(event_target_value(&e))/></label>
                        <label>"From" <input type="email" required placeholder="patch@example.com" prop:value=move || from.get()
                            on:input=move |e| from.set(event_target_value(&e))/></label>
                        <label>"To (comma-separated)" <input required placeholder="secops@example.com" prop:value=move || to.get()
                            on:input=move |e| to.set(event_target_value(&e))/></label>
                        }.into_any(),
                        "ntfy" => view! {
                        <label>"Server" <input type="url" required placeholder="https://ntfy.sh" prop:value=move || server.get()
                            on:input=move |e| server.set(event_target_value(&e))/></label>
                        <label>"Topic" <input required maxlength="64" pattern="[A-Za-z0-9_\\-]+" placeholder="patch-alerts" prop:value=move || topic.get()
                            on:input=move |e| topic.set(event_target_value(&e))/></label>
                        <p class="muted small">"On ntfy.sh, anyone who knows the topic can read it. Use a protected topic with an access token, or your own server."</p>
                        }.into_any(),
                        "webhook" => view! {
                        <label>"URL" <input type="url" required placeholder="https://example.com/hooks/patch" prop:value=move || url.get()
                            on:input=move |e| url.set(event_target_value(&e))/></label>
                        <label>"Authentication"
                            <select prop:value=move || auth.get() on:change=move |e| auth.set(event_target_value(&e))>
                                <option value="signature">"Signature (HMAC-SHA256)"</option>
                                <option value="bearer">"Bearer token"</option>
                                <option value="none">"None"</option>
                            </select>
                        </label>
                        <p class="muted small">"The URL is shown to everyone who can see channels. Do not put a secret in it."</p>
                        }.into_any(),
                        "jira" => view! {
                        <label>"Address" <input type="url" required placeholder="https://example.atlassian.net" prop:value=move || url.get()
                            on:input=move |e| url.set(event_target_value(&e))/></label>
                        <div class="form-row">
                            <label>"Project key" <input required maxlength="100" placeholder="OPS" prop:value=move || project.get()
                                on:input=move |e| project.set(event_target_value(&e))/></label>
                            <label>"Issue type" <input required maxlength="100" prop:value=move || issue_type.get()
                                on:input=move |e| issue_type.set(event_target_value(&e))/></label>
                        </div>
                        <label>"Email of the token's account" <input autocomplete="off" placeholder="patch@example.com" prop:value=move || user.get()
                            on:input=move |e| user.set(event_target_value(&e))/></label>
                        <p class="muted small">"Leave the email empty for a personal access token of Jira Data Center. "{TICKET_HINT}</p>
                        }.into_any(),
                        "servicenow" => view! {
                        <label>"Address" <input type="url" required placeholder="https://example.service-now.com" prop:value=move || url.get()
                            on:input=move |e| url.set(event_target_value(&e))/></label>
                        <label>"Create"
                            <select prop:value=move || table.get() on:change=move |e| table.set(event_target_value(&e))>
                                <option value="incident">"Incidents"</option>
                                <option value="change_request">"Change requests"</option>
                            </select>
                        </label>
                        <label>"User (empty for an API key)" <input autocomplete="off" prop:value=move || user.get()
                            on:input=move |e| user.set(event_target_value(&e))/></label>
                        <label>"Assignment group, sys_id (optional)" <input maxlength="32" prop:value=move || group.get()
                            on:input=move |e| group.set(event_target_value(&e))/></label>
                        <p class="muted small">{TICKET_HINT}</p>
                        }.into_any(),
                        "slack" => view! { <p class="muted small">"In Slack, create an app with an incoming webhook for the channel, then copy its webhook URL."</p> }.into_any(),
                        "teams" => view! { <p class="muted small">"In Teams, add a workflow to the channel that posts when a webhook request is received, then copy its URL."</p> }.into_any(),
                        _ => view! { <p class="muted small">"In Discord, open the channel settings, choose Integrations, create a webhook and copy its URL."</p> }.into_any(),
                    }}
                    <Show when=needs_secret>
                    <label>{secret_label}
                        <input type="password" autocomplete="new-password" prop:value=move || secret.get()
                            on:input=move |e| secret.set(event_target_value(&e))/></label>
                    </Show>
                    <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                        on:change=move |e| enabled.set(event_target_checked(&e))/>"Enabled"</label>
                    <label class="check"><input type="checkbox" prop:checked=move || all_alerts.get()
                        on:change=move |e| all_alerts.set(event_target_checked(&e))/>"Send every alert to this channel"</label>
                    <p class="muted small">{move || if opens_tickets(&kind.get()) {
                        "Each problem would open a ticket. Better choose what becomes a ticket under Alert rules."
                    } else {
                        "All kinds and severities, from all hosts, and when a problem is over. Turn this off to choose under Alert rules what is sent."
                    }}</p>
                    <div><button type="submit">{move || if editing.get().is_some() { "Save changes" } else { "Create channel" }}</button></div>
                </form>
        </DetailPanel>
    }
}

// ------------------------------------------------------------------ rules

#[component]
pub fn RulesPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let err = RwSignal::new(None::<String>);
    let form = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
    let reload = RwSignal::new(0u32);
    let rules = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<AlertRule>>("/alert-rules").await }
    });
    let channels = LocalResource::new(move || {
        reload.track();
        async {
            api::get::<Vec<Channel>>("/notification-channels")
                .await
                .unwrap_or_default()
        }
    });
    let host_groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let kinds = LocalResource::new(|| async {
        api::get::<Vec<AlertKind>>("/alert-kinds")
            .await
            .unwrap_or_default()
    });
    let channel_name = move |id: &str| {
        channels
            .get()
            .and_then(|cs| cs.iter().find(|c| c.id == id).map(|c| c.name.clone()))
            .unwrap_or_else(|| id.chars().take(8).collect())
    };

    // Form (create, or edit when `editing` is set).
    let editing = RwSignal::new(None::<AlertRule>);
    let name = RwSignal::new(String::new());
    let enabled = RwSignal::new(true);
    // Only the API can choose single hosts. The form keeps them or drops them.
    let only_hosts = RwSignal::new(Vec::<String>::new());
    let sel_kinds = RwSignal::new(Vec::<String>::new());
    let min = RwSignal::new("medium".to_owned());
    let crit = RwSignal::new(Vec::<String>::new());
    let sel_groups = RwSignal::new(Vec::<String>::new());
    let envs = RwSignal::new(String::new());
    let kev_only = RwSignal::new(false);
    let sel_channels = RwSignal::new(Vec::<String>::new());
    let recovery = RwSignal::new(true);
    let escalate = RwSignal::new(String::new());
    let esc_channels = RwSignal::new(Vec::<String>::new());

    let fill = move |r: Option<AlertRule>| {
        err.set(None);
        name.set(r.as_ref().map(|r| r.name.clone()).unwrap_or_default());
        enabled.set(r.as_ref().is_none_or(|r| r.enabled));
        min.set(
            r.as_ref()
                .map_or("medium".into(), |r| r.min_severity.clone()),
        );
        kev_only.set(r.as_ref().is_some_and(|r| r.kev_only));
        recovery.set(r.as_ref().is_none_or(|r| r.notify_recovery));
        let of = |pick: fn(&AlertRule) -> &Vec<String>| r.as_ref().map(|r| pick(r).clone());
        sel_kinds.set(of(|r| &r.event_kinds).unwrap_or_default());
        crit.set(of(|r| &r.criticalities).unwrap_or_default());
        only_hosts.set(of(|r| &r.agent_ids).unwrap_or_default());
        sel_groups.set(of(|r| &r.group_ids).unwrap_or_default());
        envs.set(of(|r| &r.environments).unwrap_or_default().join(", "));
        sel_channels.set(of(|r| &r.channel_ids).unwrap_or_default());
        esc_channels.set(of(|r| &r.escalation_channel_ids).unwrap_or_default());
        escalate.set(
            r.as_ref()
                .and_then(|r| r.escalate_after_minutes)
                .map(|m| m.to_string())
                .unwrap_or_default(),
        );
        editing.set(r);
    };
    let toggle = |sig: RwSignal<Vec<String>>, v: String| {
        sig.update(|xs| {
            if let Some(i) = xs.iter().position(|x| *x == v) {
                xs.remove(i);
            } else {
                xs.push(v);
            }
        })
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let esc = escalate.get();
        let esc = esc.trim();
        let minutes = if esc.is_empty() {
            Value::Null
        } else if let Ok(m) = esc.parse::<i32>() {
            json!(m)
        } else {
            err.set(Some("Escalation delay must be a number of minutes.".into()));
            return;
        };
        let environments: Vec<String> = envs
            .get()
            .split(',')
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        let body = json!({
            "name": name.get().trim(), "enabled": enabled.get(), "agent_ids": only_hosts.get(),
            "muted_until": editing.with(|r| r.as_ref().and_then(|r| r.muted_until.clone())), "event_kinds": sel_kinds.get(), "min_severity": min.get(),
            "criticalities": crit.get(), "group_ids": sel_groups.get(), "environments": environments,
            "kev_only": kev_only.get(), "channel_ids": sel_channels.get(),
            "notify_recovery": recovery.get(), "escalate_after_minutes": minutes,
            "escalation_channel_ids": if minutes.is_null() { vec![] } else { esc_channels.get() },
        });
        let id = editing.with(|r| r.as_ref().map(|r| r.id.clone()));
        spawn_local(async move {
            let saved = match &id {
                Some(id) => {
                    let path = format!("/alert-rules/{}", api::enc(id));
                    api::send::<AlertRule, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<AlertRule, _>("/alert-rules", &body).await,
            };
            match saved {
                Ok(_) => {
                    toasts.ok(if id.is_some() {
                        "Rule saved."
                    } else {
                        "Rule created."
                    });
                    form.set(false);
                    fill(None);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let mute = move |r: AlertRule, hours: Option<i64>| {
        let until = hours.map(|h| {
            let ms = js_sys::Date::now() + (h as f64) * 3_600_000.0;
            String::from(js_sys::Date::new(&ms.into()).to_iso_string())
        });
        let body = r.body_with_mute(until);
        spawn_local(async move {
            match api::send::<AlertRule, _>(
                "PUT",
                &format!("/alert-rules/{}", api::enc(&r.id)),
                Some(&body),
            )
            .await
            {
                Ok(_) => {
                    toasts.ok(if hours.is_some() {
                        "Muted for 4 hours. Alerts are still recorded."
                    } else {
                        "Rule is active again."
                    });
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/alert-rules/{}", api::enc(&id))).await {
                Ok(()) => {
                    toasts.ok("Rule deleted.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let can_write = move || session.can("notifications.write");
    let channel_boxes = move |sig: RwSignal<Vec<String>>| {
        move || {
            channels
                .get()
                .unwrap_or_default()
                .into_iter()
                .map(|c| {
                    let (v1, v2) = (c.id.clone(), c.id.clone());
                    view! {
                        <label class="check"><input type="checkbox"
                            prop:checked=move || sig.with(|xs| xs.contains(&v1))
                            on:change=move |_| toggle(sig, v2.clone())/>{c.name.clone()}</label>
                    }
                })
                .collect_view()
        }
    };

    view! {
        <SubNav changed=reload subtitle="A rule sends matching alerts to its channels. An alert that matches several rules reaches each channel once.">
            <Show when=can_write>
                <button type="button" on:click=move |_| { if editing.with_untracked(Option::is_some) { fill(None); } err.set(None); form.set(true); }><Icon name="plus" class="icon sm"/>"New rule"</button>
            </Show>
        </SubNav>
        <DataTable label="Alert rules">
            <thead><tr><th scope="col">"Rule"</th><th scope="col">"Sends"</th><th scope="col">"To"</th>
                <th scope="col" class="hide-md">"Escalation"</th><th scope="col">"State"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(rules.get(), 6, "No rules yet. Alerts are recorded but not sent.", move |r| {
                    let group_label = {
                        let all = host_groups.get().unwrap_or_default();
                        r.group_ids.iter().map(|id| all.iter().find(|g| &g.id == id)
                            .map(|g| g.name.clone()).unwrap_or_else(|| id.chars().take(8).collect()))
                            .collect::<Vec<_>>().join(", ")
                    };
                    let kinds = if r.event_kinds.is_empty() { "All alert kinds".to_owned() }
                        else { r.event_kinds.iter().map(|k| kind_label(k)).collect::<Vec<_>>().join(", ") };
                    let mut limits = vec![format!("{} and above", capital(&r.min_severity))];
                    if r.kev_only { limits.push("Vulnerabilities: KEV only".into()); }
                    if !r.criticalities.is_empty() { limits.push(format!("{} criticality hosts", r.criticalities.join(", "))); }
                    if !r.group_ids.is_empty() { limits.push(format!("Groups {group_label}")); }
                    if !r.environments.is_empty() { limits.push(format!("Environments {}", r.environments.join(", "))); }
                    let names = |ids: &[String]| ids.iter().map(|c| channel_name(c)).collect::<Vec<_>>().join(", ");
                    let to = names(&r.channel_ids);
                    let esc = r.escalate_after_minutes.map(|m| format!("After {m} minutes to {}", names(&r.escalation_channel_ids)));
                    let now = String::from(js_sys::Date::new_0().to_iso_string());
                    let muted = r.muted_until.clone().filter(|m| *m > now);
                    let is_muted = muted.is_some();
                    let (r1, r2) = (r.clone(), r.clone());
                    if !r.agent_ids.is_empty() { limits.push(format!("{} chosen hosts", r.agent_ids.len())); }
                    let which = (r.id.clone(), r.name.clone());
                    view! {
                        <tr>
                            <td><strong>{r.name.clone()}</strong>{r.automatic.then(|| view! { <div class="muted small">"Made with the channel"</div> })}</td>
                            <td class="desc">{kinds}<div class="tags">{limits.into_iter().map(|l| view! { <span class="tag">{l}</span> }).collect_view()}</div></td>
                            <td>{to}</td>
                            <td class="hide-md">{esc.unwrap_or_else(|| "None".into())}</td>
                            <td>{match &muted {
                                Some(m) => badge("badge warn", format!("Muted until {} UTC", short_time(m))),
                                None if !r.enabled => badge("badge", "Disabled"),
                                None => badge("badge ok", "Active"),
                            }}</td>
                            <td class="right"><div class="row-actions">{can_write().then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| { fill(Some(r2.clone())); form.set(true); }>"Edit"</button>
                                <button type="button" class="ghost small" on:click=move |_| mute(r1.clone(), (!is_muted).then_some(4))>{if is_muted { "Unmute" } else { "Mute 4 h" }}</button>
                                <button type="button" class="ghost small" on:click=move |_| { doomed.set(which.clone()); deleting.set(true); }>"Delete"</button>
                            })}</div></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this rule?" confirm="Delete rule" danger=true
            on_confirm=move |()| remove(doomed.get_untracked().0)>
            <p>{move || doomed.get().1}" no longer sends alerts. Alerts are still recorded."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit alert rule".to_owned() } else { "New alert rule".to_owned() })>
            <ErrorBanner err=err/>
                <form on:submit=submit class="form-grid">
                    <label>"Name" <input required maxlength="100" placeholder="Critical and KEV to SecOps"
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    <label>"Lowest severity sent"
                        <FilterDropdown label="Lowest severity sent" value=min options={SEVERITIES.iter().map(|s| ((*s).to_owned(), capital(s))).collect::<Vec<_>>()}/>
                    </label>
                    <p class="muted small">"An offline host, high memory use and a full disk are high. High CPU use and load, and a needed reboot, are medium."</p>
                    <fieldset>
                        <legend>"Alert kinds (none ticked: all)"</legend>
                        {move || kinds.get().unwrap_or_default().into_iter().map(|k| {
                            let (v1, v2) = (k.kind.clone(), k.kind.clone());
                            view! {
                                <label class="check" title=k.description.clone()><input type="checkbox"
                                    prop:checked=move || sel_kinds.with(|xs| xs.contains(&v1))
                                    on:change=move |_| toggle(sel_kinds, v2.clone())/>{kind_label(&k.kind)}</label>
                            }
                        }).collect_view()}
                    </fieldset>
                    <fieldset>
                        <legend>"Host criticality (none ticked: any)"</legend>
                        {["critical", "high", "medium", "low"].into_iter().map(|c| view! {
                            <label class="check"><input type="checkbox"
                                prop:checked=move || crit.with(|xs| xs.iter().any(|x| x == c))
                                on:change=move |_| toggle(crit, c.to_owned())/>{capital(c)}</label>
                        }).collect_view()}
                    </fieldset>
                    <fieldset>
                        <legend>"Host groups (none ticked: any)"</legend>
                        {move || host_groups.get().unwrap_or_default().into_iter().map(|g| {
                            let (v1, v2) = (g.id.clone(), g.id.clone());
                            view! {
                                <label class="check"><input type="checkbox"
                                    prop:checked=move || sel_groups.with(|xs| xs.contains(&v1))
                                    on:change=move |_| toggle(sel_groups, v2.clone())/>{g.name.clone()}</label>
                            }
                        }).collect_view()}
                    </fieldset>
                    <Show when=move || editing.with(|r| r.as_ref().is_some_and(|r| !r.agent_ids.is_empty()))>
                        <label class="check"><input type="checkbox" prop:checked=move || only_hosts.with(|h| !h.is_empty())
                            on:change=move |e| only_hosts.set(if event_target_checked(&e) {
                                editing.with(|r| r.as_ref().map(|r| r.agent_ids.clone()).unwrap_or_default())
                            } else { vec![] })/>
                            {move || format!("Only the {} hosts chosen through the API", editing.with(|r| r.as_ref().map_or(0, |r| r.agent_ids.len())))}</label>
                    </Show>
                    <label>"Environments (comma-separated, empty: any)"
                        <input maxlength="200" placeholder="production, staging"
                            prop:value=move || envs.get() on:input=move |e| envs.set(event_target_value(&e))/></label>
                    <label class="check"><input type="checkbox" prop:checked=move || kev_only.get()
                        on:change=move |e| kev_only.set(event_target_checked(&e))/>"Vulnerabilities only when known to be exploited (CISA KEV)"</label>
                    <p class="muted small">{move || if !kev_only.get() {
                        "Leave this off to be told of all vulnerabilities above the lowest severity."
                    } else if sel_kinds.with(Vec::is_empty) {
                        "This rule now sends nothing but these vulnerabilities. To also hear of hosts that are offline or other problems, choose those kinds above."
                    } else {
                        "Other alert kinds that you chose above are sent as well."
                    }}</p>
                    <fieldset>
                        <legend>"Send to"</legend>
                        {channel_boxes(sel_channels)}
                    </fieldset>
                    <label class="check"><input type="checkbox" prop:checked=move || recovery.get()
                        on:change=move |e| recovery.set(event_target_checked(&e))/>"Also send recoveries"</label>
                    <label>"Escalate if still open after (minutes, optional)"
                        <input type="number" min="5" max="10080" prop:value=move || escalate.get()
                            on:input=move |e| escalate.set(event_target_value(&e))/></label>
                    <Show when=move || !escalate.get().trim().is_empty()>
                        <fieldset>
                            <legend>"Escalate to"</legend>
                            {channel_boxes(esc_channels)}
                        </fieldset>
                    </Show>
                    <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                        on:change=move |e| enabled.set(event_target_checked(&e))/>"Enabled"</label>
                    <Show when=move || editing.with(|r| r.as_ref().is_some_and(|r| r.automatic))>
                        <p class="muted small">"This rule was made with its channel to send it every alert. When you narrow it or turn it off, it becomes a rule of your own."</p>
                    </Show>
                    <div><button type="submit">{move || if editing.get().is_some() { "Save changes" } else { "Create rule" }}</button></div>
                </form>
        </DetailPanel>
    }
}

// ------------------------------------------------------------------ deliveries

#[component]
pub fn DeliveriesPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let status = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let rows = LocalResource::new(move || {
        reload.track();
        let (s, off) = (status.get(), offset.get());
        async move {
            let mut q = format!("/notification-deliveries?limit={PAGE}&offset={off}");
            if !s.is_empty() {
                q.push_str(&format!("&status={}", api::enc(&s)));
            }
            api::get::<Page<Delivery>>(&q).await
        }
    });
    let retry = move |id: i64| {
        spawn_local(async move {
            match api::send::<(), ()>(
                "POST",
                &format!("/notification-deliveries/{id}/retry"),
                None,
            )
            .await
            {
                Ok(()) => {
                    toasts.ok("Queued again.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let total = Signal::derive(move || rows.get().and_then(Result::ok).map_or(0, |p| p.total));

    view! {
        <SubNav subtitle="Each message to each channel. Failed sends are retried with growing delays; what still fails can be queued again once the channel is fixed."/>
        <div class="toolbar">
            <FilterDropdown label="Status" value=status offset=offset options=options(&[
                ("", "Any status"), ("pending", "Queued"), ("sending", "Being sent"), ("failed", "Retrying"), ("dead", "Not delivered"), ("sent", "Delivered"), ("held", "Held back"), ("suppressed", "Suppressed")])/>
        </div>
        <DataTable label="Delivery history" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Alert"</th><th scope="col">"Channel"</th><th scope="col">"Status"</th>
                <th scope="col">"Attempts"</th><th scope="col">"Created"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(rows.get().map(|r| r.map(|p| p.items)), 6, "No messages match.", move |d| {
                    let id = d.id;
                    let kind = if d.recovery { Some("Recovery") } else if d.purpose == "escalation" { Some("Escalation") } else { None };
                    view! {
                        <tr>
                            <td class="desc">{severity_badge(Some(&d.severity))}" "{d.event_title.clone()}{kind.map(|k| view! { " "<span class="tag">{k}</span> })}</td>
                            <td>{d.channel_name.clone()}<div class="muted small">{d.rule_name.clone()}</div></td>
                            <td>{stage_badge(&d.stage)}{d.sent_at.as_ref().map(|s| view! { " "<span class="muted small">{ago(Some(s))}</span> })}
                                {(d.status == "failed").then(|| view! { <div class="muted small">{format!("Next try {} UTC", short_time(&d.next_attempt_at))}</div> })}
                                {d.ticket_label.clone().map(|l| view! { <div class="small">{ticket_link(&l, d.ticket_url.as_deref())}</div> })}
                                {d.response.clone().map(|r| view! { <div class="muted small">{r}</div> })}
                                {d.last_error.clone().map(|e| view! { <div class="error small">{e}</div> })}</td>
                            <td class="tnum">{d.attempts}</td>
                            <td class="nowrap">{ago(Some(&d.created_at))}</td>
                            <td class="right">{(d.status == "dead" && session.can("notifications.write")).then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| retry(id)>"Queue again"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
    }
}
