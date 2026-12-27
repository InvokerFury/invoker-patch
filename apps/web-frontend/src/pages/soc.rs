//! Security events: searching them, and the sources that send them.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, FilterDropdown, HBar, HBars, Icon,
    LineChart, PageHeader, SearchInput, Segmented, Series, StatCard, ago, badge, capital,
    error_box, loading_block, now_ms, options, severity_badge, stat_skeletons, table_rows,
    thousands, use_toasts,
};
use crate::live::every;
use crate::pages::aiops::{Periods, periods};
use crate::pages::incidents::OpenIncident;
use crate::pages::short_time;
use crate::types::{
    EventCount, EventSource, EventSourceWithToken, EventSources, EventSummary, SecurityEvent,
    SecurityEventDetail, SecurityEvents,
};

const PAGE: i64 = 50;

const RANGES: &[(&str, &str)] = &[
    ("1h", "1 h"),
    ("24h", "24 h"),
    ("7d", "7 days"),
    ("30d", "30 days"),
];

const SEVERITIES: &[(&str, &str)] = &[
    ("", "All severities"),
    ("critical", "Critical"),
    ("high", "High and above"),
    ("medium", "Medium and above"),
    ("low", "Low and above"),
];

const CATEGORIES: &[(&str, &str)] = &[
    ("", "All categories"),
    ("authentication", "Authentication"),
    ("privilege", "Privilege"),
    ("network", "Network"),
    ("web", "Web"),
    ("malware", "Malware"),
    ("file", "File"),
    ("process", "Process"),
    ("configuration", "Configuration"),
    ("system", "System"),
    ("other", "Other"),
];

/// Exact values to filter by, set from an event or from the address of the
/// page: the parameter and its name for people.
const EXACT: &[(&str, &str)] = &[
    ("ip", "Address"),
    ("username", "User"),
    ("technique", "Technique"),
    ("rule_id", "Rule"),
    ("correlation_id", "Correlation"),
    ("outcome", "Outcome"),
];

type Exact = Vec<(&'static str, String)>;

fn range_secs(range: &str) -> i64 {
    match range {
        "1h" => 3600,
        "7d" => 7 * 86_400,
        "30d" => 30 * 86_400,
        _ => 86_400,
    }
}

/// The filters of the page, without the part for paging.
#[derive(Clone, Copy)]
struct Filters {
    range: RwSignal<String>,
    search: RwSignal<String>,
    severity: RwSignal<String>,
    category: RwSignal<String>,
    source: RwSignal<String>,
    exact: RwSignal<Exact>,
    /// One host only, on its own page.
    host: StoredValue<Option<String>>,
}

impl Filters {
    fn new(host: Option<String>) -> Self {
        let text = || RwSignal::new(String::new());
        Self {
            range: RwSignal::new("24h".to_owned()),
            search: text(),
            severity: text(),
            category: text(),
            source: text(),
            exact: RwSignal::new(vec![]),
            host: StoredValue::new(host),
        }
    }

    fn query(self) -> String {
        let from = now_ms() - range_secs(&self.range.get()) as f64 * 1000.0;
        let from = String::from(js_sys::Date::new(&from.into()).to_iso_string());
        let mut q = format!("from={}", api::enc(&from));
        let mut add = |k: &str, v: &str| {
            if !v.trim().is_empty() {
                q.push_str(&format!("&{k}={}", api::enc(v.trim())));
            }
        };
        add("search", &self.search.get());
        add("min_severity", &self.severity.get());
        add("category", &self.category.get());
        add("source_id", &self.source.get());
        add("agent_id", &self.host.get_value().unwrap_or_default());
        for (k, v) in self.exact.get() {
            add(k, &v);
        }
        q
    }

    /// Whether anything besides the period is set.
    fn any(self) -> bool {
        [self.search, self.severity, self.category, self.source]
            .iter()
            .any(|s| s.with(|v| !v.trim().is_empty()))
            || self.exact.with(|e| !e.is_empty())
    }

    fn only(self, key: &'static str, value: String) {
        self.exact.update(|e| {
            e.retain(|(k, _)| *k != key);
            e.push((key, value));
        });
    }

    fn clear(self) {
        for s in [self.search, self.severity, self.category, self.source] {
            s.set(String::new());
        }
        self.exact.set(vec![]);
    }
}

fn timeline(s: &EventSummary, secs: i64) -> impl IntoView + use<> {
    let ats: Vec<&str> = s.timeline.iter().map(|b| b.start.as_str()).collect();
    let Periods {
        x,
        labels,
        short,
        index,
    } = periods(&ats, secs, s.step_secs);
    // The server counted: a period that it left out had no event.
    let values = |f: fn(&crate::types::EventBucket) -> i64| -> Vec<Option<f64>> {
        index
            .iter()
            .map(|i| Some(i.map_or(0.0, |i| f(&s.timeline[i]) as f64)))
            .collect()
    };
    let series = vec![
        Series {
            name: "All events",
            slot: 1,
            values: values(|b| b.events),
        },
        Series {
            name: "High and critical",
            slot: 3,
            values: values(|b| b.severe),
        },
    ];
    // It would look like a drop.
    let mut notes = vec![String::new(); index.len()];
    if let Some(last) = notes.last_mut() {
        *last = "This period is not over yet".into();
    }
    view! { <LineChart label="Security events over time" x=x x_labels=labels axis_labels=short series=series notes=notes/> }
}

fn bars(counts: &[EventCount]) -> Vec<HBar> {
    counts
        .iter()
        .map(|c| HBar {
            label: c.name.clone(),
            value: c.events,
            text: None,
            tone: "info",
            href: None,
        })
        .collect()
}

#[component]
fn Summary(filters: Filters, reload: RwSignal<u32>) -> impl IntoView {
    let data = LocalResource::new(move || {
        reload.track();
        let (secs, url) = (
            range_secs(&filters.range.get()),
            format!("/soc/events/summary?{}", filters.query()),
        );
        async move { api::get::<EventSummary>(&url).await.map(|s| (secs, s)) }
    });
    move || {
        match data.get() {
            None => stat_skeletons(4),
            Some(Err(e)) => error_box(&e),
            // The table below says why there is nothing.
            Some(Ok((_, s))) if s.total == 0 => ().into_any(),
            Some(Ok((secs, s))) => {
                let of = |n: &str| {
                    s.severities
                        .iter()
                        .find(|c| c.name == n)
                        .map_or(0, |c| c.events)
                };
                let (critical, high) = (of("critical"), of("high"));
                let tone = |n: i64, t: &'static str| if n > 0 { t } else { "" };
                let list = |title: &'static str, none: &'static str, c: &[EventCount]| {
                    let body = if c.is_empty() {
                        view! { <EmptyState icon="search" title=none/> }.into_any()
                    } else {
                        view! { <HBars bars=bars(c)/> }.into_any()
                    };
                    view! { <section class="card"><div class="card-head"><h2>{title}</h2></div>{body}</section> }
                };
                view! {
                <div class="tiles">
                    <StatCard icon="activity" label="Events" value=Some(thousands(s.total))/>
                    <StatCard icon="shield-alert" label="Critical" value=Some(thousands(critical)) tone=tone(critical, "bad")/>
                    <StatCard icon="alert" label="High" value=Some(thousands(high)) tone=tone(high, "high")/>
                    <StatCard icon="info" label="Medium" value=Some(thousands(of("medium"))) tone=tone(of("medium"), "warn")/>
                </div>
                <section class="card">
                    <div class="card-head"><h2>"Events over time"</h2></div>
                    {timeline(&s, secs)}
                </section>
                <div class="grid">
                    {list("Most frequent source addresses", "No event names a source address", &s.source_ips)}
                    {filters.host.get_value().is_none().then(|| list("Hosts with most events", "No event names a host", &s.hosts))}
                </div>
            }
            .into_any()
            }
        }
    }
}

/// Search, figures and list, for all hosts or one.
#[component]
fn Events(filters: Filters) -> impl IntoView {
    let session = use_session();
    let reload = RwSignal::new(0u32);
    // The cursors of the pages that lead to the current one.
    let pages = RwSignal::new(Vec::<String>::new());
    // Reading an older page, a list that moves would be in the way. A text
    // search and long periods can take the database seconds each time.
    every(30, move || {
        let cheap = filters.search.with_untracked(String::is_empty)
            && filters.range.with_untracked(|r| range_secs(r) <= 86_400);
        if cheap && pages.with_untracked(Vec::is_empty) {
            reload.update(|n| *n += 1);
        }
    });
    Effect::new(move |_| {
        filters.query();
        pages.set(vec![]);
    });
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/soc/events?limit={PAGE}&{}", filters.query());
        if let Some(c) = pages.with(|p| p.last().cloned()) {
            url.push_str(&format!("&cursor={}", api::enc(&c)));
        }
        async move { api::get::<SecurityEvents>(&url).await }
    });
    // Users limited to host groups do not see the sources.
    let sources = LocalResource::new(move || async move {
        if session.limited() {
            return vec![];
        }
        api::get::<EventSources>("/soc/sources")
            .await
            .map(|s| s.sources)
            .unwrap_or_default()
    });
    let source_options = Signal::derive(move || {
        let mut o = options(&[("", "All sources")]);
        o.extend(
            sources
                .get()
                .unwrap_or_default()
                .into_iter()
                .map(|s| (s.id, s.name)),
        );
        o
    });
    let next = Signal::derive(move || list.get().and_then(Result::ok).and_then(|e| e.next));
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(None::<SecurityEvent>);
    let empty = move || {
        if filters.any() {
            "No event in this period matches the filters."
        } else if filters.host.get_value().is_some() {
            "No source reported an event of this host in this period."
        } else {
            "No security events in this period. Event sources shows what is connected."
        }
    };
    let footer = view! {
        <div class="pager">
            <span class="muted">{move || match pages.with(Vec::len) {
                0 => "Newest events".to_owned(),
                n => format!("Page {}", n + 1),
            }}</span>
            <div class="buttons">
                <button type="button" class="ghost small" disabled=move || pages.with(Vec::is_empty)
                    on:click=move |_| pages.update(|p| { p.pop(); })>"Newer"</button>
                <button type="button" class="ghost small" disabled=move || next.get().is_none()
                    on:click=move |_| if let Some(c) = next.get_untracked() { pages.update(|p| p.push(c)) }>"Older"</button>
            </div>
        </div>
    }
    .into_any();
    view! {
        <div class="toolbar">
            <SearchInput value=filters.search placeholder="Search in events"/>
            <FilterDropdown label="Severity" value=filters.severity options=options(SEVERITIES)/>
            <FilterDropdown label="Category" value=filters.category options=options(CATEGORIES)/>
            {(!session.limited()).then(|| view! { <FilterDropdown label="Source" value=filters.source options=source_options/> })}
            <span class="grow"></span>
            <Segmented label="Period" value=filters.range options=RANGES/>
        </div>
        <Show when=move || filters.any()>
            <div class="toolbar">
                {move || filters.exact.get().into_iter().map(|(key, value)| {
                    let name = EXACT.iter().find(|(k, _)| *k == key).map_or(key, |(_, n)| n);
                    let title = format!("Remove the filter {name}: {value}");
                    view! {
                        <button type="button" class="ghost small" aria-label=title.clone() title=title.clone()
                            on:click=move |_| filters.exact.update(|e| e.retain(|(k, _)| *k != key))>
                            {name}": "<strong class="clip">{value}</strong><Icon name="x" class="icon sm"/></button>
                    }
                }).collect_view()}
                <button type="button" class="ghost small" on:click=move |_| filters.clear()>"Clear all filters"</button>
            </div>
        </Show>
        <Summary filters=filters reload=reload/>
        <DataTable label="Security events" footer=footer>
            <thead><tr>
                <th scope="col">"Time (UTC)"</th><th scope="col">"Severity"</th><th scope="col">"Event"</th>
                <th scope="col" class="hide-sm">"Host"</th><th scope="col" class="hide-md">"From"</th>
                <th scope="col" class="hide-md">"User"</th><th scope="col"><span class="sr-only">"Details"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|e| e.items)), 7, empty(), move |e| {
                    let row = e.clone();
                    let dash = || "—".to_owned();
                    view! {
                        <tr>
                            <td class="nowrap">{e.occurred_at.get(..19).map(|t| t.replace('T', " "))}</td>
                            <td>{severity_badge(Some(&e.severity))}</td>
                            <td class="desc"><div class="clip2">{e.title.clone()}</div>
                                <div class="muted small">{capital(&e.category)}" · "{e.source_name.clone()}</div></td>
                            <td class="hide-sm">{host(&e)}</td>
                            <td class="hide-md"><code>{e.source_ip.clone().unwrap_or_else(dash)}</code></td>
                            <td class="hide-md desc">{e.username.clone().unwrap_or_else(dash)}</td>
                            <td class="right"><button type="button" class="ghost small"
                                on:click=move |_| { chosen.set(Some(row.clone())); open.set(true); }>"Details"</button></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title="Security event">
            {move || chosen.get().map(|e| view! { <Detail id=e.id filters=filters open=open/> })}
        </DetailPanel>
    }
}

fn host(e: &SecurityEvent) -> AnyView {
    match (&e.host, &e.agent_id) {
        (Some(h), Some(id)) => {
            view! { <a href=format!("/hosts/{id}?tab=events")>{h.clone()}</a> }.into_any()
        }
        (Some(h), None) => h.clone().into_any(),
        _ => "—".into_any(),
    }
}

#[component]
fn Detail(id: String, filters: Filters, open: RwSignal<bool>) -> impl IntoView {
    let id = StoredValue::new(id);
    let event = LocalResource::new(move || {
        let url = format!("/soc/events/{}", api::enc(&id.get_value()));
        async move { api::get::<SecurityEventDetail>(&url).await }
    });
    // A value of the event, with a button that searches for it.
    let value = move |key: &'static str, name: &'static str, v: Option<String>, more: String| {
        v.map(|v| {
            let search = v.clone();
            view! {
                <dt>{name}</dt>
                <dd>{v}{more}" "
                    <button type="button" class="link" on:click=move |_| { filters.only(key, search.clone()); open.set(false); }>
                        "Find events with this"</button></dd>
            }
        })
    };
    let port = |p: Option<i32>| p.map_or(String::new(), |p| format!(", port {p}"));
    move || match event.get() {
        None => loading_block(),
        Some(Err(e)) if e.status == 404 => view! {
            <EmptyState icon="history" title="This event is no longer stored"/>
        }
        .into_any(),
        Some(Err(e)) => error_box(&e),
        Some(Ok(d)) => {
            let e = d.event;
            view! {
                <p class="desc"><strong>{e.title.clone()}</strong></p>
                <dl>
                    <dt>"Severity"</dt><dd>{severity_badge(Some(&e.severity))}</dd>
                    <dt>"Time (UTC)"</dt><dd>{e.occurred_at.get(..19).map(|t| t.replace('T', " "))}
                        {d.time_adjusted.then(|| view! { <div class="muted small">"The time it arrived. The source gave no usable time."</div> })}</dd>
                    <dt>"Received (UTC)"</dt><dd>{short_time(&d.received_at)}</dd>
                    <dt>"Source"</dt><dd>{e.source_name.clone()}</dd>
                    <dt>"Category"</dt><dd>{capital(&e.category)}</dd>
                    {value("outcome", "Outcome", e.outcome.clone(), String::new())}
                    <dt>"Host"</dt><dd>{host(&e)}
                        {d.hostname.filter(|h| Some(h) != e.host.as_ref()).map(|h| view! { <div class="muted small">"Enrolled as "{h}</div> })}
                        {(e.host.is_some() && e.agent_id.is_none()).then(|| view! { <div class="muted small">"Not matched to an enrolled host"</div> })}</dd>
                    {value("ip", "From", e.source_ip.clone(), port(d.source_port))}
                    {value("ip", "To", e.destination_ip.clone(), port(e.destination_port))}
                    {value("username", "User", e.username.clone(), String::new())}
                    {value("rule_id", "Rule", d.rule_id, String::new())}
                    {d.techniques.into_iter().map(|t| value("technique", "MITRE ATT&CK", Some(t), String::new())).collect_view()}
                    {d.confidence.map(|c| view! { <dt>"Confidence"</dt><dd>{c}"%, as the source says"</dd> })}
                    {value("correlation_id", "Correlation", d.correlation_id, String::new())}
                </dl>
                <OpenIncident event=id.get_value()/>
                <h3 class="section-title">"As received"</h3>
                <p class="muted small">"Written by the source or by whoever caused the event. Secrets in known forms are hidden."</p>
                <pre class="log" tabindex="0">{pretty(&d.raw)}</pre>
            }
            .into_any()
        }
    }
}

/// JSON with line breaks; anything else as it is.
fn pretty(raw: &str) -> String {
    serde_json::from_str::<Value>(raw)
        .ok()
        .filter(|v| v.is_object() || v.is_array())
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| raw.to_owned())
}

#[component]
pub fn EventsPage() -> impl IntoView {
    let query = use_query_map();
    let filters = Filters::new(None);
    // Links such as `/soc/events?ip=203.0.113.9`.
    Effect::new(move || {
        query.with(|q| {
            let get = |k: &str| q.get(k).filter(|v| !v.is_empty());
            filters.exact.set(
                EXACT
                    .iter()
                    .filter_map(|(k, _)| Some((*k, get(k)?)))
                    .collect(),
            );
            filters.source.set(get("source").unwrap_or_default());
            if let Some(r) = get("range").filter(|r| RANGES.iter().any(|(k, _)| k == r)) {
                filters.range.set(r);
            }
        });
    });
    view! {
        <PageHeader title="Security events" subtitle="What your security products and devices reported, in one form."/>
        <Events filters=filters/>
    }
}

/// The security events of one host.
#[component]
pub fn EventsTab(id: String) -> impl IntoView {
    view! {
        <p class="muted small">"Events are matched by host name, as their source reports it."</p>
        <Events filters=Filters::new(Some(id))/>
    }
}

// ----------------------------------------------------------------- sources

fn kind_name(s: &EventSource) -> &'static str {
    match (s.kind.as_str(), s.format.as_deref()) {
        ("syslog", _) => "Syslog",
        ("integration", _) => "Integration",
        (_, Some("wazuh")) => "Webhook, Wazuh alerts",
        (_, Some("suricata")) => "Webhook, Suricata EVE",
        _ => "Webhook, JSON",
    }
}

const INCIDENTS: &[(&str, &str)] = &[
    ("low", "Low and above"),
    ("medium", "Medium and above"),
    ("high", "High and critical"),
    ("critical", "Critical only"),
    ("off", "None"),
];

/// Which events of a source open incidents. Saved when it is changed.
#[component]
fn IncidentLevel(source: EventSource, editable: bool, reload: RwSignal<u32>) -> impl IntoView {
    let toasts = use_toasts();
    let level = RwSignal::new(source.incident_severity.clone());
    let text = move || {
        level.with(|l| {
            INCIDENTS
                .iter()
                .find(|(k, _)| k == l)
                .map_or("", |(_, n)| *n)
        })
    };
    if !editable {
        return text.into_any();
    }
    let s = StoredValue::new(source);
    let change = move |e| {
        let v = event_target_value(&e);
        level.set(v.clone());
        spawn_local(async move {
            let (id, name) = s.with_value(|s| (s.id.clone(), s.name.clone()));
            let path = format!("/soc/sources/{}/incident-severity", api::enc(&id));
            let body = json!({ "incident_severity": v });
            match api::send::<EventSource, _>("PUT", &path, Some(&body)).await {
                Ok(_) => toasts.ok(format!("Saved for {name}.")),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    view! {
        <select aria-label=format!("Events of {} that open incidents", s.with_value(|s| s.name.clone())) on:change=change>
            {INCIDENTS.iter().map(|(k, l)| view! { <option value=*k selected=move || level.get() == *k>{*l}</option> }).collect_view()}
        </select>
    }
    .into_any()
}

/// What is known about a source, never more: silence can also mean that
/// nothing happened.
fn source_state(s: &EventSource, listening: bool) -> AnyView {
    let recent = |t: &Option<String>, secs: f64| {
        t.as_deref()
            .and_then(crate::components::epoch_ms)
            .is_some_and(|t| now_ms() - t < secs * 1000.0)
    };
    if !s.enabled {
        badge("badge", "Off")
    } else if s.kind == "syslog" && !listening {
        badge("badge bad", "Syslog is off on this server")
    } else if recent(&s.last_error_at, 3600.0) {
        badge("badge warn", "Refused events in the last hour")
    } else if s.last_event_at.is_none() {
        badge("badge", "Waiting for the first event")
    } else if recent(&s.last_event_at, 86_400.0) {
        badge("badge ok", "Receiving")
    } else {
        badge("badge warn", "Nothing for a day")
    }
}

fn ingest_url() -> String {
    let origin = web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_default();
    format!("{origin}/api/v1/soc/ingest")
}

/// A request to try the webhook with.
fn example(format: &str, token: &str) -> String {
    let body = match format {
        "wazuh" => {
            r#"{"rule":{"id":"5710","level":5,"description":"Test of the webhook"},"agent":{"name":"web-1"}}"#
        }
        "suricata" => {
            r#"{"event_type":"alert","src_ip":"192.0.2.10","dest_ip":"192.0.2.20","alert":{"signature":"Test of the webhook","signature_id":1,"severity":3}}"#
        }
        _ => {
            r#"{"title":"Test of the webhook","severity":"low","category":"system","host":"web-1"}"#
        }
    };
    format!(
        "curl -X POST {} \\\n  -H 'Authorization: Bearer {token}' \\\n  -H 'Content-Type: application/json' \\\n  -d '{body}'",
        ingest_url()
    )
}

#[component]
pub fn SourcesPage() -> impl IntoView {
    let toasts = use_toasts();
    let session = use_session();
    let can_write = session.can("security_sources.write");
    let reload = RwSignal::new(0u32);
    every(15, move || reload.update(|n| *n += 1));
    let loaded = LocalResource::new(move || {
        reload.track();
        async { api::get::<EventSources>("/soc/sources").await }
    });
    let listening = Signal::derive(move || {
        loaded
            .get()
            .and_then(Result::ok)
            .map(|s| (s.syslog_udp_port, s.syslog_tcp_port))
    });
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<EventSource>);
    let created = RwSignal::new(None::<EventSourceWithToken>);
    let target = RwSignal::new(None::<EventSource>);
    let (deleting, renewing) = (RwSignal::new(false), RwSignal::new(false));
    let remove = move |()| {
        let Some(s) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("/soc/sources/{}", api::enc(&s.id))).await {
                Ok(()) => {
                    // Its token is of no use any more.
                    created.update(|c| {
                        if c.as_ref().is_some_and(|c| c.source.id == s.id) {
                            *c = None;
                        }
                    });
                    toasts.ok(format!("Deleted {}.", s.name));
                }
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    let renew = move |()| {
        let Some(s) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            let path = format!("/soc/sources/{}/token", api::enc(&s.id));
            match api::send::<EventSourceWithToken, ()>("POST", &path, None).await {
                Ok(t) => created.set(Some(t)),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let saved = move |s: Option<EventSourceWithToken>| {
        form.set(false);
        toasts.ok("Saved.");
        if s.as_ref().is_some_and(|s| s.token.is_some()) {
            created.set(s);
        }
        reload.update(|n| *n += 1);
    };
    view! {
        <PageHeader title="Event sources" subtitle="What sends security events here, and whether they arrive.">
            <Show when=move || can_write>
                <button type="button" on:click=move |_| { editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Add source"</button>
            </Show>
        </PageHeader>
        {move || created.get().and_then(|c| c.token.map(|t| (c.source, t))).map(|(s, token)| view! {
            <section class="card notice" role="status">
                <h2>"Token of "{s.name.clone()}</h2>
                <p><strong>"Copy it now. The token is shown only once."</strong></p>
                <dl>
                    <dt>"Address"</dt><dd><code>{ingest_url()}</code></dd>
                    <dt>"Token"</dt><dd><code class="secret">{token.clone()}</code></dd>
                </dl>
                <p>"To try it, run this where the events will come from:"</p>
                <pre class="log" tabindex="0"><code>{example(s.format.as_deref().unwrap_or("json"), &token)}</code></pre>
                <button type="button" class="ghost" on:click=move |_| created.set(None)>"Done, hide the token"</button>
            </section>
        })}
        <DataTable label="Event sources">
            <thead><tr>
                <th scope="col">"Source"</th><th scope="col">"State"</th><th scope="col" class="hide-sm">"Last event"</th>
                <th scope="col" class="hide-sm">"Open incidents"</th>
                <th scope="col" class="num hide-md">"Stored"</th><th scope="col" class="num hide-md">"Repeated"</th>
                <th scope="col" class="num hide-md">"Refused"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(loaded.get().map(|r| r.map(|s| s.sources)), 8,
                    "Nothing is connected yet. Add a webhook or a syslog source, or add Wazuh under Integrations.", move |s| {
                    let row = StoredValue::new(s.clone());
                    let on = listening.get_untracked().is_some_and(|(u, t)| u.or(t).is_some());
                    let choose = move |dialog: RwSignal<bool>| { target.set(Some(row.get_value())); dialog.set(true); };
                    let own = s.kind != "integration";
                    let shared = s.kind != "syslog" || session.can_shared("security_sources.write");
                    let level = view! { <IncidentLevel source=s.clone() editable=can_write reload=reload/> };
                    let editable = can_write && own && shared;
                    view! {
                        <tr>
                            <td class="desc"><a href=format!("/soc/events?source={}", s.id)><strong>{s.name.clone()}</strong></a>
                                <div class="muted small">{kind_name(&s)}
                                    {(!s.senders.is_empty()).then(|| format!(" from {}", s.senders.join(", ")))}</div></td>
                            <td>{source_state(&s, on)}
                                {s.last_error.clone().map(|e| view! { <div class="muted small desc">{capital(&e)}" · "{ago(s.last_error_at.as_deref())}</div> })}</td>
                            <td class="hide-sm">{ago(s.last_event_at.as_deref())}</td>
                            <td class="hide-sm">{level}</td>
                            <td class="num hide-md">{thousands(s.stored)}</td>
                            <td class="num hide-md">{thousands(s.duplicates)}</td>
                            <td class="num hide-md">{thousands(s.refused)}</td>
                            <td class="right">
                                {editable.then(|| view! {
                                    <button type="button" class="ghost small" on:click=move |_| { editing.set(Some(row.get_value())); form.set(true); }>"Edit"</button>" "
                                    {(s.kind == "webhook").then(|| view! { <button type="button" class="ghost small" on:click=move |_| choose(renewing)>"New token"</button>" " })}
                                    <button type="button" class="ghost small" on:click=move |_| choose(deleting)>"Delete"</button>
                                })}
                                {(!own).then(|| view! { <a class="button small" href="/integrations">"Integrations"</a> })}
                            </td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this source?" confirm="Delete source" danger=true on_confirm=remove>
            <p>"Nothing more is accepted from "{move || target.get().map(|s| s.name)}". Its events stay until their retention ends."</p>
        </ConfirmDialog>
        <ConfirmDialog open=renewing title="Create a new token?" confirm="Create new token" danger=true on_confirm=renew>
            <p>"The present token of "{move || target.get().map(|s| s.name)}" stops working at once. Events are refused until the sender has the new one."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit source".to_owned() } else { "Add source".to_owned() })>
            {move || form.get().then(|| view! {
                <SourceForm source=editing.get_untracked() ports=listening.get_untracked().unwrap_or_default()
                    on_saved=saved/>
            })}
        </DetailPanel>
    }
}

/// `on_saved` gets a new source with its token, and nothing after a change.
#[component]
fn SourceForm(
    source: Option<EventSource>,
    ports: (Option<u16>, Option<u16>),
    #[prop(into)] on_saved: Callback<Option<EventSourceWithToken>>,
) -> impl IntoView {
    let id = StoredValue::new(source.as_ref().map(|s| s.id.clone()));
    let s = source.as_ref();
    let is_new = s.is_none();
    let name = RwSignal::new(s.map(|s| s.name.clone()).unwrap_or_default());
    let kind = RwSignal::new(s.map_or("webhook".to_owned(), |s| s.kind.clone()));
    let format = RwSignal::new(s.and_then(|s| s.format.clone()).unwrap_or("json".into()));
    let senders = RwSignal::new(s.map(|s| s.senders.join("\n")).unwrap_or_default());
    let offset = RwSignal::new(
        s.map_or(0.0, |s| f64::from(s.utc_offset_minutes) / 60.0)
            .to_string(),
    );
    let enabled = RwSignal::new(s.is_none_or(|s| s.enabled));
    let operator = use_session().can_shared("security_sources.write");
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let mut body = json!({
            "name": name.get_untracked().trim(), "kind": kind.get_untracked(), "enabled": enabled.get_untracked(),
        });
        if kind.get_untracked() == "syslog" {
            let Ok(hours) = offset.get_untracked().trim().parse::<f64>() else {
                err.set(Some("The time zone must be a number of hours.".into()));
                return;
            };
            let senders = senders.get_untracked();
            let senders: Vec<&str> = senders
                .split([',', '\n', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            body["senders"] = json!(senders);
            body["utc_offset_minutes"] = json!((hours * 60.0).round() as i32);
        } else {
            body["format"] = json!(format.get_untracked());
        }
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("/soc/sources/{}", api::enc(&id));
                    api::send::<EventSource, _>("PUT", &path, Some(&body))
                        .await
                        .map(|_| None)
                }
                None => api::post::<EventSourceWithToken, _>("/soc/sources", &body)
                    .await
                    .map(Some),
            };
            busy.set(false);
            match r {
                Ok(s) => on_saved.run(s),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let port_text = match ports {
        (None, None) => "Syslog is off on this server. Set syslog_udp_bind or syslog_tcp_bind under [security_events] in the server configuration, or nothing will arrive.".to_owned(),
        (udp, tcp) => {
            let named: Vec<String> = [("UDP", udp), ("TCP", tcp)]
                .into_iter()
                .filter_map(|(n, p)| Some(format!("{n} port {}", p?)))
                .collect();
            format!("Send syslog to this server, {}. It is not encrypted, so keep it inside a trusted network.", named.join(" or "))
        }
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"Name"<input required maxlength="100" placeholder="Firewall Jakarta" prop:value=move || name.get()
                on:input=move |e| name.set(event_target_value(&e))/></label>
            {(is_new && operator).then(|| view! {
                <label>"How events arrive"
                    <select on:change=move |e| kind.set(event_target_value(&e))>
                        <option value="webhook" selected=move || kind.get() == "webhook">"Webhook over HTTPS"</option>
                        <option value="syslog" selected=move || kind.get() == "syslog">"Syslog"</option>
                    </select></label>
            })}
            <Show when=move || kind.get() == "webhook">
                <label>"Format"
                    <select on:change=move |e| format.set(event_target_value(&e))>
                        {[("json", "JSON (own fields or Elastic Common Schema)"), ("wazuh", "Wazuh alerts"), ("suricata", "Suricata EVE")]
                            .into_iter().map(|(k, l)| view! { <option value=k selected=move || format.get() == k>{l}</option> }).collect_view()}
                    </select></label>
                {is_new.then(|| view! { <p class="muted small">"The address and a token are shown after saving."</p> })}
            </Show>
            <Show when=move || kind.get() == "syslog">
                <label>"Senders, one address or network on each line"
                    <textarea required rows="3" placeholder="10.0.0.1\n10.1.0.0/24" prop:value=move || senders.get()
                        on:input=move |e| senders.set(event_target_value(&e))></textarea></label>
                <label>"Time zone of the sender, hours from UTC"
                    <input type="number" min="-14" max="14" step="0.25" required prop:value=move || offset.get()
                        on:input=move |e| offset.set(event_target_value(&e))/></label>
                <p class="muted small">"The time zone is used for messages that do not name one themselves."</p>
                <p class="muted small">{port_text.clone()}</p>
            </Show>
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"Accept events"</label>
            <div><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
