//! CIS benchmark scans: the whole fleet, and one host.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::use_session;
use crate::components::{
    ConfirmDialog, DataTable, EmptyState, FilterDropdown, Icon, LineChart, PageHeader, Pager,
    SearchInput, Segmented, Series, StatCard, ago, badge, epoch_ms, error_box, loading_block,
    options, severity_badge, stat_skeletons, table_rows, thousands, use_toasts,
};
use crate::live::{self, use_live};
use crate::types::{
    BenchmarkHost, BenchmarkRule, BenchmarkScan, BenchmarkSchedule, BenchmarkSummary, FailedRule,
    HostBenchmark, Page, ScansRequested,
};

const PAGE: i64 = 25;
const PROFILES: &[(&str, &str)] = &[
    ("cis_level1_server", "Level 1 Server"),
    ("cis_level2_server", "Level 2 Server"),
];
const DOCS: &str =
    "https://github.com/InvokerFury/invoker-patch/blob/main/docs/operations/benchmarks.md";

fn default_profile() -> RwSignal<String> {
    RwSignal::new(PROFILES[0].0.to_owned())
}

/// Same steps as compliance: 95 and more is good, below 80 is bad.
fn tone(score: f64) -> &'static str {
    match score {
        s if s >= 95.0 => "ok",
        s if s >= 80.0 => "warn",
        _ => "bad",
    }
}

fn score_badge(score: Option<f64>) -> AnyView {
    match score {
        Some(s) => badge(
            match tone(s) {
                "ok" => "badge ok",
                "warn" => "badge warn",
                _ => "badge bad",
            },
            format!("{s:.1}"),
        ),
        None => view! { <span class="muted">"Not scanned"</span> }.into_any(),
    }
}

fn hosts_text(n: u64) -> String {
    if n == 1 {
        "1 host".into()
    } else {
        format!("{n} hosts")
    }
}

fn requested_text(r: &ScansRequested) -> String {
    let mut parts = vec![];
    if r.queued > 0 {
        parts.push(format!("Scan queued for {}.", hosts_text(r.queued)));
    } else {
        parts.push("No scan was queued.".into());
    }
    if r.busy > 0 {
        parts.push(format!(
            "{} already had one on the way.",
            hosts_text(r.busy)
        ));
    }
    if r.not_ready > 0 {
        parts.push(format!(
            "{} cannot be scanned yet.",
            hosts_text(r.not_ready)
        ));
    }
    if r.not_found > 0 {
        parts.push(format!("{} not found.", hosts_text(r.not_found)));
    }
    parts.join(" ")
}

/// Ask for scans; without `host` of every host that can be scanned.
fn request_scan(profile: String, host: Option<String>, reload: RwSignal<u32>) {
    let toasts = use_toasts();
    let mut body = json!({ "profile": profile });
    if let Some(h) = host {
        body["agent_ids"] = json!([h]);
    }
    spawn_local(async move {
        match api::send::<ScansRequested, _>("POST", "/benchmarks/scans", Some(&body)).await {
            Ok(r) if r.queued > 0 => toasts.ok(requested_text(&r)),
            Ok(r) => toasts.error(requested_text(&r)),
            Err(e) => toasts.error(e.message),
        }
        reload.update(|n| *n += 1);
    });
}

/// Why a host cannot be scanned, in a few words.
fn not_ready(openscap: Option<bool>) -> &'static str {
    match openscap {
        None => "Agent too old",
        Some(false) => "OpenSCAP not installed",
        Some(true) => "No CIS content",
    }
}

fn host_row(h: BenchmarkHost) -> impl IntoView {
    let state = match (h.active.as_deref(), h.ready) {
        (Some("running"), _) => badge("badge info", "Scanning"),
        (Some(_), _) => badge("badge info", "Queued"),
        (None, false) => badge("badge warn", not_ready(h.openscap)),
        (None, true) if h.last_error.is_some() => badge("badge bad", "Last scan failed"),
        _ => ().into_any(),
    };
    let number = |n: Option<i64>| n.map(thousands).unwrap_or_default();
    view! {
        <tr>
            <td><a href=format!("/hosts/{}?tab=benchmark", h.agent_id)><strong>{h.hostname}</strong></a>
                <div class="muted small">{h.os_name}</div></td>
            <td>{score_badge(h.score)}</td>
            <td class="num">{number(h.failed.map(i64::from))}</td>
            <td class="num hide-sm">{number(h.failed_high)}</td>
            <td class="num hide-md">{number(h.passed.map(i64::from))}</td>
            <td class="muted hide-sm">{h.scanned_at.as_deref().map(|t| ago(Some(t)))}</td>
            <td title=h.last_error>{state}</td>
        </tr>
    }
}

#[component]
pub fn BenchmarksPage() -> impl IntoView {
    let session = use_session();
    let profile = default_profile();
    let search = RwSignal::new(String::new());
    let status = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let rules_offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let confirming = RwSignal::new(false);
    Effect::new(move || {
        profile.track();
        offset.set(0);
        rules_offset.set(0);
    });
    let summary = LocalResource::new(move || {
        reload.track();
        let url = format!("/benchmarks/summary?profile={}", profile.get());
        async move { api::get::<BenchmarkSummary>(&url).await }
    });
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!(
            "/benchmarks/hosts?limit={PAGE}&offset={}&profile={}",
            offset.get(),
            profile.get()
        );
        for (key, value) in [("search", search.get()), ("status", status.get())] {
            if !value.is_empty() {
                url.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        async move { api::get::<Page<BenchmarkHost>>(&url).await }
    });
    let rules = LocalResource::new(move || {
        reload.track();
        let url = format!(
            "/benchmarks/rules?limit=10&offset={}&profile={}",
            rules_offset.get(),
            profile.get()
        );
        async move { api::get::<Page<FailedRule>>(&url).await }
    });
    use_live().on(&[live::HOSTS], 10, move || reload.update(|n| *n += 1));
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    let rules_total =
        Signal::derive(move || rules.get().and_then(Result::ok).map_or(0, |p| p.total));
    let ready = Signal::derive(move || {
        summary
            .get()
            .and_then(Result::ok)
            .map_or(0, |s| s.hosts_ready)
    });
    let scanned = Signal::derive(move || {
        summary
            .get()
            .and_then(Result::ok)
            .map_or(0, |s| s.hosts_scanned)
    });
    // Drawn again only when the schedule changed, not on every refresh: that
    // would undo a choice not saved yet.
    let schedule = Memo::new(move |_| summary.get().and_then(Result::ok).map(|s| s.schedule));
    let can_scan = move || session.can("benchmarks.scan");
    view! {
        <PageHeader title="CIS Benchmarks" subtitle="How far hosts follow the CIS recommendations, checked with OpenSCAP. Nothing is changed on a host.">
            <Show when=can_scan>
                <button type="button" class="primary" disabled=move || ready.get() == 0 on:click=move |_| confirming.set(true)>
                    <Icon name="play" class="icon sm"/>"Scan all hosts"</button>
            </Show>
        </PageHeader>
        <ConfirmDialog open=confirming title="Scan all hosts?" confirm="Start scans"
            on_confirm=move |()| request_scan(profile.get_untracked(), None, reload)>
            <p>{move || format!("A scan starts on {} that can be scanned. It reads settings and files for a few minutes, longer on hosts with many files, with low priority. A patch job waits while a scan runs on its host.",
                hosts_text(ready.get().max(0) as u64))}</p>
        </ConfirmDialog>
        <div class="toolbar"><Segmented label="Profile" value=profile options=PROFILES/></div>
        {move || match summary.get() {
            None => stat_skeletons(4).into_any(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(s)) => {
                let missing = s.hosts - s.hosts_ready;
                let missing_tone = if missing > 0 { "warn" } else { "" };
                view! {
                    <div class="tiles">
                        <StatCard icon="shield-check" label="Average score" value=s.average_score.map(|v| format!("{v:.1}"))
                            tone=s.average_score.map_or("", tone) hint="of 100"/>
                        <StatCard icon="server" label="Hosts scanned" value=Some(thousands(s.hosts_scanned))
                            hint=format!("of {}", thousands(s.hosts))/>
                        <StatCard icon="activity" label="Scans on the way" value=Some(thousands(s.active))/>
                        <StatCard icon="alert" label="Cannot be scanned" value=Some(thousands(missing))
                            tone=missing_tone hint="OpenSCAP or its content is missing"/>
                    </div>
                }
                .into_any()
            }
        }}
        <h2 class="section-title">"Hosts"</h2>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search host"/>
            <FilterDropdown label="Status" value=status offset=offset options=options(&[
                ("", "All hosts"), ("scanned", "With a result"), ("not_scanned", "Without a result"),
                ("failed", "Last scan failed"), ("not_ready", "Cannot be scanned")])/>
        </div>
        <DataTable label="Hosts" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Score"</th><th scope="col" class="num">"Failed"</th>
                <th scope="col" class="num hide-sm">"High severity"</th><th scope="col" class="num hide-md">"Passed"</th>
                <th scope="col" class="hide-sm">"Scanned"</th><th scope="col">"State"</th></tr></thead>
            <tbody>{move || table_rows(list.get().map(|r| r.map(|p| p.items)), 7, "No host matches.", host_row)}</tbody>
        </DataTable>
        <p class="muted small">"Hosts need the packages for OpenSCAP and the SCAP Security Guide. "
            <a href=DOCS target="_blank" rel="noopener noreferrer">"What to install per system"</a></p>
        <h2 class="section-title">"Rules that fail most"</h2>
        <DataTable label="Rules that fail most" footer=view! { <Pager total=rules_total offset=rules_offset limit=10/> }.into_any()>
            <thead><tr><th scope="col">"Rule"</th><th scope="col">"Severity"</th><th scope="col" class="num">"Hosts"</th></tr></thead>
            <tbody>{move || table_rows(rules.get().map(|r| r.map(|p| p.items)), 3, "No failed rule. Results appear after the first scan.", move |r| view! {
                <tr>
                    <td>{rule_title(&r.title, r.section.as_deref(), &r.rule_id)}</td>
                    <td>{severity_badge(Some(&r.severity))}</td>
                    <td class="num">{format!("{} of {}", thousands(r.hosts), thousands(scanned.get()))}</td>
                </tr>
            })}</tbody>
        </DataTable>
        {move || schedule.get().filter(|_| session.can_shared("benchmarks.scan")).map(|s| view! { <ScheduleCard current=s reload=reload/> })}
    }
}

fn rule_title(title: &str, section: Option<&str>, id: &str) -> impl IntoView + use<> {
    let section = section.map(|s| format!("CIS {s}, "));
    let (title, id) = (title.to_owned(), id.to_owned());
    view! { <strong>{title}</strong><div class="muted small">{section}<code>{id}</code></div> }
}

#[component]
fn ScheduleCard(current: Option<BenchmarkSchedule>, reload: RwSignal<u32>) -> impl IntoView {
    let toasts = use_toasts();
    let days = RwSignal::new(
        current
            .as_ref()
            .map_or("0".to_owned(), |s| s.interval_days.to_string()),
    );
    let profile = RwSignal::new(current.map_or_else(|| PROFILES[0].0.to_owned(), |s| s.profile));
    let busy = RwSignal::new(false);
    let save = move |e: web_sys::SubmitEvent| {
        e.prevent_default();
        let schedule = match days.get_untracked().parse::<i32>() {
            Ok(n) if n > 0 => Some(BenchmarkSchedule {
                profile: profile.get_untracked(),
                interval_days: n,
            }),
            _ => None,
        };
        busy.set(true);
        spawn_local(async move {
            let body = json!({ "schedule": schedule });
            match api::send::<(), _>("PUT", "/benchmarks/schedule", Some(&body)).await {
                Ok(()) => {
                    toasts.ok(if schedule.is_some() {
                        "Schedule saved. Due hosts are scanned within a few minutes."
                    } else {
                        "Automatic scans are off."
                    });
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
            busy.set(false);
        });
    };
    view! {
        <section class="card">
            <h2>"Automatic scans"</h2>
            <form class="form-grid" on:submit=save>
                <div class="form-row">
                    <label>"Scan each host"
                        <select prop:value=move || days.get() on:change=move |e| days.set(event_target_value(&e))>
                            <option value="0">"Never"</option>
                            <option value="1">"Every day"</option>
                            <option value="7">"Every week"</option>
                            <option value="30">"Every 30 days"</option>
                            <option value="90">"Every 90 days"</option>
                        </select></label>
                    <label>"Profile"
                        <select prop:value=move || profile.get() on:change=move |e| profile.set(event_target_value(&e))>
                            {PROFILES.iter().map(|(v, l)| view! { <option value=*v>{*l}</option> }).collect_view()}
                        </select></label>
                </div>
                <div class="form-actions"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
            </form>
        </section>
    }
}

fn result_badge(result: &str) -> AnyView {
    match result {
        "pass" => badge("badge ok", "Passed"),
        "fail" => badge("badge bad", "Failed"),
        _ => badge("badge warn", "Not decided"),
    }
}

fn score_chart(scans: &[BenchmarkScan]) -> Option<AnyView> {
    // Oldest first.
    let points: Vec<(f64, String, f64)> = scans
        .iter()
        .rev()
        .filter_map(|s| {
            let at = s.finished_at.as_deref()?;
            Some((epoch_ms(at)?, at.chars().take(10).collect(), s.score?))
        })
        .collect();
    (points.len() > 1).then(|| {
        let x: Vec<f64> = points.iter().map(|p| p.0).collect();
        let labels: Vec<String> = points.iter().map(|p| p.1.clone()).collect();
        let series = vec![Series {
            name: "Score".into(),
            slot: 1,
            values: points.iter().map(|p| Some(p.2)).collect(),
        }];
        view! {
            <section class="card"><h2>"Score over time"</h2>
                <LineChart label="Benchmark score over time" suffix="%" x=x x_labels=labels series=series/>
            </section>
        }
        .into_any()
    })
}

/// The CIS benchmark tab of a host.
#[component]
pub fn BenchmarkTab(id: String) -> impl IntoView {
    let session = use_session();
    let profile = default_profile();
    let reload = RwSignal::new(0u32);
    let show = RwSignal::new("fail".to_owned());
    let id = StoredValue::new(id);
    let data = LocalResource::new(move || {
        reload.track();
        let url = format!(
            "/hosts/{}/benchmark?profile={}",
            api::enc(&id.get_value()),
            profile.get()
        );
        async move { api::get::<HostBenchmark>(&url).await }
    });
    use_live().on(&[live::HOSTS], 10, move || reload.update(|n| *n += 1));
    let rules = Memo::new(move |_| data.get().and_then(Result::ok).map(|d| d.rules));
    view! {
        <div class="toolbar">
            <Segmented label="Profile" value=profile options=PROFILES/>
            {move || {
                let d = data.get().and_then(Result::ok)?;
                let busy = d.scans.first().is_some_and(|s| matches!(s.status.as_str(), "queued" | "running"));
                (d.ready && session.can("benchmarks.scan")).then(|| view! {
                    <button type="button" class="primary" disabled=busy
                        on:click=move |_| request_scan(profile.get_untracked(), Some(id.get_value()), reload)>
                        <Icon name="play" class="icon sm"/>{if busy { "Scan on the way" } else { "Scan now" }}</button>
                })
            }}
        </div>
        {move || match data.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(d)) => {
                let notice = (!d.ready).then(|| view! {
                    <div class="notice warn">{format!("This host cannot be scanned: {}. ", match d.openscap {
                        None => "its agent is too old",
                        Some(false) => "OpenSCAP is not installed",
                        Some(true) => "there is no benchmark content for its system",
                    })}<a href=DOCS target="_blank" rel="noopener noreferrer">"What to install"</a></div>
                });
                let last = d.scans.first().cloned();
                let failure = last.filter(|s| s.status == "failed").and_then(|s| s.error)
                    .map(|e| view! { <div class="notice warn">{format!("The last scan failed: {e}")}</div> });
                let chart = score_chart(&d.scans);
                let result = match d.scans.into_iter().find(|s| s.status == "completed") {
                    None => view! {
                        <section class="card"><EmptyState icon="shield-check" title="No result yet"
                            text="A scan checks this host against the CIS recommendations and changes nothing."/></section>
                    }.into_any(),
                    Some(s) => {
                        let n = |v: Option<i32>| v.map(|v| thousands(v.into()));
                        view! {
                            <p class="muted">{s.benchmark.clone()}{s.content_version.clone().map(|v| format!(", content {v}"))}
                                ". Scanned "{ago(s.finished_at.as_deref())}
                                {s.requested_by.clone().map_or(" by the schedule".to_owned(), |u| format!(", requested by {u}"))}"."</p>
                            <div class="tiles">
                                <StatCard icon="shield-check" label="Score" value=s.score.map(|v| format!("{v:.1}"))
                                    tone=s.score.map_or("", tone) hint="of 100, as OpenSCAP computes it"/>
                                <StatCard icon="alert" label="Failed" value=n(s.failed)/>
                                <StatCard icon="check-circle" label="Passed" value=n(s.passed)/>
                                <StatCard icon="search" label="Not decided" value=n(s.unclear)
                                    hint=s.not_applicable.map(|v| format!("{v} rules do not apply")).unwrap_or_default()/>
                            </div>
                            {chart}
                        }.into_any()
                    }
                };
                view! { {notice}{failure}{result} }.into_any()
            }
        }}
        <Show when=move || rules.get().is_some_and(|r| !r.is_empty())>
            <h2 class="section-title">"Rules"</h2>
            <div class="toolbar"><Segmented label="Result" value=show options=&[("fail", "Failed"), ("unclear", "Not decided"), ("pass", "Passed")]/></div>
            <DataTable label="Rules">
                <thead><tr><th scope="col">"Rule"</th><th scope="col">"Severity"</th><th scope="col" class="hide-sm">"Result"</th>
                    <th scope="col" class="hide-sm">"Since"</th></tr></thead>
                <tbody>{move || {
                    let shown = show.get();
                    let list: Vec<BenchmarkRule> = rules.get().unwrap_or_default().into_iter().filter(|r| r.result == shown).collect();
                    table_rows(Some(Ok::<_, api::ApiError>(list)), 4, "None.", |r| view! {
                        <tr>
                            <td>{rule_title(&r.title, r.section.as_deref(), &r.rule_id)}</td>
                            <td>{severity_badge(Some(&r.severity))}</td>
                            <td class="hide-sm">{result_badge(&r.result)}</td>
                            <td class="muted hide-sm">{ago(Some(&r.since))}</td>
                        </tr>
                    })
                }}</tbody>
            </DataTable>
        </Show>
    }
}
