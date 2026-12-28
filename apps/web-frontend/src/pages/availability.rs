//! Availability (SLA): uptime of servers, of websites and ports, and of
//! applications against a target, by month, with the same figures as PDF and CSV.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

use crate::api;
use crate::app::use_session;
use crate::components::{
    DataTable, FilterDropdown, Icon, PageHeader, Pager, StatCard, TabNavigation, badge, capital,
    error_box, now_ms, options, stat_skeletons, table_rows, thousands,
};
use crate::pages::compliance::{Scope, ScopeFilters, TARGETS};
use crate::pages::servers::addresses;
use crate::types::{ApplicationAvailability, AvailabilityItem, AvailabilityReport};

const ROWS: i64 = 25;
const DAY_MS: f64 = 86_400_000.0;
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// `2026-12-28` in UTC.
fn day(ms: f64) -> String {
    let text = String::from(js_sys::Date::new(&ms.into()).to_iso_string());
    text.get(..10).unwrap_or_default().to_owned()
}

/// The last 13 months, as `2026-12` and `December 2026`, then sliding periods.
fn periods() -> Vec<(String, String)> {
    let now = js_sys::Date::new(&now_ms().into());
    let this = now.get_utc_full_year() * 12 + now.get_utc_month();
    let mut all: Vec<_> = (0..13)
        .map(|back| {
            let (y, m) = ((this - back) / 12, (this - back) % 12);
            (
                format!("{y}-{:02}", m + 1),
                format!("{} {y}", MONTHS[m as usize]),
            )
        })
        .collect();
    for n in ["30", "90"] {
        all.push((n.into(), format!("Last {n} days")));
    }
    all
}

/// First and last day of a choice of [`periods`].
fn bounds(period: &str) -> (String, String) {
    let today = now_ms();
    let Some((y, m)) = period
        .split_once('-')
        .and_then(|(y, m)| Some((y.parse::<i32>().ok()?, m.parse::<i32>().ok()?)))
    else {
        let days = period.parse::<f64>().unwrap_or(30.0);
        return (day(today - (days - 1.0) * DAY_MS), day(today));
    };
    // The month after `m`, which counts from 1.
    let next = js_sys::Date::utc(f64::from(y), f64::from(m));
    (format!("{period}-01"), day((next - DAY_MS).min(today)))
}

/// Three decimals, never rounded up to a target that was missed.
pub(crate) fn percent(p: Option<f64>) -> String {
    p.map_or_else(
        || "Not measured".into(),
        |p| {
            let text = format!("{:.3}", (p * 1000.0 + 1e-6).floor() / 1000.0);
            format!("{}%", text.trim_end_matches('0').trim_end_matches('.'))
        },
    )
}

fn length(secs: f64) -> String {
    let s = secs.round() as i64;
    match s {
        0 => "None".into(),
        1..60 => format!("{s} s"),
        60..3600 if s % 60 == 0 => format!("{} min", s / 60),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        3600..86_400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

/// One mark for each day.
fn strip(i: &AvailabilityItem, first: f64, target: f64) -> impl IntoView + use<> {
    let missed = i.days.iter().flatten().filter(|p| **p < target).count();
    let measured = i.days.iter().flatten().count();
    let label = format!("{missed} of {measured} measured days below the target");
    view! {
        <div class="days" role="img" aria-label=label>
            {i.days.iter().enumerate().map(|(n, p)| {
                let class = match p {
                    None => "",
                    Some(p) if *p >= target => "ok",
                    Some(p) if *p >= 95.0 => "warn",
                    Some(_) => "bad",
                };
                let title = format!("{}: {}", day(first + n as f64 * DAY_MS), percent(*p));
                view! { <i class=class title=title></i> }
            }).collect_view()}
        </div>
    }
}

fn state_badge(status: &str) -> AnyView {
    match status {
        "met" => badge("badge ok", "Met"),
        "missed" => badge("badge bad", "Missed"),
        _ => badge("badge", "Not measured"),
    }
}

/// How much of the period was measured, if that is not all of it.
fn partly(measured: f64) -> Option<String> {
    (measured < 99.0).then(|| {
        if measured < 1.0 {
            "<1% measured".to_owned()
        } else {
            format!("{:.0}% measured", measured.floor())
        }
    })
}

/// `ips`: with a column for addresses, which only servers have.
fn row(i: AvailabilityItem, first: f64, target: f64, ips: bool) -> impl IntoView {
    let name = match i.kind.as_str() {
        "host" => {
            view! { <a href=format!("/hosts/{}?tab=metrics", i.id)>{i.name.clone()}</a> }.into_any()
        }
        _ => view! { <a href="/aiops/external">{i.name.clone()}</a> }.into_any(),
    };
    let about = match &i.environment {
        Some(e) => format!("{}, {e}", capital(&i.kind)),
        None => capital(&i.kind),
    };
    let state = state_badge(&i.status);
    let partly = i.uptime.and_then(|_| partly(i.measured_percent));
    let belongs = (!i.applications.is_empty()).then(|| i.applications.join(", "));
    let allowed = i
        .uptime
        .map(|_| format!("{} allowed", length(i.allowed_secs)));
    let outages = i.outages.filter(|n| *n > 0).map(|n| match n {
        1 => "1 outage".to_owned(),
        n => format!("{} outages", thousands(n)),
    });
    let planned = (i.planned_secs >= 1.0).then(|| format!("{} planned", length(i.planned_secs)));
    let known = i.uptime.is_some();
    view! {
        <tr>
            <td class="desc">{name}<div class="muted small">{about}{belongs.map(|b| format!(" · {b}"))}</div></td>
            {ips.then(|| view! { <td>{if i.kind == "host" { addresses(&i.addresses) } else { ().into_any() }}</td> })}
            <td class="tnum"><strong>{percent(i.uptime)}</strong>{partly.map(|t| view! { <div class="muted small nowrap">{t}</div> })}</td>
            <td>{state}</td>
            <td class="tnum nowrap">{if known { length(i.down_secs) } else { "–".into() }}
                <div class="muted small">{[outages, planned, allowed].into_iter().flatten().collect::<Vec<_>>().join(", ")}</div></td>
            <td class="hide-md">{strip(&i, first, target)}</td>
        </tr>
    }
}

/// Kinds that an application consists of, such as `2 servers, 1 website`.
fn consists_of(a: &ApplicationAvailability) -> String {
    let text = |n: usize, one: &str, many: &str| match n {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    };
    [
        text(a.hosts, "server", "servers"),
        text(a.checks, "website or port", "websites and ports"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(", ")
}

#[component]
pub fn AvailabilityPage() -> impl IntoView {
    let session = use_session();
    let scope = Scope::new();
    let choices = periods();
    let period = RwSignal::new(choices[0].0.clone());
    let target = RwSignal::new("99.9".to_owned());
    let offset = RwSignal::new(0i64);
    let sees_applications = !session.limited();
    let mut tabs = vec![
        ("hosts", "Servers".to_owned()),
        ("checks", "Websites & ports".to_owned()),
    ];
    if sees_applications {
        tabs.push(("applications", "Applications".to_owned()));
    }
    let asked = use_query_map().with_untracked(|q| q.get("view"));
    let first_tab = tabs
        .iter()
        .find(|(k, _)| Some(*k) == asked.as_deref())
        .map_or("hosts", |(k, _)| k);
    let tab = RwSignal::new(first_tab.to_owned());
    // Id and name of the application whose parts are shown.
    let application = RwSignal::new(None::<(String, String)>);
    let grouped = Memo::new(move |_| tab.get() == "applications");
    let time = move || {
        let (from, to) = bounds(&period.get());
        format!("from={from}&to={to}&target={}", target.get())
    };
    let query = Memo::new(move |_| {
        let which = match (tab.get().as_str(), application.get()) {
            ("hosts", _) => format!("&show=hosts{}", scope.query()),
            ("checks", _) => "&show=checks".to_owned(),
            (_, Some((id, _))) => format!("&application_id={}", api::enc(&id)),
            _ => "&show=applications".to_owned(),
        };
        format!("{}{which}", time())
    });
    Effect::new(move || {
        query.track();
        offset.set(0);
    });
    Effect::new(move || {
        tab.track();
        application.set(None);
    });
    // The parts are listed, except where applications are.
    let listed = Memo::new(move |_| !grouped.get() || application.with(Option::is_some));
    let report = LocalResource::new(move || {
        let url = format!(
            "/availability?{}&limit={ROWS}&offset={}",
            query.get(),
            offset.get()
        );
        async move { api::get::<AvailabilityReport>(&url).await }
    });
    let applications = LocalResource::new(move || {
        let url = grouped
            .get()
            .then(|| format!("/availability/applications?{}", time()));
        async move {
            match url {
                Some(url) => Some(api::get::<Vec<ApplicationAvailability>>(&url).await),
                None => None,
            }
        }
    });
    let total = Signal::derive(move || report.get().and_then(Result::ok).map_or(0, |r| r.total));
    let rows = move || {
        report.get().map(|r| {
            r.map(|r| {
                let first = js_sys::Date::parse(&r.from);
                let target = r.target;
                r.items
                    .into_iter()
                    .map(|i| (i, first, target))
                    .collect::<Vec<_>>()
            })
        })
    };
    let file = move |format: &str| {
        format!(
            "/api/v1/reports/availability?format={format}&{}",
            query.get()
        )
    };
    let tabs = StoredValue::new(tabs);
    view! {
        <PageHeader title="Availability (SLA)" subtitle="For how long servers, websites and ports were up, against your target.">
            <Show when=move || session.can("reports.read")>
                <a class="button primary" href=move || file("pdf") download=""><Icon name="download" class="icon sm"/>"Download PDF"</a>
                <a class="button" href=move || file("csv") download=""><Icon name="download" class="icon sm"/>"CSV"</a>
            </Show>
        </PageHeader>
        <TabNavigation tabs=Signal::derive(move || tabs.get_value()) active=tab label="What is shown"/>
        <div class="toolbar">
            <FilterDropdown label="Period" value=period options=Signal::derive(move || choices.clone())/>
            <FilterDropdown label="Target" value=target options=options(TARGETS)/>
            {move || (tab.get() == "hosts").then(|| view! { <ScopeFilters scope=scope/> })}
        </div>
        {move || match report.get() {
            None => stat_skeletons(4),
            Some(Err(e)) => error_box(&e),
            Some(Ok(r)) => {
                let t = r.totals;
                let bad = if t.missed > 0 { "bad" } else { "" };
                view! {
                    <div class="tiles">
                        <StatCard icon="activity" label="Uptime of all together" value=Some(percent(t.uptime))/>
                        <StatCard icon="check-circle" label="Target met" value=Some(thousands(t.met)) tone="ok"/>
                        <StatCard icon="x-circle" label="Target missed" value=Some(thousands(t.missed)) tone=bad/>
                        <StatCard icon="info" label="Not measured" value=Some(thousands(t.not_measured))/>
                    </div>
                }.into_any()
            }
        }}
        <Show when=move || grouped.get() && !listed.get()>
            <DataTable label="Availability of applications">
                <thead><tr><th scope="col">"Application"</th><th scope="col">"Uptime"</th><th scope="col">"Target"</th>
                    <th scope="col">"Lowest part"</th><th scope="col">"Downtime"</th></tr></thead>
                <tbody>{move || table_rows(applications.get().flatten(), 5, "No applications yet. Add them on the page Applications.", move |a| {
                    let pick = (a.id.clone(), a.name.clone());
                    let missed = (a.totals.missed > 0).then(|| format!("{} of {} parts missed it", a.totals.missed, a.hosts + a.checks));
                    let known = a.totals.uptime.is_some();
                    let about = match consists_of(&a) {
                        t if t.is_empty() => "Nothing with an uptime".to_owned(),
                        t => t,
                    };
                    view! {
                        <tr>
                            <td class="desc"><button type="button" class="link" on:click=move |_| application.set(Some(pick.clone()))>{a.name.clone()}</button>
                                <div class="muted small">{about}</div></td>
                            <td class="tnum"><strong>{percent(a.totals.uptime)}</strong></td>
                            <td>{state_badge(&a.status)}{missed.map(|m| view! { <div class="muted small">{m}</div> })}</td>
                            <td class="tnum">{percent(a.worst)}</td>
                            <td class="tnum nowrap">{if known { length(a.totals.down_secs) } else { "–".into() }}</td>
                        </tr>
                    }
                })}</tbody>
            </DataTable>
        </Show>
        <Show when=move || listed.get()>
            {move || application.get().map(|(_, name)| view! {
                <div class="card-head section-title"><h2>{name}</h2>
                    <button type="button" class="link" on:click=move |_| application.set(None)>"All applications"</button></div>
            })}
            {move || {
                let ips = tab.get() != "checks";
                view! {
                    <DataTable label="Availability" footer=view! { <Pager total=total offset=offset limit=ROWS/> }.into_any()>
                        <thead><tr><th scope="col">"Name"</th>{ips.then(|| view! { <th scope="col">"IP"</th> })}<th scope="col">"Uptime"</th><th scope="col">"Target"</th>
                            <th scope="col">"Downtime"</th><th scope="col" class="hide-md">"By day"</th></tr></thead>
                        <tbody>{move || table_rows(rows(), if ips { 6 } else { 5 }, "Nothing to show in this selection.", move |(i, first, target)| row(i, first, target, ips))}</tbody>
                    </DataTable>
                }
            }}
        </Show>
        <p class="muted small">{move || report.get().and_then(Result::ok).filter(|_| tab.get() != "checks").map(|r| match r.since {
            Some(d) => format!("Servers are measured since {d}. "),
            None => "No server was measured in this selection yet. ".to_owned(),
        })}"Days are in UTC. Time that was not measured counts neither as up nor as down, and downtime during maintenance or while Invoker patched a server is planned: it does not lower the uptime. Certificates and domains have an expiry date and no uptime."</p>
    }
}
