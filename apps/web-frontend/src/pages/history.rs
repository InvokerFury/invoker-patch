//! History of the monitoring: the fleet over time, the disks of a host by
//! day, and the problems that came and went.

use leptos::prelude::*;

use crate::api;
use crate::app::use_session;
use crate::components::{
    Column, DayColumns, EmptyState, Issue, LineChart, Segmented, Series, ago, badge, duration,
    epoch_ms, error_box, loading_block, severity_badge, thousands,
};
use crate::pages::aiops::{Periods, periods, rate_unit, window};
use crate::pages::compliance::Scope;
use crate::pages::short_time;
use crate::types::{FilesystemDay, FleetPoint, PastProblem, ProblemHistory};

const FIGURES: &[(&str, &str)] = &[
    ("use", "CPU & memory"),
    ("load", "Load"),
    ("net", "Network"),
    ("disk", "Disk traffic"),
    ("hosts", "Hosts"),
];
const PERIODS: &[(&str, &str)] = &[
    ("24h", "24 h"),
    ("7d", "7 days"),
    ("30d", "30 days"),
    ("90d", "90 days"),
];
const DAYS: &[(&str, &str)] = &[("7", "7 days"), ("30", "30 days"), ("90", "90 days")];

fn fleet_chart(points: &[FleetPoint], range: &str, figure: &str) -> impl IntoView + use<> {
    let (secs, bucket) = window(range);
    let ats: Vec<&str> = points.iter().map(|p| p.at.as_str()).collect();
    let Periods {
        x,
        labels,
        short,
        index,
    } = periods(&ats, secs, bucket.max(3600));
    let line = |name: &str, slot, scale: f64, f: fn(&FleetPoint) -> f64| Series {
        name: name.into(),
        slot,
        values: index
            .iter()
            .map(|i| i.map(|i| f(&points[i]) / scale))
            .collect(),
    };
    let max = |f: fn(&FleetPoint) -> f64| points.iter().map(f).fold(0.0, f64::max);
    let (label, unit, series) = match figure {
        "load" => (
            "Load of the hosts over time",
            "",
            vec![line("Mean load of a host", 1, 1.0, |p| p.load1)],
        ),
        "net" => {
            let (scale, unit) = rate_unit(max(|p| p.net_rx.max(p.net_tx)));
            (
                "Network traffic of all hosts over time",
                unit,
                vec![
                    line("Received", 1, scale, |p| p.net_rx),
                    line("Sent", 2, scale, |p| p.net_tx),
                ],
            )
        }
        "disk" => {
            let (scale, unit) = rate_unit(max(|p| p.disk_read.max(p.disk_write)));
            (
                "Disk traffic of all hosts over time",
                unit,
                vec![
                    line("Read", 1, scale, |p| p.disk_read),
                    line("Written", 2, scale, |p| p.disk_write),
                ],
            )
        }
        "hosts" => (
            "Hosts that sent figures over time",
            "",
            vec![line("Reporting hosts", 1, 1.0, |p| p.hosts as f64)],
        ),
        _ => (
            "Mean CPU and memory use of the hosts over time",
            "%",
            vec![
                line("CPU", 1, 1.0, |p| p.cpu),
                line("Memory", 2, 1.0, |p| p.memory),
            ],
        ),
    };
    let notes = index
        .iter()
        .filter(|_| figure != "hosts")
        .map(|i| i.map_or(String::new(), |i| format!("{} hosts", points[i].hosts)))
        .collect();
    let decimals = figure == "load";
    view! { <LineChart label=label suffix=unit decimals=decimals x=x x_labels=labels axis_labels=short series=series notes=notes/> }
}

/// The hosts over time, with a choice of the figure and the period.
#[component]
pub fn FleetHistory(
    #[prop(optional)] scope: Option<Scope>,
    reload: RwSignal<u32>,
    /// Over the whole width.
    #[prop(optional)]
    wide: bool,
) -> impl IntoView {
    let figure = RwSignal::new("use".to_owned());
    let range = RwSignal::new("24h".to_owned());
    let trend = LocalResource::new(move || {
        let (q, r) = (scope.map(|s| s.query()).unwrap_or_default(), range.get());
        // The longer charts hardly change within a minute.
        if r == "24h" {
            reload.track();
        }
        async move {
            let points = api::get::<Vec<FleetPoint>>(&format!("/aiops/metrics?range={r}{q}")).await;
            points.map(|p| (r, p))
        }
    });
    view! {
        <section class=if wide { "card c12" } else { "card c8" }>
            <div class="card-head"><h2>"History of all servers"</h2>
                <Segmented label="Period" value=range options=PERIODS/></div>
            <div class="figures"><Segmented label="Figure" value=figure options=FIGURES/></div>
            {move || match trend.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok((_, p))) if p.is_empty() => view! {
                    <EmptyState icon="activity" title="No figures in this period"
                        text="Agents of version 0.7 and later send them every minute."/>
                }.into_any(),
                Some(Ok((r, p))) => fleet_chart(&p, &r, &figure.get()).into_any(),
            }}
        </section>
    }
}

/// How full the disks of a host were, by day.
#[component]
pub fn DiskHistory(id: String) -> impl IntoView {
    let days = RwSignal::new("30".to_owned());
    let data = LocalResource::new(move || {
        let url = format!(
            "/hosts/{}/filesystems/history?days={}",
            api::enc(&id),
            days.get()
        );
        async move { api::get::<Vec<FilesystemDay>>(&url).await }
    });
    view! {
        <section class="card">
            <div class="card-head"><h2>"Fullest filesystems by day"</h2>
                <Segmented label="Period" value=days options=DAYS/></div>
            {move || match data.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(d)) if d.is_empty() => view! {
                    <EmptyState icon="layers" title="No day recorded yet" text="The use of every filesystem is noted once an hour and kept by day."/>
                }.into_any(),
                Some(Ok(d)) => disk_chart(&d).into_any(),
            }}
        </section>
    }
}

fn disk_chart(rows: &[FilesystemDay]) -> impl IntoView + use<> {
    let mut days: Vec<&str> = rows.iter().map(|r| r.day.as_str()).collect();
    days.sort_unstable();
    days.dedup();
    // The fullest first, as the server sorts them.
    let mut mounts: Vec<&str> = rows.iter().map(|r| r.mount_point.as_str()).collect();
    mounts.dedup();
    let series = mounts
        .iter()
        .zip(1..)
        .map(|(m, slot)| Series {
            name: (*m).to_owned(),
            slot,
            values: days
                .iter()
                .map(|d| {
                    let r = rows.iter().find(|r| r.mount_point == *m && r.day == *d)?;
                    let usable = (r.used_bytes + r.available_bytes) as f64;
                    (usable > 0.0).then(|| r.used_bytes as f64 * 100.0 / usable)
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    let one = (series.len() == 1)
        .then(|| view! { <p class="muted small"><code>{mounts[0].to_owned()}</code></p> });
    view! {
        {one}
        <LineChart label="Use of the fullest filesystems by day" suffix="%"
            x=days.iter().map(|d| epoch_ms(d).unwrap_or(0.0)).collect()
            x_labels=days.iter().map(|d| (*d).to_owned()).collect()
            axis_labels=days.iter().map(|d| d.get(5..).unwrap_or(d).to_owned()).collect()
            series=series/>
    }
}

/// Problems of the monitoring by day, and the newest ones with how long they
/// lasted. Nothing for a user who may not read alerts.
#[component]
pub fn Problems(
    tick: RwSignal<u32>,
    #[prop(optional, into)] agent_id: Option<String>,
) -> impl IntoView {
    let session = use_session();
    if !session.can("notifications.read") {
        return ().into_any();
    }
    let one_host = agent_id.is_some();
    let days = RwSignal::new("30".to_owned());
    let data = LocalResource::new(move || {
        tick.track();
        let host = agent_id
            .as_deref()
            .map(|id| format!("&agent_id={}", api::enc(id)))
            .unwrap_or_default();
        let url = format!("/alerts/history?days={}{host}", days.get());
        async move { api::get::<ProblemHistory>(&url).await }
    });
    // Redraw only when something changed, so that a tooltip stays.
    let data = Memo::new(move |_| data.get());
    let short = |day: &str| day.get(5..).unwrap_or(day).to_owned();
    view! {
        <h2 class="section-title">"Problem history"</h2>
        <div class="dash">
            <section class="card c6">
                <div class="card-head"><h2>"Problems by day"</h2>
                    <Segmented label="Period" value=days options=DAYS/></div>
                {move || match data.get() {
                    None => loading_block(),
                    Some(Err(e)) => error_box(&e),
                    Some(Ok(h)) if h.total == 0 => view! {
                        <EmptyState icon="check" title="No problem in this period"/>
                    }.into_any(),
                    Some(Ok(h)) => view! {
                        <DayColumns label=format!("{} problems by day", h.total)
                            columns=h.days.iter().map(|d| Column { label: short(&d.day), severe: d.severe, other: d.other }).collect()/>
                    }.into_any(),
                }}
            </section>
            <section class="card c6">
                <div class="card-head"><h2>"Latest problems"</h2>
                    {(!one_host).then(|| view! { <a class="more" href="/notifications?category=monitoring&state=all">"All alerts"</a> })}</div>
                {move || match data.get() {
                    None => loading_block(),
                    Some(Err(e)) => error_box(&e),
                    Some(Ok(h)) if h.problems.is_empty() => view! {
                        <EmptyState icon="check" title="No problem in this period"/>
                    }.into_any(),
                    Some(Ok(h)) => view! {
                        <ul class="list">{h.problems.iter().take(6).map(past_problem).collect_view()}</ul>
                        {(h.total > 6).then(|| view! { <p class="muted small">{format!("The newest 6 of {}.", thousands(h.total))}</p> })}
                    }.into_any(),
                }}
            </section>
        </div>
    }
    .into_any()
}

fn past_problem(p: &PastProblem) -> impl IntoView + use<> {
    let href = Issue {
        id: p.id,
        kind: &p.kind,
        agent_id: p.agent_id.as_deref(),
        cve_id: None,
        patch_job_id: None,
        details: &p.details,
    }
    .href();
    let lasted = duration(Some(&p.created_at), p.resolved_at.as_deref());
    view! {
        <li>
            {severity_badge(Some(&p.severity))}
            <div class="grow">
                <a class="line" href=href title=p.title.clone()>{p.title.clone()}</a>
                <span class="muted small line" title=format!("{} UTC", short_time(&p.created_at))>"Began "{ago(Some(&p.created_at))}
                    {p.resolved_at.is_some().then(|| format!(", lasted {lasted}"))}</span>
            </div>
            {if p.resolved_at.is_some() { badge("badge", "Over") } else { badge("badge warn", "Not over") }}
        </li>
    }
}
