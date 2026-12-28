//! Resource metrics: the whole fleet, and one host.

use leptos::prelude::*;

use crate::api;
use crate::app::use_session;
use crate::components::{
    DataTable, Donut, EmptyState, Figure, FilterDropdown, HBar, HBars, LineChart, PageHeader,
    Pager, SearchInput, Segmented, Series, Slice, SortTh, StatCard, ago, badge, capital, epoch_ms,
    error_box, loading_block, now_ms, options, stat_skeletons, strip, table_rows, thousands,
};
use crate::live::every;
use crate::pages::compliance::{Scope, ScopeFilters};
use crate::pages::devices::{self, DevicePanel, Kind, name_button};
use crate::pages::history::{DiskHistory, FleetHistory, Problems};
use crate::pages::hosts::bytes;
use crate::pages::short_time;
use crate::types::{
    FilesystemForecast, FilesystemUsage, FillingFilesystem, HostLoad, HostMetrics, HostPoint,
    MetricSample, MetricsOverview, Page,
};

const PAGE: i64 = 25;

/// Length and point width in seconds of the periods the API offers.
pub(crate) fn window(range: &str) -> (i64, i64) {
    match range {
        "1h" => (3600, 60),
        "6h" => (6 * 3600, 300),
        "7d" => (7 * 86_400, 3600),
        "30d" => (30 * 86_400, 6 * 3600),
        "90d" => (90 * 86_400, 86_400),
        _ => (86_400, 900),
    }
}

fn level_badge(level: &str) -> AnyView {
    match level {
        "ok" => badge("badge ok", "Normal"),
        "warning" => badge("badge warn", "Warning"),
        "critical" => badge("badge bad", "Critical"),
        "stale" => badge("badge warn", "No recent data"),
        _ => badge("badge", "Not reporting"),
    }
}

/// The colour that goes with a use in percent, by the limits of the server.
pub(crate) fn tone(percent: f64) -> &'static str {
    if percent >= 90.0 {
        "bad"
    } else if percent >= 80.0 {
        "warn"
    } else {
        "ok"
    }
}

/// Rounded down, so that 89.6 does not read as the 90 of a critical host.
fn meter(percent: Option<f64>, note: Option<String>) -> AnyView {
    match percent {
        None => view! { <span class="muted">"No data"</span> }.into_any(),
        Some(p) => view! {
            <div class="meter"><div class=format!("bar tone-{}", match tone(p) { "ok" => "calm", t => t }) aria-hidden="true">
                <span style:width=format!("{:.1}%", p.clamp(0.0, 100.0))></span></div>
                <span class="tnum">{format!("{:.0}%", p.floor())}</span></div>
            {note.map(|n| view! { <div class="muted small">{n}</div> })}
        }
        .into_any(),
    }
}

/// Every period between the start and the end of the chart, so that times
/// without samples show as a gap.
pub(crate) struct Periods {
    pub x: Vec<f64>,
    pub labels: Vec<String>,
    /// The time of day, or the day in longer charts.
    pub short: Vec<String>,
    /// The point of each period, if there is one.
    pub index: Vec<Option<usize>>,
}

pub(crate) fn periods(ats: &[&str], secs: i64, bucket: i64) -> Periods {
    let step = bucket as f64 * 1000.0;
    let slot = |ms: f64| (ms / step).floor() as i64;
    let slots: Vec<i64> = ats
        .iter()
        .map(|a| slot(epoch_ms(a).unwrap_or(0.0)))
        .collect();
    // The clock of the browser may differ from the server's.
    let end = slots.last().copied().unwrap_or(0).max(slot(now_ms()));
    let start = end - secs / bucket;
    let mut out = Periods {
        x: vec![],
        labels: vec![],
        short: vec![],
        index: vec![],
    };
    for s in start..=end {
        let found = slots.binary_search(&s).ok();
        // The period that has just begun may have no sample yet.
        if s == end && found.is_none() {
            continue;
        }
        let ms = s as f64 * step;
        out.x.push(ms);
        let iso = String::from(js_sys::Date::new(&ms.into()).to_iso_string());
        let time = short_time(&iso);
        let part = if secs <= 86_400 { 11..16 } else { 5..10 };
        out.short
            .push(time.get(part).unwrap_or_default().to_owned());
        out.labels.push(format!("{time} UTC"));
        out.index.push(found);
    }
    out
}

/// A unit for rates up to `max` bytes per second, and what one of it is.
pub(crate) fn rate_unit(max: f64) -> (f64, &'static str) {
    const K: f64 = 1024.0;
    if max >= K * K * K {
        (K * K * K, " GiB/s")
    } else if max >= K * K {
        (K * K, " MiB/s")
    } else if max >= K {
        (K, " KiB/s")
    } else {
        (1.0, " B/s")
    }
}

pub(crate) const RANGES: &[(&str, &str)] = &[
    ("1h", "1 h"),
    ("6h", "6 h"),
    ("24h", "24 h"),
    ("7d", "7 days"),
    ("30d", "30 days"),
    ("90d", "90 days"),
];

// ----------------------------------------------------------------- fleet

fn fleet_figures(o: &MetricsOverview) -> AnyView {
    let reporting = o.ok + o.warning + o.critical;
    let when = |n: i64, tone: &'static str| if n > 0 { tone } else { "" };
    let mean = |v: Option<f64>| v.map(|v| format!("{v:.0}%"));
    let figure = |label: &str, value, hint: String, tone| Figure {
        label: label.into(),
        value,
        hint,
        tone,
        href: None,
    };
    let short: Vec<String> = [
        (o.critical_cpu, "CPU"),
        (o.critical_memory, "memory"),
        (o.critical_disk, "disk"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{} {what}", thousands(*n)))
    .collect();
    strip(
        6,
        vec![
            figure(
                "Reporting hosts",
                Some(thousands(reporting)),
                match o.stale {
                    0 => format!("of {}", thousands(o.hosts)),
                    n => format!("of {}, {} without recent data", thousands(o.hosts), n),
                },
                when(o.stale, "warn"),
            ),
            figure("Mean CPU use", mean(o.cpu), "15 minutes".into(), ""),
            figure("Mean memory use", mean(o.memory), "now".into(), ""),
            figure(
                "At least 90% used",
                Some(thousands(o.critical)),
                match short.is_empty() {
                    true => "no host".into(),
                    false => short.join(", "),
                },
                when(o.critical, "bad"),
            ),
            figure(
                "At least 80% used",
                Some(thousands(o.warning)),
                "CPU, memory or disk".into(),
                when(o.warning, "warn"),
            ),
            figure(
                "Failed services",
                Some(thousands(o.failed_services)),
                "reported by systemd".into(),
                when(o.failed_services, "bad"),
            ),
        ],
    )
}

#[component]
pub fn AiopsPage() -> impl IntoView {
    let scope = Scope::new();
    let reload = RwSignal::new(0u32);
    every(60, move || reload.update(|n| *n += 1));
    let overview = LocalResource::new(move || {
        reload.track();
        let q = scope.query();
        async move { api::get::<MetricsOverview>(&format!("/aiops/overview?{q}")).await }
    });
    view! {
        <PageHeader title="Resource usage" subtitle="CPU, memory and disk use as the agents measure it.">
            <ScopeFilters scope=scope/>
        </PageHeader>
        {move || match overview.get() {
            None => stat_skeletons(6),
            Some(Err(e)) => error_box(&e),
            Some(Ok(o)) => view! {
                {fleet_figures(&o)}
            }.into_any(),
        }}
        <div class="dash">
        <section class="card c4">
            <div class="card-head"><h2>"Host state"</h2></div>
            {move || match overview.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(o)) if o.hosts == 0 => view! { <EmptyState icon="server" title="No hosts in this scope"/> }.into_any(),
                Some(Ok(o)) => view! { <Donut center="hosts" slices=vec![
                    Slice { label: "Normal", value: o.ok, tone: "ok", href: None },
                    Slice { label: "Warning", value: o.warning, tone: "warn", href: None },
                    Slice { label: "Critical", value: o.critical, tone: "bad", href: None },
                    Slice { label: "No recent data", value: o.stale, tone: "info", href: None },
                    Slice { label: "Not reporting", value: o.none, tone: "none", href: None },
                ]/> }.into_any(),
            }}
        </section>
        <FleetHistory scope=scope reload=reload/>
        </div>
        <HostTable scope=scope reload=reload/>
        <FillingTable scope=scope reload=reload/>
    }
}

/// When a filesystem is full, with the days it lies between.
fn full_when(f: Option<&FilesystemForecast>) -> AnyView {
    let plain = |t: &'static str| view! { <span class="muted">{t}</span> }.into_any();
    let Some(f) = f else {
        return plain("Not calculated yet");
    };
    match (f.status.as_str(), &f.full_at) {
        ("filling", Some(at)) => {
            let day =
                |t: &Option<String>| t.as_deref().and_then(|t| t.get(..10)).map(str::to_owned);
            let from = day(&f.full_earliest).unwrap_or_default();
            let between = match day(&f.full_latest) {
                Some(to) if to == from => from,
                Some(to) => format!("{from} to {to}"),
                None => format!("{from} or later"),
            };
            view! { {ago(Some(at))}<div class="muted small nowrap">{between}</div> }.into_any()
        }
        ("full", _) => plain("Full now"),
        ("not_soon", _) => plain("Not within 90 days"),
        ("unclear", _) => plain("Use varies too much to say"),
        _ => plain("Needs 8 full days of history"),
    }
}

fn growth(f: &FilesystemForecast) -> String {
    let per_day = f.growth_per_day.unwrap_or(0.0).max(0.0);
    format!("{} a day", bytes(per_day as u64))
}

/// Filesystems that are expected to be full, the first ones first.
#[component]
fn FillingTable(scope: Scope, reload: RwSignal<u32>) -> impl IntoView {
    const ROWS: i64 = 10;
    let offset = RwSignal::new(0i64);
    Effect::new(move || {
        scope.query();
        offset.set(0);
    });
    let list = LocalResource::new(move || {
        reload.track();
        let url = format!(
            "/aiops/forecasts?limit={ROWS}&offset={}{}",
            offset.get(),
            scope.query()
        );
        async move { api::get::<Page<FillingFilesystem>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <h2 class="section-title">"Filesystems that will be full"</h2>
        <p class="muted small">"Expected within 90 days from the growth of the last 30 days at most. The dates below are the 80% interval."</p>
        <DataTable label="Filesystems that will be full" footer=view! { <Pager total=total offset=offset limit=ROWS/> }.into_any()>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Filesystem"</th><th scope="col">"Full"</th>
                <th scope="col">"Used"</th><th scope="col" class="num hide-sm">"Growth"</th></tr></thead>
            <tbody>{move || table_rows(list.get().map(|r| r.map(|p| p.items)), 5,
                "No filesystem is expected to be full. Hosts need 8 full days of history first.", |f| {
                let (used, left) = (f.used_bytes as f64, f.available_bytes as f64);
                view! {
                    <tr>
                        <td><a href=format!("/hosts/{}?tab=metrics", f.agent_id)>{f.hostname.clone()}</a></td>
                        <td><code>{f.forecast.mount_point.clone()}</code></td>
                        <td>{full_when(Some(&f.forecast))}</td>
                        <td>{meter(Some(used * 100.0 / (used + left).max(1.0)), Some(format!("{} left", bytes(f.available_bytes))))}</td>
                        <td class="num hide-sm">{growth(&f.forecast)}</td>
                    </tr>
                }
            })}</tbody>
        </DataTable>
    }
}

#[component]
fn HostTable(scope: Scope, reload: RwSignal<u32>) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let level = RwSignal::new(String::new());
    let criticality = RwSignal::new(String::new());
    let sort = RwSignal::new("level".to_owned());
    let offset = RwSignal::new(0i64);
    Effect::new(move || {
        scope.query();
        offset.set(0);
    });
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!(
            "/aiops/hosts?limit={PAGE}&offset={}{}",
            offset.get(),
            scope.query()
        );
        for (key, value) in [
            ("search", search.get()),
            ("level", level.get()),
            ("criticality", criticality.get()),
            ("sort", sort.get()),
        ] {
            if !value.is_empty() {
                url.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        async move { api::get::<Page<HostLoad>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <h2 class="section-title">"Hosts"</h2>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search host"/>
            <FilterDropdown label="State" value=level offset=offset options=options(&[
                ("", "All states"), ("critical", "Critical"), ("warning", "Warning"), ("ok", "Normal"),
                ("stale", "No recent data"), ("none", "Not reporting")])/>
            <FilterDropdown label="Criticality" value=criticality offset=offset options=options(&[
                ("", "Any criticality"), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")])/>
        </div>
        <DataTable label="Hosts by resource use" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <SortTh sort=sort offset=offset key="hostname" label="Host"/>
                <SortTh sort=sort offset=offset key="level" label="State"/>
                <SortTh sort=sort offset=offset key="cpu" label="CPU"/>
                <SortTh sort=sort offset=offset key="memory" label="Memory"/>
                <SortTh sort=sort offset=offset key="disk" label="Fullest filesystem"/>
                <th scope="col" class="hide-md">"Criticality"</th>
                <th scope="col" class="hide-sm">"Last sample"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 7, "No hosts match.", |h| {
                    let load = h.load1.zip(h.cores).map(|(l, c)| format!("load {l:.2}, {c} cores"));
                    let memory = h.memory_total_bytes.map(|b| format!("of {}", bytes(u64::try_from(b).unwrap_or(0))));
                    view! {
                        <tr>
                            <td><a href=format!("/hosts/{}?tab=metrics", h.id)>{h.hostname.clone()}</a>
                                <div class="muted small">{h.os_name.clone()}{h.environment.clone().map(|e| view! { " "<span class="tag env">{e}</span> })}</div></td>
                            <td>{level_badge(&h.level)}</td>
                            <td>{meter(h.cpu, load)}</td>
                            <td>{meter(h.memory, memory)}</td>
                            <td>{meter(h.disk, h.disk_mount.clone())}</td>
                            <td class="hide-md">{capital(&h.criticality)}</td>
                            <td class="muted hide-sm">{ago(h.sampled_at.as_deref())}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
    }
}

// ------------------------------------------------------------------ host

fn host_charts(m: &HostMetrics, range: &str) -> impl IntoView + use<> {
    let (secs, _) = window(range);
    let ats: Vec<&str> = m.points.iter().map(|p| p.at.as_str()).collect();
    let Periods {
        x,
        labels,
        short,
        index,
    } = periods(&ats, secs, m.bucket_secs);
    let values = |scale: f64, f: fn(&HostPoint) -> Option<f64>| -> Vec<Option<f64>> {
        index
            .iter()
            .map(|i| i.and_then(|i| f(&m.points[i])).map(|v| v / scale))
            .collect()
    };
    let line = |name: &str, slot, values| Series {
        name: name.into(),
        slot,
        values,
    };
    let mut memory = vec![line("Memory", 1, values(1.0, |p| Some(p.memory)))];
    if m.points.iter().any(|p| p.swap.is_some()) {
        memory.push(line("Swap", 2, values(1.0, |p| p.swap)));
    }
    // Agents before 0.8 do not report these.
    let system = m.points.iter().any(|p| p.tasks.is_some());
    let max = |f: fn(&HostPoint) -> f64| m.points.iter().map(f).fold(0.0, f64::max);
    let (disk, disk_unit) = rate_unit(max(|p| p.disk_read.max(p.disk_write)));
    let (net, net_unit) = rate_unit(max(|p| p.net_rx.max(p.net_tx)));
    let mut charts = vec![
        (
            "CPU use",
            "%",
            vec![
                line("Mean", 1, values(1.0, |p| Some(p.cpu))),
                line("Highest sample", 2, values(1.0, |p| Some(p.cpu_max))),
                line("Waiting for disk", 3, values(1.0, |p| Some(p.iowait))),
            ],
        ),
        ("Memory use", "%", memory),
        (
            "Load",
            "",
            vec![line("Mean of 1 minute", 1, values(1.0, |p| Some(p.load1)))],
        ),
        (
            "Disk traffic",
            disk_unit,
            vec![
                line("Read", 1, values(disk, |p| Some(p.disk_read))),
                line("Written", 2, values(disk, |p| Some(p.disk_write))),
            ],
        ),
        (
            "Network traffic",
            net_unit,
            vec![
                line("Received", 1, values(net, |p| Some(p.net_rx))),
                line("Sent", 2, values(net, |p| Some(p.net_tx))),
            ],
        ),
    ];
    if system {
        charts.extend([
            (
                "Processes and threads",
                "",
                vec![line("All", 1, values(1.0, |p| p.tasks))],
            ),
            (
                "Open files",
                "",
                vec![line("All", 1, values(1.0, |p| p.open_files))],
            ),
            (
                "Work of the kernel",
                "/s",
                vec![
                    line("Context switches", 1, values(1.0, |p| p.context_switches)),
                    line("Interrupts", 2, values(1.0, |p| p.interrupts)),
                ],
            ),
        ]);
    }
    charts.into_iter()
    .map(|(title, unit, series)| {
        view! {
            <section class="card">
                <div class="card-head"><h2>{title}</h2></div>
                <LineChart label=format!("{title} over time") suffix=unit decimals=unit.is_empty() x=x.clone() x_labels=labels.clone() axis_labels=short.clone() series=series/>
            </section>
        }
    })
    .collect_view()
}

fn used_percent(f: &FilesystemUsage) -> Option<f64> {
    let usable = f.used_bytes + f.available_bytes;
    (usable > 0).then(|| f.used_bytes as f64 * 100.0 / usable as f64)
}

fn rate(v: u64) -> String {
    format!("{}/s", bytes(v))
}

fn now_tiles(s: &MetricSample) -> impl IntoView + use<> {
    let m = &s.memory;
    let used = m.total_bytes.saturating_sub(m.available_bytes);
    let memory = used as f64 * 100.0 / m.total_bytes.max(1) as f64;
    let c = &s.cpu;
    let mut parts = format!("user {:.0}%, system {:.0}%", c.user, c.system);
    for (name, v) in [("disk wait", c.iowait), ("stolen", c.steal)] {
        if v >= 1.0 {
            parts.push_str(&format!(", {name} {v:.0}%"));
        }
    }
    let tcp = s.tcp.as_ref().map(|t| {
        let again = t
            .retransmitted
            .map(|r| format!("{r:.1}% sent again"))
            .unwrap_or_default();
        view! { <StatCard icon="globe" label="TCP connections" value=Some(thousands(t.established.into())) hint=again/> }
    });
    let swap = if m.swap_total_bytes > 0 {
        format!(
            "swap {} of {}",
            bytes(m.swap_used_bytes),
            bytes(m.swap_total_bytes)
        )
    } else {
        "no swap".into()
    };
    view! {
        <div class="tiles">
            <StatCard icon="cpu" label="CPU use" value=Some(format!("{:.0}%", c.used)) tone=tone(c.used) hint=parts/>
            <StatCard icon="activity" label="Load, 1 minute" value=Some(format!("{:.2}", s.load_average[0]))
                hint=format!("{} cores; 5 min {:.2}, 15 min {:.2}", c.cores.len(), s.load_average[1], s.load_average[2])/>
            <StatCard icon="layers" label="Memory use" value=Some(format!("{memory:.0}%")) tone=tone(memory)
                hint=format!("{} of {}; {swap}", bytes(used), bytes(m.total_bytes))/>
            {tcp}
        </div>
    }
}

/// Seconds as days and hours, or shorter.
fn long_time(secs: i64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    match (d, h) {
        (0, 0) => format!("{m} min"),
        (0, _) => format!("{h} h {m} min"),
        _ => format!("{d} d {h} h"),
    }
}

/// The host as a whole: since when it runs, and the limits of its kernel.
fn system_tiles(s: &MetricSample, clock: Option<i64>) -> impl IntoView + use<> {
    let y = s.system.clone()?;
    let percent = |used: u64, max: u64| (used as f64 * 100.0 / max.max(1) as f64).floor();
    let count = |v: u64| thousands(i64::try_from(v).unwrap_or(i64::MAX));
    let tasks = percent(y.tasks.into(), y.tasks_max.into());
    let files = percent(y.open_files, y.open_files_max);
    // The kernel's own figure for "no limit" says nothing to a reader.
    let of_files = if y.open_files_max > 1 << 40 {
        "no limit set".to_owned()
    } else {
        format!("{files:.0}% of {}", count(y.open_files_max))
    };
    let since = js_sys::Date::now() as i64 / 1000 - y.booted_at;
    let booted = js_sys::Date::new(&(y.booted_at as f64 * 1000.0).into());
    let booted = booted.to_iso_string().as_string().unwrap_or_default();
    let blocked = if y.tasks_blocked > 0 {
        format!(", {} waiting for a disk", y.tasks_blocked)
    } else {
        String::new()
    };
    let clock = clock.map(|c| {
        let (value, tone, hint) = match c {
            -4..=4 => ("Right".to_owned(), "", "Same as the Invoker server"),
            ..=-5 => (format!("{} s", -c), "warn", "Behind the Invoker server"),
            _ => (format!("{c} s"), "warn", "Ahead of the Invoker server"),
        };
        view! { <StatCard icon="clock" label="Clock" value=Some(value) tone=tone hint=hint/> }
    });
    Some(view! {
        {(!y.read_only.is_empty()).then(|| view! {
            <div class="notice warn" role="alert">
                {format!("Read-only, although /etc/fstab asks for a writable one: {}. The kernel does this after a disk error.", y.read_only.join(", "))}
            </div>
        })}
        <div class="tiles">
            <StatCard icon="server" label="Running for" value=Some(long_time(since.max(0)))
                hint=format!("since {} UTC", booted.get(..16).unwrap_or_default().replace('T', " "))/>
            <StatCard icon="layers" label="Processes" value=Some(count(y.processes.into())) tone=tone(tasks)
                hint=format!("{} running{blocked}; {} with threads, {tasks:.0}% of the limit", y.tasks_running, count(y.tasks.into()))/>
            <StatCard icon="report" label="Open files" value=Some(count(y.open_files)) tone=tone(files) hint=of_files/>
            {y.users.map(|u| view! { <StatCard icon="users" label="Logged-in users" value=Some(u.to_string()) hint="Open sessions"/> })}
            {clock}
        </div>
    })
}

fn now_details(
    s: MetricSample,
    forecasts: Option<Vec<FilesystemForecast>>,
    shown: devices::Shown,
) -> impl IntoView {
    let cores = s
        .cpu
        .cores
        .iter()
        .enumerate()
        .map(|(i, v)| HBar {
            label: format!("Core {}", i + 1),
            value: v.round() as i64,
            text: Some(format!("{v:.0}%")),
            tone: "",
            href: None,
        })
        .collect::<Vec<_>>();
    let many = cores.len() > 16;
    let total_memory = s.memory.total_bytes.max(1) as f64;
    view! {
        <h2 class="section-title">"Processes with the highest use"</h2>
        <DataTable label="Processes with the highest use">
            <thead><tr><th scope="col">"Process"</th><th scope="col" class="num">"CPU"</th><th scope="col" class="num">"Memory"</th>
                <th scope="col" class="num hide-sm">"PID"</th></tr></thead>
            <tbody>{table_rows(Some(Ok::<_, api::ApiError>(s.processes)), 4, "This agent does not report processes yet.", move |p| view! {
                <tr>
                    <td><code>{p.name.clone()}</code></td>
                    <td class="num">{format!("{:.1}%", p.cpu)}</td>
                    <td class="num">{bytes(p.memory_bytes)}<div class="muted small">{format!("{:.0}%", p.memory_bytes as f64 * 100.0 / total_memory)}</div></td>
                    <td class="num hide-sm">{p.pid}</td>
                </tr>
            })}</tbody>
        </DataTable>
        <h2 class="section-title">"Filesystems"</h2>
        <DataTable label="Filesystems">
            <thead><tr><th scope="col">"Mounted on"</th><th scope="col">"Used"</th><th scope="col" class="num">"Available"</th>
                <th scope="col">"Expected full"</th><th scope="col" class="num hide-sm">"Size"</th><th scope="col" class="num hide-sm">"Inodes used"</th></tr></thead>
            <tbody>{table_rows(Some(Ok::<_, api::ApiError>(s.filesystems)), 6, "No filesystem reported.", move |f| view! {
                <tr>
                    <td>{name_button(shown, Kind::Filesystem, &f.mount_point)}<div class="muted small">{f.filesystem.clone()}</div></td>
                    <td>{meter(used_percent(&f), None)}</td>
                    <td class="num">{bytes(f.available_bytes)}</td>
                    <td>{match &forecasts {
                        None => view! { <span class="muted">"Not available"</span> }.into_any(),
                        Some(all) => full_when(all.iter().find(|x| x.mount_point == f.mount_point)),
                    }}</td>
                    <td class="num hide-sm">{bytes(f.total_bytes)}</td>
                    <td class="num hide-sm">{if f.inodes_total == 0 { "n/a".to_owned() }
                        else { format!("{:.0}%", f.inodes_used as f64 * 100.0 / f.inodes_total as f64) }}</td>
                </tr>
            })}</tbody>
        </DataTable>
        <h2 class="section-title">"Disks"</h2>
        <DataTable label="Disks">
            <thead><tr><th scope="col">"Disk"</th><th scope="col">"Busy"</th><th scope="col" class="num">"Read"</th>
                <th scope="col" class="num">"Written"</th><th scope="col" class="num hide-sm">"Requests per second"</th>
                <th scope="col" class="num hide-sm">"Time per request"</th></tr></thead>
            <tbody>{table_rows(Some(Ok::<_, api::ApiError>(s.disks)), 6, "No disk visible to the host.", move |d| view! {
                <tr>
                    <td>{name_button(shown, Kind::Disk, &d.name)}</td>
                    <td>{meter(Some(d.busy), None)}</td>
                    <td class="num">{rate(d.read_bytes)}</td>
                    <td class="num">{rate(d.written_bytes)}</td>
                    <td class="num hide-sm">{format!("{:.1}", d.reads + d.writes)}</td>
                    <td class="num hide-sm">{d.latency_ms.map_or("no requests".to_owned(), |l| format!("{l:.1} ms"))}</td>
                </tr>
            })}</tbody>
        </DataTable>
        <h2 class="section-title">"Network interfaces"</h2>
        <DataTable label="Network interfaces">
            <thead><tr><th scope="col">"Interface"</th><th scope="col">"State"</th><th scope="col" class="num">"Received"</th>
                <th scope="col" class="num">"Sent"</th><th scope="col" class="num hide-sm">"Speed"</th>
                <th scope="col" class="num hide-sm">"Errors per second"</th>
                <th scope="col" class="num hide-sm">"Drops per second"</th></tr></thead>
            <tbody>{table_rows(Some(Ok::<_, api::ApiError>(s.interfaces)), 7, "No interface besides loopback.", move |i| view! {
                <tr>
                    <td>{name_button(shown, Kind::Interface, &i.name)}</td>
                    <td>{if i.up { badge("badge ok", "Up") } else { badge("badge", "Not up") }}</td>
                    <td class="num">{rate(i.rx_bytes)}</td>
                    <td class="num">{rate(i.tx_bytes)}</td>
                    <td class="num hide-sm">{match i.speed_mbps {
                        None => "not known".to_owned(),
                        Some(v) if v >= 1000 && v % 1000 == 0 => format!("{} Gbit/s", v / 1000),
                        Some(v) => format!("{v} Mbit/s"),
                    }}</td>
                    <td class="num hide-sm">{format!("{:.2}", i.errors)}</td>
                    <td class="num hide-sm">{format!("{:.2}", i.drops)}</td>
                </tr>
            })}</tbody>
        </DataTable>
        <div class="grid">
            <section class="card">
                <div class="card-head"><h2>"CPU use of each core"</h2></div>
                {if many {
                    view! { <details><summary>{format!("Show {} cores", cores.len())}</summary><HBars bars=cores max=100/></details> }.into_any()
                } else {
                    view! { <HBars bars=cores max=100/> }.into_any()
                }}
            </section>
            <section class="card">
                <div class="card-head"><h2>"Time that work waited"</h2></div>
                {match s.pressure {
                    None => view! { <EmptyState icon="info" title="Not offered by this kernel"
                        text="Pressure figures need a kernel with PSI turned on. On RHEL and its rebuilds that is the boot option psi=1."/> }.into_any(),
                    Some(p) => view! {
                        <HBars max=100 bars=[("For a processor", p.cpu_some), ("For memory", p.memory_some), ("For disks", p.io_some)]
                            .into_iter().map(|(l, v)| HBar { label: l.into(), value: v.round() as i64,
                                text: Some(format!("{v:.1}%")), tone: "", href: None }).collect()/>
                        <p class="muted small">"Share of the last minute in which at least one task had to wait."</p>
                    }.into_any(),
                }}
            </section>
        </div>
    }
}

/// The Metrics tab of a host.
#[component]
pub fn MetricsTab(id: String) -> impl IntoView {
    if !use_session().can("metrics.read") {
        return view! { <div class="error" role="alert">"You do not have permission to see this."</div> }.into_any();
    }
    let range = RwSignal::new("24h".to_owned());
    let reload = RwSignal::new(0u32);
    every(60, move || reload.update(|n| *n += 1));
    let host = StoredValue::new(id.clone());
    let shown: devices::Shown = RwSignal::new(None);
    let data = LocalResource::new(move || {
        reload.track();
        let r = range.get();
        let url = format!("/hosts/{}/metrics?range={r}", api::enc(&id));
        let more = format!("/hosts/{}/forecasts", api::enc(&id));
        async move {
            let m = api::get::<HostMetrics>(&url).await?;
            // Without it the rest is still worth showing.
            let f = api::get::<Vec<FilesystemForecast>>(&more).await.ok();
            Ok::<_, api::ApiError>((r, m, f))
        }
    });
    view! {
        {move || match data.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok((r, m, forecasts))) => match m.sample.clone() {
                None => view! {
                    <section class="card"><EmptyState icon="activity" title="No metrics from this host yet"
                        text="Agents of version 0.7 and later send them, two minutes after they start at the latest. They stay off while the server has them turned off."/></section>
                }.into_any(),
                Some(s) => view! {
                    <div class="card-head">
                        <p class="muted">{level_badge(&m.level)}" Sampled "{ago(m.sampled_at.as_deref())}
                            {format!(", over {} seconds.", s.period_secs)}</p>
                        <Segmented label="Period" value=range options=RANGES/>
                    </div>
                    {(m.level == "stale").then(|| view! {
                        <div class="notice warn">"The host has sent no sample for a while. The figures below are its last ones."</div>
                    })}
                    {now_tiles(&s)}
                    {system_tiles(&s, m.clock_offset)}
                    {if m.points.is_empty() {
                        view! { <section class="card"><EmptyState icon="chart" title="No samples in this period"/></section> }.into_any()
                    } else {
                        view! { <div class="grid charts">{host_charts(&m, &r)}</div> }.into_any()
                    }}
                    {now_details(s, forecasts, shown)}
                }.into_any(),
            },
        }}
        // Outside of the part that is drawn again every minute.
        <DevicePanel agent_id=host.get_value() shown=shown/>
        <h2 class="section-title">"Disk history"</h2>
        <DiskHistory id=host.get_value()/>
        <Problems tick=reload agent_id=host.get_value()/>
    }
    .into_any()
}
