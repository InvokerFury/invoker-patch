//! The servers by resource use, and the resources of the one that is chosen.
//! On the dashboard and on *Resource usage*.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

use crate::api;
use crate::app::use_session;
use crate::components::{
    DataTable, EmptyState, FilterDropdown, HBar, HBars, Pager, SearchInput, Segmented, SortTh,
    StatCard, badge, error_box, loading_block, options, table_rows, thousands,
};
use crate::pages::aiops::{RANGES, host_charts, long_time, meter, tone, used_percent};
use crate::pages::compliance::Scope;
use crate::pages::hosts::bytes;
use crate::types::{Application, FilesystemUsage, HostLoad, HostMetrics, MetricSample, Page};

/// Filesystems shown of the chosen server, the fullest ones.
const MOUNTS: usize = 6;

/// The first address, and how many more there are.
pub(crate) fn addresses(all: &[String]) -> AnyView {
    let Some(first) = all.first().cloned() else {
        return view! { <span class="muted nowrap">"Not reported"</span> }.into_any();
    };
    let more = (all.len() > 1).then(|| format!("+{} more", all.len() - 1));
    view! { <span class="tnum nowrap" title=all.join(", ")>{first}</span>{more.map(|m| view! { <div class="muted small">{m}</div> })} }
        .into_any()
}

/// Seconds since the start of the host. A host that is not heard of may not
/// run at all, so nothing is said about it.
fn running(booted_at: Option<i64>, current: bool) -> Option<i64> {
    booted_at
        .filter(|_| current)
        .map(|b| (js_sys::Date::now() as i64 / 1000 - b).max(0))
}

/// A use in percent, rounded down like everywhere. A hair below a whole
/// number is that number: 64.999999 is 65.
fn whole(used: f64) -> f64 {
    (used + 0.001).floor()
}

/// What is left of a use in percent.
fn left(used: f64) -> f64 {
    (100.0 - whole(used)).clamp(0.0, 100.0)
}

/// A bar of what is free, in the colour that goes with what is used.
fn free_meter(used: Option<f64>) -> AnyView {
    let Some(used) = used else {
        return view! { <span class="muted">"No data"</span> }.into_any();
    };
    let class = match tone(used) {
        "ok" => "bar tone-calm".to_owned(),
        t => format!("bar tone-{t}"),
    };
    let free = left(used);
    view! {
        <div class="meter"><div class=class aria-hidden="true"><span style:width=format!("{free:.0}%")></span></div>
            <span class="tnum">{format!("{free:.0}%")}</span></div>
    }
    .into_any()
}

/// Heard of lately, with recent figures.
fn current(h: &HostLoad) -> bool {
    h.online && h.level != "stale"
}

fn status(h: &HostLoad) -> AnyView {
    let note = match h.level.as_str() {
        "stale" => Some("Figures are old"),
        "none" => Some("Sends no figures"),
        _ => None,
    };
    view! {
        {if h.online { badge("badge ok", "Up") } else { badge("badge bad", "Offline") }}
        {note.map(|n| view! { <div class="muted small">{n}</div> })}
    }
    .into_any()
}

/// Table and details. `full` adds the filters by state and criticality.
#[component]
pub fn Servers(
    tick: RwSignal<u32>,
    rows: i64,
    #[prop(optional)] scope: Option<Scope>,
    #[prop(optional)] full: bool,
) -> impl IntoView {
    let session = use_session();
    let search = RwSignal::new(String::new());
    let application = RwSignal::new(String::new());
    let level = RwSignal::new(String::new());
    let query = use_query_map();
    Effect::new(move || {
        if full {
            level.set(query.with(|q| q.get("level")).unwrap_or_default());
        }
    });
    let criticality = RwSignal::new(String::new());
    let sort = RwSignal::new("disk".to_owned());
    let offset = RwSignal::new(0i64);
    // What the user clicked on. Without that, the first of the list is shown.
    let chosen = RwSignal::new(None::<HostLoad>);
    let filter = Memo::new(move |_| {
        let mut q = scope.map(|s| s.query()).unwrap_or_default();
        for (key, value) in [
            ("search", search.get()),
            ("application_id", application.get()),
            ("level", level.get()),
            ("criticality", criticality.get()),
        ] {
            if !value.is_empty() {
                q.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        q
    });
    Effect::new(move || {
        filter.track();
        offset.set(0);
        chosen.set(None);
    });
    let list = LocalResource::new(move || {
        tick.track();
        let url = format!(
            "/aiops/hosts?limit={rows}&offset={}&sort={}{}",
            offset.get(),
            sort.get(),
            filter.get()
        );
        let of = filter.get();
        async move { (of, api::get::<Page<HostLoad>>(&url).await) }
    });
    let page = move || list.get().map(|(_, p)| p);
    // Applications name hosts, so limited users see none.
    let sees_applications = !session.limited();
    let applications = LocalResource::new(move || async move {
        if !sees_applications {
            return vec![];
        }
        api::get::<Vec<Application>>("/applications")
            .await
            .unwrap_or_default()
    });
    let total = Signal::derive(move || page().and_then(Result::ok).map_or(0, |p| p.total));
    // Without a click it is the first of the list, and stays that one when
    // the list is sorted anew, until something else is asked for.
    let first = Memo::new(move |old: Option<&Option<(String, HostLoad)>>| {
        let (of, page) = list.get()?;
        let old = old.cloned().flatten().filter(|(f, _)| *f == of);
        old.or_else(|| Some((of, page.ok()?.items.into_iter().next()?)))
    });
    let shown = Memo::new(move |_| chosen.get().or_else(|| first.get().map(|(_, h)| h)));
    let id = Memo::new(move |_| shown.get().map(|h| h.id));
    let nothing_yet = Memo::new(move |_| {
        list.with(|l| {
            l.as_ref()
                .is_some_and(|(of, p)| of.is_empty() && p.as_ref().is_ok_and(|p| p.total == 0))
        })
    });
    view! {
        <h2 class="section-title">"Servers"</h2>
        <Show when=move || nothing_yet.get()>
            <section class="card"><EmptyState icon="server" title="No hosts yet" text="Enroll a host to watch it here.">
                <a class="button" href="/enroll">"Enroll a host"</a></EmptyState></section>
        </Show>
        <div hidden=move || nothing_yet.get()>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search name or IP"/>
            {move || applications.get().filter(|a| !a.is_empty()).map(|a| {
                let mut o = options(&[("", "All applications")]);
                o.extend(a.into_iter().map(|a| (a.id, a.name)));
                view! { <FilterDropdown label="Application" value=application options=Signal::derive(move || o.clone())/> }
            })}
            {full.then(|| view! {
                <FilterDropdown label="State" value=level options=options(&[
                    ("", "All states"), ("critical", "Critical"), ("warning", "Warning"), ("ok", "Normal"),
                    ("stale", "No recent data"), ("none", "Not reporting")])/>
                <FilterDropdown label="Criticality" value=criticality options=options(&[
                    ("", "Any criticality"), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")])/>
            })}
        </div>
        <DataTable label="Servers by resource use" footer=view! { <Pager total=total offset=offset limit=rows/> }.into_any()>
            <thead><tr>
                <SortTh sort=sort offset=offset key="hostname" label="Host"/>
                <th scope="col">"IP"</th>
                <th scope="col" class="num hide-md">"Uptime"</th>
                <th scope="col" class="num hide-sm">"Memory"</th>
                <th scope="col" class="num hide-sm">"Load, 5 min"</th>
                <SortTh sort=sort offset=offset key="cpu" label="CPU used"/>
                <SortTh sort=sort offset=offset key="memory" label="Free memory"/>
                <SortTh sort=sort offset=offset key="disk" label="Partition used"/>
                <th scope="col">"Status"</th>
            </tr></thead>
            <tbody>{move || table_rows(page().map(|r| r.map(|p| p.items)), 9, "No hosts match.", move |h| {
                let own = h.id.clone();
                let is_shown = Signal::derive(move || id.with(|i| i.as_ref() == Some(&own)));
                let pick = h.clone();
                let dash = || "–".to_owned();
                view! {
                    <tr class:selected=move || is_shown.get()>
                        <td><button type="button" class="link" aria-pressed=move || is_shown.get().to_string()
                                title="Show the resources of this server below" on:click=move |_| chosen.set(Some(pick.clone()))>{h.hostname.clone()}</button>
                            {h.environment.clone().map(|e| view! { <div><span class="tag env">{e}</span></div> })}</td>
                        <td>{addresses(&h.ip_addresses)}</td>
                        <td class="num nowrap hide-md">{running(h.booted_at, current(&h)).map_or_else(dash, long_time)}</td>
                        <td class="num nowrap hide-sm">{h.memory_total_bytes.map_or_else(dash, |b| bytes(u64::try_from(b).unwrap_or(0)))}</td>
                        <td class="num hide-sm">{h.load5.map_or_else(dash, |l| format!("{l:.2}"))}</td>
                        <td>{meter(h.cpu, None)}</td>
                        <td>{free_meter(h.memory)}</td>
                        <td>{meter(h.disk, h.disk_mount.clone())}</td>
                        <td>{status(&h)}</td>
                    </tr>
                }
            })}</tbody>
        </DataTable>
        </div>
        <Details host=shown id=id tick=tick/>
    }
}

/// Free space, of the filesystems with the least of it.
fn fullest(
    all: &[FilesystemUsage],
    used: fn(&FilesystemUsage) -> Option<f64>,
) -> Vec<(String, f64)> {
    let mut all: Vec<_> = all
        .iter()
        .filter_map(|f| Some((f.mount_point.clone(), used(f)?)))
        .collect();
    all.sort_by(|a, b| b.1.total_cmp(&a.1));
    all.truncate(MOUNTS);
    all
}

fn used_bar(label: String, used: f64) -> HBar {
    let used = whole(used);
    HBar {
        label,
        value: used as i64,
        text: Some(format!("{used:.0}%")),
        tone: match tone(used) {
            "ok" => "",
            t => t,
        },
        href: None,
    }
}

fn free_bar(label: String, used: f64) -> HBar {
    let free = left(used);
    HBar {
        value: free as i64,
        text: Some(format!("{free:.0}%")),
        ..used_bar(label, used)
    }
}

fn inodes_used(f: &FilesystemUsage) -> Option<f64> {
    (f.inodes_total > 0).then(|| f.inodes_used as f64 * 100.0 / f.inodes_total as f64)
}

fn memory_used(s: &MetricSample) -> f64 {
    let m = &s.memory;
    m.total_bytes.saturating_sub(m.available_bytes) as f64 * 100.0 / m.total_bytes.max(1) as f64
}

/// `current`: whether the host runs with these figures.
fn now(s: &MetricSample, online: bool, current: bool) -> impl IntoView + use<> {
    let (state, state_tone) = if online {
        ("Up", "ok")
    } else {
        ("Offline", "bad")
    };
    let up = running(s.system.as_ref().map(|y| y.booted_at), current);
    let m = &s.memory;
    let swap = m.swap_total_bytes;
    let bars = |bars: Vec<HBar>, none: &'static str| {
        if bars.is_empty() {
            view! { <p class="muted">{none}</p> }.into_any()
        } else {
            view! { <HBars bars=bars max=100/> }.into_any()
        }
    };
    let more = s.filesystems.len().saturating_sub(MOUNTS);
    let disks = fullest(&s.filesystems, used_percent);
    let inodes = fullest(&s.filesystems, inodes_used);
    let list = |v: Vec<(String, f64)>, bar: fn(String, f64) -> HBar| {
        v.into_iter().map(|(l, u)| bar(l, u)).collect::<Vec<_>>()
    };
    view! {
        <div class="tiles">
            <StatCard icon="clock" label="Uptime" value=Some(up.map_or_else(|| "–".to_owned(), long_time))
                hint=match (up, s.system.is_some()) {
                    (Some(_), _) => "since the last start",
                    (None, true) => "not heard of lately",
                    (None, false) => "needs agent 0.8",
                }/>
            <StatCard icon="layers" label="Total memory" value=Some(bytes(m.total_bytes))
                hint=format!("{} available", bytes(m.available_bytes))/>
            <StatCard icon="activity" label="Load, 5 min" value=Some(format!("{:.2}", s.load_average[1]))
                hint=format!("{} cores", s.cpu.cores.len())/>
            <StatCard icon="cpu" label="CPU waiting for disk" value=Some(format!("{:.2}%", s.cpu.iowait)) hint="iowait"/>
            <StatCard icon="server" label="Agent" value=Some(state.to_owned()) tone=state_tone/>
        </div>
        <div class="dash">
            <section class="card c3"><div class="card-head"><h2>"Usage now"</h2></div>
                {bars(vec![used_bar("CPU".into(), s.cpu.used), used_bar("Memory".into(), memory_used(s))], "")}</section>
            <section class="card c3"><div class="card-head"><h2>"Disk space used"</h2></div>
                {bars(list(disks, used_bar), "No filesystem reported.")}
                {(more > 0).then(|| view! { <p class="muted small">{format!("The fullest ones. {} more on the page of the host.", thousands(more as i64))}</p> })}</section>
            <section class="card c3"><div class="card-head"><h2>"Free inodes"</h2></div>
                {bars(list(inodes, free_bar), "These filesystems have no fixed number of inodes.")}</section>
            <section class="card c3"><div class="card-head"><h2>"Free swap"</h2></div>
                {bars((swap > 0).then(|| free_bar(format!("of {}", bytes(swap)), m.swap_used_bytes as f64 * 100.0 / swap as f64))
                    .into_iter().collect(), "This server has no swap.")}</section>
        </div>
    }
}

#[component]
fn Details(
    host: Memo<Option<HostLoad>>,
    id: Memo<Option<String>>,
    tick: RwSignal<u32>,
) -> impl IntoView {
    let range = RwSignal::new("6h".to_owned());
    let data = LocalResource::new(move || {
        tick.track();
        let (id, r) = (id.get(), range.get());
        async move {
            let id = id?;
            let of = api::enc(&id);
            let m = api::get::<HostMetrics>(&format!("/hosts/{of}/metrics?range={r}")).await;
            // The server may no longer be on the page of the table.
            let rows = format!("/aiops/hosts?agent_id={of}&limit=1");
            let m = match (m, api::get::<Page<HostLoad>>(&rows).await) {
                (Ok(m), Ok(p)) => Ok((m, p.items.first().is_some_and(|h| h.online))),
                (Err(e), _) | (_, Err(e)) => Err(e),
            };
            Some((id, r, m))
        }
    });
    // Names stay while the figures are drawn again.
    let title = Memo::new(move |_| {
        host.with(|h| {
            h.as_ref()
                .map(|h| (h.hostname.clone(), h.ip_addresses.first().cloned()))
        })
    });
    view! {
        {move || title.get().map(|(name, ip)| view! {
            <div class="card-head section-title">
                <h2>{name}{ip.map(|ip| view! { " "<span class="muted">{format!("({ip})")}</span> })}</h2>
                <div class="toolbar">
                    <Segmented label="Period" value=range options=RANGES/>
                    <a class="more" href=move || format!("/hosts/{}?tab=metrics", id.get().unwrap_or_default())>"All figures"</a>
                </div>
            </div>
        })}
        {move || {
            let wanted = id.get()?;
            Some(match data.get().flatten() {
                Some((of, r, m)) if of == wanted => match m {
                    Err(e) => error_box(&e),
                    Ok((m, online)) => match m.sample.clone() {
                        None => view! {
                            <section class="card"><EmptyState icon="activity" title="No figures from this server yet"
                                text="Agents of version 0.7 and later send them, two minutes after they start at the latest."/></section>
                        }.into_any(),
                        Some(s) => view! {
                            {(m.level == "stale").then(|| view! {
                                <div class="notice warn">"The server has sent no figures for a while. These are its last ones."</div>
                            })}
                            {now(&s, online, online && m.level != "stale")}
                            {if m.points.is_empty() {
                                view! { <section class="card"><EmptyState icon="chart" title="No samples in this period"/></section> }.into_any()
                            } else {
                                view! { <div class="grid charts">{host_charts(&m, &r, 2)}</div> }.into_any()
                            }}
                        }.into_any(),
                    },
                },
                _ => loading_block(),
            })
        }}
    }
}
