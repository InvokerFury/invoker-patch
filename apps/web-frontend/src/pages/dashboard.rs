//! Dashboard: the state of the fleet at a glance. Every figure comes from
//! the API; a panel without data says so.

use leptos::prelude::*;

use crate::api;
use crate::app::use_session;
use crate::components::{
    Donut, EmptyState, HBar, HBars, Icon, LineChart, Menu, PageHeader, Segmented, Series, Slice,
    StatCard, ago, badge, duration, epoch_ms, error_box, humanize, kev_badge, loading_block,
    severity_badge, stat_skeletons, thousands, use_shell,
};
use crate::live::{self, every, use_live};
use crate::pages::frameworks::{FRAMEWORKS, name};
use crate::pages::{distro_name, short_time};
use crate::theme;
use crate::types::{
    AiQuestion, AiStatus, AuditRecord, FleetOverview, FleetVulnerability, Host, NextWindow,
    PackageTrendPoint, Page, PatchJob, PlatformOverview, Watched, patch_badge,
};

const HIDDEN: &str = "invoker-dashboard-hidden";

/// One of these is enough for the overview of the platform.
const OVERVIEW: &str = "metrics.read|security_events.read|vulnerabilities.read|reports.read|patches.read|runbooks.read";

/// Panels that can be switched off, with the permission each one needs.
const PANELS: &[(&str, &str, &str)] = &[
    ("update", "Update status", "hosts.read"),
    ("os", "OS distribution", "hosts.read"),
    ("trend", "Package trends", "hosts.read"),
    ("compliance", "Host compliance", "hosts.read"),
    ("jobs", "Recent patch jobs", "patches.read"),
    ("collection", "Recent collection", "hosts.read"),
    ("security", "Newest vulnerabilities", "vulnerabilities.read"),
    ("activity", "Recent activity", "audit.read"),
    ("windows", "Maintenance windows", "patches.read"),
    ("insights", "AI insights", "ai.use"),
];

type Loaded<T> = LocalResource<Result<T, api::ApiError>>;

/// Reload `path` whenever `tick` changes.
fn load<T: serde::de::DeserializeOwned + Clone + 'static>(
    tick: RwSignal<u32>,
    path: &'static str,
) -> Loaded<T> {
    LocalResource::new(move || {
        tick.track();
        async move { api::get::<T>(path).await }
    })
}

#[component]
pub fn DashboardPage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let tick = RwSignal::new(0u32);
    // Offline hosts and administrative actions are not announced, hence the
    // timer as well.
    let again = move || tick.update(|n| *n += 1);
    use_live().on(&[live::HOSTS, live::PATCH_JOBS], 15, again);
    every(60, again);
    // The vulnerability list is the most expensive query of this page.
    let findings = RwSignal::new(0u32);
    let find_again = move || findings.update(|n| *n += 1);
    use_live().on(&[live::VULNERABILITIES], 60, move || {
        again();
        find_again();
    });
    let hidden = RwSignal::new(
        theme::load(HIDDEN)
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    );
    let shown = move |key: &'static str| {
        let needs = PANELS
            .iter()
            .find(|(k, _, _)| *k == key)
            .map_or("", |(_, _, p)| *p);
        session.can(needs) && !hidden.with(|h| h.iter().any(|x| x == key))
    };
    let fleet = LocalResource::new(move || {
        tick.track();
        let allowed = session.can("hosts.read");
        async move {
            if allowed {
                Some(api::get::<FleetOverview>("/fleet/overview").await)
            } else {
                None
            }
        }
    });
    let platform = LocalResource::new(move || {
        tick.track();
        let allowed = session.shows(OVERVIEW);
        async move {
            if allowed {
                Some(api::get::<PlatformOverview>("/overview").await)
            } else {
                None
            }
        }
    });
    let name = move || {
        session.0.with(|m| {
            m.as_ref()
                .map(|m| {
                    m.user
                        .display_name
                        .clone()
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| m.user.username.clone())
                })
                .unwrap_or_default()
        })
    };

    view! {
        <PageHeader title=Signal::derive(move || format!("Welcome back, {}", name()))
            subtitle="Monitoring, security, patching and compliance in one place.">
            {move || fleet.get().flatten().and_then(Result::ok).map(|f| view! {
                <span class="muted small">"Last inventory received "{ago(f.last_inventory_at.as_deref())}</span>
            })}
            <Menu label=Signal::derive(|| "Choose dashboard panels".to_owned()) button_class="ghost"
                trigger=ViewFn::from(|| view! { <Icon name="columns" class="icon sm"/>"Customize" })>
                <div class="menu-head muted small">"Panels shown in this browser"</div>
                {PANELS.iter().filter(|(_, _, p)| session.can(p)).map(|(key, label, _)| view! {
                    <label class="menu-item check">
                        <input type="checkbox" prop:checked=move || !hidden.with(|h| h.iter().any(|x| x == key))
                            on:change=move |_| {
                                hidden.update(|h| match h.iter().position(|x| x == key) {
                                    Some(i) => { h.remove(i); }
                                    None => h.push((*key).to_owned()),
                                });
                                theme::store(HIDDEN, &hidden.with_untracked(|h| h.join(",")));
                            }/>
                        {*label}
                    </label>
                }).collect_view()}
            </Menu>
            <button type="button" class="ghost" on:click=move |_| { again(); find_again(); shell.refresh(); }>
                <Icon name="refresh" class="icon sm"/>"Refresh"</button>
        </PageHeader>

        {move || match platform.get() {
            None => stat_skeletons(4),
            Some(None) => ().into_any(),
            Some(Some(Err(e))) => error_box(&e),
            Some(Some(Ok(o))) => modules(&o),
        }}

        {move || match fleet.get() {
            None => stat_skeletons(9),
            Some(None) if session.shows(OVERVIEW) => ().into_any(),
            Some(None) => view! {
                <EmptyState icon="shield" title="No fleet data for your role"
                    text="Your role does not include access to hosts. Use the menu for the pages you can open."/>
            }.into_any(),
            Some(Some(Err(e))) => error_box(&e),
            Some(Some(Ok(f))) => view! {
                <h2 class="section-title">"Hosts and updates"</h2>
                {stats(&f, shell.hosts.get().map(|h| (h.online, h.offline, h.reboot_required)))}
            }.into_any(),
        }}

        <div class="dash">
            {move || shown("update").then(|| view! {
                <section class="card c4"><div class="card-head"><h2>"Update status"</h2></div>
                    {move || panel(fleet.get(), update_status)}</section>
            })}
            {move || shown("os").then(|| view! {
                <section class="card c3"><div class="card-head"><h2>"OS distribution"</h2></div>
                    {move || panel(fleet.get(), os_distribution)}</section>
            })}
            {move || shown("trend").then(|| view! { <PackageTrends tick=tick/> })}
            {move || shown("compliance").then(|| view! {
                <section class="card c4"><div class="card-head"><h2>"Host compliance"</h2>
                    <Show when=move || session.can("reports.read")><a class="more" href="/compliance">"View compliance"</a></Show></div>
                    {move || panel(fleet.get(), compliance)}</section>
            })}
            {move || shown("jobs").then(|| view! { <RecentJobs tick=tick/> })}
            {move || shown("collection").then(|| view! { <RecentCollection tick=tick/> })}
            {move || shown("security").then(|| view! { <NewestVulnerabilities tick=findings/> })}
            {move || shown("activity").then(|| view! { <RecentActivity tick=tick/> })}
            {move || shown("windows").then(|| view! {
                <section class="card c5"><div class="card-head"><h2>"Maintenance windows"</h2>
                    <a class="more" href="/maintenance-windows">"View all"</a></div>
                    {move || match platform.get().flatten() {
                        None => loading_block(),
                        Some(Err(e)) => error_box(&e),
                        Some(Ok(o)) => next_windows(o.windows.unwrap_or_default()),
                    }}</section>
            })}
            {move || shown("insights").then(|| view! { <Insights tick=tick/> })}
        </div>
    }
}

/// Loading, error and data states of a panel fed by the fleet overview.
fn panel(
    data: Option<Option<Result<FleetOverview, api::ApiError>>>,
    f: impl Fn(&FleetOverview) -> AnyView,
) -> AnyView {
    match data {
        None => loading_block(),
        Some(None) => ().into_any(),
        Some(Some(Err(e))) => error_box(&e),
        Some(Some(Ok(o))) if o.hosts == 0 => view! {
            <EmptyState icon="server" title="No hosts yet" text="Enroll a host to see data here."/>
        }
        .into_any(),
        Some(Some(Ok(o))) => f(&o),
    }
}

fn plural(n: i64, one: &str, many: &str) -> String {
    format!("{} {}", thousands(n), if n == 1 { one } else { many })
}

/// One card for each module that the user may read. A card says so when
/// nothing is set up: that is not the same as no problem.
fn modules(o: &PlatformOverview) -> AnyView {
    let mut cards: Vec<AnyView> = vec![];
    let limited = o.frameworks.is_none();
    if let Some(m) = &o.monitoring {
        let h = &m.hosts;
        let seen = h.ok + h.warning + h.critical;
        let silent = h.stale + h.none;
        let mut hint = vec![format!("{} close to a limit", thousands(h.warning))];
        if seen == 0 {
            hint = vec!["no host sends figures now".to_owned()];
        } else if silent > 0 {
            hint.push(format!("{} without figures", thousands(silent)));
        }
        if m.filling > 0 {
            hint.push(plural(m.filling, "disk filling up", "disks filling up"));
        }
        let tone = match (h.critical, h.warning + silent + m.filling) {
            _ if seen == 0 => "",
            (0, 0) => "ok",
            (0, _) => "warn",
            _ => "bad",
        };
        cards.push(view! {
            <StatCard icon="activity" label="Hosts short of resources" value=(seen > 0).then(|| thousands(h.critical))
                tone=tone hint=hint.join(", ") href="/aiops" title="CPU, memory or a filesystem is at least 90 % used"/>
        }.into_any());
        let parts = [
            (Some(&m.service_checks), "/aiops/checks"),
            (m.external_checks.as_ref(), "/aiops/external"),
            (m.network_devices.as_ref(), "/aiops/network"),
        ];
        let sum = |f: fn(&Watched) -> i64| parts.iter().filter_map(|(w, _)| w.map(f)).sum::<i64>();
        let (total, failing, unknown) = (sum(|w| w.total), sum(|w| w.failing), sum(|w| w.unknown));
        // The page where most of the problems are.
        let href = parts
            .iter()
            .rev()
            .max_by_key(|(w, _)| w.map_or(0, |w| w.failing))
            .map_or("/aiops/checks", |(_, h)| *h);
        cards.push(view! {
            <StatCard icon="wifi" label="Failing checks" value=(total > 0).then(|| thousands(failing))
                tone=match (total, failing, unknown) { (0, ..) => "", (_, 0, 0) => "ok", (_, 0, _) => "warn", _ => "bad" }
                hint=match (total, unknown) {
                    (0, _) => "no check is set up".to_owned(),
                    (t, 0) => format!("of {}", thousands(t)),
                    (t, u) => format!("of {}, {} without an answer", thousands(t), thousands(u)),
                }
                href=href title="Service checks on hosts, websites, ports, certificates, domains and network devices"/>
        }.into_any());
    }
    if let Some(i) = &o.incidents {
        cards.push(
            view! {
                <StatCard icon="alert" label="Open incidents" value=Some(thousands(i.open))
                    tone=match (i.open, i.critical + i.high) { (0, _) => "ok", (_, 0) => "warn", _ => "bad" }
                    hint=if i.open == 0 { String::new() } else {
                        format!("{} critical or high, {} unassigned", thousands(i.critical + i.high), thousands(i.unassigned)) }
                    href="/soc/incidents"/>
            }
            .into_any(),
        );
    }
    if let Some(v) = &o.vulnerabilities {
        let known = v.hosts_assessed > 0;
        cards.push(view! {
            <StatCard icon="shield-alert" label="Critical vulnerabilities" value=known.then(|| thousands(v.critical))
                tone=match (known, v.critical + v.kev, v.hosts_unassessed) { (false, ..) => "", (_, 0, 0) => "ok", (_, 0, _) => "warn", _ => "bad" }
                hint=match (known, v.hosts_unassessed) {
                    (false, _) => "no host is assessed yet".to_owned(),
                    (_, 0) => format!("{} known to be exploited", thousands(v.kev)),
                    (_, n) => format!("{} known to be exploited, {} not assessed", thousands(v.kev), plural(n, "host", "hosts")),
                }
                href="/vulnerabilities?severity=critical"/>
        }.into_any());
    }
    if let Some(n) = o.approvals {
        cards.push(
            view! {
                <StatCard icon="check-circle" label="Waiting for approval" value=Some(thousands(n))
                    tone={ if n > 0 { "warn" } else { "" } }
                    hint={ if n > 0 { "a person has to decide" } else { "nothing to decide" } } href="/approvals"/>
            }
            .into_any(),
        );
    }
    for f in o.frameworks.iter().flatten() {
        let judged = f.controls - f.not_assessed;
        cards.push(view! {
            <StatCard icon="layers" label=name(&FRAMEWORKS, &f.id)
                value=f.ready_percent.map(|p| format!("{p:.1}%"))
                hint=if judged == 0 { "not assessed yet".to_owned() } else {
                    format!("controls in place, {} of {} assessed", thousands(judged), thousands(f.controls)) }
                href=format!("/frameworks/{}", f.id) title="Your own assessment, not a certification"/>
        }.into_any());
    }
    if let Some(r) = &o.risks {
        cards.push(view! {
            <StatCard icon="flame" label="High and critical risks" value=(r.open > 0).then(|| thousands(r.critical + r.high))
                tone=match (r.open, r.critical, r.high) { (0, ..) => "", (_, 0, 0) => "ok", (_, 0, _) => "warn", _ => "bad" }
                hint=match (r.open, r.overdue) {
                    (0, _) => "the register is empty".to_owned(),
                    (n, 0) => format!("of {} open", thousands(n)),
                    (n, late) => format!("of {} open, {} past the review", thousands(n), thousands(late)),
                }
                href="/risks"/>
        }.into_any());
    }
    let class = if cards.len() == 8 {
        "tiles eight"
    } else {
        "tiles"
    };
    view! {
        <div class=class>{cards}</div>
        {limited.then(|| view! {
            <p class="muted small">"Only what your role and host groups allow is shown."</p>
        })}
    }
    .into_any()
}

fn next_windows(all: Vec<NextWindow>) -> AnyView {
    if all.is_empty() {
        return view! {
            <EmptyState icon="calendar" title="No maintenance window is on" text="Patch jobs without a window start as soon as they are approved and started."/>
        }
        .into_any();
    }
    view! {
        <ul class="list">{all.into_iter().map(|w| view! {
            <li>
                <div class="grow">
                    <span class="line">{w.name}</span>
                    <span class="muted small line">{if w.jobs == 0 { "no patch job waits for it".to_owned() } else { plural(w.jobs, "patch job", "patch jobs") }}</span>
                </div>
                {w.open.then(|| badge("badge ok", "Open now"))}
                {(!w.enabled).then(|| badge("badge warn", "Off, jobs wait"))}
                {w.at.map(|at| view! {
                    <span class="muted small">{if w.open { "closes " } else { "opens " }}{ago(Some(&at))}</span>
                })}
            </li>
        }).collect_view()}</ul>
    }
    .into_any()
}

/// The last diagnoses that the user asked for, with their first cause.
#[component]
fn Insights(tick: RwSignal<u32>) -> impl IntoView {
    let status = LocalResource::new(|| async { api::get::<AiStatus>("/ai/status").await });
    let list = LocalResource::new(move || {
        tick.track();
        async { api::get::<Vec<AiQuestion>>("/ai/questions").await }
    });
    let row = |q: AiQuestion| {
        let title = match &q.hostname {
            Some(h) => format!("Diagnosis of {h}"),
            None => "Diagnosis".to_owned(),
        };
        let cause = q
            .diagnosis
            .as_ref()
            .and_then(|d| d.causes.first())
            .map(|c| format!("Possible cause: {}", c.text));
        view! {
            <li>
                <div class="grow">
                    <a class="line" href="/ai">{title}</a>
                    <span class="muted small line">{cause.unwrap_or_else(|| "No cause was found".into())}</span>
                </div>
                <span class="muted small">{ago(Some(&q.created_at))}</span>
            </li>
        }
    };
    view! {
        <section class="card c7">
            <div class="card-head"><h2>"AI insights"</h2><a class="more" href="/ai">"Ask AI"</a></div>
            {move || match (status.get(), list.get()) {
                (None, _) | (_, None) => loading_block(),
                (Some(Err(e)), _) | (_, Some(Err(e))) => error_box(&e),
                (Some(Ok(s)), Some(Ok(l))) => {
                    let done: Vec<_> = l.into_iter()
                        .filter(|q| q.kind == "diagnosis" && q.status == "answered" && !q.hidden)
                        .take(5).collect();
                    if !done.is_empty() {
                        view! { <ul class="list">{done.into_iter().map(row).collect_view()}</ul> }.into_any()
                    } else if !s.enabled {
                        view! { <EmptyState icon="sparkle" title="AI is turned off" text="Everything else works without it."/> }.into_any()
                    } else {
                        view! { <EmptyState icon="sparkle" title="No diagnosis yet" text="Open a host and choose Diagnose to have the AI look for a cause."/> }.into_any()
                    }
                }
            }}
        </section>
    }
}

fn stats(f: &FleetOverview, live: Option<(i64, i64, i64)>) -> AnyView {
    let n = |v: i64| Some(thousands(v));
    let of = |v: i64| {
        (f.hosts > 0).then(|| format!("{:.0}% of hosts", v as f64 * 100.0 / f.hosts as f64))
    };
    let (online, offline, reboot) = match live {
        Some((a, b, c)) => (Some(a), Some(b), Some(c)),
        None => (None, None, None),
    };
    let tone = |v: Option<i64>, t: &'static str| if v.unwrap_or(0) > 0 { t } else { "" };
    let security_hint = match f.update_error + f.update_unknown {
        0 => "across all hosts".to_owned(),
        n => format!("{n} not reporting"),
    };
    let vulnerable_hint = if f.never_assessed > 0 {
        format!("{} not assessed", f.never_assessed)
    } else {
        of(f.vulnerable_hosts).unwrap_or_default()
    };
    view! {
        <div class="tiles nine">
            <StatCard icon="server" label="Total hosts" value=n(f.hosts) tone="accent" hint="active agents" href="/hosts"/>
            <StatCard icon="wifi" label="Online hosts" value=online.map(thousands) tone=tone(online, "ok")
                hint=online.and_then(of).unwrap_or_default() href="/hosts?state=online"/>
            <StatCard icon="wifi-off" label="Offline hosts" value=offline.map(thousands) tone=tone(offline, "bad")
                hint=offline.and_then(of).unwrap_or_default() href="/hosts?state=offline"/>
            <StatCard icon="check-circle" label="Up to date" value=n(f.up_to_date) tone="ok"
                hint=of(f.up_to_date).unwrap_or_default() href="/hosts?updates=current"/>
            <StatCard icon="alert" label="Needs updating" value=n(f.needs_updates) tone=tone(Some(f.needs_updates), "warn")
                hint=of(f.needs_updates).unwrap_or_default() href="/hosts?updates=pending"/>
            <StatCard icon="power" label="Needs reboots" value=reboot.map(thousands) tone=tone(reboot, "high")
                hint=reboot.and_then(of).unwrap_or_default() href="/hosts?reboot=1"/>
            <StatCard icon="package" label="Outdated packages" value=n(f.outdated_packages) tone="info"
                hint=security_hint.clone() href="/packages?status=outdated"/>
            <StatCard icon="shield-alert" label="Security updates" value=n(f.security_updates) tone=tone(Some(f.security_updates), "bad")
                hint=security_hint href="/packages?status=security"/>
            <StatCard icon="bug" label="Vulnerable hosts" value=n(f.vulnerable_hosts) tone=tone(Some(f.vulnerable_hosts), "bad")
                hint=vulnerable_hint
                href="/hosts?vulnerable=1&sort=risk"/>
        </div>
    }
    .into_any()
}

fn update_status(f: &FleetOverview) -> AnyView {
    let slice = |label, value, tone, href: &str| Slice {
        label,
        value,
        tone,
        href: Some(href.to_owned()),
    };
    let mut s = vec![
        slice("Up to date", f.up_to_date, "ok", "/hosts?updates=current"),
        slice(
            "Needs updates",
            f.needs_updates,
            "warn",
            "/hosts?updates=pending",
        ),
        slice("Error", f.update_error, "bad", "/hosts?updates=problem"),
    ];
    if f.update_unknown > 0 {
        s.push(Slice {
            label: "No report yet",
            value: f.update_unknown,
            tone: "none",
            href: None,
        });
    }
    view! { <Donut slices=s center="hosts"/> }.into_any()
}

fn os_distribution(f: &FleetOverview) -> AnyView {
    const SHOWN: usize = 7;
    let mut bars: Vec<HBar> =
        f.os.iter()
            .map(|o| HBar {
                label: match &o.distro {
                    Some(d) => distro_name(d),
                    None => "Not reported yet".into(),
                },
                value: o.hosts,
                text: None,
                tone: "",
                href: o
                    .distro
                    .as_ref()
                    .map(|d| format!("/hosts?os={}", api::enc(d))),
            })
            .collect();
    if bars.len() > SHOWN {
        let rest: i64 = bars.split_off(SHOWN - 1).iter().map(|b| b.value).sum();
        bars.push(HBar {
            label: "Other".into(),
            value: rest,
            text: None,
            tone: "",
            href: None,
        });
    }
    view! { <HBars bars=bars/> }.into_any()
}

fn compliance(f: &FleetOverview) -> AnyView {
    let n = |v: i64| Some(thousands(v));
    view! {
        <div class="mini">
            <StatCard icon="shield-check" label="Compliant" value=n(f.compliant) tone="ok"
                title="Assessed, and no open finding is past its remediation target"/>
            <StatCard icon="alert" label="Warning" value=n(f.warning) tone="warn"
                title="Only medium or low risk findings are past their target"/>
            <StatCard icon="shield-alert" label="Critical" value=n(f.critical) tone="bad"
                title="A critical or high risk finding is past its target"/>
            <StatCard icon="shield-off" label="Never assessed" value=n(f.never_assessed)
                title="No completed vulnerability assessment yet"/>
        </div>
        <p class="muted small" style:margin="1rem 0 0">"Based on the remediation targets in your compliance policy."</p>
    }
    .into_any()
}

#[component]
fn PackageTrends(tick: RwSignal<u32>) -> impl IntoView {
    let session = use_session();
    let days = RwSignal::new("30".to_owned());
    // Installed packages are counted in thousands and updates in tens, so
    // they are separate views instead of two scales in one plot.
    let what = RwSignal::new("updates".to_owned());
    let data = LocalResource::new(move || {
        tick.track();
        let d = days.get();
        async move {
            api::get::<Vec<PackageTrendPoint>>(&format!("/fleet/package-trend?days={d}")).await
        }
    });
    view! {
        <section class="card c5">
            <div class="card-head">
                <h2>"Package trends"</h2>
                <div class="page-actions">
                    <Segmented label="Show" value=what options=&[("updates", "Updates"), ("total", "All packages")]/>
                    <Segmented label="Period" value=days options=&[("1", "24h"), ("7", "7d"), ("30", "30d"), ("90", "90d")]/>
                </div>
            </div>
            {move || match data.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(p)) if p.is_empty() && session.limited() => view! {
                    <EmptyState icon="activity" title="Not available"
                        text="The trend is recorded for the whole fleet, and your account is limited to some host groups."/>
                }.into_any(),
                Some(Ok(p)) if p.is_empty() => view! {
                    <EmptyState icon="activity" title="No trend recorded yet"
                        text="The worker records package totals every hour. The first points appear within an hour."/>
                }.into_any(),
                Some(Ok(p)) => {
                    let hourly = days.get_untracked().parse::<i32>().unwrap_or(30) <= 7;
                    let label = |t: &str| {
                        let s = short_time(t);
                        if hourly { s.get(5..).unwrap_or(&s).to_owned() } else { s.get(5..10).unwrap_or(&s).to_owned() }
                    };
                    let col = |f: fn(&PackageTrendPoint) -> i64| p.iter().map(|x| Some(f(x) as f64)).collect::<Vec<_>>();
                    let series = if what.get() == "total" {
                        vec![Series { name: "Installed packages", slot: 1, values: col(|x| x.total_packages) }]
                    } else {
                        vec![
                            Series { name: "Outdated", slot: 1, values: col(|x| x.outdated_packages) },
                            Series { name: "Security", slot: 3, values: col(|x| x.security_updates) },
                        ]
                    };
                    let few = p.len() < 3;
                    view! {
                        <LineChart label="Fleet package totals over time"
                            x=p.iter().map(|x| epoch_ms(&x.captured_hour).unwrap_or(0.0)).collect()
                            x_labels=p.iter().map(|x| label(&x.captured_hour)).collect()
                            notes=p.iter().map(|x| format!("{} of {} hosts reporting", x.hosts_reporting, x.hosts)).collect()
                            series=series/>
                        {few.then(|| view! { <p class="muted small">"Recording started recently; the line fills in as hourly totals arrive."</p> })}
                    }.into_any()
                }
            }}
        </section>
    }
}

/// A panel holding a list, with shared loading, error and empty states.
fn list_panel<T: Clone + 'static, V: IntoView + 'static>(
    data: Option<Result<Page<T>, api::ApiError>>,
    empty: impl Fn() -> AnyView,
    row: impl Fn(T) -> V,
) -> AnyView {
    match data {
        None => loading_block(),
        Some(Err(e)) => error_box(&e),
        Some(Ok(p)) if p.items.is_empty() => empty(),
        Some(Ok(p)) => view! {
            <ul class="list">{p.items.into_iter().map(|t| view! { <li>{row(t)}</li> }).collect_view()}</ul>
        }
        .into_any(),
    }
}

#[component]
fn RecentJobs(tick: RwSignal<u32>) -> impl IntoView {
    let shell = use_shell();
    let jobs = load::<Page<PatchJob>>(tick, "/patch-jobs?limit=6");
    view! {
        <section class="card c4">
            <div class="card-head"><h2>"Recent patch jobs"
                {move || shell.jobs.get().filter(|j| j.running > 0).map(|j| view! { <span class="count">{j.running}" running"</span> })}</h2>
                <a class="more" href="/patching">"View all"</a></div>
            {move || list_panel(jobs.get(), || view! {
                <EmptyState icon="wrench" title="No patch jobs yet" text="Plan a job to update hosts under approval."/>
            }.into_any(), |j| {
                let hosts = if j.target_count == 1 { "1 host".to_owned() } else { format!("{} hosts", j.target_count) };
                let time = match &j.started_at {
                    Some(s) => format!("started {}, {}", crate::components::relative(s),
                        duration(Some(s), j.finished_at.as_deref())),
                    None => format!("created {}", crate::components::relative(&j.created_at)),
                };
                view! {
                    <div class="grow">
                        <a class="line" href=format!("/patching/{}", j.id)>{j.name.clone()}</a>
                        <span class="muted small line">{format!("{hosts} · {} packages · {time}", j.planned_changes)}</span>
                    </div>
                    {badge(patch_badge(&j.status), humanize(&j.status))}
                }
            })}
        </section>
    }
}

#[component]
fn RecentCollection(tick: RwSignal<u32>) -> impl IntoView {
    let hosts = load::<Page<Host>>(tick, "/hosts?sort=last_inventory&limit=6");
    view! {
        <section class="card c4 last">
            <div class="card-head"><h2>"Recent collection"</h2><a class="more" href="/hosts?sort=last_inventory">"View hosts"</a></div>
            {move || list_panel(hosts.get(), || view! {
                <EmptyState icon="server" title="No inventory received yet"/>
            }.into_any(), |h| view! {
                <div class="grow">
                    <a class="line" href=format!("/hosts/{}", h.id)>{h.hostname.clone()}</a>
                    <span class="muted small line">{format!(
                        "{} packages · {}",
                        thousands(h.package_count.into()),
                        if h.updates_state.as_deref() == Some("ok") {
                            format!("{} updates", thousands(h.update_count.into()))
                        } else {
                            "updates not reported".to_owned()
                        },
                    )}</span>
                </div>
                <span class="muted small">{ago(h.last_inventory_at.as_deref())}</span>
            })}
        </section>
    }
}

/// How far a CVE can be fixed on the affected hosts.
pub fn remediation_badge(r: &str) -> AnyView {
    match r {
        "available" => badge("badge ok", "Fix available"),
        "partial" => badge("badge warn", "Fix for some hosts"),
        "subscription" => badge("badge warn", "Subscription fix"),
        _ => badge("badge", "No fix yet"),
    }
}

#[component]
fn NewestVulnerabilities(tick: RwSignal<u32>) -> impl IntoView {
    let vulns = load::<Page<FleetVulnerability>>(tick, "/vulnerabilities?sort=newest&limit=6");
    view! {
        <section class="card c7">
            <div class="card-head"><h2>"Newest vulnerabilities"</h2><a class="more" href="/vulnerabilities">"View vulnerabilities"</a></div>
            {move || match vulns.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(p)) if p.items.is_empty() => view! {
                    <EmptyState icon="shield-check" title="No open vulnerabilities" text="Assessed hosts have no open findings."/>
                }.into_any(),
                Some(Ok(p)) => view! {
                    <div class="table-scroll"><table>
                        <thead><tr><th scope="col">"CVE"</th><th scope="col">"Severity"</th><th scope="col" class="num">"Hosts"</th>
                            <th scope="col">"Detected"</th><th scope="col">"Status"</th></tr></thead>
                        <tbody>{p.items.into_iter().map(|v| view! {
                            <tr>
                                <td class="nowrap"><a href=format!("/cves/{}", v.cve_id)>{v.cve_id.clone()}</a>" "{v.kev.then(kev_badge)}</td>
                                <td>{severity_badge(v.severity.as_deref())}</td>
                                <td class="num">{thousands(v.hosts)}</td>
                                <td class="muted">{ago(Some(&v.first_detected_at))}</td>
                                <td>{remediation_badge(&v.remediation)}</td>
                            </tr>
                        }).collect_view()}</tbody>
                    </table></div>
                }.into_any(),
            }}
        </section>
    }
}

#[component]
fn RecentActivity(tick: RwSignal<u32>) -> impl IntoView {
    let log = load::<Page<AuditRecord>>(tick, "/audit-logs?limit=6");
    view! {
        <section class="card c5">
            <div class="card-head"><h2>"Recent activity"</h2><a class="more" href="/audit">"View audit log"</a></div>
            {move || list_panel(log.get(), || view! {
                <EmptyState icon="log" title="No activity recorded yet"/>
            }.into_any(), |r| view! {
                <div class="grow">
                    <span class="line">{crate::pages::audit::action_text(&r.action)}</span>
                    <span class="muted small line">{r.actor_name.clone().unwrap_or_else(|| humanize(&r.actor_type))}</span>
                </div>
                {(r.outcome != "success").then(|| badge("badge bad", humanize(&r.outcome)))}
                <span class="muted small">{ago(Some(&r.occurred_at))}</span>
            })}
        </section>
    }
}
