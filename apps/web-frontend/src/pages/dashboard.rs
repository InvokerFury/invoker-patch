//! Dashboard: the state of the fleet at a glance. Every figure comes from
//! the API; a panel without data says so.

use leptos::prelude::*;

use crate::api;
use crate::app::use_session;
use crate::components::{
    Donut, EmptyState, Figure, HBar, HBars, Icon, LineChart, Menu, Segmented, Series, Slice,
    StatCard, ago, alert_href, badge, duration, epoch_ms, error_box, humanize, kev_badge,
    loading_block, severity_badge, stat_skeletons, strip, thousands, use_shell,
};
use crate::live::{self, every, use_live};
use crate::pages::distro_name;
use crate::pages::fix::{FixButton, FixPanel};
use crate::pages::frameworks::{FRAMEWORKS, name};
use crate::pages::history::{FleetHistory, Problems};
use crate::pages::notifications::AlertingProblems;
use crate::pages::servers::Servers;
use crate::theme;
use crate::types::{
    AiQuestion, AiStatus, AlertEvent, AuditRecord, FleetOverview, FleetVulnerability, Host,
    Monitoring, NextWindow, PackageTrendPoint, Page, PatchJob, PlatformOverview, VulnSummary,
    Watched, patch_badge,
};

const HIDDEN: &str = "invoker-dashboard-hidden";
/// Hidden until the user asks for them: other pages show the same.
const HIDDEN_AT_FIRST: &str = "os,compliance,collection";
const REFRESH: &str = "invoker-dashboard-refresh";
const LIVE: &str = "live";
/// How often the dashboard loads its data: key, label and seconds. Live also
/// loads after a change; its timer shows what is not announced. Shorter
/// times would only load the server: hosts report about once a minute.
const REFRESH_TIMES: &[(&str, &str, Option<u32>)] = &[
    ("off", "Off", None),
    (LIVE, "Live", Some(60)),
    ("30s", "30 sec", Some(30)),
    ("1m", "1 min", Some(60)),
    ("5m", "5 min", Some(300)),
    ("15m", "15 min", Some(900)),
    ("30m", "30 min", Some(1800)),
    ("1h", "1 hour", Some(3600)),
];
/// Hosts and problems on the first page.
const HOSTS_SHOWN: i64 = 8;
const PROBLEMS_SHOWN: usize = 5;

/// One of these is enough for the overview of the platform.
const OVERVIEW: &str = "metrics.read|security_events.read|vulnerabilities.read|reports.read|patches.read|runbooks.read";

/// Panels that can be switched off, with the permission each one needs.
const PANELS: &[(&str, &str, &str)] = &[
    ("severity", "Open vulnerabilities", "vulnerabilities.read"),
    ("security", "Newest vulnerabilities", "vulnerabilities.read"),
    ("update", "Update status", "hosts.read"),
    ("os", "OS distribution", "hosts.read"),
    ("trend", "Package trends", "hosts.read"),
    ("compliance", "Host compliance", "hosts.read"),
    ("jobs", "Recent patch jobs", "patches.read"),
    ("collection", "Recent collection", "hosts.read"),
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

/// The entry of `REFRESH_TIMES` with this key, otherwise live.
fn refresh_time(key: Option<&str>) -> &'static (&'static str, &'static str, Option<u32>) {
    REFRESH_TIMES
        .iter()
        .find(|t| Some(t.0) == key)
        .unwrap_or(&REFRESH_TIMES[1])
}

/// Whether `secs` have passed since `since`, in milliseconds. A clock that was
/// set back counts as passed, or nothing would load for a long time.
fn passed(since: f64, secs: u32) -> bool {
    let gone = js_sys::Date::now() - since;
    gone < 0.0 || gone >= f64::from(secs) * 1000.0
}

#[component]
pub fn DashboardPage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let tick = RwSignal::new(0u32);
    let again = move || tick.update(|n| *n += 1);
    // The vulnerability list is the most expensive query of this page.
    let findings = RwSignal::new(0u32);
    let found_at = StoredValue::new(js_sys::Date::now());
    let find_again = move || {
        found_at.set_value(js_sys::Date::now());
        findings.update(|n| *n += 1);
    };
    let refresh = RwSignal::new(refresh_time(theme::load(REFRESH).as_deref()));
    let is_live = move || refresh.get_untracked().0 == LIVE;
    use_live().on(&[live::HOSTS, live::PATCH_JOBS], 15, move || {
        if is_live() {
            again();
        }
    });
    use_live().on(&[live::VULNERABILITIES], 60, move || {
        if is_live() {
            again();
            find_again();
        }
    });
    let loaded_at = StoredValue::new(js_sys::Date::now());
    let reload_all = move || {
        loaded_at.set_value(js_sys::Date::now());
        again();
        find_again();
        shell.refresh();
    };
    // Nobody looks at a hidden tab. It catches up when it is shown again.
    every(1, move || {
        let Some(secs) = refresh.get_untracked().2 else {
            return;
        };
        if !live::visible() || !passed(loaded_at.get_value(), secs) {
            return;
        }
        loaded_at.set_value(js_sys::Date::now());
        again();
        if !is_live() {
            shell.refresh();
            if passed(found_at.get_value(), 60) {
                find_again();
            }
        }
    });
    let hidden = RwSignal::new(
        theme::load(HIDDEN)
            .unwrap_or_else(|| HIDDEN_AT_FIRST.to_owned())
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
    let problems = LocalResource::new(move || {
        tick.track();
        let allowed = session.can("notifications.read");
        let url = format!(
            "/alerts?state=unresolved&category=monitoring&held=false&worst_first=true&limit={PROBLEMS_SHOWN}"
        );
        async move {
            if allowed {
                Some(api::get::<Page<AlertEvent>>(&url).await)
            } else {
                None
            }
        }
    });
    let fixing = (RwSignal::new(false), RwSignal::new(None::<AlertEvent>));
    let contact = move || shell.hosts.get().map(|h| (h.online, h.offline));

    view! {
        <header class="page-head hero">
            {move || headline(
                platform.get().flatten().and_then(Result::ok).and_then(|o| o.monitoring),
                match problems.get() {
                    None | Some(Some(Err(_))) => OpenProblems::Unknown,
                    Some(None) => OpenProblems::Hidden,
                    Some(Some(Ok(p))) => OpenProblems::Count(p.total),
                },
                contact(),
            )}
            <div class="page-actions">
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
            <div class="split" role="group" aria-label="Refresh">
                <button type="button" class="ghost" on:click=move |_| reload_all()>
                    <Icon name="refresh" class="icon sm"/>"Refresh"</button>
                <Menu label=Signal::derive(move || format!("Auto refresh: {}", refresh.get().1)) button_class="ghost"
                    trigger=ViewFn::from(move || view! { {move || refresh.get().1}<Icon name="chevron-down" class="icon sm"/> })>
                    <div class="menu-head muted small">"Auto refresh in this browser"</div>
                    {REFRESH_TIMES.iter().map(|t| {
                        let chosen = move || refresh.get().0 == t.0;
                        view! {
                            <button type="button" class="menu-item" data-close="" aria-pressed=move || chosen().to_string()
                                on:click=move |_| {
                                    refresh.set(t);
                                    theme::store(REFRESH, t.0);
                                    if t.2.is_some() { reload_all(); }
                                }>
                                <span class="grow">{t.1}
                                    {(t.0 == LIVE).then(|| view! { <span class="muted small">" · when something changes"</span> })}</span>
                                {move || chosen().then(|| view! { <Icon name="check" class="icon sm"/> })}
                            </button>
                        }
                    }).collect_view()}
                </Menu>
            </div>
            </div>
        </header>

        <AlertingProblems/>
        {move || problems.get().flatten().and_then(|p| match p {
            Err(e) => Some(error_box(&e)),
            Ok(p) => (p.total > 0).then(|| problem_list(p, fixing)),
        })}
        <FixPanel open=fixing.0 chosen=fixing.1/>

        {move || match platform.get() {
            None => stat_skeletons(4),
            Some(None) => ().into_any(),
            Some(Some(Err(e))) => error_box(&e),
            Some(Some(Ok(o))) => o.monitoring.map(|m| monitoring(&m, contact())).into_any(),
        }}
        {move || {
            let o = platform.get().flatten().and_then(Result::ok);
            let f = match fleet.get().flatten() {
                Some(Err(e)) => return error_box(&e),
                other => other.and_then(Result::ok),
            };
            let reboots = shell.hosts.get().map(|h| h.reboot_required);
            section("Updates and vulnerabilities", 6, updates(f.as_ref(), o.as_ref(), reboots))
        }}
        <Show when=move || shown("severity") || shown("security")>
            <div class="dash">
                {move || shown("severity").then(|| view! {
                    <section class="card c5"><div class="card-head"><h2>"Open vulnerabilities"</h2>
                        <a class="more" href="/vulnerabilities">"View all"</a></div>
                        {move || match platform.get().flatten() {
                            None => loading_block(),
                            Some(Err(e)) => error_box(&e),
                            Some(Ok(o)) => o.vulnerabilities.as_ref().map(by_severity).into_any(),
                        }}</section>
                })}
                {move || shown("security").then(|| view! { <NewestVulnerabilities tick=findings/> })}
            </div>
        </Show>
        {session.can("metrics.read").then(|| view! {
            <Servers tick=tick rows=HOSTS_SHOWN/>
            <div class="dash"><FleetHistory reload=tick wide=true/></div>
        })}
        <Problems tick=tick/>

        {move || section("Compliance", 4, governance(
            fleet.get().flatten().and_then(Result::ok).as_ref(),
            platform.get().flatten().and_then(Result::ok).as_ref(),
        ))}
        {move || (!session.can("hosts.read") && !session.shows(OVERVIEW)).then(|| view! {
            <EmptyState icon="shield" title="No fleet data for your role"
                text="Your role does not include access to hosts. Use the menu for the pages you can open."/>
        })}

        <Show when=move || PANELS.iter().any(|(k, ..)| !["severity", "security"].contains(k) && shown(k))><h2 class="section-title">"Activity"</h2></Show>
        <div class="dash">
            {move || shown("update").then(|| view! {
                <section class="card c6"><div class="card-head"><h2>"Update status"</h2></div>
                    {move || panel(fleet.get(), update_status)}</section>
            })}
            {move || shown("os").then(|| view! {
                <section class="card c6"><div class="card-head"><h2>"OS distribution"</h2></div>
                    {move || panel(fleet.get(), os_distribution)}</section>
            })}
            {move || shown("trend").then(|| view! { <PackageTrends tick=tick/> })}
            {move || shown("compliance").then(|| view! {
                <section class="card c6"><div class="card-head"><h2>"Host compliance"</h2>
                    <Show when=move || session.can("reports.read")><a class="more" href="/compliance">"View compliance"</a></Show></div>
                    {move || panel(fleet.get(), compliance)}</section>
            })}
            {move || shown("jobs").then(|| view! { <RecentJobs tick=tick/> })}
            {move || shown("collection").then(|| view! { <RecentCollection tick=tick/> })}
            {move || shown("activity").then(|| view! { <RecentActivity tick=tick/> })}
            {move || shown("windows").then(|| view! {
                <section class="card c6"><div class="card-head"><h2>"Maintenance windows"</h2>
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

enum OpenProblems {
    /// Not loaded, or not to be had: nothing may be called fine.
    Unknown,
    /// The user may not read alerts.
    Hidden,
    Count(i64),
}

/// The state of everything that is watched, in one sentence.
fn headline(
    m: Option<Monitoring>,
    problems: OpenProblems,
    contact: Option<(i64, i64)>,
) -> impl IntoView {
    let checks = |f: fn(&Watched) -> i64| {
        m.as_ref().map_or(0, |m| {
            f(&m.service_checks)
                + m.external_checks.as_ref().map_or(0, f)
                + m.network_devices.as_ref().map_or(0, f)
        })
    };
    let (total, failing) = (checks(|w| w.total), checks(|w| w.failing));
    let unanswered = checks(|w| w.unknown);
    let short = m.as_ref().map_or(0, |m| m.hosts.critical);
    let services = m.as_ref().map_or(0, |m| m.hosts.failed_services);
    let near = m.as_ref().map_or(0, |m| m.hosts.warning + m.filling);
    let silent = m.as_ref().map_or(0, |m| m.hosts.stale + m.hosts.none);
    let maintained = m.as_ref().map_or(0, |m| m.in_maintenance);
    let offline = contact.map_or(0, |c| c.1);
    // An offline host has no figures either.
    let silent = (silent - offline).max(0);
    let watched = total + contact.map_or(0, |c| c.0 + c.1);
    let (tone, icon, title) = match problems {
        OpenProblems::Count(n) if n > 0 => (
            "bad",
            "alert",
            format!(
                "{} your attention",
                plural(n, "problem needs", "problems need")
            ),
        ),
        OpenProblems::Unknown => ("none", "activity", "Dashboard".to_owned()),
        _ if m.is_none() || contact.is_none() => ("none", "activity", "Dashboard".to_owned()),
        _ if watched == 0 => ("none", "server", "Nothing is watched yet".to_owned()),
        // What is broken may well be what is worked on.
        _ if maintained > 0 => ("warn", "wrench", "Maintenance in progress".to_owned()),
        _ if short + services + failing + offline > 0 => {
            ("warn", "alert", "Something needs a look".to_owned())
        }
        _ if near + silent + unanswered > 0 => (
            "warn",
            "info",
            "Running, with something to watch".to_owned(),
        ),
        _ => ("ok", "check-circle", "Everything is running".to_owned()),
    };
    let mut parts = vec![];
    if let Some((online, offline)) = contact {
        let text = format!(
            "{} of {} online",
            thousands(online),
            plural(online + offline, "host", "hosts")
        );
        parts.push((text, hosts_href(offline)));
    }
    for (n, one, many, href) in [
        (
            short,
            "host short of resources",
            "hosts short of resources",
            "/aiops?level=critical",
        ),
        (services, "failed service", "failed services", FAILED),
        (near, "close to a limit", "close to a limit", "/aiops"),
        (
            silent,
            "host without figures",
            "hosts without figures",
            if m.as_ref().is_some_and(|m| m.hosts.stale > 0) {
                "/aiops?level=stale"
            } else {
                "/aiops?level=none"
            },
        ),
        (
            maintained,
            "host in maintenance",
            "hosts in maintenance",
            "/maintenance",
        ),
    ] {
        if n > 0 {
            parts.push((plural(n, one, many), href));
        }
    }
    if total > 0 {
        let text = match failing {
            0 if unanswered == 0 => plural(total, "check, none failing", "checks, none failing"),
            0 => format!(
                "{} of {} without an answer",
                thousands(unanswered),
                plural(total, "check", "checks")
            ),
            f => format!("{} of {} failing", f, plural(total, "check", "checks")),
        };
        // The first kind with something wrong.
        let wrong = |w: Option<&Watched>| w.is_some_and(|w| w.failing + w.unknown > 0);
        let href = match m.as_ref() {
            Some(m) if wrong(m.external_checks.as_ref()) && !wrong(Some(&m.service_checks)) => {
                "/aiops/external"
            }
            Some(m) if wrong(m.network_devices.as_ref()) && !wrong(Some(&m.service_checks)) => {
                "/aiops/network"
            }
            Some(m) => checks_href(&m.service_checks),
            None => "/aiops/checks",
        };
        parts.push((text, href));
    }
    view! {
        <div class=format!("state tone-{tone}")>
            <span class="state-mark" aria-hidden="true"><Icon name=icon/></span>
            <div><h1>{title}</h1><p>{parts.into_iter().enumerate().map(|(i, (text, href))| view! {
                {(i > 0).then_some(" · ")}<a href=href>{text}</a>
            }).collect_view()}</p></div>
        </div>
    }
}

/// The most severe open problems.
fn problem_list(
    p: Page<AlertEvent>,
    (open, chosen): (RwSignal<bool>, RwSignal<Option<AlertEvent>>),
) -> AnyView {
    let more = p.total - p.items.len() as i64;
    view! {
        <section class="card problems" aria-label="Open problems">
            <ul class="list">{p.items.into_iter().map(|a| view! {
                <li>
                    {severity_badge(Some(&a.severity))}
                    <div class="grow">
                        <a class="line" href=alert_href(&a)>{a.title.clone()}</a>
                        <span class="muted small line">{a.summary.clone()}</span>
                    </div>
                    {(a.state == "acknowledged").then(|| badge("badge info", "Acknowledged"))}
                    <span class="muted small nowrap">{ago(Some(&a.created_at))}</span>
                    <FixButton alert=a open=open chosen=chosen/>
                </li>
            }).collect_view()}</ul>
            {(more > 0).then(|| view! {
                <a class="more-row" href="/notifications?category=monitoring&state=unresolved">{format!("Show {} more", thousands(more))}</a>
            })}
        </section>
    }
    .into_any()
}

/// Hosts with a failed service.
const FAILED: &str = "/hosts?state=failed_service";

fn hosts_href(offline: i64) -> &'static str {
    if offline > 0 {
        "/hosts?state=offline"
    } else {
        "/hosts"
    }
}

fn checks_href(w: &Watched) -> &'static str {
    if w.failing > 0 {
        "/aiops/checks?state=failing"
    } else {
        "/aiops/checks"
    }
}

/// Resource usage, of the hosts that are short of something if there are any.
fn usage_href(short: i64) -> &'static str {
    if short > 0 {
        "/aiops?level=critical"
    } else {
        "/aiops"
    }
}

fn section(title: &'static str, columns: u8, figures: Vec<Figure>) -> AnyView {
    if figures.is_empty() {
        return ().into_any();
    }
    view! { <h2 class="section-title">{title}</h2>{strip(columns, figures)} }.into_any()
}

fn figure(label: &str, value: Option<String>, hint: impl Into<String>, href: &str) -> Figure {
    Figure {
        label: label.to_owned(),
        value,
        hint: hint.into(),
        tone: "",
        href: Some(href.to_owned()),
    }
}

/// `tone` when there is something to do.
fn when(n: i64, tone: &'static str) -> &'static str {
    if n > 0 { tone } else { "" }
}

fn monitoring(m: &Monitoring, contact: Option<(i64, i64)>) -> AnyView {
    let h = &m.hosts;
    let mean = |v: Option<f64>| v.map(|v| format!("{v:.0}%"));
    let mut all = vec![];
    if let Some((online, offline)) = contact {
        all.push(Figure {
            tone: when(offline, "bad"),
            ..figure(
                "Hosts online",
                Some(thousands(online)),
                match offline {
                    0 => "all of them".to_owned(),
                    n => format!("{} offline", thousands(n)),
                },
                hosts_href(offline),
            )
        });
    }
    all.push(Figure {
        tone: when(h.critical_cpu, "bad"),
        ..figure(
            "CPU",
            mean(h.cpu),
            match h.critical_cpu {
                0 => "mean of all hosts".to_owned(),
                n => format!("{} at 90% or more", plural(n, "host", "hosts")),
            },
            usage_href(h.critical_cpu),
        )
    });
    all.push(Figure {
        tone: when(h.critical_memory, "bad"),
        ..figure(
            "Memory",
            mean(h.memory),
            match h.critical_memory {
                0 => "mean of all hosts".to_owned(),
                n => format!("{} at 90% or more", plural(n, "host", "hosts")),
            },
            usage_href(h.critical_memory),
        )
    });
    all.push(Figure {
        tone: if h.critical_disk > 0 {
            "bad"
        } else {
            when(m.filling, "warn")
        },
        ..figure(
            "Disks almost full",
            (h.ok + h.warning + h.critical > 0).then(|| thousands(h.critical_disk)),
            match m.filling {
                0 => "hosts at 90% or more".to_owned(),
                n => format!("{} full within 90 days", thousands(n)),
            },
            usage_href(h.critical_disk),
        )
    });
    all.push(Figure {
        tone: when(h.failed_services, "bad"),
        ..figure(
            "Failed services",
            Some(thousands(h.failed_services)),
            "reported by systemd",
            if h.failed_services > 0 {
                FAILED
            } else {
                "/hosts"
            },
        )
    });
    for (label, w, href) in [
        (
            "Service checks",
            Some(&m.service_checks),
            checks_href(&m.service_checks),
        ),
        (
            "Websites & domains",
            m.external_checks.as_ref(),
            "/aiops/external",
        ),
        (
            "Network devices",
            m.network_devices.as_ref(),
            "/aiops/network",
        ),
    ] {
        let Some(w) = w else { continue };
        all.push(if w.total == 0 {
            Figure {
                value: Some("–".into()),
                ..figure(label, None, "none set up yet", href)
            }
        } else {
            Figure {
                tone: if w.failing > 0 {
                    "bad"
                } else {
                    when(w.unknown, "warn")
                },
                ..figure(
                    label,
                    Some(format!("{}/{}", w.total - w.failing - w.unknown, w.total)),
                    match (w.failing, w.unknown) {
                        (0, 0) => "all working".to_owned(),
                        (0, u) => format!("{} without an answer", thousands(u)),
                        (f, 0) => format!("{} failing", thousands(f)),
                        (f, u) => format!(
                            "{} failing, {} without an answer",
                            thousands(f),
                            thousands(u)
                        ),
                    },
                    href,
                )
            }
        });
    }
    strip(4, all)
}

fn updates(
    f: Option<&FleetOverview>,
    o: Option<&PlatformOverview>,
    reboots: Option<i64>,
) -> Vec<Figure> {
    let mut all = vec![];
    if let Some(f) = f {
        let silent = f.update_error + f.update_unknown;
        let hint = match silent {
            0 => format!("of {}", plural(f.hosts, "host", "hosts")),
            n => format!("{} without a report", thousands(n)),
        };
        let known = f.hosts > silent;
        all.push(Figure {
            tone: when(f.needs_updates, "warn"),
            ..figure(
                "Hosts to update",
                known.then(|| thousands(f.needs_updates)),
                hint.clone(),
                "/hosts?updates=pending",
            )
        });
        all.push(Figure {
            tone: when(f.security_updates, "bad"),
            ..figure(
                "Security updates",
                known.then(|| thousands(f.security_updates)),
                match known {
                    true => format!("of {} outdated packages", thousands(f.outdated_packages)),
                    false => "no package report yet".to_owned(),
                },
                "/packages?status=security",
            )
        });
        all.push(Figure {
            tone: when(reboots.unwrap_or(0), "warn"),
            ..figure(
                "Reboots needed",
                reboots.map(thousands),
                "to finish an update",
                "/hosts?reboot=1",
            )
        });
        all.push(Figure {
            tone: when(f.vulnerable_hosts, "warn"),
            ..figure(
                "Vulnerable hosts",
                (f.never_assessed < f.hosts).then(|| thousands(f.vulnerable_hosts)),
                match f.never_assessed {
                    0 => format!("of {}", plural(f.hosts, "host", "hosts")),
                    n => format!("{} not assessed", thousands(n)),
                },
                "/hosts?vulnerable=1&sort=risk",
            )
        });
    }
    if let Some(v) = o.and_then(|o| o.vulnerabilities.as_ref()) {
        all.push(Figure {
            tone: when(v.critical + v.kev, "bad"),
            ..figure(
                "Critical CVEs",
                (v.hosts_assessed + v.cves > 0).then(|| thousands(v.critical)),
                match v.hosts_assessed + v.cves {
                    0 => "no host is assessed yet".to_owned(),
                    _ => format!("{} known to be exploited", thousands(v.kev)),
                },
                "/vulnerabilities?severity=critical",
            )
        });
    }
    if let Some(n) = o.and_then(|o| o.approvals) {
        all.push(Figure {
            tone: when(n, "warn"),
            ..figure(
                "Waiting for approval",
                Some(thousands(n)),
                if n > 0 {
                    "a person has to decide"
                } else {
                    "nothing to decide"
                },
                "/approvals",
            )
        });
    }
    all
}

/// CVEs with open findings, by CVSS severity.
fn by_severity(v: &VulnSummary) -> AnyView {
    // The last assessment of a host can fail while its findings stay open.
    if v.cves == 0 && v.hosts_assessed == 0 {
        return view! {
            <EmptyState icon="shield" title="No host is assessed yet" text="Hosts are assessed after they report their packages."/>
        }
        .into_any();
    }
    if v.cves == 0 {
        return view! {
            <EmptyState icon="shield-check" title="No open findings" text="Only hosts that were assessed are counted."/>
        }
        .into_any();
    }
    let slice = |label, value, tone, severity: &str| Slice {
        label,
        value,
        tone,
        href: Some(format!("/vulnerabilities?severity={severity}")),
    };
    let mut s = vec![
        slice("Critical", v.critical, "bad", "critical"),
        slice("High", v.high, "high", "high"),
        slice("Medium", v.medium, "warn", "medium"),
        slice("Low", v.low, "info", "low"),
    ];
    if v.unscored > 0 {
        s.push(slice("Not scored yet", v.unscored, "none", "unscored"));
    }
    let facts = [
        (v.kev, "known to be exploited"),
        (v.fixable, "with a fix"),
        (v.resolved_30d, "findings closed in 30 days"),
    ]
    .map(|(n, what)| format!("{} {what}", thousands(n)))
    .join(" · ");
    view! { <Donut slices=s center="open CVEs"/><p class="muted small donut-note">{facts}</p> }
        .into_any()
}

fn governance(f: Option<&FleetOverview>, o: Option<&PlatformOverview>) -> Vec<Figure> {
    // Reports are not for users limited to some hosts.
    let Some(o) = o.filter(|o| o.frameworks.is_some()) else {
        return vec![];
    };
    let mut all = vec![];
    if let Some(f) = f {
        let assessed = f.compliant + f.warning + f.critical;
        all.push(Figure {
            tone: if f.critical > 0 {
                "bad"
            } else {
                when(f.warning, "warn")
            },
            ..figure(
                "Patched in time",
                (assessed > 0).then(|| format!("{}/{assessed}", f.compliant)),
                match f.critical + f.warning {
                    0 if assessed == 0 => "no host assessed yet".to_owned(),
                    0 => "hosts within their targets".to_owned(),
                    n => format!("{} past the target", plural(n, "host", "hosts")),
                },
                "/compliance",
            )
        });
    }
    for f in o.frameworks.iter().flatten() {
        let judged = f.controls - f.not_assessed;
        all.push(figure(
            &name(&FRAMEWORKS, &f.id),
            f.ready_percent.map(|p| format!("{p:.1}%")),
            match judged {
                0 => "not assessed yet".to_owned(),
                n => format!(
                    "controls in place, {} of {} assessed",
                    thousands(n),
                    thousands(f.controls)
                ),
            },
            &format!("/frameworks/{}", f.id),
        ));
    }
    if let Some(r) = &o.risks {
        all.push(Figure {
            tone: if r.critical > 0 {
                "bad"
            } else {
                when(r.high, "warn")
            },
            ..figure(
                "High and critical risks",
                (r.open > 0).then(|| thousands(r.critical + r.high)),
                match (r.open, r.overdue) {
                    (0, _) => "the register is empty".to_owned(),
                    (n, 0) => format!("of {} open", thousands(n)),
                    (n, late) => format!(
                        "of {} open, {} past the review",
                        thousands(n),
                        thousands(late)
                    ),
                },
                "/risks",
            )
        });
    }
    all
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
                    <a class="line" href="/maintenance-windows">{w.name}</a>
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
        <section class="card c6">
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
        <section class="card c6">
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
                        // Otherwise a point stands for a whole day in UTC.
                        if hourly {
                            format!("{} {}", crate::time::month_day(t), crate::time::clock(t))
                        } else {
                            t.get(5..10).unwrap_or(t).to_owned()
                        }
                    };
                    let col = |f: fn(&PackageTrendPoint) -> i64| p.iter().map(|x| Some(f(x) as f64)).collect::<Vec<_>>();
                    let series = if what.get() == "total" {
                        vec![Series { name: "Installed packages".into(), slot: 1, values: col(|x| x.total_packages) }]
                    } else {
                        vec![
                            Series { name: "Outdated".into(), slot: 1, values: col(|x| x.outdated_packages) },
                            Series { name: "Security".into(), slot: 3, values: col(|x| x.security_updates) },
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
        <section class="card c6">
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
        <section class="card c6">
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
                    <EmptyState icon="shield-check" title="No open findings" text="Only hosts that were assessed are counted."/>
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
        <section class="card c6">
            <div class="card-head"><h2>"Recent activity"</h2><a class="more" href="/audit">"View audit log"</a></div>
            {move || list_panel(log.get(), || view! {
                <EmptyState icon="log" title="No activity recorded yet"/>
            }.into_any(), |r| view! {
                <div class="grow">
                    <a class="line" href=format!("/audit?action={}", api::enc(&r.action))>{crate::pages::audit::action_text(&r.action)}</a>
                    <span class="muted small line">{r.actor_name.clone().unwrap_or_else(|| humanize(&r.actor_type))}</span>
                </div>
                {(r.outcome != "success").then(|| badge("badge bad", humanize(&r.outcome)))}
                <span class="muted small">{ago(Some(&r.occurred_at))}</span>
            })}
        </section>
    }
}
