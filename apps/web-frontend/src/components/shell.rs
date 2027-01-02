//! Application frame: sidebar, top bar, global search, notification center
//! and user menu.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_location, use_navigate};

use super::icon::{BrandMark, BrandOrg, Icon};
use super::overlay::{Menu, Toasts, use_toasts};
use super::ui::{EmptyState, ago, error_box, humanize, thousands};
use crate::app::{Session, use_session};
use crate::live::{self, Live, every, use_live};
use crate::pages::ai::AssistantPanel;
use crate::types::{
    AlertEvent, AlertOverview, CveRow, FleetPackage, FleetSummary, FleetVulnerability, Host,
    JobSummary, Page, PatchJob, ServerVersion, severity_class,
};
use crate::{api, theme};

/// Counts the frame and the dashboard both show, refreshed after a change
/// and every minute.
#[derive(Clone, Copy)]
pub struct ShellData {
    pub hosts: RwSignal<Option<FleetSummary>>,
    pub alerts: RwSignal<Option<AlertOverview>>,
    pub jobs: RwSignal<Option<JobSummary>>,
    /// Last breadcrumb of a detail page (host name, CVE id, job name).
    pub crumb: RwSignal<Option<String>>,
    session: Session,
}

impl ShellData {
    pub fn refresh(&self) {
        let s = *self;
        if s.session.can("hosts.read") {
            spawn_local(async move {
                if let Ok(v) = api::get("/hosts/summary").await {
                    let _ = s.hosts.try_set(Some(v));
                }
            });
        }
        if s.session.can("patches.read") {
            spawn_local(async move {
                if let Ok(v) = api::get("/patch-jobs/summary").await {
                    let _ = s.jobs.try_set(Some(v));
                }
            });
        }
        s.refresh_alerts();
    }

    pub fn refresh_alerts(&self) {
        let s = *self;
        if s.session.can("notifications.read") {
            spawn_local(async move {
                if let Ok(v) = api::get("/alerts/overview").await {
                    let _ = s.alerts.try_set(Some(v));
                }
            });
        }
    }
}

pub fn use_shell() -> ShellData {
    expect_context::<ShellData>()
}

struct NavItem {
    href: &'static str,
    icon: &'static str,
    label: &'static str,
    /// Permission needed; empty for everyone.
    needs: &'static str,
    /// Other path prefixes that belong to this entry.
    also: &'static [&'static str],
}

const fn item(
    href: &'static str,
    icon: &'static str,
    label: &'static str,
    needs: &'static str,
    also: &'static [&'static str],
) -> NavItem {
    NavItem {
        href,
        icon,
        label,
        needs,
        also,
    }
}

const NAV: &[(&str, &[NavItem])] = &[
    (
        "Overview",
        &[
            item("/", "dashboard", "Dashboard", "", &[]),
            item(
                "/approvals",
                "check-circle",
                "Approvals",
                "patches.read|vulnerabilities.read|runbooks.read",
                &[],
            ),
            item(
                "/notifications",
                "bell",
                "Notifications",
                "notifications.read",
                &[],
            ),
        ],
    ),
    (
        "Monitoring",
        &[
            item("/aiops", "activity", "Resource usage", "metrics.read", &[]),
            item(
                "/applications",
                "layers",
                "Applications",
                "metrics.read",
                &[],
            ),
            item("/hosts", "server", "Hosts", "hosts.read", &["/host-groups"]),
            item(
                "/containers",
                "container",
                "Containers",
                "inventory.read",
                &[],
            ),
            item(
                "/aiops/checks",
                "wifi",
                "Service checks",
                "metrics.read",
                &[],
            ),
            item(
                "/aiops/external",
                "globe",
                "Websites & domains",
                "metrics.read",
                &[],
            ),
            item(
                "/availability",
                "calendar",
                "Availability (SLA)",
                "metrics.read",
                &[],
            ),
            item(
                "/aiops/network",
                "network",
                "Network devices",
                "metrics.read",
                &[],
            ),
            item("/maintenance", "wrench", "Maintenance", "metrics.read", &[]),
        ],
    ),
    (
        "AIOps",
        &[
            item("/ai", "sparkle", "Ask AI", "ai.use", &[]),
            item("/runbooks", "play", "Runbooks", "runbooks.read", &[]),
        ],
    ),
    (
        "Vulnerabilities & patching",
        &[
            item(
                "/vulnerabilities",
                "shield-alert",
                "Vulnerabilities",
                "vulnerabilities.read",
                &["/exceptions"],
            ),
            item("/intel", "bug", "CVE Intelligence", "cves.read", &["/cves"]),
            item(
                "/patching",
                "wrench",
                "Patch Jobs",
                "patches.read",
                &[
                    "/patch-schedules",
                    "/maintenance-windows",
                    "/service-restarts",
                ],
            ),
            item("/packages", "package", "Packages", "inventory.read", &[]),
            item(
                "/repositories",
                "repo",
                "Repositories",
                "inventory.read",
                &[],
            ),
        ],
    ),
    (
        "Compliance",
        &[
            item(
                "/compliance",
                "shield-check",
                "Patch compliance",
                "reports.read",
                &[],
            ),
            item(
                "/frameworks",
                "layers",
                "PCI DSS & ISO 27001",
                "reports.read",
                &["/evidence", "/findings"],
            ),
            item("/risks", "flame", "Risk register", "reports.read", &[]),
            item(
                "/benchmarks",
                "list-checks",
                "CIS Benchmarks",
                "vulnerabilities.read",
                &[],
            ),
            item("/reports", "report", "Reports", "reports.read", &[]),
        ],
    ),
    (
        "Platform",
        &[
            item(
                "/enroll",
                "plus-server",
                "Enroll Hosts",
                "agents.enroll",
                &[],
            ),
            item(
                "/agent-updates",
                "download",
                "Agent Updates",
                "agents.update",
                &[],
            ),
            item(
                "/integrations",
                "plug",
                "Integrations",
                "settings.read",
                &[],
            ),
            item(
                "/ai/settings",
                "sparkle",
                "AI Settings",
                "settings.read",
                &[],
            ),
            item("/customers", "layers", "Customers", "tenants.write", &[]),
            item("/users", "users", "Users", "users.read", &[]),
            item("/roles", "key", "Roles", "roles.read", &[]),
            item("/audit", "log", "Audit Log", "audit.read", &[]),
            item("/account", "user", "My Account", "", &[]),
            item("/settings", "settings", "Settings", "", &[]),
        ],
    ),
];

/// Groups that are always open. The ones after them open one at a time.
const ALWAYS_OPEN: &[&str] = &["Overview", "Monitoring"];

/// The group of the page at `path`, if it can be closed.
fn folding_group(path: &str) -> Option<&'static str> {
    NAV.iter()
        .find(|(_, items)| items.iter().any(|i| is_active(i, path)))
        .map(|(label, _)| *label)
        .filter(|l| !ALWAYS_OPEN.contains(l))
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || (prefix != "/" && path.starts_with(prefix) && path[prefix.len()..].starts_with('/'))
}

fn is_active(i: &NavItem, path: &str) -> bool {
    // `/aiops/checks` has an entry of its own below `/aiops`.
    let nested = NAV
        .iter()
        .flat_map(|(_, items)| *items)
        .any(|o| o.href != i.href && i.href != "/" && under(o.href, i.href) && under(path, o.href));
    !nested && (under(path, i.href) || i.also.iter().any(|p| under(path, p)))
}

/// Pages below a navigation entry, for breadcrumbs.
fn child_title(path: &str) -> Option<&'static str> {
    Some(match path {
        "/exceptions" => "Accepted CVEs",
        "/host-groups" => "Host groups",
        "/service-restarts" => "Service restarts",
        "/runbooks/runs" => "Runs",
        "/approvals/decisions" => "Decisions",
        "/approvals/policies" => "Policies",
        "/patch-schedules" => "Patch schedules",
        "/maintenance-windows" => "Maintenance windows",
        "/notifications/channels" => "Channels",
        "/notifications/rules" => "Alert rules",
        "/notifications/limits" => "Alert limits",
        "/notifications/dependencies" => "Dependencies",
        "/notifications/deliveries" => "Delivery history",
        _ => return None,
    })
}

/// Where releases of this platform are published.
const RELEASES: &str = "https://github.com/InvokerFury/invoker-patch/releases";
const COLLAPSED: &str = "invoker-sidebar-collapsed";

#[component]
pub fn Shell(children: Children) -> impl IntoView {
    let session = use_session();
    let data = ShellData {
        hosts: RwSignal::new(None),
        alerts: RwSignal::new(None),
        jobs: RwSignal::new(None),
        crumb: RwSignal::new(None),
        session,
    };
    provide_context(data);
    data.refresh();
    let live = Live::provide();
    // Hosts going offline are not a change in the database, so the counts
    // are also refreshed on a timer.
    every(60, move || data.refresh());
    live.on(&[live::HOSTS, live::PATCH_JOBS], 5, move || data.refresh());
    live.on(&[live::ALERTS], 2, move || data.refresh_alerts());
    let path = use_location().pathname;
    let nav_open = RwSignal::new(false);
    let collapsed = RwSignal::new(theme::load(COLLAPSED).as_deref() == Some("1"));
    // Following a link closes the mobile menu.
    Effect::new(move || {
        path.track();
        nav_open.set(false);
    });
    let class = move || {
        format!(
            "layout{}{}",
            if collapsed.get() { " collapsed" } else { "" },
            if nav_open.get() { " nav-open" } else { "" }
        )
    };
    view! {
        <a class="skip" href="#content" rel="external">"Skip to content"</a>
        <div class=class>
            <AppSidebar collapsed=collapsed/>
            <button type="button" class="scrim" aria-label="Close menu" on:click=move |_| nav_open.set(false)></button>
            <TopNavbar nav_open=nav_open/>
            <main id="content" tabindex="-1">{children()}</main>
        </div>
    }
}

fn sign_out(session: Session, toasts: Toasts) {
    spawn_local(async move {
        match api::send::<(), ()>("POST", "/auth/logout", None).await {
            Err(e) if e.status != 401 => toasts.error(format!("Not signed out. {e}")),
            _ => session.set(None),
        }
    });
}

fn display_name(session: Session) -> String {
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
}

fn role_text(session: Session) -> String {
    session.0.with(|m| {
        m.as_ref()
            .map(|m| {
                m.roles
                    .iter()
                    .map(|r| humanize(r))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "No role".into())
    })
}

fn initials(name: &str) -> String {
    name.split([' ', '.', '-', '_'])
        .filter_map(|p| p.chars().next())
        .take(2)
        .collect()
}

#[component]
fn AppSidebar(collapsed: RwSignal<bool>) -> impl IntoView {
    let toasts = use_toasts();
    let session = use_session();
    let data = use_shell();
    let path = use_location().pathname;
    // Going to a page opens its group. Elsewhere the last one stays open.
    let current = Memo::new(move |_| folding_group(&path.get()));
    let open = RwSignal::new(current.get_untracked());
    Effect::new(move || {
        if let Some(g) = current.get() {
            open.set(Some(g));
        }
    });
    let version = RwSignal::new(None::<ServerVersion>);
    let ask = move || {
        spawn_local(async move {
            if let Ok(v) = api::get("/version").await {
                let _ = version.try_set(Some(v));
            }
        });
    };
    ask();
    every(3600, ask);
    // Badges beside entries that have something to look at.
    let counts = move |href: &str| -> AnyView {
        match href {
            "/hosts" => data
                .hosts
                .get()
                .map(|h| view! {
                    <span class="count ok" title="Online hosts">{thousands(h.online)}</span>
                    {(h.offline > 0).then(|| view! { <span class="count bad" title="Offline hosts">{thousands(h.offline)}</span> })}
                })
                .into_any(),
            "/patching" => data
                .jobs
                .get()
                .filter(|j| j.awaiting_approval > 0)
                .map(|j| view! { <span class="count warn" title="Jobs awaiting approval">{thousands(j.awaiting_approval)}</span> })
                .into_any(),
            "/notifications" => data
                .alerts
                .get()
                .filter(|a| a.unread > 0)
                .map(|a| view! { <span class="count bad" title="Unread open alerts">{thousands(a.unread)}</span> })
                .into_any(),
            _ => ().into_any(),
        }
    };
    let groups = NAV
        .iter()
        .map(|(label, items)| {
            let visible = move || {
                items
                    .iter()
                    .filter(|i| session.shows(i.needs))
                    // These are not about the hosts of a user.
                    .filter(|i| {
                        !matches!(i.href, "/aiops/external" | "/aiops/network" | "/frameworks" | "/risks") || !session.limited()
                    })
                    .collect::<Vec<_>>()
            };
            view! {
                {move || {
                    let items = visible();
                    let label = *label;
                    let folds = !ALWAYS_OPEN.contains(&label);
                    let shown = move || !folds || open.get() == Some(label);
                    let hrefs: Vec<&str> = items.iter().map(|i| i.href).collect();
                    let head = if folds {
                        view! {
                            <button type="button" class="nav-fold" aria-expanded=move || shown().to_string()
                                class:current=move || current.get() == Some(label)
                                on:click=move |_| open.update(|o| *o = (*o != Some(label)).then_some(label))>
                                <span class="text">{label}</span>
                                {move || (!shown()).then(|| hrefs.iter().map(|h| counts(h)).collect_view())}
                                <Icon name="chevron-right" class="icon sm"/>
                            </button>
                        }
                        .into_any()
                    } else {
                        view! { <span class="nav-label">{label}</span> }.into_any()
                    };
                    (!items.is_empty()).then(|| view! {
                        <div class="nav-group" class:folds=folds class:shut=move || !shown()>
                            {head}
                            <div class="nav-items">{items.into_iter().map(|i| view! {
                                <a class="nav-item" href=i.href title=move || collapsed.get().then_some(i.label)
                                    aria-label=i.label
                                    aria-current=move || is_active(i, &path.get()).then_some("page")>
                                    <Icon name=i.icon/>
                                    <span class="text">{i.label}</span>
                                    {move || counts(i.href)}
                                </a>
                            }).collect_view()}</div>
                        </div>
                    })
                }}
            }
        })
        .collect_view();
    view! {
        <aside class="sidebar">
            <a class="brand" href="/" aria-label="Invoker Unified Platform, dashboard">
                <BrandMark/><span class="word">"INVOKER " <span class="thin">"UNIFIED"</span><BrandOrg/></span>
            </a>
            <button type="button" class="collapse"
                aria-label=move || if collapsed.get() { "Expand sidebar" } else { "Collapse sidebar" }
                on:click=move |_| {
                    collapsed.update(|c| *c = !*c);
                    theme::store(COLLAPSED, if collapsed.get_untracked() { "1" } else { "0" });
                }><Icon name="chevron-left" class="icon sm"/></button>
            <nav class="nav-scroll" aria-label="Main">{groups}</nav>
            <div class="side-user">
                <span class="avatar" aria-hidden="true">{move || initials(&display_name(session))}</span>
                <span class="who"><strong>{move || display_name(session)}</strong>
                    <span class="muted small">{move || role_text(session)}</span>
                    {move || version.get().map(|v| view! { <span class="muted small">{format!("Version {}", v.version)}</span> })}</span>
                {move || version.get().and_then(|v| v.newer).map(|new| {
                    let text = format!("Version {new} is available. Open its release notes.");
                    view! {
                        <a class="newer" href=format!("{RELEASES}/tag/v{new}") target="_blank" rel="noopener noreferrer"
                            title=text.clone() aria-label=text.clone()>"!"</a>
                    }
                })}
                <button type="button" class="icon-btn" aria-label="Sign out" title="Sign out"
                    on:click=move |_| sign_out(session, toasts)><Icon name="logout"/></button>
            </div>
        </aside>
    }
}

#[component]
fn TopNavbar(nav_open: RwSignal<bool>) -> impl IntoView {
    let session = use_session();
    let live = use_live();
    let mode = RwSignal::new(theme::current());
    provide_context(mode);
    view! {
        <header class="topbar">
            <button type="button" class="icon-btn only-mobile" aria-label="Open menu" on:click=move |_| nav_open.set(true)><Icon name="menu"/></button>
            <Breadcrumbs/>
            <span class="spacer hide-sm"></span>
            <GlobalSearch/>
            <span class="live hide-sm" class:on=move || live.connected.get()
                title=move || if live.connected.get() { "Pages update as soon as something changes" } else { "No live connection. Pages refresh on a timer." }>
                {move || if live.connected.get() { "Live" } else { "Timed" }}
            </span>
            <Show when=move || session.can("ai.use")><AssistantPanel/></Show>
            <Show when=move || session.can("notifications.read")><NotificationDropdown/></Show>
            <Menu label=Signal::derive(|| "Theme".to_owned()) button_class="icon-btn"
                trigger=ViewFn::from(move || view! { {move || view! { <Icon name=theme::icon(&mode.get())/> }} })>
                <div class="menu-head muted small">"Theme in this browser"</div>
                {theme::THEMES.iter().map(|(key, label, icon)| {
                    let chosen = move || mode.with(|m| m == key);
                    view! {
                        <button type="button" class="menu-item" data-close="" aria-pressed=move || chosen().to_string()
                            on:click=move |_| { theme::apply(key); mode.set((*key).to_owned()); }>
                            <Icon name=*icon/><span class="grow">{*label}</span>
                            {move || chosen().then(|| view! { <Icon name="check" class="icon sm"/> })}
                        </button>
                    }
                }).collect_view()}
            </Menu>
            <UserMenu/>
        </header>
    }
}

#[component]
fn Breadcrumbs() -> impl IntoView {
    let path = use_location().pathname;
    let data = use_shell();
    // (label, link) from the navigation, then the open record.
    let trail = Memo::new(move |_| {
        let p = path.get();
        let mut out: Vec<(String, Option<String>)> = Vec::new();
        for (group, items) in NAV {
            if let Some(i) = items.iter().find(|i| is_active(i, &p)) {
                if i.href != "/" {
                    out.push(((*group).to_owned(), None));
                }
                out.push((i.label.to_owned(), Some(i.href.to_owned())));
                if let Some(t) = child_title(&p) {
                    out.push((t.to_owned(), None));
                } else if p != i.href
                    && let Some(c) = data.crumb.get()
                {
                    out.push((c, None));
                }
                break;
            }
        }
        out
    });
    Effect::new(move || {
        let title = trail.with(|t| t.last().map(|(l, _)| l.clone()));
        if let Some(d) = web_sys::window().and_then(|w| w.document()) {
            d.set_title(&match title {
                Some(t) => format!("{t} · Invoker Unified Platform"),
                None => "Invoker Unified Platform".into(),
            });
        }
    });
    view! {
        <nav aria-label="Breadcrumb"><ol class="crumbs">
            {move || {
                let t = trail.get();
                let n = t.len();
                t.into_iter().enumerate().map(|(i, (label, href))| {
                    let last = i + 1 == n;
                    view! {
                        <li aria-current=last.then_some("page")>
                            {(i > 0).then(|| view! { <Icon name="chevron-right" class="icon sm"/> })}
                            {match href {
                                Some(h) if !last => view! { <a href=h>{label}</a> }.into_any(),
                                _ => view! { <span class="c" title=label.clone()>{label.clone()}</span> }.into_any(),
                            }}
                        </li>
                    }
                }).collect_view()
            }}
        </ol></nav>
    }
}

// ----------------------------------------------------------- notifications

/// What an alert or a past problem is about.
pub struct Issue<'a> {
    pub id: i64,
    pub kind: &'a str,
    pub agent_id: Option<&'a str>,
    pub cve_id: Option<&'a str>,
    pub patch_job_id: Option<&'a str>,
    pub details: &'a serde_json::Value,
}

impl Issue<'_> {
    /// The page that shows the cause: the service, check, port or CVE, not a
    /// list to search through.
    pub fn href(&self) -> String {
        let detail = |k: &str| self.details[k].as_str().filter(|v| !v.is_empty());
        // `path` with `key=value`, or alone without a value.
        let with = |path: String, key: &str, value: Option<&str>| match value {
            Some(v) => {
                let sep = if path.contains('?') { '&' } else { '?' };
                format!("{path}{sep}{key}={}", api::enc(v))
            }
            None => path,
        };
        if let Some(j) = self.patch_job_id {
            return format!("/patching/{j}");
        }
        match self.kind {
            "patch.schedule_missed" => return "/patch-schedules".into(),
            "exception.ended" => return "/exceptions".into(),
            "audit.forwarding_failed" => return "/audit".into(),
            "report.failed" => return "/reports".into(),
            "notifications.failing" => return "/notifications/channels".into(),
            "server.clock_off" => return "/settings".into(),
            "runbook.failed" => return with("/runbooks/runs".into(), "run", detail("run")),
            k if k.starts_with("external.") => {
                return with("/aiops/external".into(), "check", detail("check_id"));
            }
            k if k.starts_with("network.") => {
                let Some(device) = detail("device_id") else {
                    return "/aiops/network".into();
                };
                let page = format!("/aiops/network/{}", api::enc(device));
                return with(page, "port", detail("port"));
            }
            _ => {}
        }
        let Some(host) = self.agent_id else {
            return match self.cve_id {
                Some(c) => format!("/cves/{}", api::enc(c)),
                None => format!("/notifications?alert={}", self.id),
            };
        };
        let (tab, find) = match self.kind {
            "host.service_failed" => ("services", detail("service")),
            "host.check_failed" | "host.services_outdated" | "service_restart.failed" => {
                ("services", None)
            }
            "host.container_unhealthy" => ("docker", None),
            "host.end_of_life" => ("system", None),
            "host.cpu_high" | "host.load_high" | "host.memory_high" | "host.swap_high"
            | "host.limit_near" | "host.inodes_low" => ("metrics", None),
            k if k.starts_with("host.disk_") || k.starts_with("host.interface_") => {
                ("metrics", None)
            }
            k if k.starts_with("vulnerability.") => ("vulnerabilities", self.cve_id),
            _ => return format!("/hosts/{}", api::enc(host)),
        };
        with(format!("/hosts/{}?tab={tab}", api::enc(host)), "find", find)
    }
}

/// The page that shows the cause of an alert.
pub fn alert_href(a: &AlertEvent) -> String {
    Issue {
        id: a.id,
        kind: &a.kind,
        agent_id: a.agent_id.as_deref(),
        cve_id: a.cve_id.as_deref(),
        patch_job_id: a.patch_job_id.as_deref(),
        details: &a.details,
    }
    .href()
}

#[component]
fn NotificationDropdown() -> impl IntoView {
    let data = use_shell();
    let toasts = use_toasts();
    let list = RwSignal::new(None::<Result<Vec<AlertEvent>, api::ApiError>>);
    let load = move || {
        spawn_local(async move {
            let r = api::get::<Page<AlertEvent>>("/alerts?limit=8").await;
            let _ = list.try_set(Some(r.map(|p| p.items)));
        });
    };
    let unread = move || data.alerts.get().map_or(0, |a| a.unread);
    let label = Signal::derive(move || match unread() {
        0 => "Notifications".to_owned(),
        n => format!("Notifications, {n} unread"),
    });
    let read_all = move |_| {
        let newest = list.with_untracked(|l| {
            l.as_ref()
                .and_then(|r| r.as_ref().ok())
                .and_then(|l| l.iter().map(|a| a.id).max())
        });
        let Some(id) = newest else { return };
        spawn_local(async move {
            match api::post::<(), _>("/alerts/read-all", &serde_json::json!({"through_id": id}))
                .await
            {
                Ok(()) => {
                    load();
                    data.refresh_alerts();
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    view! {
        <Menu label=label button_class="icon-btn" panel_class="menu-panel wide" on_open=Callback::new(move |()| load())
            trigger=ViewFn::from(move || view! {
                <Icon name="bell"/>
                {move || (unread() > 0).then(|| view! {
                    <span class="dot-count" aria-hidden="true">{if unread() > 99 { "99+".into() } else { unread().to_string() }}</span>
                })}
            })>
            <div class="notif-head">
                <strong>"Notifications"</strong>
                <button type="button" class="link small" disabled=move || unread() == 0 on:click=read_all>"Mark all as read"</button>
            </div>
            <div class="notif-list">
                {move || match list.get() {
                    None => view! { <div class="notif"><span class="grow"><span class="sk"></span></span></div> }.into_any(),
                    Some(Err(e)) => error_box(&e),
                    Some(Ok(l)) if l.is_empty() => view! {
                        <EmptyState icon="bell" title="No alerts yet" text="Alerts about vulnerabilities, hosts and patch jobs appear here."/>
                    }.into_any(),
                    Some(Ok(l)) => l.into_iter().map(|a| {
                        let id = a.id;
                        let read = a.read;
                        view! {
                            <a class=if read { "notif" } else { "notif unread" } href=alert_href(&a) on:click=move |_| {
                                if !read {
                                    spawn_local(async move {
                                        let _ = api::send::<(), ()>("POST", &format!("/alerts/{id}/read"), None).await;
                                        data.refresh_alerts();
                                    });
                                }
                            }>
                                <span class=if read { "unread-dot read" } else { "unread-dot" }>
                                    {(!read).then(|| view! { <span class="sr-only">"Unread"</span> })}</span>
                                <span class="grow">
                                    <strong>{a.title.clone()}</strong>
                                    <span class="muted small">{ago(Some(&a.created_at))}" · "{humanize(&a.state)}</span>
                                </span>
                                <span><span class=severity_class(&a.severity)>{humanize(&a.severity)}</span></span>
                            </a>
                        }
                    }).collect_view().into_any(),
                }}
            </div>
            <div class="notif-foot"><a href="/notifications">"Open notification center"</a></div>
        </Menu>
    }
}

#[component]
fn UserMenu() -> impl IntoView {
    let toasts = use_toasts();
    let session = use_session();
    view! {
        <Menu label=Signal::derive(|| "User menu".to_owned()) button_class="user-btn"
            trigger=ViewFn::from(move || view! {
                <span class="avatar" aria-hidden="true">{move || initials(&display_name(session))}</span>
                <span class="user-name">{move || display_name(session)}</span>
                <Icon name="chevron-down" class="icon sm"/>
            })>
            <div class="menu-head">
                <strong>{move || display_name(session)}</strong>
                <div class="muted small">{move || role_text(session)}</div>
            </div>
            <div class="menu-sep"></div>
            <a class="menu-item" href="/account"><Icon name="user"/>"My account"</a>
            <a class="menu-item" href="/settings"><Icon name="settings"/>"Settings"</a>
            <div class="menu-sep"></div>
            <button type="button" class="menu-item danger" on:click=move |_| sign_out(session, toasts)><Icon name="logout"/>"Sign out"</button>
        </Menu>
    }
}

// ----------------------------------------------------------- global search

#[derive(Clone, PartialEq)]
struct Hit {
    group: &'static str,
    icon: &'static str,
    text: String,
    sub: String,
    href: String,
}

async fn page<T: serde::de::DeserializeOwned>(allowed: bool, url: String) -> Vec<T> {
    if !allowed {
        return Vec::new();
    }
    api::get::<Page<T>>(&url)
        .await
        .map(|p| p.items)
        .unwrap_or_default()
}

/// Search every kind of record the user may read, four hits each.
async fn search_all(session: Session, term: String) -> Vec<Hit> {
    let q = format!("?limit=4&search={}", api::enc(&term));
    let can = |p: &str| {
        session
            .0
            .with_untracked(|m| m.as_ref().is_some_and(|m| m.can(p)))
    };
    let (hosts, vulns, cves, packages, jobs) = futures::join!(
        page::<Host>(can("hosts.read"), format!("/hosts{q}")),
        page::<FleetVulnerability>(can("vulnerabilities.read"), format!("/vulnerabilities{q}")),
        page::<CveRow>(can("cves.read"), format!("/cves{q}")),
        page::<FleetPackage>(can("inventory.read"), format!("/packages{q}")),
        page::<PatchJob>(can("patches.read"), format!("/patch-jobs{q}")),
    );
    let mut out = Vec::new();
    out.extend(hosts.into_iter().map(|h| Hit {
        group: "HOSTS",
        icon: "server",
        sub: h.os_name.clone().unwrap_or_default(),
        href: format!("/hosts/{}", h.id),
        text: h.hostname,
    }));
    let affecting: Vec<String> = vulns.iter().map(|v| v.cve_id.clone()).collect();
    out.extend(vulns.into_iter().map(|v| Hit {
        group: "VULNERABILITIES ON YOUR HOSTS",
        icon: "shield-alert",
        sub: format!(
            "{} · {} host{}",
            v.packages.join(", "),
            v.hosts,
            if v.hosts == 1 { "" } else { "s" }
        ),
        href: format!("/cves/{}", v.cve_id),
        text: v.cve_id,
    }));
    out.extend(
        cves.into_iter()
            .filter(|c| !affecting.contains(&c.id))
            .map(|c| Hit {
                group: "CVE CATALOGUE",
                icon: "globe",
                sub: c.description.unwrap_or_default().chars().take(60).collect(),
                href: format!("/cves/{}", c.id),
                text: c.id,
            }),
    );
    out.extend(packages.into_iter().map(|p| Hit {
        group: "PACKAGES",
        icon: "package",
        sub: format!("{} host{}", p.hosts, if p.hosts == 1 { "" } else { "s" }),
        href: format!("/packages?name={}", api::enc(&p.name)),
        text: p.name,
    }));
    out.extend(jobs.into_iter().map(|j| Hit {
        group: "PATCH JOBS",
        icon: "wrench",
        sub: humanize(&j.status),
        href: format!("/patching/{}", j.id),
        text: j.name,
    }));
    out
}

#[component]
fn GlobalSearch() -> impl IntoView {
    let session = use_session();
    let navigate = use_navigate();
    let term = RwSignal::new(String::new());
    let hits = RwSignal::new(None::<Vec<Hit>>);
    let open = RwSignal::new(false);
    let picked = RwSignal::new(0usize);
    let input = NodeRef::<leptos::html::Input>::new();
    let root = NodeRef::<leptos::html::Div>::new();
    let pending = StoredValue::new(None::<TimeoutHandle>);

    let run = move || {
        let text = term.get_untracked().trim().to_owned();
        if text.chars().count() < 2 {
            hits.set(None);
            open.set(false);
            return;
        }
        spawn_local(async move {
            let found = search_all(session, text.clone()).await;
            // A slower answer to an older term is dropped.
            if term.try_get_untracked().is_some_and(|t| t.trim() == text) {
                picked.set(0);
                hits.set(Some(found));
            }
        });
    };
    let on_input = move |e| {
        term.set(event_target_value(&e));
        hits.set(None);
        open.set(term.with_untracked(|t| t.trim().chars().count() >= 2));
        if let Some(h) = pending.get_value() {
            h.clear();
        }
        pending.set_value(set_timeout_with_handle(run, std::time::Duration::from_millis(250)).ok());
    };
    let close = move || {
        open.set(false);
        if let Some(i) = input.get_untracked() {
            let _ = i.blur();
        }
    };
    let on_key = move |e: leptos::ev::KeyboardEvent| {
        let n = hits.with_untracked(|h| h.as_ref().map_or(0, Vec::len));
        match e.key().as_str() {
            "Escape" => close(),
            "ArrowDown" if n > 0 => {
                e.prevent_default();
                picked.update(|p| *p = (*p + 1) % n);
            }
            "ArrowUp" if n > 0 => {
                e.prevent_default();
                picked.update(|p| *p = (*p + n - 1) % n);
            }
            "Enter" => {
                let href = hits.with_untracked(|h| {
                    h.as_ref()
                        .and_then(|h| h.get(picked.get_untracked()))
                        .map(|h| h.href.clone())
                });
                if let Some(h) = href {
                    close();
                    navigate(&h, Default::default());
                }
            }
            _ => {}
        }
    };
    // Ctrl+K or Cmd+K focuses the box from anywhere.
    let key = window_event_listener(leptos::ev::keydown, move |e| {
        if (e.ctrl_key() || e.meta_key()) && e.key() == "k" {
            e.prevent_default();
            if let Some(i) = input.get_untracked() {
                let _ = i.focus();
                i.select();
            }
        }
    });
    let click = window_event_listener(leptos::ev::click, move |e| {
        use wasm_bindgen::JsCast;
        let t = e
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok());
        let inside = root
            .get_untracked()
            .is_some_and(|r| r.contains(t.as_deref()));
        let link = t.is_some_and(|t| t.closest("a[href]").ok().flatten().is_some());
        if open.get_untracked() && (!inside || link) {
            open.set(false);
        }
    });
    on_cleanup(move || {
        key.remove();
        click.remove();
    });
    view! {
        <div class="gsearch" node_ref=root role="search">
            <div class="search">
                <Icon name="search" class="icon sm"/>
                <input node_ref=input type="search" autocomplete="off" spellcheck="false"
                    placeholder="Search hosts, packages, CVEs, jobs" aria-label="Search hosts, packages, CVEs and patch jobs"
                    role="combobox" aria-expanded=move || open.get().to_string() aria-controls="gsearch-list" aria-autocomplete="list"
                    prop:value=move || term.get() on:input=on_input on:keydown=on_key
                    on:focus=move |_| if hits.with_untracked(Option::is_some) { open.set(true) }/>
                <kbd aria-hidden="true">"Ctrl K"</kbd>
            </div>
            {move || open.get().then(|| view! {
                <div class="gsearch-panel" id="gsearch-list" role="listbox" aria-label="Search results">
                    {move || match hits.get() {
                        None => view! { <div class="empty"><p>"Searching…"</p></div> }.into_any(),
                        Some(h) if h.is_empty() => view! {
                            <div class="empty"><p>"Nothing found for “"{term.get_untracked()}"”."</p></div>
                        }.into_any(),
                        Some(h) => {
                            let mut group = "";
                            h.into_iter().enumerate().map(|(i, x)| {
                                let head = (x.group != group).then(|| view! { <div class="gsearch-group">{x.group}</div> });
                                group = x.group;
                                view! {
                                    {head}
                                    <a class="gsearch-item" role="option" href=x.href
                                        aria-selected=move || (picked.get() == i).to_string()
                                        on:pointerenter=move |_| picked.set(i)>
                                        <Icon name=x.icon class="icon sm"/><span class="nowrap">{x.text}</span><span class="sub">{x.sub}</span>
                                    </a>
                                }
                            }).collect_view().into_any()
                        }
                    }}
                </div>
            })}
        </div>
    }
}
