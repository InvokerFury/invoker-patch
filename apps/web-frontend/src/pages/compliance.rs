//! Patch compliance dashboard and report downloads.

use leptos::prelude::*;

use crate::api;
use crate::components::{
    DataTable, DateRangePicker, Donut, EmptyState, FilterDropdown, HBar, HBars, Icon, LineChart,
    PageHeader, Pager, Segmented, Series, Slice, StatCard, TabNavigation, ago, badge, capital,
    epoch_ms, error_box, kev_badge, loading_block, options, severity_badge, stat_skeletons,
    table_rows, thousands,
};
use crate::pages::distro_options;
use crate::types::{
    ComplianceSummary, HistoryPoint, Host, HostCompliance, HostGroup, Page, SlaPolicy, SlaViolation,
};

const PAGE: i64 = 25;

/// Shared filter row: group and environment (scope every figure below).
#[derive(Clone, Copy)]
pub struct Scope {
    group: RwSignal<String>,
    environment: RwSignal<String>,
}

impl Scope {
    pub fn new() -> Self {
        Self {
            group: RwSignal::new(String::new()),
            environment: RwSignal::new(String::new()),
        }
    }

    /// `&group_id=..&environment=..` for the current selection (tracked).
    pub fn query(&self) -> String {
        let mut q = String::new();
        let g = self.group.get();
        if !g.is_empty() {
            q.push_str(&format!("&group_id={}", api::enc(&g)));
        }
        let e = self.environment.get();
        if !e.is_empty() {
            q.push_str(&format!("&environment={}", api::enc(&e)));
        }
        q
    }
}

#[component]
pub fn ScopeFilters(scope: Scope, #[prop(optional)] labelled: bool) -> impl IntoView {
    let groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let environments = LocalResource::new(|| async {
        api::get::<Vec<String>>("/host-environments")
            .await
            .unwrap_or_default()
    });
    let group_options = Signal::derive(move || {
        let mut o = options(&[("", "All groups")]);
        o.extend(
            groups
                .get()
                .unwrap_or_default()
                .into_iter()
                .map(|g| (g.id, g.name)),
        );
        o
    });
    let environment_options = Signal::derive(move || {
        let mut o = options(&[("", "All environments")]);
        o.extend(
            environments
                .get()
                .unwrap_or_default()
                .into_iter()
                .map(|e| (e.clone(), e)),
        );
        o
    });
    let group = view! { <FilterDropdown label="Group" value=scope.group options=group_options/> };
    let environment = view! { <FilterDropdown label="Environment" value=scope.environment options=environment_options/> };
    if labelled {
        view! { <label>"Group"{group}</label><label>"Environment"{environment}</label> }.into_any()
    } else {
        view! { {group}{environment} }.into_any()
    }
}

fn pct(v: Option<f64>) -> String {
    v.map(|p| format!("{p:.1}%"))
        .unwrap_or_else(|| "n/a".into())
}

fn days(n: u32) -> String {
    match n {
        1 => "24 hours".into(),
        n => format!("{n} days"),
    }
}

fn summary_tiles(s: &ComplianceSummary) -> impl IntoView + use<> {
    let unassessed = s.hosts - s.hosts_assessed;
    let tone = match s.compliance_percent {
        Some(p) if p >= 95.0 => "ok",
        Some(p) if p >= 80.0 => "warn",
        Some(_) => "bad",
        None => "",
    };
    let when = |n: i64, tone: &'static str| if n > 0 { tone } else { "" };
    let hours = s.mean_days_to_remediate_90d;
    let mut late = format!("{} critical, {} high", s.overdue_critical, s.overdue_high);
    if s.accepted_findings > 0 {
        late.push_str(&format!(
            "; {} accepted, not counted",
            thousands(s.accepted_findings)
        ));
    }
    view! {
        <div class="tiles eight">
            <StatCard icon="shield-check" label="Overall compliance" value=s.compliance_percent.map(|p| format!("{p:.1}%")) tone=tone
                hint=format!("{} of {} assessed hosts", s.hosts_compliant, s.hosts_assessed)
                title="Assessed hosts with no open finding past its remediation target"/>
            <StatCard icon="alert" label="Past target" value=Some(thousands(s.overdue)) tone=when(s.overdue, "bad")
                hint=late/>
            <StatCard icon="shield-off" label="Not assessed" value=Some(thousands(unassessed)) tone=when(unassessed, "warn")
                hint="Never counted as compliant"/>
            <StatCard icon="server" label="Unpatched critical hosts" value=Some(thousands(s.unpatched_critical_assets)) tone=when(s.unpatched_critical_assets, "high")
                hint="A fix is available" title="High or critical business-criticality hosts with an open high or critical risk finding that has a fix"/>
            <StatCard icon="power" label="Reboot pending" value=Some(thousands(s.reboot_pending)) tone=when(s.reboot_pending, "warn")
                href="/hosts?reboot=1"/>
            <StatCard icon="check-circle" label="Remediated, 30 days" value=Some(thousands(s.remediated_30d)) tone=when(s.remediated_30d, "ok")
                hint=format!("{} within target", thousands(s.remediated_within_sla_30d))/>
            <StatCard icon="clock" label="Mean time to fix" value=hours.map(|d| format!("{d:.1} days"))
                hint="Last 90 days"/>
            <StatCard icon="wrench" label="Patch success, 30 days" value=s.patch_success_percent_30d.map(|p| format!("{p:.1}%"))
                hint=format!("{} failed jobs", s.patch_jobs_failed_30d) href="/patching"/>
        </div>
    }
}

/// How many open findings of each level are still inside their target.
fn sla_rows(s: &ComplianceSummary, p: Option<&SlaPolicy>) -> impl IntoView + use<> {
    [
        ("critical", s.open_critical, s.overdue_critical, p.map(|p| p.critical_days)),
        ("high", s.open_high, s.overdue_high, p.map(|p| p.high_days)),
        ("medium", s.open_medium, s.overdue_medium, p.map(|p| p.medium_days)),
        ("low", s.open_low, s.overdue_low, p.map(|p| p.low_days)),
    ]
    .into_iter()
    .map(|(level, open, late, target)| {
        let within = (open - late).max(0);
        let share = if open == 0 { 100.0 } else { within as f64 * 100.0 / open as f64 };
        let class = if late == 0 { "bar tone-ok" } else if share >= 80.0 { "bar tone-warn" } else { "bar tone-bad" };
        view! {
            <li>
                <div class="sla-level">{severity_badge(Some(level))}
                    <span class="muted small">{target.map(|d| format!("Target {}", days(d)))}</span></div>
                <div class="grow">
                    <div class="sla-line"><span class="tnum">{if open == 0 { "Nothing open".to_owned() } else { format!("{share:.0}% within target") }}</span>
                        <span class="muted small tnum">{format!("{} open, {} past target", thousands(open), thousands(late))}</span></div>
                    <div class=class aria-hidden="true"><span style:width=format!("{share:.1}%")></span></div>
                </div>
            </li>
        }
    })
    .collect_view()
}

fn trend_chart(points: Vec<HistoryPoint>) -> impl IntoView {
    let day = |d: &str| epoch_ms(&format!("{d}T00:00:00Z")).unwrap_or(0.0);
    let few = points.len() < 3;
    view! {
        <LineChart label="Compliant share of assessed hosts per day" suffix="%"
            x=points.iter().map(|p| day(&p.day)).collect()
            x_labels=points.iter().map(|p| p.day.clone()).collect()
            notes=points.iter().map(|p| format!("{} of {} assessed hosts, {} findings past target",
                p.hosts_compliant, p.hosts_assessed, thousands(p.overdue_findings))).collect()
            series=vec![Series { name: "Compliant hosts".into(), slot: 1, values: points.iter().map(|p| p.compliance_percent).collect() }]/>
        {few.then(|| view! { <p class="muted small">"One point is recorded per day, so the line fills in over time."</p> })}
        <details class="table-view">
            <summary>"Show as table"</summary>
            <div class="table-scroll"><table>
                <thead><tr><th scope="col">"Day (UTC)"</th><th scope="col">"Compliant"</th>
                    <th scope="col">"Compliant / assessed"</th><th scope="col">"Hosts"</th>
                    <th scope="col">"Past target"</th><th scope="col">"Open findings"</th><th scope="col">"KEV"</th></tr></thead>
                <tbody>
                    {points.into_iter().rev().map(|d| view! {
                        <tr><td>{d.day.clone()}</td><td>{pct(d.compliance_percent)}</td>
                            <td>{format!("{} / {}", d.hosts_compliant, d.hosts_assessed)}</td>
                            <td>{d.hosts}</td><td>{thousands(d.overdue_findings)}</td>
                            <td>{thousands(d.open_findings)}</td><td>{d.kev_findings}</td></tr>
                    }).collect_view()}
                </tbody>
            </table></div>
        </details>
    }
}

#[component]
pub fn CompliancePage() -> impl IntoView {
    let scope = Scope::new();
    let period = RwSignal::new("90".to_owned());
    let tab = RwSignal::new("hosts".to_owned());
    let hosts_offset = RwSignal::new(0i64);
    let late_offset = RwSignal::new(0i64);
    let summary = LocalResource::new(move || {
        let q = scope.query();
        async move { api::get::<ComplianceSummary>(&format!("/compliance/summary?{q}")).await }
    });
    let policy =
        LocalResource::new(|| async { api::get::<SlaPolicy>("/compliance/policy").await.ok() });
    let history = LocalResource::new(move || {
        let (q, d) = (scope.query(), period.get());
        async move {
            api::get::<Vec<HistoryPoint>>(&format!("/compliance/history?days={}{q}", api::enc(&d)))
                .await
        }
    });
    Effect::new(move || {
        scope.group.track();
        scope.environment.track();
        hosts_offset.set(0);
        late_offset.set(0);
    });
    let tabs = Signal::derive(|| {
        vec![
            ("hosts", "Hosts".to_owned()),
            ("late", "Past target".to_owned()),
        ]
    });

    view! {
        <PageHeader title="Patch compliance"
            subtitle="A host is compliant when it has been assessed and no open finding is past its remediation target.">
            <ScopeFilters scope=scope/>
            <a class="button" href="/reports"><Icon name="report" class="icon sm"/>"Reports"</a>
        </PageHeader>
        {move || match summary.get() {
            None => stat_skeletons(8),
            Some(Err(e)) => error_box(&e),
            Some(Ok(s)) => {
                let behind = s.hosts_assessed - s.hosts_compliant;
                let p = policy.get().flatten();
                view! {
                    {summary_tiles(&s)}
                    <div class="grid three">
                        <section class="card">
                            <div class="card-head"><h2>"Remediation targets"</h2><a class="more" href="/settings">"Targets"</a></div>
                            <ul class="list sla">{sla_rows(&s, p.as_ref())}</ul>
                        </section>
                        <section class="card">
                            <div class="card-head"><h2>"Host compliance"</h2></div>
                            {if s.hosts == 0 {
                                view! { <EmptyState icon="server" title="No hosts in this scope"/> }.into_any()
                            } else {
                                view! { <Donut center="hosts" slices=vec![
                                    Slice { label: "Compliant", value: s.hosts_compliant, tone: "ok", href: None },
                                    Slice { label: "Past target", value: behind, tone: "bad", href: None },
                                    Slice { label: "Not assessed", value: s.hosts - s.hosts_assessed, tone: "none", href: None },
                                ]/> }.into_any()
                            }}
                        </section>
                        <section class="card">
                            <div class="card-head"><h2>"Age of open findings"</h2>
                                {(s.kev_open > 0).then(|| view! { <span class="small">{thousands(s.kev_open)}" "{kev_badge()}</span> })}</div>
                            <HBars bars=[
                                ("0 to 7 days", s.age_0_7), ("8 to 30 days", s.age_8_30),
                                ("31 to 90 days", s.age_31_90), ("Over 90 days", s.age_over_90),
                            ].into_iter().map(|(l, v)| HBar { label: l.into(), value: v, text: None, tone: "", href: None }).collect()/>
                        </section>
                    </div>
                }.into_any()
            }
        }}
        <section class="card">
            <div class="card-head"><h2>"Compliance trend"</h2>
                <Segmented label="Period" value=period options=&[("30", "30 days"), ("90", "90 days"), ("180", "180 days"), ("365", "1 year")]/></div>
            {move || match history.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(p)) if p.is_empty() => view! {
                    <EmptyState icon="chart" title="No history yet" text="The worker records one snapshot per day."/>
                }.into_any(),
                Some(Ok(p)) => trend_chart(p).into_any(),
            }}
        </section>
        <TabNavigation tabs=tabs active=tab label="Compliance details"/>
        {move || if tab.get() == "late" {
            view! { <Violations scope=scope offset=late_offset/> }.into_any()
        } else {
            view! { <HostTable scope=scope offset=hosts_offset/> }.into_any()
        }}
    }
}

#[component]
fn HostTable(scope: Scope, offset: RwSignal<i64>) -> impl IntoView {
    let hosts = LocalResource::new(move || {
        let url = format!(
            "/compliance/hosts?limit={PAGE}&offset={}{}",
            offset.get(),
            scope.query()
        );
        async move { api::get::<Page<HostCompliance>>(&url).await }
    });
    let total = Signal::derive(move || hosts.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <DataTable label="Hosts, least compliant first" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Status"</th><th scope="col">"Past target"</th>
                <th scope="col">"Oldest missed target"</th><th scope="col" class="hide-md">"Critical / high risk"</th>
                <th scope="col" class="hide-md">"Open findings"</th><th scope="col" class="hide-md">"Criticality"</th><th scope="col">"Reboot"</th></tr></thead>
            <tbody>
                {move || table_rows(hosts.get().map(|r| r.map(|p| p.items)), 8, "No hosts in this scope.", |h| view! {
                    <tr>
                        <td><a href=format!("/hosts/{}?tab=vulnerabilities", h.id)>{h.hostname.clone()}</a>
                            <div class="muted small">{h.os_name.clone()}{h.environment.clone().map(|e| view! { " "<span class="tag env">{e}</span> })}</div></td>
                        <td>{match h.compliant {
                            Some(true) => badge("badge ok", "Compliant"),
                            Some(false) => badge("badge bad", "Not compliant"),
                            None => badge("badge warn", "Not assessed"),
                        }}</td>
                        <td class="tnum">{thousands(h.overdue)}</td>
                        <td>{match h.oldest_overdue_since.as_deref() { Some(t) => ago(Some(t)), None => view! { <span class="muted">"None"</span> }.into_any() }}</td>
                        <td class="hide-md tnum">{format!("{} / {}", thousands(h.risk_critical), thousands(h.risk_high))}</td>
                        <td class="hide-md tnum">{thousands(h.open_findings)}</td>
                        <td class="hide-md">{capital(&h.criticality)}</td>
                        <td>{if h.reboot_required { badge("badge warn", "Required") } else { view! { <span class="muted">"No"</span> }.into_any() }}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

/// Open findings whose remediation target has passed, oldest first.
#[component]
fn Violations(scope: Scope, offset: RwSignal<i64>) -> impl IntoView {
    let late = LocalResource::new(move || {
        let url = format!(
            "/compliance/violations?limit={PAGE}&offset={}{}",
            offset.get(),
            scope.query()
        );
        async move { api::get::<Page<SlaViolation>>(&url).await }
    });
    let total = Signal::derive(move || late.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <DataTable label="Findings past their target" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"CVE"</th><th scope="col">"Risk"</th><th scope="col">"Host"</th><th scope="col">"Package"</th>
                <th scope="col">"Target passed"</th><th scope="col" class="hide-md">"First detected"</th><th scope="col">"Fix"</th></tr></thead>
            <tbody>
                {move || table_rows(late.get().map(|r| r.map(|p| p.items)), 7, "Nothing is past its target.", |v| view! {
                    <tr>
                        <td><a href=format!("/cves/{}", v.cve_id)>{v.cve_id.clone()}</a>{v.kev.then(|| view! { " "{kev_badge()} })}</td>
                        <td>{severity_badge(v.risk_level.as_deref())}{v.risk_score.map(|s| view! { " "<span class="muted small tnum">{s}</span> })}</td>
                        <td><a href=format!("/hosts/{}?tab=vulnerabilities", v.agent_id)>{v.hostname.clone()}</a></td>
                        <td>{v.package.clone()}</td>
                        <td>{ago(Some(&v.sla_due_at))}</td>
                        <td class="hide-md">{ago(Some(&v.first_detected_at))}</td>
                        <td>{if v.fix_available { badge("badge ok", "Available") } else { badge("badge", "No fix yet") }}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

/// `(kind, icon, title, text)` for each report the server can produce.
const REPORTS: &[(&str, &str, &str, &str)] = &[
    (
        "vulnerabilities",
        "shield-alert",
        "Vulnerabilities and CVEs",
        "Every finding per host and CVE: severity, CVSS, EPSS, KEV, versions, risk, target and resolution. Dates filter on first detection.",
    ),
    (
        "compliance",
        "shield-check",
        "Patch compliance",
        "Compliance figures and, per host, target status, overdue findings, risk counts and reboot state.",
    ),
    (
        "benchmark",
        "list-checks",
        "CIS benchmarks",
        "Latest CIS benchmark result per host and profile: score, passed and failed rules. Hosts without a result are listed too.",
    ),
    (
        "inventory",
        "server",
        "Host inventory",
        "Every host with its system, agent version, pending updates, reboot state and last contact.",
    ),
    (
        "availability",
        "calendar",
        "Availability (SLA)",
        "Uptime of every host, website and port against a target, with downtime, planned downtime and outages. The last 30 days unless you choose dates.",
    ),
    (
        "patches",
        "wrench",
        "Patch execution",
        "Patch results per host: status, changes, approver, timing, verification and errors. Dates filter on when the host finished.",
    ),
    (
        "pci_dss",
        "layers",
        "PCI DSS assessment",
        "Your judgement of every control, with owner, dates, evidence and open findings. Covers all hosts, without filters.",
    ),
    (
        "iso_27001",
        "layers",
        "ISO 27001 assessment",
        "The same for ISO/IEC 27001:2022, including which controls do not apply and why.",
    ),
    (
        "risks",
        "alert",
        "Risk register",
        "Every open risk with its rating, measures, treatment, plan, owner and review date.",
    ),
];

/// A report about the whole organization.
fn whole(kind: &str) -> bool {
    matches!(kind, "pci_dss" | "iso_27001" | "risks")
}

/// Offered targets for availability.
pub const TARGETS: &[(&str, &str)] = &[
    ("99", "99%"),
    ("99.5", "99.5%"),
    ("99.9", "99.9%"),
    ("99.95", "99.95%"),
    ("99.99", "99.99%"),
];

#[component]
pub fn ReportsPage() -> impl IntoView {
    let session = crate::app::use_session();
    let scope = Scope::new();
    let kind = RwSignal::new("vulnerabilities");
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());
    let severity = RwSignal::new(String::new());
    let cve = RwSignal::new(String::new());
    let status = RwSignal::new(String::new());
    let target = RwSignal::new("99.9".to_owned());
    let os = RwSignal::new(String::new());
    let host = RwSignal::new(String::new());
    let hosts = LocalResource::new(|| async {
        api::get::<Page<Host>>("/hosts?limit=200&sort=hostname")
            .await
            .map(|p| p.items)
            .unwrap_or_default()
    });
    let host_options = Signal::derive(move || {
        let mut o = options(&[("", "All hosts")]);
        o.extend(
            hosts
                .get()
                .unwrap_or_default()
                .into_iter()
                .map(|h| (h.id, h.hostname)),
        );
        o
    });
    let os_options = Signal::derive(|| {
        let mut o = options(&[("", "All operating systems")]);
        o.extend(distro_options().into_iter().filter(|(v, _)| !v.is_empty()));
        o
    });
    let has = move |field: &str| {
        let k = kind.get();
        match field {
            "dates" => matches!(k, "vulnerabilities" | "patches" | "availability"),
            "severity" => matches!(k, "vulnerabilities" | "compliance"),
            "cve" => matches!(k, "vulnerabilities" | "patches"),
            _ => false,
        }
    };
    // Only filters shown for the chosen report are sent.
    let href = move |format: &'static str| {
        let mut q = format!("format={format}");
        if whole(kind.get()) {
            return format!("/api/v1/reports/{}?{q}", kind.get());
        }
        let mut add = |k: &str, v: String| {
            if !v.is_empty() {
                q.push_str(&format!("&{k}={}", api::enc(&v)));
            }
        };
        if has("dates") {
            add("from", from.get());
            add("to", to.get());
            if kind.get() != "availability" {
                add("status", status.get());
            }
        }
        if kind.get() == "availability" {
            add("target", target.get());
        }
        if has("severity") {
            add("severity", severity.get());
        }
        if has("cve") {
            add("cve_id", cve.get().trim().to_uppercase());
        }
        add("os_distro", os.get());
        add("agent_id", host.get());
        q.push_str(&scope.query());
        format!("/api/v1/reports/{}?{q}", kind.get())
    };
    let title = move || {
        REPORTS
            .iter()
            .find(|r| r.0 == kind.get())
            .map_or("", |r| r.2)
    };

    view! {
        <PageHeader title="Reports"
            subtitle="Export as CSV (all rows) or PDF (A4, up to 2,000 rows). Each export is recorded in the audit log."/>
        <div class="report-kinds" role="group" aria-label="Report">
            {REPORTS.iter().filter(|r| (!whole(r.0) || !session.limited()) && (r.0 != "availability" || session.can("metrics.read"))).map(|(k, icon, title, text)| view! {
                <button type="button" class="report-kind" aria-pressed=move || (kind.get() == *k).to_string()
                    on:click=move |_| { status.set(String::new()); kind.set(*k); }>
                    <Icon name=*icon/>
                    <span><strong>{*title}</strong><span class="muted">{*text}</span></span>
                </button>
            }).collect_view()}
        </div>
        <section class="card">
            <div class="card-head"><h2>{title}</h2></div>
            <div class="filters">
                <Show when=move || has("dates")><DateRangePicker from=from to=to utc=Signal::derive(move || kind.get() == "availability")/></Show>
                <Show when=move || !whole(kind.get())>
                    <label>"Host"<FilterDropdown label="Host" value=host options=host_options/></label>
                    <label>"Operating system"<FilterDropdown label="Operating system" value=os options=os_options/></label>
                </Show>
                <Show when=move || kind.get() == "availability">
                    <label>"Target"<FilterDropdown label="Target" value=target options=options(TARGETS)/></label>
                </Show>
                <Show when=move || has("severity")>
                    <label>"CVE severity"<FilterDropdown label="CVE severity" value=severity options=options(&[
                        ("", "Any severity"), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")])/></label>
                </Show>
                <Show when=move || has("cve")>
                    <label>"CVE"<input placeholder="CVE-2024-3094" maxlength="25" prop:value=move || cve.get()
                        on:input=move |e| cve.set(event_target_value(&e))/></label>
                </Show>
                <Show when=move || kind.get() == "vulnerabilities">
                    <label>"Status"<FilterDropdown label="Status" value=status options=options(&[
                        ("", "Open"), ("accepted", "Accepted"), ("resolved", "Resolved"), ("all", "Open and resolved")])/></label>
                </Show>
                <Show when=move || kind.get() == "patches">
                    <label>"Host result"<FilterDropdown label="Host result" value=status options=options(&[
                        ("", "Any result"), ("verified", "Verified"), ("failed", "Failed"),
                        ("verification_failed", "Verification failed"),
                        ("health_failed", "Health check failed"), ("timed_out", "Timed out"), ("cancelled", "Cancelled")])/></label>
                </Show>
                <Show when=move || !whole(kind.get())><ScopeFilters scope=scope labelled=true/></Show>
            </div>
            <div class="page-actions">
                <a class="button primary" href=move || href("csv") download=""><Icon name="download" class="icon sm"/>"Export CSV"</a>
                <a class="button" href=move || href("pdf") download=""><Icon name="download" class="icon sm"/>"Export PDF"</a>
            </div>
        </section>
        <Show when=move || !session.limited()><crate::pages::report_schedules::ReportSchedules/></Show>
    }
}
