//! Vulnerability views: fleet overview, a host's findings with the evidence
//! and risk explanation behind each, and the hosts affected by one CVE.
//!
//! Source scores (CVSS, severity, EPSS, KEV) are always shown next to, and
//! never merged into, the platform risk score.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;

use crate::api;
use crate::app::use_session;
use crate::components::{
    DataTable, EmptyState, FilterCheck, FilterDropdown, HBar, HBars, Icon, PageHeader, Pager,
    SearchInput, Segmented, SortTh, StatCard, ago, badge, capital, error_box, humanize, kev_badge,
    loading_rows, options, severity_badge, stat_skeletons, table_rows, thousands, use_toasts,
};
use crate::live::{self, use_live};
use crate::pages::dashboard::remediation_badge;
use crate::pages::distro_options;
use crate::time::{full_time, heading, short_date, short_time};
use crate::types::{
    AffectedHost, FleetVulnerability, Host, HostContextUpdate, HostDetail, HostGroup,
    HostVulnerability, Page, VulnSummary,
};

const PAGE: i64 = 50;

/// Risk level for a 0–100 score, with the platform's thresholds.
pub fn level_for(score: i16) -> &'static str {
    match score {
        80.. => "critical",
        60..=79 => "high",
        35..=59 => "medium",
        _ => "low",
    }
}

pub fn risk_badge(level: Option<&str>, score: Option<i16>) -> AnyView {
    match (level, score) {
        (Some(l), Some(s)) => {
            let cls = format!("badge risk-{l}");
            let title = format!("Platform risk {s}/100 ({l})");
            view! { <span class=cls title=title>{s}" "{capital(l)}</span> }.into_any()
        }
        _ => view! { <span class="muted" title="Not scored yet">"—"</span> }.into_any(),
    }
}

/// Host list cell: worst finding and counts, or why there is none.
pub fn host_risk_cell(h: &Host) -> AnyView {
    match h.assessment_state.as_deref() {
        None => {
            view! { <span class="muted" title="Waiting for the first assessment">"Pending"</span> }
                .into_any()
        }
        Some("ok") if h.vulnerability_count == 0 && h.accepted_count > 0 => {
            badge("badge", format!("{} accepted", h.accepted_count))
        }
        Some("ok") if h.vulnerability_count == 0 => badge("badge ok", "None found"),
        Some("ok") => {
            let level = level_for(h.max_risk_score);
            let crit = h.risk_critical_count;
            let high = h.risk_high_count;
            let title = format!(
                "{} findings across {} CVEs; {crit} critical, {high} high risk",
                h.vulnerability_count, h.cve_count
            );
            view! {
                <span title=title>
                    {risk_badge(Some(level), Some(h.max_risk_score))}
                    " "<span class="muted">{h.cve_count}" CVEs"</span>
                </span>
            }
            .into_any()
        }
        Some(other) => {
            let title = h.assessment_detail.clone().unwrap_or_default();
            view! { <span class="badge warn" title=title>{humanize(other)}</span> }.into_any()
        }
    }
}

fn epss(s: Option<f32>) -> String {
    s.map(|s| format!("{:.1}%", s * 100.0))
        .unwrap_or_else(|| "—".into())
}

fn exposure(e: Option<bool>) -> &'static str {
    match e {
        Some(true) => "Yes",
        Some(false) => "No",
        None => "Unknown",
    }
}

fn state_label(s: &str) -> &'static str {
    match s {
        "vulnerable" => "Vulnerable",
        "potentially_affected" => "Potentially affected",
        _ => "Unknown",
    }
}

fn verdict_label(v: &str) -> &'static str {
    match v {
        "installed_older" => "installed build is older than the fix",
        "installed_not_older" => "installed build already has the fix",
        "no_fix_yet" => "listed as affected, no fix released",
        _ => "versions could not be compared",
    }
}

fn source_label(s: &str) -> String {
    match s {
        "osv_debian" => "Debian".into(),
        "osv_ubuntu" => "Ubuntu".into(),
        "osv_redhat" => "Red Hat".into(),
        "osv_rocky" => "Rocky Linux".into(),
        "osv_almalinux" => "AlmaLinux".into(),
        "oracle_elsa" => "Oracle Linux".into(),
        other => other.to_owned(),
    }
}

/// Due date with an overdue marker for open findings.
fn due_cell(v: &HostVulnerability) -> AnyView {
    let Some(due) = v.sla_due_at.clone() else {
        return "—".into_any();
    };
    let now = js_sys_now_iso();
    let overdue =
        v.resolved_at.is_none() && v.accepted_until.is_none() && due.as_str() < now.as_str();
    if overdue {
        view! { <span class="badge bad" title="Past the remediation target">{short_time(&due)}" overdue"</span> }
            .into_any()
    } else {
        view! { <span>{short_time(&due)}</span> }.into_any()
    }
}

/// Current UTC time as RFC 3339, comparable with API timestamps as text.
fn js_sys_now_iso() -> String {
    String::from(js_sys::Date::new_0().to_iso_string())
}

// ---------------------------------------------------------------- overview

fn summary_view(s: &VulnSummary) -> AnyView {
    let n = |v: i64| Some(thousands(v));
    let tone = |v: i64, t: &'static str| if v > 0 { t } else { "" };
    let share = |label: &str, value: i64, tone: &'static str, q: &str| HBar {
        label: label.to_owned(),
        value,
        text: None,
        tone,
        href: Some(format!("/vulnerabilities?severity={q}")),
    };
    let severity = vec![
        share("Critical", s.critical, "bad", "critical"),
        share("High", s.high, "high", "high"),
        share("Medium", s.medium, "warn", "medium"),
        share("Low", s.low, "info", "low"),
        share("Not scored yet", s.unscored, "none", "unscored"),
    ];
    let risk = |label: &str, value: i64, tone: &'static str| HBar {
        label: label.to_owned(),
        value,
        text: None,
        tone,
        href: None,
    };
    let risks = vec![
        risk("Critical (80–100)", s.risk_critical, "bad"),
        risk("High (60–79)", s.risk_high, "high"),
        risk("Medium (35–59)", s.risk_medium, "warn"),
        risk("Low (0–34)", s.risk_low, "info"),
    ];
    let assessed = if s.hosts_unassessed > 0 {
        format!("{} not assessed", s.hosts_unassessed)
    } else {
        format!("{} assessed", s.hosts_assessed)
    };
    view! {
        <div class="tiles seven">
            <StatCard icon="shield-alert" label="Critical CVEs" value=n(s.critical) tone=tone(s.critical, "bad") href="/vulnerabilities?severity=critical"/>
            <StatCard icon="alert" label="High CVEs" value=n(s.high) tone=tone(s.high, "high") href="/vulnerabilities?severity=high"/>
            <StatCard icon="alert" label="Medium CVEs" value=n(s.medium) tone=tone(s.medium, "warn") href="/vulnerabilities?severity=medium"/>
            <StatCard icon="info" label="Low CVEs" value=n(s.low) tone=tone(s.low, "info") href="/vulnerabilities?severity=low"/>
            <StatCard icon="flame" label="Known exploited" value=n(s.kev) tone=tone(s.kev, "bad") href="/vulnerabilities?kev=1"/>
            <StatCard icon="server" label="Affected hosts" value=n(s.affected_hosts) tone=tone(s.affected_hosts, "accent")
                hint=assessed
                href="/vulnerabilities?view=hosts"/>
            <StatCard icon="check-circle" label="Remediated" value=n(s.resolved_30d) tone=tone(s.resolved_30d, "ok") hint="findings, last 30 days"/>
        </div>
        <div class="grid">
            <section class="card">
                <div class="card-head"><h2>"CVEs by published severity"</h2><span class="muted small">{thousands(s.cves)}" CVEs"</span></div>
                <HBars bars=severity/>
            </section>
            <section class="card">
                <div class="card-head"><h2>"Findings by platform risk"</h2><span class="muted small">{thousands(s.findings)}" open findings"</span></div>
                <HBars bars=risks/>
                <p class="muted small" style:margin=".9rem 0 0">"The platform's own ranking from CVSS, EPSS, KEV and host context. Published scores stay unchanged."</p>
            </section>
            <section class="card">
                <div class="card-head"><h2>"Remediation"</h2></div>
                <dl>
                    <dt>"Fix available"</dt><dd>{thousands(s.fixable)}</dd>
                    <dt>"Fix needs a subscription"</dt><dd>{thousands(s.fixable_with_subscription)}</dd>
                    <dt>"Past target"</dt><dd>{if s.overdue > 0 { badge("badge bad", thousands(s.overdue)) } else { "0".into_any() }}</dd>
                    <dt>"Accepted, not counted"</dt><dd><a href="/exceptions">{thousands(s.accepted)}</a></dd>
                    <dt>"Hosts not assessed"</dt><dd>{thousands(s.hosts_unassessed)}</dd>
                </dl>
            </section>
        </div>
    }
    .into_any()
}

#[component]
pub fn VulnerabilitiesPage() -> impl IntoView {
    let query = use_query_map();
    let view_as = RwSignal::new("cves".to_owned());
    let severity = RwSignal::new(String::new());
    let kev = RwSignal::new(false);
    Effect::new(move || {
        query.with(|q| {
            severity.set(q.get("severity").unwrap_or_default());
            kev.set(q.get("kev").is_some_and(|v| v == "1"));
            view_as.set(
                if q.get("view").is_some_and(|v| v == "hosts") {
                    "hosts"
                } else {
                    "cves"
                }
                .to_owned(),
            );
        });
    });
    let reload = RwSignal::new(0u32);
    use_live().on(&[live::VULNERABILITIES], 60, move || {
        reload.update(|n| *n += 1);
    });
    let summary = LocalResource::new(move || {
        reload.track();
        async { api::get::<VulnSummary>("/vulnerabilities/summary").await }
    });
    view! {
        <PageHeader title="Vulnerabilities"
            subtitle="Installed packages matched against each distribution's own security data, so vendor backports count as fixed.">
            <a class="button" href="/exceptions"><Icon name="check-circle" class="icon sm"/>"Accepted CVEs"</a>
            <a class="button" href="/intel"><Icon name="globe" class="icon sm"/>"Data freshness"</a>
        </PageHeader>
        {move || match summary.get() {
            None => stat_skeletons(7),
            Some(Err(e)) => error_box(&e),
            Some(Ok(s)) => summary_view(&s),
        }}
        <div class="card-head section-title">
            <h2>{move || if view_as.get() == "hosts" { "Hosts by risk" } else { "Open vulnerabilities" }}</h2>
            <Segmented label="Group by" value=view_as options=&[("cves", "By CVE"), ("hosts", "By host")]/>
        </div>
        {move || if view_as.get() == "hosts" {
            view! { <HostsByRisk reload=reload/> }.into_any()
        } else {
            view! { <CveTable severity=severity kev=kev reload=reload/> }.into_any()
        }}
    }
}

#[component]
fn CveTable(
    severity: RwSignal<String>,
    kev: RwSignal<bool>,
    reload: RwSignal<u32>,
) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let os = RwSignal::new(String::new());
    let host = RwSignal::new(String::new());
    let fixable = RwSignal::new(false);
    let sort = RwSignal::new("risk".to_owned());
    let offset = RwSignal::new(0i64);
    let hosts = LocalResource::new(|| async {
        api::get::<Page<Host>>("/hosts?vulnerable=true&limit=200")
            .await
            .map(|p| p.items)
            .unwrap_or_default()
    });
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!(
            "/vulnerabilities?limit={PAGE}&offset={}&sort={}",
            offset.get(),
            api::enc(&sort.get())
        );
        for (k, v) in [
            ("search", search.get()),
            ("severity", severity.get()),
            ("os_distro", os.get()),
            ("agent_id", host.get()),
        ] {
            if !v.is_empty() {
                url.push_str(&format!("&{k}={}", api::enc(&v)));
            }
        }
        if kev.get() {
            url.push_str("&kev=true");
        }
        if fixable.get() {
            url.push_str("&fix_available=true");
        }
        async move { api::get::<Page<FleetVulnerability>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search CVE ID or package"/>
            <FilterDropdown label="Severity" value=severity offset=offset options=options(&[
                ("", "Any severity"), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low"), ("unscored", "Not scored yet")])/>
            <FilterDropdown label="Operating system" value=os offset=offset options=distro_options()/>
            <FilterDropdown label="Host" value=host offset=offset options=Signal::derive(move || {
                let mut o = options(&[("", "All hosts")]);
                o.extend(hosts.get().unwrap_or_default().into_iter().map(|h| (h.id, h.hostname)));
                o
            })/>
            <FilterCheck label="Known exploited" value=kev offset=offset/>
            <FilterCheck label="Fix available" value=fixable offset=offset/>
        </div>
        <DataTable label="Open vulnerabilities" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <SortTh sort=sort offset=offset key="cve" label="CVE"/>
                <SortTh sort=sort offset=offset key="risk" label="Risk"/>
                <th scope="col">"Severity"</th>
                <SortTh sort=sort offset=offset key="cvss" label="CVSS" class="num"/>
                <SortTh sort=sort offset=offset key="epss" label="EPSS" class="num"/>
                <SortTh sort=sort offset=offset key="hosts" label="Hosts" class="num"/>
                <th scope="col">"Package"</th>
                <th scope="col" class="hide-md">"Fixed version"</th>
                <th scope="col">"Remediation"</th>
                <SortTh sort=sort offset=offset key="newest" label="Detected" class="hide-lg"/>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 10, "No open vulnerabilities match these filters.", |v| {
                    let more = v.package_count - v.packages.len().min(1) as i64;
                    let fixes = v.fixed_versions.len();
                    view! {
                        <tr>
                            <td class="nowrap"><a href=format!("/cves/{}", v.cve_id)>{v.cve_id.clone()}</a>{v.kev.then(|| view! { " "{kev_badge()} })}</td>
                            <td>{risk_badge(v.max_risk_score.map(level_for), v.max_risk_score)}</td>
                            <td>{severity_badge(v.severity.as_deref())}</td>
                            <td class="num">{v.cvss_score.map_or_else(|| "—".into(), |s| format!("{s:.1}"))}</td>
                            <td class="num">{epss(v.epss_score)}</td>
                            <td class="num">{thousands(v.hosts)}</td>
                            <td title=v.packages.join(", ")><code>{v.packages.first().cloned().unwrap_or_default()}</code>
                                {(more > 0).then(|| view! { <span class="muted small">" +"{more}</span> })}</td>
                            <td class="hide-md" title=v.fixed_versions.join(", ")>{match v.fixed_versions.first() {
                                Some(f) => view! { <code>{f.clone()}</code>{(fixes > 1).then(|| view! { <span class="muted small">" +"{fixes - 1}</span> })} }.into_any(),
                                None => view! { <span class="muted">"—"</span> }.into_any(),
                            }}</td>
                            <td>{remediation_badge(&v.remediation)}
                                {(v.overdue > 0).then(|| view! { " "{badge("badge bad", format!("{} past target", v.overdue))} })}</td>
                            <td class="hide-lg">{ago(Some(&v.first_detected_at))}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
    }
}

#[component]
fn HostsByRisk(reload: RwSignal<u32>) -> impl IntoView {
    let offset = RwSignal::new(0i64);
    let search = RwSignal::new(String::new());
    let hosts = LocalResource::new(move || {
        reload.track();
        let url = format!(
            "/hosts?vulnerable=true&sort=risk&limit={PAGE}&offset={}&search={}",
            offset.get(),
            api::enc(&search.get())
        );
        async move { api::get::<Page<Host>>(&url).await }
    });
    let total = Signal::derive(move || hosts.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <div class="toolbar"><SearchInput value=search offset=offset placeholder="Search hostname or IP"/></div>
        <DataTable label="Hosts by risk" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Host"</th><th scope="col">"Highest risk"</th><th scope="col" class="num">"Critical"</th>
                <th scope="col" class="num">"High"</th><th scope="col">"Past target"</th><th scope="col" class="num">"CVEs"</th>
                <th scope="col" class="hide-md">"Criticality"</th><th scope="col" class="hide-md">"Internet-exposed"</th>
                <th scope="col" class="hide-lg">"Assessed"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(hosts.get().map(|r| r.map(|p| p.items)), 9, "No host has open findings.", |h| view! {
                    <tr>
                        <td><a href=format!("/hosts/{}?tab=vulnerabilities", h.id)>{h.hostname.clone()}</a>
                            <div class="muted small">{h.os_name.clone().unwrap_or_default()}</div></td>
                        <td>{risk_badge(Some(level_for(h.max_risk_score)), Some(h.max_risk_score))}</td>
                        <td class="num">{h.risk_critical_count}</td>
                        <td class="num">{h.risk_high_count}</td>
                        <td>{if h.sla_overdue_count > 0 { badge("badge bad", h.sla_overdue_count.to_string()) } else { "0".into_any() }}</td>
                        <td class="num">{thousands(h.cve_count.into())}</td>
                        <td class="hide-md">{capital(&h.criticality)}</td>
                        <td class="hide-md">{exposure(h.internet_exposed)}</td>
                        <td class="hide-lg">{ago(h.assessed_at.as_deref())}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

// ---------------------------------------------------------------- host tab

/// Assessment status and the business context that feeds the risk score.
#[component]
fn RiskContext(host: Host, reload: RwSignal<u32>, refresh: RwSignal<u32>) -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let can_edit = session.can("hosts.write");
    let id = StoredValue::new(host.id.clone());
    let criticality = RwSignal::new(host.criticality.clone());
    let exposed = RwSignal::new(
        match host.internet_exposed {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
        .to_owned(),
    );
    let environment = RwSignal::new(host.environment.clone().unwrap_or_default());
    let groups = RwSignal::new(host.group_ids.clone());
    let all_groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let busy = RwSignal::new(false);

    let save = move |_| {
        let env = environment.get_untracked().trim().to_lowercase();
        let body = HostContextUpdate {
            criticality: criticality.get_untracked(),
            internet_exposed: match exposed.get_untracked().as_str() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            },
            environment: (!env.is_empty()).then_some(env),
            group_ids: groups.get_untracked(),
        };
        let id = id.get_value();
        busy.set(true);
        spawn_local(async move {
            let r = api::send::<(), _>("PATCH", &format!("/hosts/{id}/context"), Some(&body)).await;
            busy.set(false);
            match r {
                Ok(()) => {
                    toasts.ok("Saved. Findings were rescored.");
                    reload.update(|n| *n += 1);
                    refresh.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let reassess = move |_| {
        let id = id.get_value();
        busy.set(true);
        spawn_local(async move {
            let r = api::send::<(), ()>("POST", &format!("/hosts/{id}/assess"), None).await;
            busy.set(false);
            match r {
                Ok(()) => toasts.ok("Reassessment queued. Results appear within a minute."),
                Err(e) => toasts.error(e.message),
            }
        });
    };

    let status = match host.assessment_state.as_deref() {
        None => view! { <span class="badge warn">"Not assessed yet"</span> }.into_any(),
        Some("ok") => view! { <span class="badge ok">"Assessed"</span> }.into_any(),
        Some(s) => view! { <span class="badge warn">{humanize(s)}</span> }.into_any(),
    };

    view! {
        <div class="grid">
            <section class="card">
                <div class="card-head"><h2><Icon name="shield-check"/>"Assessment"</h2></div>
                <dl>
                    <dt>"Status"</dt><dd>{status}</dd>
                    {host.assessment_detail.clone().map(|d| view! { <dt>"Detail"</dt><dd>{d}</dd> })}
                    <dt>{heading("Last assessed")}</dt>
                    <dd>{host.assessed_at.as_deref().map(short_time).unwrap_or_else(|| "never".into())}</dd>
                    <dt>"Open findings"</dt><dd>{host.vulnerability_count}" in "{host.cve_count}" CVEs"</dd>
                    {(host.accepted_count > 0).then(|| view! { <dt>"Accepted"</dt><dd>{host.accepted_count}</dd> })}
                    <dt>"Highest risk"</dt>
                    <dd>{if host.vulnerability_count > 0 {
                        risk_badge(Some(level_for(host.max_risk_score)), Some(host.max_risk_score))
                    } else { "—".into_any() }}</dd>
                    <dt>"Past target"</dt><dd>{host.sla_overdue_count}</dd>
                </dl>
            </section>
            <section class="card">
                <div class="card-head"><h2><Icon name="layers"/>"Host context"</h2></div>
                <p class="muted">"Criticality and exposure feed the platform risk score (never hiding a finding). Environment and groups are used for filters, reports and alert routing."</p>
                <div class="form-row">
                    <label>"Business criticality"
                        <select prop:value=move || criticality.get() disabled=!can_edit
                            on:change=move |e| criticality.set(event_target_value(&e))>
                            <option value="low">"Low"</option>
                            <option value="medium">"Medium"</option>
                            <option value="high">"High"</option>
                            <option value="critical">"Critical"</option>
                        </select>
                    </label>
                    <label>"Internet-exposed"
                        <select prop:value=move || exposed.get() disabled=!can_edit
                            on:change=move |e| exposed.set(event_target_value(&e))>
                            <option value="unknown">"Unknown"</option>
                            <option value="yes">"Yes"</option>
                            <option value="no">"No"</option>
                        </select>
                    </label>
                    <label>"Environment"
                        <input list="env-options" maxlength="32" placeholder="production" disabled=!can_edit
                            prop:value=move || environment.get()
                            on:input=move |e| environment.set(event_target_value(&e))/>
                        <datalist id="env-options">
                            {["production", "staging", "development", "test"].map(|e| view! { <option value=e/> }).collect_view()}
                        </datalist>
                    </label>
                </div>
                <fieldset class="inline-checks">
                    <legend>"Groups"</legend>
                    {move || {
                        let gs = all_groups.get().unwrap_or_default();
                        if gs.is_empty() {
                            return view! { <span class="muted">"No host groups yet. Create them under Hosts → Groups."</span> }.into_any();
                        }
                        gs.into_iter().map(|g| {
                            let (a, b) = (g.id.clone(), g.id.clone());
                            view! {
                                <label class="check"><input type="checkbox" disabled=!can_edit
                                    prop:checked=move || groups.with(|xs| xs.contains(&a))
                                    on:change=move |_| groups.update(|xs| {
                                        if let Some(i) = xs.iter().position(|x| *x == b) { xs.remove(i); } else { xs.push(b.clone()); }
                                    })/>{g.name.clone()}</label>
                            }
                        }).collect_view().into_any()
                    }}
                </fieldset>
                <div class="form-row">
                    <Show when=move || can_edit>
                        <button on:click=save disabled=move || busy.get()>"Save"</button>
                        <button class="ghost" on:click=reassess disabled=move || busy.get()
                            title="Match the last reported inventory against current advisory data">"Reassess now"</button>
                    </Show>
                </div>
            </section>
        </div>
    }
}

#[component]
pub fn VulnerabilitiesTab(
    id: String,
    /// Shown in the search field at first.
    find: String,
    detail: LocalResource<Result<HostDetail, api::ApiError>>,
    reload: RwSignal<u32>,
) -> impl IntoView {
    let id = StoredValue::new(id);
    let refresh = RwSignal::new(0u32);
    // An alert can be about a finding that is closed by now.
    let first = if find.is_empty() { "open" } else { "all" };
    let search = RwSignal::new(find);
    let status = RwSignal::new(first.to_owned());
    let risk = RwSignal::new(String::new());
    let sort = RwSignal::new("risk".to_owned());
    let kev = RwSignal::new(false);
    let fixable = RwSignal::new(false);
    let overdue = RwSignal::new(false);
    let offset = RwSignal::new(0i64);

    // Filters shared by the list and the CSV export.
    let filters = move || {
        let mut q = format!(
            "status={}&sort={}",
            api::enc(&status.get()),
            api::enc(&sort.get())
        );
        let s = search.get();
        if !s.is_empty() {
            q.push_str(&format!("&search={}", api::enc(&s)));
        }
        let r = risk.get();
        if !r.is_empty() {
            q.push_str(&format!("&risk_level={}", api::enc(&r)));
        }
        if kev.get() {
            q.push_str("&kev=true");
        }
        if fixable.get() {
            q.push_str("&fix_available=true");
        }
        if overdue.get() {
            q.push_str("&overdue=true");
        }
        q
    };
    let findings = LocalResource::new(move || {
        let q = filters();
        let off = offset.get();
        refresh.track();
        let id = id.get_value();
        async move {
            api::get::<Page<HostVulnerability>>(&format!(
                "/hosts/{}/vulnerabilities?{q}&limit={PAGE}&offset={off}",
                api::enc(&id)
            ))
            .await
        }
    });
    let export_href = move || {
        format!(
            "/api/v1/hosts/{}/vulnerabilities/export?{}",
            api::enc(&id.get_value()),
            filters()
        )
    };

    // The page reads the host again every few seconds. The form is drawn again
    // only when what it shows has changed, or unsaved input would be lost.
    let context = Memo::new(move |_| {
        let h = detail.get()?.ok()?.host;
        Some((
            h.criticality,
            h.internet_exposed,
            h.environment,
            h.group_ids,
        ))
    });

    view! {
        {move || context.get().and_then(|_| detail.get_untracked()).and_then(Result::ok).map(|d| view! {
            <RiskContext host=d.host reload=reload refresh=refresh/>
        })}
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="CVE, package or text"/>
            <FilterDropdown label="Status" value=status offset=offset options=options(&[("open", "Open"), ("accepted", "Accepted"), ("resolved", "Resolved"), ("all", "All")])/>
            <FilterDropdown label="Risk level" value=risk offset=offset options=options(&[
                ("", "Any risk"), ("critical", "Critical risk"), ("high", "High risk"), ("medium", "Medium risk"), ("low", "Low risk")])/>
            <FilterDropdown label="Sort by" value=sort offset=offset options=options(&[
                ("risk", "Sort: risk"), ("due", "Sort: due date"), ("severity", "Sort: CVSS"), ("epss", "Sort: EPSS"),
                ("detected", "Sort: newest"), ("cve", "Sort: CVE"), ("package", "Sort: package")])/>
            <FilterCheck label="Known exploited" value=kev offset=offset/>
            <FilterCheck label="Fix released" value=fixable offset=offset/>
            <FilterCheck label="Past target" value=overdue offset=offset/>
            <span class="grow"></span><a class="button" href=export_href download=""><Icon name="download" class="icon sm"/>"Export CSV"</a>
        </div>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr>
                <th scope="col">"Risk"</th><th scope="col">"CVE"</th><th scope="col">"Package"</th>
                <th scope="col">"Installed → fixed"</th><th scope="col">"CVSS"</th><th scope="col">"EPSS"</th>
                <th scope="col">"Status"</th><th scope="col">{heading("Due")}</th><th scope="col">"First seen"</th>
                <th scope="col"><span class="sr-only">"Details"</span></th>
            </tr></thead>
            {move || findings.get().map_or_else(|| view! { <tbody>{loading_rows(10)}</tbody> }.into_any(), |res| match res {
                Err(e) => view! { <tbody><tr><td colspan="10">{error_box(&e)}</td></tr></tbody> }.into_any(),
                Ok(page) if page.items.is_empty() => view! {
                    <tbody><tr><td colspan="10"><EmptyState icon="search" title="No findings match these filters."/></td></tr></tbody>
                }.into_any(),
                Ok(page) => page.items.into_iter().map(|v| view! { <FindingRow v=v host=id.get_value()/> }).collect_view().into_any(),
            })}
        </table></div>
        <Pager total=Signal::derive(move || findings.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/></div>
    }
}

/// One finding with an expandable explanation: why it was flagged, the
/// advisory evidence and how the risk score was reached.
#[component]
fn FindingRow(v: HostVulnerability, host: String) -> impl IntoView {
    let host = StoredValue::new(host);
    let open = RwSignal::new(false);
    let cve_href = format!("/cves/{}", api::enc(&v.cve_id));
    let fixed = match (&v.fixed_version, v.fix_requires_subscription) {
        (Some(f), true) => view! {
            <code>{f.clone()}</code>" "<span class="badge" title="The fix is only published in the vendor's subscription repositories (for example Ubuntu Pro)">"Subscription"</span>
        }.into_any(),
        (Some(f), false) => view! {
            <code>{f.clone()}</code>
            {(v.fix_in_repositories == Some(false)).then(|| view! {
                " "<span class="badge warn" title="The vendor has released the fix, but the repositories of this host did not offer it at the last report. Open the details.">"Not in repositories"</span>
            })}
        }.into_any(),
        (None, _) => view! { <span class="muted">"No fix yet"</span> }.into_any(),
    };
    let cvss = view! {
        {v.cvss_score.map(|s| format!("{s:.1} "))}
        {severity_badge(v.severity.as_deref())}
    };
    let status = view! {
        {v.kev.then(|| view! { {kev_badge()}" " })}
        <span class=format!("badge conf-{}", v.confidence) title=format!("Confidence: {}", v.confidence)>
            {state_label(&v.state)}</span>
        {v.accepted_until.clone().map(|t| view! {
            " "<span class="badge" title="Accepted by a second person until this date">{format!("Accepted until {}", short_date(&t))}</span>
        })}
        {v.resolved_at.clone().map(|r| view! {
            " "<span class="badge ok" title=format!("Resolved {}", short_time(&r))>
                {v.resolution.clone().map_or_else(|| "Resolved".into(), |r| humanize(&r))}</span>
        })}
    };
    let due = due_cell(&v);
    let first = ago(Some(&v.first_detected_at));
    let label = format!("Details for {} in {}", v.cve_id, v.package);
    let details = StoredValue::new(v.clone());

    view! {
        <tbody class="finding">
            <tr>
                <td class="nowrap">{risk_badge(v.risk_level.as_deref(), v.risk_score)}</td>
                <td class="nowrap"><a href=cve_href><code>{v.cve_id.clone()}</code></a></td>
                <td><code>{v.package.clone()}</code><span class="muted">" "{v.arch.clone()}</span></td>
                <td><code>{v.installed_version.clone()}</code>" → "{fixed}</td>
                <td>{cvss}</td>
                <td>{epss(v.epss_score)}</td>
                <td>{status}</td>
                <td class="nowrap">{due}</td>
                <td class="nowrap">{first}</td>
                <td><button class="ghost small" aria-expanded=move || open.get().to_string() aria-label=label
                    on:click=move |_| open.update(|o| *o = !*o)>{move || if open.get() { "Hide" } else { "Why?" }}</button></td>
            </tr>
            <Show when=move || open.get()>
                <tr class="detail-row"><td colspan="10">{finding_details(details.get_value(), &host.get_value())}</td></tr>
            </Show>
        </tbody>
    }
}

fn finding_details(v: HostVulnerability, host: &str) -> impl IntoView + use<> {
    let accept = (use_session().can("vulnerabilities.triage")
        && v.resolved_at.is_none()
        && v.accepted_until.is_none())
    .then(|| {
        format!(
            "/exceptions?new={}&host={}&package={}",
            api::enc(&v.cve_id),
            api::enc(host),
            api::enc(&v.package)
        )
    });
    let total: i32 = v.risk_factors.iter().map(|f| f.points).sum();
    view! {
        <div class="grid">
            <section>
                <h3>"Why this was flagged"</h3>
                <p class="desc">{v.description.clone().unwrap_or_else(|| "No description published yet.".into())}</p>
                <p>"Matched against "{v.distro.clone()}" "{v.distro_version.clone()}" security data. "
                    "Confidence: "<strong>{v.confidence.clone()}</strong>"."</p>
                {(v.fix_in_repositories == Some(false) && !v.fix_requires_subscription).then(|| view! {
                    <p>"The fix is released, but the repositories of this host did not offer it at the last report (package list from "
                        {v.repositories_refreshed_at.as_deref().map_or_else(|| "an unknown time".into(), full_time)}
                        "). Plan a patch job for this CVE: the dry-run downloads the current package list first. "
                        "If it still finds nothing, the mirror of this host has not received the fix yet."</p>
                })}
                <table class="compact">
                    <thead><tr><th scope="col">"Advisory"</th><th scope="col">"Source"</th>
                        <th scope="col">"Package"</th><th scope="col">"Fixed in"</th><th scope="col">"Result"</th></tr></thead>
                    <tbody>
                        {v.evidence.iter().map(|e| view! {
                            <tr>
                                <td><code>{e.advisory_id.clone()}</code></td>
                                <td>{source_label(&e.source)}</td>
                                <td><code>{e.advisory_package.clone()}</code></td>
                                <td><code>{e.fixed_version.clone().unwrap_or_else(|| "—".into())}</code></td>
                                <td>{verdict_label(&e.verdict)}</td>
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
                {(!v.notes.is_empty()).then(|| view! {
                    <ul class="notes">{v.notes.iter().map(|n| view! { <li>{n.clone()}</li> }).collect_view()}</ul>
                })}
            </section>
            <section>
                <h3>"How the risk score was reached"</h3>
                {if v.risk_factors.is_empty() {
                    view! { <p class="muted">"Not scored yet."</p> }.into_any()
                } else {
                    view! {
                        <table class="compact">
                            <thead><tr><th scope="col">"Factor"</th><th scope="col">"Points"</th><th scope="col">"Why"</th></tr></thead>
                            <tbody>
                                {v.risk_factors.iter().map(|f| view! {
                                    <tr>
                                        <td>{humanize(&f.factor)}</td>
                                        <td>{if f.points == 0 { "×".to_owned() } else { format!("{:+}", f.points) }}</td>
                                        <td>{f.detail.clone()}</td>
                                    </tr>
                                }).collect_view()}
                            </tbody>
                        </table>
                        <p class="muted">"Points add up to "{total}" before multipliers (×); the final score is "
                            {v.risk_score.unwrap_or_default()}" of 100."</p>
                    }.into_any()
                }}
                <p class="muted">"Last detected "{full_time(&v.last_detected_at)}"."</p>
                {accept.map(|href| view! { <p><a class="button small" href=href>"Accept this finding"</a></p> })}
            </section>
        </div>
    }
}

// ---------------------------------------------------------------- CVE page

#[component]
pub fn AffectedHosts(cve: String) -> impl IntoView {
    let offset = RwSignal::new(0i64);
    let cve = StoredValue::new(cve);
    let hosts = LocalResource::new(move || {
        let off = offset.get();
        let cve = cve.get_value();
        async move {
            api::get::<Page<AffectedHost>>(&format!(
                "/cves/{}/hosts?limit={PAGE}&offset={off}",
                api::enc(&cve)
            ))
            .await
        }
    });
    view! {
        <section class="card">
            <div class="card-head"><h2><Icon name="server"/>"Affected hosts"</h2></div>
            {move || hosts.get().map(|res| match res {
                Err(e) => error_box(&e),
                Ok(page) if page.items.is_empty() => view! {
                    <EmptyState icon="shield-check" title="No affected host" text="No monitored host has an open finding for this CVE."/>
                }.into_any(),
                Ok(page) => view! {
                    <div class="table-scroll"><table>
                        <thead><tr>
                            <th scope="col">"Host"</th><th scope="col">"Risk"</th><th scope="col">"Package"</th>
                            <th scope="col">"Installed → fixed"</th><th scope="col">"Status"</th>
                            <th scope="col">"Criticality"</th><th scope="col">"First seen"</th>
                        </tr></thead>
                        <tbody>
                            {page.items.into_iter().map(|h| {
                                let href = format!("/hosts/{}?tab=vulnerabilities", h.agent_id);
                                let fixed = match (&h.fixed_version, h.fix_requires_subscription) {
                                    (Some(f), true) => format!("{f} (subscription)"),
                                    (Some(f), false) => f.clone(),
                                    (None, _) => "No fix yet".into(),
                                };
                                view! {
                                    <tr>
                                        <td><a href=href>{h.hostname.clone()}</a>
                                            <br/><span class="muted">{h.os_name.clone().unwrap_or_default()}</span></td>
                                        <td class="nowrap">{risk_badge(h.risk_level.as_deref(), h.risk_score)}</td>
                                        <td><code>{h.package.clone()}</code><span class="muted">" "{h.arch.clone()}</span></td>
                                        <td><code>{h.installed_version.clone()}</code>" → "<code>{fixed}</code></td>
                                        <td><span class=format!("badge conf-{}", h.confidence)>{state_label(&h.state)}</span>
                                            {h.accepted.then(|| view! { " "{badge("badge", "Accepted")} })}</td>
                                        <td>{capital(&h.criticality)}</td>
                                        <td>{ago(Some(&h.first_detected_at))}</td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table></div>
                }.into_any(),
            })}
            <Pager total=Signal::derive(move || hosts.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
        </section>
    }
}
