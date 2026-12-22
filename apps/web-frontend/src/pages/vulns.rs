//! Vulnerability views: fleet overview, a host's findings with the evidence
//! and risk explanation behind each, and the hosts affected by one CVE.
//!
//! Source scores (CVSS, severity, EPSS, KEV) are always shown next to, and
//! never merged into, the platform risk score.

use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api;
use crate::app::use_session;
use crate::pages::intel::severity_badge;
use crate::pages::short_time;
use crate::pages::users::Pager;
use crate::types::{
    AffectedHost, Host, HostContextUpdate, HostDetail, HostGroup, HostVulnerability, Page,
    VulnSummary,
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
            view! { <span class=cls title=title>{s}" "{l.to_owned()}</span> }.into_any()
        }
        _ => view! { <span class="muted" title="Not scored yet">"—"</span> }.into_any(),
    }
}

/// Host list cell: worst finding and counts, or why there is none.
pub fn host_risk_cell(h: &Host) -> AnyView {
    match h.assessment_state.as_deref() {
        None => {
            view! { <span class="muted" title="Waiting for the first assessment">"pending"</span> }
                .into_any()
        }
        Some("ok") if h.vulnerability_count == 0 => {
            view! { <span class="badge ok">"none found"</span> }.into_any()
        }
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
            view! { <span class="badge warn" title=title>{other.replace('_', " ")}</span> }
                .into_any()
        }
    }
}

fn epss(s: Option<f32>) -> String {
    s.map(|s| format!("{:.1}%", s * 100.0))
        .unwrap_or_else(|| "—".into())
}

fn exposure(e: Option<bool>) -> &'static str {
    match e {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

fn state_label(s: &str) -> &'static str {
    match s {
        "vulnerable" => "vulnerable",
        "potentially_affected" => "potentially affected",
        _ => "unknown",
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
    let overdue = v.resolved_at.is_none() && due.as_str() < now.as_str();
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

#[component]
pub fn VulnTiles() -> impl IntoView {
    let summary =
        LocalResource::new(|| async { api::get::<VulnSummary>("/vulnerabilities/summary").await });
    move || {
        summary.get().map(|r| match r {
            Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
            Ok(s) => view! {
                <div class="tiles">
                    <a class="tile risk-tile-critical" href="/vulnerabilities#hosts" title="Open findings with platform risk 80 or more">
                        <span class="num">{s.risk_critical}</span><span>"Critical risk findings"</span></a>
                    <a class="tile risk-tile-high" href="/vulnerabilities#hosts" title="Open findings with platform risk 60 to 79">
                        <span class="num">{s.risk_high}</span><span>"High risk findings"</span></a>
                    <a class="tile"><span class="num">{s.risk_medium}</span><span>"Medium risk"</span></a>
                    <a class="tile"><span class="num">{s.risk_low}</span><span>"Low risk"</span></a>
                    <a class="tile" title="Open findings past their remediation target">
                        <span class="num">{s.overdue}</span><span>"Past SLA"</span></a>
                    <a class="tile" href="/vulnerabilities#hosts">
                        <span class="num">{s.affected_hosts}</span><span>"Affected hosts"</span></a>
                    <a class="tile" title="Hosts whose last assessment did not complete, or that have not been assessed yet">
                        <span class="num">{s.hosts_unassessed}</span><span>"Hosts not assessed"</span></a>
                    <a class="tile" title="Open findings for which the vendor has released a fix in the public repositories">
                        <span class="num">{s.fixable}</span><span>"Fix available"</span></a>
                </div>
            }
            .into_any(),
        })
    }
}

#[component]
pub fn VulnerabilitiesPage() -> impl IntoView {
    let summary =
        LocalResource::new(|| async { api::get::<VulnSummary>("/vulnerabilities/summary").await });
    let offset = RwSignal::new(0i64);
    let search = RwSignal::new(String::new());
    let hosts = LocalResource::new(move || {
        let (off, q) = (offset.get(), search.get());
        async move {
            let mut url = format!("/hosts?vulnerable=true&sort=risk&limit={PAGE}&offset={off}");
            if !q.is_empty() {
                url.push_str(&format!("&search={}", api::enc(&q)));
            }
            api::get::<Page<Host>>(&url).await
        }
    });

    view! {
        <h1>"Vulnerabilities"</h1>
        <p class="muted desc">
            "Findings come from matching each host's installed packages against its own "
            "distribution's security data, so vendor backports count as fixed. The risk score is "
            "the platform's own ranking; the published CVSS, EPSS and KEV values are shown beside it, "
            "unchanged. Check "<a href="/intel">"intelligence sources"</a>" for data freshness."
        </p>
        <VulnTiles/>
        {move || summary.get().and_then(|r| r.ok()).map(|s| view! {
            <div class="grid">
                <section class="card">
                    <h2>"CVEs on the fleet, by published severity"</h2>
                    <dl>
                        <dt>"Distinct CVEs"</dt><dd>{s.cves}</dd>
                        <dt>"Critical"</dt><dd>{s.critical}</dd>
                        <dt>"High"</dt><dd>{s.high}</dd>
                        <dt>"Medium"</dt><dd>{s.medium}</dd>
                        <dt>"Low"</dt><dd>{s.low}</dd>
                        <dt>"Not scored yet"</dt><dd>{s.unscored}</dd>
                        <dt>"Known exploited (KEV)"</dt><dd>{s.kev}</dd>
                    </dl>
                </section>
                <section class="card">
                    <h2>"Remediation"</h2>
                    <dl>
                        <dt>"Open findings"</dt><dd>{s.findings}</dd>
                        <dt>"Fix in public repositories"</dt><dd>{s.fixable}</dd>
                        <dt>"Fix only with a vendor subscription"</dt><dd>{s.fixable_with_subscription}</dd>
                        <dt>"Resolved in the last 30 days"</dt><dd>{s.resolved_30d}</dd>
                        <dt>"Hosts assessed"</dt><dd>{s.hosts_assessed}</dd>
                        <dt>"Hosts not assessed"</dt><dd>{s.hosts_unassessed}</dd>
                    </dl>
                </section>
            </div>
        })}
        <h2 id="hosts">"Hosts by risk"</h2>
        <div class="toolbar">
            <input type="search" placeholder="Search hostname" aria-label="Search hosts"
                on:input=move |e| { offset.set(0); search.set(event_target_value(&e)); }/>
        </div>
        <table>
            <thead><tr>
                <th scope="col">"Host"</th><th scope="col">"Operating system"</th>
                <th scope="col">"Highest risk"</th><th scope="col">"Critical"</th><th scope="col">"High"</th>
                <th scope="col">"Past SLA"</th><th scope="col">"Findings"</th><th scope="col">"CVEs"</th>
                <th scope="col">"Criticality"</th><th scope="col">"Internet-exposed"</th>
                <th scope="col">"Assessed (UTC)"</th>
            </tr></thead>
            <tbody>
                {move || hosts.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="11" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) if page.items.is_empty() => view! {
                        <tr><td colspan="11" class="muted">"No host has open findings."</td></tr>
                    }.into_any(),
                    Ok(page) => page.items.into_iter().map(|h| {
                        let href = format!("/hosts/{}?tab=vulnerabilities", h.id);
                        let level = level_for(h.max_risk_score);
                        view! {
                            <tr>
                                <td><a href=href>{h.hostname.clone()}</a></td>
                                <td>{h.os_name.clone().unwrap_or_else(|| "—".into())}</td>
                                <td>{risk_badge(Some(level), Some(h.max_risk_score))}</td>
                                <td>{h.risk_critical_count}</td>
                                <td>{h.risk_high_count}</td>
                                <td>{if h.sla_overdue_count > 0 {
                                    view! { <span class="badge bad">{h.sla_overdue_count}</span> }.into_any()
                                } else { "0".into_any() }}</td>
                                <td>{h.vulnerability_count}</td>
                                <td>{h.cve_count}</td>
                                <td>{h.criticality.clone()}</td>
                                <td>{exposure(h.internet_exposed)}</td>
                                <td>{h.assessed_at.as_deref().map(short_time).unwrap_or_else(|| "—".into())}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=Signal::derive(move || hosts.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}

// ---------------------------------------------------------------- host tab

/// Assessment status and the business context that feeds the risk score.
#[component]
fn RiskContext(
    host: Host,
    reload: RwSignal<u32>,
    refresh: RwSignal<u32>,
    // Owned by the tab so a status line survives the header reloading.
    msg: RwSignal<Option<(bool, String)>>,
) -> impl IntoView {
    let session = use_session();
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
                    msg.set(Some((true, "Saved. Findings were rescored.".into())));
                    reload.update(|n| *n += 1);
                    refresh.update(|n| *n += 1);
                }
                Err(e) => msg.set(Some((false, e.message))),
            }
        });
    };
    let reassess = move |_| {
        let id = id.get_value();
        busy.set(true);
        spawn_local(async move {
            let r = api::send::<(), ()>("POST", &format!("/hosts/{id}/assess"), None).await;
            busy.set(false);
            msg.set(Some(match r {
                Ok(()) => (
                    true,
                    "Reassessment queued. Results appear within a minute.".into(),
                ),
                Err(e) => (false, e.message),
            }));
        });
    };

    let status = match host.assessment_state.as_deref() {
        None => view! { <span class="badge warn">"not assessed yet"</span> }.into_any(),
        Some("ok") => view! { <span class="badge ok">"assessed"</span> }.into_any(),
        Some(s) => view! { <span class="badge warn">{s.replace('_', " ")}</span> }.into_any(),
    };

    view! {
        <div class="grid">
            <section class="card">
                <h2>"Assessment"</h2>
                <dl>
                    <dt>"Status"</dt><dd>{status}</dd>
                    {host.assessment_detail.clone().map(|d| view! { <dt>"Detail"</dt><dd>{d}</dd> })}
                    <dt>"Last assessed (UTC)"</dt>
                    <dd>{host.assessed_at.as_deref().map(short_time).unwrap_or_else(|| "never".into())}</dd>
                    <dt>"Open findings"</dt><dd>{host.vulnerability_count}" in "{host.cve_count}" CVEs"</dd>
                    <dt>"Highest risk"</dt>
                    <dd>{if host.vulnerability_count > 0 {
                        risk_badge(Some(level_for(host.max_risk_score)), Some(host.max_risk_score))
                    } else { "—".into_any() }}</dd>
                    <dt>"Past SLA"</dt><dd>{host.sla_overdue_count}</dd>
                </dl>
            </section>
            <section class="card">
                <h2>"Host context"</h2>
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
                {move || msg.get().map(|(ok, m)| if ok {
                    view! { <p class="notice" role="status">{m}</p> }.into_any()
                } else {
                    view! { <p class="error" role="alert">{m}</p> }.into_any()
                })}
            </section>
        </div>
    }
}

#[component]
pub fn VulnerabilitiesTab(
    id: String,
    detail: LocalResource<Result<HostDetail, api::ApiError>>,
    reload: RwSignal<u32>,
) -> impl IntoView {
    let id = StoredValue::new(id);
    let refresh = RwSignal::new(0u32);
    let msg = RwSignal::new(None::<(bool, String)>);
    let search = RwSignal::new(String::new());
    let status = RwSignal::new("open".to_owned());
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
    let reset = move || offset.set(0);

    view! {
        {move || detail.get().and_then(|r| r.ok()).map(|d| view! {
            <RiskContext host=d.host reload=reload refresh=refresh msg=msg/>
        })}
        <div class="toolbar wrap">
            <input type="search" placeholder="CVE, package or text" aria-label="Search findings"
                on:input=move |e| { reset(); search.set(event_target_value(&e)); }/>
            <select aria-label="Status" prop:value=move || status.get()
                on:change=move |e| { reset(); status.set(event_target_value(&e)); }>
                <option value="open">"Open"</option>
                <option value="resolved">"Resolved"</option>
                <option value="all">"All"</option>
            </select>
            <select aria-label="Risk level" prop:value=move || risk.get()
                on:change=move |e| { reset(); risk.set(event_target_value(&e)); }>
                <option value="">"Any risk"</option>
                <option value="critical">"Critical risk"</option>
                <option value="high">"High risk"</option>
                <option value="medium">"Medium risk"</option>
                <option value="low">"Low risk"</option>
            </select>
            <select aria-label="Sort by" prop:value=move || sort.get()
                on:change=move |e| { reset(); sort.set(event_target_value(&e)); }>
                <option value="risk">"Sort: risk"</option>
                <option value="due">"Sort: SLA due"</option>
                <option value="severity">"Sort: CVSS"</option>
                <option value="epss">"Sort: EPSS"</option>
                <option value="detected">"Sort: newest"</option>
                <option value="cve">"Sort: CVE"</option>
                <option value="package">"Sort: package"</option>
            </select>
            <label class="check"><input type="checkbox" prop:checked=move || kev.get()
                on:change=move |e| { reset(); kev.set(event_target_checked(&e)); }/>" Known exploited"</label>
            <label class="check"><input type="checkbox" prop:checked=move || fixable.get()
                on:change=move |e| { reset(); fixable.set(event_target_checked(&e)); }/>
                <span title="The vendor has released a fixed build, including fixes only in subscription repositories">" Fix released"</span></label>
            <label class="check"><input type="checkbox" prop:checked=move || overdue.get()
                on:change=move |e| { reset(); overdue.set(event_target_checked(&e)); }/>" Past SLA"</label>
            <a class="button ghost" href=export_href download="">"Export CSV"</a>
        </div>
        <table>
            <thead><tr>
                <th scope="col">"Risk"</th><th scope="col">"CVE"</th><th scope="col">"Package"</th>
                <th scope="col">"Installed → fixed"</th><th scope="col">"CVSS"</th><th scope="col">"EPSS"</th>
                <th scope="col">"Status"</th><th scope="col">"SLA due (UTC)"</th><th scope="col">"First seen (UTC)"</th>
                <th scope="col"><span class="sr-only">"Details"</span></th>
            </tr></thead>
            {move || findings.get().map(|res| match res {
                Err(e) => view! { <tbody><tr><td colspan="10" class="error">{e.message}</td></tr></tbody> }.into_any(),
                Ok(page) if page.items.is_empty() => view! {
                    <tbody><tr><td colspan="10" class="muted">"No findings match these filters."</td></tr></tbody>
                }.into_any(),
                Ok(page) => page.items.into_iter().map(|v| view! { <FindingRow v=v/> }).collect_view().into_any(),
            })}
        </table>
        <Pager total=Signal::derive(move || findings.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}

/// One finding with an expandable explanation: why it was flagged, the
/// advisory evidence and how the risk score was reached.
#[component]
fn FindingRow(v: HostVulnerability) -> impl IntoView {
    let open = RwSignal::new(false);
    let cve_href = format!("/cves/{}", api::enc(&v.cve_id));
    let fixed = match (&v.fixed_version, v.fix_requires_subscription) {
        (Some(f), true) => view! {
            <code>{f.clone()}</code>" "<span class="badge" title="The fix is only published in the vendor's subscription repositories (for example Ubuntu Pro)">"subscription"</span>
        }.into_any(),
        (Some(f), false) => view! { <code>{f.clone()}</code> }.into_any(),
        (None, _) => view! { <span class="muted">"no fix yet"</span> }.into_any(),
    };
    let cvss = view! {
        {v.cvss_score.map(|s| format!("{s:.1} "))}
        {severity_badge(v.severity.as_deref())}
    };
    let status = view! {
        {v.kev.then(|| view! { <span class="badge bad" title="CISA Known Exploited Vulnerabilities">"KEV"</span>" " })}
        <span class=format!("badge conf-{}", v.confidence) title=format!("Confidence: {}", v.confidence)>
            {state_label(&v.state)}</span>
        {v.resolved_at.clone().map(|r| view! {
            " "<span class="badge ok" title=format!("Resolved {}", short_time(&r))>
                {v.resolution.clone().unwrap_or_else(|| "resolved".into()).replace('_', " ")}</span>
        })}
    };
    let due = due_cell(&v);
    let first = short_time(&v.first_detected_at);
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
                <tr class="detail-row"><td colspan="10">{finding_details(details.get_value())}</td></tr>
            </Show>
        </tbody>
    }
}

fn finding_details(v: HostVulnerability) -> impl IntoView {
    let total: i32 = v.risk_factors.iter().map(|f| f.points).sum();
    view! {
        <div class="grid">
            <section>
                <h3>"Why this was flagged"</h3>
                <p class="desc">{v.description.clone().unwrap_or_else(|| "No description published yet.".into())}</p>
                <p>"Matched against "{v.distro.clone()}" "{v.distro_version.clone()}" security data. "
                    "Confidence: "<strong>{v.confidence.clone()}</strong>"."</p>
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
                                        <td>{f.factor.replace('_', " ")}</td>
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
                <p class="muted">"Last detected "{short_time(&v.last_detected_at)}" UTC."</p>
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
            <h2>"Affected hosts"</h2>
            {move || hosts.get().map(|res| match res {
                Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
                Ok(page) if page.items.is_empty() => view! {
                    <p class="muted">"No monitored host has an open finding for this CVE."</p>
                }.into_any(),
                Ok(page) => view! {
                    <table>
                        <thead><tr>
                            <th scope="col">"Host"</th><th scope="col">"Risk"</th><th scope="col">"Package"</th>
                            <th scope="col">"Installed → fixed"</th><th scope="col">"Status"</th>
                            <th scope="col">"Criticality"</th><th scope="col">"First seen (UTC)"</th>
                        </tr></thead>
                        <tbody>
                            {page.items.into_iter().map(|h| {
                                let href = format!("/hosts/{}?tab=vulnerabilities", h.agent_id);
                                let fixed = match (&h.fixed_version, h.fix_requires_subscription) {
                                    (Some(f), true) => format!("{f} (subscription)"),
                                    (Some(f), false) => f.clone(),
                                    (None, _) => "no fix yet".into(),
                                };
                                view! {
                                    <tr>
                                        <td><a href=href>{h.hostname.clone()}</a>
                                            <br/><span class="muted">{h.os_name.clone().unwrap_or_default()}</span></td>
                                        <td class="nowrap">{risk_badge(h.risk_level.as_deref(), h.risk_score)}</td>
                                        <td><code>{h.package.clone()}</code><span class="muted">" "{h.arch.clone()}</span></td>
                                        <td><code>{h.installed_version.clone()}</code>" → "<code>{fixed}</code></td>
                                        <td><span class=format!("badge conf-{}", h.confidence)>{state_label(&h.state)}</span></td>
                                        <td>{h.criticality.clone()}</td>
                                        <td class="nowrap">{short_time(&h.first_detected_at)}</td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                }.into_any(),
            })}
            <Pager total=Signal::derive(move || hosts.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
        </section>
    }
}
