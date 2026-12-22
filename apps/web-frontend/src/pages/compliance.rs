//! Patch compliance dashboard and report downloads.

use leptos::prelude::*;

use crate::api;
use crate::components::{EmptyState, Pager, error_box, loading_rows};
use crate::pages::short_time;
use crate::types::{ComplianceSummary, HistoryPoint, HostCompliance, HostGroup, Page};

const PAGE: i64 = 25;

/// Shared filter row: group and environment (scope every figure below).
#[derive(Clone, Copy)]
struct Scope {
    group: RwSignal<String>,
    environment: RwSignal<String>,
}

impl Scope {
    fn new() -> Self {
        Self {
            group: RwSignal::new(String::new()),
            environment: RwSignal::new(String::new()),
        }
    }

    /// `&group_id=..&environment=..` for the current selection (tracked).
    fn query(&self) -> String {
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
fn ScopeFilters(scope: Scope, #[prop(optional)] children: Option<Children>) -> impl IntoView {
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
    view! {
        <div class="toolbar">
            {children.map(|c| c())}
            <select aria-label="Group" prop:value=move || scope.group.get()
                on:change=move |e| scope.group.set(event_target_value(&e))>
                <option value="">"All groups"</option>
                {move || groups.get().unwrap_or_default().into_iter().map(|g| view! {
                    <option value=g.id.clone()>{g.name.clone()}</option>
                }).collect_view()}
            </select>
            <select aria-label="Environment" prop:value=move || scope.environment.get()
                on:change=move |e| scope.environment.set(event_target_value(&e))>
                <option value="">"All environments"</option>
                {move || environments.get().unwrap_or_default().into_iter().map(|e| view! {
                    <option value=e.clone()>{e.clone()}</option>
                }).collect_view()}
            </select>
        </div>
    }
}

fn pct(v: Option<f64>) -> String {
    v.map(|p| format!("{p:.1}%"))
        .unwrap_or_else(|| "n/a".into())
}

/// Headline compliance tiles; used on the overview too.
#[component]
pub fn ComplianceTiles(#[prop(into)] query: Signal<String>) -> impl IntoView {
    let summary = LocalResource::new(move || {
        let q = query.get();
        async move { api::get::<ComplianceSummary>(&format!("/compliance/summary?{q}")).await }
    });
    move || {
        summary.get().map(|r| match r {
            Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
            Ok(s) => {
                let unassessed = s.hosts - s.hosts_assessed;
                view! {
                    <div class="tiles">
                        <a class="tile hero" href="/compliance"
                            title="Assessed hosts with no open finding past its remediation target">
                            <span class="num">{pct(s.compliance_percent)}</span>
                            <span>{format!("Compliant ({} of {} assessed hosts)", s.hosts_compliant, s.hosts_assessed)}</span>
                        </a>
                        <a class={if unassessed > 0 { "tile warn-tile" } else { "tile" }}
                            title="Not counted in the percentage until assessed">
                            <span class="num">{unassessed}</span><span>"Hosts not assessed"</span></a>
                        <a class={if s.overdue > 0 { "tile risk-tile-critical" } else { "tile" }}
                            title="Open findings past their SLA target">
                            <span class="num">{s.overdue}</span>
                            <span>{format!("Past SLA ({} critical, {} high)", s.overdue_critical, s.overdue_high)}</span></a>
                        <a class="tile" title="High or critical business-criticality hosts with an open high or critical risk finding that has a fix">
                            <span class="num">{s.unpatched_critical_assets}</span><span>"Unpatched critical assets"</span></a>
                        <a class="tile" title="Findings resolved in the last 30 days, and how many by their target">
                            <span class="num">{s.remediated_30d}</span>
                            <span>{format!("Remediated in 30 days ({} within SLA)", s.remediated_within_sla_30d)}</span></a>
                        <a class="tile" title="Mean days from detection to resolution, last 90 days">
                            <span class="num">{s.mean_days_to_remediate_90d.map(|d| format!("{d:.1}")).unwrap_or_else(|| "n/a".into())}</span>
                            <span>"Mean days to remediate"</span></a>
                        <a class="tile" href="/patching" title="Verified host results over finished results, last 30 days">
                            <span class="num">{pct(s.patch_success_percent_30d)}</span>
                            <span>{format!("Patch success, 30 days ({} failed jobs)", s.patch_jobs_failed_30d)}</span></a>
                        <a class="tile" href="/hosts?reboot=1">
                            <span class="num">{s.reboot_pending}</span><span>"Reboot pending"</span></a>
                    </div>
                }
                .into_any()
            }
        })
    }
}

/// Compliance % per day: one series, so no legend; a crosshair tooltip and
/// a table view carry the exact values.
#[component]
fn TrendChart(points: Vec<HistoryPoint>) -> impl IntoView {
    const W: f64 = 800.0;
    const H: f64 = 200.0;
    const PAD_L: f64 = 40.0;
    const PAD_R: f64 = 12.0;
    const PAD_T: f64 = 10.0;
    const PAD_B: f64 = 24.0;
    let n = points.len();
    let x = move |i: usize| {
        if n <= 1 {
            PAD_L + (W - PAD_L - PAD_R) / 2.0
        } else {
            PAD_L + (W - PAD_L - PAD_R) * i as f64 / (n - 1) as f64
        }
    };
    let y = |p: f64| PAD_T + (H - PAD_T - PAD_B) * (1.0 - p / 100.0);
    // Days without a percentage (no assessed host) break the line.
    let mut path = String::new();
    let mut pen_down = false;
    for (i, p) in points.iter().enumerate() {
        match p.compliance_percent {
            Some(v) => {
                path.push_str(&format!(
                    "{}{:.1},{:.1} ",
                    if pen_down { "L" } else { "M" },
                    x(i),
                    y(v)
                ));
                pen_down = true;
            }
            None => pen_down = false,
        }
    }
    let last = points
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, p)| p.compliance_percent.map(|v| (i, v)));
    let hover = RwSignal::new(None::<usize>);
    let wrap = NodeRef::<leptos::html::Div>::new();
    let pts = StoredValue::new(points.clone());
    let on_move = move |ev: leptos::ev::PointerEvent| {
        let Some(el) = wrap.get() else { return };
        let rect = el.get_bounding_client_rect();
        if rect.width() <= 0.0 || n == 0 {
            return;
        }
        let vx = (f64::from(ev.client_x()) - rect.left()) / rect.width() * W;
        let i = if n == 1 {
            0
        } else {
            (((vx - PAD_L) / (W - PAD_L - PAD_R)) * (n - 1) as f64)
                .round()
                .clamp(0.0, (n - 1) as f64) as usize
        };
        hover.set(Some(i));
    };
    let first_day = points.first().map(|p| p.day.clone()).unwrap_or_default();
    let last_day = points.last().map(|p| p.day.clone()).unwrap_or_default();

    view! {
        <div class="chart" node_ref=wrap on:pointermove=on_move on:pointerleave=move |_| hover.set(None)
            role="img" aria-label="Compliance percentage per day">
            <svg viewBox=format!("0 0 {W} {H}") preserveAspectRatio="none" class="chart-svg">
                {[0.0, 50.0, 100.0].into_iter().map(|v| view! {
                    <line class="grid" x1=PAD_L x2=W - PAD_R y1=y(v) y2=y(v) vector-effect="non-scaling-stroke"/>
                }).collect_view()}
                <path class="series" d=path fill="none" vector-effect="non-scaling-stroke"/>
                {move || hover.get().map(|i| view! {
                    <line class="crosshair" x1=x(i) x2=x(i) y1=PAD_T y2=H - PAD_B vector-effect="non-scaling-stroke"/>
                })}
            </svg>
            // Axis labels in HTML so they do not stretch with the plot.
            <span class="axis-label" style:top=format!("{}%", y(100.0) / H * 100.0)>"100%"</span>
            <span class="axis-label" style:top=format!("{}%", y(50.0) / H * 100.0)>"50%"</span>
            <span class="axis-label" style:top=format!("{}%", y(0.0) / H * 100.0)>"0%"</span>
            <span class="axis-day left">{first_day}</span>
            <span class="axis-day right">{last_day}</span>
            {last.map(|(i, v)| view! {
                <span class="end-dot" style:left=format!("{}%", x(i) / W * 100.0) style:top=format!("{}%", y(v) / H * 100.0)></span>
            })}
            {move || hover.get().and_then(|i| pts.with_value(|p| p.get(i).cloned())).map(|p| {
                let left = (x(hover.get().unwrap_or(0)) / W * 100.0).clamp(10.0, 80.0);
                view! {
                    <div class="tooltip" style:left=format!("{left}%")>
                        <strong>{pct(p.compliance_percent)}</strong>" compliant"
                        <div class="muted">{p.day.clone()}</div>
                        <div class="muted">{format!("{} of {} assessed hosts", p.hosts_compliant, p.hosts_assessed)}</div>
                        <div class="muted">{format!("{} findings past SLA", p.overdue_findings)}</div>
                    </div>
                }
            })}
        </div>
    }
}

#[component]
pub fn CompliancePage() -> impl IntoView {
    let scope = Scope::new();
    let days = RwSignal::new("90".to_owned());
    let offset = RwSignal::new(0i64);
    let query = Signal::derive(move || scope.query());
    let history = LocalResource::new(move || {
        let (q, d) = (scope.query(), days.get());
        async move {
            api::get::<Vec<HistoryPoint>>(&format!("/compliance/history?days={}{q}", api::enc(&d)))
                .await
        }
    });
    let hosts = LocalResource::new(move || {
        let (q, off) = (scope.query(), offset.get());
        async move {
            api::get::<Page<HostCompliance>>(&format!(
                "/compliance/hosts?limit={PAGE}&offset={off}{q}"
            ))
            .await
        }
    });
    let summary = LocalResource::new(move || {
        let q = scope.query();
        async move { api::get::<ComplianceSummary>(&format!("/compliance/summary?{q}")).await }
    });
    Effect::new(move || {
        scope.group.track();
        scope.environment.track();
        offset.set(0);
    });

    view! {
        <div class="page-head">
            <h1>"Patch compliance"</h1>
            <a class="button ghost" href="/reports">"Reports"</a>
        </div>
        <p class="muted desc">"A host is compliant when it has been assessed and no open finding is past its remediation target. Hosts not yet assessed are shown separately and never counted as compliant."</p>
        <ScopeFilters scope=scope/>
        <ComplianceTiles query=query/>

        <section class="card">
            <div class="page-head">
                <h2>"Compliance trend"</h2>
                <select aria-label="Period" prop:value=move || days.get()
                    on:change=move |e| days.set(event_target_value(&e))>
                    <option value="30">"Last 30 days"</option>
                    <option value="90">"Last 90 days"</option>
                    <option value="180">"Last 180 days"</option>
                    <option value="365">"Last 365 days"</option>
                </select>
            </div>
            {move || history.get().map(|r| match r {
                Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
                Ok(p) if p.is_empty() => view! {
                    <p class="muted">"No history yet. The worker records one snapshot per day (refreshed hourly)."</p>
                }.into_any(),
                Ok(p) => {
                    let rows = p.clone();
                    view! {
                        <TrendChart points=p/>
                        <details class="table-view">
                            <summary>"Show as table"</summary>
                            <div class="table-scroll"><table>
                                <thead><tr><th scope="col">"Day (UTC)"</th><th scope="col">"Compliant"</th>
                                    <th scope="col">"Compliant / assessed"</th><th scope="col">"Hosts"</th>
                                    <th scope="col">"Past SLA"</th><th scope="col">"Open findings"</th><th scope="col">"KEV"</th></tr></thead>
                                <tbody>
                                    {rows.into_iter().rev().map(|d| view! {
                                        <tr><td>{d.day.clone()}</td><td>{pct(d.compliance_percent)}</td>
                                            <td>{format!("{} / {}", d.hosts_compliant, d.hosts_assessed)}</td>
                                            <td>{d.hosts}</td><td>{d.overdue_findings}</td>
                                            <td>{d.open_findings}</td><td>{d.kev_findings}</td></tr>
                                    }).collect_view()}
                                </tbody>
                            </table></div>
                        </details>
                    }.into_any()
                }
            })}
        </section>

        <section class="card">
            <h2>"Open findings by age"</h2>
            {move || summary.get().and_then(|r| r.ok()).map(|s| view! {
                <div class="tiles">
                    <div class="tile"><span class="num">{s.age_0_7}</span><span>"0-7 days"</span></div>
                    <div class="tile"><span class="num">{s.age_8_30}</span><span>"8-30 days"</span></div>
                    <div class="tile"><span class="num">{s.age_31_90}</span><span>"31-90 days"</span></div>
                    <div class={if s.age_over_90 > 0 { "tile risk-tile-high" } else { "tile" }}><span class="num">{s.age_over_90}</span><span>"Over 90 days"</span></div>
                    <div class="tile"><span class="num">{s.kev_open}</span><span>"CISA KEV findings"</span></div>
                </div>
            })}
        </section>

        <h2>"Hosts, least compliant first"</h2>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Environment"</th><th scope="col">"Criticality"</th>
                <th scope="col">"Compliant"</th><th scope="col">"Past SLA"</th><th scope="col">"Oldest missed target (UTC)"</th>
                <th scope="col">"Critical / high risk"</th><th scope="col">"Open findings"</th><th scope="col">"Reboot"</th></tr></thead>
            <tbody>
                {move || hosts.get().map_or_else(|| loading_rows(9), |r| match r {
                    Err(e) => view! { <tr><td colspan="9">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(p) if p.items.is_empty() => view! { <tr><td colspan="9"><EmptyState icon="search" title="No hosts in this scope."/></td></tr> }.into_any(),
                    Ok(p) => p.items.into_iter().map(|h| view! {
                        <tr>
                            <td><a href=format!("/hosts/{}", h.id)>{h.hostname.clone()}</a></td>
                            <td>{h.environment.clone().unwrap_or_else(|| "—".into())}</td>
                            <td>{h.criticality.clone()}</td>
                            <td>{match h.compliant {
                                Some(true) => view! { <span class="badge ok">"compliant"</span> }.into_any(),
                                Some(false) => view! { <span class="badge bad">"not compliant"</span> }.into_any(),
                                None => view! { <span class="badge warn">"not assessed"</span> }.into_any(),
                            }}</td>
                            <td>{h.overdue}</td>
                            <td>{h.oldest_overdue_since.as_deref().map(short_time).unwrap_or_else(|| "—".into())}</td>
                            <td>{format!("{} / {}", h.risk_critical, h.risk_high)}</td>
                            <td>{h.open_findings}</td>
                            <td>{if h.reboot_required { view! { <span class="badge warn">"required"</span> }.into_any() } else { "—".into_any() }}</td>
                        </tr>
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div>
        <Pager total=Signal::derive(move || hosts.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/></div>
    }
}

#[component]
pub fn ReportsPage() -> impl IntoView {
    let scope = Scope::new();
    let kind = RwSignal::new("vulnerabilities".to_owned());
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());
    let severity = RwSignal::new(String::new());
    let cve = RwSignal::new(String::new());
    let status = RwSignal::new(String::new());
    Effect::new(move || {
        kind.track();
        status.set(String::new());
    });
    let href = move |format: &'static str| {
        let mut q = format!("format={format}");
        for (k, v) in [
            ("from", from.get()),
            ("to", to.get()),
            ("severity", severity.get()),
            ("cve_id", cve.get().trim().to_owned()),
            ("status", status.get()),
        ] {
            if !v.is_empty() {
                q.push_str(&format!("&{k}={}", api::enc(&v)));
            }
        }
        q.push_str(&scope.query());
        format!("/api/v1/reports/{}?{q}", kind.get())
    };
    let describe = move || match kind.get().as_str() {
        "vulnerabilities" => {
            "Findings per host and CVE with severity, CVSS, EPSS, KEV, versions, risk, SLA target and resolution. Dates filter on first detection."
        }
        "compliance" => {
            "Compliance figures and, per host, SLA status, overdue findings, risk counts and reboot state."
        }
        _ => {
            "Patch job results per host: status, changes, approver, timing, verification and errors. Dates filter on when the host finished."
        }
    };

    view! {
        <div class="page-head">
            <h1>"Reports"</h1>
            <a class="button ghost" href="/compliance">"Compliance dashboard"</a>
        </div>
        <p class="muted desc">"Download a report as CSV (all rows, for spreadsheets and scripts) or PDF (A4, up to 2,000 rows, for sharing). Each export is recorded in the audit log."</p>
        <section class="card">
            <div class="form-row">
                <label>"Report"
                    <select prop:value=move || kind.get() on:change=move |e| kind.set(event_target_value(&e))>
                        <option value="vulnerabilities">"Vulnerabilities"</option>
                        <option value="compliance">"Patch compliance"</option>
                        <option value="patches">"Patch history"</option>
                    </select>
                </label>
                <label>"From (UTC)" <input type="date" prop:value=move || from.get()
                    on:input=move |e| from.set(event_target_value(&e))/></label>
                <label>"To (UTC)" <input type="date" prop:value=move || to.get()
                    on:input=move |e| to.set(event_target_value(&e))/></label>
                <label>"CVE severity"
                    <select prop:value=move || severity.get() on:change=move |e| severity.set(event_target_value(&e))>
                        <option value="">"Any"</option>
                        <option value="critical">"Critical"</option>
                        <option value="high">"High"</option>
                        <option value="medium">"Medium"</option>
                        <option value="low">"Low"</option>
                    </select>
                </label>
                <Show when=move || kind.get() != "compliance">
                    <label>"CVE" <input placeholder="CVE-2024-3094" maxlength="25" prop:value=move || cve.get()
                        on:input=move |e| cve.set(event_target_value(&e))/></label>
                </Show>
                <Show when=move || kind.get() == "vulnerabilities">
                    <label>"Status"
                        <select prop:value=move || status.get() on:change=move |e| status.set(event_target_value(&e))>
                            <option value="">"Open"</option>
                            <option value="resolved">"Resolved"</option>
                            <option value="all">"All"</option>
                        </select>
                    </label>
                </Show>
                <Show when=move || kind.get() == "patches">
                    <label>"Host result"
                        <select prop:value=move || status.get() on:change=move |e| status.set(event_target_value(&e))>
                            <option value="">"Any"</option>
                            <option value="verified">"Verified"</option>
                            <option value="failed">"Failed"</option>
                            <option value="verification_failed">"Verification failed"</option>
                            <option value="timed_out">"Timed out"</option>
                            <option value="cancelled">"Cancelled"</option>
                        </select>
                    </label>
                </Show>
            </div>
            <ScopeFilters scope=scope/>
            <p class="muted">{describe}</p>
            <div class="form-row">
                <a class="button primary" href=move || href("csv") download="">"Download CSV"</a>
                <a class="button" href=move || href("pdf") download="">"Download PDF"</a>
            </div>
        </section>
    }
}
