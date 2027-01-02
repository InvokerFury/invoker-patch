//! CVE intelligence: source freshness, the CVE catalogue and CVE detail.
//!
//! Everything shown here comes from external feeds. Leptos escapes all text;
//! links are only rendered for http(s) URLs.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_params_map, use_query_map};

use crate::api;
use crate::app::use_session;
use crate::components::{
    DataTable, EmptyState, FilterCheck, FilterDropdown, Icon, PageHeader, Pager, SearchInput,
    SortTh, StatCard, ago, badge, capital, error_box, humanize, kev_badge, loading_block, options,
    relative, severity_badge, stat_skeletons, table_rows, thousands, use_shell, use_toasts,
};
use crate::live::{self, use_live};
use crate::time::{heading, short_date, short_time};
use crate::types::{
    CveDetail, CveRow, IntelSummary, Page, RecentChange, SourceStatus, SourcesResponse,
};

const PAGE: i64 = 50;

fn opt_time(s: &Option<String>) -> String {
    s.as_deref().map(short_time).unwrap_or_else(|| "—".into())
}

/// Only http(s) links are rendered as links; anything else is shown as text.
fn safe_href(url: &str) -> Option<String> {
    (url.starts_with("https://") || url.starts_with("http://")).then(|| url.to_owned())
}

fn epss_text(score: Option<f32>, pct: Option<f32>) -> String {
    match (score, pct) {
        (Some(s), Some(p)) => format!("{:.1}% (p{:.0})", s * 100.0, p * 100.0),
        (Some(s), None) => format!("{:.1}%", s * 100.0),
        _ => "—".into(),
    }
}

fn run_time(ms: Option<i64>) -> String {
    match ms {
        Some(ms) if ms >= 60_000 => format!("{:.1} min", ms as f64 / 60_000.0),
        Some(ms) => format!("{:.1} s", ms as f64 / 1000.0),
        None => "—".into(),
    }
}

fn status_badge(s: &SourceStatus) -> AnyView {
    if !s.enabled {
        return badge("badge", "Disabled");
    }
    match (s.status.as_str(), s.stale) {
        ("running", _) => badge("badge info", "Syncing"),
        ("failed", _) => badge("badge bad", "Failed"),
        ("never", _) => badge("badge warn", "Never synced"),
        (_, true) => badge("badge warn", "Stale"),
        _ => badge("badge ok", "Current"),
    }
}

type Sources = LocalResource<Result<SourcesResponse, api::ApiError>>;

/// Freshness banner: intelligence is never presented as current when a
/// source is stale, failing or has never synchronised.
#[component]
pub fn FreshnessBanner(sources: Sources) -> impl IntoView {
    move || {
        sources.get().and_then(|r| r.ok()).and_then(|r| {
            (!r.current).then(|| {
                let names: Vec<String> = r
                    .sources
                    .iter()
                    .filter(|s| s.enabled && (s.stale || s.status == "failed"))
                    .map(|s| s.display_name.clone())
                    .collect();
                view! {
                    <div class="notice warn" role="status">
                        <strong>"Vulnerability intelligence is not current. "</strong>
                        {if names.is_empty() {
                            "Some sources have not completed a synchronisation yet.".to_owned()
                        } else {
                            format!("Out of date or failing: {}.", names.join(", "))
                        }}
                    </div>
                }
            })
        })
    }
}

fn source_card(s: SourceStatus, sync: Option<Callback<String>>) -> AnyView {
    let provider = s.provider.clone();
    let every = match s.interval_secs {
        n if n >= 86_400 => format!("{} days", n / 86_400).replace("1 days", "day"),
        n if n >= 3600 => format!("{} hours", n / 3600).replace("1 hours", "hour"),
        n => format!("{} minutes", n / 60),
    };
    view! {
        <section class="card int-card">
            <div class="card-head"><h2>{s.display_name.clone()}</h2>{status_badge(&s)}</div>
            <dl>
                <dt>"Last success"</dt><dd>{ago(s.last_success_at.as_deref())}</dd>
                <dt>"Last attempt"</dt><dd>{ago(s.last_attempt_at.as_deref())}</dd>
                <dt>"Records"</dt><dd>{s.last_records.map_or_else(|| "—".into(), thousands)}</dd>
                <dt>"Took"</dt><dd>{run_time(s.last_duration_ms)}</dd>
                <dt>"Data version"</dt><dd class="clip" title=s.data_version.clone().unwrap_or_default()>{s.data_version.clone().unwrap_or_else(|| "—".into())}</dd>
            </dl>
            {s.last_error.clone().map(|e| view! {
                <p class="error small" title=e.clone()>{format!("{} failed attempt(s): {e}", s.consecutive_failures)}</p>
            })}
            <div class="card-foot">
                <span class="muted small">{if s.enabled { format!("Every {every}; next {}", relative(&s.next_run_at)) } else { "Turned off in the configuration".into() }}</span>
                {sync.filter(|_| s.enabled).map(|cb| view! {
                    <button type="button" class="ghost small" on:click=move |_| cb.run(provider.clone())>"Sync now"</button>
                })}
            </div>
        </section>
    }
    .into_any()
}

#[component]
fn SourceCards(sources: Sources, on_change: Callback<()>) -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let sync = Callback::new(move |provider: String| {
        spawn_local(async move {
            match api::post::<(), _>(
                &format!("/intel/sources/{}/sync", api::enc(&provider)),
                &serde_json::json!({}),
            )
            .await
            {
                Ok(()) => {
                    toasts.ok("Sync requested. The worker starts it at its next step.");
                    on_change.run(());
                }
                Err(e) => toasts.error(e.message),
            }
        });
    });
    move || {
        match sources.get() {
        None => loading_block(),
        Some(Err(e)) => error_box(&e),
        Some(Ok(r)) if r.sources.is_empty() => view! {
            <section class="card"><EmptyState icon="globe" title="No sources registered"
                text="Start invoker-worker to begin synchronising vulnerability data."/></section>
        }
        .into_any(),
        Some(Ok(r)) => view! {
            <div class="link-cards">
                {r.sources.into_iter().map(|s| source_card(s, session.can_shared("cves.sync").then_some(sync))).collect_view()}
            </div>
        }
        .into_any(),
    }
    }
}

/// What a recorded field change means, in words.
fn change_text(field: &str) -> String {
    match field {
        "kev" => "Known exploited status".into(),
        "cvss_score" => "CVSS score".into(),
        "epss" | "epss_score" => "EPSS score".into(),
        other => humanize(other),
    }
}

#[component]
fn RecentChanges() -> impl IntoView {
    let list = LocalResource::new(|| async {
        api::get::<Page<RecentChange>>("/cves/changes?limit=8").await
    });
    view! {
        <DataTable label="Recent CVE changes">
            <thead><tr><th scope="col">"CVE"</th><th scope="col">"What changed"</th><th scope="col">"From"</th>
                <th scope="col">"To"</th><th scope="col" class="hide-sm">"Source"</th><th scope="col">"When"</th></tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 6,
                    "No changes recorded yet. Changes to scores, severity and exploited status appear here after the first sync.", |c| view! {
                    <tr>
                        <td class="nowrap"><a href=format!("/cves/{}", c.cve_id)>{c.cve_id.clone()}</a></td>
                        <td>{change_text(&c.change.field)}</td>
                        <td class="muted">{c.change.old_value.clone().unwrap_or_else(|| "—".into())}</td>
                        <td>{c.change.new_value.clone().unwrap_or_else(|| "—".into())}</td>
                        <td class="hide-sm">{c.change.source.clone()}</td>
                        <td>{ago(Some(&c.change.changed_at))}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

fn summary_view(s: &IntelSummary) -> AnyView {
    let n = |v: i64| Some(thousands(v));
    view! {
        <div class="tiles">
            <StatCard icon="globe" label="CVEs tracked" value=n(s.total) tone="accent" href="/intel"/>
            <StatCard icon="clock" label="New CVEs" value=n(s.published_recent) tone="info" hint="published in 7 days" href="/intel?sort=published"/>
            <StatCard icon="shield-alert" label="Critical CVEs" value=n(s.critical) tone="bad" href="/intel?severity=critical"/>
            <StatCard icon="flame" label="Known exploited" value=n(s.kev) tone="bad" hint=format!("{} added in 30 days", thousands(s.kev_recent)) href="/intel?kev=1&sort=kev_added"/>
            <StatCard icon="activity" label="High EPSS" value=n(s.epss_high) tone="high" hint="10% or more" href="/intel?epss=0.1"/>
        </div>
    }
    .into_any()
}

#[component]
pub fn IntelPage() -> impl IntoView {
    let query = use_query_map();
    let search = RwSignal::new(String::new());
    let kev = RwSignal::new(false);
    let severity = RwSignal::new(String::new());
    let min_epss = RwSignal::new(String::new());
    let sort = RwSignal::new("epss".to_owned());
    let offset = RwSignal::new(0i64);
    let refresh = RwSignal::new(0u32);
    Effect::new(move || {
        query.with(|q| {
            kev.set(q.get("kev").is_some_and(|v| v == "1"));
            severity.set(q.get("severity").unwrap_or_default());
            min_epss.set(q.get("epss").unwrap_or_default());
            sort.set(q.get("sort").unwrap_or_else(|| "epss".into()));
            offset.set(0);
        });
    });
    use_live().on(&[live::INTEL], 5, move || refresh.update(|n| *n += 1));
    let summary = LocalResource::new(move || {
        refresh.track();
        async { api::get::<IntelSummary>("/cves/summary").await }
    });
    let sources = LocalResource::new(move || {
        refresh.track();
        async { api::get::<SourcesResponse>("/intel/sources").await }
    });
    let cves = LocalResource::new(move || {
        let mut url = format!(
            "/cves?limit={PAGE}&offset={}&sort={}",
            offset.get(),
            api::enc(&sort.get())
        );
        for (k, v) in [
            ("search", search.get()),
            ("severity", severity.get()),
            ("min_epss", min_epss.get()),
        ] {
            if !v.is_empty() {
                url.push_str(&format!("&{k}={}", api::enc(&v)));
            }
        }
        if kev.get() {
            url.push_str("&kev=true");
        }
        async move { api::get::<Page<CveRow>>(&url).await }
    });
    let total = Signal::derive(move || cves.get().and_then(Result::ok).map_or(0, |p| p.total));

    view! {
        <PageHeader title="CVE Intelligence" subtitle="Vulnerability data collected centrally from public and vendor sources.">
            <button type="button" class="ghost" on:click=move |_| refresh.update(|n| *n += 1)><Icon name="refresh" class="icon sm"/>"Refresh status"</button>
        </PageHeader>
        <FreshnessBanner sources=sources/>
        {move || match summary.get() {
            None => stat_skeletons(5),
            Some(Err(e)) => error_box(&e),
            Some(Ok(s)) => summary_view(&s),
        }}
        <h2 class="section-title">"Sources"</h2>
        <SourceCards sources=sources on_change=Callback::new(move |()| refresh.update(|n| *n += 1))/>
        <h2 class="section-title">"Recent changes"</h2>
        <RecentChanges/>
        <h2 class="section-title">"CVE catalogue"</h2>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="CVE ID or description"/>
            <FilterDropdown label="Severity" value=severity offset=offset options=options(&[
                ("", "Any severity"), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")])/>
            <FilterDropdown label="Minimum EPSS" value=min_epss offset=offset options=options(&[
                ("", "Any EPSS"), ("0.01", "EPSS 1% or more"), ("0.1", "EPSS 10% or more"), ("0.5", "EPSS 50% or more")])/>
            <FilterCheck label="Known exploited" value=kev offset=offset/>
        </div>
        <DataTable label="CVE catalogue" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <SortTh sort=sort offset=offset key="id" label="CVE"/>
                <th scope="col">"Severity"</th>
                <SortTh sort=sort offset=offset key="cvss" label="CVSS" class="num"/>
                <SortTh sort=sort offset=offset key="epss" label="EPSS" class="num"/>
                <SortTh sort=sort offset=offset key="kev_added" label="Exploited"/>
                <SortTh sort=sort offset=offset key="published" label="Published"/>
                <th scope="col" class="hide-sm">"Description"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(cves.get().map(|r| r.map(|p| p.items)), 7, "No CVEs match these filters.", |c| {
                    let desc: String = c.description.clone().unwrap_or_default().chars().take(160).collect();
                    view! {
                        <tr>
                            <td class="nowrap"><a href=format!("/cves/{}", c.id)>{c.id.clone()}</a></td>
                            <td>{severity_badge(c.severity.as_deref())}</td>
                            <td class="num">{c.cvss_score.map_or_else(|| "—".into(), |s| format!("{s:.1}"))}</td>
                            <td class="num nowrap">{epss_text(c.epss_score, c.epss_percentile)}</td>
                            <td class="nowrap">{if c.kev {
                                view! {
                                    {kev_badge()}
                                    {(c.kev_ransomware == Some(true)).then(|| view! { " "<span class="badge bad" title="Known ransomware campaign use">"Ransomware"</span> })}
                                }.into_any()
                            } else { view! { <span class="muted">"—"</span> }.into_any() }}</td>
                            <td class="nowrap">{c.published_at.as_deref().map_or_else(|| "—".into(), short_date)}</td>
                            <td class="desc small hide-sm">{desc}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
    }
}

#[component]
pub fn CveDetailPage() -> impl IntoView {
    let params = use_params_map();
    let id = move || params.with(|p| p.get("id").unwrap_or_default());
    let detail = LocalResource::new(move || {
        let id = id();
        async move { api::get::<CveDetail>(&format!("/cves/{}", api::enc(&id))).await }
    });
    let shell = use_shell();
    Effect::new(move || shell.crumb.set(Some(id())));
    let sources =
        LocalResource::new(|| async { api::get::<SourcesResponse>("/intel/sources").await });

    view! {
        <p class="back"><a href="/intel"><Icon name="arrow-left" class="icon sm"/>"CVE Intelligence"</a></p>
        <FreshnessBanner sources=sources/>
        {move || match detail.get() {
            None => loading_block(),
            Some(Err(e)) => view! { <h1>{id()}</h1>{error_box(&e)} }.into_any(),
            Some(Ok(c)) => cve_view(c).into_any(),
        }}
    }
}

fn cve_view(c: CveDetail) -> impl IntoView {
    let can_vulns = crate::app::use_session().can("vulnerabilities.read");
    let can_triage = crate::app::use_session().can("vulnerabilities.triage");
    let can_plan = crate::app::use_session().can("patches.plan");
    let cve_id = c.id.clone();
    let refs = c.references.clone();
    let advisories = c.advisories.clone();
    let history = c.history.clone();
    let cpe_count = c.cpes.len();
    let fixed: Vec<String> = {
        let mut v: Vec<String> = advisories
            .iter()
            .filter(|a| a.withdrawn_at.is_none())
            .flat_map(|a| a.packages.iter())
            .filter(|p| p.fixed_version.is_some())
            .map(|p| format!("{} {}", capital(&p.distro), p.distro_version))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    view! {
        <h1 class="host-title">{c.id.clone()}{severity_badge(c.severity.as_deref())}{c.kev.then(kev_badge)}</h1>
        <p class="desc lead">{c.description.clone().unwrap_or_else(|| "No description published yet.".into())}</p>
        <div class="tiles">
            <StatCard icon="chart" label="CVSS" value=c.cvss_score.map(|s| format!("{s:.1}")) tone="accent"
                hint=c.cvss_version.clone().map_or_else(|| "not scored yet".into(), |v| format!("version {v}"))/>
            <StatCard icon="activity" label="EPSS" value=c.epss_score.map(|s| format!("{:.1}%", s * 100.0)) tone="info"
                hint="chance of exploitation in 30 days"/>
            <StatCard icon="flame" label="Known exploited" value=Some(if c.kev { "Yes" } else { "No" }.to_owned())
                tone={if c.kev { "bad" } else { "" }} hint=c.kev_date_added.clone().map_or_else(|| "CISA KEV catalog".into(), |d| format!("added {d}"))/>
            <StatCard icon="check-circle" label="Releases with a fix" value=Some(fixed.len().to_string())
                tone={if fixed.is_empty() { "warn" } else { "ok" }} hint="from distribution advisories" title=fixed.join(", ")/>
        </div>
        <section class="card">
            <div class="card-head"><h2><Icon name="wrench"/>"Recommended remediation"</h2></div>
            <p>{if fixed.is_empty() {
                "No distribution advisory lists a fixed package yet. Follow the vendor references below and reassess after the next sync.".to_owned()
            } else {
                format!("Update to the fixed package your distribution published. Fixes exist for: {}.", fixed.join(", "))
            }}</p>
            {c.kev_required_action.clone().map(|a| view! { <p class="muted">"CISA required action: "{a}</p> })}
            {(can_plan && !fixed.is_empty()).then(|| view! {
                <a class="button primary" href=format!("/patching?new=cves&items={}", c.id)>"Plan a patch job for this CVE"</a>
            })}
            {can_triage.then(|| view! { " "<a class="button" href=format!("/exceptions?new={}", c.id)>"Accept this CVE"</a> })}
        </section>
        <div class="grid">
            <section class="card">
                <div class="card-head"><h2>"Published scores"</h2></div>
                <dl>
                    <dt>"CVSS"</dt>
                    <dd>{match c.cvss_score {
                        Some(s) => format!("{s:.1} (CVSS {})", c.cvss_version.clone().unwrap_or_default()),
                        None => "not scored yet".into(),
                    }}</dd>
                    <dt>"Vector"</dt><dd><code>{c.cvss_vector.clone().unwrap_or_else(|| "—".into())}</code></dd>
                    <dt>"Scored by"</dt><dd>{c.cvss_source.clone().unwrap_or_else(|| "—".into())}</dd>
                    <dt>"EPSS"</dt>
                    <dd>{epss_text(c.epss_score, c.epss_percentile)}
                        {c.epss_date.clone().map(|d| view! { <span class="muted">" as of "{d}</span> })}</dd>
                    <dt>"Weaknesses"</dt><dd>{if c.cwes.is_empty() { "—".into() } else { c.cwes.join(", ") }}</dd>
                    <dt>"NVD status"</dt><dd>{c.nvd_status.clone().unwrap_or_else(|| "not in NVD yet".into())}</dd>
                    <dt>{heading("Published")}</dt><dd>{opt_time(&c.published_at)}</dd>
                    <dt>{heading("Modified")}</dt><dd>{opt_time(&c.modified_at)}</dd>
                    <dt>"Sources"</dt><dd>{c.sources.join(", ")}</dd>
                </dl>
            </section>
            <section class="card">
                <div class="card-head"><h2>"CISA Known Exploited Vulnerabilities"</h2></div>
                {if c.kev {
                    view! {
                        <dl>
                            <dt>"Name"</dt><dd>{c.kev_name.clone().unwrap_or_default()}</dd>
                            <dt>"Product"</dt><dd>{format!("{} {}", c.kev_vendor.clone().unwrap_or_default(), c.kev_product.clone().unwrap_or_default())}</dd>
                            <dt>"Added"</dt><dd>{c.kev_date_added.clone().unwrap_or_default()}</dd>
                            <dt>"Due date"</dt><dd>{c.kev_due_date.clone().unwrap_or_else(|| "—".into())}</dd>
                            <dt>"Ransomware use"</dt><dd>{match c.kev_ransomware { Some(true) => "Known", Some(false) => "Not known", None => "—" }}</dd>
                            <dt>"Required action"</dt><dd>{c.kev_required_action.clone().unwrap_or_default()}</dd>
                        </dl>
                    }.into_any()
                } else {
                    view! { <p class="muted">"Not in the KEV catalog."</p> }.into_any()
                }}
            </section>
        </div>
        {can_vulns.then(|| view! { <crate::pages::vulns::AffectedHosts cve=cve_id/> })}
        <section class="card">
            <h2>"Distribution advisories and fixes"</h2>
            {if advisories.is_empty() {
                view! { <p class="muted">"No Debian, Ubuntu, Red Hat, Rocky Linux or AlmaLinux advisory references this CVE."</p> }.into_any()
            } else {
                view! {
                    <div class="table-scroll"><table>
                        <thead><tr>
                            <th scope="col">"Advisory"</th><th scope="col">"Rating"</th><th scope="col">"Release"</th>
                            <th scope="col">"Package"</th><th scope="col">"Fixed version"</th>
                        </tr></thead>
                        <tbody>
                            {advisories.into_iter().flat_map(|a| {
                                let withdrawn = a.withdrawn_at.is_some();
                                let link = a.url.as_deref().and_then(safe_href);
                                let title = a.summary.clone().unwrap_or_default();
                                let head = move || {
                                    let id = a.id.clone();
                                    view! {
                                        {match link.clone() {
                                            Some(h) => view! { <a href=h target="_blank" rel="noopener noreferrer nofollow" title=title.clone()>{id}</a> }.into_any(),
                                            None => view! { <span title=title.clone()>{id}</span> }.into_any(),
                                        }}
                                        {withdrawn.then(|| view! { " " <span class="badge">"Withdrawn"</span> })}
                                    }
                                };
                                let sev = a.severity.clone();
                                if a.packages.is_empty() {
                                    vec![view! { <tr><td>{head()}</td><td>{severity_badge(sev.as_deref())}</td><td colspan="3">"—"</td></tr> }.into_any()]
                                } else {
                                    a.packages.iter().map(|p| view! {
                                        <tr>
                                            <td>{head()}</td>
                                            <td>{sev.clone().map(|s| severity_badge(Some(&s)))}</td>
                                            <td>{format!("{} {}", p.distro, p.distro_version)}</td>
                                            <td><code>{p.package.clone()}</code></td>
                                            <td>{match p.fixed_version.clone() {
                                                Some(v) => view! { <code>{v}</code> }.into_any(),
                                                None => view! { <span class="badge warn">"No fix yet"</span> }.into_any(),
                                            }}</td>
                                        </tr>
                                    }.into_any()).collect::<Vec<_>>()
                                }
                            }).collect_view()}
                        </tbody>
                    </table></div>
                }.into_any()
            }}
            {(cpe_count > 0).then(|| view! { <p class="muted">{cpe_count}" vulnerable CPE configurations listed by NVD."</p> })}
        </section>
        <section class="card">
            <h2>"References"</h2>
            {if refs.is_empty() {
                view! { <p class="muted">"None published."</p> }.into_any()
            } else {
                view! {
                    <ul class="refs">
                        {refs.into_iter().map(|r| {
                            let tags = r.tags.join(", ");
                            view! {
                                <li>
                                    {match safe_href(&r.url) {
                                        Some(h) => view! { <a href=h target="_blank" rel="noopener noreferrer nofollow">{r.url.clone()}</a> }.into_any(),
                                        None => view! { <span>{r.url.clone()}</span> }.into_any(),
                                    }}
                                    {(!tags.is_empty()).then(|| view! { " " <span class="muted">"("{tags}")"</span> })}
                                </li>
                            }
                        }).collect_view()}
                    </ul>
                }.into_any()
            }}
        </section>
        <section class="card">
            <h2>"Change history"</h2>
            {if history.is_empty() {
                view! { <p class="muted">"No material changes recorded."</p> }.into_any()
            } else {
                view! {
                    <div class="table-scroll"><table>
                        <thead><tr><th scope="col">{heading("When")}</th><th scope="col">"Source"</th><th scope="col">"Change"</th><th scope="col">"From"</th><th scope="col">"To"</th></tr></thead>
                        <tbody>
                            {history.into_iter().map(|h| view! {
                                <tr>
                                    <td>{short_time(&h.changed_at)}</td>
                                    <td>{h.source}</td>
                                    <td>{change_text(&h.field)}</td>
                                    <td>{h.old_value.unwrap_or_else(|| "—".into())}</td>
                                    <td>{h.new_value.unwrap_or_else(|| "—".into())}</td>
                                </tr>
                            }).collect_view()}
                        </tbody>
                    </table></div>
                }.into_any()
            }}
        </section>
    }
}
