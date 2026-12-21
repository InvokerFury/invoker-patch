//! CVE intelligence: source freshness, the CVE catalogue and CVE detail.
//!
//! Everything shown here comes from external feeds. Leptos escapes all text;
//! links are only rendered for http(s) URLs.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_params_map;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::pages::short_time;
use crate::pages::users::Pager;
use crate::types::{CveDetail, CveRow, IntelSummary, Page, SourceStatus, SourcesResponse};

const PAGE: i64 = 50;

fn opt_time(s: &Option<String>) -> String {
    s.as_deref()
        .map(short_time)
        .unwrap_or_else(|| "never".into())
}

/// Only http(s) links are rendered as links; anything else is shown as text.
fn safe_href(url: &str) -> Option<String> {
    (url.starts_with("https://") || url.starts_with("http://")).then(|| url.to_owned())
}

pub fn severity_badge(sev: Option<&str>) -> AnyView {
    match sev {
        Some(s) => {
            let cls = match s {
                "critical" => "badge bad",
                "high" | "important" => "badge bad",
                "medium" | "moderate" => "badge warn",
                _ => "badge",
            };
            view! { <span class=cls>{s.to_owned()}</span> }.into_any()
        }
        None => view! { <span class="muted" title="No CVSS score published yet">"unscored"</span> }
            .into_any(),
    }
}

fn epss_text(score: Option<f32>, pct: Option<f32>) -> String {
    match (score, pct) {
        (Some(s), Some(p)) => format!("{:.1}% (p{:.0})", s * 100.0, p * 100.0),
        (Some(s), None) => format!("{:.1}%", s * 100.0),
        _ => "—".into(),
    }
}

fn duration(ms: Option<i64>) -> String {
    match ms {
        Some(ms) if ms >= 60_000 => format!("{:.1} min", ms as f64 / 60_000.0),
        Some(ms) => format!("{:.1} s", ms as f64 / 1000.0),
        None => "—".into(),
    }
}

fn status_badge(s: &SourceStatus) -> AnyView {
    if !s.enabled {
        return view! { <span class="badge">"disabled"</span> }.into_any();
    }
    let (cls, text) = match (s.status.as_str(), s.stale) {
        ("running", _) => ("badge", "running"),
        ("failed", _) => ("badge bad", "failed"),
        ("never", _) => ("badge warn", "never synced"),
        (_, true) => ("badge warn", "stale"),
        _ => ("badge ok", "current"),
    };
    view! { <span class=cls>{text}</span> }.into_any()
}

/// Intelligence summary tiles, shared with the overview page.
#[component]
pub fn IntelTiles() -> impl IntoView {
    let summary = LocalResource::new(|| async { api::get::<IntelSummary>("/cves/summary").await });
    move || {
        summary.get().map(|r| match r {
            Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
            Ok(s) => view! {
                <div class="tiles">
                    <a class="tile" href="/intel"><span class="num">{s.total}</span><span>"CVEs tracked"</span></a>
                    <a class="tile" href="/intel?kev=1"><span class="num">{s.kev}</span><span>"Known exploited (KEV)"</span></a>
                    <a class="tile" href="/intel?kev=1&sort=kev_added"><span class="num">{s.kev_recent}</span><span>"Added to KEV, 30 days"</span></a>
                    <a class="tile" href="/intel?epss=0.1"><span class="num">{s.epss_high}</span><span>"EPSS ≥ 10%"</span></a>
                    <a class="tile" href="/intel?severity=critical"><span class="num">{s.critical}</span><span>"Critical"</span></a>
                    <a class="tile" href="/intel?severity=high"><span class="num">{s.high}</span><span>"High"</span></a>
                    <a class="tile" href="/intel?sort=published"><span class="num">{s.published_recent}</span><span>"Published, 7 days"</span></a>
                </div>
            }
            .into_any(),
        })
    }
}

/// Freshness banner: intelligence is never presented as current when a
/// source is stale, failing or has never synchronised.
#[component]
pub fn FreshnessBanner(
    sources: LocalResource<Result<SourcesResponse, api::ApiError>>,
) -> impl IntoView {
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
                    <div class="notice" role="status">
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

#[component]
fn SourcesTable(
    sources: LocalResource<Result<SourcesResponse, api::ApiError>>,
    on_change: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let session = use_session();
    let err = RwSignal::new(None::<String>);
    let sync = move |provider: String| {
        err.set(None);
        spawn_local(async move {
            match api::post::<(), _>(
                &format!("/intel/sources/{}/sync", api::enc(&provider)),
                &serde_json::json!({}),
            )
            .await
            {
                Ok(()) => on_change(),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <table>
            <thead><tr>
                <th scope="col">"Source"</th><th scope="col">"Status"</th><th scope="col">"Last success (UTC)"</th>
                <th scope="col">"Last attempt (UTC)"</th><th scope="col">"Duration"</th><th scope="col">"Records"</th>
                <th scope="col">"Data version"</th><th scope="col">"Failures"</th><th scope="col"></th>
            </tr></thead>
            <tbody>
                {move || sources.get().map(|r| match r {
                    Err(e) => view! { <tr><td colspan="9" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(r) if r.sources.is_empty() => view! {
                        <tr><td colspan="9" class="muted">"No sources registered. Start invoker-worker to begin synchronising."</td></tr>
                    }.into_any(),
                    Ok(r) => r.sources.into_iter().map(|s| {
                        let provider = s.provider.clone();
                        let error = s.last_error.clone();
                        view! {
                            <tr>
                                <td>{s.display_name.clone()}<br/><code class="muted">{s.provider.clone()}</code></td>
                                <td>{status_badge(&s)}</td>
                                <td>{opt_time(&s.last_success_at)}</td>
                                <td>{opt_time(&s.last_attempt_at)}</td>
                                <td>{duration(s.last_duration_ms)}</td>
                                <td>{s.last_records.map(|n| n.to_string()).unwrap_or_else(|| "—".into())}</td>
                                <td><code>{s.data_version.clone().unwrap_or_else(|| "—".into())}</code></td>
                                <td>
                                    {s.consecutive_failures}
                                    {error.map(|e| view! { <div class="error small">{e}</div> })}
                                </td>
                                <td>
                                    <Show when=move || session.can("cves.sync")>
                                        {
                                            let p = provider.clone();
                                            view! { <button class="ghost" disabled=!s.enabled
                                                on:click=move |_| sync(p.clone())>"Sync now"</button> }
                                        }
                                    </Show>
                                </td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
    }
}

#[component]
pub fn IntelPage() -> impl IntoView {
    let query = leptos_router::hooks::use_query_map();
    let initial = query.get_untracked();
    let search = RwSignal::new(String::new());
    let kev = RwSignal::new(initial.get("kev").is_some_and(|v| v == "1"));
    let severity = RwSignal::new(initial.get("severity").unwrap_or_default());
    let min_epss = RwSignal::new(initial.get("epss").unwrap_or_default());
    let sort = RwSignal::new(initial.get("sort").unwrap_or_else(|| "epss".into()));
    let offset = RwSignal::new(0i64);
    let refresh = RwSignal::new(0u32);

    let sources = LocalResource::new(move || {
        refresh.get();
        async { api::get::<SourcesResponse>("/intel/sources").await }
    });
    let cves = LocalResource::new(move || {
        let (q, k, sev, e, so, off) = (
            search.get(),
            kev.get(),
            severity.get(),
            min_epss.get(),
            sort.get(),
            offset.get(),
        );
        async move {
            let mut url = format!("/cves?limit={PAGE}&offset={off}&sort={}", api::enc(&so));
            if !q.is_empty() {
                url.push_str(&format!("&search={}", api::enc(&q)));
            }
            if k {
                url.push_str("&kev=true");
            }
            if !sev.is_empty() {
                url.push_str(&format!("&severity={}", api::enc(&sev)));
            }
            if !e.is_empty() {
                url.push_str(&format!("&min_epss={}", api::enc(&e)));
            }
            api::get::<Page<CveRow>>(&url).await
        }
    });
    let total = Signal::derive(move || {
        cves.get()
            .and_then(|r| r.ok())
            .map(|p| p.total)
            .unwrap_or(0)
    });

    view! {
        <h1>"CVE intelligence"</h1>
        <FreshnessBanner sources=sources/>
        <IntelTiles/>
        <h2>"Sources"</h2>
        <SourcesTable sources=sources on_change=move || refresh.update(|n| *n += 1)/>
        <h2>"CVE catalogue"</h2>
        <div class="toolbar">
            <input type="search" placeholder="CVE id or description" aria-label="Search CVEs"
                on:input=move |e| { offset.set(0); search.set(event_target_value(&e)); }/>
            <label class="check">
                <input type="checkbox" prop:checked=move || kev.get()
                    on:change=move |e| { offset.set(0); kev.set(event_target_checked(&e)); }/>
                " Known exploited (KEV)"
            </label>
            <select aria-label="Severity" prop:value=move || severity.get()
                on:change=move |e| { offset.set(0); severity.set(event_target_value(&e)); }>
                <option value="">"Any severity"</option>
                <option value="critical">"Critical"</option>
                <option value="high">"High"</option>
                <option value="medium">"Medium"</option>
                <option value="low">"Low"</option>
            </select>
            <select aria-label="Minimum EPSS" prop:value=move || min_epss.get()
                on:change=move |e| { offset.set(0); min_epss.set(event_target_value(&e)); }>
                <option value="">"Any EPSS"</option>
                <option value="0.01">"EPSS ≥ 1%"</option>
                <option value="0.1">"EPSS ≥ 10%"</option>
                <option value="0.5">"EPSS ≥ 50%"</option>
            </select>
            <select aria-label="Sort" prop:value=move || sort.get()
                on:change=move |e| { offset.set(0); sort.set(event_target_value(&e)); }>
                <option value="epss">"Sort: EPSS"</option>
                <option value="cvss">"Sort: CVSS"</option>
                <option value="kev_added">"Sort: added to KEV"</option>
                <option value="published">"Sort: published"</option>
                <option value="id">"Sort: CVE id"</option>
            </select>
        </div>
        <table>
            <thead><tr>
                <th scope="col">"CVE"</th><th scope="col">"Severity"</th><th scope="col">"CVSS"</th>
                <th scope="col">"EPSS"</th><th scope="col">"KEV"</th><th scope="col">"Published (UTC)"</th>
                <th scope="col">"Description"</th>
            </tr></thead>
            <tbody>
                {move || cves.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="7" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) if page.items.is_empty() => view! {
                        <tr><td colspan="7" class="muted">"No CVEs match."</td></tr>
                    }.into_any(),
                    Ok(page) => page.items.into_iter().map(|c| {
                        let href = format!("/cves/{}", c.id);
                        let desc: String = c.description.clone().unwrap_or_default().chars().take(160).collect();
                        view! {
                            <tr>
                                <td><a href=href><code>{c.id.clone()}</code></a></td>
                                <td>{severity_badge(c.severity.as_deref())}</td>
                                <td>{c.cvss_score.map(|s| format!("{s:.1}")).unwrap_or_else(|| "—".into())}</td>
                                <td>{epss_text(c.epss_score, c.epss_percentile)}</td>
                                <td>{if c.kev {
                                    view! {
                                        <span class="badge bad">"KEV"</span>
                                        {(c.kev_ransomware == Some(true)).then(|| view! { " " <span class="badge bad" title="Known ransomware campaign use">"ransomware"</span> })}
                                    }.into_any()
                                } else { "—".into_any() }}</td>
                                <td>{c.published_at.as_deref().map(|t| t.get(..10).unwrap_or(t).to_owned()).unwrap_or_else(|| "—".into())}</td>
                                <td class="desc">{desc}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=total offset=offset limit=PAGE/>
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
    let sources =
        LocalResource::new(|| async { api::get::<SourcesResponse>("/intel/sources").await });

    view! {
        <p><a href="/intel">"← CVE intelligence"</a></p>
        <FreshnessBanner sources=sources/>
        {move || detail.get().map(|r| match r {
            Err(e) => view! { <div class="error" role="alert">{e.message}</div> }.into_any(),
            Ok(c) => cve_view(c).into_any(),
        })}
    }
}

fn cve_view(c: CveDetail) -> impl IntoView {
    let can_vulns = crate::app::use_session().can("vulnerabilities.read");
    let cve_id = c.id.clone();
    let refs = c.references.clone();
    let advisories = c.advisories.clone();
    let history = c.history.clone();
    let cpe_count = c.cpes.len();
    view! {
        <h1><code>{c.id.clone()}</code>" " {severity_badge(c.severity.as_deref())}
            {c.kev.then(|| view! { " " <span class="badge bad">"Known exploited"</span> })}
        </h1>
        <p class="desc">{c.description.clone().unwrap_or_else(|| "No description published yet.".into())}</p>
        <div class="grid">
            <section class="card">
                <h2>"Scores (as published by the source)"</h2>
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
                    <dt>"Published (UTC)"</dt><dd>{opt_time(&c.published_at)}</dd>
                    <dt>"Modified (UTC)"</dt><dd>{opt_time(&c.modified_at)}</dd>
                    <dt>"Sources"</dt><dd>{c.sources.join(", ")}</dd>
                </dl>
            </section>
            <section class="card">
                <h2>"CISA Known Exploited Vulnerabilities"</h2>
                {if c.kev {
                    view! {
                        <dl>
                            <dt>"Name"</dt><dd>{c.kev_name.clone().unwrap_or_default()}</dd>
                            <dt>"Product"</dt><dd>{format!("{} {}", c.kev_vendor.clone().unwrap_or_default(), c.kev_product.clone().unwrap_or_default())}</dd>
                            <dt>"Added"</dt><dd>{c.kev_date_added.clone().unwrap_or_default()}</dd>
                            <dt>"Due date"</dt><dd>{c.kev_due_date.clone().unwrap_or_else(|| "—".into())}</dd>
                            <dt>"Ransomware use"</dt><dd>{match c.kev_ransomware { Some(true) => "known", Some(false) => "unknown", None => "—" }}</dd>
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
                    <table>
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
                                        {withdrawn.then(|| view! { " " <span class="badge">"withdrawn"</span> })}
                                    }
                                };
                                let sev = a.severity.clone();
                                if a.packages.is_empty() {
                                    vec![view! { <tr><td>{head()}</td><td>{severity_badge(sev.as_deref())}</td><td colspan="3" class="muted">"—"</td></tr> }.into_any()]
                                } else {
                                    a.packages.iter().map(|p| view! {
                                        <tr>
                                            <td>{head()}</td>
                                            <td>{sev.clone().map(|s| severity_badge(Some(&s)))}</td>
                                            <td>{format!("{} {}", p.distro, p.distro_version)}</td>
                                            <td><code>{p.package.clone()}</code></td>
                                            <td>{match p.fixed_version.clone() {
                                                Some(v) => view! { <code>{v}</code> }.into_any(),
                                                None => view! { <span class="badge warn">"no fix yet"</span> }.into_any(),
                                            }}</td>
                                        </tr>
                                    }.into_any()).collect::<Vec<_>>()
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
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
                    <table>
                        <thead><tr><th scope="col">"When (UTC)"</th><th scope="col">"Source"</th><th scope="col">"Change"</th><th scope="col">"From"</th><th scope="col">"To"</th></tr></thead>
                        <tbody>
                            {history.into_iter().map(|h| view! {
                                <tr>
                                    <td>{short_time(&h.changed_at)}</td>
                                    <td><code>{h.source}</code></td>
                                    <td>{h.field}</td>
                                    <td>{h.old_value.unwrap_or_else(|| "—".into())}</td>
                                    <td>{h.new_value.unwrap_or_else(|| "—".into())}</td>
                                </tr>
                            }).collect_view()}
                        </tbody>
                    </table>
                }.into_any()
            }}
        </section>
    }
}
