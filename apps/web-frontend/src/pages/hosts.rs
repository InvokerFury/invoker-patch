use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_params_map;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::pages::short_time;
use crate::pages::users::Pager;
use crate::pages::vulns::{VulnerabilitiesTab, host_risk_cell};
use crate::types::{
    AvailableUpdate, FleetSummary, Host, HostDetail, HostRepository, InstalledPackage,
    PackageChange, Page,
};

const PAGE: i64 = 50;

pub fn state_badge(state: &str) -> impl IntoView + use<> {
    let cls = match state {
        "online" => "badge ok",
        "revoked" => "badge bad",
        _ => "badge warn",
    };
    view! { <span class=cls>{state.to_owned()}</span> }
}

fn opt(s: &Option<String>) -> String {
    s.clone().unwrap_or_else(|| "—".into())
}

fn opt_time(s: &Option<String>) -> String {
    s.as_deref()
        .map(short_time)
        .unwrap_or_else(|| "never".into())
}

fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn update_cell(h: &Host) -> AnyView {
    match h.updates_state.as_deref() {
        None => view! { <span class="muted">"—"</span> }.into_any(),
        Some("ok") if h.update_count == 0 => {
            view! { <span class="badge ok">"up to date"</span> }.into_any()
        }
        Some("ok") => {
            let total = h.update_count;
            let sec = h.security_update_count;
            view! {
                <span>{total}</span>
                {(sec > 0).then(|| view! { " " <span class="badge bad">{sec}" security"</span> })}
            }
            .into_any()
        }
        Some(other) => {
            let title = h.updates_error.clone().unwrap_or_default();
            view! { <span class="badge warn" title=title>{other.to_owned()}</span> }.into_any()
        }
    }
}

fn severity_badge(sev: Option<&str>) -> AnyView {
    match sev {
        Some(s) => {
            let cls = match s {
                "critical" | "important" => "badge bad",
                "moderate" => "badge warn",
                _ => "badge",
            };
            view! { <span class=cls>{s.to_owned()}</span> }.into_any()
        }
        None => "".into_any(),
    }
}

/// Fleet summary tiles, shared with the overview page.
#[component]
pub fn FleetTiles() -> impl IntoView {
    let summary = LocalResource::new(|| async { api::get::<FleetSummary>("/hosts/summary").await });
    move || {
        summary.get().map(|r| match r {
            Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
            Ok(s) => view! {
                <div class="tiles">
                    <a class="tile" href="/hosts"><span class="num">{s.total}</span><span>"Hosts"</span></a>
                    <a class="tile" href="/hosts?state=online"><span class="num">{s.online}</span><span>"Online"</span></a>
                    <a class="tile" href="/hosts?state=offline"><span class="num">{s.offline}</span><span>"Offline"</span></a>
                    <a class="tile" href="/hosts?reboot=1"><span class="num">{s.reboot_required}</span><span>"Reboot required"</span></a>
                    <a class="tile" href="/hosts?security=1"><span class="num">{s.with_security_updates}</span><span>"Hosts with security updates"</span></a>
                    <a class="tile"><span class="num">{s.security_updates}</span><span>"Security updates pending"</span></a>
                    <a class="tile" title="Repository metadata missing or older than 7 days"><span class="num">{s.stale_update_data}</span><span>"Stale update data"</span></a>
                    <a class="tile" href="/hosts?state=revoked"><span class="num">{s.revoked}</span><span>"Revoked"</span></a>
                </div>
            }
            .into_any(),
        })
    }
}

#[component]
pub fn HostsPage() -> impl IntoView {
    let query = leptos_router::hooks::use_query_map();
    let initial = query.get_untracked();
    let search = RwSignal::new(String::new());
    let state = RwSignal::new(initial.get("state").unwrap_or_default());
    let reboot = RwSignal::new(initial.get("reboot").is_some_and(|v| v == "1"));
    let security = RwSignal::new(initial.get("security").is_some_and(|v| v == "1"));
    let vulnerable = RwSignal::new(initial.get("vulnerable").is_some_and(|v| v == "1"));
    let sort = RwSignal::new(initial.get("sort").unwrap_or_else(|| "hostname".into()));
    let session = use_session();
    let show_risk = session.can("vulnerabilities.read");
    let offset = RwSignal::new(0i64);

    let hosts = LocalResource::new(move || {
        let (q, st, rb, sec, off) = (
            search.get(),
            state.get(),
            reboot.get(),
            security.get(),
            offset.get(),
        );
        let (vul, so) = (vulnerable.get(), sort.get());
        async move {
            let mut url = format!("/hosts?limit={PAGE}&offset={off}&sort={}", api::enc(&so));
            if vul {
                url.push_str("&vulnerable=true");
            }
            if !q.is_empty() {
                url.push_str(&format!("&search={}", api::enc(&q)));
            }
            if !st.is_empty() {
                url.push_str(&format!("&state={}", api::enc(&st)));
            }
            if rb {
                url.push_str("&reboot_required=true");
            }
            if sec {
                url.push_str("&security_updates=true");
            }
            api::get::<Page<Host>>(&url).await
        }
    });

    view! {
        <h1>"Hosts"</h1>
        <FleetTiles/>
        <div class="toolbar">
            <input type="search" placeholder="Search hostname" aria-label="Search hosts"
                on:input=move |e| { offset.set(0); search.set(event_target_value(&e)); }/>
            <select aria-label="Filter by state" prop:value=move || state.get()
                on:change=move |e| { offset.set(0); state.set(event_target_value(&e)); }>
                <option value="">"All states"</option>
                <option value="online">"Online"</option>
                <option value="offline">"Offline"</option>
                <option value="revoked">"Revoked"</option>
            </select>
            <label class="check">
                <input type="checkbox" prop:checked=move || reboot.get()
                    on:change=move |e| { offset.set(0); reboot.set(event_target_checked(&e)); }/>
                " Reboot required"
            </label>
            <label class="check">
                <input type="checkbox" prop:checked=move || security.get()
                    on:change=move |e| { offset.set(0); security.set(event_target_checked(&e)); }/>
                " Security updates"
            </label>
            <Show when=move || show_risk>
                <label class="check">
                    <input type="checkbox" prop:checked=move || vulnerable.get()
                        on:change=move |e| { offset.set(0); vulnerable.set(event_target_checked(&e)); }/>
                    " Vulnerable"
                </label>
                <select aria-label="Sort hosts" prop:value=move || sort.get()
                    on:change=move |e| { offset.set(0); sort.set(event_target_value(&e)); }>
                    <option value="hostname">"Sort: hostname"</option>
                    <option value="risk">"Sort: risk"</option>
                </select>
            </Show>
        </div>
        <table>
            <thead><tr>
                <th scope="col">"Host"</th><th scope="col">"State"</th><th scope="col">"Operating system"</th>
                <th scope="col">"Kernel"</th><th scope="col">"Packages"</th><th scope="col">"Updates"</th>
                {show_risk.then(|| view! { <th scope="col">"Vulnerability risk"</th> })}
                <th scope="col">"Reboot"</th>
                <th scope="col">"Last seen (UTC)"</th><th scope="col">"Agent"</th>
            </tr></thead>
            <tbody>
                {move || hosts.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="10" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) if page.items.is_empty() => view! {
                        <tr><td colspan="10" class="muted">"No hosts match. Create an enrollment token to add one."</td></tr>
                    }.into_any(),
                    Ok(page) => page.items.into_iter().map(|h| {
                        let href = format!("/hosts/{}", h.id);
                        view! {
                            <tr>
                                <td><a href=href>{h.hostname.clone()}</a></td>
                                <td>{state_badge(h.state())}</td>
                                <td>{opt(&h.os_name)}</td>
                                <td><code>{opt(&h.kernel_version)}</code></td>
                                <td>{h.package_count}</td>
                                <td>{update_cell(&h)}</td>
                                {show_risk.then(|| view! { <td>{host_risk_cell(&h)}</td> })}
                                <td>{if h.reboot_required { view! { <span class="badge warn">"required"</span> }.into_any() } else { "—".into_any() }}</td>
                                <td>{opt_time(&h.last_seen_at)}</td>
                                <td>{h.agent_version.clone()}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=Signal::derive(move || hosts.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Updates,
    Vulnerabilities,
    Packages,
    Changes,
    Repositories,
    Facts,
}

#[component]
pub fn HostDetailPage() -> impl IntoView {
    let params = use_params_map();
    let id = Memo::new(move |_| params.with(|p| p.get("id").unwrap_or_default()));
    let reload = RwSignal::new(0u32);
    let err = RwSignal::new(None::<String>);
    let session = use_session();
    let initial = leptos_router::hooks::use_query_map().with_untracked(|q| q.get("tab"));
    let tab = RwSignal::new(match initial.as_deref() {
        Some("vulnerabilities") if session.can("vulnerabilities.read") => Tab::Vulnerabilities,
        _ => Tab::Updates,
    });
    let detail = LocalResource::new(move || {
        let id = id.get();
        reload.track();
        async move { api::get::<HostDetail>(&format!("/hosts/{}", api::enc(&id))).await }
    });

    view! {
        <p><a href="/hosts">"← Hosts"</a></p>
        <ErrorBanner err=err/>
        {move || detail.get().map(|res| match res {
            Err(e) => view! { <div class="error" role="alert">{e.message}</div> }.into_any(),
            Ok(d) => view! { <HostHeader d=d reload=reload err=err/> }.into_any(),
        })}
        <div class="tabs" role="tablist">
            <TabButton tab=tab value=Tab::Updates label="Updates"/>
            <Show when=move || session.can("vulnerabilities.read")>
                <TabButton tab=tab value=Tab::Vulnerabilities label="Vulnerabilities"/>
            </Show>
            <TabButton tab=tab value=Tab::Packages label="Packages"/>
            <TabButton tab=tab value=Tab::Changes label="Package history"/>
            <TabButton tab=tab value=Tab::Repositories label="Repositories"/>
            <TabButton tab=tab value=Tab::Facts label="System"/>
        </div>
        {move || {
            let id = id.get();
            match tab.get() {
                Tab::Updates => view! { <UpdatesTab id=id/> }.into_any(),
                Tab::Vulnerabilities => {
                    view! { <VulnerabilitiesTab id=id detail=detail reload=reload/> }.into_any()
                }
                Tab::Packages => view! { <PackagesTab id=id/> }.into_any(),
                Tab::Changes => view! { <ChangesTab id=id/> }.into_any(),
                Tab::Repositories => view! { <ReposTab id=id/> }.into_any(),
                Tab::Facts => view! { <FactsTab detail=detail/> }.into_any(),
            }
        }}
    }
}

#[component]
fn TabButton(tab: RwSignal<Tab>, value: Tab, label: &'static str) -> impl IntoView {
    view! {
        <button role="tab" class=move || if tab.get() == value { "tab active" } else { "tab" }
            aria-selected=move || (tab.get() == value).to_string()
            on:click=move |_| tab.set(value)>{label}</button>
    }
}

#[component]
fn HostHeader(
    d: HostDetail,
    reload: RwSignal<u32>,
    err: RwSignal<Option<String>>,
) -> impl IntoView {
    let session = use_session();
    let h = d.host.clone();
    let confirming = RwSignal::new(false);
    let id = StoredValue::new(h.id.clone());
    let revoke = move |_| {
        let id = id.get_value();
        spawn_local(async move {
            match api::send::<(), ()>("POST", &format!("/hosts/{id}/revoke"), None).await {
                Ok(()) => {
                    confirming.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let health_err = d
        .health
        .get("last_error")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let spooled = d
        .health
        .get("spooled_reports")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let can_revoke = h.status != "revoked" && session.can("agents.enroll");

    view! {
        <h1>{h.hostname.clone()} " " {state_badge(h.state())}</h1>
        <div class="grid">
            <section class="card">
                <h2>"System"</h2>
                <dl>
                    <dt>"Operating system"</dt><dd>{opt(&h.os_name)}</dd>
                    <dt>"Kernel"</dt><dd><code>{opt(&h.kernel_version)}</code></dd>
                    <dt>"Architecture"</dt><dd>{opt(&h.architecture)}</dd>
                    <dt>"Package manager"</dt><dd>{opt(&h.package_manager)}</dd>
                    <dt>"Reboot required"</dt><dd>{if h.reboot_required { "yes" } else { "no" }}</dd>
                    <dt>"Available updates"</dt><dd>{update_cell(&h)}</dd>
                    <dt>"Repository data from"</dt><dd>{freshness(&h)}</dd>
                </dl>
            </section>
            <section class="card">
                <h2>"Agent"</h2>
                <dl>
                    <dt>"Version"</dt><dd>{h.agent_version.clone()}</dd>
                    <dt>"Enrolled"</dt><dd>{short_time(&h.enrolled_at)}</dd>
                    <dt>"Last heartbeat"</dt><dd>{opt_time(&h.last_seen_at)}</dd>
                    <dt>"Last inventory"</dt><dd>{opt_time(&h.last_inventory_at)}</dd>
                    <dt>"Spooled reports"</dt><dd>{spooled}</dd>
                </dl>
                {health_err.map(|e| view! { <p class="error">"Last agent error: "{e}</p> })}
                <Show when=move || can_revoke>
                    <Show when=move || confirming.get()
                        fallback=move || view! { <button class="danger" on:click=move |_| confirming.set(true)>"Revoke agent…"</button> }>
                        <p>"Revoking cuts this agent off immediately. It must be enrolled again with a new token."</p>
                        <button class="danger" on:click=revoke>"Confirm revoke"</button>
                        " "
                        <button class="ghost" on:click=move |_| confirming.set(false)>"Cancel"</button>
                    </Show>
                </Show>
            </section>
        </div>
    }
}

/// Age of the host's repository metadata; older than 7 days is flagged.
fn freshness(h: &Host) -> AnyView {
    let Some(ts) = h.updates_refreshed_at.clone() else {
        return view! { <span class="muted">"unknown"</span> }.into_any();
    };
    let now = String::from(js_sys::Date::new_0().to_iso_string());
    let age_days = (js_sys::Date::parse(&now) - js_sys::Date::parse(&ts)) / 86_400_000.0;
    let label = format!("{} UTC", short_time(&ts));
    if age_days > 7.0 {
        view! { {label} " " <span class="badge warn">{format!("{age_days:.0} days old")}</span> }
            .into_any()
    } else {
        label.into_any()
    }
}

#[component]
fn UpdatesTab(id: String) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let security = RwSignal::new(false);
    let offset = RwSignal::new(0i64);
    let ups = LocalResource::new(move || {
        let (id, q, sec, off) = (id.clone(), search.get(), security.get(), offset.get());
        async move {
            api::get::<Page<AvailableUpdate>>(&format!(
                "/hosts/{}/updates?search={}&security={sec}&limit={PAGE}&offset={off}",
                api::enc(&id),
                api::enc(&q)
            ))
            .await
        }
    });
    view! {
        <div class="toolbar">
            <input type="search" placeholder="Search updates" aria-label="Search updates"
                on:input=move |e| { offset.set(0); search.set(event_target_value(&e)); }/>
            <label class="check">
                <input type="checkbox" prop:checked=move || security.get()
                    on:change=move |e| { offset.set(0); security.set(event_target_checked(&e)); }/>
                " Security only"
            </label>
        </div>
        <p class="muted">"From the host's cached repository metadata. Patching arrives in a later sprint."</p>
        <table>
            <thead><tr>
                <th scope="col">"Package"</th><th scope="col">"Installed"</th><th scope="col">"Available"</th>
                <th scope="col">"Type"</th><th scope="col">"Severity"</th><th scope="col">"Advisories"</th>
                <th scope="col">"Repository"</th><th scope="col">"Seen since (UTC)"</th>
            </tr></thead>
            <tbody>
                {move || ups.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="8" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) if page.items.is_empty() => view! {
                        <tr><td colspan="8" class="muted">"No updates available."</td></tr>
                    }.into_any(),
                    Ok(page) => page.items.into_iter().map(|u| view! {
                        <tr>
                            <td>{format!("{}.{}", u.name, u.arch)}</td>
                            <td><code>{u.installed_version.clone().unwrap_or_else(|| "new".into())}</code></td>
                            <td><code>{u.version.clone()}</code></td>
                            <td>{if u.is_security { view! { <span class="badge bad">"security"</span> }.into_any() } else { view! { <span class="muted">"other"</span> }.into_any() }}</td>
                            <td>{severity_badge(u.severity.as_deref())}</td>
                            <td>{u.advisory_ids.join(", ")}</td>
                            <td>{u.repository.clone().unwrap_or_default()}</td>
                            <td>{short_time(&u.first_seen_at)}</td>
                        </tr>
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=Signal::derive(move || ups.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}

#[component]
fn PackagesTab(id: String) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let pkgs = LocalResource::new(move || {
        let (id, q, off) = (id.clone(), search.get(), offset.get());
        async move {
            api::get::<Page<InstalledPackage>>(&format!(
                "/hosts/{}/packages?search={}&limit={PAGE}&offset={off}",
                api::enc(&id),
                api::enc(&q)
            ))
            .await
        }
    });
    view! {
        <div class="toolbar">
            <input type="search" placeholder="Search packages" aria-label="Search packages"
                on:input=move |e| { offset.set(0); search.set(event_target_value(&e)); }/>
        </div>
        <table>
            <thead><tr>
                <th scope="col">"Package"</th><th scope="col">"Version"</th><th scope="col">"Arch"</th>
                <th scope="col">"Source"</th><th scope="col">"Installed (UTC)"</th><th scope="col">"First seen (UTC)"</th>
            </tr></thead>
            <tbody>
                {move || pkgs.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="6" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) => page.items.into_iter().map(|p| view! {
                        <tr>
                            <td>{p.name.clone()}</td>
                            <td><code>{p.evr()}</code></td>
                            <td>{p.arch.clone()}</td>
                            <td>{p.source_name.clone().unwrap_or_default()}</td>
                            <td>{p.installed_at.as_deref().map(short_time).unwrap_or_else(|| "—".into())}</td>
                            <td>{short_time(&p.first_seen_at)}</td>
                        </tr>
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=Signal::derive(move || pkgs.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}

#[component]
fn ChangesTab(id: String) -> impl IntoView {
    let offset = RwSignal::new(0i64);
    let changes = LocalResource::new(move || {
        let (id, off) = (id.clone(), offset.get());
        async move {
            api::get::<Page<PackageChange>>(&format!(
                "/hosts/{}/package-changes?limit={PAGE}&offset={off}",
                api::enc(&id)
            ))
            .await
        }
    });
    view! {
        <table>
            <thead><tr>
                <th scope="col">"Observed (UTC)"</th><th scope="col">"Change"</th><th scope="col">"Package"</th>
                <th scope="col">"From"</th><th scope="col">"To"</th>
            </tr></thead>
            <tbody>
                {move || changes.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="5" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) if page.items.is_empty() => view! {
                        <tr><td colspan="5" class="muted">"No changes since the first inventory."</td></tr>
                    }.into_any(),
                    Ok(page) => page.items.into_iter().map(|c| {
                        let cls = match c.change.as_str() {
                            "upgraded" | "added" => "badge ok",
                            "downgraded" | "removed" => "badge bad",
                            _ => "badge",
                        };
                        view! {
                            <tr>
                                <td>{short_time(&c.observed_at)}</td>
                                <td><span class=cls>{c.change.clone()}</span></td>
                                <td>{format!("{}.{}", c.name, c.arch)}</td>
                                <td><code>{c.from_evr.clone().unwrap_or_default()}</code></td>
                                <td><code>{c.to_evr.clone().unwrap_or_default()}</code></td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=Signal::derive(move || changes.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}

#[component]
fn ReposTab(id: String) -> impl IntoView {
    let repos = LocalResource::new(move || {
        let id = id.clone();
        async move {
            api::get::<Vec<HostRepository>>(&format!("/hosts/{}/repositories", api::enc(&id))).await
        }
    });
    view! {
        <table>
            <thead><tr><th scope="col">"Repository"</th><th scope="col">"Name"</th><th scope="col">"Enabled"</th><th scope="col">"URL"</th></tr></thead>
            <tbody>
                {move || repos.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="4" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(list) => list.into_iter().map(|r| view! {
                        <tr>
                            <td><code>{r.repo_id.clone()}</code></td>
                            <td>{r.name.clone()}</td>
                            <td>{if r.enabled { "yes" } else { "no" }}</td>
                            <td class="secret">{r.url.clone().unwrap_or_default()}</td>
                        </tr>
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
    }
}

#[component]
fn FactsTab(detail: LocalResource<Result<HostDetail, api::ApiError>>) -> impl IntoView {
    move || {
        detail.get().and_then(|r| r.ok()).map(|d| {
            let f = d.facts;
            let s = |v: &serde_json::Value| v.as_str().unwrap_or("").to_owned();
            let u = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
            let disks = f["disks"].as_array().cloned().unwrap_or_default();
            let ips = f["ip_addresses"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            view! {
                <div class="grid">
                    <section class="card">
                        <h2>"Hardware"</h2>
                        <dl>
                            <dt>"CPU"</dt><dd>{s(&f["cpu"]["model"])} " (" {u(&f["cpu"]["logical_cores"])} " cores)"</dd>
                            <dt>"Memory"</dt><dd>{bytes(u(&f["memory_available_bytes"]))} " free of " {bytes(u(&f["memory_total_bytes"]))}</dd>
                            <dt>"Uptime"</dt><dd>{format!("{:.1} days", u(&f["uptime_secs"]) as f64 / 86400.0)}</dd>
                            <dt>"IP addresses"</dt><dd>{ips}</dd>
                            <dt>"Machine ID"</dt><dd><code>{d.machine_id.clone()}</code></dd>
                        </dl>
                    </section>
                </div>
                <table>
                    <thead><tr><th scope="col">"Mount"</th><th scope="col">"Filesystem"</th><th scope="col">"Size"</th><th scope="col">"Free"</th></tr></thead>
                    <tbody>
                        {disks.into_iter().map(|dk| view! {
                            <tr>
                                <td><code>{s(&dk["mount_point"])}</code></td>
                                <td>{s(&dk["filesystem"])}</td>
                                <td>{bytes(u(&dk["total_bytes"]))}</td>
                                <td>{bytes(u(&dk["available_bytes"]))}</td>
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
            }
        })
    }
}
