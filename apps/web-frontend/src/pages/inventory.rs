//! Fleet-wide package and repository catalogues.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

use crate::api;
use crate::components::{
    DataTable, DetailPanel, FilterDropdown, PageHeader, Pager, SearchInput, SortTh, ago, badge,
    options, table_rows, thousands,
};
use crate::types::{FleetPackage, FleetRepository, PackageHost, Page};

const PAGE: i64 = 50;

#[component]
pub fn PackagesPage() -> impl IntoView {
    let query = use_query_map();
    let search = RwSignal::new(String::new());
    let status = RwSignal::new(String::new());
    let sort = RwSignal::new("security".to_owned());
    let offset = RwSignal::new(0i64);
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(String::new());
    // `?status=` from the dashboard, `?name=` from the global search.
    Effect::new(move || {
        let (s, n) = query.with(|q| (q.get("status"), q.get("name")));
        status.set(s.unwrap_or_default());
        if let Some(n) = n.filter(|n| !n.is_empty()) {
            search.set(n.clone());
            chosen.set(n);
            open.set(true);
        }
        offset.set(0);
    });
    let list = LocalResource::new(move || {
        let mut url = format!(
            "/packages?limit={PAGE}&offset={}&sort={}",
            offset.get(),
            api::enc(&sort.get())
        );
        let (q, st) = (search.get(), status.get());
        if !q.is_empty() {
            url.push_str(&format!("&search={}", api::enc(&q)));
        }
        if !st.is_empty() {
            url.push_str(&format!("&status={}", api::enc(&st)));
        }
        async move { api::get::<Page<FleetPackage>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <PageHeader title="Packages" subtitle="Every package installed on active hosts, from their latest inventory."/>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search packages"/>
            <FilterDropdown label="Update status" value=status offset=offset options=options(&[
                ("", "All packages"), ("outdated", "Update available"), ("security", "Security update available")])/>
        </div>
        <DataTable label="Packages" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <SortTh sort=sort offset=offset key="name" label="Package"/>
                <SortTh sort=sort offset=offset key="hosts" label="Installed on" class="num"/>
                <th scope="col" class="num hide-sm">"Versions"</th>
                <SortTh sort=sort offset=offset key="outdated" label="Hosts to update" class="num"/>
                <SortTh sort=sort offset=offset key="security" label="Security"/>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 5, "No packages match.", move |p| {
                    let name = p.name.clone();
                    view! {
                        <tr>
                            <td><button type="button" class="link" on:click=move |_| { chosen.set(name.clone()); open.set(true); }>{p.name.clone()}</button></td>
                            <td class="num">{thousands(p.hosts)}</td>
                            <td class="num hide-sm">{thousands(p.versions)}</td>
                            <td class="num">{thousands(p.outdated_hosts)}</td>
                            <td>{if p.security_hosts > 0 {
                                badge("badge bad", format!("{} host{}", thousands(p.security_hosts), if p.security_hosts == 1 { "" } else { "s" }))
                            } else if p.outdated_hosts > 0 { badge("badge warn", "Update available") } else { badge("badge ok", "Up to date") }}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title=Signal::derive(move || chosen.get())>
            {move || view! { <PackageHosts name=chosen.get()/> }}
        </DetailPanel>
    }
}

#[component]
fn PackageHosts(name: String) -> impl IntoView {
    let offset = RwSignal::new(0i64);
    let name = StoredValue::new(name);
    let list = LocalResource::new(move || {
        let url = format!(
            "/packages/hosts?name={}&limit=25&offset={}",
            api::enc(&name.get_value()),
            offset.get()
        );
        async move { api::get::<Page<PackageHost>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <p class="muted">"Hosts with this package installed. Hosts with a security update come first."</p>
        <DataTable label="Hosts with this package" footer=view! { <Pager total=total offset=offset limit=25/> }.into_any()>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Installed"</th><th scope="col">"Available"</th></tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 3, "Not installed on any active host.", |h| view! {
                    <tr>
                        <td><a href=format!("/hosts/{}", h.agent_id)>{h.hostname.clone()}</a>
                            <div class="muted small">{h.os_name.clone().unwrap_or_default()}</div></td>
                        <td><code>{h.installed_version.clone()}</code><div class="muted small">{h.arch.clone()}</div></td>
                        <td>{match h.available_version.clone() {
                            Some(v) => view! { <code>{v}</code><div>{if h.is_security { badge("badge bad", "Security") } else { badge("badge warn", "Update") }}</div> }.into_any(),
                            None => badge("badge ok", "Up to date"),
                        }}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
        <a class="button" href=move || format!("/patching?new=packages&items={}", api::enc(&name.get_value()))>"Plan an update for this package"</a>
    }
}

#[component]
pub fn RepositoriesPage() -> impl IntoView {
    let search = RwSignal::new(String::new());
    let enabled = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let list = LocalResource::new(move || {
        let mut url = format!("/repositories?limit={PAGE}&offset={}", offset.get());
        let (q, e) = (search.get(), enabled.get());
        if !q.is_empty() {
            url.push_str(&format!("&search={}", api::enc(&q)));
        }
        if !e.is_empty() {
            url.push_str(&format!("&enabled={e}"));
        }
        async move { api::get::<Page<FleetRepository>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <PageHeader title="Repositories" subtitle="Package repositories configured on active hosts. The same repository with another URL is listed separately."/>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search id, name or URL"/>
            <FilterDropdown label="State" value=enabled offset=offset options=options(&[
                ("", "All repositories"), ("true", "Enabled on a host"), ("false", "Disabled everywhere")])/>
        </div>
        <DataTable label="Repositories" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Repository"</th><th scope="col">"URL"</th><th scope="col">"Transport"</th>
                <th scope="col">"State"</th><th scope="col" class="num">"Hosts"</th><th scope="col" class="hide-md">"Last reported"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 6, "No repositories match.", |r| {
                    let transport = match r.url.as_deref().map(|u| u.split("://").next().unwrap_or("")) {
                        Some("https") => badge("badge ok", "HTTPS"),
                        Some("http") => badge("badge warn", "HTTP"),
                        Some("file" | "cdrom") => badge("badge", "Local"),
                        _ => view! { <span class="muted">"—"</span> }.into_any(),
                    };
                    view! {
                        <tr>
                            <td><strong>{r.name.clone()}</strong><div class="muted small"><code>{r.repo_id.clone()}</code></div></td>
                            <td class="desc"><code>{r.url.clone().unwrap_or_else(|| "—".into())}</code></td>
                            <td>{transport}</td>
                            <td>{if r.enabled_hosts == 0 { badge("badge", "Disabled") }
                                else if r.enabled_hosts < r.hosts { badge("badge info", format!("Enabled on {}", r.enabled_hosts)) }
                                else { badge("badge ok", "Enabled") }}</td>
                            <td class="num">{thousands(r.hosts)}</td>
                            <td class="muted hide-md">{ago(Some(&r.last_seen_at))}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
    }
}
