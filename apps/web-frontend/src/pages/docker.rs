//! Docker containers and images: the whole fleet, and one host.

use leptos::prelude::*;

use crate::api;
use crate::components::{
    DataTable, EmptyState, FilterDropdown, PageHeader, Pager, SearchInput, StatCard, ago, badge,
    options, table_rows,
};
use crate::live::{self, use_live};
use crate::pages::hosts::bytes;
use crate::types::{Container, HostDocker, Page};

const PAGE: i64 = 50;

/// First 12 digits, as the `docker` command shows them.
fn short_id(id: &str) -> String {
    id.trim_start_matches("sha256:").chars().take(12).collect()
}

fn state_badge(c: &Container) -> AnyView {
    match (c.state.as_str(), c.health.as_deref()) {
        ("running", Some("unhealthy")) => badge("badge bad", "Unhealthy"),
        ("running", Some("healthy")) => badge("badge ok", "Healthy"),
        ("running", Some(_)) => badge("badge info", "Starting"),
        ("running", None) => badge("badge ok", "Running"),
        ("restarting", _) => badge("badge bad", "Restarting"),
        ("dead", _) => badge("badge bad", "Dead"),
        ("exited", _) => badge("badge", "Stopped"),
        (other, _) => badge("badge", crate::components::capital(other)),
    }
}

/// Docker shows an image id instead of a name once the tag is on another
/// image: usually a newer one was pulled and the container still runs the old.
fn image_cell(c: &Container) -> AnyView {
    if c.image.starts_with("sha256:") {
        view! { <code>{short_id(&c.image)}</code>
        <div class="muted small">"No tag. A newer image may have taken it."</div> }
        .into_any()
    } else {
        view! { <code>{c.image.clone()}</code> }.into_any()
    }
}

fn row(c: Container, with_host: bool) -> impl IntoView {
    view! {
        <tr>
            <td><strong>{c.name.clone()}</strong>
                {c.project.clone().map(|p| view! { <div class="muted small">{format!("Compose project {p}")}</div> })}</td>
            {with_host.then(|| view! { <td><a href=format!("/hosts/{}?tab=docker", c.agent_id)>{c.hostname.clone()}</a></td> })}
            <td>{state_badge(&c)}</td>
            <td class="desc">{image_cell(&c)}</td>
            <td class="muted hide-md">{ago(c.image_created_at.as_deref())}</td>
            <td class="hide-md">{c.ports.iter().map(|p| view! { <div><code>{p.clone()}</code></div> }).collect_view()}</td>
            <td class="muted hide-sm">{ago(Some(&c.since))}</td>
        </tr>
    }
}

fn head(with_host: bool) -> impl IntoView {
    view! {
        <thead><tr>
            <th scope="col">"Container"</th>
            {with_host.then(|| view! { <th scope="col">"Host"</th> })}
            <th scope="col">"Status"</th><th scope="col">"Image"</th>
            <th scope="col" class="hide-md">"Image built"</th>
            <th scope="col" class="hide-md">"Published ports"</th>
            <th scope="col" class="hide-sm">"Since"</th>
        </tr></thead>
    }
}

#[component]
pub fn ContainersPage() -> impl IntoView {
    let search = RwSignal::new(String::new());
    let status = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/containers?limit={PAGE}&offset={}", offset.get());
        for (key, value) in [("search", search.get()), ("status", status.get())] {
            if !value.is_empty() {
                url.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        async move { api::get::<Page<Container>>(&url).await }
    });
    use_live().on(&[live::HOSTS], 30, move || reload.update(|n| *n += 1));
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <PageHeader title="Containers" subtitle="Docker containers on active hosts, from their latest inventory. Read-only."/>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search container, image, project or host"/>
            <FilterDropdown label="Status" value=status offset=offset options=options(&[
                ("", "All containers"), ("problem", "With a problem"), ("running", "Running"), ("stopped", "Stopped")])/>
        </div>
        <DataTable label="Containers" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            {head(true)}
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 7,
                    "No containers. Hosts report them when Docker is installed and the agent is up to date.", |c| row(c, true))}
            </tbody>
        </DataTable>
    }
}

/// The Docker tab of a host.
#[component]
pub fn DockerTab(id: String) -> impl IntoView {
    let data = LocalResource::new(move || {
        let url = format!("/hosts/{}/docker", api::enc(&id));
        async move { api::get::<HostDocker>(&url).await }
    });
    move || {
        match data.get() {
        Some(Ok(d)) if d.reported_at.is_none() => view! {
            <section class="card"><EmptyState icon="container" title="No Docker reported"
                text="Docker is not installed on this host, or the host runs an older agent."/></section>
        }
        .into_any(),
        Some(Ok(d)) => {
            let running = d.containers.iter().filter(|c| c.state == "running").count();
            let problems = d.containers.iter().filter(|c| c.problem).count();
            let problem_tone = if problems > 0 { "bad" } else { "" };
            let unused: Vec<_> = d.images.iter().filter(|i| i.containers == 0).collect();
            let unused_size: i64 = unused.iter().map(|i| i.size_bytes).sum();
            view! {
                {d.error.clone().map(|e| view! {
                    <div class="notice warn">{format!("Docker did not answer the last time, so this list may be out of date: {e}")}</div>
                })}
                <p class="muted">{d.version.clone().map(|v| format!("Docker {v}. "))}"Reported "{ago(d.reported_at.as_deref())}"."</p>
                <div class="tiles">
                    <StatCard icon="container" label="Running" value=Some(running.to_string()) tone="ok"/>
                    <StatCard icon="alert" label="With a problem" value=Some(problems.to_string()) tone=problem_tone/>
                    <StatCard icon="layers" label="Images" value=Some(d.images.len().to_string())/>
                    <StatCard icon="disk" label="Images without a container" value=Some(unused.len().to_string())
                        hint=format!("up to {}", bytes(u64::try_from(unused_size).unwrap_or(0)))/>
                </div>
                <h2 class="section-title">"Containers"</h2>
                <DataTable label="Containers">
                    {head(false)}
                    <tbody>{table_rows(Some(Ok::<_, api::ApiError>(d.containers)), 6, "No containers.", |c| row(c, false))}</tbody>
                </DataTable>
                <h2 class="section-title">"Images"</h2>
                <DataTable label="Images">
                    <thead><tr><th scope="col">"Image"</th><th scope="col" class="hide-sm">"Id"</th>
                        <th scope="col" class="num">"Size"</th><th scope="col">"Built"</th><th scope="col" class="num">"Containers"</th></tr></thead>
                    <tbody>{table_rows(Some(Ok::<_, api::ApiError>(d.images)), 5, "No images.", |i| view! {
                        <tr>
                            <td>{if i.tags.is_empty() { view! { <span class="muted">"No tag"</span> }.into_any() }
                                else { i.tags.iter().map(|t| view! { <div><code>{t.clone()}</code></div> }).collect_view().into_any() }}</td>
                            <td class="hide-sm"><code>{short_id(&i.image_id)}</code></td>
                            <td class="num">{bytes(u64::try_from(i.size_bytes).unwrap_or(0))}</td>
                            <td class="muted">{ago(i.created_at.as_deref())}</td>
                            <td class="num">{i.containers}</td>
                        </tr>
                    })}</tbody>
                </DataTable>
            }
            .into_any()
        }
        Some(Err(e)) => crate::components::error_box(&e),
        None => crate::components::loading_block(),
    }
    }
}
