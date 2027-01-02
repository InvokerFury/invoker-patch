//! Hosts: the fleet list, one host with its tabs, and host groups.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_navigate, use_params_map, use_query_map};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, FilterCheck, FilterDropdown, Icon, Menu,
    PageHeader, Pager, SearchInput, SortTh, StatCard, TabNavigation, ago, badge, capital,
    error_box, humanize, loading_block, options, severity_badge, stat_skeletons, table_rows,
    thousands, use_shell, use_toasts,
};
use crate::live::{self, every, every_idle, use_live};
use crate::pages::distro_options;
use crate::pages::integrations::ExternalTab;
use crate::pages::runbooks::run_href;
use crate::pages::vulns::{VulnerabilitiesTab, host_risk_cell};
use crate::time::{full_time, heading, short_date, short_time};
use crate::types::{
    AvailableUpdate, CreatedEnrollmentToken, FleetSummary, HealthCheck, Host, HostDetail,
    HostGroup, HostIdentity, HostRepository, HostService, HostServices, InstalledPackage,
    PackageChange, Page,
};

const PAGE: i64 = 50;

pub fn state_badge(state: &str) -> AnyView {
    match state {
        "online" => badge("badge ok", "Online"),
        "revoked" => badge("badge bad", "Revoked"),
        "offline" => badge("badge warn", "Offline"),
        other => badge("badge", capital(other)),
    }
}

fn opt(s: &Option<String>) -> String {
    s.clone().unwrap_or_else(|| "—".into())
}

pub(crate) fn bytes(n: u64) -> String {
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
        None => view! { <span class="muted">"Not reported"</span> }.into_any(),
        Some("ok") if h.update_count == 0 => badge("badge ok", "Up to date"),
        Some("ok") => thousands(h.update_count.into()).into_any(),
        Some(other) => {
            let title = h.updates_error.clone().unwrap_or_default();
            view! { <span class="badge warn" title=title>{humanize(other)}</span> }.into_any()
        }
    }
}

fn security_cell(h: &Host) -> AnyView {
    match h.updates_state.as_deref() {
        Some("ok") if h.security_update_count > 0 => {
            badge("badge bad", thousands(h.security_update_count.into()))
        }
        Some("ok") => "0".into_any(),
        _ => view! { <span class="muted">"—"</span> }.into_any(),
    }
}

fn maintenance_badge(h: &Host) -> Option<AnyView> {
    let until = full_time(h.maintenance_until.as_deref()?);
    Some(
        view! { <span class="badge info" title=format!("Until {until}")>"In maintenance"</span> }
            .into_any(),
    )
}

/// Only when a person should look; `None` for a healthy host.
fn identity_badge(health: Option<&str>) -> Option<AnyView> {
    match health? {
        "conflict" => Some(badge("badge bad", "Identity conflict")),
        "warning" => Some(badge("badge warn", "Shared identity")),
        _ => None,
    }
}

fn support_badges(h: &Host) -> AnyView {
    let ends = h.os_support_ends.clone().unwrap_or_default();
    let os = match h.os_support.as_deref() {
        Some("ended") => Some(("badge bad", "OS support ended", ends)),
        Some("ending_soon") => Some(("badge warn", "OS support ending", ends)),
        _ => None,
    };
    let modules = h
        .retired_modules
        .iter()
        .map(|m| {
            view! { <span class="badge warn" title=format!("Retired {}", m.retired_on)>{m.module.clone()} " retired"</span> }
        })
        .collect_view();
    view! {
        {os.map(|(class, label, ends)| view! { <span class=class title=ends>{label}</span> })}
        " " {modules}
    }
    .into_any()
}

fn support_detail(h: &Host) -> AnyView {
    let ends = h.os_support_ends.clone().unwrap_or_default();
    let mut text = match h.os_support.as_deref() {
        Some("ended") => format!("Ended {ends}"),
        Some(_) => format!("Until {ends}"),
        None => "No support dates for this release".to_owned(),
    };
    if h.os_support.as_deref() != Some("supported")
        && let (Some(p), Some(until)) = (&h.os_extended_program, &h.os_extended_ends)
    {
        text.push_str(&format!("; {p} until {until}, if subscribed"));
    }
    view! { {text} " " {support_badges(h)} }.into_any()
}

fn summary_tiles(s: &FleetSummary) -> AnyView {
    let n = |v: i64| Some(thousands(v));
    let tone = |v: i64, t: &'static str| if v > 0 { t } else { "" };
    view! {
        <div class="tiles">
            <StatCard icon="server" label="Total hosts" value=n(s.total) tone="accent" href="/hosts"/>
            <StatCard icon="wifi" label="Online" value=n(s.online) tone=tone(s.online, "ok") href="/hosts?state=online"/>
            <StatCard icon="wifi-off" label="Offline" value=n(s.offline) tone=tone(s.offline, "bad") href="/hosts?state=offline"/>
            <StatCard icon="shield-alert" label="With security updates" value=n(s.with_security_updates)
                tone=tone(s.with_security_updates, "bad") href="/hosts?security=1"/>
            <StatCard icon="power" label="Reboot required" value=n(s.reboot_required) tone=tone(s.reboot_required, "warn") href="/hosts?reboot=1"/>
            <StatCard icon="clock" label="Past end of support" value=n(s.end_of_life) tone=tone(s.end_of_life, "high") href="/hosts?eol=1"
                title="Operating system or module stream past the end of vendor support"/>
        </div>
    }
    .into_any()
}

#[component]
pub fn HostsPage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let toasts = use_toasts();
    let query = use_query_map();
    let navigate = use_navigate();
    let search = RwSignal::new(String::new());
    let state = RwSignal::new(String::new());
    let updates = RwSignal::new(String::new());
    let os = RwSignal::new(String::new());
    let reboot = RwSignal::new(false);
    let security = RwSignal::new(false);
    let eol = RwSignal::new(false);
    let vulnerable = RwSignal::new(false);
    let identity = RwSignal::new(false);
    let sort = RwSignal::new("hostname".to_owned());
    let group = RwSignal::new(String::new());
    let environment = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let selected = RwSignal::new(Vec::<String>::new());
    // Links such as `/hosts?state=offline` also apply while this page is open.
    let apply = move || {
        query.with(|q| {
            let text = |k: &str| q.get(k).unwrap_or_default();
            let flag = |k: &str| q.get(k).is_some_and(|v| v == "1");
            state.set(text("state"));
            updates.set(text("updates"));
            os.set(text("os"));
            group.set(text("group"));
            environment.set(text("environment"));
            sort.set(q.get("sort").unwrap_or_else(|| "hostname".into()));
            reboot.set(flag("reboot"));
            security.set(flag("security"));
            eol.set(flag("eol"));
            vulnerable.set(flag("vulnerable"));
            identity.set(flag("identity"));
            offset.set(0);
        });
    };
    // Already for the first request: a change before it is answered is lost.
    untrack(apply);
    Effect::new(apply);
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
    let show_risk = session.can("vulnerabilities.read");
    let can_plan = session.can("patches.plan");
    let can_write = session.can("hosts.write");
    let can_select = can_plan || can_write;
    let cols = 12 + usize::from(show_risk) + usize::from(can_select);

    // One request per change, however many filters a link sets at once.
    let url = Memo::new(move |_| {
        let mut url = format!(
            "/hosts?limit={PAGE}&offset={}&sort={}",
            offset.get(),
            api::enc(&sort.get())
        );
        let mut text = |key: &str, v: String| {
            if !v.is_empty() {
                url.push_str(&format!("&{key}={}", api::enc(&v)));
            }
        };
        text("search", search.get());
        text("state", state.get());
        text("updates", updates.get());
        text("os_distro", os.get());
        text("group_id", group.get());
        text("environment", environment.get());
        for (key, on) in [
            ("reboot_required", reboot.get()),
            ("security_updates", security.get()),
            ("end_of_life", eol.get()),
            ("vulnerable", vulnerable.get()),
            ("identity_problem", identity.get()),
        ] {
            if on {
                url.push_str(&format!("&{key}=true"));
            }
        }
        url
    });
    Effect::new(move || {
        url.track();
        selected.set(vec![]);
    });
    let reload = RwSignal::new(0u32);
    let again = move || reload.update(|n| *n += 1);
    use_live().on(&[live::HOSTS, live::VULNERABILITIES], 15, again);
    // Heartbeats are not announced.
    every(60, again);
    let hosts = LocalResource::new(move || {
        let url = url.get();
        reload.track();
        async move { api::get::<Page<Host>>(&url).await }
    });
    let items = move || {
        hosts
            .get()
            .and_then(Result::ok)
            .map(|p| p.items)
            .unwrap_or_default()
    };
    // Never keep a host selected that a refresh took off the page.
    Effect::new(move || {
        if let Some(Ok(p)) = hosts.get() {
            let gone = |id: &String| !p.items.iter().any(|h| h.id == *id);
            if selected.with_untracked(|s| s.iter().any(gone)) {
                selected.update(|s| s.retain(|id| !gone(id)));
            }
        }
    });
    let total = Signal::derive(move || hosts.get().and_then(Result::ok).map_or(0, |p| p.total));
    let filtered = move || {
        let u = url.get();
        u.contains("&search=") || u.matches('&').count() > 2
    };
    let clear = {
        let navigate = navigate.clone();
        move |_| {
            for s in [search, state, updates, os, group, environment] {
                s.set(String::new());
            }
            for s in [reboot, security, eol, vulnerable, identity] {
                s.set(false);
            }
            offset.set(0);
            navigate("/hosts", Default::default());
        }
    };
    // The inventory report covers the same group, environment and system.
    let export = move || {
        let mut u = "/api/v1/reports/inventory?format=csv".to_owned();
        for (k, v) in [
            ("group_id", group.get()),
            ("environment", environment.get()),
            ("os_distro", os.get()),
        ] {
            if !v.is_empty() {
                u.push_str(&format!("&{k}={}", api::enc(&v)));
            }
        }
        u
    };
    let plan = move |_| {
        navigate(
            &format!(
                "/patching?new=security&hosts={}",
                selected.get_untracked().join(",")
            ),
            Default::default(),
        );
    };
    let reassess = move |_| {
        let ids = selected.get_untracked();
        spawn_local(async move {
            let (mut done, mut failed) = (0, None);
            for id in &ids {
                match api::send::<(), ()>("POST", &format!("/hosts/{}/assess", api::enc(id)), None)
                    .await
                {
                    Ok(()) => done += 1,
                    Err(e) => failed = Some(e.message),
                }
            }
            if done > 0 {
                toasts.ok(format!("Reassessment queued for {done} host(s)."));
            }
            if let Some(e) = failed {
                toasts.error(format!("{} host(s) were not queued: {e}", ids.len() - done));
            }
            selected.set(vec![]);
        });
    };

    view! {
        <PageHeader title="Hosts" subtitle="Linux servers with an enrolled agent.">
            <a class="button" href="/host-groups"><Icon name="layers" class="icon sm"/>"Groups"</a>
            <Show when=move || session.can("reports.read")>
                <a class="button" href=export download="" title="Uses the group, environment and system filters">
                    <Icon name="download" class="icon sm"/>"Export CSV"</a>
            </Show>
            <Show when=move || session.can("agents.enroll")>
                <a class="button primary" href="/enroll"><Icon name="plus" class="icon sm"/>"Add host"</a>
            </Show>
        </PageHeader>
        {move || match shell.hosts.get() {
            Some(s) => summary_tiles(&s),
            None => stat_skeletons(6),
        }}
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search hostname or IP"/>
            <FilterDropdown label="State" value=state offset=offset options=options(&[
                ("", "All states"), ("online", "Online"), ("offline", "Offline"), ("failed_service", "With a failed service"), ("revoked", "Revoked")])/>
            <FilterDropdown label="Updates" value=updates offset=offset options=options(&[
                ("", "Any update status"), ("current", "Up to date"), ("pending", "Updates available"), ("problem", "Update check failed")])/>
            <FilterDropdown label="Operating system" value=os offset=offset options=distro_options()/>
            <FilterDropdown label="Group" value=group offset=offset options=Signal::derive(move || {
                let mut o = options(&[("", "All groups")]);
                o.extend(groups.get().unwrap_or_default().into_iter().map(|g| (g.id, g.name)));
                o
            })/>
            <FilterDropdown label="Environment" value=environment offset=offset options=Signal::derive(move || {
                let mut o = options(&[("", "All environments")]);
                o.extend(environments.get().unwrap_or_default().into_iter().map(|e| (e.clone(), capital(&e))));
                o
            })/>
            <FilterCheck label="Security updates" value=security offset=offset/>
            <FilterCheck label="Reboot required" value=reboot offset=offset/>
            <FilterCheck label="Past end of support" value=eol offset=offset/>
            <FilterCheck label="Identity problem" value=identity offset=offset/>
            {show_risk.then(|| view! { <FilterCheck label="Vulnerable" value=vulnerable offset=offset/> })}
            {move || filtered().then(|| view! { <button type="button" class="link" on:click=clear.clone()>"Clear filters"</button> })}
        </div>
        {move || (!selected.with(Vec::is_empty)).then(|| view! {
            <div class="bulk" role="region" aria-label="Bulk actions">
                <strong>{selected.with(Vec::len)}" selected"</strong>
                {can_plan.then(|| view! { <button type="button" class="small" on:click=plan.clone()><Icon name="wrench" class="icon sm"/>"Plan patch job"</button> })}
                {can_write.then(|| view! { <button type="button" class="ghost small" on:click=reassess><Icon name="shield" class="icon sm"/>"Reassess"</button> })}
                <button type="button" class="link" on:click=move |_| selected.set(vec![])>"Clear selection"</button>
            </div>
        })}
        <DataTable label="Hosts" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                {can_select.then(|| view! {
                    <th scope="col" class="sel"><input type="checkbox" aria-label="Select all hosts on this page"
                        prop:checked=move || { let n = items().iter().filter(|h| h.status != "revoked").count(); n > 0 && selected.with(Vec::len) == n }
                        on:change=move |e| selected.set(if event_target_checked(&e) {
                            items().into_iter().filter(|h| h.status != "revoked").map(|h| h.id).collect()
                        } else { vec![] })/></th>
                })}
                <SortTh sort=sort offset=offset key="hostname" label="Host"/>
                <th scope="col">"Status"</th>
                <th scope="col" class="hide-sm">"IP address"</th>
                <SortTh sort=sort offset=offset key="os" label="Operating system"/>
                <SortTh sort=sort offset=offset key="agent_version" label="Agent" class="hide-lg"/>
                <SortTh sort=sort offset=offset key="updates" label="Updates" class="num"/>
                <SortTh sort=sort offset=offset key="security" label="Security"/>
                {show_risk.then(|| view! { <SortTh sort=sort offset=offset key="risk" label="Risk" class="hide-md"/> })}
                <th scope="col" class="hide-md">"Reboot"</th>
                <SortTh sort=sort offset=offset key="last_seen" label="Heartbeat"/>
                <SortTh sort=sort offset=offset key="last_inventory" label="Inventory" class="hide-lg"/>
                <th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || {
                    let empty = if filtered() { "No hosts match these filters." } else { "No hosts yet. Use Add host to enroll the first one." };
                    table_rows(hosts.get().map(|r| r.map(|p| p.items)), cols, empty, move |h| host_row(&h, show_risk, can_select, can_plan, selected))
                }}
            </tbody>
        </DataTable>
    }
}

fn host_row(
    h: &Host,
    show_risk: bool,
    can_select: bool,
    can_plan: bool,
    selected: RwSignal<Vec<String>>,
) -> AnyView {
    let href = format!("/hosts/{}", h.id);
    let (a, b) = (h.id.clone(), h.id.clone());
    let active = h.status != "revoked";
    let ip = match h.ip_addresses.as_slice() {
        [] => "—".to_owned(),
        [one] => one.clone(),
        [one, rest @ ..] => format!("{one} +{}", rest.len()),
    };
    let menu_label = format!("Actions for {}", h.hostname);
    let (h1, id) = (href.clone(), h.id.clone());
    view! {
        <tr>
            {can_select.then(|| view! {
                <td class="sel"><input type="checkbox" disabled=!active aria-label=format!("Select {}", h.hostname)
                    prop:checked=move || selected.with(|s| s.contains(&a))
                    on:change=move |_| selected.update(|s| match s.iter().position(|x| *x == b) {
                        Some(i) => { s.remove(i); }
                        None => s.push(b.clone()),
                    })/></td>
            })}
            <td>
                <a href=href.clone()>{h.hostname.clone()}</a>
                <div class="tags">
                    {h.environment.clone().map(|e| view! { <span class="tag env">{e}</span> })}
                    {h.group_names.iter().map(|g| view! { <span class="tag">{g.clone()}</span> }).collect_view()}
                </div>
            </td>
            <td>{state_badge(h.state())}{maintenance_badge(h).map(|b| view! { <div>{b}</div> })}
                {identity_badge(h.identity_health.as_deref()).map(|b| view! { <div><a href=format!("{href}?tab=identity")>{b}</a></div> })}</td>
            <td class="hide-sm nowrap" title=h.ip_addresses.join(", ")>{ip}</td>
            <td>{opt(&h.os_name)}<div class="tags">{support_badges(h)}</div></td>
            <td class="hide-lg">{h.agent_version.clone()}</td>
            <td class="num">{update_cell(h)}</td>
            <td>{security_cell(h)}</td>
            {show_risk.then(|| view! { <td class="hide-md">{host_risk_cell(h)}</td> })}
            <td class="hide-md">{if h.reboot_required { badge("badge warn", "Required") } else { view! { <span class="muted">"No"</span> }.into_any() }}</td>
            <td>{ago(h.last_seen_at.as_deref())}</td>
            <td class="hide-lg">{ago(h.last_inventory_at.as_deref())}</td>
            <td class="right">
                <Menu label=Signal::derive(move || menu_label.clone()) button_class="icon-btn"
                    trigger=ViewFn::from(|| view! { <Icon name="more"/> })>
                    <a class="menu-item" href=h1.clone()><Icon name="server" class="icon sm"/>"View host"</a>
                    {show_risk.then(|| view! { <a class="menu-item" href=format!("{h1}?tab=vulnerabilities")><Icon name="shield-alert" class="icon sm"/>"Vulnerabilities"</a> })}
                    {(can_plan && active).then(|| view! { <a class="menu-item" href=format!("/patching?new=security&hosts={id}")><Icon name="wrench" class="icon sm"/>"Plan patch job"</a> })}
                </Menu>
            </td>
        </tr>
    }
    .into_any()
}

// ------------------------------------------------------------- host detail

#[component]
pub fn HostDetailPage() -> impl IntoView {
    let params = use_params_map();
    let id = Memo::new(move |_| params.with(|p| p.get("id").unwrap_or_default()));
    let reload = RwSignal::new(0u32);
    let session = use_session();
    let shell = use_shell();
    let query = use_query_map();
    let tab = RwSignal::new("overview".to_owned());
    let tabs = {
        let mut t: Vec<(&'static str, String)> = vec![
            ("overview", "Overview".into()),
            ("updates", "Updates".into()),
        ];
        if session.can("metrics.read") {
            t.push(("metrics", "Metrics".into()));
        }
        if session.can("vulnerabilities.read") {
            t.push(("vulnerabilities", "Vulnerabilities".into()));
        }
        t.extend([
            ("packages", "Packages".to_owned()),
            ("history", "Package history".to_owned()),
            ("repositories", "Repositories".to_owned()),
            ("services", "Services".to_owned()),
            ("docker", "Docker".to_owned()),
        ]);
        if session.can("vulnerabilities.read") {
            t.push(("benchmark", "CIS benchmark".into()));
        }
        t.extend([
            ("system", "System".to_owned()),
            ("identity", "Identity".to_owned()),
            ("monitoring", "Monitoring & security".to_owned()),
        ]);
        t
    };
    let known: Vec<&'static str> = tabs.iter().map(|(k, _)| *k).collect();
    Effect::new(move || {
        id.track();
        let want = query.with(|q| q.get("tab")).unwrap_or_default();
        tab.set(if known.contains(&want.as_str()) {
            want
        } else {
            "overview".into()
        });
    });
    // What an alert is about, such as a service: filters the tab it links to.
    let find = move |tab: &str| {
        query.with(|q| {
            q.get("find")
                .filter(|_| q.get("tab").as_deref() == Some(tab))
                .unwrap_or_default()
        })
    };
    let detail = LocalResource::new(move || {
        let id = id.get();
        reload.track();
        async move { api::get::<HostDetail>(&format!("/hosts/{}", api::enc(&id))).await }
    });
    Effect::new(move || {
        if let Some(Ok(d)) = detail.get() {
            shell.crumb.set(Some(d.host.hostname));
        }
    });
    let again = move || reload.update(|n| *n += 1);
    use_live().on(&[live::HOSTS, live::VULNERABILITIES], 10, again);
    // Nothing is announced when heartbeats stop, so without this an open page
    // would show a host online for ever.
    every_idle(30, again);

    view! {
        <p class="back"><a href="/hosts"><Icon name="arrow-left" class="icon sm"/>"All hosts"</a></p>
        {move || match detail.get() {
            None => loading_block(),
            Some(Err(e)) => view! { <h1>"Host"</h1>{error_box(&e)} }.into_any(),
            Some(Ok(d)) => view! { <HostHeader h=d.host reload=reload tab=tab/> }.into_any(),
        }}
        <TabNavigation tabs=Signal::derive(move || tabs.clone()) active=tab label="Host sections"/>
        {move || {
            let id = id.get();
            match tab.get().as_str() {
                "updates" => view! { <UpdatesTab id=id/> }.into_any(),
                "vulnerabilities" => view! { <VulnerabilitiesTab id=id find=find("vulnerabilities") detail=detail reload=reload/> }.into_any(),
                "packages" => view! { <PackagesTab id=id/> }.into_any(),
                "history" => view! { <ChangesTab id=id/> }.into_any(),
                "repositories" => view! { <ReposTab id=id detail=detail/> }.into_any(),
                "services" => view! { <ServicesTab id=id find=find("services")/> }.into_any(),
                "metrics" => view! { <crate::pages::aiops::MetricsTab id=id/> }.into_any(),
                "docker" => view! { <crate::pages::docker::DockerTab id=id/> }.into_any(),
                "benchmark" => view! { <crate::pages::benchmarks::BenchmarkTab id=id/> }.into_any(),
                "system" => view! { <FactsTab detail=detail/> }.into_any(),
                "identity" => view! { <IdentityTab id=id detail=detail reload=reload/> }.into_any(),
                "monitoring" => view! { <ExternalTab id=id/> }.into_any(),
                _ => view! { <OverviewTab detail=detail tab=tab/> }.into_any(),
            }
        }}
    }
}

#[component]
fn HostHeader(h: Host, reload: RwSignal<u32>, tab: RwSignal<String>) -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let shell = use_shell();
    let confirming = RwSignal::new(false);
    let id = StoredValue::new(h.id.clone());
    let active = h.status != "revoked";
    let can_revoke = active && session.can("agents.enroll");
    let can_plan = active && session.can("patches.plan");
    let can_run = active && session.can("runbooks.run");
    let can_ask = active && session.can("ai.use");
    let can_assess = active && session.can("hosts.write");
    let can_maintain = active
        && session.can("maintenance.write")
        && session.can("metrics.read")
        && !session.limited();
    let maintain = format!("/maintenance?host={}&name={}", h.id, api::enc(&h.hostname));
    let post = move |action: &'static str, done: &'static str| {
        spawn_local(async move {
            match api::send::<(), ()>("POST", &format!("/hosts/{}/{action}", id.get_value()), None)
                .await
            {
                Ok(()) => {
                    toasts.ok(done);
                    reload.update(|n| *n += 1);
                    shell.refresh();
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let ip = h
        .ip_addresses
        .first()
        .cloned()
        .unwrap_or_else(|| "No address reported".into());
    let hostname = h.hostname.clone();
    view! {
        <div class="page-head">
            <div>
                <h1 class="host-title">{h.hostname.clone()}{state_badge(h.state())}{maintenance_badge(&h)}{identity_badge(h.identity_health.as_deref())}
                    {h.environment.clone().map(|e| view! { <span class="tag env">{e}</span> })}</h1>
                <div class="facts-line">
                    <span><Icon name="server" class="icon sm"/>{h.os_name.clone().unwrap_or_else(|| "System not reported".into())}</span>
                    <span title=h.ip_addresses.join(", ")><Icon name="globe" class="icon sm"/>{ip}</span>
                    <span><Icon name="cpu" class="icon sm"/>"Agent "{h.agent_version.clone()}</span>
                    <span><Icon name="activity" class="icon sm"/>"Heartbeat "{ago(h.last_seen_at.as_deref())}</span>
                </div>
            </div>
            <div class="page-actions">
                <button type="button" class="ghost" on:click=move |_| reload.update(|n| *n += 1)><Icon name="refresh" class="icon sm"/>"Refresh"</button>
                {can_ask.then(|| view! { <a class="button ghost" href=format!("/ai?host={}", id.get_value())>
                    <Icon name="sparkle" class="icon sm"/>"Diagnose"</a> })}
                {can_run.then(|| view! { <a class="button ghost" href=run_href(Some(&id.get_value()), None, None)>
                    <Icon name="play" class="icon sm"/>"Run runbook"</a> })}
                {can_plan.then(|| view! { <a class="button primary" href=format!("/patching?new=security&hosts={}", id.get_value())>
                    <Icon name="wrench" class="icon sm"/>"Plan patch job"</a> })}
                {(can_revoke || can_assess || can_maintain).then(|| view! {
                    <Menu label=Signal::derive(|| "More host actions".to_owned()) button_class="ghost"
                        trigger=ViewFn::from(|| view! { <Icon name="more"/> })>
                        {can_maintain.then(|| view! { <a class="menu-item" href=maintain.clone()>
                            <Icon name="wrench" class="icon sm"/>"Plan maintenance"</a> })}
                        {can_assess.then(|| view! {
                            <button type="button" class="menu-item" on:click=move |_| post("assess", "Reassessment queued. Results appear within a minute.")>
                                <Icon name="shield" class="icon sm"/>"Reassess vulnerabilities"</button>
                            <button type="button" class="menu-item" on:click=move |_| tab.set("vulnerabilities".into())>
                                <Icon name="layers" class="icon sm"/>"Edit criticality and groups"</button>
                        })}
                        {can_revoke.then(|| view! {
                            <div class="menu-sep"></div>
                            <button type="button" class="menu-item danger" on:click=move |_| confirming.set(true)>
                                <Icon name="x" class="icon sm"/>"Revoke agent"</button>
                        })}
                    </Menu>
                })}
            </div>
        </div>
        <ConfirmDialog open=confirming title="Revoke this agent?" confirm="Revoke agent" danger=true
            on_confirm=move |()| post("revoke", "Agent revoked.")>
            <p>{hostname.clone()}" is cut off immediately. It must be enrolled again with a new token before it can report or be patched."</p>
        </ConfirmDialog>
    }
}

#[component]
fn OverviewTab(
    detail: LocalResource<Result<HostDetail, api::ApiError>>,
    tab: RwSignal<String>,
) -> impl IntoView {
    let show_risk = use_session().can("vulnerabilities.read");
    let go = move |t: &'static str| move |_| tab.set(t.into());
    move || {
        detail.get().and_then(Result::ok).map(|d| {
            let h = d.host.clone();
            let pending = d.health.get("spooled_reports").and_then(|v| v.as_u64());
            let agent_error = d.health.get("last_error").and_then(|v| v.as_str()).map(str::to_owned);
            let healthy = match (h.state(), &agent_error) {
                ("online", None) => badge("badge ok", "Healthy"),
                ("online", Some(_)) => badge("badge warn", "Reporting an error"),
                ("revoked", _) => badge("badge bad", "Revoked"),
                _ => badge("badge warn", "Not reachable"),
            };
            let ok = h.updates_state.as_deref() == Some("ok");
            let n = |v: i32| Some(thousands(v.into()));
            view! {
                <div class="tiles">
                    <StatCard icon="package" label="Installed packages" value=n(h.package_count) tone="accent"/>
                    <StatCard icon="download" label="Available updates" value=if ok { n(h.update_count) } else { None }
                        tone={if h.update_count > 0 { "warn" } else { "ok" }}/>
                    <StatCard icon="shield-alert" label="Security updates" value=if ok { n(h.security_update_count) } else { None }
                        tone={if h.security_update_count > 0 { "bad" } else { "ok" }}/>
                    {show_risk.then(|| {
                        let assessed = h.assessment_state.as_deref() == Some("ok");
                        view! { <StatCard icon="bug" label="Open CVEs" value=if assessed { n(h.cve_count) } else { None }
                            tone={if h.risk_critical_count > 0 { "bad" } else if h.cve_count > 0 { "high" } else { "ok" }}
                            hint=if assessed { format!("{} past target", h.sla_overdue_count) } else { "not assessed".into() }/> }
                    })}
                    <StatCard icon="power" label="Reboot" value=Some(if h.reboot_required { "Required" } else { "Not needed" }.to_owned())
                        tone=if h.reboot_required { "warn" } else { "ok" }/>
                    <StatCard icon="refresh" label="Services to restart" value=h.services_to_restart.map(|c| c.to_string())
                        tone={if h.services_to_restart.unwrap_or(0) > 0 { "warn" } else { "ok" }}
                        hint={match h.services_to_restart {
                            None => "not checked",
                            Some(0) => "none",
                            Some(_) => "running old code",
                        }}/>
                </div>
                <div class="grid">
                    <section class="card">
                        <div class="card-head"><h2><Icon name="server"/>"System"</h2>
                            <button type="button" class="link small more" on:click=go("system")>"Hardware and disks"</button></div>
                        <dl>
                            <dt>"Operating system"</dt><dd>{opt(&h.os_name)}</dd>
                            <dt>"Vendor support"</dt><dd>{support_detail(&h)}</dd>
                            <dt>"Kernel"</dt><dd><code>{opt(&h.kernel_version)}</code></dd>
                            <dt>"Architecture"</dt><dd>{opt(&h.architecture)}</dd>
                            <dt>"Package manager"</dt><dd>{opt(&h.package_manager)}</dd>
                            <dt>"Repository data"</dt><dd>{freshness(&h)}</dd>
                        </dl>
                    </section>
                    <section class="card">
                        <div class="card-head"><h2><Icon name="cpu"/>"Agent"</h2></div>
                        <dl>
                            <dt>"Health"</dt><dd>{healthy}</dd>
                            <dt>"Version"</dt><dd>{h.agent_version.clone()}</dd>
                            <dt>"Enrolled"</dt><dd>{full_time(&h.enrolled_at)}</dd>
                            <dt>"Last heartbeat"</dt><dd>{ago(h.last_seen_at.as_deref())}</dd>
                            <dt>"Last inventory"</dt><dd>{ago(h.last_inventory_at.as_deref())}</dd>
                            <dt>"Pending reports"</dt><dd>{pending.map_or_else(|| "Not reported".to_owned(), |p| p.to_string())}</dd>
                        </dl>
                        {agent_error.map(|e| view! { <p class="error" style:margin="1rem 0 0">"Last agent error: "{e}</p> })}
                    </section>
                </div>
            }
        })
    }
}

/// Age of the host's repository metadata; older than 7 days is flagged.
fn freshness(h: &Host) -> AnyView {
    let Some(ts) = h.updates_refreshed_at.clone() else {
        return view! { <span class="muted">"unknown"</span> }.into_any();
    };
    let now = String::from(js_sys::Date::new_0().to_iso_string());
    let age_days = (js_sys::Date::parse(&now) - js_sys::Date::parse(&ts)) / 86_400_000.0;
    let label = full_time(&ts);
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
    let kind = RwSignal::new("false".to_owned());
    let offset = RwSignal::new(0i64);
    let host = StoredValue::new(id.clone());
    let can_plan = use_session().can("patches.plan");
    let ups = LocalResource::new(move || {
        let url = format!(
            "/hosts/{}/updates?search={}&security={}&limit={PAGE}&offset={}",
            api::enc(&id),
            api::enc(&search.get()),
            kind.get(),
            offset.get()
        );
        async move { api::get::<Page<AvailableUpdate>>(&url).await }
    });
    let total = Signal::derive(move || ups.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search updates"/>
            <FilterDropdown label="Type" value=kind offset=offset options=options(&[("false", "All updates"), ("true", "Security only")])/>
            <span class="grow"></span>
            {can_plan.then(|| view! { <a class="button" href=format!("/patching?new=security&hosts={}", host.get_value())>"Plan a job for these"</a> })}
        </div>
        <DataTable label="Available updates" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Package"</th><th scope="col">"Installed"</th><th scope="col">"Available"</th>
                <th scope="col">"Type"</th><th scope="col" class="hide-md">"Advisories"</th>
                <th scope="col" class="hide-lg">"Repository"</th><th scope="col" class="hide-md">"Waiting since"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(ups.get().map(|r| r.map(|p| p.items)), 7, "No updates available.", |u| view! {
                    <tr>
                        <td><strong>{u.name.clone()}</strong>" "<span class="muted small">{u.arch.clone()}</span></td>
                        <td><code>{u.installed_version.clone().unwrap_or_else(|| "new package".into())}</code></td>
                        <td><code>{u.version.clone()}</code></td>
                        <td class="nowrap">{if u.is_security { badge("badge bad", "Security") } else { badge("badge", "Other") }}
                            {u.severity.clone().map(|s| view! { " "{severity_badge(Some(&s))} })}</td>
                        <td class="hide-md">{if u.advisory_ids.is_empty() { "—".into() } else { u.advisory_ids.join(", ") }}</td>
                        <td class="hide-lg">{opt(&u.repository)}</td>
                        <td class="hide-md">{ago(Some(&u.first_seen_at))}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

#[component]
fn PackagesTab(id: String) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let pkgs = LocalResource::new(move || {
        let url = format!(
            "/hosts/{}/packages?search={}&limit={PAGE}&offset={}",
            api::enc(&id),
            api::enc(&search.get()),
            offset.get()
        );
        async move { api::get::<Page<InstalledPackage>>(&url).await }
    });
    let total = Signal::derive(move || pkgs.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <div class="toolbar"><SearchInput value=search offset=offset placeholder="Search packages"/></div>
        <DataTable label="Installed packages" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Package"</th><th scope="col">"Version"</th><th scope="col" class="hide-sm">"Arch"</th>
                <th scope="col" class="hide-md">"Source package"</th><th scope="col">{heading("Installed")}</th>
                <th scope="col" class="hide-md">"First seen"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(pkgs.get().map(|r| r.map(|p| p.items)), 6, "No packages match.", |p| view! {
                    <tr>
                        <td><strong>{p.name.clone()}</strong>{p.module.clone().map(|m| view! { " "<span class="tag">"module "{m}</span> })}</td>
                        <td><code>{p.evr()}</code></td>
                        <td class="hide-sm muted">{p.arch.clone()}</td>
                        <td class="hide-md">{opt(&p.source_name)}</td>
                        <td class="nowrap">{p.installed_at.as_deref().map_or_else(|| "—".into(), short_time)}</td>
                        <td class="hide-md">{ago(Some(&p.first_seen_at))}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

/// Package changes as a dated feed, newest first.
#[component]
fn ChangesTab(id: String) -> impl IntoView {
    let offset = RwSignal::new(0i64);
    let changes = LocalResource::new(move || {
        let url = format!(
            "/hosts/{}/package-changes?limit={PAGE}&offset={}",
            api::enc(&id),
            offset.get()
        );
        async move { api::get::<Page<PackageChange>>(&url).await }
    });
    let total = Signal::derive(move || changes.get().and_then(Result::ok).map_or(0, |p| p.total));
    let feed = |items: Vec<PackageChange>| {
        let mut day = String::new();
        items
            .into_iter()
            .map(|c| {
                let (d, time) = (short_date(&c.observed_at), crate::time::clock(&c.observed_at));
                let heading = (d != day).then(|| {
                    day = d.to_owned();
                    view! { <h3 class="day">{d.to_owned()}</h3> }
                });
                let (class, icon) = match c.change.as_str() {
                    "added" => ("badge info", "Installed"),
                    "upgraded" => ("badge ok", "Upgraded"),
                    "downgraded" => ("badge warn", "Downgraded"),
                    "removed" => ("badge bad", "Removed"),
                    _ => ("badge", "Changed"),
                };
                let versions = match (&c.from_evr, &c.to_evr) {
                    (Some(a), Some(b)) => format!("{a} → {b}"),
                    (Some(v), None) | (None, Some(v)) => v.clone(),
                    _ => String::new(),
                };
                view! {
                    {heading}
                    <ul class="list"><li>
                        <span class="muted small nowrap">{time.to_owned()}</span>
                        {badge(class, icon)}
                        <div class="grow"><strong>{c.name.clone()}</strong>" "<span class="muted small">{c.arch.clone()}</span>
                            <div class="muted small"><code>{versions}</code></div></div>
                    </li></ul>
                }
            })
            .collect_view()
    };
    view! {
        <section class="card">
            <div class="card-head"><h2>{heading("Package changes")}</h2></div>
            {move || match changes.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(p)) if p.items.is_empty() => view! {
                    <EmptyState icon="history" title="No changes yet"
                        text="Installed, upgraded, downgraded and removed packages appear here from the second inventory on."/>
                }.into_any(),
                Some(Ok(p)) => feed(p.items).into_any(),
            }}
            <Show when=move || { total.get() > PAGE }><Pager total=total offset=offset limit=PAGE/></Show>
        </section>
    }
}

#[component]
fn ReposTab(id: String, detail: LocalResource<Result<HostDetail, api::ApiError>>) -> impl IntoView {
    let repos = LocalResource::new(move || {
        let id = id.clone();
        async move {
            api::get::<Vec<HostRepository>>(&format!("/hosts/{}/repositories", api::enc(&id))).await
        }
    });
    view! {
        {move || detail.get().and_then(Result::ok).map(|d| view! {
            <p class="muted">"Metadata last refreshed on the host: "{freshness(&d.host)}</p>
        })}
        {move || match repos.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(l)) if l.is_empty() => view! { <section class="card"><EmptyState icon="repo" title="No repositories reported"/></section> }.into_any(),
            Some(Ok(l)) => view! {
                <div class="link-cards">
                    {l.into_iter().map(|r| {
                        let plain = r.url.as_deref().is_some_and(|u| u.starts_with("http://"));
                        view! {
                            <section class="card">
                                <div class="card-head"><h2>{r.name.clone()}</h2>
                                    {if r.enabled { badge("badge ok", "Enabled") } else { badge("badge", "Disabled") }}</div>
                                <p class="secret"><code>{opt(&r.url)}</code></p>
                                <span class="muted small"><code>{r.repo_id.clone()}</code></span>
                                {plain.then(|| view! { " "{badge("badge warn", "Plain HTTP")} })}
                            </section>
                        }
                    }).collect_view()}
                </div>
            }.into_any(),
        }}
    }
}

#[component]
fn ServicesTab(id: String, find: String) -> impl IntoView {
    let search = RwSignal::new(find);
    let host = StoredValue::new(id.clone());
    let can_plan = use_session().can("patches.plan");
    let reload = RwSignal::new(0u32);
    use_live().on(&[live::HOSTS], 5, move || reload.update(|n| *n += 1));
    let services = LocalResource::new(move || {
        reload.track();
        let id = id.clone();
        async move { api::get::<HostServices>(&format!("/hosts/{}/services", api::enc(&id))).await }
    });
    // Changes only with the services, so an open request form stays open when
    // the page loads its data again.
    let to_restart = Memo::new(
        move |was: Option<&Option<(Vec<HostService>, bool)>>| match services.get() {
            Some(Ok(s)) => {
                let can = s.can_restart;
                let outdated = s.services.into_iter().filter(|x| !replaced(x).is_empty());
                Some((outdated.collect(), can))
            }
            _ => was.cloned().flatten(),
        },
    );
    let rows = move || {
        let q = search.get().to_lowercase();
        services.get().map(|r| {
            r.map(|s| {
                s.services
                    .into_iter()
                    .filter(|x| {
                        x.name.to_lowercase().contains(&q)
                            || x.description.to_lowercase().contains(&q)
                    })
                    .collect::<Vec<_>>()
            })
        })
    };
    view! {
        <crate::pages::checks::HostChecks id=host.get_value()/>
        {move || match services.get() {
            Some(Ok(s)) if s.reported_at.is_none() => view! {
                <section class="card"><EmptyState icon="server" title="No services reported"
                    text="The host runs an older agent, or does not use systemd. Update the agent to see its services."/></section>
            }.into_any(),
            Some(Ok(s)) => {
                let failed = s.services.iter().filter(|x| x.state == "failed").count();
                let outdated = s.services.iter().filter(|x| !replaced(x).is_empty()).count();
                let checked = s.services.iter().any(|x| x.outdated_files.is_some());
                view! {
                    <p class="muted">{format!("{} running, {failed} failed. Reported ", s.services.len() - failed)}{ago(s.reported_at.as_deref())}"."
                        {(!checked).then_some(" Not checked for replaced files: this needs a newer agent.")}</p>
                    {(outdated > 0).then(|| view! {
                        <div class="notice warn">{format!("{outdated} running {} still {} files that an update replaced, so the old code stays active. Restart the listed services, or reboot the host.",
                            if outdated == 1 { "service" } else { "services" }, if outdated == 1 { "uses" } else { "use" })}</div>
                    })}
                }.into_any()
            }
            _ => ().into_any(),
        }}
        {move || to_restart.get().filter(|(s, _)| can_plan && !s.is_empty()).map(|(outdated, can_restart)| view! {
            <crate::pages::restarts::RequestRestart host=host.get_value() outdated can_restart/>
        })}
        <Show when=move || !matches!(services.get(), Some(Ok(HostServices { reported_at: None, .. })))>
            <div class="toolbar"><SearchInput value=search offset=RwSignal::new(0) placeholder="Search services"/></div>
            <DataTable label="Services">
                <thead><tr>
                    <th scope="col">"Service"</th><th scope="col">"Status"</th>
                    <th scope="col" class="hide-sm">"Description"</th><th scope="col">"Since"</th>
                </tr></thead>
                <tbody>
                    {move || table_rows(rows(), 4, "No services match.", |s| view! {
                        <tr>
                            <td><strong>{s.name.clone()}</strong>
                                {(!replaced(&s).is_empty()).then(|| view! {
                                    <div class="muted small">"Replaced: "{replaced(&s).join(", ")}</div>
                                })}</td>
                            <td>{if s.state == "failed" { badge("badge bad", "Failed") }
                                else if replaced(&s).is_empty() { badge("badge ok", "Running") }
                                else { badge("badge warn", "Restart needed") }}</td>
                            <td class="desc hide-sm">{s.description}</td>
                            <td class="muted">{ago(Some(&s.since))}</td>
                        </tr>
                    })}
                </tbody>
            </DataTable>
        </Show>
    }
}

/// Files the service still runs although an update replaced them.
fn replaced(s: &HostService) -> &[String] {
    s.outdated_files.as_deref().unwrap_or_default()
}

/// A used-space bar; red from 90 %, amber from 75 %.
fn usage(used: u64, total: u64) -> AnyView {
    if total == 0 {
        return view! { <span class="muted">"Not reported"</span> }.into_any();
    }
    let pct = used as f64 * 100.0 / total as f64;
    let class = if pct >= 90.0 {
        "bar tone-bad"
    } else if pct >= 75.0 {
        "bar tone-warn"
    } else {
        "bar"
    };
    view! {
        <div class="meter"><span class=class><span style:width=format!("{pct:.1}%")></span></span>
            <span class="nowrap">{format!("{pct:.0}% of {}", bytes(total))}</span></div>
    }
    .into_any()
}

#[component]
fn FactsTab(detail: LocalResource<Result<HostDetail, api::ApiError>>) -> impl IntoView {
    move || {
        detail.get().and_then(|r| r.ok()).map(|d| {
            let f = d.facts;
            let s = |v: &serde_json::Value| v.as_str().unwrap_or("").to_owned();
            let u = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
            let disks = f["disks"].as_array().cloned().unwrap_or_default();
            let memory = u(&f["memory_total_bytes"]);
            view! {
                <div class="grid">
                    <section class="card">
                        <div class="card-head"><h2><Icon name="cpu"/>"Hardware"</h2></div>
                        <dl>
                            <dt>"CPU"</dt><dd>{s(&f["cpu"]["model"])}</dd>
                            <dt>"Logical cores"</dt><dd>{u(&f["cpu"]["logical_cores"])}</dd>
                            <dt>"Memory in use"</dt><dd>{usage(memory.saturating_sub(u(&f["memory_available_bytes"])), memory)}</dd>
                            <dt>"Uptime"</dt><dd>{format!("{:.1} days", u(&f["uptime_secs"]) as f64 / 86400.0)}</dd>
                        </dl>
                    </section>
                    <section class="card">
                        <div class="card-head"><h2><Icon name="globe"/>"Identity and network"</h2></div>
                        <dl>
                            <dt>"FQDN"</dt><dd>{opt(&d.host.fqdn)}</dd>
                            <dt>"IP addresses"</dt><dd>{if d.host.ip_addresses.is_empty() { "—".into() } else { d.host.ip_addresses.join(", ") }}</dd>
                            <dt>"Machine ID"</dt><dd><code>{d.machine_id.clone()}</code></dd>
                            <dt>"Host ID"</dt><dd><code>{d.host.id.clone()}</code></dd>
                        </dl>
                    </section>
                </div>
                <DataTable label="File systems">
                    <thead><tr><th scope="col">"Mounted on"</th><th scope="col">"File system"</th><th scope="col">"Used"</th><th scope="col" class="num">"Free"</th></tr></thead>
                    <tbody>
                        {if disks.is_empty() {
                            view! { <tr><td colspan="4"><EmptyState icon="disk" title="No file systems reported"/></td></tr> }.into_any()
                        } else {
                            disks.into_iter().map(|dk| {
                                let (total, free) = (u(&dk["total_bytes"]), u(&dk["available_bytes"]));
                                view! {
                                    <tr>
                                        <td><code>{s(&dk["mount_point"])}</code></td>
                                        <td>{s(&dk["filesystem"])}</td>
                                        <td>{usage(total.saturating_sub(free), total)}</td>
                                        <td class="num nowrap">{bytes(free)}</td>
                                    </tr>
                                }
                            }).collect_view().into_any()
                        }}
                    </tbody>
                </DataTable>
            }
        })
    }
}

fn shared_name(kind: &str) -> &'static str {
    match kind {
        "machine_id" => "machine-id",
        "vm_uuid" => "VM UUID",
        _ => "host name",
    }
}

/// Which machine this host is, who else says to be it, and what to do.
#[component]
fn IdentityTab(
    id: String,
    detail: LocalResource<Result<HostDetail, api::ApiError>>,
    reload: RwSignal<u32>,
) -> impl IntoView {
    let can_change = use_session().can("agents.enroll") && !use_session().limited();
    let toasts = use_toasts();
    let id = StoredValue::new(id);
    let (reviewing, adopting, recovering) = (
        RwSignal::new(false),
        RwSignal::new(false),
        RwSignal::new(false),
    );
    let chosen = RwSignal::new((String::new(), String::new()));
    let note = RwSignal::new(String::new());
    let token = RwSignal::new(None::<CreatedEnrollmentToken>);
    let data = LocalResource::new(move || {
        reload.track();
        async move {
            api::get::<HostIdentity>(&format!("/hosts/{}/identity", api::enc(&id.get_value())))
                .await
        }
    });
    let send = move |path: String, body: serde_json::Value, done: &'static str| {
        spawn_local(async move {
            let url = format!("/hosts/{}/{path}", id.get_value());
            match api::send::<(), _>("POST", &url, Some(&body)).await {
                Ok(()) => {
                    toasts.ok(done);
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let recover = move || {
        spawn_local(async move {
            let url = format!("/hosts/{}/recovery-token", id.get_value());
            match api::post::<CreatedEnrollmentToken, _>(&url, &serde_json::json!({})).await {
                Ok(t) => token.set(Some(t)),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    view! {
        {move || token.get().map(|t| view! {
            <crate::pages::enrollment::TokenCard token=t again=true on_done=move |()| token.set(None)/>
        })}
        {move || match data.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(i)) => {
                let d = detail.get().and_then(Result::ok);
                let fact = |k: &str| d.as_ref().and_then(|d| d.facts["identity"][k].as_str().map(str::to_owned));
                let macs = d.as_ref().and_then(|d| d.facts["identity"]["mac_addresses"].as_array().cloned()).unwrap_or_default()
                    .iter().filter_map(|m| m.as_str()).collect::<Vec<_>>().join(", ");
                let conflicts: Vec<_> = i.copies.iter().filter(|c| c.open).cloned().collect();
                let shared: Vec<_> = i.shared.iter().filter(|s| !s.accepted).cloned().collect();
                let problems = !conflicts.is_empty() || !shared.is_empty();
                let health = match i.health.as_deref() {
                    Some("ok") => badge("badge ok", "Healthy"),
                    Some("unknown") => badge("badge", "Agent too old to tell"),
                    None => badge("badge bad", "Revoked"),
                    other => identity_badge(other).unwrap_or_else(|| badge("badge", "Unknown")),
                };
                let none = || "Not reported".to_owned();
                let or_none = |v: Option<String>| v.filter(|s| !s.is_empty()).unwrap_or_else(none);
                view! {
                    {problems.then(|| view! {
                        <section class="card notice" role="status">
                            {(!conflicts.is_empty()).then(|| view! {
                                <h2>"Another machine uses the identity of this host"</h2>
                                <p>"It was probably cloned with the files of the agent. Its reports are refused, so they do not mix with those of this host. "
                                   "To get it into the list, enroll it on that machine with a new token and --reenroll: it becomes its own host."</p>
                            })}
                            {shared.iter().map(|s| {
                                let more = s.total - i64::try_from(s.hosts.len()).unwrap_or(0);
                                view! {
                                    <p>"Same "{shared_name(&s.kind)}" as "
                                        {s.hosts.iter().enumerate().map(|(n, h)| view! {
                                            {(n > 0).then_some(", ")}<a href=format!("/hosts/{}?tab=identity", h.id)>{h.hostname.clone()}</a>
                                        }).collect_view()}
                                        {(more > 0).then(|| format!(" and {more} more"))}
                                        ". They are separate hosts and stay separate."
                                        {(s.kind == "machine_id").then_some(" Give each clone its own machine-id when you can: other programs rely on it.")}</p>
                                }
                            }).collect_view()}
                            {can_change.then(|| view! {
                                <button type="button" on:click=move |_| reviewing.set(true)>"Mark as reviewed"</button>
                            })}
                        </section>
                    })}
                    <div class="grid">
                        <section class="card">
                            <div class="card-head"><h2><Icon name="server"/>"This host"</h2></div>
                            <dl>
                                <dt>"Identity"</dt><dd>{health}</dd>
                                <dt>"Agent UUID"</dt><dd><code>{i.agent_id.clone()}</code></dd>
                                <dt>"Certificate"</dt><dd>{match &i.certificate {
                                    Some(c) => view! { <code class="secret">{c.fingerprint_sha256.clone()}</code><br/><span class="muted">"SHA-256, valid until "{full_time(&c.not_after)}</span> }.into_any(),
                                    None => view! { <span class="muted">"None that works"</span> }.into_any(),
                                }}</dd>
                                <dt>"Agent version"</dt><dd>{d.as_ref().map(|d| d.host.agent_version.clone())}</dd>
                                <dt>"Last heartbeat"</dt><dd>{d.as_ref().map(|d| ago(d.host.last_seen_at.as_deref()))}</dd>
                            </dl>
                        </section>
                        <section class="card">
                            <div class="card-head"><h2><Icon name="cpu"/>"What the machine reports"</h2></div>
                            <dl>
                                <dt>"Host name"</dt><dd>{i.hostname.clone()}</dd>
                                <dt>"Configured name"</dt><dd>{or_none(fact("static_hostname"))}</dd>
                                <dt>"Machine ID"</dt><dd><code>{i.machine_id.clone()}</code></dd>
                                <dt>"VM UUID"</dt><dd><code>{or_none(i.vm_uuid.clone())}</code></dd>
                                <dt>"Runs on"</dt><dd>{match fact("hypervisor").as_deref() {
                                    Some("none") => "Physical machine".to_owned(),
                                    Some("kvm") => "KVM or Proxmox".to_owned(),
                                    Some("vmware") => "VMware".to_owned(),
                                    Some("hyperv") => "Hyper-V".to_owned(),
                                    Some("other") => "Virtual machine".to_owned(),
                                    other => or_none(other.map(capital)),
                                }}</dd>
                                <dt>"Boot ID"</dt><dd><code>{or_none(i.boot_id.clone())}</code></dd>
                                <dt>"MAC addresses"</dt><dd>{or_none(Some(macs))}</dd>
                                <dt>"IP addresses"</dt><dd>{or_none(d.as_ref().map(|d| d.host.ip_addresses.join(", ")))}</dd>
                                <dt>"System"</dt><dd>{or_none(d.as_ref().and_then(|d| d.host.os_name.clone()))}</dd>
                                <dt>"Kernel"</dt><dd><code>{or_none(d.as_ref().and_then(|d| d.host.kernel_version.clone()))}</code></dd>
                            </dl>
                        </section>
                    </div>
                    {(!i.copies.is_empty()).then(|| view! {
                        <h2 class="section-title">"Other machines with this identity"</h2>
                        <DataTable label="Other machines with this identity">
                            <thead><tr><th scope="col">"Machine"</th><th scope="col">"State"</th><th scope="col">"Address"</th>
                                <th scope="col" class="hide-md">"VM UUID"</th><th scope="col">"Last attempt"</th><th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
                            <tbody>{i.copies.iter().map(|c| {
                                let name = c.hostname.clone().unwrap_or_else(|| "Unnamed".into());
                                let pick = (c.id.clone(), name.clone());
                                let refused = c.state == "refused";
                                let state = match (refused, c.open) {
                                    (false, _) => badge("badge ok", "Own host now"),
                                    (true, true) => badge("badge bad", "Refused"),
                                    (true, false) => badge("badge", "Refused, reviewed"),
                                };
                                view! {
                                    <tr>
                                        <td><strong>{name}</strong></td>
                                        <td>{state}</td>
                                        <td class="nowrap">{opt(&c.client_ip)}</td>
                                        <td class="hide-md"><code>{opt(&c.vm_uuid)}</code></td>
                                        <td>{ago(Some(&c.last_seen_at))}</td>
                                        <td class="right">{(can_change && c.adoptable).then(|| view! {
                                            <button type="button" class="ghost small" on:click=move |_| { chosen.set(pick.clone()); adopting.set(true); }>"This is the right machine"</button>
                                        })}</td>
                                    </tr>
                                }
                            }).collect_view()}</tbody>
                        </DataTable>
                    })}
                    <h2 class="section-title">"Changes"</h2>
                    <DataTable label="Identity changes">
                        <thead><tr><th scope="col">{heading("Time")}</th><th scope="col">"What"</th><th scope="col">"Before"</th><th scope="col">"After"</th></tr></thead>
                        <tbody>{if i.history.is_empty() {
                            view! { <tr><td colspan="4"><EmptyState icon="server" title="No changes yet"/></td></tr> }.into_any()
                        } else {
                            i.history.iter().map(|c| {
                                let what = match c.field.as_str() {
                                    "hostname" => "Host name",
                                    "machine_id" => "Machine ID",
                                    "vm_uuid" => "VM UUID",
                                    "mac_addresses" => "MAC addresses",
                                    _ => "New certificate",
                                };
                                view! {
                                    <tr>
                                        <td class="nowrap">{short_time(&c.observed_at)}</td>
                                        <td>{what}</td>
                                        <td class="long"><code class="secret">{opt(&c.old_value)}</code></td>
                                        <td class="long"><code class="secret">{opt(&c.new_value)}</code></td>
                                    </tr>
                                }
                            }).collect_view().into_any()
                        }}</tbody>
                    </DataTable>
                    {can_change.then(|| view! {
                        <h2 class="section-title">"Recover this host"</h2>
                        <section class="card">
                            <p>"Was the disk replaced or the agent removed? Create a token with which a machine becomes this host again and keeps its history."</p>
                            <button type="button" class="ghost" on:click=move |_| recovering.set(true)>"Create recovery token"</button>
                        </section>
                    })}
                }.into_any()
            }
        }}
        <ConfirmDialog open=reviewing title="Mark as reviewed?" confirm="Mark as reviewed"
            on_confirm=move |()| {
                send("identity/review".into(), serde_json::json!({ "note": note.get_untracked() }), "Marked as reviewed.");
                note.set(String::new());
            }>
            <p>"What the hosts share is accepted on all of them. No host is changed, merged or deleted. A machine that uses the identity of this host again is shown again."</p>
            <label>"Note for the audit log"<input maxlength="500" prop:value=move || note.get()
                on:input=move |e| note.set(event_target_value(&e))/></label>
        </ConfirmDialog>
        <ConfirmDialog open=adopting title="Give the identity to this machine?" confirm="Use this machine" danger=true
            on_confirm=move |()| send(format!("identity/copies/{}/adopt", chosen.get_untracked().0), serde_json::json!({}), "The other machine is this host now.")>
            <p>{move || chosen.get().1}" reports as this host from now on. The machine that does so today is refused."</p>
        </ConfirmDialog>
        <ConfirmDialog open=recovering title="Create a recovery token?" confirm="Create token"
            on_confirm=move |()| recover()>
            <p>"Whoever uses the token becomes this host. The machine that is this host now is cut off at that moment. The token works once, for 24 hours."</p>
        </ConfirmDialog>
    }
}

/// Every enrolled host, page by page: the server returns at most 200 at once.
/// An error when the list changed while it was read, so none is missing.
async fn all_hosts() -> Result<Vec<Host>, api::ApiError> {
    let mut all: Vec<Host> = Vec::new();
    loop {
        let url = format!("/hosts?limit=200&sort=hostname&offset={}", all.len());
        let page = api::get::<Page<Host>>(&url).await?;
        let last = page.items.is_empty();
        all.extend(page.items);
        if last || all.len() as i64 >= page.total {
            let ids: std::collections::HashSet<&str> = all.iter().map(|h| h.id.as_str()).collect();
            if ids.len() == all.len() && all.len() as i64 == page.total {
                return Ok(all);
            }
            return Err(api::ApiError {
                status: 0,
                code: "changed".into(),
                message: "The list of hosts changed while it was loaded. Try again.".into(),
            });
        }
    }
}

/// Host groups: create, rename, delete, and pick members.
#[component]
pub fn HostGroupsPage() -> impl IntoView {
    let session = use_session();
    let can_write = session.can("hosts.write");
    let err = RwSignal::new(None::<String>);
    let toasts = use_toasts();
    let adding = RwSignal::new(false);
    let picking = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let doomed = RwSignal::new(None::<HostGroup>);
    let reload = RwSignal::new(0u32);
    let groups = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<HostGroup>>("/host-groups").await }
    });
    let hosts = RwSignal::new(Vec::<Host>::new());
    let name = RwSignal::new(String::new());
    let description = RwSignal::new(String::new());
    let editing = RwSignal::new(None::<HostGroup>);
    let members = RwSignal::new(Vec::<String>::new());
    let filter = RwSignal::new(String::new());

    let create = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let body =
            serde_json::json!({"name": name.get().trim(), "description": description.get().trim()});
        spawn_local(async move {
            match api::post::<HostGroup, _>("/host-groups", &body).await {
                Ok(g) => {
                    toasts.ok(format!("Created {}.", g.name));
                    adding.set(false);
                    name.set(String::new());
                    description.set(String::new());
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let remove = move |g: HostGroup| {
        spawn_local(async move {
            match api::send::<serde_json::Value, ()>(
                "DELETE",
                &format!("/host-groups/{}", api::enc(&g.id)),
                None,
            )
            .await
            {
                Ok(v) => {
                    let disabled: Vec<String> = v["disabled_rules"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    toasts.ok(if disabled.is_empty() {
                        format!("Deleted group {}.", g.name)
                    } else {
                        format!(
                            "Deleted group {}. Alert rules limited to it were disabled: {}.",
                            g.name,
                            disabled.join(", ")
                        )
                    });
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    // Saving replaces the members, so the list opens only when it is complete.
    let loading = RwSignal::new(false);
    let edit = move |g: HostGroup| {
        if loading.get_untracked() {
            return;
        }
        loading.set(true);
        spawn_local(async move {
            let all = all_hosts().await;
            loading.set(false);
            let all = match all {
                Ok(all) => all,
                Err(e) => return toasts.error(e.message),
            };
            let ids = all
                .iter()
                .filter(|h| h.group_ids.contains(&g.id))
                .map(|h| h.id.clone())
                .collect();
            hosts.set(all);
            members.set(ids);
            filter.set(String::new());
            editing.set(Some(g));
            picking.set(true);
        });
    };
    let save_members = move |_| {
        let Some(g) = editing.get_untracked() else {
            return;
        };
        let body = serde_json::json!({"agent_ids": members.get_untracked()});
        spawn_local(async move {
            match api::send::<HostGroup, _>(
                "PUT",
                &format!("/host-groups/{}/members", api::enc(&g.id)),
                Some(&body),
            )
            .await
            {
                Ok(g) => {
                    toasts.ok(format!("{} now has {} hosts.", g.name, g.host_count));
                    picking.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };

    // Health checks: two lists of words are quicker than a table of rows.
    let checking = RwSignal::new(false);
    let services = RwSignal::new(String::new());
    let ports = RwSignal::new(String::new());
    let edit_checks = move |g: HostGroup| {
        let list = |port: bool| {
            let words: Vec<String> = g
                .health_checks
                .iter()
                .filter_map(|c| match c {
                    HealthCheck::Service { name } if !port => Some(name.clone()),
                    HealthCheck::Port { port: p } if port => Some(p.to_string()),
                    _ => None,
                })
                .collect();
            words.join(", ")
        };
        services.set(list(false));
        ports.set(list(true));
        err.set(None);
        editing.set(Some(g));
        checking.set(true);
    };
    let save_checks = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let Some(g) = editing.get_untracked() else {
            return;
        };
        let words = |s: String| -> Vec<String> {
            s.split([',', ' ', '\n'])
                .map(|w| w.trim().trim_end_matches(".service").to_owned())
                .filter(|w| !w.is_empty())
                .collect()
        };
        let mut checks: Vec<serde_json::Value> = words(services.get_untracked())
            .into_iter()
            .map(|n| serde_json::json!({"kind": "service", "name": n}))
            .collect();
        for p in words(ports.get_untracked()) {
            match p.parse::<u16>() {
                Ok(n) if n > 0 => checks.push(serde_json::json!({"kind": "port", "port": n})),
                _ => return err.set(Some(format!("{p} is not a port (1 to 65535)."))),
            }
        }
        spawn_local(async move {
            match api::send::<HostGroup, _>(
                "PUT",
                &format!("/host-groups/{}/health-checks", api::enc(&g.id)),
                Some(&serde_json::json!({ "checks": checks })),
            )
            .await
            {
                Ok(g) => {
                    toasts.ok(match g.health_checks.len() {
                        0 => format!("{} has no health checks.", g.name),
                        n => format!("{} now has {n} health check(s).", g.name),
                    });
                    checking.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <PageHeader title="Host groups" subtitle="Groups organise hosts for filters, reports, alert routing and health checks after patching. A host can be in several groups.">
            <a class="button" href="/hosts">"All hosts"</a>
            {can_write.then(|| view! { <button type="button" on:click=move |_| adding.set(true)><Icon name="plus" class="icon sm"/>"New group"</button> })}
        </PageHeader>
        <DataTable label="Host groups">
            <thead><tr><th scope="col">"Group"</th><th scope="col" class="hide-sm">"Description"</th><th scope="col">"Hosts"</th>
                <th scope="col" class="hide-md">"Health checks"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(groups.get(), 5, "No groups yet.", move |g| {
                    let (g1, g2, g3) = (g.clone(), g.clone(), g.clone());
                    let checks: Vec<String> = g.health_checks.iter().map(HealthCheck::label).collect();
                    view! {
                        <tr>
                            <td><a href=format!("/hosts?group={}", g.id)>{g.name.clone()}</a></td>
                            <td class="desc hide-sm">{g.description.clone()}</td>
                            <td class="tnum">{g.host_count}</td>
                            <td class="hide-md">{if checks.is_empty() {
                                view! { <span class="muted">"None"</span> }.into_any()
                            } else {
                                checks.join(", ").into_any()
                            }}</td>
                            <td class="right"><div class="row-actions">{can_write.then(|| view! {
                                <button type="button" class="ghost small" disabled=loading on:click=move |_| edit(g1.clone())>"Members"</button>
                                <button type="button" class="ghost small" on:click=move |_| edit_checks(g3.clone())>"Health checks"</button>
                                <button type="button" class="ghost small" on:click=move |_| { doomed.set(Some(g2.clone())); deleting.set(true); }>"Delete"</button>
                            })}</div></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this group?" confirm="Delete group" danger=true
            on_confirm=move |()| if let Some(g) = doomed.get_untracked() { remove(g) }>
            <p>{move || doomed.get().map(|g| g.name)}": its hosts stay enrolled. Alert rules limited to this group are disabled."</p>
        </ConfirmDialog>
        <DetailPanel open=picking title=Signal::derive(move || editing.get().map(|g| format!("Members of {}", g.name)).unwrap_or_default())>
            <div class="toolbar">
                <SearchInput value=filter placeholder="Filter hosts"/>
                <span class="muted">{move || format!("{} selected", members.with(Vec::len))}</span>
            </div>
            <div class="check-list">
                {move || {
                    let f = filter.get().to_lowercase();
                    hosts.get().into_iter()
                        .filter(|h| f.is_empty() || h.hostname.to_lowercase().contains(&f))
                        .map(|h| {
                            let (a, b) = (h.id.clone(), h.id.clone());
                            view! {
                                <label class="check"><input type="checkbox"
                                    prop:checked=move || members.with(|xs| xs.contains(&a))
                                    on:change=move |_| members.update(|xs| {
                                        if let Some(i) = xs.iter().position(|x| *x == b) { xs.remove(i); } else { xs.push(b.clone()); }
                                    })/>{h.hostname.clone()}
                                    {h.environment.clone().map(|e| view! { <span class="tag env">{e}</span> })}
                                </label>
                            }
                        }).collect_view()
                }}
            </div>
            <button type="button" on:click=save_members>"Save members"</button>
        </DetailPanel>
        <DetailPanel open=checking title=Signal::derive(move || editing.get().map(|g| format!("Health checks of {}", g.name)).unwrap_or_default())>
            <ErrorBanner err=err/>
            <form on:submit=save_checks class="form-grid" autocomplete="off">
                <p class="muted">"Patch jobs check every host of this group before and after patching, also after a reboot. When something that worked before no longer does, the host counts as failed and the rollout stops at the job's failure limit."</p>
                <label>"Services that must run"<input maxlength="2000" placeholder="nginx, php-fpm"
                    prop:value=move || services.get() on:input=move |e| services.set(event_target_value(&e))/></label>
                <label>"TCP ports that must answer on the host"<input maxlength="500" placeholder="80, 443"
                    prop:value=move || ports.get() on:input=move |e| ports.set(event_target_value(&e))/></label>
                <p class="muted small">"Separate several with commas, at most 20 in all. Needs agent 0.6 on hosts with systemd; hosts with an older agent are patched without the checks."</p>
                <div><button type="submit">"Save checks"</button></div>
            </form>
        </DetailPanel>
        <DetailPanel open=adding title="New host group">
            <ErrorBanner err=err/>
            <form on:submit=create class="form-grid">
                <label>"Name"<input required maxlength="64" placeholder="Web tier"
                    prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                <label>"Description"<input maxlength="500" placeholder="Optional"
                    prop:value=move || description.get() on:input=move |e| description.set(event_target_value(&e))/></label>
                <div><button type="submit">"Create group"</button></div>
            </form>
        </DetailPanel>
    }
}
