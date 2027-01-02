//! Service checks: what must work on which hosts, and whether it does.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, SearchInput,
    ago, badge, capital, options, table_rows, thousands, use_toasts,
};
use crate::live::every;
use crate::types::{HostCheck, HostGroup, Page, Probe, ServiceCheck};

const PAGE: i64 = 25;

/// Names that differ between distributions are listed with each of them.
const SERVICES: &[&str] = &[
    "nginx",
    "httpd",
    "apache2",
    "haproxy",
    "php-fpm",
    "mysqld",
    "mariadb",
    "postgresql",
    "redis",
    "docker",
    "podman",
    "sshd",
    "ssh",
    "named",
    "unbound",
    "chronyd",
];

const STATES: &[(&str, &str)] = &[
    ("", "All states"),
    ("failing", "Failing"),
    ("ok", "Working"),
    ("waiting", "No result yet"),
    ("stale", "Host is silent"),
    ("unsupported", "Agent too old"),
];

const SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];

fn state_badge(state: &str) -> AnyView {
    let class = match state {
        "ok" => "badge ok",
        "failing" => "badge bad",
        "stale" => "badge warn",
        _ => "badge",
    };
    let label = STATES
        .iter()
        .find(|(k, _)| *k == state)
        .map_or("Unknown", |(_, l)| *l);
    badge(class, label)
}

/// What was found, and since when.
fn finding(c: &HostCheck) -> AnyView {
    let last = c.checked_at.clone();
    match c.state.as_str() {
        "waiting" => {
            view! { <span class="muted">"Comes with the next heartbeats"</span> }.into_any()
        }
        "unsupported" => {
            view! { <span class="muted">"Update the agent of this host. Its version does not know this check"</span> }
                .into_any()
        }
        "stale" => {
            view! { <span class="muted">"Last result "{ago(last.as_deref())}</span> }.into_any()
        }
        _ => {
            let ends = c
                .expires_at
                .as_deref()
                .map(crate::time::short_date)
                .map(|d| format!("Certificate ends on {d}"));
            view! {
                {c.detail.clone().map(|d| view! { <div>{capital(&d)}</div> })}
                {ends.map(|e| view! { <div>{e}</div> })}
                <div class="muted small">"Changed "{ago(c.since.as_deref())}</div>
            }
            .into_any()
        }
    }
}

fn covers(c: &ServiceCheck) -> String {
    match (&c.group_name, &c.environment) {
        (None, None) => "All hosts".into(),
        (Some(g), None) => format!("Group {g}"),
        (None, Some(e)) => format!("Environment {e}"),
        (Some(g), Some(e)) => format!("Group {g} in environment {e}"),
    }
}

#[component]
pub fn ChecksPage() -> impl IntoView {
    let toasts = use_toasts();
    let can_write = use_session().can("hosts.write");
    let reload = RwSignal::new(0u32);
    every(30, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<ServiceCheck>>("/aiops/checks").await }
    });
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<ServiceCheck>);
    let deleting = RwSignal::new(false);
    let target = RwSignal::new(None::<ServiceCheck>);
    let remove = move |()| {
        let Some(c) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("/aiops/checks/{}", api::enc(&c.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", c.name)),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    view! {
        <PageHeader title="Service checks" subtitle="What must work on your hosts. Each host checks itself with every heartbeat; an alert is raised after two failures in a row.">
            <Show when=move || can_write>
                <button type="button" on:click=move |_| { editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Add check"</button>
            </Show>
        </PageHeader>
        <DataTable label="Service checks">
            <thead><tr><th scope="col">"Check"</th><th scope="col">"Hosts"</th>
                <th scope="col" class="hide-md">"Runs on"</th><th scope="col" class="hide-sm">"Alert"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get(), 5, "No checks yet. Without one, only services that systemd reports as failed raise an alert, not services that were stopped.", move |c| {
                    let row = StoredValue::new(c.clone());
                    let unknown = c.hosts - c.ok - c.failing;
                    view! {
                        <tr>
                            <td class="desc"><strong>{c.name.clone()}</strong><div class="muted small">{c.probe.label()}</div></td>
                            <td>{if !c.enabled {
                                badge("badge", "Off")
                            } else if c.hosts == 0 {
                                view! { <span class="muted">"No host"</span> }.into_any()
                            } else {
                                view! {
                                    {(c.failing > 0).then(|| view! { {badge("badge bad", format!("{} failing", thousands(c.failing)))}" " })}
                                    {(c.ok > 0).then(|| view! { {badge("badge ok", format!("{} working", thousands(c.ok)))}" " })}
                                    {(unknown > 0).then(|| badge("badge", format!("{} without result", thousands(unknown))))}
                                }.into_any()
                            }}</td>
                            <td class="hide-md">{covers(&c)}</td>
                            <td class="hide-sm">{capital(&c.severity)}</td>
                            <td class="right">{can_write.then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| { editing.set(Some(row.get_value())); form.set(true); }>"Edit"</button>" "
                                <button type="button" class="ghost small" on:click=move |_| { target.set(Some(row.get_value())); deleting.set(true); }>"Delete"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <Results reload=reload/>
        <ConfirmDialog open=deleting title="Delete this check?" confirm="Delete check" danger=true on_confirm=remove>
            <p>{move || target.get().map(|c| c.name)}" is no longer checked on any host. Its open alerts end."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit check".to_owned() } else { "Add check".to_owned() })>
            {move || form.get().then(|| view! {
                <CheckForm check=editing.get_untracked() on_saved=move |_: ServiceCheck| {
                    form.set(false);
                    toasts.ok("Saved. Hosts take it over with their next heartbeat.");
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
    }
}

/// Each check on each host, problems first.
#[component]
fn Results(reload: RwSignal<u32>) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let query = use_query_map();
    let state = RwSignal::new(String::new());
    Effect::new(move || state.set(query.with(|q| q.get("state")).unwrap_or_default()));
    let offset = RwSignal::new(0i64);
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/aiops/checks/results?limit={PAGE}&offset={}", offset.get());
        for (key, value) in [("search", search.get()), ("state", state.get())] {
            if !value.is_empty() {
                url.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        async move { api::get::<Page<HostCheck>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <h2 class="section-title">"Results"</h2>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search host or check"/>
            <FilterDropdown label="State" value=state offset=offset options=options(STATES)/>
        </div>
        <DataTable label="Results" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Check"</th><th scope="col">"State"</th>
                <th scope="col" class="hide-sm">"Found"</th></tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 4, "No results match.", |c| view! {
                    <tr>
                        <td><a href=format!("/hosts/{}?tab=services", c.agent_id)>{c.hostname.clone()}</a>
                            {c.environment.clone().map(|e| view! { <div><span class="tag env">{e}</span></div> })}</td>
                        <td class="desc">{c.name.clone()}<div class="muted small hide-sm">{c.probe.label()}</div></td>
                        <td>{state_badge(&c.state)}</td>
                        <td class="hide-sm">{finding(&c)}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

/// The checks of one host. Shows nothing when it has none.
#[component]
pub fn HostChecks(id: String) -> impl IntoView {
    if !use_session().can("metrics.read") {
        return ().into_any();
    }
    let reload = RwSignal::new(0u32);
    every(30, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        // A customer has at most 100 checks, which is one page.
        let url = format!("/aiops/checks/results?limit=100&agent_id={}", api::enc(&id));
        async move { api::get::<Page<HostCheck>>(&url).await }
    });
    view! {
        {move || list.get().filter(|r| !matches!(r, Ok(p) if p.items.is_empty())).map(|r| view! {
            <h2 class="section-title">"Service checks"</h2>
            <DataTable label="Service checks">
                <thead><tr><th scope="col">"Check"</th><th scope="col">"State"</th><th scope="col">"Found"</th></tr></thead>
                <tbody>{table_rows(Some(r.map(|p| p.items)), 3, "", |c| view! {
                    <tr>
                        <td class="desc"><strong>{c.name.clone()}</strong><div class="muted small">{c.probe.label()}</div></td>
                        <td>{state_badge(&c.state)}</td>
                        <td>{finding(&c)}</td>
                    </tr>
                })}</tbody>
            </DataTable>
            <h2 class="section-title">"Services"</h2>
        })}
    }
    .into_any()
}

#[component]
fn CheckForm(
    check: Option<ServiceCheck>,
    #[prop(into)] on_saved: Callback<ServiceCheck>,
) -> impl IntoView {
    let id = StoredValue::new(check.as_ref().map(|c| c.id.clone()));
    let text = |v: Option<String>, default: &str| RwSignal::new(v.unwrap_or(default.to_owned()));
    let c = check.as_ref();
    let probe = c.map(|c| c.probe.clone());
    let name = text(c.map(|c| c.name.clone()), "");
    let severity = text(c.map(|c| c.severity.clone()), "high");
    let group = text(c.and_then(|c| c.group_id.clone()), "");
    let environment = text(c.and_then(|c| c.environment.clone()), "");
    let enabled = RwSignal::new(c.is_none_or(|c| c.enabled));
    // The fields of every kind; only those of the chosen one are sent.
    let (mut k, mut program, mut port, mut tls, mut host) = ("service", None, None, true, None);
    let (mut path, mut status, mut days) = (None, None, None);
    let (mut file, mut line, mut any_case, mut minutes) = (None, None, true, None);
    match probe {
        Some(Probe::Service { name }) => program = Some(name),
        Some(Probe::Process { name }) => (k, program) = ("process", Some(name)),
        Some(Probe::Port { port: p }) => (k, port) = ("port", Some(p)),
        Some(Probe::Http {
            port: p,
            tls: t,
            host: h,
            path: at,
            status: s,
        }) => (k, port, tls, host, path, status) = ("http", Some(p), t, h, Some(at), s),
        Some(Probe::Certificate {
            port: p,
            host: h,
            days: d,
        }) => (k, port, host, days) = ("certificate", Some(p), h, Some(d)),
        Some(Probe::Log {
            path: f,
            text: t,
            ignore_case: i,
            minutes: m,
        }) => (k, file, line, any_case, minutes) = ("log", Some(f), Some(t), i, Some(m)),
        None => {}
    }
    let number = |v: Option<u16>, default: &str| text(v.map(|v| v.to_string()), default);
    let kind = RwSignal::new(k.to_owned());
    let program = text(program, "");
    let port = number(port, "443");
    let tls = RwSignal::new(tls);
    let host = text(host, "");
    let path = text(path, "/");
    let status = number(status, "");
    let days = number(days, "14");
    let file = text(file, "");
    let line = text(line, "");
    let any_case = RwSignal::new(any_case);
    let minutes = number(minutes, "15");

    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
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
    let is = move |kinds: &'static [&'static str]| move || kinds.contains(&kind.get().as_str());
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let optional = |v: String| {
            let v = v.trim();
            if v.is_empty() { Value::Null } else { json!(v) }
        };
        let number = |s: RwSignal<String>| s.get_untracked().trim().parse::<u16>().ok();
        let k = kind.get_untracked();
        let program = program.get_untracked().trim().to_owned();
        let (port, host) = (number(port), optional(host.get_untracked()));
        let probe = match k.as_str() {
            "port" => json!({ "kind": k, "port": port }),
            "http" => json!({
                "kind": k, "port": port, "tls": tls.get_untracked(), "host": host,
                "path": path.get_untracked().trim(), "status": number(status),
            }),
            "certificate" => {
                json!({ "kind": k, "port": port, "host": host, "days": number(days) })
            }
            "log" => json!({
                "kind": k, "path": file.get_untracked().trim(), "text": line.get_untracked(),
                "ignore_case": any_case.get_untracked(), "minutes": number(minutes),
            }),
            _ => json!({ "kind": k, "name": program }),
        };
        let body = json!({
            "name": name.get_untracked().trim(), "probe": probe, "severity": severity.get_untracked(),
            "group_id": optional(group.get_untracked()), "environment": optional(environment.get_untracked()),
            "enabled": enabled.get_untracked(),
        });
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("/aiops/checks/{}", api::enc(&id));
                    api::send::<ServiceCheck, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<ServiceCheck, _>("/aiops/checks", &body).await,
            };
            busy.set(false);
            match r {
                Ok(c) => on_saved.run(c),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let host_field = move || {
        view! {
            <label>"Host name in the request (optional)"<input maxlength="253" placeholder="www.example.com" prop:value=move || host.get()
                on:input=move |e| host.set(event_target_value(&e))/></label>
        }
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"Name"<input required maxlength="100" placeholder="Web server" prop:value=move || name.get()
                on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"What to check"
                <select prop:value=move || kind.get() on:change=move |e| kind.set(event_target_value(&e))>
                    {[("service", "A systemd service runs"), ("process", "A process runs"), ("port", "A TCP port answers"),
                      ("http", "A web page answers"), ("certificate", "A TLS certificate is not about to expire"),
                      ("log", "A text does not appear in a log file")]
                        .into_iter().map(|(k, l)| view! { <option value=k selected=move || kind.get() == k>{l}</option> }).collect_view()}
                </select></label>
            <Show when=is(&["service", "process"])>
                <label>{move || if kind.get() == "service" { "Service" } else { "Program, as in ps -e" }}
                    <input required maxlength="200" list=move || if kind.get() == "service" { "check-services" } else { "" }
                        placeholder=move || if kind.get() == "service" { "nginx" } else { "java" }
                        prop:value=move || program.get() on:input=move |e| program.set(event_target_value(&e))/></label>
                <datalist id="check-services">
                    {SERVICES.iter().map(|s| view! { <option value=*s></option> }).collect_view()}
                </datalist>
            </Show>
            <Show when=is(&["port", "http", "certificate"])>
                <label>"Port on the host"<input type="number" min="1" max="65535" required prop:value=move || port.get()
                    on:input=move |e| port.set(event_target_value(&e))/></label>
            </Show>
            <Show when=is(&["http"])>
                <label class="check"><input type="checkbox" prop:checked=move || tls.get()
                    on:change=move |e| tls.set(event_target_checked(&e))/>"HTTPS"</label>
                <label>"Path"<input required maxlength="500" pattern="/.*" title="Starts with /" prop:value=move || path.get()
                    on:input=move |e| path.set(event_target_value(&e))/></label>
                {host_field}
                <label>"Expected status (optional)"<input type="number" min="100" max="599" placeholder="200 to 399" prop:value=move || status.get()
                    on:input=move |e| status.set(event_target_value(&e))/></label>
            </Show>
            <Show when=is(&["certificate"])>
                {host_field}
                <label>"Alert when it expires within, in days"<input type="number" min="0" max="365" required prop:value=move || days.get()
                    on:input=move |e| days.set(event_target_value(&e))/></label>
            </Show>
            <Show when=is(&["log"])>
                <label>"Log file"<input required maxlength="500" placeholder="/var/log/messages" pattern="/.+" title="Full path, starts with /"
                    prop:value=move || file.get() on:input=move |e| file.set(event_target_value(&e))/></label>
                <label>"Text to look for"<input required minlength="3" maxlength="200" placeholder="Out of memory" prop:value=move || line.get()
                    on:input=move |e| line.set(event_target_value(&e))/></label>
                <label class="check"><input type="checkbox" prop:checked=move || any_case.get()
                    on:change=move |e| any_case.set(event_target_checked(&e))/>"Upper and lower case are the same"</label>
                <label>"Keep the alert open after the last find, in minutes"<input type="number" min="5" max="1440" required prop:value=move || minutes.get()
                    on:input=move |e| minutes.set(event_target_value(&e))/></label>
                <p class="muted small">"Only lines written from now on count. Hosts allow files in /var/log; other directories are added in agent.toml on the host. Lines of the file are never sent."</p>
            </Show>
            <p class="muted small">"The host checks itself. It never connects to another address, and answers of programs are not sent to the server."</p>
            <label>"Host group"
                <select prop:value=move || { groups.track(); group.get() } on:change=move |e| group.set(event_target_value(&e))>
                    <option value="">"Every group"</option>
                    {move || groups.get().unwrap_or_default().into_iter().map(|g| {
                        let id = g.id.clone();
                        view! { <option value=g.id selected=move || group.get() == id>{g.name}</option> }
                    }).collect_view()}
                </select></label>
            <label>"Environment"
                <input list="check-environments" maxlength="32" placeholder="Every environment"
                    pattern="[a-z][a-z0-9_\\-]*" title="Lowercase letters, digits, - and _"
                    prop:value=move || environment.get() on:input=move |e| environment.set(event_target_value(&e))/></label>
            <datalist id="check-environments">
                {move || environments.get().unwrap_or_default().into_iter().map(|e| view! { <option value=e></option> }).collect_view()}
            </datalist>
            <label>"Severity of the alert"
                <select prop:value=move || severity.get() on:change=move |e| severity.set(event_target_value(&e))>
                    {SEVERITIES.iter().map(|s| view! { <option value=*s selected=move || severity.get() == *s>{capital(s)}</option> }).collect_view()}
                </select></label>
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"On"</label>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
