//! Optional integrations (Zabbix, Wazuh): configuration, poll status,
//! external hosts and their links, and a host's external context tab.
//! The server enforces every permission; credentials are write-only.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    EmptyState, FilterDropdown, Icon, Pager, ago, badge, capital, error_box, loading_block,
    loading_rows, options,
};
use crate::pages::short_time;
use crate::types::{
    ExternalContext, ExternalEvent, Host, HostLink, Integration, IntegrationHost, IntegrationTest,
    Page, availability_class, severity_class,
};

const PAGE: i64 = 50;

fn status_badge(i: &Integration) -> AnyView {
    match i.status.as_str() {
        "ok" => view! { <span class="badge ok">"ok"</span> }.into_any(),
        "failed" => view! { <span class="badge bad">"failing"</span> }.into_any(),
        "running" => view! { <span class="badge">"polling"</span> }.into_any(),
        _ => view! { <span class="badge">"not polled yet"</span> }.into_any(),
    }
}

fn opt(s: &str) -> Value {
    let t = s.trim();
    if t.is_empty() { Value::Null } else { json!(t) }
}

#[component]
pub fn IntegrationsPage() -> impl IntoView {
    let session = use_session();
    let err = RwSignal::new(None::<String>);
    let info = RwSignal::new(None::<String>);
    let reload = RwSignal::new(0u32);
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Integration>>("/integrations").await }
    });
    let selected = RwSignal::new(None::<String>);

    // Form state (create, or edit when `editing` is set).
    let editing = RwSignal::new(None::<Integration>);
    let kind = RwSignal::new("zabbix".to_owned());
    let name = RwSignal::new(String::new());
    let enabled = RwSignal::new(true);
    let url = RwSignal::new(String::new());
    let min_level = RwSignal::new("2".to_owned());
    let groups = RwSignal::new(String::new());
    let interval = RwSignal::new("300".to_owned());
    let ca = RwSignal::new(String::new());
    let api_user = RwSignal::new(String::new());
    let idx_url = RwSignal::new(String::new());
    let idx_user = RwSignal::new(String::new());
    let index = RwSignal::new("wazuh-alerts-4.x-*".to_owned());
    let lookback = RwSignal::new("24".to_owned());
    let secret = RwSignal::new(String::new());
    let idx_secret = RwSignal::new(String::new());

    let reset = move || {
        editing.set(None);
        name.set(String::new());
        enabled.set(true);
        url.set(String::new());
        min_level.set(
            if kind.get_untracked() == "wazuh" {
                "7"
            } else {
                "2"
            }
            .into(),
        );
        groups.set(String::new());
        interval.set("300".into());
        ca.set(String::new());
        api_user.set(String::new());
        idx_url.set(String::new());
        idx_user.set(String::new());
        index.set("wazuh-alerts-4.x-*".into());
        lookback.set("24".into());
        secret.set(String::new());
        idx_secret.set(String::new());
    };
    let edit = move |i: Integration| {
        let s = &i.settings;
        let text = |k: &str| s[k].as_str().unwrap_or_default().to_owned();
        kind.set(i.kind.clone());
        name.set(i.name.clone());
        enabled.set(i.enabled);
        ca.set(text("ca_pem"));
        interval.set(s["poll_interval_secs"].as_u64().unwrap_or(300).to_string());
        if i.kind == "zabbix" {
            url.set(text("url"));
            min_level.set(s["min_severity"].as_u64().unwrap_or(2).to_string());
            let g: Vec<&str> = s["host_group_ids"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            groups.set(g.join(", "));
        } else {
            url.set(text("api_url"));
            api_user.set(text("api_username"));
            idx_url.set(text("indexer_url"));
            idx_user.set(text("indexer_username"));
            index.set(text("alerts_index"));
            min_level.set(s["min_rule_level"].as_u64().unwrap_or(7).to_string());
            lookback.set(
                s["initial_lookback_hours"]
                    .as_u64()
                    .unwrap_or(24)
                    .to_string(),
            );
        }
        secret.set(String::new());
        idx_secret.set(String::new());
        editing.set(Some(i));
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        info.set(None);
        let num = |s: RwSignal<String>, what: &str| -> Result<u64, String> {
            s.get()
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("{what} must be a number."))
        };
        let (Ok(level), Ok(every)) = (num(min_level, "The level"), num(interval, "The interval"))
        else {
            err.set(Some("Level and interval must be numbers.".into()));
            return;
        };
        let is_zabbix = kind.get() == "zabbix";
        let settings = if is_zabbix {
            let ids: Vec<String> = groups
                .get()
                .split([',', ' ', ';'])
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(str::to_owned)
                .collect();
            json!({"kind": "zabbix", "url": url.get().trim(), "min_severity": level,
                   "host_group_ids": ids, "poll_interval_secs": every, "ca_pem": opt(&ca.get())})
        } else {
            let Ok(hours) = num(lookback, "The look-back") else {
                err.set(Some("The look-back must be a number of hours.".into()));
                return;
            };
            json!({"kind": "wazuh", "api_url": url.get().trim(), "api_username": api_user.get().trim(),
                   "indexer_url": opt(&idx_url.get()), "indexer_username": opt(&idx_user.get()),
                   "alerts_index": index.get().trim(), "min_rule_level": level,
                   "initial_lookback_hours": hours, "poll_interval_secs": every, "ca_pem": opt(&ca.get())})
        };
        let mut body =
            json!({"name": name.get().trim(), "enabled": enabled.get(), "settings": settings});
        let s = secret.get();
        if is_zabbix {
            if !s.is_empty() {
                body["secret"] = json!(s.trim());
            }
        } else if !s.is_empty() {
            let ix = idx_secret.get();
            body["secret"] = json!(
                json!({"api_password": s, "indexer_password": if ix.is_empty() { Value::Null } else { json!(ix) }})
                    .to_string()
            );
        } else if !idx_secret.get().is_empty() {
            err.set(Some(
                "To change the indexer password, enter the API password too.".into(),
            ));
            return;
        }
        let current = editing.get();
        spawn_local(async move {
            let res = match &current {
                Some(i) => {
                    api::send::<Integration, _>(
                        "PUT",
                        &format!("/integrations/{}", api::enc(&i.id)),
                        Some(&body),
                    )
                    .await
                }
                None => api::post::<Integration, _>("/integrations", &body).await,
            };
            match res {
                Ok(i) => {
                    info.set(Some(format!(
                        "Saved “{}”. The worker polls it within a minute; use Test to check the connection now.",
                        i.name
                    )));
                    reset();
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let test = move |id: String| {
        err.set(None);
        info.set(Some("Connecting…".into()));
        spawn_local(async move {
            match api::send::<IntegrationTest, ()>(
                "POST",
                &format!("/integrations/{}/test", api::enc(&id)),
                None,
            )
            .await
            {
                Ok(r) if r.ok => info.set(Some(format!(
                    "Connected{}: {} hosts, {} problems or alerts.",
                    r.version
                        .map(|v| format!(" (version {v})"))
                        .unwrap_or_default(),
                    r.hosts,
                    r.events
                ))),
                Ok(r) => {
                    info.set(None);
                    err.set(Some(format!(
                        "Test failed: {}",
                        r.error.unwrap_or_default()
                    )));
                }
                Err(e) => {
                    info.set(None);
                    err.set(Some(e.message));
                }
            }
        });
    };
    let sync = move |id: String| {
        spawn_local(async move {
            match api::send::<(), ()>(
                "POST",
                &format!("/integrations/{}/sync", api::enc(&id)),
                None,
            )
            .await
            {
                Ok(()) => info.set(Some(
                    "Poll requested; results appear within a minute.".into(),
                )),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/integrations/{}", api::enc(&id))).await {
                Ok(()) => {
                    if selected.get_untracked().as_deref() == Some(id.as_str()) {
                        selected.set(None);
                    }
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let can_write = move || session.can("integrations.write");
    let is_zabbix = move || kind.get() == "zabbix";
    let secret_label = move || {
        let what = if is_zabbix() {
            "API token"
        } else {
            "API password"
        };
        match editing.get() {
            Some(i) if i.has_secret => format!("{what} (stored; leave empty to keep)"),
            _ => what.to_owned(),
        }
    };

    view! {
        <h1>"Integrations"</h1>
        <p class="muted desc">"Optional, read-only links to Zabbix and Wazuh. They add availability, problems and security alerts to your hosts; Invoker Patch works the same without them and never changes anything in those systems."</p>
        <ErrorBanner err=err/>
        {move || info.get().map(|m| view! { <div class="notice" role="status">{m}</div> })}
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr><th scope="col">"Name"</th><th scope="col">"Kind"</th><th scope="col">"Status"</th>
                <th scope="col">"Last poll"</th><th scope="col">"Hosts linked"</th><th scope="col">"Open problems"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || list.get().map_or_else(|| loading_rows(7), |r| match r {
                    Err(e) => view! { <tr><td colspan="7">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(v) if v.is_empty() => view! { <tr><td colspan="7"><EmptyState icon="search" title="No integrations configured."/></td></tr> }.into_any(),
                    Ok(v) => v.into_iter().map(|i| {
                        let (a, b, c, d, e) = (i.id.clone(), i.id.clone(), i.id.clone(), i.id.clone(), i.clone());
                        view! {
                            <tr>
                                <td>{i.name.clone()} {(!i.enabled).then(|| view! { " " <span class="badge">"disabled"</span> })}</td>
                                <td>{i.kind_label()}</td>
                                <td>{status_badge(&i)}
                                    {i.last_error.clone().map(|m| view! { <div class="error small">{m}</div> })}</td>
                                <td class="nowrap">{i.last_success_at.as_deref().map(short_time).unwrap_or_else(|| "never".into())}</td>
                                <td>{format!("{} of {}", i.linked_hosts, i.hosts)}</td>
                                <td>{i.open_events}</td>
                                <td class="nowrap">
                                    <button class="ghost small" on:click=move |_| selected.set(Some(a.clone()))>"Hosts"</button>
                                    {can_write().then(|| view! {
                                        <button class="ghost small" on:click=move |_| test(b.clone())>"Test"</button>
                                        <button class="ghost small" on:click=move |_| sync(c.clone())>"Sync now"</button>
                                        <button class="ghost small" on:click=move |_| edit(e.clone())>"Edit"</button>
                                        <button class="ghost small" on:click=move |_| remove(d.clone())>"Delete"</button>
                                    })}
                                </td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div></div>
        {move || selected.get().map(|id| view! { <ExternalHosts id=id can_write=Signal::derive(can_write)/> })}
        <Show when=can_write>
            <section class="card">
                <h2>{move || if editing.get().is_some() { "Edit integration" } else { "New integration" }}</h2>
                <form on:submit=submit class="form-grid" autocomplete="off">
                    <label>"Kind"
                        <select prop:value=move || kind.get() disabled=move || editing.get().is_some()
                            on:change=move |e| { kind.set(event_target_value(&e)); reset(); }>
                            <option value="zabbix">"Zabbix"</option>
                            <option value="wazuh">"Wazuh"</option>
                        </select>
                    </label>
                    <label>"Name" <input required maxlength="100" placeholder=move || if is_zabbix() { "Zabbix production" } else { "Wazuh" }
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    <label>{move || if is_zabbix() { "Zabbix URL" } else { "Wazuh server API URL" }}
                        <input required placeholder=move || if is_zabbix() { "https://zabbix.example.com/zabbix" } else { "https://wazuh.example.com:55000" }
                            prop:value=move || url.get() on:input=move |e| url.set(event_target_value(&e))/></label>
                    <Show when=is_zabbix fallback=move || view! {
                        <label>"API user" <input required prop:value=move || api_user.get()
                            on:input=move |e| api_user.set(event_target_value(&e))/></label>
                        <label>"Indexer URL (optional, for alerts)" <input placeholder="https://wazuh.example.com:9200"
                            prop:value=move || idx_url.get() on:input=move |e| idx_url.set(event_target_value(&e))/></label>
                        <label>"Indexer user" <input prop:value=move || idx_user.get()
                            on:input=move |e| idx_user.set(event_target_value(&e))/></label>
                        <div class="form-row">
                            <label>"Alerts index" <input prop:value=move || index.get()
                                on:input=move |e| index.set(event_target_value(&e))/></label>
                            <label>"Minimum rule level" <input type="number" min="0" max="16" prop:value=move || min_level.get()
                                on:input=move |e| min_level.set(event_target_value(&e))/></label>
                            <label>"First poll looks back (hours)" <input type="number" min="1" max="720" prop:value=move || lookback.get()
                                on:input=move |e| lookback.set(event_target_value(&e))/></label>
                        </div>
                    }>
                        <div class="form-row">
                            <label>"Minimum severity"
                                <select prop:value=move || min_level.get() on:change=move |e| min_level.set(event_target_value(&e))>
                                    <option value="0">"Not classified"</option>
                                    <option value="1">"Information"</option>
                                    <option value="2">"Warning"</option>
                                    <option value="3">"Average"</option>
                                    <option value="4">"High"</option>
                                    <option value="5">"Disaster"</option>
                                </select>
                            </label>
                            <label>"Host group ids (optional)" <input placeholder="2, 7" prop:value=move || groups.get()
                                on:input=move |e| groups.set(event_target_value(&e))/></label>
                        </div>
                    </Show>
                    <label>"Poll every (seconds)" <input type="number" min="60" max="86400" prop:value=move || interval.get()
                        on:input=move |e| interval.set(event_target_value(&e))/></label>
                    <label>"CA certificate (PEM, optional, for a private CA)"
                        <textarea rows="3" placeholder="-----BEGIN CERTIFICATE-----" prop:value=move || ca.get()
                            on:input=move |e| ca.set(event_target_value(&e))></textarea></label>
                    <label>{secret_label}
                        <input type="password" autocomplete="new-password" prop:value=move || secret.get()
                            on:input=move |e| secret.set(event_target_value(&e))/></label>
                    <Show when=move || !is_zabbix()>
                        <label>"Indexer password" <input type="password" autocomplete="new-password" prop:value=move || idx_secret.get()
                            on:input=move |e| idx_secret.set(event_target_value(&e))/></label>
                    </Show>
                    <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                        on:change=move |e| enabled.set(event_target_checked(&e))/>"Enabled"</label>
                    <div class="form-row">
                        <button type="submit">{move || if editing.get().is_some() { "Save changes" } else { "Add integration" }}</button>
                        <Show when=move || editing.get().is_some()>
                            <button type="button" class="ghost" on:click=move |_| reset()>"Cancel"</button>
                        </Show>
                    </div>
                </form>
            </section>
        </Show>
    }
}

#[component]
fn ExternalHosts(id: String, can_write: Signal<bool>) -> impl IntoView {
    let err = RwSignal::new(None::<String>);
    let filter = RwSignal::new("all".to_owned());
    let q = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let base = id.clone();
    let hosts = LocalResource::new(move || {
        reload.track();
        let path = format!(
            "/integrations/{}/hosts?link={}&q={}&limit={PAGE}&offset={}",
            api::enc(&base),
            filter.get(),
            api::enc(q.get().trim()),
            offset.get()
        );
        async move { api::get::<Page<IntegrationHost>>(&path).await }
    });
    let ours = LocalResource::new(|| async {
        api::get::<Page<Host>>("/hosts?limit=200")
            .await
            .map(|p| p.items)
            .unwrap_or_default()
    });
    let id = StoredValue::new(id);
    let decide = move |ext: String, body: Value| {
        let path = format!(
            "/integrations/{}/hosts/{}/link",
            api::enc(&id.get_value()),
            api::enc(&ext)
        );
        spawn_local(async move {
            match api::send::<(), _>("PUT", &path, Some(&body)).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <section class="card">
            <h2>"External hosts"</h2>
            <p class="muted small">"Linked automatically by host name, then by an IP address only one host has. Ambiguous matches stay unlinked. A manual link or “Not ours” is never changed automatically."</p>
            <ErrorBanner err=err/>
            <div class="form-row">
                <label>"Show"
                    <select prop:value=move || filter.get() on:change=move |e| { filter.set(event_target_value(&e)); offset.set(0); }>
                        <option value="all">"All"</option>
                        <option value="linked">"Linked"</option>
                        <option value="unlinked">"Not linked"</option>
                    </select>
                </label>
                <label>"Search" <input type="search" prop:value=move || q.get()
                    on:change=move |e| { q.set(event_target_value(&e)); offset.set(0); }/></label>
            </div>
            <div class="table-card"><div class="table-scroll"><table>
                <thead><tr><th scope="col">"External host"</th><th scope="col">"Addresses"</th><th scope="col">"Availability"</th>
                    <th scope="col">"Open problems"</th><th scope="col">"Linked to"</th><th scope="col">"How"</th>
                    <th scope="col"><span class="sr-only">"Change link"</span></th></tr></thead>
                <tbody>
                    {move || hosts.get().map_or_else(|| loading_rows(7), |r| match r {
                        Err(e) => view! { <tr><td colspan="7">{error_box(&e)}</td></tr> }.into_any(),
                        Ok(p) if p.items.is_empty() => view! { <tr><td colspan="7"><EmptyState icon="search" title="No external hosts yet. They appear after the first successful poll."/></td></tr> }.into_any(),
                        Ok(p) => p.items.into_iter().map(|h| {
                            let (e1, e2, e3) = (h.external_id.clone(), h.external_id.clone(), h.external_id.clone());
                            let how = match h.link_method.as_deref() {
                                Some("hostname") => "host name",
                                Some("ip") => "IP address",
                                Some("manual") => "manual",
                                Some("excluded") => "not ours",
                                _ => "—",
                            };
                            view! {
                                <tr>
                                    <td>{h.name.clone()}
                                        {h.display_name.clone().map(|d| view! { <div class="muted small">{d}</div> })}
                                        {h.disabled.then(|| view! { " " <span class="badge">"not monitored"</span> })}</td>
                                    <td class="small">{h.ips.join(", ")}</td>
                                    <td><span class=availability_class(&h.availability)>{h.availability.clone()}</span>
                                        {h.external_status.clone().map(|s| view! { " " <span class="muted small">{s}</span> })}</td>
                                    <td>{h.open_events}</td>
                                    <td>{match (&h.agent_id, &h.agent_hostname) {
                                        (Some(a), Some(n)) => view! { <a href=format!("/hosts/{a}")>{n.clone()}</a> }.into_any(),
                                        _ => view! { <span class="muted">"not linked"</span> }.into_any(),
                                    }}</td>
                                    <td>{how}</td>
                                    <td class="nowrap">{move || can_write.get().then(|| {
                                        let (e1, e2, e3) = (e1.clone(), e2.clone(), e3.clone());
                                        view! {
                                            <select aria-label="Link to host" on:change=move |ev| {
                                                let v = event_target_value(&ev);
                                                if !v.is_empty() { decide(e1.clone(), json!({"mode": "agent", "agent_id": v})); }
                                            }>
                                                <option value="">"Link to…"</option>
                                                {move || ours.get().unwrap_or_default().into_iter().map(|o| view! {
                                                    <option value=o.id.clone()>{o.hostname.clone()}</option>
                                                }).collect_view()}
                                            </select>
                                            <button class="ghost small" on:click=move |_| decide(e2.clone(), json!({"mode": "exclude"}))>"Not ours"</button>
                                            <button class="ghost small" on:click=move |_| decide(e3.clone(), json!({"mode": "automatic"}))>"Automatic"</button>
                                        }
                                    })}</td>
                                </tr>
                            }
                        }).collect_view().into_any(),
                    })}
                </tbody>
            </table></div>
            <Pager total=Signal::derive(move || hosts.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/></div>
        </section>
    }
}

/// Host detail tab: availability, problems and alerts from integrations.
#[component]
pub fn ExternalTab(id: String) -> impl IntoView {
    let ctx = LocalResource::new(move || {
        let id = id.clone();
        async move {
            api::get::<ExternalContext>(&format!("/hosts/{}/external-context", api::enc(&id))).await
        }
    });
    move || {
        match ctx.get() {
        None => loading_block(),
        Some(Err(e)) => error_box(&e),
        Some(Ok(c)) if c.links.is_empty() && c.events.is_empty() => view! {
            <section class="card"><EmptyState icon="plug" title="Not linked to an integration"
                text="Wazuh and Zabbix are optional. Once an integration knows this host, its availability, problems and security alerts appear here.">
                <a class="button" href="/integrations">"Open integrations"</a>
            </EmptyState></section>
        }
        .into_any(),
        Some(Ok(c)) => view! {
            <div class="link-cards">{c.links.into_iter().map(link_card).collect_view()}</div>
            <EventList events=c.events/>
        }
        .into_any(),
    }
    }
}

fn link_card(l: HostLink) -> impl IntoView {
    let (icon, kind) = if l.kind == "zabbix" {
        ("activity", "Zabbix")
    } else {
        ("shield", "Wazuh")
    };
    view! {
        <section class="card">
            <div class="card-head"><h2><Icon name=icon/>{l.integration_name.clone()}</h2>
                <span class=availability_class(&l.availability)>{capital(&l.availability)}</span></div>
            <dl>
                <dt>"Type"</dt><dd>{kind}</dd>
                <dt>"Mapped to"</dt><dd>{l.name.clone()}
                    <span class="muted small">{match l.link_method.as_str() { "hostname" => " by host name", "ip" => " by IP address", _ => " by hand" }}</span></dd>
                <dt>"Reported state"</dt><dd>{l.external_status.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"Last data"</dt><dd>{ago(l.integration_last_success_at.as_deref())}</dd>
                <dt>"Integration"</dt><dd>{if l.integration_status == "failed" { badge("badge bad", "Sync failing") }
                    else if l.integration_last_success_at.is_none() { badge("badge warn", "Not synced yet") }
                    else { badge("badge ok", "Working") }}</dd>
            </dl>
        </section>
    }
}

#[component]
fn EventList(events: Vec<ExternalEvent>) -> impl IntoView {
    let severity = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let count = events.len();
    let events = StoredValue::new(events);
    let mut names: Vec<String> =
        events.with_value(|l| l.iter().map(|e| e.severity.clone()).collect());
    names.sort();
    names.dedup();
    let mut choices = options(&[("", "Any severity")]);
    choices.extend(names.into_iter().map(|n| (n.clone(), capital(&n))));
    view! {
        <section class="card">
            <div class="card-head">
                <h2><Icon name="shield-alert"/>"Problems and security alerts"<span class="count">{count}</span></h2>
                <div class="page-actions">
                    <FilterDropdown label="Kind" value=kind options=options(&[("", "Problems and alerts"), ("problem", "Problems"), ("alert", "Security alerts")])/>
                    <FilterDropdown label="Severity" value=severity options=choices/>
                </div>
            </div>
            {move || {
                let (sv, k) = (severity.get(), kind.get());
                let shown: Vec<ExternalEvent> = events.with_value(|l| l.iter()
                    .filter(|e| (sv.is_empty() || e.severity == sv) && (k.is_empty() || e.is_alert() == (k == "alert")))
                    .cloned().collect());
                if shown.is_empty() {
                    view! { <EmptyState icon="shield-check" title="Nothing to show" text="No problem or alert is recorded for these filters."/> }.into_any()
                } else {
                    view! { <ul class="list alert-list">{shown.into_iter().map(event_row).collect_view()}</ul> }.into_any()
                }
            }}
        </section>
    }
}

fn event_row(e: ExternalEvent) -> impl IntoView {
    let state = if e.is_alert() {
        badge("badge info", "Alert")
    } else if e.resolved_at.is_some() {
        badge("badge ok", "Resolved")
    } else if e.acknowledged {
        badge("badge warn", "Acknowledged")
    } else {
        badge("badge bad", "Open")
    };
    let mitre: Vec<String> = e.data["mitre"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    view! {
        <li>
            <span class=severity_class(&e.severity)>{capital(&e.severity)}</span>
            <div class="grow">
                <strong>{e.title.clone()}</strong>
                <div class="facts-line small">
                    <span>{e.integration_name.clone()}</span>
                    <span>{ago(Some(&e.occurred_at))}</span>
                    {e.rule_id.clone().map(|r| view! { <span>"Rule "{r}</span> })}
                    {(!mitre.is_empty()).then(|| view! { <span title="MITRE ATT&CK technique">"MITRE ATT&CK "{mitre.join(", ")}</span> })}
                </div>
            </div>
            {state}
        </li>
    }
}
