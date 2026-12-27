//! Optional integrations (Zabbix, Wazuh): configuration, poll status,
//! external hosts and their links, and a host's external context tab.
//! The server enforces every permission; credentials are write-only.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, FilterDropdown, Icon, PageHeader, Pager,
    SearchInput, ago, badge, capital, error_box, loading_block, options, table_rows, use_toasts,
};
use crate::live::{self, use_live};
use crate::types::{
    Channel, ExternalContext, ExternalEvent, Host, HostLink, Integration, IntegrationHost,
    IntegrationTest, Page, availability_class, severity_class,
};

const PAGE: i64 = 50;

fn status_badge(i: &Integration) -> AnyView {
    if !i.enabled {
        return badge("badge", "Disabled");
    }
    match i.status.as_str() {
        "ok" => badge("badge ok", "Connected"),
        "failed" => badge("badge bad", "Failing"),
        "running" => badge("badge info", "Syncing"),
        _ => badge("badge", "Not synced yet"),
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
    let toasts = use_toasts();
    let form = RwSignal::new(false);
    let hosts_open = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
    let channels = LocalResource::new(move || {
        let allowed = session.can("notifications.read");
        async move {
            if allowed {
                api::get::<Vec<Channel>>("/notification-channels")
                    .await
                    .ok()
            } else {
                None
            }
        }
    });
    let reload = RwSignal::new(0u32);
    use_live().on(&[live::INTEGRATIONS], 5, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Integration>>("/integrations").await }
    });
    let selected = RwSignal::new((String::new(), String::new()));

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
        err.set(None);
        editing.set(Some(i));
        form.set(true);
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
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
                    toasts.ok(format!(
                        "Saved {}. It is polled within a minute; Test checks it now.",
                        i.name
                    ));
                    form.set(false);
                    reset();
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let test = move |id: String| {
        toasts.ok("Connecting.");
        spawn_local(async move {
            match api::send::<IntegrationTest, ()>(
                "POST",
                &format!("/integrations/{}/test", api::enc(&id)),
                None,
            )
            .await
            {
                Ok(r) if r.ok => toasts.ok(format!(
                    "Connected{}: {} hosts, {} problems or alerts.",
                    r.version
                        .map(|v| format!(" (version {v})"))
                        .unwrap_or_default(),
                    r.hosts,
                    r.events
                )),
                Ok(r) => toasts.error(format!("Test failed: {}", r.error.unwrap_or_default())),
                Err(e) => toasts.error(e.message),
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
                Ok(()) => toasts.ok("Sync requested. Results appear within a minute."),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/integrations/{}", api::enc(&id))).await {
                Ok(()) => {
                    toasts.ok("Integration deleted.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let add = move |k: &'static str| {
        err.set(None);
        kind.set(k.to_owned());
        reset();
        form.set(true);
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

    let card_for = move |i: Integration| {
        let (test_id, sync_id) = (i.id.clone(), i.id.clone());
        let which = (i.id.clone(), i.name.clone());
        let which2 = which.clone();
        let i2 = i.clone();
        view! {
            <section class="card int-card">
                <div class="top"><span class="logo"><Icon name={if i.kind == "wazuh" { "shield" } else { "activity" }}/></span>
                    <div class="grow"><h2>{i.name.clone()}</h2><span class="muted small">{i.kind_label()}</span></div>{status_badge(&i)}</div>
                {i.last_error.clone().map(|m| view! { <div class="error small">{m}</div> })}
                <dl>
                    <dt>"Last sync"</dt><dd>{ago(i.last_success_at.as_deref())}</dd>
                    <dt>"Hosts linked"</dt><dd>{format!("{} of {}", i.linked_hosts, i.hosts)}</dd>
                    <dt>"Open problems"</dt><dd>{i.open_events}</dd>
                </dl>
                <div class="foot">
                    <button type="button" class="ghost small" on:click=move |_| { selected.set(which.clone()); hosts_open.set(true); }>"Hosts"</button>
                    {can_write().then(|| view! {
                        <button type="button" class="ghost small" on:click=move |_| test(test_id.clone())>"Test"</button>
                        <button type="button" class="ghost small" on:click=move |_| sync(sync_id.clone())>"Sync"</button>
                        <button type="button" class="ghost small" on:click=move |_| edit(i2.clone())>"Configure"</button>
                        <button type="button" class="ghost small" on:click=move |_| { doomed.set(which2.clone()); deleting.set(true); }>"Delete"</button>
                    })}
                </div>
            </section>
        }
    };
    // A system nobody has set up yet.
    let offer = move |k: &'static str,
                      icon: &'static str,
                      title: &'static str,
                      text: &'static str| {
        view! {
            <section class="card int-card">
                <div class="top"><span class="logo"><Icon name=icon/></span><div class="grow"><h2>{title}</h2></div>{badge("badge", "Not configured")}</div>
                <p>{text}</p>
                <div class="foot">{can_write().then(|| view! { <button type="button" class="small" on:click=move |_| add(k)>"Configure"</button> })}</div>
            </section>
        }
    };
    // Telegram and SMTP are notification channels; show their real state.
    let channel_card = move |k: &'static str,
                             icon: &'static str,
                             title: &'static str,
                             text: &'static str| {
        let own: Option<Vec<Channel>> = channels
            .get()
            .flatten()
            .map(|l| l.into_iter().filter(|c| c.kind == k).collect());
        let failing =
            |c: &Channel| c.last_failure_at.is_some() && c.last_success_at < c.last_failure_at;
        let (state, last) = match &own {
            None => (
                view! { <span class="muted small">"Status not available"</span> }.into_any(),
                None,
            ),
            Some(l) if l.is_empty() => (badge("badge", "Not configured"), None),
            Some(l) => (
                match l.iter().filter(|c| failing(c)).count() {
                    0 if l.iter().all(|c| c.last_success_at.is_none()) => {
                        badge("badge", "Not used yet")
                    }
                    0 => badge("badge ok", "Working"),
                    n => badge("badge bad", format!("{n} failing")),
                },
                Some((
                    l.len(),
                    l.iter().filter_map(|c| c.last_success_at.clone()).max(),
                )),
            ),
        };
        view! {
            <section class="card int-card">
                <div class="top"><span class="logo"><Icon name=icon/></span><div class="grow"><h2>{title}</h2></div>{state}</div>
                <p>{text}</p>
                {last.map(|(n, t)| view! { <dl><dt>"Channels"</dt><dd>{n}</dd><dt>"Last message"</dt><dd>{ago(t.as_deref())}</dd></dl> })}
                <div class="foot"><a class="button small" href="/notifications/channels">"Configure and test"</a></div>
            </section>
        }
    };
    let info_card = |icon: &'static str,
                     title: &'static str,
                     state: &'static str,
                     text: &'static str,
                     detail: &'static str| {
        view! {
            <section class="card int-card">
                <div class="top"><span class="logo"><Icon name=icon/></span><div class="grow"><h2>{title}</h2></div><span class="badge plain">{state}</span></div>
                <p>{text}</p>
                <p class="muted small">{detail}</p>
            </section>
        }
    };

    view! {
        <PageHeader title="Integrations"
            subtitle="All optional. Invoker Unified Platform works the same without them and never changes anything in the connected systems.">
            <Show when=can_write>
                <button type="button" on:click=move |_| add("zabbix")><Icon name="plus" class="icon sm"/>"Add integration"</button>
            </Show>
        </PageHeader>
        <h2 class="section-title">"Monitoring and security"</h2>
        <div class="link-cards">
            {move || match list.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(v)) => {
                    let has = |k: &str| v.iter().any(|i| i.kind == k);
                    let (wazuh, zabbix) = (has("wazuh"), has("zabbix"));
                    view! {
                        {v.into_iter().map(card_for).collect_view()}
                        {(!wazuh).then(|| offer("wazuh", "shield", "Wazuh", "Agent status and security alerts for your hosts, read from the Wazuh API and indexer."))}
                        {(!zabbix).then(|| offer("zabbix", "activity", "Zabbix", "Host availability and open problems, read from the Zabbix API."))}
                    }.into_any()
                }
            }}
            {info_card("chart", "Grafana", "Server setting", "Hosts, vulnerabilities, compliance and jobs as Prometheus metrics, with an example dashboard and alert rules.",
                "Point Prometheus at /metrics on the API and the worker. Invoker Unified Platform cannot tell whether something reads them.")}
        </div>
        <h2 class="section-title">"Notifications and secrets"</h2>
        <div class="link-cards">
            {move || channel_card("telegram", "send", "Telegram", "Alerts to a chat, group or topic through a bot.")}
            {move || channel_card("email", "mail", "SMTP email", "Alerts by email through your mail server.")}
            {move || channel_card("slack", "send", "Slack", "Alerts to a Slack channel through an incoming webhook.")}
            {move || channel_card("teams", "users", "Microsoft Teams", "Alerts to a Teams channel through a workflow.")}
            {move || channel_card("discord", "send", "Discord", "Alerts to a Discord channel through a webhook.")}
            {move || channel_card("ntfy", "bell", "ntfy", "Push messages to phones and desktops, with ntfy.sh or your own server.")}
            {move || channel_card("webhook", "plug", "Webhook", "Alerts as signed JSON to your own system, for example a ticket tool.")}
            {move || channel_card("jira", "check", "Jira", "A ticket for each problem or patch job, with later news as comments.")}
            {move || channel_card("servicenow", "check", "ServiceNow", "An incident or change request for each problem or patch job.")}
            {info_card("key", "OpenBao", "Server setting", "Holds the key that encrypts stored credentials. Without it, the server creates a key file on first start.",
                "Set under secrets.openbao in the server configuration. Its state is written to the server log, not shown here.")}
        </div>
        <ConfirmDialog open=deleting title="Delete this integration?" confirm="Delete integration" danger=true
            on_confirm=move |()| remove(doomed.get_untracked().0)>
            <p>{move || doomed.get().1}": its host links, problems and stored credential are removed. Nothing changes in the connected system."</p>
        </ConfirmDialog>
        <DetailPanel open=hosts_open title=Signal::derive(move || format!("Hosts in {}", selected.get().1))>
            <ExternalHosts id=selected.get_untracked().0 can_write=Signal::derive(can_write)/>
        </DetailPanel>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Configure integration".to_owned() } else { "New integration".to_owned() })>
            <ErrorBanner err=err/>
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
                    <div><button type="submit">{move || if editing.get().is_some() { "Save changes" } else { "Add integration" }}</button></div>
                </form>
        </DetailPanel>
    }
}

#[component]
fn ExternalHosts(id: String, can_write: Signal<bool>) -> impl IntoView {
    let toasts = use_toasts();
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
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let total = Signal::derive(move || hosts.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <p class="muted">"Linked by host name, then by an IP address only one host has. Ambiguous matches stay unlinked. A choice you make here is never changed automatically."</p>
        <div class="toolbar">
            <SearchInput value=q offset=offset placeholder="Search external hosts"/>
            <FilterDropdown label="Link" value=filter offset=offset options=options(&[("all", "All"), ("linked", "Linked"), ("unlinked", "Not linked")])/>
        </div>
        <DataTable label="External hosts" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"External host"</th><th scope="col">"Availability"</th><th scope="col">"Linked to"</th></tr></thead>
            <tbody>
                {move || table_rows(hosts.get().map(|r| r.map(|p| p.items)), 3, "No external hosts. They appear after the first successful sync.", move |h| {
                    let ext = StoredValue::new(h.external_id.clone());
                    let how = match h.link_method.as_deref() {
                        Some("hostname") => "By host name",
                        Some("ip") => "By IP address",
                        Some("manual") => "Chosen manually",
                        Some("excluded") => "Marked as not ours",
                        _ => "No match",
                    };
                    view! {
                        <tr>
                            <td><strong>{h.name.clone()}</strong>
                                {h.display_name.clone().filter(|d| *d != h.name).map(|d| view! { <div class="muted small">{d}</div> })}
                                <div class="muted small">{h.ips.join(", ")}</div></td>
                            <td><span class=availability_class(&h.availability)>{capital(&h.availability)}</span>
                                {h.disabled.then(|| view! { " "{badge("badge", "Not monitored")} })}
                                <div class="muted small">{format!("{} open problems", h.open_events)}</div></td>
                            <td>{match (&h.agent_id, &h.agent_hostname) {
                                    (Some(a), Some(n)) => view! { <a href=format!("/hosts/{a}")>{n.clone()}</a> }.into_any(),
                                    _ => view! { <span class="muted">"Not linked"</span> }.into_any(),
                                }}<div class="muted small">{how}</div>
                                {move || can_write.get().then(|| view! {
                                    <select class="small" aria-label="Change link" on:change=move |ev| {
                                        let body = match event_target_value(&ev).as_str() {
                                            "" => return,
                                            "exclude" => json!({"mode": "exclude"}),
                                            "automatic" => json!({"mode": "automatic"}),
                                            v => json!({"mode": "agent", "agent_id": v}),
                                        };
                                        decide(ext.get_value(), body);
                                    }>
                                        <option value="">"Change link"</option>
                                        <option value="automatic">"Match automatically"</option>
                                        <option value="exclude">"Not one of our hosts"</option>
                                        <optgroup label="Link to host">
                                            {move || ours.get().unwrap_or_default().into_iter().map(|o| view! {
                                                <option value=o.id.clone()>{o.hostname.clone()}</option>
                                            }).collect_view()}
                                        </optgroup>
                                    </select>
                                })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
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
