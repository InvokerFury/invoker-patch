//! Network devices, which the server reads over SNMP: the list, and one
//! device with its ports and their traffic.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_params_map, use_query_map};
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, Icon, LineChart, PageHeader, SearchInput,
    Segmented, Series, StatCard, Toasts, ago, badge, capital, error_box, loading_block, table_rows,
    thousands, use_shell, use_toasts,
};
use crate::live::every;
use crate::pages::aiops::{Periods, periods};
use crate::types::{NetworkDevice, NetworkDeviceDetail, NetworkPort, PortHistory, PortTraffic};

const URL: &str = "/aiops/network-devices";
const SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];

fn state_badge(d: &NetworkDevice) -> AnyView {
    if !d.enabled {
        return badge("badge", "Off");
    }
    match d.state.as_deref() {
        Some("ok") => badge("badge ok", "Answers"),
        Some("failing") => badge("badge bad", "No answer"),
        Some(_) => badge("badge warn", "Unknown"),
        None => badge("badge", "No result yet"),
    }
}

/// What a port that is not up is called.
fn port_badge(p: &NetworkPort) -> AnyView {
    match (p.state.as_str(), p.enabled) {
        ("up", _) => badge("badge ok", "Up"),
        (_, false) => badge("badge", "Turned off"),
        ("down", _) => badge(if p.watched { "badge bad" } else { "badge" }, "Down"),
        ("lower_down", _) => badge(
            if p.watched { "badge bad" } else { "badge" },
            "Down (port below)",
        ),
        ("absent", _) => badge(if p.watched { "badge bad" } else { "badge" }, "Missing"),
        (other, _) => {
            let s = capital(other);
            view! { <span class="badge warn">{s}</span> }.into_any()
        }
    }
}

/// Bits per second as people write them: in thousands, not in 1024.
fn unit(max: f64) -> (f64, &'static str) {
    if max >= 1e9 {
        (1e9, " Gbit/s")
    } else if max >= 1e6 {
        (1e6, " Mbit/s")
    } else if max >= 1e3 {
        (1e3, " kbit/s")
    } else {
        (1.0, " bit/s")
    }
}

fn rate(bps: Option<i64>) -> String {
    bps.map_or_else(
        || "–".into(),
        |b| {
            let (one, name) = unit(b as f64);
            if one > 1.0 {
                format!("{:.1}{name}", b as f64 / one)
            } else {
                format!("{b}{name}")
            }
        },
    )
}

fn speed(mbps: Option<i64>) -> String {
    match mbps {
        None => "–".into(),
        Some(s) if s >= 1000 && s % 1000 == 0 => format!("{} Gbit/s", s / 1000),
        Some(s) => format!("{} Mbit/s", thousands(s)),
    }
}

fn uptime(secs: i64) -> String {
    match secs {
        ..3600 => format!("{} min", secs / 60),
        3600..86_400 => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
        _ => format!("{} d {} h", secs / 86_400, secs % 86_400 / 3600),
    }
}

/// Reads a device now.
fn read_now(id: &str, toasts: Toasts) {
    let url = format!("{URL}/{}/run", api::enc(id));
    spawn_local(async move {
        match api::send::<Value, _>("POST", &url, None::<&()>).await {
            Ok(_) => toasts.ok("The device is read within a few seconds."),
            Err(e) => toasts.error(e.message),
        }
    });
}

#[component]
fn NotForGroups() -> impl IntoView {
    view! {
        <PageHeader title="Network devices" subtitle="Read by the Invoker server over SNMP."/>
        <EmptyState icon="network" title="Network devices belong to no host group, so your account does not show them"/>
    }
}

fn tiles(all: &[NetworkDevice]) -> impl IntoView + use<> {
    let on: Vec<&NetworkDevice> = all.iter().filter(|d| d.enabled).collect();
    let of = |s: &str| on.iter().filter(|d| d.state.as_deref() == Some(s)).count() as i64;
    let (failing, bad) = (of("failing"), on.iter().map(|d| d.ports_bad).sum::<i64>());
    let watched = on.iter().map(|d| d.ports_watched).sum::<i64>();
    let tone = |n: i64| if n > 0 { "bad" } else { "" };
    view! {
        <div class="tiles">
            <StatCard icon="check-circle" label="Answer" value=Some(thousands(of("ok"))) tone="ok"/>
            <StatCard icon="x-circle" label="Do not answer" value=Some(thousands(failing)) tone=tone(failing)/>
            <StatCard icon="alert" label="Watched ports with a problem" value=Some(thousands(bad)) tone=tone(bad)/>
            <StatCard icon="bell" label="Watched ports" value=Some(thousands(watched)) hint="Only these raise an alert"/>
        </div>
    }
}

#[component]
pub fn NetworkPage() -> impl IntoView {
    let toasts = use_toasts();
    let session = use_session();
    if session.limited() {
        return view! { <NotForGroups/> }.into_any();
    }
    let can_write = session.can("hosts.write");
    let reload = RwSignal::new(0u32);
    every(15, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<NetworkDevice>>(URL).await }
    });
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<NetworkDevice>);
    let deleting = RwSignal::new(false);
    let target = RwSignal::new(None::<NetworkDevice>);
    let remove = move |()| {
        let Some(d) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("{URL}/{}", api::enc(&d.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", d.name)),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    view! {
        <PageHeader title="Network devices" subtitle="Switches, routers, firewalls and access points. The Invoker server reads them over SNMP and changes nothing on them.">
            <Show when=move || can_write>
                <button type="button" on:click=move |_| { editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Add device"</button>
            </Show>
        </PageHeader>
        {move || list.get().and_then(Result::ok).filter(|l| !l.is_empty()).map(|l| tiles(&l))}
        <DataTable label="Network devices">
            <thead><tr><th scope="col">"Device"</th><th scope="col">"State"</th>
                <th scope="col">"Ports up"</th><th scope="col" class="hide-sm">"Watched"</th>
                <th scope="col" class="hide-md">"Running for"</th><th scope="col" class="hide-md">"Read"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get(), 7, "No network device is read yet. Add a switch, router, firewall or access point that answers over SNMP.", move |d| {
                    let row = StoredValue::new(d.clone());
                    let id = d.id.clone();
                    let answered = d.answered_at.is_some();
                    let bad = d.ports_bad;
                    view! {
                        <tr>
                            <td class="desc"><a href=format!("/aiops/network/{}", d.id)><strong>{d.name.clone()}</strong></a>
                                <div class="muted small">{d.access.host.clone()}</div></td>
                            <td>{state_badge(&d)}{d.detail.clone().map(|t| view! { <div class="muted small">{capital(&t)}</div> })}</td>
                            <td class="tnum">{if answered { format!("{} of {}", d.ports_up, d.ports) } else { "–".into() }}</td>
                            <td class="hide-sm tnum">{d.ports_watched}
                                {(bad > 0).then(|| view! { " "<span class="badge bad">{format!("{bad} with a problem")}</span> })}</td>
                            <td class="hide-md tnum">{d.uptime_secs.filter(|_| d.state.as_deref() == Some("ok")).map_or_else(|| "–".into(), uptime)}</td>
                            <td class="hide-md">{ago(d.checked_at.as_deref())}</td>
                            <td class="right">
                                {(can_write && d.enabled).then(|| view! { <button type="button" class="ghost small" on:click=move |_| read_now(&id, toasts)>"Read now"</button>" " })}
                                {can_write.then(|| view! {
                                    <button type="button" class="ghost small" on:click=move |_| { editing.set(Some(row.get_value())); form.set(true); }>"Edit"</button>" "
                                    <button type="button" class="ghost small" on:click=move |_| { target.set(Some(row.get_value())); deleting.set(true); }>"Delete"</button>
                                })}
                            </td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this device?" confirm="Delete device" danger=true on_confirm=remove>
            <p>{move || target.get().map(|d| d.name)}" is no longer read. Its ports and their history are deleted, and its open alerts end."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit device".to_owned() } else { "Add device".to_owned() })>
            {move || form.get().then(|| view! {
                <Form device=editing.get_untracked() on_saved=move |_: NetworkDevice| {
                    form.set(false);
                    toasts.ok("Saved. The device is read within a few seconds.");
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
    }
    .into_any()
}

#[component]
fn Form(
    device: Option<NetworkDevice>,
    #[prop(into)] on_saved: Callback<NetworkDevice>,
) -> impl IntoView {
    let d = device.as_ref();
    let id = StoredValue::new(d.map(|d| d.id.clone()));
    let text = |v: Option<String>, default: &str| RwSignal::new(v.unwrap_or(default.to_owned()));
    let login = d.map(|d| d.access.login.clone());
    let of = |f: fn(crate::types::SnmpLogin) -> Option<String>| login.clone().and_then(f);
    let name = text(d.map(|d| d.name.clone()), "");
    let host = text(d.map(|d| d.access.host.clone()), "");
    let port = text(d.map(|d| d.access.port.to_string()), "161");
    let version = text(of(|l| Some(l.version)), "v3");
    let user = text(of(|l| l.user), "");
    let digest = text(of(|l| l.digest), "sha256");
    let cipher = text(
        of(|l| (l.version == "v3").then(|| l.cipher.unwrap_or_default())),
        "aes128",
    );
    let community = text(None, "");
    let password = text(None, "");
    let cipher_password = text(None, "");
    let severity = text(d.map(|d| d.severity.clone()), "high");
    let every = RwSignal::new(d.map_or(300, |d| d.interval_secs));
    let enabled = RwSignal::new(d.is_none_or(|d| d.enabled));
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let words = |s: RwSignal<String>| s.get_untracked().trim().to_owned();
    let access = move || {
        let login = if version.get_untracked() == "v2c" {
            json!({ "version": "v2c" })
        } else {
            let c = cipher.get_untracked();
            json!({ "version": "v3", "user": words(user), "digest": digest.get_untracked(),
                "cipher": if c.is_empty() { Value::Null } else { c.into() } })
        };
        json!({ "host": words(host), "port": port.get_untracked().trim().parse::<u16>().ok(), "login": login })
    };
    let before = StoredValue::new(d.map(|_| access()));
    // The stored login is used only where it was entered for.
    let needed = move || {
        for s in [version, user, digest, cipher, host, port] {
            s.track();
        }
        before.get_value().as_ref() != Some(&access())
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let v2c = version.get_untracked() == "v2c";
        // Passwords can begin or end with a space.
        let (c, p, e) = (
            community.get_untracked(),
            password.get_untracked(),
            cipher_password.get_untracked(),
        );
        let encrypts = !cipher.with_untracked(String::is_empty);
        let secret = match v2c {
            true if c.is_empty() => Value::Null,
            true => json!({ "community": c }),
            false if p.is_empty() && (e.is_empty() || !encrypts) => Value::Null,
            false if encrypts => json!({ "password": p, "cipher_password": e }),
            false => json!({ "password": p }),
        };
        let body = json!({
            "name": words(name), "access": access(), "secret": secret, "severity": severity.get_untracked(),
            "interval_secs": every.get_untracked(), "enabled": enabled.get_untracked(),
        });
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("{URL}/{}", api::enc(&id));
                    api::send::<NetworkDevice, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<NetworkDevice, _>(URL, &body).await,
            };
            busy.set(false);
            match r {
                Ok(d) => on_saved.run(d),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let v3 = move || version.get() != "v2c";
    let hint = move || {
        if needed() {
            ""
        } else {
            "Leave empty to keep the stored one"
        }
    };
    let select = |label: &'static str,
                  value: RwSignal<String>,
                  options: &'static [(&'static str, &'static str)]| {
        view! {
            <label>{label}
                <select prop:value=move || value.get() on:change=move |e| value.set(event_target_value(&e))>
                    {options.iter().map(|(v, l)| view! { <option value=*v selected=move || value.get() == *v>{*l}</option> }).collect_view()}
                </select></label>
        }
    };
    let secret_field = move |label: &'static str, value: RwSignal<String>, least: &'static str| {
        view! {
            <label>{label}<input type="password" autocomplete="new-password" maxlength="128" minlength=least required=needed
                placeholder=hint prop:value=move || value.get() on:input=move |e| value.set(event_target_value(&e))/></label>
        }
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"Name"<input required maxlength="100" placeholder="Core switch" prop:value=move || name.get()
                on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"Host name or IP address"<input required maxlength="253" placeholder="192.0.2.10" prop:value=move || host.get()
                on:input=move |e| host.set(event_target_value(&e))/></label>
            <label>"UDP port"<input type="number" min="1" max="65535" required prop:value=move || port.get()
                on:input=move |e| port.set(event_target_value(&e))/></label>
            {select("SNMP version", version, &[("v3", "3, with a user"), ("v2c", "2c, with a community (not encrypted)")])}
            <Show when=move || !v3()>
                {secret_field("Community", community, "1")}
                <p class="muted small">"With version 2c, everyone on the way can read the community. Use one that can only read, and version 3 where the device has it."</p>
            </Show>
            <Show when=v3>
                <label>"User"<input required maxlength="32" prop:value=move || user.get()
                    on:input=move |e| user.set(event_target_value(&e))/></label>
                {select("Password is checked with", digest, &[("sha256", "SHA-256"), ("sha512", "SHA-512"), ("sha1", "SHA-1 (older devices)")])}
                {secret_field("Password", password, "8")}
                {select("Encryption", cipher, &[("aes128", "AES-128"), ("aes256", "AES-256"), ("aes256_cisco", "AES-256 (Cisco)"), ("", "None")])}
                <Show when=move || !cipher.with(String::is_empty)>
                    {secret_field("Password of the encryption", cipher_password, "8")}
                </Show>
            </Show>
            <label>"How often"
                <select on:change=move |e| every.set(event_target_value(&e).parse().unwrap_or(300))>
                    {
                        let now = every.get_untracked();
                        let mut all: Vec<(i64, String)> = [(60, "Every minute"), (300, "Every 5 minutes"), (900, "Every 15 minutes"), (3600, "Every hour")]
                            .into_iter().map(|(s, l)| (s, l.to_owned())).collect();
                        // Set through the API.
                        if !all.iter().any(|(s, _)| *s == now) {
                            all.push((now, format!("Every {now} seconds")));
                        }
                        all.into_iter().map(|(s, l)| view! { <option value=s.to_string() selected=s == now>{l}</option> }).collect_view()
                    }
                </select></label>
            <label>"Severity of the alerts"
                <select prop:value=move || severity.get() on:change=move |e| severity.set(event_target_value(&e))>
                    {SEVERITIES.iter().map(|s| view! { <option value=*s selected=move || severity.get() == *s>{capital(s)}</option> }).collect_view()}
                </select></label>
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"On"</label>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}

const SHOWN: &[(&str, &str)] = &[
    ("all", "All"),
    ("up", "Up"),
    ("watched", "Watched"),
    ("problem", "Problems"),
];

#[component]
pub fn NetworkDevicePage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let toasts = use_toasts();
    if session.limited() {
        return view! { <NotForGroups/> }.into_any();
    }
    let can_write = session.can("hosts.write");
    let params = use_params_map();
    let id = Memo::new(move |_| params.with(|p| p.get("id").unwrap_or_default()));
    let reload = RwSignal::new(0u32);
    every(15, move || reload.update(|n| *n += 1));
    let loaded = LocalResource::new(move || {
        reload.track();
        let url = format!("{URL}/{}", api::enc(&id.get()));
        async move { api::get::<NetworkDeviceDetail>(&url).await }
    });
    // Drawn again only when something changed.
    let detail = Memo::new(move |_| loaded.get());
    let title = Signal::derive(move || match detail.get() {
        Some(Ok(d)) => d.device.name,
        _ => "Network device".to_owned(),
    });
    Effect::new(move || {
        if let Some(Ok(d)) = detail.get() {
            shell.crumb.set(Some(d.device.name));
        }
    });
    // An alert about a port links here with its name.
    let query = use_query_map();
    let search = RwSignal::new(String::new());
    Effect::new(move || search.set(query.with(|q| q.get("port")).unwrap_or_default()));
    let shown = RwSignal::new("all".to_owned());
    let open = RwSignal::new(false);
    let port = RwSignal::new(None::<NetworkPort>);
    let busy = RwSignal::new(false);
    let watch = move |ports: Vec<i64>, watched: bool| {
        if busy.get_untracked() || ports.is_empty() {
            return;
        }
        busy.set(true);
        let url = format!("{URL}/{}/ports", api::enc(&id.get_untracked()));
        spawn_local(async move {
            let body = json!({ "ports": ports, "watched": watched });
            match api::send::<Value, _>("PUT", &url, Some(&body)).await {
                Ok(_) if watched => {
                    toasts.ok("Watched. An alert comes when it goes down or has many errors.")
                }
                Ok(_) => toasts.ok("No longer watched."),
                Err(e) => toasts.error(e.message),
            }
            busy.set(false);
            reload.update(|n| *n += 1);
        });
    };
    let filtered = move || {
        let needle = search.get().trim().to_lowercase();
        let which = shown.get();
        detail.get().map(|r| {
            r.map(|d| {
                d.ports
                    .into_iter()
                    .filter(|p| match which.as_str() {
                        "up" => p.state == "up",
                        "watched" => p.watched,
                        "problem" => p.problem.is_some(),
                        _ => true,
                    })
                    .filter(|p| {
                        let alias = p.alias.as_deref().unwrap_or_default();
                        p.name.to_lowercase().contains(&needle)
                            || alias.to_lowercase().contains(&needle)
                    })
                    .collect::<Vec<_>>()
            })
        })
    };
    // Ports that are up and not watched yet.
    let unwatched = Memo::new(move |_| match detail.get() {
        Some(Ok(d)) => {
            let new = d.ports.iter().filter(|p| p.state == "up" && !p.watched);
            new.map(|p| p.id).collect::<Vec<_>>()
        }
        _ => vec![],
    });
    let on = Memo::new(move |_| matches!(detail.get(), Some(Ok(d)) if d.device.enabled));
    view! {
        <PageHeader title=title>
            <Show when=move || can_write && !unwatched.with(Vec::is_empty)>
                <button type="button" class="ghost" disabled=move || busy.get()
                    on:click=move |_| watch(unwatched.get_untracked(), true)>"Watch all ports that are up"</button>
            </Show>
            <Show when=move || can_write && on.get()>
                <button type="button" on:click=move |_| read_now(&id.get_untracked(), toasts)>"Read now"</button>
            </Show>
        </PageHeader>
        {move || match detail.get() {
            None => loading_block(),
            Some(Err(e)) if e.status == 404 => view! { <EmptyState icon="network" title="This network device does not exist"/> }.into_any(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(d)) => about(&d.device).into_any(),
        }}
        <Show when=move || matches!(detail.get(), Some(Ok(_)))>
            <div class="toolbar">
                <SearchInput value=search placeholder="Name or description of a port"/>
                <Segmented label="Ports to show" value=shown options=SHOWN/>
            </div>
            <DataTable label="Ports">
                <thead><tr><th scope="col">"Port"</th><th scope="col">"State"</th>
                    <th scope="col" class="hide-md">"Speed"</th><th scope="col" class="hide-sm">"In"</th>
                    <th scope="col" class="hide-sm">"Out"</th><th scope="col" class="hide-md">"Errors"</th>
                    <th scope="col">"Alerts"</th>
                    <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
                <tbody>
                    {move || table_rows(filtered(), 8, "No port matches, or the device has not answered yet.", move |p| {
                        let row = StoredValue::new(p.clone());
                        let (pid, watched) = (p.id, p.watched);
                        let label = format!("Alerts for {}", p.name);
                        view! {
                            <tr>
                                <td class="desc"><strong>{p.name.clone()}</strong>{p.alias.clone().map(|a| view! { <div class="muted small">{a}</div> })}</td>
                                <td>{port_badge(&p)}<div class="muted small">{ago(Some(&p.since))}</div></td>
                                <td class="hide-md tnum">{speed(p.speed_mbps)}</td>
                                <td class="hide-sm tnum">{rate(p.in_bps)}</td>
                                <td class="hide-sm tnum">{rate(p.out_bps)}</td>
                                <td class="hide-md tnum">{match p.error_percent {
                                    None => view! { "–" }.into_any(),
                                    Some(e) if p.problem.as_deref() == Some("errors") => view! { <span class="badge bad">{format!("{e:.2}%")}</span> }.into_any(),
                                    Some(e) => view! { {if e > 0.0 && e < 0.01 { "< 0.01%".into() } else { format!("{e:.2}%") }} }.into_any(),
                                }}</td>
                                <td>{if can_write {
                                    view! { <button type="button" class="ghost small" aria-pressed=watched.to_string() aria-label=label
                                        disabled=move || busy.get() on:click=move |_| watch(vec![pid], !watched)>{if watched { "Watched" } else { "Watch" }}</button> }.into_any()
                                } else {
                                    view! { <span class="muted">{if watched { "Watched" } else { "–" }}</span> }.into_any()
                                }}</td>
                                <td class="right"><button type="button" class="ghost small"
                                    on:click=move |_| { port.set(Some(row.get_value())); open.set(true); }>"Traffic"</button></td>
                            </tr>
                        }
                    })}
                </tbody>
            </DataTable>
        </Show>
        <DetailPanel open=open title=Signal::derive(move || port.get().map_or_else(String::new, |p| p.name))>
            {move || open.get().then(|| port.get_untracked()).flatten().map(|p| view! { <Traffic device=id.get_untracked() port=p/> })}
        </DetailPanel>
    }
    .into_any()
}

fn about(d: &NetworkDevice) -> impl IntoView + use<> {
    let l = &d.access.login;
    let login = if l.version == "v2c" {
        "Version 2c, not encrypted".to_owned()
    } else {
        let how = match l.cipher {
            Some(_) => "encrypted",
            None => "not encrypted",
        };
        format!(
            "Version 3 as {}, {how}",
            l.user.as_deref().unwrap_or_default()
        )
    };
    let line =
        |label: &'static str, v: Option<String>| v.map(|v| view! { <dt>{label}</dt><dd>{v}</dd> });
    let stale = d.state.as_deref() != Some("ok");
    view! {
        <section class="card">
            <div class="card-head"><h2>"Summary"</h2></div>
            <dl>
                <dt>"State"</dt><dd>{state_badge(d)}{d.detail.clone().map(|t| view! { " "{capital(&t)} })}</dd>
                {line("Name on the device", d.sys_name.clone())}
                {line("Description", d.description.clone())}
                {line("Location", d.location.clone())}
                {line("Running for", d.uptime_secs.filter(|_| !stale).map(uptime))}
                <dt>"Address"</dt><dd>{format!("{}, UDP port {}", d.access.host, d.access.port)}</dd>
                <dt>"Login"</dt><dd>{login}</dd>
                <dt>"Last answer"</dt><dd>{ago(d.answered_at.as_deref())}</dd>
            </dl>
            {(stale && d.answered_at.is_some()).then(|| view! {
                <p class="muted small">"The ports below are as the device last reported them."</p>
            })}
            {d.more_ports.then(|| view! {
                <p class="muted small">"This device has more than 512 ports. The first 512 are read."</p>
            })}
        </section>
    }
}

const RANGES: &[(&str, &str)] = &[("1", "24 h"), ("7", "7 days"), ("30", "30 days")];

/// What went through a port, and its errors.
#[component]
fn Traffic(device: String, port: NetworkPort) -> impl IntoView {
    let url = StoredValue::new(format!(
        "{URL}/{}/traffic?port={}",
        api::enc(&device),
        port.id
    ));
    let range = RwSignal::new("1".to_owned());
    let data = LocalResource::new(move || {
        let days = range.get();
        async move {
            let r = api::get::<PortHistory>(&format!("{}&days={days}", url.get_value())).await;
            r.map(|t| (days.parse::<i64>().unwrap_or(1), t))
        }
    });
    view! {
        {port.alias.map(|a| view! { <p class="muted">{a}</p> })}
        <Segmented label="Period" value=range options=RANGES/>
        {move || match data.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok((_, t))) if t.points.is_empty() => view! {
                <EmptyState icon="history" title="No traffic is known for this period" text="It takes two readings of a port that is up."/>
            }.into_any(),
            Some(Ok((days, t))) => charts(&t.points, days, t.step_minutes * 60).into_any(),
        }}
    }
}

fn charts(t: &[PortTraffic], days: i64, step: i64) -> impl IntoView + use<> {
    let ats: Vec<&str> = t.iter().map(|b| b.start.as_str()).collect();
    let Periods {
        x,
        labels,
        short,
        index,
    } = periods(&ats, days * 86_400, step);
    let values = |f: &dyn Fn(&PortTraffic) -> f64| -> Vec<Option<f64>> {
        index.iter().map(|i| i.map(|i| f(&t[i]))).collect()
    };
    let (one, name) = unit(
        t.iter()
            .flat_map(|b| [b.in_bps, b.out_bps])
            .fold(0.0, f64::max),
    );
    let round = move |v: f64| (v / one * 100.0).round() / 100.0;
    let line = |name: &str, slot, values| Series {
        name: name.into(),
        slot,
        values,
    };
    let rates = vec![
        line("In", 1, values(&|b| round(b.in_bps))),
        line("Out", 3, values(&|b| round(b.out_bps))),
    ];
    let notes = index
        .iter()
        .map(|i| {
            i.map_or_else(String::new, |i| {
                format!(
                    "Highest: {} in, {} out",
                    rate(Some(t[i].in_max_bps as i64)),
                    rate(Some(t[i].out_max_bps as i64))
                )
            })
        })
        .collect();
    let faults = vec![
        line("Errors", 1, values(&|b| b.errors)),
        line("Discarded", 3, values(&|b| b.discards)),
    ];
    view! {
        <h3>"Traffic"</h3>
        <LineChart label="Traffic of the port" x=x.clone() x_labels=labels.clone() axis_labels=short.clone() series=rates suffix=name notes=notes/>
        <h3>"Packets with errors, and discarded"</h3>
        <LineChart label="Packets with errors, and discarded packets" x=x x_labels=labels axis_labels=short series=faults/>
        <p class="muted small">"Means of each period, by the counters of the device. A gap means that the port was down, or was not read."</p>
    }
}
