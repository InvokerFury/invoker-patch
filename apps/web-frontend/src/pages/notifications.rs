//! Notifications: the alert feed, channels (Telegram, email), alert rules
//! and delivery history. The server enforces every permission; the UI only
//! hides actions the user cannot take. Channel credentials are write-only:
//! the server never sends them back, only a masked hint.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{EmptyState, Pager, error_box, loading_rows};
use crate::pages::short_time;
use crate::types::{
    AlertEvent, AlertKind, AlertRule, Channel, Delivery, HostGroup, Page, TestResult,
    severity_class,
};

const PAGE: i64 = 50;
const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

#[component]
fn SubNav() -> impl IntoView {
    let session = use_session();
    view! {
        <h1>"Notifications"</h1>
        <nav class="tabs" aria-label="Notifications">
            <A href="/notifications" exact=true attr:class="tab">"Alerts"</A>
            <A href="/notifications/channels" attr:class="tab">"Channels"</A>
            <A href="/notifications/rules" attr:class="tab">"Alert rules"</A>
            <Show when=move || session.can("notifications.read")>
                <A href="/notifications/deliveries" attr:class="tab">"Delivery history"</A>
            </Show>
        </nav>
    }
}

fn link_for(a: &AlertEvent) -> Option<(String, String)> {
    if let Some(job) = &a.patch_job_id {
        return Some((format!("/patching/{job}"), "Patch job".into()));
    }
    if let Some(agent) = &a.agent_id {
        return Some((
            format!("/hosts/{agent}?tab=vulnerabilities"),
            a.hostname.clone().unwrap_or_else(|| "Host".into()),
        ));
    }
    a.cve_id.as_ref().map(|c| (format!("/cves/{c}"), c.clone()))
}

// ------------------------------------------------------------------ alerts

#[component]
pub fn AlertsPage() -> impl IntoView {
    let session = use_session();
    let err = RwSignal::new(None::<String>);
    let state = RwSignal::new("open".to_owned());
    let min = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let alerts = LocalResource::new(move || {
        reload.track();
        let (s, m, off) = (state.get(), min.get(), offset.get());
        async move {
            let mut q = format!("/alerts?limit={PAGE}&offset={off}");
            if !s.is_empty() {
                q.push_str(&format!("&state={}", api::enc(&s)));
            }
            if !m.is_empty() {
                q.push_str(&format!("&min_severity={}", api::enc(&m)));
            }
            api::get::<Page<AlertEvent>>(&q).await
        }
    });
    // Live view: refresh every 30 seconds.
    let handle = set_interval_with_handle(
        move || reload.update(|n| *n += 1),
        std::time::Duration::from_secs(30),
    )
    .ok();
    on_cleanup(move || {
        if let Some(h) = handle {
            h.clear();
        }
    });
    let can_ack = move || session.can("vulnerabilities.triage") || session.can("patches.execute");
    let ack = move |id: i64| {
        spawn_local(async move {
            match api::send::<(), ()>("POST", &format!("/alerts/{id}/acknowledge"), None).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <SubNav/>
        <p class="muted desc">"Every alert the platform raised, whether or not a rule sent it. A problem stays open until it is resolved; acknowledging it stops escalation. Updates every 30 seconds."</p>
        <ErrorBanner err=err/>
        <div class="toolbar">
            <select aria-label="State" on:change=move |e| { offset.set(0); state.set(event_target_value(&e)); }>
                <option value="open" selected>"Open"</option>
                <option value="acknowledged">"Acknowledged"</option>
                <option value="resolved">"Resolved and one-off"</option>
                <option value="">"All"</option>
            </select>
            <select aria-label="Minimum severity" on:change=move |e| { offset.set(0); min.set(event_target_value(&e)); }>
                <option value="">"Any severity"</option>
                {SEVERITIES.iter().rev().map(|s| view! { <option value=*s>{format!("{s} and above")}</option> }).collect_view()}
            </select>
        </div>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr>
                <th scope="col">"Severity"</th><th scope="col">"Alert"</th><th scope="col">"About"</th>
                <th scope="col">"Raised (UTC)"</th><th scope="col">"State"</th><th scope="col">"Sent"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || alerts.get().map_or_else(|| loading_rows(7), |r| match r {
                    Err(e) => view! { <tr><td colspan="7">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(p) if p.items.is_empty() => view! { <tr><td colspan="7"><EmptyState icon="search" title="No alerts."/></td></tr> }.into_any(),
                    Ok(p) => p.items.into_iter().map(|a| {
                        let id = a.id;
                        let open = a.state == "open" && a.recovery_of.is_none();
                        let state_label = if a.recovery_of.is_some() {
                            "recovery".to_owned()
                        } else if a.state == "acknowledged" {
                            format!("acknowledged by {}", a.acknowledged_by_name.clone().unwrap_or_default())
                        } else {
                            a.state.clone()
                        };
                        let link = link_for(&a);
                        view! {
                            <tr>
                                <td><span class=severity_class(&a.severity)>{a.severity.clone()}</span>
                                    {a.kev.then(|| view! { " " <span class="badge kev" title="CISA Known Exploited Vulnerabilities">"KEV"</span> })}</td>
                                <td>
                                    <strong>{a.title.clone()}</strong>
                                    <div class="muted small">{a.summary.clone()}</div>
                                    <div class="muted small"><code>{a.kind.clone()}</code>
                                        {(a.occurrences > 1).then(|| format!(" · seen {} times", a.occurrences))}
                                        {a.escalated_at.as_ref().map(|_| " · escalated")}</div>
                                </td>
                                <td>{link.map(|(href, label)| view! { <a href=href>{label}</a> })}</td>
                                <td class="nowrap">{short_time(&a.created_at)}</td>
                                <td>{state_label}</td>
                                <td class="nowrap">{a.deliveries_sent}
                                    {(a.deliveries_failed > 0).then(|| view! { " " <span class="badge bad">{format!("{} failed", a.deliveries_failed)}</span> })}</td>
                                <td>{(open && can_ack()).then(|| view! {
                                    <button class="ghost small" on:click=move |_| ack(id)>"Acknowledge"</button>
                                })}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div>
        <Pager total=Signal::derive(move || alerts.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/></div>
    }
}

// ------------------------------------------------------------------ channels

#[component]
pub fn ChannelsPage() -> impl IntoView {
    let session = use_session();
    let err = RwSignal::new(None::<String>);
    let info = RwSignal::new(None::<String>);
    let reload = RwSignal::new(0u32);
    let channels = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Channel>>("/notification-channels").await }
    });
    // Form (create, or edit when `editing` is set).
    let editing = RwSignal::new(None::<Channel>);
    let kind = RwSignal::new("telegram".to_owned());
    let name = RwSignal::new(String::new());
    let enabled = RwSignal::new(true);
    let secret = RwSignal::new(String::new());
    let chat = RwSignal::new(String::new());
    let thread = RwSignal::new(String::new());
    let host = RwSignal::new(String::new());
    let port = RwSignal::new("587".to_owned());
    let tls = RwSignal::new("starttls".to_owned());
    let user = RwSignal::new(String::new());
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());

    let reset = move || {
        editing.set(None);
        name.set(String::new());
        enabled.set(true);
        secret.set(String::new());
        chat.set(String::new());
        thread.set(String::new());
        host.set(String::new());
        port.set("587".into());
        tls.set("starttls".into());
        user.set(String::new());
        from.set(String::new());
        to.set(String::new());
    };
    let edit = move |c: Channel| {
        let s = &c.settings;
        kind.set(c.kind.clone());
        name.set(c.name.clone());
        enabled.set(c.enabled);
        secret.set(String::new());
        chat.set(s["chat_id"].as_str().unwrap_or_default().to_owned());
        thread.set(
            s["message_thread_id"]
                .as_i64()
                .map(|t| t.to_string())
                .unwrap_or_default(),
        );
        host.set(s["host"].as_str().unwrap_or_default().to_owned());
        port.set(
            s["port"]
                .as_u64()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "587".into()),
        );
        tls.set(s["tls"].as_str().unwrap_or("starttls").to_owned());
        user.set(s["username"].as_str().unwrap_or_default().to_owned());
        from.set(s["from"].as_str().unwrap_or_default().to_owned());
        let recipients: Vec<&str> = s["to"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        to.set(recipients.join(", "));
        editing.set(Some(c));
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        info.set(None);
        let settings = if kind.get() == "telegram" {
            let t = thread.get();
            let t = t.trim();
            let thread_id = if t.is_empty() {
                Value::Null
            } else if let Ok(n) = t.parse::<i64>() {
                json!(n)
            } else {
                err.set(Some("The topic id must be a number.".into()));
                return;
            };
            json!({"kind": "telegram", "chat_id": chat.get().trim(), "message_thread_id": thread_id})
        } else {
            let Ok(p) = port.get().trim().parse::<u16>() else {
                err.set(Some("The port must be a number.".into()));
                return;
            };
            let u = user.get();
            let recipients: Vec<String> = to
                .get()
                .split([',', ';', ' ', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            json!({"kind": "email", "host": host.get().trim(), "port": p, "tls": tls.get(),
                "username": if u.trim().is_empty() { Value::Null } else { json!(u.trim()) },
                "from": from.get().trim(), "to": recipients})
        };
        let s = secret.get();
        let mut body =
            json!({"name": name.get().trim(), "enabled": enabled.get(), "settings": settings});
        if !s.is_empty() {
            body["secret"] = json!(s);
        }
        let current = editing.get();
        spawn_local(async move {
            let res = match &current {
                Some(c) => {
                    api::send::<Channel, _>(
                        "PUT",
                        &format!("/notification-channels/{}", api::enc(&c.id)),
                        Some(&body),
                    )
                    .await
                }
                None => api::post::<Channel, _>("/notification-channels", &body).await,
            };
            match res {
                Ok(c) => {
                    info.set(Some(format!(
                        "Saved channel “{}”. Use Test to check it.",
                        c.name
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
        info.set(Some("Sending a test message…".into()));
        spawn_local(async move {
            match api::send::<TestResult, ()>(
                "POST",
                &format!("/notification-channels/{}/test", api::enc(&id)),
                None,
            )
            .await
            {
                Ok(r) if r.sent => info.set(Some("Test message sent.".into())),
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
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/notification-channels/{}", api::enc(&id))).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let can_write = move || session.can("notifications.write");
    let is_tg = move || kind.get() == "telegram";
    let secret_label = move || {
        let what = if is_tg() {
            "Bot token"
        } else {
            "SMTP password"
        };
        match editing.get() {
            Some(c) if c.has_secret => format!(
                "{what} (stored: {}; leave empty to keep)",
                c.secret_hint.unwrap_or_default()
            ),
            _ => what.to_owned(),
        }
    };

    view! {
        <SubNav/>
        <p class="muted desc">"Where alerts are sent. Credentials are encrypted on the server and never shown again; only the last characters are displayed."</p>
        <ErrorBanner err=err/>
        {move || info.get().map(|m| view! { <div class="notice" role="status">{m}</div> })}
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr><th scope="col">"Name"</th><th scope="col">"Kind"</th><th scope="col">"Sends to"</th>
                <th scope="col">"Credential"</th><th scope="col">"Last result"</th><th scope="col">"Queue"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || channels.get().map_or_else(|| loading_rows(7), |r| match r {
                    Err(e) => view! { <tr><td colspan="7">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(cs) if cs.is_empty() => view! { <tr><td colspan="7"><EmptyState icon="search" title="No channels yet."/></td></tr> }.into_any(),
                    Ok(cs) => cs.into_iter().map(|c| {
                        let (id1, id2) = (c.id.clone(), c.id.clone());
                        let c2 = c.clone();
                        let last = match (&c.last_success_at, &c.last_failure_at) {
                            (_, Some(f)) if c.last_success_at.as_ref().is_none_or(|s| s < f) => view! {
                                <span class="badge bad">"failing"</span>
                                <div class="error small">{c.last_error.clone().unwrap_or_default()}</div>
                            }.into_any(),
                            (Some(s), _) => view! { <span class="badge ok">"ok"</span> " " <span class="muted small">{short_time(s)}</span> }.into_any(),
                            _ => view! { <span class="muted">"not used yet"</span> }.into_any(),
                        };
                        view! {
                            <tr>
                                <td>{c.name.clone()} {(!c.enabled).then(|| view! { " " <span class="badge">"disabled"</span> })}</td>
                                <td>{if c.kind == "telegram" { "Telegram" } else { "Email" }}</td>
                                <td>{c.target()}</td>
                                <td>{c.secret_hint.clone().unwrap_or_else(|| "none".into())}</td>
                                <td>{last}</td>
                                <td class="nowrap">{format!("{} pending", c.pending)}
                                    {(c.dead > 0).then(|| view! { " " <a href="/notifications/deliveries"><span class="badge bad">{format!("{} dead", c.dead)}</span></a> })}</td>
                                <td class="nowrap">{can_write().then(|| view! {
                                    <button class="ghost small" on:click=move |_| test(id1.clone())>"Test"</button>
                                    <button class="ghost small" on:click=move |_| edit(c2.clone())>"Edit"</button>
                                    <button class="ghost small" on:click=move |_| remove(id2.clone())>"Delete"</button>
                                })}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div></div>
        <Show when=can_write>
            <section class="card">
                <h2>{move || if editing.get().is_some() { "Edit channel" } else { "New channel" }}</h2>
                <form on:submit=submit class="form-grid" autocomplete="off">
                    <label>"Kind"
                        <select prop:value=move || kind.get() disabled=move || editing.get().is_some()
                            on:change=move |e| kind.set(event_target_value(&e))>
                            <option value="telegram">"Telegram"</option>
                            <option value="email">"Email (SMTP)"</option>
                        </select>
                    </label>
                    <label>"Name" <input required maxlength="100" placeholder="SecOps on-call"
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    <Show when=is_tg fallback=move || view! {
                        <div class="form-row">
                            <label>"SMTP server" <input required placeholder="smtp.example.com" prop:value=move || host.get()
                                on:input=move |e| host.set(event_target_value(&e))/></label>
                            <label>"Port" <input type="number" min="1" max="65535" required prop:value=move || port.get()
                                on:input=move |e| port.set(event_target_value(&e))/></label>
                            <label>"Security"
                                <select prop:value=move || tls.get() on:change=move |e| tls.set(event_target_value(&e))>
                                    <option value="starttls">"STARTTLS"</option>
                                    <option value="tls">"TLS"</option>
                                    <option value="none">"None (localhost relay only)"</option>
                                </select>
                            </label>
                        </div>
                        <label>"Username (optional)" <input prop:value=move || user.get()
                            on:input=move |e| user.set(event_target_value(&e))/></label>
                        <label>"From" <input type="email" required placeholder="patch@example.com" prop:value=move || from.get()
                            on:input=move |e| from.set(event_target_value(&e))/></label>
                        <label>"To (comma-separated)" <input required placeholder="secops@example.com" prop:value=move || to.get()
                            on:input=move |e| to.set(event_target_value(&e))/></label>
                    }>
                        <label>"Chat id" <input required placeholder="-1001234567890 or @channel" prop:value=move || chat.get()
                            on:input=move |e| chat.set(event_target_value(&e))/></label>
                        <label>"Topic id (optional)" <input inputmode="numeric" prop:value=move || thread.get()
                            on:input=move |e| thread.set(event_target_value(&e))/></label>
                    </Show>
                    <label>{secret_label}
                        <input type="password" autocomplete="new-password" prop:value=move || secret.get()
                            on:input=move |e| secret.set(event_target_value(&e))/></label>
                    <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                        on:change=move |e| enabled.set(event_target_checked(&e))/>"Enabled"</label>
                    <div class="form-row">
                        <button type="submit">{move || if editing.get().is_some() { "Save changes" } else { "Create channel" }}</button>
                        <Show when=move || editing.get().is_some()>
                            <button type="button" class="ghost" on:click=move |_| reset()>"Cancel"</button>
                        </Show>
                    </div>
                </form>
            </section>
        </Show>
    }
}

// ------------------------------------------------------------------ rules

#[component]
pub fn RulesPage() -> impl IntoView {
    let session = use_session();
    let err = RwSignal::new(None::<String>);
    let reload = RwSignal::new(0u32);
    let rules = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<AlertRule>>("/alert-rules").await }
    });
    let channels = LocalResource::new(move || {
        reload.track();
        async {
            api::get::<Vec<Channel>>("/notification-channels")
                .await
                .unwrap_or_default()
        }
    });
    let host_groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let kinds = LocalResource::new(|| async {
        api::get::<Vec<AlertKind>>("/alert-kinds")
            .await
            .unwrap_or_default()
    });
    let channel_name = move |id: &str| {
        channels
            .get()
            .and_then(|cs| cs.iter().find(|c| c.id == id).map(|c| c.name.clone()))
            .unwrap_or_else(|| id.chars().take(8).collect())
    };

    let name = RwSignal::new(String::new());
    let sel_kinds = RwSignal::new(Vec::<String>::new());
    let min = RwSignal::new("high".to_owned());
    let crit = RwSignal::new(Vec::<String>::new());
    let sel_groups = RwSignal::new(Vec::<String>::new());
    let envs = RwSignal::new(String::new());
    let kev_only = RwSignal::new(false);
    let sel_channels = RwSignal::new(Vec::<String>::new());
    let recovery = RwSignal::new(true);
    let escalate = RwSignal::new(String::new());
    let esc_channels = RwSignal::new(Vec::<String>::new());

    let toggle = |sig: RwSignal<Vec<String>>, v: String| {
        sig.update(|xs| {
            if let Some(i) = xs.iter().position(|x| *x == v) {
                xs.remove(i);
            } else {
                xs.push(v);
            }
        })
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let esc = escalate.get();
        let esc = esc.trim();
        let minutes = if esc.is_empty() {
            Value::Null
        } else if let Ok(m) = esc.parse::<i32>() {
            json!(m)
        } else {
            err.set(Some("Escalation delay must be a number of minutes.".into()));
            return;
        };
        let environments: Vec<String> = envs
            .get()
            .split(',')
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        let body = json!({
            "name": name.get().trim(), "event_kinds": sel_kinds.get(), "min_severity": min.get(),
            "criticalities": crit.get(), "group_ids": sel_groups.get(), "environments": environments,
            "kev_only": kev_only.get(), "channel_ids": sel_channels.get(),
            "notify_recovery": recovery.get(), "escalate_after_minutes": minutes,
            "escalation_channel_ids": if minutes.is_null() { vec![] } else { esc_channels.get() },
        });
        spawn_local(async move {
            match api::post::<AlertRule, _>("/alert-rules", &body).await {
                Ok(_) => {
                    name.set(String::new());
                    sel_kinds.set(vec![]);
                    sel_channels.set(vec![]);
                    sel_groups.set(vec![]);
                    envs.set(String::new());
                    escalate.set(String::new());
                    esc_channels.set(vec![]);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let mute = move |r: AlertRule, hours: Option<i64>| {
        let until = hours.map(|h| {
            let ms = js_sys::Date::now() + (h as f64) * 3_600_000.0;
            String::from(js_sys::Date::new(&ms.into()).to_iso_string())
        });
        let body = r.body_with_mute(until);
        spawn_local(async move {
            match api::send::<AlertRule, _>(
                "PUT",
                &format!("/alert-rules/{}", api::enc(&r.id)),
                Some(&body),
            )
            .await
            {
                Ok(_) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/alert-rules/{}", api::enc(&id))).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let can_write = move || session.can("notifications.write");
    let channel_boxes = move |sig: RwSignal<Vec<String>>| {
        move || {
            channels
                .get()
                .unwrap_or_default()
                .into_iter()
                .map(|c| {
                    let (v1, v2) = (c.id.clone(), c.id.clone());
                    view! {
                        <label class="check"><input type="checkbox"
                            prop:checked=move || sig.with(|xs| xs.contains(&v1))
                            on:change=move |_| toggle(sig, v2.clone())/>{c.name.clone()}</label>
                    }
                })
                .collect_view()
        }
    };

    view! {
        <SubNav/>
        <p class="muted desc">"A rule sends matching alerts to its channels. An alert matching several rules reaches each channel once. Muting a rule (for maintenance) still records its alerts."</p>
        <ErrorBanner err=err/>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr><th scope="col">"Rule"</th><th scope="col">"Sends"</th><th scope="col">"To"</th>
                <th scope="col">"Escalation"</th><th scope="col">"State"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || rules.get().map_or_else(|| loading_rows(6), |r| match r {
                    Err(e) => view! { <tr><td colspan="6">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(rs) if rs.is_empty() => view! { <tr><td colspan="6"><EmptyState icon="search" title="No rules yet: alerts are recorded but not sent."/></td></tr> }.into_any(),
                    Ok(rs) => rs.into_iter().map(|r| {
                        let group_label = {
                            let all = host_groups.get().unwrap_or_default();
                            r.group_ids.iter().map(|id| all.iter().find(|g| &g.id == id)
                                .map(|g| g.name.clone()).unwrap_or_else(|| id.chars().take(8).collect()))
                                .collect::<Vec<_>>().join("/")
                        };
                        let sends = format!(
                            "{} · {} and above{}{}{}{}",
                            if r.event_kinds.is_empty() { "all kinds".to_owned() } else { r.event_kinds.join(", ") },
                            r.min_severity,
                            if r.kev_only { " · KEV only" } else { "" },
                            if r.criticalities.is_empty() { String::new() } else { format!(" · {} hosts", r.criticalities.join("/")) },
                            if r.group_ids.is_empty() { String::new() } else { format!(" · groups {group_label}") },
                            if r.environments.is_empty() { String::new() } else { format!(" · env {}", r.environments.join("/")) },
                        );
                        let to = r.channel_ids.iter().map(|c| channel_name(c)).collect::<Vec<_>>().join(", ");
                        let esc = r.escalate_after_minutes.map(|m| format!(
                            "after {m} min → {}",
                            r.escalation_channel_ids.iter().map(|c| channel_name(c)).collect::<Vec<_>>().join(", ")
                        )).unwrap_or_else(|| "none".into());
                        let muted = r.muted_until.as_ref().filter(|m| m.as_str() > String::from(js_sys::Date::new_0().to_iso_string()).as_str()).cloned();
                        let (r1, id) = (r.clone(), r.id.clone());
                        view! {
                            <tr>
                                <td>{r.name.clone()}</td>
                                <td>{sends}</td>
                                <td>{to}</td>
                                <td>{esc}</td>
                                <td>{match &muted {
                                    Some(m) => view! { <span class="badge warn">{format!("muted until {} UTC", short_time(m))}</span> }.into_any(),
                                    None if !r.enabled => view! { <span class="badge">"disabled"</span> }.into_any(),
                                    None => view! { <span class="badge ok">"active"</span> }.into_any(),
                                }}</td>
                                <td class="nowrap">{can_write().then(|| {
                                    let is_muted = muted.is_some();
                                    view! {
                                        {if is_muted {
                                            view! { <button class="ghost small" on:click=move |_| mute(r1.clone(), None)>"Unmute"</button> }.into_any()
                                        } else {
                                            view! { <button class="ghost small" on:click=move |_| mute(r1.clone(), Some(4))>"Mute 4 h"</button> }.into_any()
                                        }}
                                        <button class="ghost small" on:click=move |_| remove(id.clone())>"Delete"</button>
                                    }
                                })}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div></div>
        <Show when=can_write>
            <section class="card">
                <h2>"New rule"</h2>
                <form on:submit=submit class="form-grid">
                    <label>"Name" <input required maxlength="100" placeholder="Critical and KEV to SecOps"
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    <label>"Lowest severity sent"
                        <select prop:value=move || min.get() on:change=move |e| min.set(event_target_value(&e))>
                            {SEVERITIES.iter().map(|s| view! { <option value=*s>{*s}</option> }).collect_view()}
                        </select>
                    </label>
                    <fieldset>
                        <legend>"Alert kinds (none ticked: all)"</legend>
                        {move || kinds.get().unwrap_or_default().into_iter().map(|k| {
                            let (v1, v2) = (k.kind.clone(), k.kind.clone());
                            view! {
                                <label class="check" title=k.description.clone()><input type="checkbox"
                                    prop:checked=move || sel_kinds.with(|xs| xs.contains(&v1))
                                    on:change=move |_| toggle(sel_kinds, v2.clone())/><code>{k.kind.clone()}</code></label>
                            }
                        }).collect_view()}
                    </fieldset>
                    <fieldset>
                        <legend>"Host criticality (none ticked: any)"</legend>
                        {["critical", "high", "medium", "low"].into_iter().map(|c| view! {
                            <label class="check"><input type="checkbox"
                                prop:checked=move || crit.with(|xs| xs.iter().any(|x| x == c))
                                on:change=move |_| toggle(crit, c.to_owned())/>{c}</label>
                        }).collect_view()}
                    </fieldset>
                    <fieldset>
                        <legend>"Host groups (none ticked: any)"</legend>
                        {move || host_groups.get().unwrap_or_default().into_iter().map(|g| {
                            let (v1, v2) = (g.id.clone(), g.id.clone());
                            view! {
                                <label class="check"><input type="checkbox"
                                    prop:checked=move || sel_groups.with(|xs| xs.contains(&v1))
                                    on:change=move |_| toggle(sel_groups, v2.clone())/>{g.name.clone()}</label>
                            }
                        }).collect_view()}
                    </fieldset>
                    <label>"Environments (comma-separated, empty: any)"
                        <input maxlength="200" placeholder="production, staging"
                            prop:value=move || envs.get() on:input=move |e| envs.set(event_target_value(&e))/></label>
                    <label class="check"><input type="checkbox" prop:checked=move || kev_only.get()
                        on:change=move |e| kev_only.set(event_target_checked(&e))/>"Only CISA KEV vulnerabilities"</label>
                    <fieldset>
                        <legend>"Send to"</legend>
                        {channel_boxes(sel_channels)}
                    </fieldset>
                    <label class="check"><input type="checkbox" prop:checked=move || recovery.get()
                        on:change=move |e| recovery.set(event_target_checked(&e))/>"Also send recoveries"</label>
                    <label>"Escalate if still open after (minutes, optional)"
                        <input type="number" min="5" max="10080" prop:value=move || escalate.get()
                            on:input=move |e| escalate.set(event_target_value(&e))/></label>
                    <Show when=move || !escalate.get().trim().is_empty()>
                        <fieldset>
                            <legend>"Escalate to"</legend>
                            {channel_boxes(esc_channels)}
                        </fieldset>
                    </Show>
                    <button type="submit">"Create rule"</button>
                </form>
            </section>
        </Show>
    }
}

// ------------------------------------------------------------------ deliveries

#[component]
pub fn DeliveriesPage() -> impl IntoView {
    let session = use_session();
    let err = RwSignal::new(None::<String>);
    let status = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let rows = LocalResource::new(move || {
        reload.track();
        let (s, off) = (status.get(), offset.get());
        async move {
            let mut q = format!("/notification-deliveries?limit={PAGE}&offset={off}");
            if !s.is_empty() {
                q.push_str(&format!("&status={}", api::enc(&s)));
            }
            api::get::<Page<Delivery>>(&q).await
        }
    });
    let retry = move |id: i64| {
        spawn_local(async move {
            match api::send::<(), ()>(
                "POST",
                &format!("/notification-deliveries/{id}/retry"),
                None,
            )
            .await
            {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let badge = |s: &str| match s {
        "sent" => "badge ok",
        "dead" => "badge bad",
        "failed" => "badge warn",
        _ => "badge",
    };

    view! {
        <SubNav/>
        <p class="muted desc">"Each message to each channel. Failed sends are retried with increasing delays; after the last attempt, or when the channel refuses (wrong token, bot removed), the message is dead-lettered. Requeue it once the channel is fixed."</p>
        <ErrorBanner err=err/>
        <div class="toolbar">
            <select aria-label="Status" on:change=move |e| { offset.set(0); status.set(event_target_value(&e)); }>
                <option value="">"All"</option>
                {["pending", "failed", "dead", "sent", "suppressed"].into_iter().map(|s| view! { <option value=s>{s}</option> }).collect_view()}
            </select>
        </div>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr><th scope="col">"Created (UTC)"</th><th scope="col">"Alert"</th><th scope="col">"Channel"</th>
                <th scope="col">"Rule"</th><th scope="col">"Status"</th><th scope="col">"Attempts"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || rows.get().map_or_else(|| loading_rows(7), |r| match r {
                    Err(e) => view! { <tr><td colspan="7">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(p) if p.items.is_empty() => view! { <tr><td colspan="7"><EmptyState icon="search" title="Nothing here."/></td></tr> }.into_any(),
                    Ok(p) => p.items.into_iter().map(|d| {
                        let id = d.id;
                        let kind = if d.recovery { "recovery" } else if d.purpose == "escalation" { "escalation" } else { "" };
                        view! {
                            <tr>
                                <td class="nowrap">{short_time(&d.created_at)}</td>
                                <td><span class=severity_class(&d.severity)>{d.severity.clone()}</span> " " {d.event_title.clone()}
                                    {(!kind.is_empty()).then(|| view! { " " <span class="badge">{kind}</span> })}</td>
                                <td>{d.channel_name.clone()}</td>
                                <td>{d.rule_name.clone().unwrap_or_default()}</td>
                                <td><span class=badge(&d.status)>{d.status.clone()}</span>
                                    {d.sent_at.as_ref().map(|s| view! { " " <span class="muted small">{short_time(s)}</span> })}
                                    {(d.status == "failed").then(|| view! { <div class="muted small">{format!("next try {}", short_time(&d.next_attempt_at))}</div> })}
                                    {d.last_error.clone().map(|e| view! { <div class="error small">{e}</div> })}</td>
                                <td>{d.attempts}</td>
                                <td>{(d.status == "dead" && session.can("notifications.write")).then(|| view! {
                                    <button class="ghost small" on:click=move |_| retry(id)>"Requeue"</button>
                                })}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div>
        <Pager total=Signal::derive(move || rows.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/></div>
    }
}
