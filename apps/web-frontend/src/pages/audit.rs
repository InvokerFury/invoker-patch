use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    DataTable, DateRangePicker, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, SearchInput,
    badge, error_box, humanize, loading_block, options, table_rows, use_toasts,
};
use crate::pages::short_time;
use crate::types::{AuditRecord, ForwardStatus, ForwardTest, ForwardTo, Forwarding, Page};

const PAGE: i64 = 50;

/// `patch_job.approve` as `Patch job: approve`.
pub fn action_text(action: &str) -> String {
    match action.split_once('.') {
        Some(("ai", what)) => format!("AI: {what}"),
        Some(("ai_provider", what)) => format!("AI provider: {what}"),
        Some((area, what)) => format!("{}: {}", humanize(area), what.replace(['_', '.'], " ")),
        None => humanize(action),
    }
}

/// The start of the day after `date`, so that the chosen day is included.
fn day_after(date: &str) -> Option<String> {
    let ms = js_sys::Date::parse(&format!("{date}T00:00:00Z"));
    if date.is_empty() || ms.is_nan() {
        return None;
    }
    let next = js_sys::Date::new(&(ms + 86_400_000.0).into());
    Some(String::from(next.to_iso_string()))
}

fn outcome_badge(o: &str) -> AnyView {
    badge(
        match o {
            "success" => "badge ok",
            "denied" => "badge warn",
            _ => "badge bad",
        },
        humanize(o),
    )
}

fn target(r: &AuditRecord) -> AnyView {
    match (&r.target_type, &r.target_id) {
        (Some(t), id) => view! {
            <span>{humanize(t)}</span>
            {id.clone().map(|i| view! { <div class="muted small clip" title=i.clone()><code>{i.clone()}</code></div> })}
        }
        .into_any(),
        _ => view! { <span class="muted">"—"</span> }.into_any(),
    }
}

#[component]
pub fn AuditPage() -> impl IntoView {
    let query = use_query_map();
    let action = RwSignal::new(String::new());
    Effect::new(move || action.set(query.with(|q| q.get("action")).unwrap_or_default()));
    let outcome = RwSignal::new(String::new());
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let filters = Signal::derive(move || {
        let mut q = String::new();
        for (key, value) in [("action", action.get()), ("outcome", outcome.get())] {
            if !value.is_empty() {
                q.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        if !from.get().is_empty() {
            q.push_str(&format!("&from={}T00:00:00Z", api::enc(&from.get())));
        }
        if let Some(end) = day_after(&to.get()) {
            q.push_str(&format!("&to={}", api::enc(&end)));
        }
        q
    });
    Effect::new(move |_| {
        from.track();
        to.track();
        offset.set(0);
    });
    let export_href = move || {
        format!(
            "/api/v1/audit-logs/export?{}",
            filters.get().trim_start_matches('&')
        )
    };
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(None::<AuditRecord>);
    let records = LocalResource::new(move || {
        let q = format!(
            "/audit-logs?limit={PAGE}&offset={}{}",
            offset.get(),
            filters.get()
        );
        async move { api::get::<Page<AuditRecord>>(&q).await }
    });
    let total = Signal::derive(move || records.get().and_then(Result::ok).map_or(0, |p| p.total));
    let session = use_session();
    let forwarding = RwSignal::new(false);
    view! {
        <PageHeader title="Audit log" subtitle="Who did what, from where, and whether it was allowed. Records cannot be changed.">
            {(session.can_shared("settings.write") && session.can("audit.read")).then(|| view! {
                <button type="button" on:click=move |_| forwarding.set(true)><Icon name="send" class="icon sm"/>"Send to a SIEM"</button>
            })}
        </PageHeader>
        <DetailPanel open=forwarding title="Send the audit log to a syslog server or SIEM">
            <Show when=move || forwarding.get()><ForwardingPanel/></Show>
        </DetailPanel>
        <div class="toolbar">
            <SearchInput value=action offset=offset placeholder="Action, or prefix like auth."/>
            <FilterDropdown label="Result" value=outcome offset=offset options=options(&[
                ("", "All results"), ("success", "Success"), ("failure", "Failure"), ("denied", "Denied")])/>
            <DateRangePicker from=from to=to/>
            <span class="grow"></span><a class="button" href=export_href download=""><Icon name="download" class="icon sm"/>"Export CSV"</a>
        </div>
        <DataTable label="Audit log" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Time (UTC)"</th><th scope="col">"User"</th><th scope="col">"Action"</th>
                <th scope="col">"Resource"</th><th scope="col" class="hide-sm">"Source IP"</th><th scope="col">"Result"</th>
                <th scope="col"><span class="sr-only">"Details"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(records.get().map(|r| r.map(|p| p.items)), 7, "No records match.", move |r| {
                    let rec = r.clone();
                    view! {
                        <tr>
                            <td class="nowrap">{short_time(&r.occurred_at)}</td>
                            <td>{r.actor_name.clone().unwrap_or_else(|| humanize(&r.actor_type))}</td>
                            <td>{action_text(&r.action)}<div class="muted small"><code>{r.action.clone()}</code></div></td>
                            <td>{target(&r)}</td>
                            <td class="hide-sm">{r.client_ip.clone().unwrap_or_else(|| "—".into())}</td>
                            <td>{outcome_badge(&r.outcome)}</td>
                            <td class="right"><button type="button" class="ghost small"
                                on:click=move |_| { chosen.set(Some(rec.clone())); open.set(true); }>"Details"</button></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title=Signal::derive(move || chosen.with(|c| c.as_ref().map(|r| action_text(&r.action)).unwrap_or_default()))>
            {move || chosen.get().map(|r| view! {
                <dl>
                    <dt>"Time (UTC)"</dt><dd>{short_time(&r.occurred_at)}</dd>
                    <dt>"User"</dt><dd>{r.actor_name.clone().unwrap_or_else(|| "—".into())}" ("{humanize(&r.actor_type)}")"</dd>
                    <dt>"Action"</dt><dd><code>{r.action.clone()}</code></dd>
                    <dt>"Resource"</dt><dd>{target(&r)}</dd>
                    <dt>"Source IP"</dt><dd>{r.client_ip.clone().unwrap_or_else(|| "—".into())}</dd>
                    <dt>"Result"</dt><dd>{outcome_badge(&r.outcome)}</dd>
                </dl>
                <h3 class="section-title">"Recorded details"</h3>
                <pre>{serde_json::to_string_pretty(&r.details).unwrap_or_default()}</pre>
            })}
        </DetailPanel>
    }
}

#[component]
fn ForwardingPanel() -> impl IntoView {
    let reload = RwSignal::new(0u32);
    let stored = LocalResource::new(move || {
        reload.track();
        async { api::get::<Forwarding>("/audit-forwarding").await }
    });
    move || match stored.get() {
        None => loading_block(),
        Some(Err(e)) => error_box(&e),
        Some(Ok(f)) => view! {
            {f.destination.as_ref().zip(f.status).map(|(d, s)| forwarding_status(d.enabled, s))}
            <ForwardingForm current=f.destination reload/>
        }
        .into_any(),
    }
}

fn forwarding_status(enabled: bool, s: ForwardStatus) -> impl IntoView {
    let state = match (enabled, &s.failing_since) {
        (_, Some(_)) => badge("badge bad", "Failing"),
        (false, _) => badge("badge", "Off"),
        (true, None) if s.last_sent_at.is_some() => badge("badge ok", "Working"),
        (true, None) => badge("badge", "Nothing sent yet"),
    };
    view! {
        <dl>
            <dt>"State"</dt><dd>{state}</dd>
            <dt>"Last sent (UTC)"</dt><dd>{s.last_sent_at.as_deref().map_or_else(|| "Never".into(), short_time)}</dd>
            <dt>"Waiting records"</dt><dd class="tnum">{s.waiting}</dd>
            {s.failing_since.map(|t| view! { <dt>"Failing since (UTC)"</dt><dd>{short_time(&t)}</dd> })}
        </dl>
        {s.last_error.map(|e| view! { <div class="error">{e}</div> })}
    }
}

#[component]
fn ForwardingForm(current: Option<ForwardTo>, reload: RwSignal<u32>) -> impl IntoView {
    let toasts = use_toasts();
    let c = current.unwrap_or_else(|| ForwardTo {
        enabled: true,
        host: String::new(),
        port: 6514,
        transport: "tls".into(),
        format: "json".into(),
        framing: "newline".into(),
        ca_pem: None,
    });
    let enabled = RwSignal::new(c.enabled);
    let host = RwSignal::new(c.host);
    let port = RwSignal::new(c.port.to_string());
    let transport = RwSignal::new(c.transport);
    let format = RwSignal::new(c.format);
    let framing = RwSignal::new(c.framing);
    let ca = RwSignal::new(c.ca_pem.unwrap_or_default());
    let err = RwSignal::new(None::<String>);
    let done = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let body = move || {
        err.set(None);
        done.set(None);
        let Ok(port) = port.get_untracked().trim().parse::<i32>() else {
            err.set(Some("The port must be a number.".into()));
            return None;
        };
        Some(ForwardTo {
            enabled: enabled.get_untracked(),
            host: host.get_untracked(),
            port,
            transport: transport.get_untracked(),
            format: format.get_untracked(),
            framing: framing.get_untracked(),
            ca_pem: Some(ca.get_untracked()).filter(|c| !c.trim().is_empty()),
        })
    };
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(b) = body() else { return };
        busy.set(true);
        spawn_local(async move {
            match api::send::<Forwarding, _>("PUT", "/audit-forwarding", Some(&b)).await {
                Ok(_) => {
                    toasts.ok(if b.enabled {
                        "Saved. New audit records are sent from now on."
                    } else {
                        "Saved. The audit log is not sent."
                    });
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    let test = move |_| {
        let Some(b) = body() else { return };
        busy.set(true);
        spawn_local(async move {
            match api::send::<ForwardTest, _>("POST", "/audit-forwarding/test", Some(&b)).await {
                Ok(t) => match t.error {
                    None => done.set(Some(if b.transport == "udp" {
                        "Test message sent. UDP does not report whether it arrived, so look for it in the SIEM.".into()
                    } else {
                        "Test message sent. Look for \"Test message from Invoker Patch\" in the SIEM.".into()
                    })),
                    Some(e) => err.set(Some(e)),
                },
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    let stream = move || transport.with(|t| t != "udp");
    view! {
        <form on:submit=save class="form-grid" autocomplete="off">
            <ErrorBanner err=err/>
            {move || done.get().map(|d| view! { <p role="status">{badge("badge ok", "Sent")}" "{d}</p> })}
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"Send new audit records"</label>
            <label>"Host"<input maxlength="253" placeholder="siem.example.com" prop:value=host
                on:input=move |e| host.set(event_target_value(&e))/></label>
            <label>"Port"<input inputmode="numeric" maxlength="5" prop:value=port
                on:input=move |e| port.set(event_target_value(&e))/></label>
            <label>"Transport"<FilterDropdown label="Transport" value=transport options=options(&[
                ("tls", "TLS (encrypted)"), ("tcp", "TCP (not encrypted)"), ("udp", "UDP (not encrypted, can lose records)")])/></label>
            <label>"Format"<FilterDropdown label="Format" value=format options=options(&[
                ("json", "JSON"), ("cef", "CEF (ArcSight, QRadar)")])/></label>
            <Show when=stream>
                <label>"Message separation"<FilterDropdown label="Message separation" value=framing options=options(&[
                    ("newline", "New line (most receivers)"), ("octet", "Octet counting (RFC 5425)")])/></label>
            </Show>
            <Show when=move || transport.with(|t| t == "tls")>
                <label>"Private CA certificate (PEM, optional)"<textarea rows="3" placeholder="-----BEGIN CERTIFICATE-----"
                    prop:value=move || ca.get() on:input=move |e| ca.set(event_target_value(&e))></textarea></label>
            </Show>
            <p class="muted small">"Records from before are not sent: export them as CSV. While the receiver is down, new records wait here and an alert is sent after 5 minutes."</p>
            <div class="page-actions">
                <button type="submit" disabled=busy>"Save"</button>
                <button type="button" class="ghost" disabled=busy on:click=test>"Send a test message"</button>
            </div>
        </form>
    }
}
