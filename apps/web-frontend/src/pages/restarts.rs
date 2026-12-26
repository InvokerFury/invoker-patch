//! Restarting services that still use replaced files: the requests, their
//! decisions and what each host reported back.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    DataTable, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, ago, badge, options,
    table_rows, use_toasts,
};
use crate::live::{self, every, use_live};
use crate::pages::short_time;
use crate::types::{HostService, Page, ServiceRestart};

const PAGE: i64 = 50;
/// The most services in one request.
const MAX: usize = 50;

const STATUSES: &[(&str, &str)] = &[
    ("open", "Waiting and running"),
    ("requested", "Waits for approval"),
    ("completed", "Completed"),
    ("failed", "Failed"),
    ("rejected", "Rejected"),
    ("cancelled", "Cancelled"),
    ("expired", "Not decided in time"),
    ("", "All"),
];

fn status_badge(status: &str) -> AnyView {
    match status {
        "requested" => badge("badge warn", "Waits for approval"),
        "queued" => badge("badge", "Waits for the host"),
        "running" => badge("badge", "Running"),
        "completed" => badge("badge ok", "Completed"),
        "failed" => badge("badge bad", "Failed"),
        "rejected" => badge("badge", "Rejected"),
        "cancelled" => badge("badge", "Cancelled"),
        _ => badge("badge", "Not decided in time"),
    }
}

fn result_badge(result: Option<&str>) -> AnyView {
    match result {
        Some("restarted") => badge("badge ok", "Restarted"),
        Some("not_needed") => badge("badge", "Not needed"),
        Some("refused") => badge("badge warn", "Refused by the host"),
        Some("failed") => badge("badge bad", "Failed"),
        _ => ().into_any(),
    }
}

/// Each service with what the host did, once it has answered.
fn services(r: &ServiceRestart) -> AnyView {
    let rows = r.services.iter().map(|name| {
        let done = r
            .results
            .iter()
            .find(|x| x["service"] == Value::String(name.clone()));
        let detail = done.and_then(|d| d["detail"].as_str()).map(str::to_owned);
        view! {
            <li><strong>{name.clone()}</strong>" "{result_badge(done.and_then(|d| d["result"].as_str()))}
                {detail.map(|d| view! { <div class="muted small">{d}</div> })}</li>
        }
    });
    view! { <ul class="plain">{rows.collect_view()}</ul> }.into_any()
}

#[component]
pub fn ServiceRestartsPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let status = RwSignal::new("open".to_owned());
    let offset = RwSignal::new(0i64);
    let (can_plan, can_approve) = (session.can("patches.plan"), session.can("patches.approve"));
    let live = use_live();
    live.on(&[live::PATCH_JOBS], 2, move || reload.update(|n| *n += 1));
    live.fallback(10, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/service-restarts?limit={PAGE}&offset={}", offset.get());
        if !status.get().is_empty() {
            url.push_str(&format!("&status={}", api::enc(&status.get())));
        }
        async move { api::get::<Page<ServiceRestart>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));

    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let panel = RwSignal::new(false);
    let shown = RwSignal::new(None::<ServiceRestart>);
    let act = move |id: String, action: &'static str, done: &'static str| {
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let path = format!("/service-restarts/{}/{action}", api::enc(&id));
            let r = api::post::<ServiceRestart, _>(&path, &json!({})).await;
            busy.set(false);
            match r {
                Ok(r) => {
                    toasts.ok(done);
                    shown.set(Some(r));
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    // Lists do not reload behind an open panel, so it follows its request
    // itself while the host works on it.
    every(4, move || {
        let Some(r) = shown.get_untracked().filter(|r| {
            panel.get_untracked() && matches!(r.status.as_str(), "requested" | "queued" | "running")
        }) else {
            return;
        };
        spawn_local(async move {
            let url = format!(
                "/service-restarts?limit=20&agent_id={}",
                api::enc(&r.agent_id)
            );
            let Ok(p) = api::get::<Page<ServiceRestart>>(&url).await else {
                return;
            };
            if let Some(new) = p.items.into_iter().find(|x| x.id == r.id)
                && shown.with_untracked(|s| s.as_ref() == Some(&r) && r != new)
            {
                shown.set(Some(new));
            }
        });
    });
    let details = move || {
        let r = shown.get()?;
        let id = StoredValue::new(r.id.clone());
        let requested = r.status == "requested";
        let open = requested || r.status == "queued";
        Some(view! {
            <ErrorBanner err=err/>
            <p>{status_badge(&r.status)}</p>
            <dl>
                <dt>"Host"</dt><dd><a href=format!("/hosts/{}?tab=services", api::enc(&r.agent_id))>{r.hostname.clone()}</a></dd>
                <dt>"Requested"</dt><dd>{format!("{} by {}", short_time(&r.requested_at), r.requester_name)}</dd>
                {r.decided_at.as_deref().zip(r.decider_name.clone()).map(|(t, n)| view! {
                    <dt>"Decided"</dt><dd>{format!("{} by {n}", short_time(t))}</dd>
                })}
                {r.finished_at.as_deref().map(|t| view! { <dt>"Finished"</dt><dd>{short_time(t)}</dd> })}
                {r.note.clone().map(|n| view! { <dt>"Note"</dt><dd class="pre-wrap">{n}</dd> })}
            </dl>
            {(requested && r.risk == "high").then(|| view! { <p>{badge("badge warn", "High risk")}</p> })}
            {r.policy_note.clone().filter(|_| requested).map(|n| view! { <p class="muted small">{n}</p> })}
            {r.error.clone().map(|e| view! { <div class="notice warn">{e}</div> })}
            <h3>"Services"</h3>
            {services(&r)}
            {(requested && can_approve).then(|| view! {
                <p class="muted small">"After the approval the host restarts these services as soon as it checks in, one after the other. Each one is interrupted for a moment. The approval is valid for an hour."</p>
            })}
            <div class="form-row">
                {(requested && can_approve).then(|| view! {
                    <button type="button" disabled=move || busy.get()
                        on:click=move |_| act(id.get_value(), "approve", "Approved. The host restarts the services when it checks in.")>"Approve"</button>
                    <button type="button" class="ghost" disabled=move || busy.get()
                        on:click=move |_| act(id.get_value(), "reject", "Rejected.")>"Reject"</button>
                })}
                {(open && can_plan).then(|| view! {
                    <button type="button" class="ghost" disabled=move || busy.get()
                        on:click=move |_| act(id.get_value(), "cancel", "Cancelled.")>"Cancel request"</button>
                })}
            </div>
        })
    };

    view! {
        <a class="back" href="/patching"><Icon name="arrow-left" class="icon sm"/>"Patch jobs"</a>
        <PageHeader title="Service restarts"
            subtitle="Services that still ran old files after an update. Ask for a restart on the Services tab of a host; a second person or a policy approves it."/>
        <div class="toolbar">
            <FilterDropdown label="Status" value=status offset=offset options=options(STATUSES)/>
        </div>
        <DataTable label="Service restarts" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Services"</th><th scope="col">"Status"</th>
                <th scope="col" class="hide-md">"Requested"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 5, "No service restarts match this filter.", move |r| {
                    let copy = r.clone();
                    let label = format!("Details of the restart on {}", r.hostname);
                    let review = can_approve && r.status == "requested";
                    view! {
                        <tr>
                            <td><a href=format!("/hosts/{}?tab=services", api::enc(&r.agent_id))>{r.hostname.clone()}</a></td>
                            <td class="desc">{r.services.join(", ")}</td>
                            <td>{status_badge(&r.status)}</td>
                            <td class="hide-md">{ago(Some(&r.requested_at))}<div class="muted small">{r.requester_name.clone()}</div></td>
                            <td class="right"><button type="button" class="ghost small" aria-label=label on:click=move |_| {
                                shown.set(Some(copy.clone()));
                                err.set(None);
                                panel.set(true);
                            }>{if review { "Review" } else { "Details" }}</button></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=panel title=Signal::derive(move || shown.get().map(|r| format!("Restart on {}", r.hostname)).unwrap_or_default())>
            {details}
        </DetailPanel>
    }
}

/// The request for one host: every outdated service that may be restarted is
/// selected, the others are listed with the reason.
#[component]
pub fn RequestRestart(
    host: String,
    outdated: Vec<HostService>,
    can_restart: bool,
) -> impl IntoView {
    let toasts = use_toasts();
    let (blocked, eligible): (Vec<_>, Vec<_>) =
        outdated.into_iter().partition(|s| s.protected.is_some());
    let names = StoredValue::new(eligible.iter().map(|s| s.name.clone()).collect::<Vec<_>>());
    let blocked = StoredValue::new(blocked);
    let host = StoredValue::new(host);
    let form = RwSignal::new(false);
    let first = move || names.with_value(|n| n.iter().take(MAX).cloned().collect::<Vec<_>>());
    let picked = RwSignal::new(first());
    let note = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let reload = RwSignal::new(0u32);
    use_live().on(&[live::PATCH_JOBS], 2, move || reload.update(|n| *n += 1));
    let open = LocalResource::new(move || {
        reload.track();
        let url = format!(
            "/service-restarts?status=open&limit=1&agent_id={}",
            api::enc(&host.get_value())
        );
        async move {
            api::get::<Page<ServiceRestart>>(&url)
                .await
                .ok()
                .and_then(|p| p.items.into_iter().next())
        }
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        busy.set(true);
        let body = json!({ "agent_id": host.get_value(), "services": picked.get(), "note": note.get().trim() });
        spawn_local(async move {
            let r = api::post::<ServiceRestart, _>("/service-restarts", &body).await;
            busy.set(false);
            match r {
                Ok(r) => {
                    toasts.ok(if r.status == "requested" {
                        "Requested. Someone else has to approve it."
                    } else {
                        "Approved by a policy. The host restarts the services when it checks in."
                    });
                    form.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <p>{move || match open.get() {
            None => ().into_any(),
            Some(Some(r)) => view! {
                {status_badge(&r.status)}" "<a href="/service-restarts">"See the restart request"</a>
            }.into_any(),
            Some(None) if !can_restart => view! {
                <span class="muted">"To restart them from here, update the agent of this host to 0.6 or later."</span>
            }.into_any(),
            Some(None) if names.with_value(Vec::is_empty) => view! {
                <span class="muted">"The running system depends on these services: reboot the host instead."</span>
            }.into_any(),
            Some(None) => view! {
                <button type="button" on:click=move |_| {
                    picked.set(first());
                    err.set(None);
                    form.set(true);
                }><Icon name="refresh" class="icon sm"/>"Request restart"</button>
            }.into_any(),
        }}</p>
        <DetailPanel open=form title="Restart services">
            <ErrorBanner err=err/>
            <form on:submit=submit class="form-grid" autocomplete="off">
                <fieldset><legend>"Services"</legend>
                    {names.get_value().into_iter().map(|n| {
                        let (a, b) = (n.clone(), n.clone());
                        view! {
                            <label class="check"><input type="checkbox" prop:checked=move || picked.with(|p| p.contains(&a))
                                on:change=move |_| picked.update(|p| match p.iter().position(|x| *x == b) {
                                    Some(i) => { p.remove(i); }
                                    None => p.push(b.clone()),
                                })/>{n}</label>
                        }
                    }).collect_view()}
                </fieldset>
                {(names.with_value(Vec::len) > MAX).then(|| view! {
                    <p class="muted small">{move || format!("{} of at most {MAX} selected. Ask for the others afterwards.", picked.with(Vec::len))}</p>
                })}
                {(!blocked.with_value(Vec::is_empty)).then(|| view! {
                    <div class="muted small">"Not restarted from here:"
                        <ul>{blocked.get_value().into_iter().map(|s| view! {
                            <li><strong>{s.name}</strong>": "{s.protected.unwrap_or_default()}</li>
                        }).collect_view()}</ul></div>
                })}
                <label>"Note for the approver (optional)"
                    <textarea rows="3" maxlength="1000" prop:value=move || note.get()
                        on:input=move |ev| note.set(event_target_value(&ev))></textarea></label>
                <p class="muted small">"Each service is interrupted for a moment. The agent restarts only those that still use replaced files at that time, and checks that they run afterwards."</p>
                <div class="form-row">
                    <button type="submit" disabled=move || busy.get() || picked.with(|p| p.is_empty() || p.len() > MAX)>"Request"</button>
                </div>
            </form>
        </DetailPanel>
    }
}
