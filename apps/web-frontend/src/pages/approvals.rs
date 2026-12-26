//! Approvals in one place: what waits for a person, what was decided and by
//! whom, and the policies that say how an action is approved.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, ago, badge,
    options, table_rows, thousands, use_toasts,
};
use crate::live::{self, use_live};
use crate::pages::short_time;
use crate::types::{ActionPolicy, Decision, HostGroup, MaintenanceWindow, Page, Waiting};

const PAGE: i64 = 50;

const ACTIONS: &[(&str, &str)] = &[
    ("patch.apply", "Patch job"),
    ("service.restart", "Service restart"),
    ("runbook.run", "Runbook"),
    ("agent.update", "Agent update"),
    ("exception.accept", "Accepted CVE"),
    ("policy.activate", "Policy"),
];

const MODES: &[(&str, &str)] = &[
    ("approval", "A person approves"),
    ("autonomous", "Approved automatically"),
    ("recommend", "Nothing is carried out"),
];

fn label<'a>(list: &'a [(&str, &str)], key: &'a str) -> &'a str {
    list.iter().find(|(k, _)| *k == key).map_or(key, |(_, l)| l)
}

fn risk_badge(risk: &str) -> AnyView {
    match risk {
        "high" => badge("badge warn", "High"),
        _ => badge("badge", "Medium"),
    }
}

/// Where a request is reviewed and decided.
fn href(action: &str, id: &str) -> Option<String> {
    Some(match action {
        "patch.apply" => format!("/patching/{}", api::enc(id)),
        "service.restart" => "/service-restarts".into(),
        "runbook.run" => format!("/runbooks/runs?run={}", api::enc(id)),
        "exception.accept" => "/exceptions".into(),
        "policy.activate" => "/approvals/policies".into(),
        "agent.update" => "/agent-updates".into(),
        _ => return None,
    })
}

#[component]
fn Tabs() -> impl IntoView {
    use_session().can("policies.read").then(|| {
        view! {
            <nav class="tabs" aria-label="Approvals">
                <A href="/approvals" exact=true attr:class="tab">"Waiting"</A>
                <A href="/approvals/decisions" attr:class="tab">"Decisions"</A>
                <A href="/approvals/policies" attr:class="tab">"Policies"</A>
            </nav>
        }
    })
}

#[component]
pub fn ApprovalsPage() -> impl IntoView {
    let reload = RwSignal::new(0u32);
    let offset = RwSignal::new(0i64);
    let live = use_live();
    live.on(
        &[live::PATCH_JOBS, live::VULNERABILITIES, live::RUNBOOKS],
        2,
        move || {
            reload.update(|n| *n += 1);
        },
    );
    live.fallback(20, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        let url = format!("/approvals?limit={PAGE}&offset={}", offset.get());
        async move { api::get::<Page<Waiting>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <PageHeader title="Approvals" subtitle="Everything that waits for a person, oldest first."/>
        <Tabs/>
        <DataTable label="Waiting approvals" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Request"</th><th scope="col" class="hide-sm">"Kind"</th>
                <th scope="col">"Risk"</th><th scope="col" class="hide-md">"Requested"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 5, "Nothing waits for approval.", |w| {
                    let link = href(&w.action, &w.subject_id).unwrap_or_default();
                    let text = if w.can_decide { "Review" } else { "Open" };
                    let name = format!("{text} {}", w.title);
                    view! {
                        <tr>
                            <td class="desc"><strong>{w.title}</strong>
                                {w.note.map(|n| view! { <div class="muted small">{n}</div> })}</td>
                            <td class="hide-sm">{label(ACTIONS, &w.action).to_owned()}</td>
                            <td>{risk_badge(&w.risk)}</td>
                            <td class="hide-md">{ago(Some(&w.requested_at))}<div class="muted small">{w.requester_name}</div></td>
                            <td class="right"><a class="button ghost small" href=link aria-label=name>{text}</a></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <p class="muted small">"Open means that you cannot decide it: you asked for it yourself, or your role does not allow it."</p>
    }
}

#[component]
pub fn DecisionsPage() -> impl IntoView {
    let reload = RwSignal::new(0u32);
    let offset = RwSignal::new(0i64);
    let action = RwSignal::new(String::new());
    let basis = RwSignal::new(String::new());
    use_live().on(
        &[live::PATCH_JOBS, live::VULNERABILITIES, live::RUNBOOKS],
        5,
        move || {
            reload.update(|n| *n += 1);
        },
    );
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/decisions?limit={PAGE}&offset={}", offset.get());
        for (key, value) in [("action", action.get()), ("basis", basis.get())] {
            if !value.is_empty() {
                url.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        async move { api::get::<Page<Decision>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    let actions = [&[("", "All kinds")], ACTIONS].concat();
    view! {
        <PageHeader title="Decisions" subtitle="Who or what approved each action. Entries cannot be changed or deleted, and a host gets no job that changes it without one."/>
        <Tabs/>
        <div class="toolbar">
            <FilterDropdown label="Kind" value=action offset=offset options=options(&actions)/>
            <FilterDropdown label="Decided by" value=basis offset=offset options=options(&[
                ("", "Anyone"), ("person", "A person"), ("policy", "A policy"), ("direct", "Started directly")])/>
        </div>
        <DataTable label="Decisions" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Action"</th><th scope="col" class="hide-sm">"Kind"</th>
                <th scope="col">"Decision"</th><th scope="col">"Decided by"</th>
                <th scope="col" class="num hide-md">"Hosts"</th><th scope="col" class="hide-md">"Risk"</th>
                <th scope="col" class="hide-lg">"Requested by"</th></tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 7, "No decisions match this filter.", |d| {
                    // A list of requests does not show a closed one.
                    let link = href(&d.action, &d.subject_id).filter(|_| matches!(d.action.as_str(), "patch.apply" | "runbook.run"));
                    let by = match d.basis.as_str() {
                        "policy" => badge("badge info", "Policy"),
                        "direct" => badge("badge", "Started directly"),
                        _ => ().into_any(),
                    };
                    view! {
                        <tr>
                            <td class="desc">{match link {
                                Some(l) => view! { <a href=l>{d.title}</a> }.into_any(),
                                None => d.title.into_any(),
                            }}{d.comment.map(|c| view! { <div class="muted small pre-wrap">{c}</div> })}</td>
                            <td class="hide-sm">{label(ACTIONS, &d.action).to_owned()}</td>
                            <td>{if d.outcome == "approved" { badge("badge ok", "Approved") } else { badge("badge bad", "Rejected") }}
                                {d.reboot.then(|| view! { " "{badge("badge warn", "Reboot allowed")} })}</td>
                            <td>{d.decider_name}" "{by}<div class="muted small">{short_time(&d.decided_at)}" UTC"</div></td>
                            <td class="num hide-md">{if d.hosts > 0 { thousands(d.hosts) } else { "–".into() }}</td>
                            <td class="hide-md">{risk_badge(&d.risk)}</td>
                            <td class="hide-lg">{d.requester_name}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
    }
}

fn policy_status(p: &ActionPolicy) -> AnyView {
    match p.status.as_str() {
        "active" => badge("badge ok", "Active"),
        "waiting" => badge("badge warn", "Waits for approval"),
        "rejected" => badge("badge bad", "Rejected"),
        _ => badge("badge", "Off"),
    }
}

fn covers(p: &ActionPolicy) -> String {
    let mut parts = vec![];
    if let Some(g) = &p.group_name {
        parts.push(format!("group {g}"));
    }
    if let Some(e) = &p.environment {
        parts.push(format!("environment {e}"));
    }
    if parts.is_empty() {
        "All hosts".into()
    } else {
        format!("Hosts in {}", parts.join(" and "))
    }
}

#[component]
pub fn PoliciesPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let can_write = session.can("policies.write");
    let reload = RwSignal::new(0u32);
    use_live().on(&[live::PATCH_JOBS], 2, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<ActionPolicy>>("/policies").await }
    });
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<ActionPolicy>);
    let deleting = RwSignal::new(false);
    let approving = RwSignal::new(false);
    let target = RwSignal::new(None::<ActionPolicy>);
    let decide = move |p: ActionPolicy, action: &'static str, done: &'static str| {
        spawn_local(async move {
            let path = format!("/policies/{}/{action}", api::enc(&p.id));
            match api::post::<ActionPolicy, _>(&path, &json!({ "updated_at": p.updated_at })).await
            {
                Ok(_) => toasts.ok(done),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    let remove = move |()| {
        let Some(p) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("/policies/{}", api::enc(&p.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", p.name)),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    view! {
        <PageHeader title="Policies" subtitle="How actions are approved. Without a policy a person decides. The strictest policy that covers a host wins.">
            <Show when=move || can_write>
                <button type="button" on:click=move |_| { editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Add policy"</button>
            </Show>
        </PageHeader>
        <Tabs/>
        <DataTable label="Policies">
            <thead><tr><th scope="col">"Policy"</th><th scope="col">"What it does"</th><th scope="col">"Status"</th>
                <th scope="col" class="hide-md">"Changed"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get(), 5, "No policies. A person approves every action.", move |p| {
                    let row = StoredValue::new(p.clone());
                    let waiting = p.status == "waiting";
                    view! {
                        <tr>
                            <td><strong>{p.name.clone()}</strong><div class="muted small">{covers(&p)}</div></td>
                            <td>{label(ACTIONS, &p.action).to_owned()}": "{label(MODES, &p.mode).to_lowercase()}
                                {(p.mode == "autonomous").then(|| view! {
                                    <div class="muted small">{format!("{} of {} in 24 hours", p.used_today, p.max_per_day)}
                                        {p.window_name.clone().map(|w| format!(", only in the window {w}"))}</div>
                                })}</td>
                            <td>{policy_status(&p)}{p.decider_name.clone().map(|n| view! { <div class="muted small">"by "{n}</div> })}</td>
                            <td class="hide-md">{ago(Some(&p.updated_at))}<div class="muted small">{p.updater_name.clone()}</div></td>
                            <td class="right nowrap">{can_write.then(|| view! {
                                {waiting.then(|| view! {
                                    <button type="button" class="small" on:click=move |_| { target.set(Some(row.get_value())); approving.set(true); }>"Review"</button>" "
                                })}
                                <button type="button" class="ghost small" on:click=move |_| { editing.set(Some(row.get_value())); form.set(true); }>"Edit"</button>" "
                                <button type="button" class="ghost small" on:click=move |_| { target.set(Some(row.get_value())); deleting.set(true); }>"Delete"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <p class="muted small">"Production, hosts without an environment, hosts with high or critical criticality, databases, SSH, firewalls and patch jobs always need a person."</p>
        <ConfirmDialog open=deleting title="Delete this policy?" confirm="Delete policy" danger=true on_confirm=remove>
            <p>{move || target.get().map(|p| p.name)}" stops counting at once. If it is a stricter policy, another one may then approve automatically."</p>
        </ConfirmDialog>
        <DetailPanel open=approving title="Review policy">
            {move || target.get().map(|p| {
                let row = StoredValue::new(p.clone());
                view! {
                    <dl>
                        <dt>"Policy"</dt><dd>{p.name.clone()}</dd>
                        <dt>"Action"</dt><dd>{label(ACTIONS, &p.action).to_owned()}</dd>
                        <dt>"Covers"</dt><dd>{covers(&p)}</dd>
                        <dt>"Limit"</dt><dd>{format!("{} in 24 hours", p.max_per_day)}</dd>
                        <dt>"Window"</dt><dd>{p.window_name.clone().unwrap_or_else(|| "At any time".into())}</dd>
                        <dt>"Changed by"</dt><dd>{p.updater_name.clone()}</dd>
                    </dl>
                    <p>"Once approved, a request that this policy covers is carried out without a second person. The person who changed the policy last cannot approve it."</p>
                    <div class="form-row">
                        <button type="button" on:click=move |_| { approving.set(false); decide(row.get_value(), "approve", "Approved. The policy is active."); }>"Approve"</button>
                        <button type="button" class="ghost" on:click=move |_| { approving.set(false); decide(row.get_value(), "reject", "Rejected."); }>"Reject"</button>
                    </div>
                }
            })}
        </DetailPanel>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit policy".to_owned() } else { "Add policy".to_owned() })>
            {move || form.get().then(|| view! {
                <PolicyForm policy=editing.get_untracked() on_saved=move |p: ActionPolicy| {
                    form.set(false);
                    toasts.ok(if p.status == "waiting" {
                        "Saved. Someone else has to approve it before it acts."
                    } else {
                        "Saved."
                    });
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
    }
}

#[component]
fn PolicyForm(
    policy: Option<ActionPolicy>,
    #[prop(into)] on_saved: Callback<ActionPolicy>,
) -> impl IntoView {
    let id = StoredValue::new(policy.as_ref().map(|p| p.id.clone()));
    let of = |f: fn(&ActionPolicy) -> String, default: &str| {
        RwSignal::new(policy.as_ref().map_or(default.to_owned(), f))
    };
    let name = of(|p| p.name.clone(), "");
    let action = of(|p| p.action.clone(), "service.restart");
    let mode = of(|p| p.mode.clone(), "approval");
    let group = of(|p| p.group_id.clone().unwrap_or_default(), "");
    let environment = of(|p| p.environment.clone().unwrap_or_default(), "");
    let window = of(|p| p.maintenance_window_id.clone().unwrap_or_default(), "");
    let limit = of(|p| p.max_per_day.to_string(), "10");
    let enabled = RwSignal::new(policy.as_ref().is_none_or(|p| p.status != "disabled"));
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
    let windows = LocalResource::new(|| async {
        api::get::<Vec<MaintenanceWindow>>("/maintenance-windows")
            .await
            .unwrap_or_default()
    });
    let autonomous = move || mode.get() == "autonomous";
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let optional = |v: String| if v.is_empty() { Value::Null } else { json!(v) };
        let auto = mode.get_untracked() == "autonomous";
        let body = json!({
            "name": name.get_untracked().trim(), "action": action.get_untracked(), "mode": mode.get_untracked(),
            "group_id": optional(group.get_untracked()), "environment": optional(environment.get_untracked()),
            "maintenance_window_id": if auto { optional(window.get_untracked()) } else { Value::Null },
            "max_per_day": limit.get_untracked().trim().parse::<i32>().unwrap_or(0),
            "enabled": enabled.get_untracked(),
        });
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("/policies/{}", api::enc(&id));
                    api::send::<ActionPolicy, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<ActionPolicy, _>("/policies", &body).await,
            };
            busy.set(false);
            match r {
                Ok(p) => on_saved.run(p),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"Name"<input required maxlength="100" prop:value=move || name.get()
                on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"Action"
                <select prop:value=move || action.get() on:change=move |e| {
                    action.set(event_target_value(&e));
                    if action.get_untracked() == "patch.apply" && mode.get_untracked() == "autonomous" {
                        mode.set("approval".into());
                    }
                }>
                    <option value="service.restart">"Service restart"</option>
                    <option value="runbook.run">"Runbook that changes a host"</option>
                    <option value="patch.apply">"Patch job"</option>
                </select></label>
            <label>"How it is approved"
                <select prop:value=move || mode.get() on:change=move |e| mode.set(event_target_value(&e))>
                    {MODES.iter().map(|(k, l)| view! {
                        <option value=*k selected=move || mode.get() == *k
                            disabled=move || *k == "autonomous" && action.get() == "patch.apply">{*l}</option>
                    }).collect_view()}
                </select></label>
            <p class="muted small">{move || match (mode.get().as_str(), action.get().as_str()) {
                ("recommend", "patch.apply") => "A freeze: plans can still be made, but nobody can approve or start them. Jobs that already run go on; cancel them if needed.",
                ("recommend", _) => "Restarts are refused, also those that already wait and those in a runbook. Runbooks that only read still run.",
                ("autonomous", _) => "Requests are carried out without a second person. The policy itself has to be approved by somebody else first.",
                ("approval", "service.restart") => "Useful to exclude hosts from an automatic policy, also for runbooks that restart a service.",
                _ => "Useful to exclude hosts from an automatic policy.",
            }}</p>
            <label>"Host group"
                <select prop:value=move || { groups.track(); group.get() } on:change=move |e| group.set(event_target_value(&e))>
                    <option value="">"Every group"</option>
                    {move || groups.get().unwrap_or_default().into_iter().map(|g| {
                        let id = g.id.clone();
                        view! { <option value=g.id selected=move || group.get() == id>{g.name}</option> }
                    }).collect_view()}
                </select></label>
            <label>{move || if autonomous() { "Environment (required)" } else { "Environment" }}
                <input list="policy-environments" maxlength="32" placeholder="Every environment" required=autonomous
                    pattern="[a-z][a-z0-9_\\-]*" title="Lowercase letters, digits, - and _"
                    prop:value=move || environment.get() on:input=move |e| environment.set(event_target_value(&e))/></label>
            <datalist id="policy-environments">
                {move || environments.get().unwrap_or_default().into_iter().map(|e| view! { <option value=e></option> }).collect_view()}
            </datalist>
            <Show when=autonomous>
                <label>"At most, in 24 hours"<input type="number" min="1" max="1000" required prop:value=move || limit.get()
                    on:input=move |e| limit.set(event_target_value(&e))/></label>
                <label>"Only in a maintenance window"
                    <select prop:value=move || { windows.track(); window.get() } on:change=move |e| window.set(event_target_value(&e))>
                        <option value="">"At any time"</option>
                        {move || windows.get().unwrap_or_default().into_iter().map(|w| {
                            let id = w.id.clone();
                            view! { <option value=w.id selected=move || window.get() == id>{w.name}</option> }
                        }).collect_view()}
                    </select></label>
            </Show>
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"On"</label>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
