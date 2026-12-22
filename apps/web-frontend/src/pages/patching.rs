//! Patch jobs: list, create (plan), review and approve, roll out, and
//! maintenance windows. The server enforces every rule; the UI only hides
//! actions the user cannot take.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map};
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{EmptyState, error_box, loading_rows};
use crate::pages::short_time;
use crate::types::{
    CreatedJob, Host, MaintenanceWindow, Page, PatchJob, PatchJobDetail, TargetDetail, patch_badge,
};

const STATUSES: &[(&str, &str)] = &[
    ("", "All"),
    ("planning", "Planning"),
    ("awaiting_approval", "Awaiting approval"),
    ("approved", "Approved"),
    ("running", "Running"),
    ("completed", "Completed"),
    ("completed_with_failures", "Completed with failures"),
    ("failed", "Failed"),
    ("rejected", "Rejected"),
    ("cancelled", "Cancelled"),
];

fn label(s: &str) -> String {
    s.replace('_', " ")
}

/// Re-run `f` every `ms` milliseconds while the component is mounted.
fn poll(ms: u64, f: impl Fn() + 'static) {
    if let Ok(handle) = set_interval_with_handle(f, std::time::Duration::from_millis(ms)) {
        on_cleanup(move || handle.clear());
    }
}

#[component]
pub fn PatchJobsPage() -> impl IntoView {
    let session = use_session();
    let status = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let creating = RwSignal::new(false);
    poll(10_000, move || reload.update(|n| *n += 1));
    let jobs = LocalResource::new(move || {
        reload.track();
        let st = status.get();
        let off = offset.get();
        async move {
            let mut url = format!("/patch-jobs?limit=50&offset={off}");
            if !st.is_empty() {
                url.push_str(&format!("&status={}", api::enc(&st)));
            }
            api::get::<Page<PatchJob>>(&url).await
        }
    });

    view! {
        <h1>"Patch jobs"</h1>
        <p class="muted desc">"Every job is planned with a dry-run on each host, approved by a second person, then rolled out canary first inside its maintenance window. Hosts are verified against the approved plan from a fresh inventory."</p>
        <div class="toolbar wrap">
            <label>"Status"
                <select on:change=move |e| { status.set(event_target_value(&e)); offset.set(0); }>
                    {STATUSES.iter().map(|(v, l)| view! { <option value=*v>{*l}</option> }).collect_view()}
                </select>
            </label>
            <Show when=move || session.can("patches.plan")>
                <button on:click=move |_| creating.update(|c| *c = !*c)>
                    {move || if creating.get() { "Close" } else { "New patch job" }}
                </button>
            </Show>
            <A href="/maintenance-windows" attr:class="button">"Maintenance windows"</A>
        </div>
        <Show when=move || creating.get()>
            <NewJobForm/>
        </Show>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr>
                <th scope="col">"Job"</th><th scope="col">"Updates"</th><th scope="col">"Status"</th>
                <th scope="col">"Hosts"</th><th scope="col">"Verified"</th><th scope="col">"Failed"</th>
                <th scope="col">"Window"</th><th scope="col">"Created (UTC)"</th>
            </tr></thead>
            <tbody>
                {move || jobs.get().map_or_else(|| loading_rows(8), |res| match res {
                    Err(e) => view! { <tr><td colspan="8">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(p) if p.items.is_empty() => view! { <tr><td colspan="8"><EmptyState icon="search" title="No patch jobs."/></td></tr> }.into_any(),
                    Ok(p) => p.items.into_iter().map(|j| {
                        let href = format!("/patching/{}", j.id);
                        let sel = j.selection_label();
                        view! {
                            <tr>
                                <td><A href=href>{j.name.clone()}</A></td>
                                <td class="desc">{sel}</td>
                                <td><span class=patch_badge(&j.status)>{label(&j.status)}</span></td>
                                <td>{j.target_count}</td>
                                <td>{j.verified}</td>
                                <td>{j.failed + j.plan_failed}</td>
                                <td>{j.maintenance_window.clone().unwrap_or_else(|| "none".into())}</td>
                                <td>{short_time(&j.created_at)}{j.created_by_name.clone().map(|n| format!(" by {n}"))}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div></div>
        {move || jobs.get().and_then(|r| r.ok()).map(|p| {
            let total = p.total;
            view! {
                <div class="pager">
                    <span class="muted">{format!("{total} job(s)")}</span>
                    <button class="ghost" disabled=move || offset.get() == 0
                        on:click=move |_| offset.update(|o| *o = (*o - 50).max(0))>"Previous"</button>
                    <button class="ghost" disabled=move || offset.get() + 50 >= total
                        on:click=move |_| offset.update(|o| *o += 50)>"Next"</button>
                </div>
            }
        })}
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[component]
fn NewJobForm() -> impl IntoView {
    let navigate = use_navigate();
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let name = RwSignal::new(String::new());
    let search = RwSignal::new(String::new());
    let chosen = RwSignal::new(Vec::<(String, String)>::new());
    let kind = RwSignal::new("security".to_owned());
    let items = RwSignal::new(String::new());
    let reboot = RwSignal::new(false);
    let removals = RwSignal::new(false);
    let window = RwSignal::new(String::new());
    let canary = RwSignal::new("1".to_owned());
    let batch = RwSignal::new("10".to_owned());
    let parallel = RwSignal::new("5".to_owned());
    let max_failures = RwSignal::new("0".to_owned());
    let timeout = RwSignal::new("120".to_owned());

    let hosts = LocalResource::new(move || {
        let q = search.get();
        async move {
            let mut url = "/hosts?limit=200".to_owned();
            if !q.trim().is_empty() {
                url.push_str(&format!("&search={}", api::enc(q.trim())));
            }
            api::get::<Page<Host>>(&url).await
        }
    });
    let windows = LocalResource::new(|| async {
        api::get::<Vec<MaintenanceWindow>>("/maintenance-windows").await
    });

    let toggle = move |id: String, hostname: String| {
        chosen.update(|c| {
            if let Some(i) = c.iter().position(|(x, _)| *x == id) {
                c.remove(i);
            } else {
                c.push((id, hostname));
            }
        });
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let ids: Vec<String> = chosen.get().into_iter().map(|(id, _)| id).collect();
        if ids.is_empty() {
            err.set(Some("Choose at least one host.".into()));
            return;
        }
        let k = kind.get();
        let list = split_list(&items.get());
        let selection = match k.as_str() {
            "packages" | "install" | "remove" => json!({"kind": k, "names": list}),
            "advisories" => json!({"kind": "advisories", "ids": list}),
            "cves" => json!({"kind": "cves", "ids": list}),
            other => json!({"kind": other}),
        };
        let num = |s: RwSignal<String>| s.get().trim().parse::<i32>().ok();
        let (Some(c), Some(b), Some(p), Some(f), Some(t)) = (
            num(canary),
            num(batch),
            num(parallel),
            num(max_failures),
            num(timeout),
        ) else {
            err.set(Some("Rollout settings must be whole numbers.".into()));
            return;
        };
        let w = window.get();
        let body = json!({
            "name": name.get().trim(),
            "agent_ids": ids,
            "selection": selection,
            "allow_removals": removals.get() || k == "remove",
            "reboot": if reboot.get() { "if_required" } else { "never" },
            "maintenance_window_id": if w.is_empty() { Value::Null } else { Value::String(w) },
            "canary_count": c, "batch_size": b, "max_parallel": p,
            "max_failures": f, "apply_timeout_minutes": t,
        });
        busy.set(true);
        let navigate = navigate.clone();
        spawn_local(async move {
            match api::post::<CreatedJob, _>("/patch-jobs", &body).await {
                Ok(j) => navigate(&format!("/patching/{}", j.id), Default::default()),
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };

    view! {
        <section class="card">
            <h2>"New patch job"</h2>
            <p class="muted desc">"Creating a job only plans it: each host simulates the transaction and nothing is installed until a second person approves and an operator starts it."</p>
            <ErrorBanner err=err/>
            <form on:submit=submit class="form-grid">
                <label>"Name" <input required maxlength="200" placeholder="December security updates"
                    prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                <label>"What to do"
                    <select on:change=move |e| kind.set(event_target_value(&e))>
                        <option value="security" selected>"Security updates only"</option>
                        <option value="all">"All available updates"</option>
                        <option value="packages">"Specific packages"</option>
                        <option value="advisories">"Vendor advisories (RHSA, RLSA, ALSA, USN, DSA)"</option>
                        <option value="cves">"Fix specific CVEs"</option>
                        <option value="kernel">"Kernel only"</option>
                        <option value="install">"Install packages"</option>
                        <option value="remove">"Remove packages"</option>
                    </select>
                </label>
                <Show when=move || matches!(kind.get().as_str(), "packages" | "advisories" | "cves" | "install" | "remove")>
                    <label>{move || match kind.get().as_str() {
                            "packages" | "install" | "remove" => "Package names",
                            "advisories" => "Advisory IDs",
                            _ => "CVE IDs",
                        }}
                        <textarea rows="2" placeholder="separated by commas or spaces"
                            prop:value=move || items.get() on:input=move |e| items.set(event_target_value(&e))></textarea>
                    </label>
                </Show>
                <Show when=move || kind.get() == "remove">
                    <p class="notice">"Packages that depend on these are removed too; the plan lists every one. Hosts refuse to remove kernels and packages they need to boot, be reached or be managed. Configuration files stay on Debian and Ubuntu."</p>
                </Show>
                <fieldset>
                    <legend>{move || format!("Hosts ({} chosen)", chosen.with(Vec::len))}</legend>
                    <input type="search" placeholder="Filter hosts" aria-label="Filter hosts"
                        prop:value=move || search.get() on:input=move |e| search.set(event_target_value(&e))/>
                    {move || hosts.get().map(|r| match r {
                        Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
                        Ok(p) if p.items.is_empty() => view! { <p class="muted">"No active hosts."</p> }.into_any(),
                        Ok(p) => p.items.into_iter().filter(|h| h.status != "revoked").map(|h| {
                            let id = h.id.clone();
                            let id2 = h.id.clone();
                            let hn = h.hostname.clone();
                            let os = h.os_name.clone().unwrap_or_default();
                            view! {
                                <label class="check">
                                    <input type="checkbox"
                                        prop:checked=move || chosen.with(|c| c.iter().any(|(x, _)| *x == id))
                                        on:change=move |_| toggle(id2.clone(), hn.clone())/>
                                    {h.hostname.clone()} " " <span class="muted">{os}</span>
                                    {(h.security_update_count > 0).then(|| view! {
                                        <span class="badge warn">{format!("{} security", h.security_update_count)}</span>
                                    })}
                                </label>
                            }
                        }).collect_view().into_any(),
                    })}
                </fieldset>
                <label>"Maintenance window"
                    <select on:change=move |e| window.set(event_target_value(&e))>
                        <option value="">"None: run as soon as it is started"</option>
                        {move || windows.get().and_then(|r| r.ok()).map(|ws| ws.into_iter().map(|w| {
                            let text = format!("{}: {}", w.name, w.summary());
                            view! { <option value=w.id.clone()>{text}</option> }
                        }).collect_view())}
                    </select>
                </label>
                <div class="form-row">
                    <label>"Canary hosts" <input type="number" min="0" max="100" prop:value=move || canary.get()
                        on:input=move |e| canary.set(event_target_value(&e))/></label>
                    <label>"Batch size" <input type="number" min="1" max="1000" prop:value=move || batch.get()
                        on:input=move |e| batch.set(event_target_value(&e))/></label>
                    <label>"Hosts at once" <input type="number" min="1" max="100" prop:value=move || parallel.get()
                        on:input=move |e| parallel.set(event_target_value(&e))/></label>
                    <label>"Failures allowed" <input type="number" min="0" max="1000" prop:value=move || max_failures.get()
                        on:input=move |e| max_failures.set(event_target_value(&e))/></label>
                    <label>"Time-out per host (min)" <input type="number" min="5" max="1440" prop:value=move || timeout.get()
                        on:input=move |e| timeout.set(event_target_value(&e))/></label>
                </div>
                <label class="check"><input type="checkbox" prop:checked=move || reboot.get()
                    on:change=move |_| reboot.update(|r| *r = !*r)/>
                    "Reboot hosts that need it after a verified update (the approver must authorise reboots)"</label>
                <label class="check"><input type="checkbox" prop:checked=move || removals.get()
                    on:change=move |_| removals.update(|r| *r = !*r)/>
                    "Allow plans that remove packages"</label>
                <button type="submit" disabled=move || busy.get()>"Plan job (dry-run on every host)"</button>
            </form>
        </section>
    }
}

#[component]
pub fn PatchJobPage() -> impl IntoView {
    let session = use_session();
    let params = use_params_map();
    let id = move || params.with(|p| p.get("id").unwrap_or_default());
    let reload = RwSignal::new(0u32);
    let err = RwSignal::new(None::<String>);
    let msg = RwSignal::new(None::<String>);
    let detail = LocalResource::new(move || {
        reload.track();
        let id = id();
        async move { api::get::<PatchJobDetail>(&format!("/patch-jobs/{}", api::enc(&id))).await }
    });
    // Keep refreshing while the job can still change.
    poll(5_000, move || {
        let open = detail
            .get()
            .and_then(|r| r.ok())
            .is_some_and(|d| d.job.is_open());
        if open {
            reload.update(|n| *n += 1);
        }
    });

    let act = move |action: &'static str, body: Option<Value>| {
        err.set(None);
        msg.set(None);
        let id = id();
        spawn_local(async move {
            let path = format!("/patch-jobs/{}/{action}", api::enc(&id));
            match api::send::<(), Value>("POST", &path, body.as_ref()).await {
                Ok(()) => {
                    msg.set(Some(match action {
                        "approve" => "Approved.".into(),
                        "reject" => "Rejected.".into(),
                        "start" => "Started: the rollout begins at the next worker step.".into(),
                        "cancel" => "Cancelled. Hosts already applying will finish.".into(),
                        _ => "Planning again on every host.".into(),
                    }));
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let navigate = use_navigate();
    let retry = move |_| {
        err.set(None);
        let path = format!("/patch-jobs/{}/retry", api::enc(&id()));
        let navigate = navigate.clone();
        spawn_local(async move {
            match api::post::<CreatedJob, _>(&path, &json!({})).await {
                Ok(j) => navigate(&format!("/patching/{}", j.id), Default::default()),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let comment = RwSignal::new(String::new());
    let authorize_reboot = RwSignal::new(false);
    let open_target = RwSignal::new(None::<i64>);

    view! {
        <p><A href="/patching">"← Patch jobs"</A></p>
        <ErrorBanner err=err/>
        {move || msg.get().map(|m| view! { <p class="notice" role="status">{m}</p> })}
        {move || detail.get().map(|r| match r {
            Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
            Ok(d) => {
                let j = d.job.clone();
                let status = j.status.clone();
                let awaiting = status == "awaiting_approval";
                let can_approve = session.can("patches.approve") && awaiting;
                let can_start = session.can("patches.execute") && status == "approved";
                let can_cancel = (session.can("patches.execute") || session.can("patches.plan"))
                    && matches!(status.as_str(), "planning" | "awaiting_approval" | "approved" | "running");
                let can_replan = session.can("patches.plan")
                    && matches!(status.as_str(), "awaiting_approval" | "approved" | "rejected" | "failed");
                let can_retry = session.can("patches.plan")
                    && !j.is_open()
                    && d.targets.iter().any(|t| {
                        t.status == "skipped" || patch_badge(&t.status) == "badge bad"
                    });
                let retry = retry.clone();
                let needs_reboot = j.reboot == "if_required";
                let removals = j.planned_removals;
                let rollback = d.rollback.clone();
                view! {
                    <h1>{j.name.clone()} " " <span class=patch_badge(&status)>{label(&status)}</span></h1>
                    {j.status_detail.clone().map(|s| view! { <p class="notice">{s}</p> })}
                    <div class="tiles">
                        <div class="tile"><span class="num">{j.target_count}</span>"hosts"</div>
                        <div class="tile"><span class="num">{j.planned_changes}</span>"package changes planned"</div>
                        <div class="tile"><span class="num">{j.in_progress}</span>"in progress"</div>
                        <div class="tile"><span class="num">{j.verified}</span>"verified"</div>
                        <div class="tile"><span class="num">{j.failed + j.plan_failed}</span>"failed"</div>
                    </div>
                    <section class="card">
                        <dl class="desc">
                            <dt>"Updates"</dt><dd>{j.selection_label()}</dd>
                            <dt>"Rollout"</dt><dd>{format!(
                                "{} canary host(s), then batches of {}, {} at once; stop after {} failure(s); {} min time-out per host",
                                j.canary_count, j.batch_size, j.max_parallel, j.max_failures, j.apply_timeout_minutes)}</dd>
                            <dt>"Maintenance window"</dt><dd>{j.maintenance_window.clone().unwrap_or_else(|| "None".into())}</dd>
                            <dt>"Reboot"</dt><dd>{if needs_reboot {
                                match j.reboot_authorized_by_name.clone() {
                                    Some(by) => format!("If required, authorised by {by}"),
                                    None => "If required, once an approver authorises it".to_owned(),
                                }
                            } else { "Never".to_owned() }}</dd>
                            <dt>"Package removals"</dt><dd>{if j.allow_removals { "Allowed" } else { "Not allowed" }}
                                {(removals > 0).then(|| view! { " " <span class="badge bad">{format!("{removals} planned")}</span> })}</dd>
                            <dt>"Created"</dt><dd>{short_time(&j.created_at)} {j.created_by_name.clone().map(|n| format!(" by {n}"))}</dd>
                            {j.approved_at.clone().map(|at| view! {
                                <dt>"Approved"</dt><dd>{short_time(&at)} {j.approved_by_name.clone().map(|n| format!(" by {n}"))}</dd>
                            })}
                        </dl>
                    </section>
                    <section class="card">
                        <h2>{format!("Rollback: {}", rollback.feasibility)}</h2>
                        <ul>{rollback.notes.into_iter().map(|n| view! { <li>{n}</li> }).collect_view()}</ul>
                    </section>
                    {can_approve.then(|| view! {
                        <section class="card">
                            <h2>"Review and approve"</h2>
                            <p class="muted desc">"You approve exactly the plans below. Each host refuses to apply a transaction that differs from its approved plan."</p>
                            <label>"Comment (change ticket, reason)"
                                <input maxlength="2000" prop:value=move || comment.get()
                                    on:input=move |e| comment.set(event_target_value(&e))/></label>
                            {needs_reboot.then(|| view! {
                                <label class="check"><input type="checkbox" prop:checked=move || authorize_reboot.get()
                                    on:change=move |_| authorize_reboot.update(|r| *r = !*r)/>
                                    "I authorise rebooting hosts that need it after a verified update"</label>
                            })}
                            <div class="toolbar">
                                <button on:click=move |_| act("approve", Some(json!({
                                    "comment": Some(comment.get()).filter(|c| !c.trim().is_empty()),
                                    "authorize_reboot": authorize_reboot.get(),
                                })))>"Approve plans"</button>
                                <button class="ghost" on:click=move |_| act("reject", Some(json!({
                                    "comment": Some(comment.get()).filter(|c| !c.trim().is_empty()),
                                })))>"Reject"</button>
                            </div>
                        </section>
                    })}
                    <div class="toolbar">
                        {can_start.then(|| view! { <button on:click=move |_| act("start", None)>"Start rollout"</button> })}
                        {can_replan.then(|| view! { <button class="ghost" on:click=move |_| act("replan", None)>"Plan again"</button> })}
                        {can_retry.then(|| view! { <button on:click=retry title="Creates a new job for the failed and skipped hosts. It is planned and approved again.">"Retry failed hosts"</button> })}
                        {can_cancel.then(|| view! { <button class="ghost" on:click=move |_| act("cancel", None)>"Cancel job"</button> })}
                    </div>
                    <h2>"Hosts"</h2>
                    <div class="table-scroll"><table>
                        <thead><tr>
                            <th scope="col">"Host"</th><th scope="col">"OS"</th><th scope="col">"Criticality"</th>
                            <th scope="col">"Batch"</th><th scope="col">"Status"</th><th scope="col">"Changes"</th>
                            <th scope="col">"Reboot needed"</th><th scope="col">"Detail"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
                        </tr></thead>
                        <tbody>
                            {d.targets.into_iter().map(|t| {
                                let tid = t.id;
                                let jid = j.id.clone();
                                let batch = t.batch.map(|b| if b == 0 && j.canary_count > 0 { "canary".to_owned() } else { b.to_string() });
                                view! {
                                    <tr>
                                        <td><A href=format!("/hosts/{}", t.agent_id)>{t.hostname.clone()}</A></td>
                                        <td>{t.os_name.clone().unwrap_or_default()}</td>
                                        <td>{t.criticality.clone()}</td>
                                        <td>{batch.unwrap_or_default()}</td>
                                        <td><span class=patch_badge(&t.status)>{label(&t.status)}</span></td>
                                        <td>{t.plan_changes.map(|c| c.to_string()).unwrap_or_default()}
                                            {t.plan_removals.filter(|r| *r > 0).map(|r| view! { " " <span class="badge bad">{format!("{r} removal(s)")}</span> })}</td>
                                        <td>{match t.reboot_required { Some(true) => "yes", Some(false) => "no", None => "" }}</td>
                                        <td class=if t.error.is_some() { "error small" } else { "" }>{t.error.clone()}</td>
                                        <td><button class="ghost small" on:click=move |_| open_target.update(|o| {
                                            *o = if *o == Some(tid) { None } else { Some(tid) };
                                        })>{move || if open_target.get() == Some(tid) { "Hide" } else { "Plan" }}</button></td>
                                    </tr>
                                    {move || (open_target.get() == Some(tid)).then(|| view! {
                                        <tr><td colspan="9"><TargetPanel job=jid.clone() target=tid/></td></tr>
                                    })}
                                }
                            }).collect_view()}
                        </tbody>
                    </table></div>
                    {(!d.approvals.is_empty()).then(|| view! {
                        <h2>"Decisions"</h2>
                        <ul>{d.approvals.into_iter().map(|a| view! {
                            <li>{format!("{} {} by {}{}{}", short_time(&a.decided_at), a.decision,
                                a.username.unwrap_or_default(),
                                if a.reboot_authorized { ", reboot authorised" } else { "" },
                                a.comment.map(|c| format!(": {c}")).unwrap_or_default())}</li>
                        }).collect_view()}</ul>
                    })}
                }.into_any()
            }
        })}
    }
}

#[component]
fn TargetPanel(job: String, target: i64) -> impl IntoView {
    let detail = LocalResource::new(move || {
        let job = job.clone();
        async move {
            api::get::<TargetDetail>(&format!("/patch-jobs/{}/targets/{target}", api::enc(&job)))
                .await
        }
    });
    move || {
        detail.get().map(|r| match r {
            Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
            Ok(d) => view! {
                <h3>"Planned transaction (dry-run)"</h3>
                {match d.plan {
                    None => view! { <p class="muted">"No plan yet."</p> }.into_any(),
                    Some(p) if p.changes.is_empty() => view! { <p class="muted">"Nothing to change."</p> }.into_any(),
                    Some(p) => view! {
                        <p class="muted">"Plan digest " <code class="secret">{p.digest.clone()}</code></p>
                        <div class="table-scroll"><table>
                            <thead><tr><th scope="col">"Action"</th><th scope="col">"Package"</th><th scope="col">"Arch"</th>
                                <th scope="col">"From"</th><th scope="col">"To"</th></tr></thead>
                            <tbody>{p.changes.into_iter().map(|c| {
                                let cls = if c.action == "remove" { "badge bad" } else { "badge" };
                                view! {
                                    <tr><td><span class=cls>{c.action}</span></td><td>{c.name}</td><td>{c.arch}</td>
                                        <td>{c.from.unwrap_or_default()}</td><td>{c.to.unwrap_or_default()}</td></tr>
                                }
                            }).collect_view()}</tbody>
                        </table></div>
                    }.into_any(),
                }}
                {(!d.transaction.is_empty()).then(|| view! {
                    <h3>"Recorded transaction (package database before and after)"</h3>
                    <div class="table-scroll"><table>
                        <thead><tr><th scope="col">"Action"</th><th scope="col">"Package"</th><th scope="col">"Arch"</th>
                            <th scope="col">"From"</th><th scope="col">"To"</th></tr></thead>
                        <tbody>{d.transaction.into_iter().map(|c| view! {
                            <tr><td>{c.action}</td><td>{c.package}</td><td>{c.arch}</td>
                                <td>{c.from_version.unwrap_or_default()}</td><td>{c.to_version.unwrap_or_default()}</td></tr>
                        }).collect_view()}</tbody>
                    </table></div>
                })}
                {d.verification.filter(|v| v.checked.is_some()).map(|v| view! {
                    <h3>"Verification"</h3>
                    <p>{format!("{} of {} planned change(s) confirmed in the host's inventory.",
                        v.confirmed.unwrap_or(0), v.checked.unwrap_or(0))}</p>
                    {(!v.mismatches.is_empty()).then(|| view! {
                        <ul>{v.mismatches.into_iter().map(|m| view! {
                            <li>{format!("{}.{}: expected {}, found {}", m.name, m.arch,
                                m.expected.unwrap_or_else(|| "removed".into()),
                                if m.found.is_empty() { "not installed".to_owned() } else { m.found.join(", ") })}</li>
                        }).collect_view()}</ul>
                    })}
                })}
                {d.output.filter(|o| !o.is_empty()).map(|o| view! {
                    <details><summary>"Package manager output"</summary><pre><code>{o}</code></pre></details>
                })}
            }.into_any(),
        })
    }
}

#[component]
pub fn WindowsPage() -> impl IntoView {
    let session = use_session();
    let err = RwSignal::new(None::<String>);
    let reload = RwSignal::new(0u32);
    let windows = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<MaintenanceWindow>>("/maintenance-windows").await }
    });
    let name = RwSignal::new(String::new());
    let days = RwSignal::new(vec![6i16]);
    let start = RwSignal::new("22:00".to_owned());
    let hours = RwSignal::new("4".to_owned());
    let offset = RwSignal::new("420".to_owned());

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let (Ok(h), Ok(off)) = (
            hours.get().trim().parse::<f64>(),
            offset.get().trim().parse::<i32>(),
        ) else {
            err.set(Some("Duration and UTC offset must be numbers.".into()));
            return;
        };
        let mut d = days.get();
        d.sort_unstable();
        let body = json!({
            "name": name.get().trim(), "days_of_week": d, "start_time": start.get(),
            "duration_minutes": (h * 60.0).round() as i32, "utc_offset_minutes": off,
        });
        spawn_local(async move {
            match api::post::<MaintenanceWindow, _>("/maintenance-windows", &body).await {
                Ok(_) => {
                    name.set(String::new());
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/maintenance-windows/{}", api::enc(&id))).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

    view! {
        <p><A href="/patching">"← Patch jobs"</A></p>
        <h1>"Maintenance windows"</h1>
        <p class="muted desc">"Hosts are only handed an apply job while their job's window is open, and must collect it before the window closes. Windows may cross midnight."</p>
        <ErrorBanner err=err/>
        <Show when=move || session.can("maintenance.write")>
            <section class="card">
                <h2>"New window"</h2>
                <form on:submit=submit class="form-grid">
                    <label>"Name" <input required maxlength="100" placeholder="Saturday night"
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    <fieldset>
                        <legend>"Days"</legend>
                        {(1..=7i16).map(|d| view! {
                            <label class="check"><input type="checkbox"
                                prop:checked=move || days.with(|v| v.contains(&d))
                                on:change=move |_| days.update(|v| if let Some(i) = v.iter().position(|x| *x == d) { v.remove(i); } else { v.push(d); })/>
                                {DAYS[(d - 1) as usize]}</label>
                        }).collect_view()}
                    </fieldset>
                    <div class="form-row">
                        <label>"Starts (local)" <input type="time" required prop:value=move || start.get()
                            on:input=move |e| start.set(event_target_value(&e))/></label>
                        <label>"Duration (hours)" <input type="number" min="0.25" max="24" step="0.25" required
                            prop:value=move || hours.get() on:input=move |e| hours.set(event_target_value(&e))/></label>
                        <label>"UTC offset (minutes, 420 = WIB)" <input type="number" min="-840" max="840" required
                            prop:value=move || offset.get() on:input=move |e| offset.set(event_target_value(&e))/></label>
                    </div>
                    <button type="submit">"Create window"</button>
                </form>
            </section>
        </Show>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr><th scope="col">"Name"</th><th scope="col">"When"</th><th scope="col">"State"</th>
                <th scope="col">"Jobs"</th><th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || windows.get().map_or_else(|| loading_rows(5), |r| match r {
                    Err(e) => view! { <tr><td colspan="5">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(ws) if ws.is_empty() => view! { <tr><td colspan="5"><EmptyState icon="search" title="No maintenance windows."/></td></tr> }.into_any(),
                    Ok(ws) => ws.into_iter().map(|w| {
                        let id = w.id.clone();
                        let deletable = w.jobs_using == 0 && session.can("maintenance.write");
                        view! {
                            <tr>
                                <td>{w.name.clone()}</td>
                                <td>{w.summary()}</td>
                                <td><span class=if w.enabled { "badge ok" } else { "badge" }>{if w.enabled { "enabled" } else { "disabled" }}</span></td>
                                <td>{w.jobs_using}</td>
                                <td>{deletable.then(|| view! {
                                    <button class="ghost small" on:click=move |_| remove(id.clone())>"Delete"</button>
                                })}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div></div>
    }
}
