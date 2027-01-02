//! Patch jobs: list, create (plan), review and approve, roll out, and
//! maintenance windows. The server enforces every rule; the UI only hides
//! actions the user cannot take.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map, use_query_map};
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, SearchInput,
    StatCard, ago, badge, capital, duration, error_box, humanize, loading_block, options,
    stat_skeletons, table_rows, thousands, use_shell, use_toasts,
};
use crate::live::{self, use_live};
use crate::time::{full_time, short_time};
use crate::types::{
    CreatedJob, HealthCheck, HealthResult, HealthState, Host, JobSummary, MaintenanceWindow, Page,
    PatchJob, PatchJobDetail, PatchTarget, TargetDetail, patch_badge,
};

const PAGE: i64 = 25;

const STATUSES: &[(&str, &str)] = &[
    ("", "Any status"),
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

pub(super) fn status_badge(status: &str) -> AnyView {
    badge(patch_badge(status), humanize(status))
}

fn plural(n: i64, one: &str) -> String {
    format!("{} {one}{}", thousands(n), if n == 1 { "" } else { "s" })
}

fn summary_cards(s: &JobSummary) -> impl IntoView + use<> {
    let failed = s.failed + s.completed_with_failures;
    let card = |icon, label: &str, n: i64, tone: &'static str, status: &str, hint: &str| {
        let href = format!("/patching?status={status}");
        view! { <StatCard icon=icon label=label value=Some(thousands(n)) tone={if n > 0 { tone } else { "" }} href=href hint=hint/> }
    };
    view! {
        <div class="tiles">
            {card("layers", "Total jobs", s.total, "accent", "", "All time")}
            {card("activity", "Running", s.running, "info", "running", "Applying now")}
            {card("check-circle", "Completed", s.completed, "ok", "completed", "Every host verified")}
            {card("x-circle", "Failed", failed, "bad", "failed", "Whole job or some hosts")}
            {card("clock", "Pending approval", s.awaiting_approval, "warn", "awaiting_approval", "Needs a second person")}
            {card("calendar", "Scheduled", s.scheduled, "accent", "approved", "Approved, waiting for a window")}
        </div>
    }
}

#[component]
pub fn PatchJobsPage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let query = use_query_map();
    let status = RwSignal::new(String::new());
    let search = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let creating = RwSignal::new(false);
    // Links elsewhere open the page with a status, a search or a new job.
    Effect::new(move || {
        query.with(|q| {
            status.set(q.get("status").unwrap_or_default());
            search.set(q.get("search").unwrap_or_default());
            offset.set(0);
            if q.get("new").is_some() {
                creating.set(true);
            }
        });
    });
    let live = use_live();
    live.on(&[live::PATCH_JOBS], 2, move || reload.update(|n| *n += 1));
    live.fallback(10, move || {
        reload.update(|n| *n += 1);
        shell.refresh();
    });
    let jobs = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/patch-jobs?limit={PAGE}&offset={}", offset.get());
        for (k, v) in [("status", status.get()), ("search", search.get())] {
            if !v.trim().is_empty() {
                url.push_str(&format!("&{k}={}", api::enc(v.trim())));
            }
        }
        async move { api::get::<Page<PatchJob>>(&url).await }
    });
    let total = Signal::derive(move || jobs.get().and_then(Result::ok).map_or(0, |p| p.total));

    view! {
        <PageHeader title="Patch jobs"
            subtitle="Each job is planned with a dry-run on every host, approved by a second person, rolled out canary first, and verified from a fresh inventory.">
            <a class="button" href="/service-restarts"><Icon name="server" class="icon sm"/>"Service restarts"</a>
            <a class="button" href="/patch-schedules"><Icon name="refresh" class="icon sm"/>"Schedules"</a>
            <a class="button" href="/maintenance-windows"><Icon name="calendar" class="icon sm"/>"Maintenance windows"</a>
            <Show when=move || session.can("patches.plan")>
                <button type="button" on:click=move |_| creating.set(true)><Icon name="plus" class="icon sm"/>"New patch job"</button>
            </Show>
        </PageHeader>
        {move || match shell.jobs.get() {
            Some(s) => summary_cards(&s).into_any(),
            None => stat_skeletons(6),
        }}
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Search by job name or ID"/>
            <FilterDropdown label="Status" value=status offset=offset options=options(STATUSES)/>
        </div>
        <DataTable label="Patch jobs" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Job"</th><th scope="col">"Operation"</th><th scope="col">"Status"</th>
                <th scope="col">"Target hosts"</th><th scope="col">"Packages"</th>
                <th scope="col" class="hide-md">"Initiated by"</th><th scope="col">"Started"</th>
                <th scope="col" class="hide-md">"Duration"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(jobs.get().map(|r| r.map(|p| p.items)), 9, "No patch jobs match.", move |j| {
                    let href = format!("/patching/{}", j.id);
                    let review = j.status == "awaiting_approval" && session.can("patches.approve");
                    let bad = j.failed + j.plan_failed;
                    let short: String = j.id.chars().take(8).collect();
                    let selection = j.selection_label();
                    let progress = progress_line(&j);
                    let (hosts, changes, removed) = (j.target_count, j.planned_changes, j.planned_removals);
                    let planning = j.status == "planning";
                    view! {
                        <tr>
                            <td><A href=href.clone()>{j.name.clone()}</A><div class="muted small"><code title=j.id.clone()>{short}</code></div></td>
                            <td><div class="clip" title=selection.clone()>{selection.clone()}</div></td>
                            <td>{status_badge(&j.status)}</td>
                            <td>{plural(hosts, "host")}
                                {progress}
                                {(bad > 0).then(|| view! { <div class="small t-bad">{format!("{bad} failed")}</div> })}</td>
                            <td class="tnum">{if planning { view! { <span class="muted">"Planning"</span> }.into_any() }
                                else { thousands(changes).into_any() }}
                                {(removed > 0).then(|| view! { <div class="small t-bad">{format!("{removed} removed")}</div> })}</td>
                            <td class="hide-md">{j.created_by_name.clone().unwrap_or_else(|| "Unknown".into())}</td>
                            <td>{match &j.started_at {
                                Some(_) => ago(j.started_at.as_deref()),
                                None => view! { <span class="muted">"Not started"</span> }.into_any(),
                            }}</td>
                            <td class="hide-md tnum">{duration(j.started_at.as_deref(), j.finished_at.as_deref())}</td>
                            <td class="right"><a class="button small" href=href>{if review { "Review" } else { "Open" }}</a></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=creating title="New patch job">
            <NewJobForm/>
        </DetailPanel>
    }
}

/// Verified hosts out of all hosts, once a rollout has begun.
fn progress_line(j: &PatchJob) -> Option<AnyView> {
    j.started_at.as_ref()?;
    let width = format!(
        "{:.1}%",
        j.verified as f64 * 100.0 / j.target_count.max(1) as f64
    );
    let text = format!("{} verified", j.verified);
    Some(
        view! {
            <div class="bar tone-ok" style:margin="4px 0" aria-hidden="true"><span style:width=width></span></div>
            <div class="muted small">{text}</div>
        }
        .into_any(),
    )
}

const KINDS: &[(&str, &str)] = &[
    ("security", "Security updates only"),
    ("all", "All available updates"),
    ("packages", "Specific packages"),
    (
        "advisories",
        "Vendor advisories (RHSA, RLSA, ALSA, ELSA, USN, DSA)",
    ),
    ("cves", "Fix specific CVEs"),
    ("kernel", "Kernel only"),
    ("install", "Install packages"),
    ("remove", "Remove packages"),
];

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
    // `?new=<kind>&hosts=<ids>&items=<list>` fills the form from other pages.
    let from_url = |k: &str| use_query_map().with_untracked(|q| q.get(k).unwrap_or_default());
    let chosen = RwSignal::new(split_list(&from_url("hosts")));
    let preset = from_url("new");
    let known = KINDS.iter().any(|(k, _)| *k == preset);
    let kind = RwSignal::new(if known { preset } else { "security".to_owned() });
    let items = RwSignal::new(from_url("items"));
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

    let toggle = move |id: String| {
        chosen.update(|c| {
            if let Some(i) = c.iter().position(|x| *x == id) {
                c.remove(i);
            } else {
                c.push(id);
            }
        });
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let ids: Vec<String> = chosen.get();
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

    let number = |label: &'static str,
                  min: &'static str,
                  max: &'static str,
                  sig: RwSignal<String>| {
        view! {
            <label>{label}<input type="number" min=min max=max required prop:value=move || sig.get()
                on:input=move |e| sig.set(event_target_value(&e))/></label>
        }
    };
    view! {
        <p class="muted">"Creating a job only plans it. Nothing is installed until a second person approves and an operator starts the rollout."</p>
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid wide">
            <label>"Name"<input required maxlength="200" placeholder="December security updates"
                prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"Operation"<FilterDropdown label="Operation" value=kind options=options(KINDS)/></label>
            <Show when=move || matches!(kind.get().as_str(), "packages" | "advisories" | "cves" | "install" | "remove")>
                <label>{move || match kind.get().as_str() {
                        "packages" | "install" | "remove" => "Package names",
                        "advisories" => "Advisory IDs",
                        _ => "CVE IDs",
                    }}
                    <textarea rows="2" placeholder="Separated by commas or spaces" required
                        prop:value=move || items.get() on:input=move |e| items.set(event_target_value(&e))></textarea>
                </label>
            </Show>
            <Show when=move || kind.get() == "security">
                <p class="muted small">"Installs what the repositories of the host mark as security updates. A mirror can offer a fix before it is marked; choose \"Fix specific CVEs\" for those."</p>
            </Show>
            <Show when=move || kind.get() == "remove">
                <p class="notice warn">"Packages that depend on these are removed too; the plan lists every one. Hosts refuse to remove kernels and packages they need to boot, be reached or be managed. Configuration files stay on Debian and Ubuntu."</p>
            </Show>
            <fieldset class="one">
                <legend>{move || format!("Hosts ({} chosen)", chosen.with(Vec::len))}</legend>
                <SearchInput value=search placeholder="Filter hosts"/>
                <div class="pick">
                {move || match hosts.get() {
                    None => loading_block(),
                    Some(Err(e)) => error_box(&e),
                    Some(Ok(p)) => {
                        let mut list: Vec<Host> = p.items.into_iter().filter(|h| h.status != "revoked").collect();
                        if list.is_empty() {
                            return view! { <p class="muted">"No hosts match."</p> }.into_any();
                        }
                        // Hosts chosen on another page come first.
                        chosen.with_untracked(|c| list.sort_by_key(|h| !c.contains(&h.id)));
                        list.into_iter().map(|h| {
                            let (id, id2) = (h.id.clone(), h.id.clone());
                            view! {
                                <label class="check">
                                    <input type="checkbox" prop:checked=move || chosen.with(|c| c.contains(&id))
                                        on:change=move |_| toggle(id2.clone())/>
                                    <span class="grow">{h.hostname.clone()}" "<span class="muted small">{h.os_name.clone()}</span></span>
                                    {(h.updates_state.as_deref() != Some("ok")).then(|| badge("badge", "Updates not reported"))}
                                    {(h.security_update_count > 0).then(|| badge("badge warn", format!("{} security", h.security_update_count)))}
                                </label>
                            }
                        }).collect_view().into_any()
                    }
                }}
                </div>
            </fieldset>
            <label>"Maintenance window"
                <select on:change=move |e| window.set(event_target_value(&e))>
                    <option value="">"None: run as soon as it is started"</option>
                    {move || windows.get().and_then(|r| r.ok()).map(|ws| ws.into_iter().filter(|w| w.enabled).map(|w| {
                        let text = format!("{}: {}", w.name, w.summary());
                        view! { <option value=w.id.clone()>{text}</option> }
                    }).collect_view())}
                </select>
            </label>
            <fieldset class="numbers">
                <legend>"Rollout"</legend>
                {number("Canary hosts", "0", "100", canary)}
                {number("Batch size", "1", "1000", batch)}
                {number("Hosts at once", "1", "100", parallel)}
                {number("Failures allowed", "0", "1000", max_failures)}
                {number("Minutes per host", "5", "1440", timeout)}
            </fieldset>
            <label class="check"><input type="checkbox" prop:checked=move || reboot.get()
                on:change=move |_| reboot.update(|r| *r = !*r)/>
                "Reboot hosts that need it after a verified update (the approver must authorise it)"</label>
            <Show when=move || kind.get() != "remove">
                <label class="check"><input type="checkbox" prop:checked=move || removals.get()
                    on:change=move |_| removals.update(|r| *r = !*r)/>
                    "Allow plans that remove packages"</label>
            </Show>
            <div><button type="submit" disabled=move || busy.get()>{move || if busy.get() { "Creating…" } else { "Plan job" }}</button></div>
        </form>
    }
}

/// One step of the job, from recorded times only.
struct Step {
    class: &'static str,
    title: String,
    text: String,
}

fn steps(d: &PatchJobDetail) -> Vec<Step> {
    let j = &d.job;
    let by = |n: &Option<String>| n.as_ref().map(|n| format!(" by {n}")).unwrap_or_default();
    let step = |class, title: &str, text: String| Step {
        class,
        title: title.to_owned(),
        text,
    };
    let status = j.status.as_str();
    let mut out = vec![step(
        "done",
        "Created",
        format!("{}{}", short_time(&j.created_at), by(&j.created_by_name)),
    )];
    let planned_at = d
        .targets
        .iter()
        .filter_map(|t| t.planned_at.as_deref())
        .max();
    out.push(if status == "planning" {
        let left = format!("{} of {} hosts left", j.planning, j.target_count);
        step("now", "Dry-run on every host", left)
    } else {
        let class = if j.plan_failed > 0 && j.plan_failed == j.target_count {
            "failed"
        } else {
            "done"
        };
        let mut text = planned_at
            .map(short_time)
            .unwrap_or_else(|| "No host reported a plan".into());
        if j.plan_failed > 0 {
            text.push_str(&format!(", {} could not plan", j.plan_failed));
        }
        step(class, "Dry-run on every host", text)
    });
    let last = d
        .approvals
        .iter()
        .max_by(|a, b| a.decided_at.cmp(&b.decided_at));
    out.push(match (&j.approved_at, last) {
        (Some(at), _) => step(
            "done",
            "Approved",
            format!("{}{}", short_time(at), by(&j.approved_by_name)),
        ),
        (None, Some(a)) if status == "rejected" => step(
            "failed",
            "Rejected",
            format!("{}{}", short_time(&a.decided_at), by(&a.username)),
        ),
        _ if status == "awaiting_approval" => {
            step("now", "Approval", "Waiting for a second person".into())
        }
        _ => step("", "Approval", "Not reached".into()),
    });
    out.push(match &j.started_at {
        Some(at) if status == "running" => step(
            "now",
            "Rollout",
            format!(
                "Started {}, {} of {} verified",
                short_time(at),
                j.verified,
                j.target_count
            ),
        ),
        Some(at) => step("done", "Rollout", format!("Started {}", short_time(at))),
        None if status == "approved" => step(
            "now",
            "Rollout",
            match &j.maintenance_window {
                Some(w) => format!("Waiting to start, or for the window {w}"),
                None => "Waiting for an operator to start it".into(),
            },
        ),
        None => step("", "Rollout", "Not reached".into()),
    });
    out.push(match &j.finished_at {
        Some(at) => {
            let class = if patch_badge(status) == "badge ok" {
                "done"
            } else {
                "failed"
            };
            let text = format!(
                "{}, {} verified, {} failed",
                short_time(at),
                j.verified,
                j.failed
            );
            step(class, &humanize(status), text)
        }
        None => step("", "Verified and finished", "Not reached".into()),
    });
    out
}

fn target_row(
    t: PatchTarget,
    canary: bool,
    show: impl Fn((i64, String)) + 'static,
) -> impl IntoView {
    let batch = t.batch.map(|b| {
        if b == 0 && canary {
            "Canary".to_owned()
        } else {
            format!("Batch {b}")
        }
    });
    let which = (t.id, t.hostname.clone());
    let restart = (t.status == "verified").then(|| restart_note(&t));
    view! {
        <tr>
            <td><A href=format!("/hosts/{}", t.agent_id)>{t.hostname.clone()}</A>
                <div class="muted small">{t.os_name.clone()}</div></td>
            <td class="hide-md">{capital(&t.criticality)}</td>
            <td>{batch.unwrap_or_else(|| "Not placed".into())}</td>
            <td>{status_badge(&t.status)}
                {t.error.clone().map(|e| view! { <div class="error small">{e}</div> })}</td>
            <td class="tnum">{t.plan_changes.map(|c| c.to_string()).unwrap_or_else(|| "–".into())}
                {t.plan_removals.filter(|r| *r > 0).map(|r| view! { <div class="small t-bad">{format!("{r} removed")}</div> })}</td>
            <td>{match t.reboot_required {
                Some(true) => badge("badge warn", "Required"),
                Some(false) => view! { <span class="muted">"No"</span> }.into_any(),
                None => view! { <span class="muted">"Not known yet"</span> }.into_any(),
            }}
                {restart}</td>
            <td class="hide-md tnum">{duration(t.dispatched_at.as_deref(), t.finished_at.as_deref())}</td>
            <td class="right"><button type="button" class="ghost small" on:click=move |_| show(which.clone())>"Details"</button></td>
        </tr>
    }
}

/// Services on a patched host that still run the old code.
fn restart_note(t: &PatchTarget) -> Option<AnyView> {
    let n = t.services_to_restart.filter(|n| *n > 0)?;
    let text = format!(
        "{n} {} to restart",
        if n == 1 { "service" } else { "services" }
    );
    Some(
        view! { <div class="small"><A href=format!("/hosts/{}?tab=services", t.agent_id)>{text}</A></div> }
            .into_any(),
    )
}

#[component]
pub fn PatchJobPage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let toasts = use_toasts();
    let params = use_params_map();
    let id = Memo::new(move |_| params.with(|p| p.get("id").unwrap_or_default()));
    let reload = RwSignal::new(0u32);
    let err = RwSignal::new(None::<String>);
    let loaded = LocalResource::new(move || {
        reload.track();
        let id = id.get();
        async move { api::get::<PatchJobDetail>(&format!("/patch-jobs/{}", api::enc(&id))).await }
    });
    // Refreshing redraws only when something changed, so a half-written
    // approval comment is never lost.
    let detail = Memo::new(move |_| loaded.get());
    Effect::new(move || {
        if let Some(Ok(d)) = detail.get() {
            shell.crumb.set(Some(d.job.name));
        }
    });
    let live = use_live();
    live.on(&[live::PATCH_JOBS], 2, move || reload.update(|n| *n += 1));
    live.fallback(5, move || {
        if matches!(detail.get_untracked(), Some(Ok(d)) if d.job.is_open()) {
            reload.update(|n| *n += 1);
        }
    });

    let auto_start =
        Signal::derive(move || matches!(detail.get(), Some(Ok(d)) if d.job.auto_start));
    let act = move |action: &'static str, body: Option<Value>| {
        err.set(None);
        let id = id.get_untracked();
        spawn_local(async move {
            let path = format!("/patch-jobs/{}/{action}", api::enc(&id));
            match api::send::<(), Value>("POST", &path, body.as_ref()).await {
                Ok(()) => {
                    toasts.ok(match action {
                        "approve" if auto_start.get_untracked() => {
                            "Approved. The rollout starts when its maintenance window opens."
                        }
                        "approve" => "Approved.",
                        "reject" => "Rejected.",
                        "start" => "Started. The rollout begins at the next worker step.",
                        "cancel" => "Cancelled. Hosts already applying will finish.",
                        _ => "Planning again on every host.",
                    });
                    reload.update(|n| *n += 1);
                    shell.refresh();
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let navigate = use_navigate();
    let retry = move |_| {
        err.set(None);
        let path = format!("/patch-jobs/{}/retry", api::enc(&id.get_untracked()));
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
    let starting = RwSignal::new(false);
    let cancelling = RwSignal::new(false);
    let panel = RwSignal::new(false);
    let target = RwSignal::new((0i64, String::new()));
    let note = move || Some(comment.get_untracked()).filter(|c| !c.trim().is_empty());

    view! {
        <a class="back" href="/patching"><Icon name="arrow-left" class="icon sm"/>"Patch jobs"</a>
        <ErrorBanner err=err/>
        {move || match detail.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(d)) => {
                let j = d.job.clone();
                let status = j.status.clone();
                let can_approve = session.can("patches.approve") && status == "awaiting_approval";
                let can_start = session.can("patches.execute") && status == "approved";
                let can_cancel = (session.can("patches.execute") || session.can("patches.plan"))
                    && matches!(status.as_str(), "planning" | "awaiting_approval" | "approved" | "running");
                let can_replan = session.can("patches.plan")
                    && matches!(status.as_str(), "awaiting_approval" | "approved" | "rejected" | "failed");
                let can_retry = session.can("patches.plan")
                    && !j.is_open()
                    && d.targets.iter().any(|t| t.status == "skipped" || patch_badge(&t.status) == "badge bad");
                let retry = retry.clone();
                let needs_reboot = j.reboot == "if_required";
                let removals = j.planned_removals;
                let bad = j.failed + j.plan_failed;
                let canary = j.canary_count > 0;
                let took = duration(j.started_at.as_deref(), j.finished_at.as_deref());
                let timeline = steps(&d);
                let rollback = d.rollback.clone();
                let targets = d.targets.clone();
                let n_targets = targets.len();
                view! {
                    <div class="page-head">
                        <div>
                            <div class="host-title"><h1>{j.name.clone()}</h1>{status_badge(&status)}</div>
                            <div class="facts-line">
                                <span><Icon name="wrench" class="icon sm"/>{j.selection_label()}</span>
                                <span><Icon name="user" class="icon sm"/>{j.created_by_name.clone().unwrap_or_else(|| "Unknown".into())}</span>
                                <span><Icon name="calendar" class="icon sm"/>{j.maintenance_window.clone().unwrap_or_else(|| "No maintenance window".into())}</span>
                                {j.schedule.clone().map(|s| view! { <span><Icon name="refresh" class="icon sm"/><a href="/patch-schedules">{format!("Schedule {s}")}</a></span> })}
                                <span><code>{j.id.clone()}</code></span>
                            </div>
                        </div>
                        <div class="page-actions">
                            {can_cancel.then(|| view! { <button type="button" class="ghost" on:click=move |_| cancelling.set(true)>"Cancel job"</button> })}
                            {can_replan.then(|| view! { <button type="button" class="ghost" on:click=move |_| act("replan", None)><Icon name="refresh" class="icon sm"/>"Plan again"</button> })}
                            {can_retry.then(|| view! { <button type="button" on:click=retry title="Creates a new job for the failed and skipped hosts. It is planned and approved again.">"Retry failed hosts"</button> })}
                            {can_start.then(|| view! { <button type="button" on:click=move |_| starting.set(true)>"Start rollout"</button> })}
                        </div>
                    </div>
                    {j.status_detail.clone().map(|s| view! { <p class="notice">{s}</p> })}
                    <div class="tiles">
                        <StatCard icon="server" label="Target hosts" value=Some(thousands(j.target_count))/>
                        <StatCard icon="package" label="Package changes" value=Some(thousands(j.planned_changes)) tone="accent"
                            hint={if removals > 0 { format!("{removals} removed") } else { "No removals".to_owned() }}/>
                        <StatCard icon="activity" label="In progress" value=Some(thousands(j.in_progress)) tone={if j.in_progress > 0 { "info" } else { "" }}/>
                        <StatCard icon="check-circle" label="Verified" value=Some(thousands(j.verified)) tone={if j.verified > 0 { "ok" } else { "" }}/>
                        <StatCard icon="x-circle" label="Failed" value=Some(thousands(bad)) tone={if bad > 0 { "bad" } else { "" }}/>
                        <StatCard icon="clock" label="Duration" value=Some(took)/>
                    </div>
                    {can_approve.then(|| view! {
                        <section class="card review">
                            <div class="card-head"><h2><Icon name="shield-check"/>"Review and approve"</h2></div>
                            <p class="muted">"You approve exactly the plans below. A host refuses to apply a transaction that differs from its approved plan."
                                {j.auto_start.then_some(" Your approval also starts this job: packages are installed when its maintenance window opens.")}</p>
                            <div class="form-grid">
                                <label>"Comment (change ticket, reason)"
                                    <input maxlength="2000" prop:value=move || comment.get()
                                        on:input=move |e| comment.set(event_target_value(&e))/></label>
                                {needs_reboot.then(|| view! {
                                    <label class="check"><input type="checkbox" prop:checked=move || authorize_reboot.get()
                                        on:change=move |_| authorize_reboot.update(|r| *r = !*r)/>
                                        "I authorise rebooting hosts that need it after a verified update"</label>
                                })}
                                <div class="page-actions">
                                    <button type="button" on:click=move |_| act("approve", Some(json!({
                                        "comment": note(), "authorize_reboot": authorize_reboot.get_untracked(),
                                    })))>{if j.auto_start { "Approve and start in window" } else { "Approve plans" }}</button>
                                    <button type="button" class="ghost" on:click=move |_| act("reject", Some(json!({ "comment": note() })))>"Reject"</button>
                                </div>
                            </div>
                        </section>
                    })}
                    <div class="grid">
                        <section class="card">
                            <div class="card-head"><h2>"Execution timeline"</h2><span class="muted small">{crate::time::zone()}</span></div>
                            <ol class="timeline">
                                {timeline.into_iter().map(|s| view! {
                                    <li class=s.class><strong>{s.title}</strong><span class="muted">{s.text}</span></li>
                                }).collect_view()}
                            </ol>
                        </section>
                        <section class="card">
                            <div class="card-head"><h2>"Rollout settings"</h2></div>
                            <dl>
                                <dt>"Order"</dt><dd>{format!("{}, then batches of {}", plural(j.canary_count.into(), "canary host"), j.batch_size)}</dd>
                                <dt>"Hosts at once"</dt><dd>{j.max_parallel}</dd>
                                <dt>"Stops after"</dt><dd>{match j.max_failures { 0 => "the first failure".to_owned(), n => format!("more than {}", plural(n.into(), "failure")) }}</dd>
                                <dt>"Time-out"</dt><dd>{format!("{} minutes per host", j.apply_timeout_minutes)}</dd>
                                <dt>"Reboot"</dt><dd>{if needs_reboot {
                                    match j.reboot_authorized_by_name.clone() {
                                        Some(by) => format!("If required, authorised by {by}"),
                                        None => "If required, once an approver authorises it".to_owned(),
                                    }
                                } else { "Never".to_owned() }}</dd>
                                <dt>"Package removals"</dt><dd>{if j.allow_removals { "Allowed" } else { "Not allowed" }}</dd>
                            </dl>
                        </section>
                        <section class="card">
                            <div class="card-head"><h2>"Rollback"</h2>{badge("badge plain", capital(&humanize(&rollback.feasibility)))}</div>
                            <ul class="notes">{rollback.notes.into_iter().map(|n| view! { <li>{n}</li> }).collect_view()}</ul>
                            <h3>"Approval"</h3>
                            {if d.approvals.is_empty() {
                                view! { <p class="muted">"No decision yet."</p> }.into_any()
                            } else {
                                view! { <ul class="list">{d.approvals.iter().map(|a| view! {
                                    <li>{if a.decision.starts_with("approve") { badge("badge ok", "Approved") } else { badge("badge bad", capital(&humanize(&a.decision))) }}
                                        <div class="grow"><span>{a.username.clone().unwrap_or_else(|| "Unknown".into())}</span>
                                            {a.reboot_authorized.then_some(" (reboot authorised)")}
                                            <div class="muted small">{full_time(&a.decided_at)}</div>
                                            {a.comment.clone().map(|c| view! { <div class="small">{c}</div> })}</div></li>
                                }).collect_view()}</ul> }.into_any()
                            }}
                        </section>
                    </div>
                    <div class="card-head section-title"><h2>"Target hosts"<span class="count">{n_targets}</span></h2></div>
                    <DataTable label="Target hosts">
                        <thead><tr>
                            <th scope="col">"Host"</th><th scope="col" class="hide-md">"Criticality"</th>
                            <th scope="col">"Batch"</th><th scope="col">"Status"</th><th scope="col">"Changes"</th>
                            <th scope="col">"Reboot"</th><th scope="col" class="hide-md">"Duration"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
                        </tr></thead>
                        <tbody>{targets.into_iter().map(|t| target_row(t, canary, move |w| { target.set(w); panel.set(true); })).collect_view()}</tbody>
                    </DataTable>
                }.into_any()
            }
        }}
        <ConfirmDialog open=starting title="Start this rollout?" confirm="Start rollout" on_confirm=move |()| act("start", None)>
            <p>"Packages are changed on the target hosts, canary hosts first. If a maintenance window is set, hosts wait until it opens."</p>
        </ConfirmDialog>
        <ConfirmDialog open=cancelling title="Cancel this job?" confirm="Cancel job" danger=true on_confirm=move |()| act("cancel", None)>
            <p>"No further hosts are started. Hosts that are already applying their plan will finish."</p>
        </ConfirmDialog>
        <DetailPanel open=panel title=Signal::derive(move || target.get().1)>
            <TargetPanel job=id.get_untracked() target=target.get_untracked().0/>
        </DetailPanel>
    }
}

fn action_badge(action: &str) -> AnyView {
    let class = if action.starts_with("remov") {
        "badge bad"
    } else if action.starts_with("downgrad") {
        "badge warn"
    } else if action.starts_with("install") {
        "badge info"
    } else {
        "badge"
    };
    badge(class, capital(&humanize(action)))
}

/// `(action, package, arch, from, to)`.
type ChangeRow = (String, String, String, Option<String>, Option<String>);

fn change_table(label: &'static str, rows: Vec<ChangeRow>) -> AnyView {
    view! {
        <DataTable label=label>
            <thead><tr><th scope="col">"Package"</th><th scope="col">"Action"</th><th scope="col">"From"</th><th scope="col">"To"</th></tr></thead>
            <tbody>{rows.into_iter().map(|(action, name, arch, from, to)| view! {
                <tr><td><strong>{name}</strong><div class="muted small">{arch}</div></td><td>{action_badge(&action)}</td>
                    <td class="ver">{from.unwrap_or_else(|| "–".into())}</td><td class="ver">{to.unwrap_or_else(|| "–".into())}</td></tr>
            }).collect_view()}</tbody>
        </DataTable>
    }
    .into_any()
}

/// The group's checks on this host, with what they found.
fn health_section(checks: Vec<HealthCheck>, state: HealthState) -> AnyView {
    if checks.is_empty() {
        return ().into_any();
    }
    let result = |found: &[HealthResult], check: &HealthCheck| {
        found.iter().find(|r| r.check == *check).map_or_else(
            || view! { <span class="muted">"Not checked"</span> }.into_any(),
            |r| {
                let detail = r.detail.clone();
                view! {
                    {if r.ok { badge("badge ok", "Works") } else { badge("badge bad", "Fails") }}
                    {detail.map(|d| view! { <div class="muted small">{d}</div> })}
                }
                .into_any()
            },
        )
    };
    view! {
        <h3>"Health checks"</h3>
        {if state.skipped {
            view! { <p class="muted">{format!("Skipped: the agent on this host is too old to check {}.",
                checks.iter().map(HealthCheck::label).collect::<Vec<_>>().join(", "))}</p> }.into_any()
        } else {
            view! {
                <DataTable label="Health checks">
                    <thead><tr><th scope="col">"Check"</th><th scope="col">"Before"</th><th scope="col">"After"</th></tr></thead>
                    <tbody>{checks.iter().map(|c| view! {
                        <tr><td><strong>{c.label()}</strong></td><td>{result(&state.before, c)}</td><td>{result(&state.after, c)}</td></tr>
                    }).collect_view()}</tbody>
                </DataTable>
                <p class="muted small">"A check that already failed before patching does not stop the rollout."</p>
            }.into_any()
        }}
    }
    .into_any()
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
    move || match detail.get() {
        None => loading_block(),
        Some(Err(e)) => error_box(&e),
        Some(Ok(d)) => {
            let t = d.target;
            view! {
            <p>{status_badge(&t.status)}
                {(t.reboot_required == Some(true)).then(|| view! { " "{badge("badge warn", "Reboot required")} })}
                {t.exit_code.map(|c| view! { " "<span class="muted">{format!("Package manager exit code {c}")}</span> })}</p>
            {t.error.map(|e| view! { <div class="error">{e}</div> })}
            <h3>"Post-patch verification"</h3>
            {match d.verification.filter(|v| v.checked.is_some()) {
                None => view! { <p class="muted">"Not verified yet. This compares the plan with a fresh inventory from the host."</p> }.into_any(),
                Some(v) => {
                    let (ok, all) = (v.confirmed.unwrap_or(0), v.checked.unwrap_or(0));
                    view! {
                        <p>{if ok == all { badge("badge ok", "Confirmed") } else { badge("badge bad", "Differs from plan") }}
                            {format!(" {ok} of {all} planned changes confirmed in the host's inventory.")}</p>
                        {(!v.mismatches.is_empty()).then(|| view! {
                            <ul class="notes">{v.mismatches.into_iter().map(|m| view! {
                                <li>{format!("{}.{}: expected {}, found {}", m.name, m.arch,
                                    m.expected.unwrap_or_else(|| "removed".into()),
                                    if m.found.is_empty() { "not installed".to_owned() } else { m.found.join(", ") })}</li>
                            }).collect_view()}</ul>
                        })}
                    }.into_any()
                }
            }}
            {health_section(d.health_checks, d.health.unwrap_or_default())}
            <h3>"Planned transaction (dry-run)"</h3>
            {match d.plan {
                None => view! { <p class="muted">"No plan yet."</p> }.into_any(),
                Some(p) if p.changes.is_empty() => view! { <p class="muted">"Nothing to change on this host."</p> }.into_any(),
                Some(p) => view! {
                    {change_table("Planned transaction", p.changes.into_iter().map(|c| (c.action, c.name, c.arch, c.from, c.to)).collect())}
                    <p class="muted small">"Plan digest "<code class="secret">{p.digest}</code></p>
                }.into_any(),
            }}
            {(!d.transaction.is_empty()).then(|| view! {
                <h3>"Recorded transaction"</h3>
                <p class="muted small">"From the package database before and after."</p>
                {change_table("Recorded transaction", d.transaction.into_iter().map(|c| (c.action, c.package, c.arch, c.from_version, c.to_version)).collect())}
            })}
            <h3>"Log"</h3>
            {match d.output.filter(|o| !o.is_empty()) {
                Some(o) => view! { <pre class="log" tabindex="0"><code>{o}</code></pre> }.into_any(),
                None => view! { <p class="muted">"No package manager output recorded yet."</p> }.into_any(),
            }}
            }.into_any()
        }
    }
}

#[component]
pub fn WindowsPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let adding = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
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
    let offset = RwSignal::new(crate::time::offset_minutes().to_string());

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
                Ok(w) => {
                    name.set(String::new());
                    adding.set(false);
                    toasts.ok(format!("Created {}.", w.name));
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/maintenance-windows/{}", api::enc(&id))).await {
                Ok(()) => {
                    toasts.ok("Window deleted.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

    view! {
        <a class="back" href="/patching"><Icon name="arrow-left" class="icon sm"/>"Patch jobs"</a>
        <PageHeader title="Maintenance windows"
            subtitle="Hosts only receive an apply job while its window is open, and must collect it before the window closes. Windows may cross midnight.">
            <Show when=move || session.can("maintenance.write")>
                <button type="button" on:click=move |_| adding.set(true)><Icon name="plus" class="icon sm"/>"New window"</button>
            </Show>
        </PageHeader>
        <DataTable label="Maintenance windows">
            <thead><tr><th scope="col">"Name"</th><th scope="col">"When"</th><th scope="col">"State"</th>
                <th scope="col">"Jobs using it"</th><th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(windows.get(), 5, "No maintenance windows yet.", move |w| {
                    let which = (w.id.clone(), w.name.clone());
                    let deletable = w.jobs_using == 0 && session.can("maintenance.write");
                    view! {
                        <tr>
                            <td><strong>{w.name.clone()}</strong>{w.description.clone().map(|d| view! { <div class="muted small">{d}</div> })}</td>
                            <td>{w.summary()}</td>
                            <td>{if w.enabled { badge("badge ok", "Enabled") } else { badge("badge", "Disabled") }}</td>
                            <td class="tnum">{w.jobs_using}</td>
                            <td class="right">{deletable.then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| { doomed.set(which.clone()); deleting.set(true); }>"Delete"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this window?" confirm="Delete window" danger=true
            on_confirm=move |()| remove(doomed.get_untracked().0)>
            <p>{move || doomed.get().1}" can no longer be chosen for new jobs."</p>
        </ConfirmDialog>
        <DetailPanel open=adding title="New maintenance window">
            <ErrorBanner err=err/>
            <form on:submit=submit class="form-grid">
                <label>"Name"<input required maxlength="100" placeholder="Saturday night"
                    prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                <fieldset class="inline-checks">
                    <legend>"Days"</legend>
                    {(1..=7i16).map(|d| view! {
                        <label class="check"><input type="checkbox"
                            prop:checked=move || days.with(|v| v.contains(&d))
                            on:change=move |_| days.update(|v| if let Some(i) = v.iter().position(|x| *x == d) { v.remove(i); } else { v.push(d); })/>
                            {DAYS[(d - 1) as usize]}</label>
                    }).collect_view()}
                </fieldset>
                <label>"Starts (local time)"<input type="time" required prop:value=move || start.get()
                    on:input=move |e| start.set(event_target_value(&e))/></label>
                <label>"Duration (hours)"<input type="number" min="0.25" max="24" step="0.25" required
                    prop:value=move || hours.get() on:input=move |e| hours.set(event_target_value(&e))/></label>
                <label>"UTC offset in minutes (420 is WIB)"<input type="number" min="-840" max="840" required
                    prop:value=move || offset.get() on:input=move |e| offset.set(event_target_value(&e))/></label>
                <div><button type="submit">"Create window"</button></div>
            </form>
        </DetailPanel>
    }
}
