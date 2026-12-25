//! Patch schedules: jobs planned per host group on a rhythm.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, Icon, PageHeader, ago, badge, table_rows, use_toasts,
};
use crate::live::{self, use_live};
use crate::pages::patching::status_badge;
use crate::pages::report_schedules::{WEEKDAYS, local_timezone, rhythm};
use crate::pages::short_time;
use crate::types::{HostGroup, MaintenanceWindow, PatchSchedule};

const SELECTIONS: &[(&str, &str)] = &[
    ("security", "Security updates only"),
    ("all", "All available updates"),
    ("kernel", "Kernel only"),
];

fn selection_label(kind: &str) -> &str {
    SELECTIONS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(kind, |(_, l)| l)
}

#[component]
pub fn PatchSchedulesPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let err = RwSignal::new(None::<String>);
    let form = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
    let reload = RwSignal::new(0u32);
    let can_write = move || session.can("maintenance.write") && session.can("patches.plan");
    let live = use_live();
    live.on(&[live::PATCH_JOBS], 2, move || reload.update(|n| *n += 1));
    live.fallback(20, move || reload.update(|n| *n += 1));
    let rows = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<PatchSchedule>>("/patch-schedules").await }
    });
    let groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let windows = LocalResource::new(|| async {
        api::get::<Vec<MaintenanceWindow>>("/maintenance-windows")
            .await
            .unwrap_or_default()
    });

    let editing = RwSignal::new(None::<String>);
    let text = |s: &str| RwSignal::new(s.to_owned());
    let name = text("");
    let enabled = RwSignal::new(true);
    let group = text("");
    let selection = text("security");
    let window = text("");
    let auto_start = RwSignal::new(false);
    let reboot = RwSignal::new(false);
    let removals = RwSignal::new(false);
    let canary = text("1");
    let batch = text("10");
    let parallel = text("5");
    let failures = text("0");
    let timeout = text("120");
    let frequency = text("weekly");
    let weekday = text("5");
    let month_day = text("1");
    let at = text("09:00");
    let timezone = text("");

    let open_new = move || {
        editing.set(None);
        for (s, v) in [
            (name, ""),
            (group, ""),
            (selection, "security"),
            (window, ""),
            (canary, "1"),
            (batch, "10"),
            (parallel, "5"),
            (failures, "0"),
            (timeout, "120"),
            (frequency, "weekly"),
            (weekday, "5"),
            (month_day, "1"),
            (at, "09:00"),
        ] {
            s.set(v.to_owned());
        }
        enabled.set(true);
        for s in [auto_start, reboot, removals] {
            s.set(false);
        }
        timezone.set(local_timezone());
        err.set(None);
        form.set(true);
    };
    let open_edit = move |s: PatchSchedule| {
        editing.set(Some(s.id));
        for (sig, v) in [
            (name, s.name),
            (group, s.group_id),
            (selection, s.selection),
            (window, s.maintenance_window_id.unwrap_or_default()),
            (canary, s.canary_count.to_string()),
            (batch, s.batch_size.to_string()),
            (parallel, s.max_parallel.to_string()),
            (failures, s.max_failures.to_string()),
            (timeout, s.apply_timeout_minutes.to_string()),
            (frequency, s.frequency),
            (weekday, s.weekday.unwrap_or(1).to_string()),
            (month_day, s.month_day.unwrap_or(1).to_string()),
            (at, format!("{:02}:{:02}", s.hour, s.minute)),
            (timezone, s.timezone),
        ] {
            sig.set(v);
        }
        enabled.set(s.enabled);
        auto_start.set(s.auto_start);
        reboot.set(s.reboot == "if_required");
        removals.set(s.allow_removals);
        err.set(None);
        form.set(true);
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let clock = at.get();
        let time = clock
            .split_once(':')
            .and_then(|(h, m)| Some((h.parse::<i32>().ok()?, m.get(..2)?.parse::<i32>().ok()?)));
        let Some((hour, minute)) = time else {
            err.set(Some("Enter the time as hours and minutes.".into()));
            return;
        };
        let number = |s: RwSignal<String>| json!(s.get().trim().parse::<i32>().ok());
        let limits: Vec<Value> = [canary, batch, parallel, failures, timeout]
            .into_iter()
            .map(number)
            .collect();
        if limits.iter().any(Value::is_null) {
            err.set(Some("The rollout settings must be whole numbers.".into()));
            return;
        }
        let w = window.get();
        let f = frequency.get();
        let body = json!({
            "name": name.get().trim(), "enabled": enabled.get(), "group_id": group.get(),
            "selection": selection.get(), "allow_removals": removals.get(),
            "reboot": if reboot.get() { "if_required" } else { "never" },
            "maintenance_window_id": if w.is_empty() { Value::Null } else { json!(w) },
            "auto_start": auto_start.get() && !w.is_empty(),
            "canary_count": limits[0], "batch_size": limits[1], "max_parallel": limits[2],
            "max_failures": limits[3], "apply_timeout_minutes": limits[4],
            "weekday": if f == "weekly" { number(weekday) } else { Value::Null },
            "month_day": if f == "monthly" { number(month_day) } else { Value::Null },
            "frequency": f, "hour": hour, "minute": minute, "timezone": timezone.get().trim(),
        });
        let id = editing.get();
        spawn_local(async move {
            let result = match &id {
                Some(id) => {
                    let path = format!("/patch-schedules/{}", api::enc(id));
                    api::send::<PatchSchedule, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<PatchSchedule, _>("/patch-schedules", &body).await,
            };
            match result {
                Ok(s) => {
                    toasts.ok(format!("Saved {}.", s.name));
                    form.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let run = move |id: String| {
        spawn_local(async move {
            let path = format!("/patch-schedules/{}/run", api::enc(&id));
            match api::send::<PatchSchedule, ()>("POST", &path, None).await {
                Ok(_) => {
                    toasts.ok("The job is created and planned within a minute.");
                    set_timeout(
                        move || {
                            reload.try_update(|n| *n += 1);
                        },
                        std::time::Duration::from_secs(25),
                    );
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let remove = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/patch-schedules/{}", api::enc(&id))).await {
                Ok(()) => {
                    toasts.ok("Schedule deleted.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let field = move |label: &'static str,
                      sig: RwSignal<String>,
                      min: &'static str,
                      max: &'static str| {
        view! {
            <label>{label} <input type="number" required min=min max=max prop:value=move || sig.get()
                on:input=move |e| sig.set(event_target_value(&e))/></label>
        }
    };
    let check = move |label: &'static str, sig: RwSignal<bool>| {
        view! {
            <label class="check"><input type="checkbox" prop:checked=move || sig.get()
                on:change=move |e| sig.set(event_target_checked(&e))/>{label}</label>
        }
    };
    let no_group = move || groups.get().is_some_and(|g| g.is_empty());

    view! {
        <a class="back" href="/patching"><Icon name="arrow-left" class="icon sm"/>"Patch jobs"</a>
        <PageHeader title="Patch schedules"
            subtitle="A schedule creates and plans a patch job for a host group at a set time. Nothing is installed until a second person approves the plans.">
            <Show when=can_write>
                <button type="button" on:click=move |_| open_new()><Icon name="plus" class="icon sm"/>"New schedule"</button>
            </Show>
        </PageHeader>
        <DataTable label="Patch schedules">
            <thead><tr><th scope="col">"Schedule"</th><th scope="col">"Plans"</th>
                <th scope="col" class="hide-md">"Installs"</th><th scope="col">"Next"</th>
                <th scope="col">"Last run"</th><th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(rows.get(), 6, "No patch schedules yet.", move |s| {
                    let (id, copy) = (s.id.clone(), s.clone());
                    let which = (s.id.clone(), s.name.clone());
                    let active = s.enabled;
                    let installs = if s.auto_start { "After approval" } else { "After approval and start" };
                    view! {
                        <tr>
                            <td><strong>{s.name.clone()}</strong>
                                <div class="muted small">{format!("{}: {}", s.group_name, selection_label(&s.selection).to_lowercase())}</div></td>
                            <td>{rhythm(&s.frequency, s.weekday, s.month_day, (s.hour, s.minute))}<div class="muted small">{s.timezone.clone()}</div></td>
                            <td class="hide-md">{installs}<div class="muted small">{s.maintenance_window.clone().unwrap_or_else(|| "No maintenance window".into())}</div></td>
                            <td class="nowrap">{if active { format!("{} UTC", short_time(&s.next_run_at)).into_any() } else { badge("badge", "Disabled") }}</td>
                            <td>{match s.last_status.as_deref() {
                                None => view! { <span class="muted">"Not run yet"</span> }.into_any(),
                                Some("planned") => view! { <span class="muted small">{ago(s.last_run_at.as_deref())}</span> }.into_any(),
                                Some(x) => view! { {if x == "skipped" { badge("badge warn", "Skipped") } else { badge("badge bad", "Failed") }}
                                    " "<span class="muted small">{ago(s.last_run_at.as_deref())}</span>
                                    <div class="small">{s.last_error.clone().unwrap_or_default()}</div> }.into_any(),
                            }}
                            {s.last_job_id.clone().zip(s.last_job_status.clone()).map(|(j, st)| view! {
                                <div><a href=format!("/patching/{j}")>"Job"</a>" "{status_badge(&st)}</div>
                            })}</td>
                            <td class="right"><div class="row-actions">{can_write().then(|| view! {
                                {active.then(|| view! { <button type="button" class="ghost small" on:click=move |_| run(id.clone())>"Plan now"</button> })}
                                <button type="button" class="ghost small" on:click=move |_| open_edit(copy.clone())>"Edit"</button>
                                <button type="button" class="ghost small" on:click=move |_| { doomed.set(which.clone()); deleting.set(true); }>"Delete"</button>
                            })}</div></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this schedule?" confirm="Delete schedule" danger=true
            on_confirm=move |()| remove(doomed.get_untracked().0)>
            <p>{move || doomed.get().1}" creates no more jobs. Jobs it already created stay."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit patch schedule".to_owned() } else { "New patch schedule".to_owned() })>
            <ErrorBanner err=err/>
            <Show when=no_group>
                <p>"A schedule patches a host group. "<a href="/host-groups">"Create one first"</a>"."</p>
            </Show>
            <form on:submit=submit class="form-grid" autocomplete="off">
                <label>"Name" <input required maxlength="100" placeholder="Weekly security updates" prop:value=move || name.get()
                    on:input=move |e| name.set(event_target_value(&e))/></label>
                <div class="form-row">
                    <label>"Host group"
                        <select required prop:value=move || { groups.track(); group.get() } on:change=move |e| group.set(event_target_value(&e))>
                            <option value="">"Choose a group"</option>
                            {move || groups.get().unwrap_or_default().into_iter().map(|g| {
                                let id = g.id.clone();
                                view! { <option value=g.id selected=move || group.get() == id>{g.name}</option> }
                            }).collect_view()}
                        </select>
                    </label>
                    <label>"Updates"
                        <select prop:value=move || selection.get() on:change=move |e| selection.set(event_target_value(&e))>
                            {SELECTIONS.iter().map(|(k, l)| view! { <option value=*k selected=move || selection.get() == *k>{*l}</option> }).collect_view()}
                        </select>
                    </label>
                </div>
                <div class="form-row">
                    <label>"Plan"
                        <select prop:value=move || frequency.get() on:change=move |e| frequency.set(event_target_value(&e))>
                            <option value="daily">"Daily"</option>
                            <option value="weekly">"Weekly"</option>
                            <option value="monthly">"Monthly"</option>
                        </select>
                    </label>
                    <Show when=move || frequency.get() == "weekly">
                        <label>"On"
                            <select prop:value=move || weekday.get() on:change=move |e| weekday.set(event_target_value(&e))>
                                {WEEKDAYS.iter().enumerate().map(|(i, d)| {
                                    let v = (i + 1).to_string();
                                    let this = v.clone();
                                    view! { <option value=v selected=move || weekday.get() == this>{*d}</option> }
                                }).collect_view()}
                            </select>
                        </label>
                    </Show>
                    <Show when=move || frequency.get() == "monthly">
                        <label>"On day" <input type="number" min="1" max="31" required title="Shorter months use their last day"
                            prop:value=move || month_day.get() on:input=move |e| month_day.set(event_target_value(&e))/></label>
                    </Show>
                    <label>"At" <input type="time" required prop:value=move || at.get()
                        on:input=move |e| at.set(event_target_value(&e))/></label>
                </div>
                <label>"Time zone" <input required maxlength="64" placeholder="Asia/Jakarta" prop:value=move || timezone.get()
                    on:input=move |e| timezone.set(event_target_value(&e))/></label>
                <label>"Maintenance window"
                    <select prop:value=move || { windows.track(); window.get() } on:change=move |e| window.set(event_target_value(&e))>
                        <option value="">"None: install as soon as the job is started"</option>
                        {move || windows.get().unwrap_or_default().into_iter().map(|w| {
                            let id = w.id.clone();
                            view! { <option value=w.id.clone() selected=move || window.get() == id>{format!("{} ({})", w.name, w.summary())}</option> }
                        }).collect_view()}
                    </select>
                </label>
                <p class="muted small">"Plan a few hours to a day before the window. A host refuses to install when its updates changed after the approval."</p>
                <Show when=move || !window.get().is_empty() && (session.can("patches.execute") || auto_start.get())>
                    {check("Start when approved, without a separate start", auto_start)}
                </Show>
                {check("Reboot hosts that need it (the approver authorises it)", reboot)}
                {check("Allow package removals", removals)}
                <div class="form-row">
                    {field("Canary hosts", canary, "0", "100")}
                    {field("Batch size", batch, "1", "1000")}
                    {field("Hosts at once", parallel, "1", "200")}
                </div>
                <div class="form-row">
                    {field("Allowed failures", failures, "0", "1000")}
                    {field("Minutes per host", timeout, "10", "720")}
                </div>
                {check("Enabled", enabled)}
                <p class="muted small">"Jobs are created in your name, so someone else has to approve them."</p>
                <div><button type="submit" disabled=no_group>{move || if editing.get().is_some() { "Save changes" } else { "Create schedule" }}</button></div>
            </form>
        </DetailPanel>
    }
}
