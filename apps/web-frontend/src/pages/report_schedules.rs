//! Scheduled reports: the list under the export form, and its editor.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};
use wasm_bindgen::JsValue;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, Icon, ago, badge, capital, table_rows, use_toasts,
};
use crate::pages::short_time;
use crate::types::{Channel, HostGroup, ReportSchedule};

pub(super) const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// The browser's time zone, e.g. `Asia/Jakarta`.
pub(super) fn local_timezone() -> String {
    let format = js_sys::Intl::DateTimeFormat::new(&js_sys::Array::new(), &js_sys::Object::new());
    js_sys::Reflect::get(&format.resolved_options(), &JsValue::from_str("timeZone"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_else(|| "UTC".into())
}

/// When a schedule runs, in words. `at` is its hour and minute.
pub(super) fn rhythm(
    frequency: &str,
    weekday: Option<i32>,
    month_day: Option<i32>,
    at: (i32, i32),
) -> String {
    let at = format!("{:02}:{:02}", at.0, at.1);
    match frequency {
        "weekly" => {
            let day = weekday
                .and_then(|d| WEEKDAYS.get((d - 1).max(0) as usize))
                .unwrap_or(&"?");
            format!("{day}s at {at}")
        }
        "monthly" => format!("Day {} of the month at {at}", month_day.unwrap_or(1)),
        _ => format!("Daily at {at}"),
    }
}

#[component]
pub fn ReportSchedules() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let err = RwSignal::new(None::<String>);
    let form = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
    let reload = RwSignal::new(0u32);
    let can_write = move || session.can("notifications.write");
    let rows = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<ReportSchedule>>("/report-schedules").await }
    });
    let groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let channels = LocalResource::new(|| async {
        let all: Vec<Channel> = api::get("/notification-channels").await.unwrap_or_default();
        all.into_iter()
            .filter(|c| c.kind == "email")
            .collect::<Vec<_>>()
    });

    let editing = RwSignal::new(None::<String>);
    let name = RwSignal::new(String::new());
    let enabled = RwSignal::new(true);
    let kind = RwSignal::new("compliance".to_owned());
    let format = RwSignal::new("pdf".to_owned());
    let group = RwSignal::new(String::new());
    let environment = RwSignal::new(String::new());
    let severity = RwSignal::new(String::new());
    let period = RwSignal::new(String::new());
    let target = RwSignal::new("99.9".to_owned());
    let frequency = RwSignal::new("weekly".to_owned());
    let weekday = RwSignal::new("1".to_owned());
    let month_day = RwSignal::new("1".to_owned());
    let at = RwSignal::new("08:00".to_owned());
    let timezone = RwSignal::new(String::new());
    let channel = RwSignal::new(String::new());
    let recipients = RwSignal::new(String::new());

    let open_new = move || {
        editing.set(None);
        name.set(String::new());
        enabled.set(true);
        kind.set("compliance".into());
        format.set("pdf".into());
        for s in [group, environment, severity, period, recipients] {
            s.set(String::new());
        }
        target.set("99.9".into());
        frequency.set("weekly".into());
        weekday.set("1".into());
        month_day.set("1".into());
        at.set("08:00".into());
        timezone.set(local_timezone());
        channel.set(
            channels
                .get_untracked()
                .and_then(|c| c.first().map(|c| c.id.clone()))
                .unwrap_or_default(),
        );
        err.set(None);
        form.set(true);
    };
    let open_edit = move |s: ReportSchedule| {
        editing.set(Some(s.id));
        name.set(s.name);
        enabled.set(s.enabled);
        kind.set(s.kind);
        format.set(s.format);
        group.set(s.group_id.unwrap_or_default());
        environment.set(s.environment.unwrap_or_default());
        severity.set(s.severity.unwrap_or_default());
        period.set(s.period_days.map(|d| d.to_string()).unwrap_or_default());
        target.set(s.target.unwrap_or(99.9).to_string());
        frequency.set(s.frequency);
        weekday.set(s.weekday.unwrap_or(1).to_string());
        month_day.set(s.month_day.unwrap_or(1).to_string());
        at.set(format!("{:02}:{:02}", s.hour, s.minute));
        timezone.set(s.timezone);
        channel.set(s.channel_id);
        recipients.set(s.recipients.join(", "));
        err.set(None);
        form.set(true);
    };
    let has_period = move || {
        matches!(
            kind.get().as_str(),
            "vulnerabilities" | "patches" | "availability"
        )
    };
    let whole = move || matches!(kind.get().as_str(), "pci_dss" | "iso_27001" | "risks");
    let has_severity = move || matches!(kind.get().as_str(), "vulnerabilities" | "compliance");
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
        let text = |s: RwSignal<String>| {
            let v = s.get().trim().to_owned();
            if v.is_empty() { Value::Null } else { json!(v) }
        };
        let number = |s: RwSignal<String>| json!(s.get().trim().parse::<i32>().ok());
        let to: Vec<String> = recipients
            .get()
            .split([',', ';', '\n'])
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .collect();
        let f = frequency.get();
        let body = json!({
            "name": name.get().trim(), "enabled": enabled.get(), "kind": kind.get(), "format": format.get(),
            "group_id": if whole() { Value::Null } else { text(group) },
            "environment": if whole() { Value::Null } else { text(environment) },
            "severity": if has_severity() { text(severity) } else { Value::Null },
            "period_days": if has_period() { number(period) } else { Value::Null },
            "target": if kind.get() == "availability" { json!(target.get().trim().parse::<f64>().ok()) } else { Value::Null },
            "weekday": if f == "weekly" { number(weekday) } else { Value::Null },
            "month_day": if f == "monthly" { number(month_day) } else { Value::Null },
            "frequency": f, "hour": hour, "minute": minute, "timezone": timezone.get().trim(),
            "channel_id": channel.get(), "recipients": to,
        });
        let id = editing.get();
        spawn_local(async move {
            let result = match &id {
                Some(id) => {
                    let path = format!("/report-schedules/{}", api::enc(id));
                    api::send::<ReportSchedule, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<ReportSchedule, _>("/report-schedules", &body).await,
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
            let path = format!("/report-schedules/{}/run", api::enc(&id));
            match api::send::<ReportSchedule, ()>("POST", &path, None).await {
                Ok(_) => {
                    toasts.ok("The report is sent within a minute.");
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
            match api::delete(&format!("/report-schedules/{}", api::enc(&id))).await {
                Ok(()) => {
                    toasts.ok("Schedule deleted.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let no_channel = move || channels.get().is_some_and(|c| c.is_empty());

    view! {
        <div class="card-head section-title">
            <h2>"Scheduled reports"</h2>
            <Show when=can_write>
                <button type="button" on:click=move |_| open_new()><Icon name="plus" class="icon sm"/>"New schedule"</button>
            </Show>
        </div>
        <DataTable label="Scheduled reports">
            <thead><tr><th scope="col">"Report"</th><th scope="col">"Sent"</th><th scope="col" class="hide-md">"To"</th>
                <th scope="col">"Next"</th><th scope="col">"Last result"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(rows.get(), 6, "No scheduled reports yet.", move |s| {
                    let (id, copy) = (s.id.clone(), s.clone());
                    let which = (s.id.clone(), s.name.clone());
                    let scope = [
                        s.group_id.as_ref().map(|g| {
                            let all = groups.get().unwrap_or_default();
                            all.iter().find(|x| &x.id == g).map_or("one group".to_owned(), |x| x.name.clone())
                        }),
                        s.environment.clone(),
                        s.severity.as_ref().map(|v| format!("{v} severity")),
                        s.target.map(|t| format!("target {t}%")),
                        s.period_days.map(|d| format!("last {d} days")),
                    ].into_iter().flatten().collect::<Vec<_>>().join(", ");
                    let to = if s.recipients.is_empty() { format!("Recipients of {}", s.channel_name) }
                        else { s.recipients.join(", ") };
                    let active = s.enabled;
                    view! {
                        <tr>
                            <td><strong>{s.name.clone()}</strong>
                                <div class="muted small">{format!("{} as {}", capital(&s.kind), s.format.to_uppercase())}{(!scope.is_empty()).then(|| format!(", {scope}"))}</div></td>
                            <td>{rhythm(&s.frequency, s.weekday, s.month_day, (s.hour, s.minute))}<div class="muted small">{s.timezone.clone()}</div></td>
                            <td class="hide-md desc">{to}</td>
                            <td class="nowrap">{if active { format!("{} UTC", short_time(&s.next_run_at)).into_any() } else { badge("badge", "Disabled") }}</td>
                            <td>{match s.last_status.as_deref() {
                                Some("sent") => view! { {badge("badge ok", "Sent")}" "<span class="muted small">{ago(s.last_run_at.as_deref())}</span> }.into_any(),
                                Some(x) => view! { {if x == "retrying" { badge("badge warn", "Retrying") } else { badge("badge bad", "Not sent") }}
                                    <div class="error small">{s.last_error.clone().unwrap_or_default()}</div> }.into_any(),
                                None => view! { <span class="muted">"Not sent yet"</span> }.into_any(),
                            }}</td>
                            <td class="right"><div class="row-actions">{can_write().then(|| view! {
                                {active.then(|| view! { <button type="button" class="ghost small" on:click=move |_| run(id.clone())>"Send now"</button> })}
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
            <p>{move || doomed.get().1}" is no longer sent."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit scheduled report".to_owned() } else { "New scheduled report".to_owned() })>
            <ErrorBanner err=err/>
            <Show when=no_channel>
                <p>"Reports are sent through an email channel. "<a href="/notifications/channels">"Create one first"</a>"."</p>
            </Show>
            <form on:submit=submit class="form-grid" autocomplete="off">
                <label>"Name" <input required maxlength="100" placeholder="Weekly compliance" prop:value=move || name.get()
                    on:input=move |e| name.set(event_target_value(&e))/></label>
                <div class="form-row">
                    <label>"Report"
                        <select prop:value=move || kind.get() on:change=move |e| kind.set(event_target_value(&e))>
                            <option value="compliance">"Patch compliance"</option>
                            <option value="vulnerabilities">"Vulnerabilities"</option>
                            <option value="patches">"Patch execution"</option>
                            <option value="availability">"Availability (SLA)"</option>
                            <option value="benchmark">"CIS benchmarks"</option>
                            <option value="pci_dss">"PCI DSS assessment"</option>
                            <option value="iso_27001">"ISO/IEC 27001 assessment"</option>
                            <option value="risks">"Risk register"</option>
                            <option value="inventory">"Host inventory"</option>
                        </select>
                    </label>
                    <label>"Format"
                        <select prop:value=move || format.get() on:change=move |e| format.set(event_target_value(&e))>
                            <option value="pdf">"PDF (up to 2,000 rows)"</option>
                            <option value="csv">"CSV (up to 50,000 rows)"</option>
                        </select>
                    </label>
                </div>
                <Show when=move || !whole()>
                <div class="form-row">
                    <label>"Host group"
                        <select prop:value=move || { groups.track(); group.get() } on:change=move |e| group.set(event_target_value(&e))>
                            <option value="">"All hosts"</option>
                            {move || groups.get().unwrap_or_default().into_iter().map(|g| {
                                let id = g.id.clone();
                                view! { <option value=g.id selected=move || group.get() == id>{g.name}</option> }
                            }).collect_view()}
                        </select>
                    </label>
                    <label>"Environment (optional)" <input maxlength="64" placeholder="production" prop:value=move || environment.get()
                        on:input=move |e| environment.set(event_target_value(&e))/></label>
                </div>
                </Show>
                <Show when=has_severity>
                    <label>"CVE severity"
                        <select prop:value=move || severity.get() on:change=move |e| severity.set(event_target_value(&e))>
                            <option value="">"Any severity"</option>
                            <option value="critical">"Critical"</option>
                            <option value="high">"High"</option>
                            <option value="medium">"Medium"</option>
                            <option value="low">"Low"</option>
                        </select>
                    </label>
                </Show>
                <Show when=move || kind.get() == "availability">
                    <label>"Target in percent" <input type="number" min="50" max="100" step="any" required prop:value=move || target.get()
                        on:input=move |e| target.set(event_target_value(&e))/></label>
                </Show>
                <Show when=has_period>
                    <label>"Only the last days (optional)" <input type="number" min="1" max="366" placeholder="7" prop:value=move || period.get()
                        on:input=move |e| period.set(event_target_value(&e))/></label>
                </Show>
                <div class="form-row">
                    <label>"Send"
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
                <label>"Email channel"
                    <select required prop:value=move || { channels.track(); channel.get() } on:change=move |e| channel.set(event_target_value(&e))>
                        {move || channels.get().unwrap_or_default().into_iter().map(|c| {
                            let id = c.id.clone();
                            view! { <option value=c.id selected=move || channel.get() == id>{c.name}</option> }
                        }).collect_view()}
                    </select>
                </label>
                <label>"Recipients (comma-separated, empty: those of the channel)" <input placeholder="ciso@example.com" prop:value=move || recipients.get()
                    on:input=move |e| recipients.set(event_target_value(&e))/></label>
                <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                    on:change=move |e| enabled.set(event_target_checked(&e))/>"Enabled"</label>
                <div><button type="submit" disabled=no_channel>{move || if editing.get().is_some() { "Save changes" } else { "Create schedule" }}</button></div>
            </form>
        </DetailPanel>
    }
}
