//! Maintenance periods: when alerts about hosts, websites and devices are
//! held back, and downtime counts as planned.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;
use serde_json::{Value, json};
use wasm_bindgen::JsValue;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, Icon, Menu, PageHeader, Segmented, badge,
    epoch_ms, now_ms, relative, table_rows, use_toasts,
};
use crate::live::every;
use crate::types::{
    ExternalCheck, Host, HostGroup, MaintenancePeriod, Named, NetworkDevice, Page, weekly_summary,
};

const URL: &str = "/maintenance-periods";
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// `2026-12-28T07:30` in the time of this browser, as date fields want it.
fn local(ms: f64) -> String {
    let d = js_sys::Date::new(&JsValue::from_f64(ms));
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes()
    )
}

/// The other way round. A time without a zone is local to the browser.
fn to_utc(local: &str) -> Option<String> {
    let ms = epoch_ms(local)?;
    Some(
        js_sys::Date::new(&JsValue::from_f64(ms))
            .to_iso_string()
            .into(),
    )
}

/// Minutes that this browser is ahead of UTC.
fn offset_minutes() -> i32 {
    -(js_sys::Date::new_0().get_timezone_offset() as i32)
}

pub fn local_text(ts: &str) -> String {
    epoch_ms(ts).map_or_else(|| ts.to_owned(), |ms| local(ms).replace('T', " "))
}

fn when(p: &MaintenancePeriod) -> String {
    match (&p.days_of_week, &p.starts_at, &p.ends_at) {
        (Some(days), ..) => weekly_summary(
            days,
            p.start_time.as_deref().unwrap_or_default(),
            p.duration_minutes.unwrap_or_default(),
            p.utc_offset_minutes.unwrap_or_default(),
        ),
        (_, Some(s), Some(e)) => format!("{} to {}", local_text(s), local_text(e)),
        _ => String::new(),
    }
}

fn state(p: &MaintenancePeriod) -> AnyView {
    if let Some(until) = &p.open_until {
        let hint = format!("ends {}", relative(until));
        return view! { {badge("badge info", "In progress")}<div class="muted small">{hint}</div> }
            .into_any();
    }
    if p.over {
        return badge("badge", "Over");
    }
    let hint = p
        .next_at
        .as_ref()
        .map(|n| format!("starts {}", relative(n)));
    view! { {badge("badge", "Planned")}<div class="muted small">{hint}</div> }.into_any()
}

/// What a period is for, as tags.
fn covers(p: &MaintenancePeriod) -> AnyView {
    if p.everything {
        return "Everything that is watched".into_any();
    }
    let mut all: Vec<String> = p.hosts.iter().map(|n| n.name.clone()).collect();
    all.extend(p.groups.iter().map(|n| format!("Group {}", n.name)));
    all.extend(p.environments.iter().map(|e| format!("Environment {e}")));
    all.extend(p.checks.iter().chain(&p.devices).map(|n| n.name.clone()));
    tags(all)
}

/// The first few names, and how many more there are.
pub(crate) fn tags(mut all: Vec<String>) -> AnyView {
    if all.is_empty() {
        return view! { <span class="muted">"Nothing any more"</span> }.into_any();
    }
    let more = all.len().saturating_sub(6);
    let title = all.join(", ");
    all.truncate(6);
    view! {
        <div class="tags" title=title>{all.into_iter().map(|t| view! { <span class="tag">{t}</span> }).collect_view()}
            {(more > 0).then(|| view! { <span class="tag">{format!("{more} more")}</span> })}</div>
    }
    .into_any()
}

/// The host that a link to this page starts with.
fn from_link() -> Option<Named> {
    use_query_map().with_untracked(|q| {
        Some(Named {
            id: q.get("host")?,
            name: q.get("name")?,
        })
    })
}

#[component]
pub fn MaintenancePage() -> impl IntoView {
    const SUBTITLE: &str = "While work is planned, problems are recorded but nobody is notified, and downtime does not lower the uptime. What is still broken at the end is told then.";
    let toasts = use_toasts();
    let session = use_session();
    if session.limited() {
        return view! {
            <PageHeader title="Maintenance" subtitle=SUBTITLE/>
            <EmptyState icon="wrench" title="Maintenance periods can cover all hosts, so your account does not show them"/>
        }
        .into_any();
    }
    let can_write = session.can("maintenance.write");
    let linked = StoredValue::new(from_link());
    let reload = RwSignal::new(0u32);
    let again = move || reload.update(|n| *n += 1);
    every(30, again);
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<MaintenancePeriod>>(URL).await }
    });
    let form = RwSignal::new(can_write && linked.with_value(Option::is_some));
    let editing = RwSignal::new(None::<MaintenancePeriod>);
    let ending = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    let target = RwSignal::new(None::<MaintenancePeriod>);
    let end = move |()| {
        let Some(p) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            let url = format!("{URL}/{}/end", api::enc(&p.id));
            match api::send::<Value, _>("POST", &url, None::<&()>).await {
                Ok(_) => toasts.ok(format!("{} is over.", p.name)),
                Err(e) => toasts.error(e.message),
            }
            again();
        });
    };
    let remove = move |()| {
        let Some(p) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("{URL}/{}", api::enc(&p.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", p.name)),
                Err(e) => toasts.error(e.message),
            }
            again();
        });
    };
    let title = Signal::derive(move || {
        match editing.with(Option::is_some) {
            true => "Edit maintenance",
            false => "Plan maintenance",
        }
        .to_owned()
    });
    view! {
        <PageHeader title="Maintenance" subtitle=SUBTITLE>
            <Show when=move || can_write>
                <button type="button" on:click=move |_| { linked.set_value(None); editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Plan maintenance"</button>
            </Show>
        </PageHeader>
        <DataTable label="Maintenance periods">
            <thead><tr><th scope="col">"Name"</th><th scope="col">"State"</th><th scope="col" class="hide-sm">"When"</th>
                <th scope="col" class="hide-sm">"For"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get(), 5, "No maintenance is planned.", move |p| {
                    let row = StoredValue::new(p.clone());
                    let once_open = p.open_until.is_some() && p.days_of_week.is_none();
                    let live = !p.over;
                    let menu_label = format!("Actions for {}", p.name);
                    let reason = (!p.reason.is_empty()).then(|| p.reason.clone());
                    view! {
                        <tr>
                            <td class="desc"><strong>{p.name.clone()}</strong>
                                <div class="muted small">{reason}</div>
                                <div class="muted small">"By "{p.created_by_name.clone()}</div></td>
                            <td>{state(&p)}</td>
                            <td class="hide-sm">{when(&p)}</td>
                            <td class="hide-sm desc">{covers(&p)}</td>
                            <td>{can_write.then(|| view! { <div class="row-actions">
                                {once_open.then(|| view! { <button type="button" class="ghost small" on:click=move |_| { target.set(Some(row.get_value())); ending.set(true); }>"End now"</button> })}
                                <Menu label=Signal::derive(move || menu_label.clone()) button_class="icon-btn"
                                    trigger=ViewFn::from(|| view! { <Icon name="more"/> })>
                                    {live.then(|| view! { <button type="button" class="menu-item" on:click=move |_| { editing.set(Some(row.get_value())); form.set(true); }>"Edit"</button> })}
                                    <button type="button" class="menu-item danger" on:click=move |_| { target.set(Some(row.get_value())); deleting.set(true); }>"Delete"</button>
                                </Menu>
                            </div> })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <p class="muted small">"Times are those of your browser. Alerts about accounts, vulnerabilities and patch jobs are sent also during maintenance. For the hours in which patch jobs may install, see "
            <a href="/maintenance-windows">"maintenance windows"</a>"."</p>
        <ConfirmDialog open=ending title="End this maintenance now?" confirm="End maintenance" on_confirm=end>
            <p>"Problems that are still there are told within a few seconds, and downtime counts again."</p>
        </ConfirmDialog>
        <ConfirmDialog open=deleting title="Delete this maintenance?" confirm="Delete maintenance" danger=true on_confirm=remove>
            <p>{move || target.get().map(|p| match p.open_until {
                Some(_) => format!("{} is in progress. It ends now, and problems that are still there are told.", p.name),
                None => format!("{} is removed from the list.", p.name),
            })}</p>
        </ConfirmDialog>
        <DetailPanel open=form title=title>
            {move || form.get().then(|| view! {
                <Form period=editing.get_untracked() host=linked.get_value() on_saved=move |p: MaintenancePeriod| {
                    form.set(false);
                    toasts.ok(match p.open_until {
                        Some(_) => format!("{} has begun.", p.name),
                        None => format!("{} is planned.", p.name),
                    });
                    again();
                }/>
            })}
        </DetailPanel>
    }
    .into_any()
}

fn flip(sig: RwSignal<Vec<Named>>, n: &Named) {
    sig.update(|v| match v.iter().position(|x| x.id == n.id) {
        Some(i) => {
            v.remove(i);
        }
        None => v.push(n.clone()),
    });
}

pub(crate) fn boxes(sig: RwSignal<Vec<Named>>, all: Vec<Named>) -> AnyView {
    all.into_iter()
        .map(|n| {
            let id = n.id.clone();
            let label = n.name.clone();
            view! {
                <label class="check"><input type="checkbox" prop:checked=move || sig.with(|v| v.iter().any(|x| x.id == id))
                    on:change=move |_| flip(sig, &n)/>{label}</label>
            }
        })
        .collect_view()
        .into_any()
}

/// Hosts are searched for: there can be thousands.
#[component]
pub(crate) fn HostPicker(chosen: RwSignal<Vec<Named>>) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let found = LocalResource::new(move || {
        let q = search.get();
        async move {
            let url = format!("/hosts?limit=8&search={}", api::enc(q.trim()));
            api::get::<Page<Host>>(&url).await
        }
    });
    view! {
        <fieldset>
            <legend>"Hosts"</legend>
            <input type="search" class="whole" placeholder="Search for a host" aria-label="Search for a host"
                prop:value=move || search.get() on:input=move |e| search.set(event_target_value(&e))/>
            {move || {
                // Chosen ones stay in sight, whatever is searched for.
                let mut all = chosen.get();
                match found.get() {
                    Some(Ok(p)) => for h in p.items.into_iter().filter(|h| h.status != "revoked") {
                        if !all.iter().any(|n| n.id == h.id) {
                            all.push(Named { id: h.id, name: h.hostname });
                        }
                    },
                    Some(Err(e)) => return view! { <p class="error small">{e.message}</p> }.into_any(),
                    None => {}
                }
                boxes(chosen, all)
            }}
        </fieldset>
    }
}

#[component]
fn Form(
    period: Option<MaintenancePeriod>,
    host: Option<Named>,
    #[prop(into)] on_saved: Callback<MaintenancePeriod>,
) -> impl IntoView {
    let session = use_session();
    let p = period.as_ref();
    let id = StoredValue::new(p.map(|p| p.id.clone()));
    let begun = p.is_some_and(|p| p.open_until.is_some() && p.days_of_week.is_none());
    let name = RwSignal::new(p.map_or_else(
        || {
            host.as_ref()
                .map(|h| format!("Maintenance of {}", h.name))
                .unwrap_or_default()
        },
        |p| p.name.clone(),
    ));
    let reason = RwSignal::new(p.map(|p| p.reason.clone()).unwrap_or_default());
    let weekly = p.and_then(|p| p.days_of_week.clone());
    let kind = RwSignal::new(if weekly.is_some() { "weekly" } else { "once" }.to_owned());
    let at =
        |t: Option<&String>, default: f64| local(t.and_then(|t| epoch_ms(t)).unwrap_or(default));
    let starts = RwSignal::new(at(p.and_then(|p| p.starts_at.as_ref()), now_ms()));
    let ends = RwSignal::new(at(
        p.and_then(|p| p.ends_at.as_ref()),
        now_ms() + 2.0 * 3_600_000.0,
    ));
    let first_start = StoredValue::new(starts.get_untracked());
    let days = RwSignal::new(weekly.unwrap_or_else(|| vec![6]));
    let start = RwSignal::new(
        p.and_then(|p| p.start_time.clone())
            .unwrap_or_else(|| "22:00".into()),
    );
    let minutes = p.and_then(|p| p.duration_minutes).unwrap_or(120);
    let hours = RwSignal::new((f64::from(minutes) / 60.0).to_string());
    let zone = p
        .and_then(|p| p.utc_offset_minutes)
        .unwrap_or_else(offset_minutes);
    let scope = RwSignal::new(
        if p.is_some_and(|p| p.everything) {
            "all"
        } else {
            "some"
        }
        .to_owned(),
    );
    let named = |f: fn(&MaintenancePeriod) -> &Vec<Named>| {
        RwSignal::new(p.map(|p| f(p).clone()).unwrap_or_default())
    };
    let hosts = named(|p| &p.hosts);
    if let Some(h) = host.filter(|_| period.is_none()) {
        hosts.set(vec![h]);
    }
    let groups = named(|p| &p.groups);
    let checks = named(|p| &p.checks);
    let devices = named(|p| &p.devices);
    let envs = RwSignal::new(p.map(|p| p.environments.join(", ")).unwrap_or_default());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let sees_hosts = session.can("hosts.read");
    let all_groups = LocalResource::new(move || async move {
        if !sees_hosts {
            return vec![];
        }
        let all = api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default();
        all.into_iter()
            .map(|g| Named {
                id: g.id,
                name: g.name,
            })
            .collect::<Vec<_>>()
    });
    let all_checks = LocalResource::new(|| async {
        let all = api::get::<Vec<ExternalCheck>>("/aiops/external-checks")
            .await
            .unwrap_or_default();
        all.into_iter()
            .map(|c| Named {
                id: c.id,
                name: c.name,
            })
            .collect::<Vec<_>>()
    });
    let all_devices = LocalResource::new(|| async {
        let all = api::get::<Vec<NetworkDevice>>("/aiops/network-devices")
            .await
            .unwrap_or_default();
        all.into_iter()
            .map(|d| Named {
                id: d.id,
                name: d.name,
            })
            .collect::<Vec<_>>()
    });
    let list =
        move |legend: &'static str, sig: RwSignal<Vec<Named>>, all: LocalResource<Vec<Named>>| {
            move || {
                all.get().filter(|a| !a.is_empty()).map(|a| {
                    view! {
                        <fieldset><legend>{legend}</legend>{boxes(sig, a)}</fieldset>
                    }
                })
            }
        };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let ids = |s: RwSignal<Vec<Named>>| {
            s.with_untracked(|v| v.iter().map(|n| n.id.clone()).collect::<Vec<_>>())
        };
        let environments: Vec<String> = envs
            .get_untracked()
            .split(',')
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        let mut body = json!({
            "name": name.get_untracked().trim(), "reason": reason.get_untracked().trim(),
            "everything": scope.get_untracked() == "all", "agent_ids": ids(hosts), "group_ids": ids(groups),
            "environments": environments, "check_ids": ids(checks), "device_ids": ids(devices),
        });
        if kind.get_untracked() == "weekly" {
            let Ok(h) = hours.get_untracked().trim().parse::<f64>() else {
                err.set(Some("The duration must be a number of hours.".into()));
                return;
            };
            let mut d = days.get_untracked();
            d.sort_unstable();
            body["weekly"] = json!({ "days_of_week": d, "start_time": start.get_untracked(),
                "duration_minutes": (h * 60.0).round() as i32, "utc_offset_minutes": zone });
        } else {
            let Some(e) = to_utc(&ends.get_untracked()) else {
                err.set(Some("Say when the maintenance ends.".into()));
                return;
            };
            body["ends_at"] = e.into();
            // Not changed, it starts when the form is sent.
            let s = starts.get_untracked();
            if id.with_value(Option::is_some) || s != first_start.get_value() {
                body["starts_at"] = to_utc(&s).map_or(Value::Null, Into::into);
            }
        }
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("{URL}/{}", api::enc(&id));
                    api::send::<MaintenancePeriod, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<MaintenancePeriod, _>(URL, &body).await,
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
            <label>"Name"<input required maxlength="100" placeholder="Database upgrade"
                prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"Reason (optional)"<input maxlength="1000" placeholder="Change 1234"
                prop:value=move || reason.get() on:input=move |e| reason.set(event_target_value(&e))/></label>
            <Segmented label="How often" value=kind options=&[("once", "Once"), ("weekly", "Every week")]/>
            {move || if kind.get() == "weekly" { view! {
                <fieldset class="inline-checks">
                    <legend>"Days"</legend>
                    {(1..=7i16).map(|d| view! {
                        <label class="check"><input type="checkbox" prop:checked=move || days.with(|v| v.contains(&d))
                            on:change=move |_| days.update(|v| if let Some(i) = v.iter().position(|x| *x == d) { v.remove(i); } else { v.push(d); })/>
                            {DAYS[(d - 1) as usize]}</label>
                    }).collect_view()}
                </fieldset>
                <label>{format!("Starts (UTC{}{:02}:{:02})", if zone < 0 { '-' } else { '+' }, zone.abs() / 60, zone.abs() % 60)}
                    <input type="time" required prop:value=move || start.get() on:input=move |e| start.set(event_target_value(&e))/></label>
                <label>"Duration (hours)"<input type="number" min="0.25" max="24" step="0.25" required
                    prop:value=move || hours.get() on:input=move |e| hours.set(event_target_value(&e))/></label>
            }.into_any() } else { view! {
                <label>"Starts"<input type="datetime-local" required disabled=begun
                    prop:value=move || starts.get() on:input=move |e| starts.set(event_target_value(&e))/></label>
                <label>"Ends"<input type="datetime-local" required
                    prop:value=move || ends.get() on:input=move |e| ends.set(event_target_value(&e))/></label>
            }.into_any() }}
            <Segmented label="For" value=scope options=&[("some", "Chosen ones"), ("all", "Everything")]/>
            <Show when=move || scope.get() == "some">
                {sees_hosts.then(|| view! { <HostPicker chosen=hosts/> })}
                {list("Host groups", groups, all_groups)}
                <label>"Environments (comma-separated)"<input maxlength="200" placeholder="staging"
                    prop:value=move || envs.get() on:input=move |e| envs.set(event_target_value(&e))/></label>
                {list("Websites & domains", checks, all_checks)}
                {list("Network devices", devices, all_devices)}
            </Show>
            <div><button type="submit" disabled=move || busy.get()>{if id.with_value(Option::is_some) { "Save" } else { "Plan maintenance" }}</button></div>
        </form>
    }
}
