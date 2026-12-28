//! Alert dependencies: what is reached through what, so one outage is one
//! message.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, Icon, Menu, Segmented, badge, error_box,
    loading_block, use_toasts,
};
use crate::live::every;
use crate::pages::maintenance::{HostPicker, boxes, tags};
use crate::pages::notifications::SubNav;
use crate::types::{
    Dependency, ExternalCheck, ExternalTarget, Front, HostGroup, Named, NetworkDevice,
};

const URL: &str = "/alert-dependencies";

fn kind(f: &Front) -> &'static str {
    match f.kind.as_str() {
        "host" => "Host",
        "check" => "Website or port",
        _ => "Network device",
    }
}

fn behind(d: &Dependency) -> AnyView {
    let mut all: Vec<String> = d.hosts.iter().map(|n| n.name.clone()).collect();
    all.extend(d.groups.iter().map(|n| format!("Group {}", n.name)));
    all.extend(d.checks.iter().chain(&d.devices).map(|n| n.name.clone()));
    tags(all)
}

#[component]
pub fn DependenciesPage() -> impl IntoView {
    let toasts = use_toasts();
    let can_write = use_session().can("notifications.write");
    let reload = RwSignal::new(0u32);
    let again = move || reload.update(|n| *n += 1);
    every(30, again);
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Dependency>>(URL).await }
    });
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<Dependency>);
    let deleting = RwSignal::new(false);
    let target = RwSignal::new(None::<Dependency>);
    let remove = move |()| {
        let Some(d) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("{URL}/{}", api::enc(&d.id))).await {
                Ok(()) => toasts.ok(format!("Deleted the dependency on {}.", d.front.name)),
                Err(e) => toasts.error(e.message),
            }
            again();
        });
    };
    let title = Signal::derive(move || {
        match editing.with(Option::is_some) {
            true => "Edit dependency",
            false => "Add dependency",
        }
        .to_owned()
    });
    let row = move |d: Dependency| {
        let own = StoredValue::new(d.clone());
        let menu_label = format!("Actions for {}", d.front.name);
        view! {
            <tr>
                <td class="desc"><strong>{d.front.name.clone()}</strong>
                    <div class="muted small">{kind(&d.front)}</div></td>
                <td>{if d.front.down { badge("badge bad", "Down, messages wait") } else { badge("badge", "No outage") }}</td>
                <td class="desc">{behind(&d)}</td>
                <td>{can_write.then(|| view! { <div class="row-actions">
                    <Menu label=Signal::derive(move || menu_label.clone()) button_class="icon-btn"
                        trigger=ViewFn::from(|| view! { <Icon name="more"/> })>
                        <button type="button" class="menu-item" on:click=move |_| { editing.set(Some(own.get_value())); form.set(true); }>"Edit"</button>
                        <button type="button" class="menu-item danger" on:click=move |_| { target.set(Some(own.get_value())); deleting.set(true); }>"Delete"</button>
                    </Menu>
                </div> })}</td>
            </tr>
        }
    };
    view! {
        <SubNav subtitle="Say what is reached through a switch, server or website. While that is down, you get one message about it, not one for everything behind it.">
            <Show when=move || can_write>
                <button type="button" on:click=move |_| { editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Add dependency"</button>
            </Show>
        </SubNav>
        {move || match list.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(all)) if all.is_empty() => view! {
                <section class="card"><EmptyState icon="network" title="No dependencies yet"
                    text="Without them, every host, website and device that cannot be reached is reported on its own."/></section>
            }.into_any(),
            Some(Ok(all)) => view! {
                <DataTable label="Alert dependencies">
                    <thead><tr><th scope="col">"In front"</th><th scope="col">"State"</th><th scope="col">"Reached through it"</th>
                        <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
                    <tbody>{all.into_iter().map(row).collect_view()}</tbody>
                </DataTable>
            }.into_any(),
        }}
        <p class="muted small">"Only messages that something cannot be reached wait. All alerts stay visible, and a full disk is told at any time. \
            Make sure that an alert rule covers what is in front, or nobody hears of the outage."</p>
        <ConfirmDialog open=deleting title="Delete this dependency?" confirm="Delete dependency" danger=true on_confirm=remove>
            <p>{move || target.get().map(|d| format!("Outages behind {} are reported one by one again.", d.front.name))}</p>
        </ConfirmDialog>
        <DetailPanel open=form title=title>
            {move || form.get().then(|| view! {
                <Form dependency=editing.get_untracked() on_saved=move |d: Dependency| {
                    form.set(false);
                    toasts.ok(format!("Saved what is behind {}.", d.front.name));
                    again();
                }/>
            })}
        </DetailPanel>
    }
}

#[component]
fn Form(
    dependency: Option<Dependency>,
    #[prop(into)] on_saved: Callback<Dependency>,
) -> impl IntoView {
    let sees_hosts = use_session().can("hosts.read");
    let d = dependency.as_ref();
    let id = StoredValue::new(d.map(|d| d.id.clone()));
    let kind = RwSignal::new(d.map_or("device".to_owned(), |d| d.front.kind.clone()));
    // One for each kind, so a change of the kind does not mix them.
    let front = |k: &str| {
        RwSignal::new(d.filter(|d| d.front.kind == k).map_or_else(Vec::new, |d| {
            vec![Named {
                id: d.front.id.clone(),
                name: d.front.name.clone(),
            }]
        }))
    };
    let (front_host, front_check, front_device) = (front("host"), front("check"), front("device"));
    let of = |get: fn(&Dependency) -> &Vec<Named>| {
        RwSignal::new(d.map(|d| get(d).clone()).unwrap_or_default())
    };
    let (hosts, groups) = (of(|d| &d.hosts), of(|d| &d.groups));
    let (checks, devices) = (of(|d| &d.checks), of(|d| &d.devices));
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let all_groups = LocalResource::new(move || async move {
        if !sees_hosts {
            return Ok(vec![]);
        }
        let all = api::get::<Vec<HostGroup>>("/host-groups").await?;
        let named = |g: HostGroup| Named {
            id: g.id,
            name: g.name,
        };
        Ok(all.into_iter().map(named).collect::<Vec<_>>())
    });
    // Certificates and domains expire. They are never down.
    let all_checks = LocalResource::new(|| async {
        let all = api::get::<Vec<ExternalCheck>>("/aiops/external-checks").await?;
        let named = |c: ExternalCheck| {
            matches!(
                c.target,
                ExternalTarget::Website { .. } | ExternalTarget::Port { .. }
            )
            .then_some(Named {
                id: c.id,
                name: c.name,
            })
        };
        Ok(all.into_iter().filter_map(named).collect::<Vec<_>>())
    });
    let all_devices = LocalResource::new(|| async {
        let all = api::get::<Vec<NetworkDevice>>("/aiops/network-devices").await?;
        let named = |d: NetworkDevice| Named {
            id: d.id,
            name: d.name,
        };
        Ok(all.into_iter().map(named).collect::<Vec<_>>())
    });
    type All = LocalResource<Result<Vec<Named>, api::ApiError>>;
    let list = move |legend: &'static str, sig: RwSignal<Vec<Named>>, all: All| {
        move || match all.get() {
            None => None,
            Some(Err(e)) => Some(view! { <p class="error small">{e.message}</p> }.into_any()),
            Some(Ok(a)) if a.is_empty() => None,
            Some(Ok(a)) => Some(
                view! { <fieldset><legend>{legend}</legend>{boxes(sig, a)}</fieldset> }.into_any(),
            ),
        }
    };
    let choose = move |label: &'static str, sig: RwSignal<Vec<Named>>, all: All| {
        move || match all.get() {
            None => view! { <p class="muted small">"Loading"</p> }.into_any(),
            Some(Err(e)) => view! { <p class="error small">{e.message}</p> }.into_any(),
            Some(Ok(a)) if a.is_empty() => {
                view! { <p class="muted small">"None are watched yet."</p> }.into_any()
            }
            Some(Ok(a)) => {
                let names = StoredValue::new(a.clone());
                let chosen = move || sig.with(|v| v.first().map(|n| n.id.clone()));
                view! {
                    <label>{label}<select required on:change=move |e| {
                        let v = event_target_value(&e);
                        sig.set(names.with_value(|n| n.iter().filter(|n| n.id == v).cloned().collect()));
                    }>
                        <option value="" selected=move || chosen().is_none()>"Choose one"</option>
                        {a.into_iter().map(|n| {
                            let own = n.id.clone();
                            view! { <option value=n.id selected=move || chosen().as_ref() == Some(&own)>{n.name}</option> }
                        }).collect_view()}
                    </select></label>
                }
                .into_any()
            }
        }
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let kind = kind.get_untracked();
        let front = match kind.as_str() {
            "host" => front_host,
            "check" => front_check,
            _ => front_device,
        }
        .get_untracked();
        let [front] = front.as_slice() else {
            err.set(Some("Choose exactly one thing that is in front.".into()));
            return;
        };
        let ids = |s: RwSignal<Vec<Named>>| {
            s.with_untracked(|v| v.iter().map(|n| n.id.clone()).collect::<Vec<_>>())
        };
        let body = json!({
            "front": { "kind": kind, "id": front.id }, "agent_ids": ids(hosts), "group_ids": ids(groups),
            "check_ids": ids(checks), "device_ids": ids(devices),
        });
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("{URL}/{}", api::enc(&id));
                    api::send::<Dependency, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<Dependency, _>(URL, &body).await,
            };
            busy.set(false);
            match r {
                Ok(d) => on_saved.run(d),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let kinds: &[(&str, &str)] = match sees_hosts {
        true => &[
            ("device", "Network device"),
            ("host", "Host"),
            ("check", "Website or port"),
        ],
        false => &[("device", "Network device"), ("check", "Website or port")],
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <h3>"In front"</h3>
            <Segmented label="Kind" value=kind options=kinds/>
            {move || match kind.get().as_str() {
                "host" => view! { <HostPicker chosen=front_host/> }.into_any(),
                "check" => view! { {choose("Website or port", front_check, all_checks)} }.into_any(),
                _ => view! { {choose("Network device", front_device, all_devices)} }.into_any(),
            }}
            <h3>"Reached through it"</h3>
            <p class="muted small">"Leave out what has a second way, because it can be reached without this one."</p>
            {sees_hosts.then(|| view! { <HostPicker chosen=hosts/> })}
            {list("Host groups", groups, all_groups)}
            {list("Websites and ports", checks, all_checks)}
            {list("Network devices", devices, all_devices)}
            <div><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
