//! Applications: which servers, websites and domains belong together, and
//! how all of them are.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, Icon, Menu, PageHeader, badge, error_box,
    loading_block, use_toasts,
};
use crate::live::every;
use crate::pages::availability::percent;
use crate::pages::maintenance::{HostPicker, boxes};
use crate::types::{AppCheck, Application, ApplicationAvailability, ExternalCheck, Named};

const URL: &str = "/applications";
/// Servers, and websites, listed before the rest is only counted.
const LISTED: usize = 8;

fn failing(c: &AppCheck) -> bool {
    c.enabled && c.state.as_deref() == Some("failing")
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// One state for everything that belongs to the application.
fn state(a: &Application) -> AnyView {
    let offline = a.hosts.iter().filter(|h| !h.online).count();
    let broken = a.checks.iter().filter(|c| failing(c)).count();
    let unknown = a
        .checks
        .iter()
        .filter(|c| c.enabled && !matches!(c.state.as_deref(), Some("ok" | "failing")))
        .count();
    let mut parts = vec![];
    if offline > 0 {
        parts.push(plural(offline, "server offline", "servers offline"));
    }
    if broken > 0 {
        parts.push(plural(broken, "check failing", "checks failing"));
    }
    if a.problems > 0 {
        parts.push(plural(a.problems as usize, "open alert", "open alerts"));
    }
    if unknown > 0 {
        parts.push(plural(
            unknown,
            "check without an answer",
            "checks without an answer",
        ));
    }
    let mark = if offline + broken > 0 {
        badge("badge bad", "Not all up")
    } else if a.problems > 0 || unknown > 0 {
        badge("badge warn", "Needs a look")
    } else if a.hosts.is_empty() && a.checks.iter().all(|c| !c.enabled) {
        // Nothing is measured, so nothing may be called fine.
        badge("badge", "Not checked")
    } else {
        badge("badge ok", "All up")
    };
    view! { {mark}<div class="muted small">{parts.join(", ")}</div> }.into_any()
}

fn more(n: usize) -> Option<impl IntoView> {
    let rest = n.saturating_sub(LISTED);
    (rest > 0).then(|| view! { <li class="muted small">{format!("and {rest} more")}</li> })
}

fn servers(a: &Application) -> AnyView {
    if a.hosts.is_empty() {
        return view! { <span class="muted">"None"</span> }.into_any();
    }
    view! {
        <ul class="plain-list">{a.hosts.iter().take(LISTED).map(|h| view! {
            <li><a href=format!("/hosts/{}?tab=metrics", h.id)>{h.name.clone()}</a>
                " "<span class="muted small tnum" title=h.ip_addresses.join(", ")>{h.ip_addresses.first().cloned()}</span>
                {(!h.online).then(|| view! { " "{badge("badge bad", "Offline")} })}</li>
        }).collect_view()}{more(a.hosts.len())}</ul>
    }
    .into_any()
}

fn websites(a: &Application) -> AnyView {
    if a.checks.is_empty() {
        return view! { <span class="muted">"None"</span> }.into_any();
    }
    view! {
        <ul class="plain-list">{a.checks.iter().take(LISTED).map(|c| {
            let mark = match c.state.as_deref() {
                _ if !c.enabled => Some(badge("badge", "Paused")),
                Some("ok") => None,
                Some("failing") => Some(badge("badge bad", "Failing")),
                _ => Some(badge("badge", "No answer yet")),
            };
            view! {
                <li><a href="/aiops/external">{c.name.clone()}</a>{mark.map(|m| view! { " "{m} })}
                    <div class="muted small break">{c.target.label()}</div></li>
            }
        }).collect_view()}{more(a.checks.len())}</ul>
    }
    .into_any()
}

#[component]
pub fn ApplicationsPage() -> impl IntoView {
    const SUBTITLE: &str =
        "Servers, websites and domains that belong together, under a name that you know.";
    let toasts = use_toasts();
    let session = use_session();
    if session.limited() {
        return view! {
            <PageHeader title="Applications" subtitle=SUBTITLE/>
            <EmptyState icon="layers" title="Applications can name any host, so your account does not show them"/>
        }
        .into_any();
    }
    let can_write = session.can("hosts.write");
    let reload = RwSignal::new(0u32);
    let again = move || reload.update(|n| *n += 1);
    every(30, again);
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Application>>(URL).await }
    });
    // Without a period: the current month. It changes slowly.
    let uptime = LocalResource::new(|| async {
        api::get::<Vec<ApplicationAvailability>>("/availability/applications")
            .await
            .ok()
    });
    every(300, move || uptime.refetch());
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<Application>);
    let deleting = RwSignal::new(false);
    let target = RwSignal::new(None::<Application>);
    let add = move |_| {
        editing.set(None);
        form.set(true);
    };
    let remove = move |()| {
        let Some(a) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("{URL}/{}", api::enc(&a.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", a.name)),
                Err(e) => toasts.error(e.message),
            }
            again();
        });
    };
    let title = Signal::derive(move || {
        match editing.with(Option::is_some) {
            true => "Edit application",
            false => "Add application",
        }
        .to_owned()
    });
    let row = move |a: Application| {
        let own = StoredValue::new(a.clone());
        let id = a.id.clone();
        let menu_label = format!("Actions for {}", a.name);
        view! {
            <tr>
                <td class="desc"><strong>{a.name.clone()}</strong><div class="muted small">{a.description.clone()}</div></td>
                <td>{state(&a)}</td>
                <td>{servers(&a)}</td>
                <td class="desc">{websites(&a)}</td>
                <td class="tnum hide-sm">{move || uptime.get().map(|all| match all {
                    // The request failed, which says nothing about the uptime.
                    None => "–".to_owned(),
                    Some(all) => percent(all.iter().find(|u| u.id == id).and_then(|u| u.totals.uptime)),
                })}</td>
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
        <PageHeader title="Applications" subtitle=SUBTITLE>
            <Show when=move || can_write>
                <button type="button" on:click=add><Icon name="plus" class="icon sm"/>"Add application"</button>
            </Show>
        </PageHeader>
        {move || match list.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(all)) if all.is_empty() => view! {
                <section class="card"><EmptyState icon="layers" title="No applications yet"
                    text="Give a name to the servers, websites and domains of one application, and see their state and uptime together."/></section>
            }.into_any(),
            Some(Ok(all)) => view! {
                <DataTable label="Applications">
                    <thead><tr><th scope="col">"Application"</th><th scope="col">"State"</th><th scope="col">"Servers"</th>
                        <th scope="col">"Websites & domains"</th><th scope="col" class="hide-sm">"Uptime this month"</th>
                        <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
                    <tbody>{all.into_iter().map(row).collect_view()}</tbody>
                </DataTable>
                <p class="muted small">"Uptime is that of all parts together. For other periods, a target and downloads, see "
                    <a href="/availability?view=applications">"Availability"</a>"."</p>
            }.into_any(),
        }}
        <ConfirmDialog open=deleting title="Delete this application?" confirm="Delete application" danger=true on_confirm=remove>
            <p>{move || target.get().map(|a| format!("Only the grouping {} is deleted. Its servers, websites and their history stay.", a.name))}</p>
        </ConfirmDialog>
        <DetailPanel open=form title=title>
            {move || form.get().then(|| view! {
                <Form application=editing.get_untracked() on_saved=move |a: Application| {
                    form.set(false);
                    toasts.ok(format!("Saved {}.", a.name));
                    again();
                    uptime.refetch();
                }/>
            })}
        </DetailPanel>
    }
    .into_any()
}

#[component]
fn Form(
    application: Option<Application>,
    #[prop(into)] on_saved: Callback<Application>,
) -> impl IntoView {
    let sees_hosts = use_session().can("hosts.read");
    let a = application.as_ref();
    let id = StoredValue::new(a.map(|a| a.id.clone()));
    let name = RwSignal::new(a.map(|a| a.name.clone()).unwrap_or_default());
    let description = RwSignal::new(a.map(|a| a.description.clone()).unwrap_or_default());
    let named = |id: &String, name: &String| Named {
        id: id.clone(),
        name: name.clone(),
    };
    let hosts = RwSignal::new(a.map_or_else(Vec::new, |a| {
        a.hosts.iter().map(|h| named(&h.id, &h.name)).collect()
    }));
    let checks = RwSignal::new(a.map_or_else(Vec::new, |a| {
        a.checks.iter().map(|c| named(&c.id, &c.name)).collect()
    }));
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let all_checks = LocalResource::new(|| async {
        api::get::<Vec<ExternalCheck>>("/aiops/external-checks").await
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let ids = |s: RwSignal<Vec<Named>>| {
            s.with_untracked(|v| v.iter().map(|n| n.id.clone()).collect::<Vec<_>>())
        };
        let body = json!({
            "name": name.get_untracked().trim(), "description": description.get_untracked().trim(),
            "agent_ids": ids(hosts), "check_ids": ids(checks),
        });
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("{URL}/{}", api::enc(&id));
                    api::send::<Application, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<Application, _>(URL, &body).await,
            };
            busy.set(false);
            match r {
                Ok(a) => on_saved.run(a),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"Name"<input required maxlength="100" placeholder="Online shop"
                prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"Description (optional)"<input maxlength="1000" placeholder="Orders and payments"
                prop:value=move || description.get() on:input=move |e| description.set(event_target_value(&e))/></label>
            {sees_hosts.then(|| view! { <HostPicker chosen=hosts/> })}
            <fieldset><legend>"Websites & domains"</legend>
                {move || match all_checks.get() {
                    None => view! { <p class="muted small">"Loading"</p> }.into_any(),
                    Some(Err(e)) => view! { <p class="error small">{e.message}</p> }.into_any(),
                    Some(Ok(all)) if all.is_empty() => view! {
                        <p class="muted small">"None are watched yet. Add them on "<a href="/aiops/external">"Websites & domains"</a>"."</p>
                    }.into_any(),
                    Some(Ok(all)) => boxes(checks, all.into_iter().map(|c| Named { id: c.id, name: c.name }).collect()),
                }}
            </fieldset>
            <div><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
