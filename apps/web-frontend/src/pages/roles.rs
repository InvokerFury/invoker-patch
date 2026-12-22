use std::collections::BTreeSet;

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, Icon, PageHeader, badge, humanize, table_rows,
    thousands, use_toasts,
};
use crate::types::{PermissionInfo, Role};

/// Permission codes grouped by area: `hosts.read` under `Hosts`.
fn grouped(perms: &[String]) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for p in perms {
        let (area, what) = p.split_once('.').unwrap_or((p, ""));
        let area = humanize(area);
        match out.iter_mut().find(|(a, _)| *a == area) {
            Some((_, l)) => l.push(humanize(what)),
            None => out.push((area, vec![humanize(what)])),
        }
    }
    out
}

/// `Web team` is stored as `web_team`, the form the server accepts.
fn slug(name: &str) -> String {
    name.trim()
        .to_lowercase()
        .split([' ', '-', '_'])
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

fn valid_name(slug: &str) -> bool {
    (3..=64).contains(&slug.len())
        && slug.starts_with(|c: char| c.is_ascii_lowercase())
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn by_area(perms: Vec<PermissionInfo>) -> Vec<(String, Vec<PermissionInfo>)> {
    let mut out: Vec<(String, Vec<PermissionInfo>)> = Vec::new();
    for p in perms {
        let area = humanize(p.code.split('.').next().unwrap_or_default());
        match out.iter_mut().find(|(a, _)| *a == area) {
            Some((_, l)) => l.push(p),
            None => out.push((area, vec![p])),
        }
    }
    out
}

#[component]
pub fn RolesPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let roles = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Role>>("/roles").await }
    });
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(None::<Role>);
    // `None` while creating a role, the role itself while editing it.
    let editing = RwSignal::new(None::<Role>);
    let form_open = RwSignal::new(false);
    let confirming = RwSignal::new(false);
    let can_write = move || session.can("roles.write");

    let remove = move |r: Role| {
        spawn_local(async move {
            match api::delete(&format!("/roles/{}", r.id)).await {
                Ok(()) => {
                    toasts.ok(format!("Deleted {}.", r.name));
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };

    view! {
        <PageHeader title="Roles" subtitle="What each role may do. Built-in roles cannot be changed; add a custom role for anything else.">
            <Show when=can_write>
                <button type="button" on:click=move |_| { editing.set(None); form_open.set(true); }><Icon name="plus" class="icon sm"/>"Add role"</button>
            </Show>
        </PageHeader>
        <DataTable label="Roles">
            <thead><tr>
                <th scope="col">"Role"</th><th scope="col" class="hide-sm">"Description"</th><th scope="col">"Type"</th>
                <th scope="col" class="num">"Users"</th><th scope="col" class="num">"Permissions"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(roles.get(), 6, "No roles.", move |r| {
                    let role = StoredValue::new(r.clone());
                    let custom = !r.is_builtin;
                    let in_use = r.user_count > 0;
                    view! {
                        <tr>
                            <td><strong>{humanize(&r.name)}</strong></td>
                            <td class="desc hide-sm">{r.description.clone()}</td>
                            <td>{if custom { badge("badge", "Custom") } else { badge("badge info", "Built-in") }}</td>
                            <td class="num">{thousands(r.user_count)}</td>
                            <td class="num">{r.permissions.len()}</td>
                            <td class="right">
                                <button type="button" class="ghost small"
                                    on:click=move |_| { chosen.set(Some(role.get_value())); open.set(true); }>"View permissions"</button>
                                <Show when=move || custom && can_write()>
                                    <button type="button" class="ghost small"
                                        on:click=move |_| { editing.set(Some(role.get_value())); form_open.set(true); }>"Edit"</button>
                                    <button type="button" class="ghost small" disabled=in_use
                                        title=if in_use { "Remove this role from its users first" } else { "" }
                                        on:click=move |_| { chosen.set(Some(role.get_value())); confirming.set(true); }>"Delete"</button>
                                </Show>
                            </td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title=Signal::derive(move || chosen.with(|c| c.as_ref().map(|r| humanize(&r.name)).unwrap_or_default()))>
            {move || chosen.get().map(|r| view! {
                <p class="muted">{r.description.clone()}</p>
                <dl>{grouped(&r.permissions).into_iter().map(|(area, list)| view! {
                    <dt>{area}</dt><dd><ul class="chips">{list.into_iter().map(|p| view! { <li>{p}</li> }).collect_view()}</ul></dd>
                }).collect_view()}</dl>
            })}
        </DetailPanel>
        <DetailPanel open=form_open title=Signal::derive(move || editing.with(|e| e.as_ref().map_or_else(|| "Add role".to_owned(), |r| format!("Edit {}", humanize(&r.name)))))>
            <RoleForm role=editing.get_untracked() on_saved=move |text: String| {
                form_open.set(false);
                toasts.ok(text);
                reload.update(|n| *n += 1);
            }/>
        </DetailPanel>
        <ConfirmDialog open=confirming title="Delete this role?" confirm="Delete role" danger=true
            on_confirm=move |()| if let Some(r) = chosen.get_untracked() { remove(r) }>
            <p>{move || chosen.get().map(|r| humanize(&r.name))}" is removed permanently. No user has this role."</p>
        </ConfirmDialog>
    }
}

/// Creates a role, or edits `role`. The name of an existing role is fixed.
#[component]
fn RoleForm(role: Option<Role>, #[prop(into)] on_saved: Callback<String>) -> impl IntoView {
    let session = use_session();
    let id = StoredValue::new(role.as_ref().map(|r| r.id.clone()));
    let is_new = role.is_none();
    let (name0, description0, perms0) = role
        .map(|r| (humanize(&r.name), r.description, r.permissions))
        .unwrap_or_default();
    let name = RwSignal::new(name0);
    let description = RwSignal::new(description0);
    let selected = RwSignal::new(perms0.into_iter().collect::<BTreeSet<String>>());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let known =
        LocalResource::new(|| async { api::get::<Vec<PermissionInfo>>("/permissions").await });

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let permissions = selected.get_untracked();
        if permissions.is_empty() {
            err.set(Some("Choose at least one permission.".into()));
            return;
        }
        let title = slug(&name.get_untracked());
        if is_new && !valid_name(&title) {
            err.set(Some(
                "The name needs 3 to 64 letters, digits or spaces and must start with a letter."
                    .into(),
            ));
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let description = description.get_untracked();
            let res = match id.get_value() {
                Some(id) => {
                    api::send::<Role, _>(
                        "PATCH",
                        &format!("/roles/{id}"),
                        Some(&json!({ "description": description, "permissions": permissions })),
                    )
                    .await
                }
                None => {
                    api::post::<Role, _>(
                        "/roles",
                        &json!({ "name": title, "description": description, "permissions": permissions }),
                    )
                    .await
                }
            };
            busy.set(false);
            match res {
                Ok(r) => on_saved.run(format!("Saved {}.", humanize(&r.name))),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <form class="form-grid wide" on:submit=submit>
            <ErrorBanner err=err/>
            <label>"Name"<input required maxlength="64" autocomplete="off" disabled=!is_new prop:value=name on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"Description"<input maxlength="512" autocomplete="off" prop:value=description on:input=move |e| description.set(event_target_value(&e))/></label>
            {move || match known.get() {
                None => view! { <p class="muted">"Loading permissions…"</p> }.into_any(),
                Some(Err(e)) => view! { <p class="error" role="alert">{e.message}</p> }.into_any(),
                Some(Ok(list)) => by_area(list).into_iter().map(|(area, perms)| view! {
                    <fieldset class="one">
                        <legend>{area}</legend>
                        {perms.into_iter().map(|p| {
                            let code = StoredValue::new(p.code.clone());
                            // The server refuses to grant what the editor does not hold.
                            let held = session.can(&p.code);
                            view! {
                                <label class="check" title=if held { "" } else { "You do not hold this permission" }>
                                    <input type="checkbox" disabled=!held
                                        prop:checked=move || selected.with(|s| s.contains(&code.get_value()))
                                        on:change=move |e| {
                                            let on = event_target_checked(&e);
                                            selected.update(|s| { if on { s.insert(code.get_value()); } else { s.remove(&code.get_value()); } });
                                        }/>
                                    {p.description}
                                </label>
                            }
                        }).collect_view()}
                    </fieldset>
                }).collect_view().into_any(),
            }}
            <div><button type="submit" disabled=busy>{if is_new { "Create role" } else { "Save changes" }}</button></div>
        </form>
    }
}
