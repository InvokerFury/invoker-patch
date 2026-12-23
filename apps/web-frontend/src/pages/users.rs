use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, Icon, PageHeader, Pager, SearchInput, ago, badge,
    humanize, table_rows, use_toasts,
};
use crate::types::{Page, Role, User, UserRow};

const PAGE: i64 = 25;

#[component]
pub fn UsersPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let search = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let adding = RwSignal::new(false);
    let confirming = RwSignal::new(false);
    let signing_out = RwSignal::new(false);
    let resetting_2fa = RwSignal::new(false);
    let target = RwSignal::new(None::<User>);

    let users = LocalResource::new(move || {
        let q = search.get();
        let off = offset.get();
        reload.track();
        async move {
            api::get::<Page<UserRow>>(&format!(
                "/users?search={}&limit={PAGE}&offset={off}",
                api::enc(&q)
            ))
            .await
        }
    });
    let roles = LocalResource::new(move || {
        let allowed = session.can("roles.read");
        async move {
            if allowed {
                api::get::<Vec<Role>>("/roles").await.unwrap_or_default()
            } else {
                vec![]
            }
        }
    });

    let set_active = move |u: User| {
        spawn_local(async move {
            let res = api::send::<serde_json::Value, _>(
                "PATCH",
                &format!("/users/{}", u.id),
                Some(&json!({ "is_active": !u.is_active })),
            )
            .await;
            match res {
                Ok(_) => {
                    toasts.ok(format!(
                        "{} {}.",
                        u.username,
                        if u.is_active { "disabled" } else { "enabled" }
                    ));
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let sign_out = move |u: User| {
        spawn_local(async move {
            let res = api::send::<serde_json::Value, ()>(
                "DELETE",
                &format!("/users/{}/sessions", u.id),
                None,
            )
            .await;
            match res {
                Ok(v) => toasts.ok(format!(
                    "{}: {} session(s) ended.",
                    u.username,
                    v["revoked"].as_u64().unwrap_or(0)
                )),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let reset_2fa = move |u: User| {
        spawn_local(async move {
            match api::delete(&format!("/users/{}/two-factor", u.id)).await {
                Ok(()) => {
                    toasts.ok(format!("Two-factor login of {} is off.", u.username));
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let total = Signal::derive(move || users.get().and_then(Result::ok).map_or(0, |p| p.total));

    view! {
        <PageHeader title="Users" subtitle="People who can sign in, and the roles that decide what they may do.">
            <Show when=move || session.can("users.write")>
                <button type="button" on:click=move |_| adding.set(true)><Icon name="plus" class="icon sm"/>"Add user"</button>
            </Show>
        </PageHeader>
        <div class="toolbar"><SearchInput value=search offset=offset placeholder="Search users"/></div>
        <DataTable label="Users" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"User"</th><th scope="col">"Role"</th><th scope="col">"Status"</th>
                <th scope="col">"Last login"</th><th scope="col" class="hide-md">"Created"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(users.get().map(|r| r.map(|p| p.items)), 6, "No users match.", move |row| {
                    let u = row.user;
                    let u2 = StoredValue::new(u.clone());
                    let active = u.is_active;
                    let title = u.display_name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| u.username.clone());
                    let sub = u.email.clone().filter(|e| !e.is_empty()).unwrap_or_else(|| u.username.clone());
                    view! {
                        <tr>
                            <td><div class="person">
                                <span class="avatar" aria-hidden="true">{title.chars().take(2).collect::<String>()}</span>
                                <div><strong>{title}</strong><div class="muted small">{sub}</div></div></div></td>
                            <td>{if row.roles.is_empty() { view! { <span class="muted">"No role"</span> }.into_any() }
                                else { row.roles.iter().map(|r| view! { <span class="tag">{humanize(r)}</span>" " }).collect_view().into_any() }}</td>
                            <td>{if active { badge("badge ok", "Active") } else { badge("badge bad", "Disabled") }}
                                {u.must_change_password.then(|| view! { " "{badge("badge warn", "Password change due")} })}
                                {u.two_factor_enabled.then(|| view! { " "{badge("badge ok", "2FA")} })}
                                {(!u.has_password).then(|| view! { " "{badge("badge", "SSO")} })}</td>
                            <td>{ago(u.last_login_at.as_deref())}</td>
                            <td class="muted hide-md">{ago(Some(&u.created_at))}</td>
                            <td class="right nowrap"><Show when=move || session.can("users.write")>
                                {u.two_factor_enabled.then(|| view! {
                                    <button type="button" class="ghost small" title="For a user who lost the authenticator app"
                                        on:click=move |_| { target.set(Some(u2.get_value())); resetting_2fa.set(true); }>"Reset 2FA"</button>" "
                                })}
                                {active.then(|| view! {
                                    <button type="button" class="ghost small" title="End every browser session of this user"
                                        on:click=move |_| { target.set(Some(u2.get_value())); signing_out.set(true); }>"Sign out"</button>" "
                                })}
                                <button type="button" class="ghost small" on:click=move |_| {
                                    if active { target.set(Some(u2.get_value())); confirming.set(true); } else { set_active(u2.get_value()); }
                                }>{if active { "Disable" } else { "Enable" }}</button>
                            </Show></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=confirming title="Disable this user?" confirm="Disable user" danger=true
            on_confirm=move |()| if let Some(u) = target.get_untracked() { set_active(u) }>
            <p>{move || target.get().map(|u| u.username)}" is signed out and can no longer sign in. You can enable the account again later."</p>
        </ConfirmDialog>
        <ConfirmDialog open=signing_out title="Sign this user out?" confirm="Sign out everywhere" danger=true
            on_confirm=move |()| if let Some(u) = target.get_untracked() { sign_out(u) }>
            <p>{move || target.get().map(|u| u.username)}" must sign in again in every browser. The account stays active and its API tokens keep working."</p>
        </ConfirmDialog>
        <ConfirmDialog open=resetting_2fa title="Reset two-factor login?" confirm="Reset" danger=true
            on_confirm=move |()| if let Some(u) = target.get_untracked() { reset_2fa(u) }>
            <p>"Only do this when you are sure that "{move || target.get().map(|u| u.username)}" lost the authenticator app and the recovery codes. Until it is set up again, the password alone is enough to sign in."</p>
        </ConfirmDialog>
        <DetailPanel open=adding title="Add user">
            <CreateUser roles=roles on_created=move |name: String| {
                adding.set(false);
                toasts.ok(format!("Created {name}. The password must be changed at first sign-in."));
                reload.update(|n| *n += 1);
            }/>
        </DetailPanel>
    }
}

#[component]
fn CreateUser(
    roles: LocalResource<Vec<Role>>,
    #[prop(into)] on_created: Callback<String>,
) -> impl IntoView {
    let username = RwSignal::new(String::new());
    let email = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let role_id = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let email_v = email.get_untracked();
        let role = role_id.get_untracked();
        let body = json!({
            "username": username.get_untracked(),
            "email": if email_v.is_empty() { None } else { Some(email_v) },
            "password": password.get_untracked(),
            "role_ids": if role.is_empty() { vec![] } else { vec![role] },
        });
        spawn_local(async move {
            match api::post::<serde_json::Value, _>("/users", &body).await {
                Ok(u) => on_created.run(u["username"].as_str().unwrap_or("").to_owned()),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <form class="form-grid" on:submit=submit>
            <ErrorBanner err=err/>
            <label>"Username"<input required autocomplete="off" prop:value=username on:input=move |e| username.set(event_target_value(&e))/></label>
            <label>"Email"<input type="email" autocomplete="off" prop:value=email on:input=move |e| email.set(event_target_value(&e))/></label>
            <label>"Temporary password (12+ characters)"<input type="password" autocomplete="new-password" required minlength="12"
                prop:value=password on:input=move |e| password.set(event_target_value(&e))/></label>
            <label>"Role"
                <select on:change=move |e| role_id.set(event_target_value(&e))>
                    <option value="">"No role"</option>
                    {move || roles.get().unwrap_or_default().into_iter().map(|r| view! {
                        <option value=r.id.clone()>{humanize(&r.name)}</option>
                    }).collect_view()}
                </select>
            </label>
            <div><button type="submit">"Create user"</button></div>
        </form>
    }
}
