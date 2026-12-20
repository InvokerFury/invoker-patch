use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::pages::short_time;
use crate::types::{Page, Role, User};

const PAGE: i64 = 25;

#[component]
pub fn UsersPage() -> impl IntoView {
    let session = use_session();
    let search = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let reload = RwSignal::new(0u32);
    let err = RwSignal::new(None::<String>);

    let users = LocalResource::new(move || {
        let q = search.get();
        let off = offset.get();
        reload.track();
        async move {
            api::get::<Page<User>>(&format!(
                "/users?search={}&limit={PAGE}&offset={off}",
                api::enc(&q)
            ))
            .await
        }
    });
    let roles = LocalResource::new(move || async move {
        if use_session().can("roles.read") {
            api::get::<Vec<Role>>("/roles").await.unwrap_or_default()
        } else {
            vec![]
        }
    });

    let toggle_active = move |u: User| {
        spawn_local(async move {
            let res = api::send::<serde_json::Value, _>(
                "PATCH",
                &format!("/users/{}", u.id),
                Some(&json!({ "is_active": !u.is_active })),
            )
            .await;
            match res {
                Ok(_) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <h1>"Users"</h1>
        <ErrorBanner err=err/>
        <div class="toolbar">
            <input type="search" placeholder="Search users" aria-label="Search users"
                on:input=move |e| { offset.set(0); search.set(event_target_value(&e)); }/>
        </div>
        <Show when=move || session.can("users.write")>
            <CreateUser roles=roles on_created=move || reload.update(|n| *n += 1)/>
        </Show>
        <table>
            <thead><tr>
                <th scope="col">"Username"</th><th scope="col">"Name"</th><th scope="col">"Email"</th>
                <th scope="col">"Status"</th><th scope="col">"Last login"</th><th scope="col">""</th>
            </tr></thead>
            <tbody>
                {move || users.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="6" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) => page.items.into_iter().map(|u| {
                        let u2 = u.clone();
                        view! {
                            <tr>
                                <td>{u.username.clone()}</td>
                                <td>{u.display_name.clone().unwrap_or_default()}</td>
                                <td>{u.email.clone().unwrap_or_default()}</td>
                                <td>{if u.is_active {
                                    view! { <span class="badge ok">"active"</span> }.into_any()
                                } else {
                                    view! { <span class="badge bad">"disabled"</span> }.into_any()
                                }}</td>
                                <td>{u.last_login_at.as_deref().map(short_time).unwrap_or_else(|| "never".into())}</td>
                                <td><Show when=move || session.can("users.write")>
                                    {let u3 = u2.clone(); view! {
                                        <button class="ghost" on:click=move |_| toggle_active(u3.clone())>
                                            {if u2.is_active { "Disable" } else { "Enable" }}
                                        </button>
                                    }}
                                </Show></td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=Signal::derive(move || users.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}

#[component]
pub fn Pager(total: Signal<i64>, offset: RwSignal<i64>, limit: i64) -> impl IntoView {
    view! {
        <div class="pager">
            <button class="ghost" disabled=move || offset.get() == 0
                on:click=move |_| offset.update(|o| *o = (*o - limit).max(0))>"Previous"</button>
            <span class="muted">{move || {
                let t = total.get();
                let start = if t == 0 { 0 } else { offset.get() + 1 };
                format!("{start}–{} of {t}", (offset.get() + limit).min(t))
            }}</span>
            <button class="ghost" disabled=move || { offset.get() + limit >= total.get() }
                on:click=move |_| offset.update(|o| *o += limit)>"Next"</button>
        </div>
    }
}

#[component]
fn CreateUser(
    roles: LocalResource<Vec<Role>>,
    on_created: impl Fn() + Copy + 'static,
) -> impl IntoView {
    let username = RwSignal::new(String::new());
    let email = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let role_id = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let ok = RwSignal::new(None::<String>);

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        ok.set(None);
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
                Ok(u) => {
                    ok.set(Some(format!(
                        "Created {}. They must change the password at first sign-in.",
                        u["username"].as_str().unwrap_or("")
                    )));
                    username.set(String::new());
                    email.set(String::new());
                    password.set(String::new());
                    on_created();
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <details class="card">
            <summary>"Add user"</summary>
            <form class="form-grid" on:submit=submit>
                <ErrorBanner err=err/>
                {move || ok.get().map(|m| view! { <div class="notice" role="status">{m}</div> })}
                <label>"Username"<input required prop:value=username on:input=move |e| username.set(event_target_value(&e))/></label>
                <label>"Email"<input type="email" prop:value=email on:input=move |e| email.set(event_target_value(&e))/></label>
                <label>"Temporary password"<input type="password" autocomplete="new-password" required minlength="12"
                    prop:value=password on:input=move |e| password.set(event_target_value(&e))/></label>
                <label>"Role"
                    <select on:change=move |e| role_id.set(event_target_value(&e))>
                        <option value="">"(none)"</option>
                        {move || roles.get().unwrap_or_default().into_iter().map(|r| view! {
                            <option value=r.id.clone()>{r.name.clone()}</option>
                        }).collect_view()}
                    </select>
                </label>
                <button type="submit">"Create user"</button>
            </form>
        </details>
    }
}
