use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{error_box, loading_rows};
use crate::pages::short_time;
use crate::types::{ApiToken, CreatedToken, Me};

#[component]
fn PasswordForm(#[prop(into)] on_done: Callback<()>) -> impl IntoView {
    let current = RwSignal::new(String::new());
    let new = RwSignal::new(String::new());
    let confirm = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        if new.get_untracked() != confirm.get_untracked() {
            err.set(Some("The new passwords do not match.".into()));
            return;
        }
        let body = json!({ "current_password": current.get_untracked(), "new_password": new.get_untracked() });
        spawn_local(async move {
            match api::send::<(), _>("POST", "/auth/password", Some(&body)).await {
                Ok(()) => {
                    current.set(String::new());
                    new.set(String::new());
                    confirm.set(String::new());
                    on_done.run(());
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <form class="form-grid" on:submit=submit>
            <ErrorBanner err=err/>
            <label>"Current password"<input type="password" autocomplete="current-password" required
                prop:value=current on:input=move |e| current.set(event_target_value(&e))/></label>
            <label>"New password (12+ characters)"<input type="password" autocomplete="new-password" required minlength="12"
                prop:value=new on:input=move |e| new.set(event_target_value(&e))/></label>
            <label>"Confirm new password"<input type="password" autocomplete="new-password" required
                prop:value=confirm on:input=move |e| confirm.set(event_target_value(&e))/></label>
            <button type="submit">"Change password"</button>
        </form>
    }
}

/// Shown instead of the app until a user with a temporary password sets a new one.
#[component]
pub fn ForcedPasswordChange() -> impl IntoView {
    let session = use_session();
    let refresh = move |_| {
        spawn_local(async move {
            if let Ok(me) = api::get::<Me>("/auth/me").await {
                session.set(Some(me));
            }
        });
    };
    view! {
        <div class="login-wrap">
            <div class="card login">
                <h1>"Set a new password"</h1>
                <p class="muted">"Your administrator issued a temporary password. Choose a new one to continue."</p>
                <PasswordForm on_done=refresh/>
            </div>
        </div>
    }
}

#[component]
pub fn AccountPage() -> impl IntoView {
    let session = use_session();
    let changed = RwSignal::new(false);
    let reload = RwSignal::new(0u32);
    let tokens = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<ApiToken>>("/auth/tokens").await }
    });
    let name = RwSignal::new(String::new());
    let selected = RwSignal::new(Vec::<String>::new());
    let secret = RwSignal::new(None::<String>);
    let err = RwSignal::new(None::<String>);
    let my_perms = move || {
        session.0.with(|m| {
            m.as_ref()
                .map(|m| m.permissions.clone())
                .unwrap_or_default()
        })
    };

    let create = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let body = json!({ "name": name.get_untracked(), "permissions": selected.get_untracked(), "expires_in_days": 90 });
        spawn_local(async move {
            match api::post::<CreatedToken, _>("/auth/tokens", &body).await {
                Ok(t) => {
                    secret.set(Some(t.secret));
                    name.set(String::new());
                    selected.set(vec![]);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let revoke = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/auth/tokens/{id}")).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <h1>"My account"</h1>
        <section class="card">
            <h2>"Password"</h2>
            {move || changed.get().then(|| view! { <div class="notice" role="status">"Password changed. Other sessions were signed out."</div> })}
            <PasswordForm on_done=move |_| changed.set(true)/>
        </section>
        <section class="card">
            <h2>"API tokens"</h2>
            <p class="muted">"Tokens act with a subset of your permissions and expire after 90 days."</p>
            <ErrorBanner err=err/>
            {move || secret.get().map(|s| view! {
                <div class="notice" role="status">"Copy this token now. It will not be shown again: " <code class="secret">{s}</code></div>
            })}
            <form class="form-grid" on:submit=create>
                <label>"Token name"<input required maxlength="100" prop:value=name on:input=move |e| name.set(event_target_value(&e))/></label>
                <fieldset>
                    <legend>"Permissions"</legend>
                    {move || my_perms().into_iter().map(|p| {
                        let p2 = p.clone();
                        let p3 = p.clone();
                        view! {
                            <label class="check">
                                <input type="checkbox"
                                    prop:checked=move || selected.with(|s| s.contains(&p2))
                                    on:change=move |e| {
                                        let on = event_target_checked(&e);
                                        let code = p3.clone();
                                        selected.update(|s| { s.retain(|x| x != &code); if on { s.push(code); } });
                                    }/>
                                {p}
                            </label>
                        }
                    }).collect_view()}
                </fieldset>
                <button type="submit">"Create token"</button>
            </form>
            <div class="table-scroll"><table>
                <thead><tr><th scope="col">"Name"</th><th scope="col">"Prefix"</th><th scope="col">"Permissions"</th>
                    <th scope="col">"Expires"</th><th scope="col">"Last used"</th><th scope="col">""</th></tr></thead>
                <tbody>
                    {move || tokens.get().map_or_else(|| loading_rows(6), |res| match res {
                        Err(e) => view! { <tr><td colspan="6">{error_box(&e)}</td></tr> }.into_any(),
                        Ok(list) => list.into_iter().map(|t| {
                            let id = t.id.clone();
                            let active = t.revoked_at.is_none();
                            view! {
                                <tr>
                                    <td>{t.name.clone()}</td>
                                    <td><code>{t.token_prefix.clone()}"…"</code></td>
                                    <td>{t.permissions.join(", ")}</td>
                                    <td>{t.expires_at.as_deref().map(short_time).unwrap_or_default()}</td>
                                    <td>{t.last_used_at.as_deref().map(short_time).unwrap_or_else(|| "never".into())}</td>
                                    <td>{if active {
                                        view! { <button class="ghost" on:click=move |_| revoke(id.clone())>"Revoke"</button> }.into_any()
                                    } else {
                                        view! { <span class="badge bad">"revoked"</span> }.into_any()
                                    }}</td>
                                </tr>
                            }
                        }).collect_view().into_any(),
                    })}
                </tbody>
            </table></div>
        </section>
    }
}
