use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    BrandMark, ConfirmDialog, DataTable, Icon, PageHeader, ago, badge, humanize, table_rows,
    use_toasts,
};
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
            <div><button type="submit">"Change password"</button></div>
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
                <div class="brand"><BrandMark/><span>"INVOKER "<span class="thin">"PATCH"</span></span></div>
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
    let toasts = use_toasts();
    let revoking = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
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
                Ok(()) => {
                    toasts.ok("Token revoked.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };

    let me = move || session.0.get();
    view! {
        <PageHeader title="My account" subtitle="Your sign-in details and API tokens."/>
        <div class="grid">
            <section class="card">
                <div class="card-head"><h2>"Profile"</h2></div>
                {move || me().map(|m| view! {
                    <div class="person"><span class="avatar" aria-hidden="true">{m.user.username.chars().take(2).collect::<String>()}</span>
                        <div><strong>{m.user.display_name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| m.user.username.clone())}</strong>
                            <div class="muted small">{m.user.email.clone().filter(|e| !e.is_empty()).unwrap_or_else(|| "No email address".into())}</div></div></div>
                    <dl class="section-title">
                        <dt>"Username"</dt><dd>{m.user.username.clone()}</dd>
                        <dt>"Role"</dt><dd>{if m.roles.is_empty() { "No role".to_owned() } else { m.roles.iter().map(|r| humanize(r)).collect::<Vec<_>>().join(", ") }}</dd>
                        <dt>"Last login"</dt><dd>{ago(m.user.last_login_at.as_deref())}</dd>
                        <dt>"Permissions"</dt><dd>{m.permissions.len()}</dd>
                    </dl>
                })}
            </section>
            <section class="card">
                <div class="card-head"><h2>"Password"</h2></div>
                <PasswordForm on_done=move |_| toasts.ok("Password changed. Your other sessions were signed out.")/>
            </section>
        </div>
        <section class="card">
            <div class="card-head"><h2><Icon name="key"/>"New API token"</h2></div>
            <p class="muted">"A token acts with the permissions you tick, never more than your own, and expires after 90 days."</p>
            <ErrorBanner err=err/>
            {move || secret.get().map(|s| view! {
                <div class="notice" role="status">"Copy this token now. It will not be shown again: "<code class="secret">{s}</code></div>
            })}
            <form class="form-grid wide" on:submit=create>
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
                <div><button type="submit">"Create token"</button></div>
            </form>
        </section>
        <h2 class="section-title">"API tokens"</h2>
        <DataTable label="API tokens">
            <thead><tr><th scope="col">"Name"</th><th scope="col">"Permissions"</th><th scope="col">"Status"</th>
                <th scope="col">"Expires"</th><th scope="col">"Last used"</th><th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(tokens.get(), 6, "No API tokens yet.", move |t| {
                    let which = (t.id.clone(), t.name.clone());
                    let active = t.revoked_at.is_none();
                    let now = String::from(js_sys::Date::new_0().to_iso_string());
                    let expired = t.expires_at.as_ref().is_some_and(|e| *e < now);
                    view! {
                        <tr>
                            <td><strong>{t.name.clone()}</strong><div class="muted small"><code>{t.token_prefix.clone()}"…"</code></div></td>
                            <td class="desc"><div class="tags">{t.permissions.iter().map(|p| view! { <span class="tag">{p.clone()}</span> }).collect_view()}</div></td>
                            <td>{if !active { badge("badge bad", "Revoked") } else if expired { badge("badge", "Expired") } else { badge("badge ok", "Active") }}</td>
                            <td>{t.expires_at.as_deref().map(|e| crate::pages::short_time(e)).unwrap_or_else(|| "Never".into())}</td>
                            <td>{ago(t.last_used_at.as_deref())}</td>
                            <td class="right">{active.then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| { doomed.set(which.clone()); revoking.set(true); }>"Revoke"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=revoking title="Revoke this token?" confirm="Revoke token" danger=true
            on_confirm=move |()| revoke(doomed.get_untracked().0)>
            <p>"Anything using "{move || doomed.get().1}" stops working at once. This cannot be undone."</p>
        </ConfirmDialog>
    }
}
