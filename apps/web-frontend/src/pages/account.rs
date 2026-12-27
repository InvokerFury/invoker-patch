use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    BrandMark, ConfirmDialog, DataTable, Icon, PageHeader, ago, badge, humanize, table_rows,
    use_toasts,
};
use crate::pages::{sso, two_factor};
use crate::types::{ActiveSession, ApiToken, CreatedToken, Me};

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
                <div class="brand"><BrandMark/><span>"INVOKER "<span class="thin">"UNIFIED"</span></span></div>
                <h1>"Set a new password"</h1>
                <p class="muted">"Your administrator issued a temporary password. Choose a new one to continue."</p>
                <PasswordForm on_done=refresh/>
            </div>
        </div>
    }
}

/// `Firefox on Windows` from a user agent; the full text stays in the title.
fn browser_name(ua: &str) -> String {
    let first = |names: &[(&str, &'static str)]| {
        names
            .iter()
            .find(|(needle, _)| ua.contains(needle))
            .map(|(_, name)| *name)
    };
    // Chrome claims to be Safari, and Edge and Opera claim to be Chrome.
    let browser = first(&[
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
        ("curl/", "curl"),
    ]);
    let system = first(&[
        ("Windows", "Windows"),
        ("Android", "Android"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ]);
    match (browser, system) {
        (Some(b), Some(s)) => format!("{b} on {s}"),
        (Some(n), None) | (None, Some(n)) => n.to_owned(),
        (None, None) => "Unknown browser".to_owned(),
    }
}

#[component]
fn Sessions() -> impl IntoView {
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let ending_all = RwSignal::new(false);
    let sessions = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<ActiveSession>>("/auth/sessions").await }
    });
    let others = move || {
        sessions
            .get()
            .and_then(Result::ok)
            .is_some_and(|s| s.len() > 1)
    };
    let finish = move |res: Result<(), api::ApiError>, done: &'static str| match res {
        Ok(()) => {
            toasts.ok(done);
            reload.update(|n| *n += 1);
        }
        Err(e) => toasts.error(e.message),
    };
    let end = move |id: String| {
        spawn_local(async move {
            finish(
                api::delete(&format!("/auth/sessions/{id}")).await,
                "Session ended.",
            );
        });
    };
    let end_others = move || {
        spawn_local(async move {
            let res =
                api::send::<serde_json::Value, ()>("POST", "/auth/sessions/revoke-others", None)
                    .await;
            finish(res.map(|_| ()), "Your other sessions were signed out.");
        });
    };
    view! {
        <div class="toolbar section-title"><h2>"Active sessions"</h2><span class="grow"></span>
            <Show when=others><button type="button" class="button" on:click=move |_| ending_all.set(true)>"Sign out other sessions"</button></Show>
        </div>
        <DataTable label="Active sessions">
            <thead><tr><th scope="col">"Browser"</th><th scope="col">"IP address"</th><th scope="col">"Signed in"</th>
                <th scope="col">"Last used"</th><th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(sessions.get(), 5, "No active sessions.", move |s| {
                    let id = s.id.clone();
                    let ua = s.user_agent.clone().unwrap_or_default();
                    view! {
                        <tr>
                            <td title=ua.clone()><strong>{browser_name(&ua)}</strong>{s.current.then(|| view! { " "{badge("badge ok", "This session")} })}</td>
                            <td>{s.client_ip.clone().unwrap_or_else(|| "—".into())}</td>
                            <td>{ago(Some(&s.created_at))}</td>
                            <td>{ago(Some(&s.last_seen_at))}</td>
                            <td class="right">{(!s.current).then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| end(id.clone())>"End"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=ending_all title="Sign out other sessions?" confirm="Sign out others" danger=true
            on_confirm=move |()| end_others()>
            <p>"Every other browser signed in to your account must sign in again. This session and your API tokens keep working."</p>
        </ConfirmDialog>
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

    // Both belong to the identity provider for accounts without a password.
    let has_password = session
        .0
        .with_untracked(|m| m.as_ref().is_some_and(|m| m.user.has_password));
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
            {has_password.then(|| view! {
                <section class="card">
                    <div class="card-head"><h2>"Password"</h2></div>
                    <PasswordForm on_done=move |_| toasts.ok("Password changed. Your other sessions were signed out.")/>
                </section>
            })}
        </div>
        {has_password.then(|| view! { <two_factor::TwoFactorCard/> })}
        <sso::SsoCard/>
        <Sessions/>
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
                            <td>{t.expires_at.as_deref().map(crate::pages::short_time).unwrap_or_else(|| "Never".into())}</td>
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
