//! Single sign-on on the login and account pages.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{DetailPanel, badge, use_toasts};
use crate::types::{SsoLink, SsoStatus};

/// The value of one parameter of the page address, once: it is removed, so
/// that a reload does not show an old message again.
fn take_param(name: &str) -> Option<String> {
    let window = web_sys::window()?;
    let search = window.location().search().ok()?;
    let value = search
        .trim_start_matches('?')
        .split('&')
        .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))?
        .to_owned();
    let path = window.location().pathname().ok()?;
    let _ = window.history().ok()?.replace_state_with_url(
        &wasm_bindgen::JsValue::NULL,
        "",
        Some(&path),
    );
    Some(value)
}

/// Why the last single sign-on failed. Known codes only: anyone can write
/// something else into a link.
pub fn take_login_error() -> Option<String> {
    let text = match take_param("login_error")?.as_str() {
        "sso_denied" => "Signing in was cancelled at the identity provider.",
        "sso_expired" => "That took too long or started in another browser. Try again.",
        "sso_no_access" => {
            "Your account at the identity provider has no access here. Ask an administrator."
        }
        "sso_name_taken" => {
            "An account with your name exists already. Sign in with its password and connect single sign-on under My account."
        }
        "sso_disabled" => "Your account is disabled. Ask an administrator.",
        "sso_in_use" => "This identity is connected with another account already.",
        "sso_failed" => {
            "Single sign-on failed. Try again; the server log tells an administrator the reason."
        }
        _ => return None,
    };
    Some(text.to_owned())
}

#[component]
pub fn SsoCard() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    if take_param("sso").as_deref() == Some("linked") {
        toasts.ok("Single sign-on is connected.");
    }
    if let Some(e) = take_login_error() {
        toasts.error(e);
    }
    let reload = RwSignal::new(0u32);
    let status = LocalResource::new(move || {
        reload.track();
        async { api::get::<SsoStatus>("/auth/oidc").await }
    });
    let open = RwSignal::new(false);
    let linked =
        Signal::derive(move || status.get().and_then(Result::ok).is_some_and(|s| s.linked));
    let title = Signal::derive(move || {
        if linked.get() {
            "Disconnect single sign-on"
        } else {
            "Connect single sign-on"
        }
        .to_owned()
    });
    let password = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let body = json!({ "password": password.get_untracked() });
        let disconnect = linked.get_untracked();
        spawn_local(async move {
            let res = if disconnect {
                api::post::<(), _>("/auth/oidc/unlink", &body)
                    .await
                    .map(|()| None)
            } else {
                api::post::<SsoLink, _>("/auth/oidc/link", &body)
                    .await
                    .map(|l| Some(l.url))
            };
            password.set(String::new());
            match res {
                Ok(Some(url)) => {
                    if let Some(w) = web_sys::window() {
                        let _ = w.location().set_href(&url);
                    }
                }
                Ok(None) => {
                    open.set(false);
                    toasts.ok("Single sign-on is disconnected.");
                    reload.update(|n| *n += 1);
                }
                Err(e) if e.code == "invalid_credentials" => {
                    err.set(Some("The password is wrong.".into()));
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let has_password = move || {
        session
            .0
            .with(|m| m.as_ref().is_some_and(|m| m.user.has_password))
    };
    view! {
        {move || status.get().and_then(Result::ok).and_then(|s| s.name.map(|n| (n, s.linked))).map(|(name, on)| view! {
            <section class="card">
                <div class="card-head"><h2>{name}</h2></div>
                <p>{if on { badge("badge ok", "Connected") } else { badge("badge", "Not connected") }}
                    {if on { " You can sign in with your identity provider." }
                     else { " Connect your account to sign in with your identity provider." }}</p>
                {if has_password() { view! {
                    <div><button type="button" class=if on { "ghost" } else { "button" } on:click=move |_| { err.set(None); open.set(true); }>
                        {if on { "Disconnect" } else { "Connect" }}</button></div>
                }.into_any() } else { view! {
                    <p class="muted">"This account has no password here. Your password and second factor are managed by the identity provider."</p>
                }.into_any() }}
            </section>
        })}
        <DetailPanel open=open title=title>
            <p class="muted">{move || if linked.get() {
                "Afterwards you sign in with your password."
            } else {
                "You are sent to the identity provider and come back to this page."
            }}</p>
            <ErrorBanner err=err/>
            <form class="form-grid" on:submit=submit>
                <label>"Your current password"<input type="password" autocomplete="current-password" required
                    prop:value=password on:input=move |e| password.set(event_target_value(&e))/></label>
                <div><button type="submit">{move || if linked.get() { "Disconnect" } else { "Continue" }}</button></div>
            </form>
        </DetailPanel>
    }
}
