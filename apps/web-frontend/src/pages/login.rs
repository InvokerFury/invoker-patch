use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{BrandMark, BrandOrg};
use crate::pages::sso::take_login_error;
use crate::types::{LoginMethods, LoginRequest, Me};

#[component]
pub fn LoginPage() -> impl IntoView {
    let session = use_session();
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let code = RwSignal::new(String::new());
    let ask_code = RwSignal::new(false);
    let err = RwSignal::new(take_login_error());
    let methods = LocalResource::new(|| api::get::<LoginMethods>("/auth/methods"));
    let busy = RwSignal::new(false);

    let code_input = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(input) = code_input.get() {
            let _ = input.focus();
        }
    });

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            let u = username.get_untracked();
            let p = password.get_untracked();
            let c = code.get_untracked();
            let res = api::post::<Me, _>(
                "/auth/login",
                &LoginRequest {
                    username: &u,
                    password: &p,
                    code: (!c.trim().is_empty()).then_some(c.trim()),
                },
            )
            .await;
            busy.set(false);
            code.set(String::new());
            // The password is kept while its second step is asked for.
            let second_step = matches!(&res, Err(e) if e.code.starts_with("two_factor_"));
            ask_code.set(second_step);
            if !second_step {
                password.set(String::new());
            }
            match res {
                Ok(me) => session.set(Some(me)),
                Err(e) if e.code == "two_factor_required" => {}
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <div class="login-wrap">
            <form class="card login" on:submit=submit>
                <h1 class="brand"><BrandMark/><span class="word">"INVOKER "<span class="thin">"PATCH"</span><BrandOrg/></span></h1>
                <p class="muted">"Linux patch and vulnerability management"</p>
                <ErrorBanner err=err/>
                <label for="username">"Username"</label>
                <input id="username" autocomplete="username" required
                    prop:value=username on:input=move |e| username.set(event_target_value(&e))/>
                <label for="password">"Password"</label>
                <input id="password" type="password" autocomplete="current-password" required
                    prop:value=password on:input=move |e| password.set(event_target_value(&e))/>
                <Show when=move || ask_code.get()>
                    <label for="code">"Code from your authenticator app"</label>
                    <input id="code" autocomplete="one-time-code" required autofocus maxlength="32" node_ref=code_input
                        prop:value=code on:input=move |e| code.set(event_target_value(&e))/>
                    <p class="muted small">"No access to the app? Enter one of your recovery codes."</p>
                </Show>
                <button type="submit" disabled=busy>{move || if busy.get() { "Signing in…" } else { "Sign in" }}</button>
                {move || methods.get().and_then(Result::ok).and_then(|m| m.sso_name).map(|name| view! {
                    <p class="or"><span>"or"</span></p>
                    <a class="button sso" href="/api/v1/auth/oidc/login" rel="external">{name}</a>
                })}
            </form>
        </div>
    }
}
