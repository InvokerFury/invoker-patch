use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::BrandMark;
use crate::types::{LoginRequest, Me};

#[component]
pub fn LoginPage() -> impl IntoView {
    let session = use_session();
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            let u = username.get_untracked();
            let p = password.get_untracked();
            let res = api::post::<Me, _>(
                "/auth/login",
                &LoginRequest {
                    username: &u,
                    password: &p,
                },
            )
            .await;
            password.set(String::new());
            busy.set(false);
            match res {
                Ok(me) => session.set(Some(me)),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <div class="login-wrap">
            <form class="card login" on:submit=submit>
                <h1 class="brand"><BrandMark/><span>"INVOKER "<span class="thin">"PATCH"</span></span></h1>
                <p class="muted">"Linux patch and vulnerability management"</p>
                <ErrorBanner err=err/>
                <label for="username">"Username"</label>
                <input id="username" autocomplete="username" required
                    prop:value=username on:input=move |e| username.set(event_target_value(&e))/>
                <label for="password">"Password"</label>
                <input id="password" type="password" autocomplete="current-password" required
                    prop:value=password on:input=move |e| password.set(event_target_value(&e))/>
                <button type="submit" disabled=busy>{move || if busy.get() { "Signing in…" } else { "Sign in" }}</button>
            </form>
        </div>
    }
}
