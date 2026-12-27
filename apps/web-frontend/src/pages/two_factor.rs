//! Setting up and managing two-factor login of the own account.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{BrandMark, DetailPanel, badge, use_toasts};
use crate::types::{Me, RecoveryCodes, TwoFactorSetup, TwoFactorStatus};

fn show_codes(codes: Vec<String>, done: Callback<()>) -> impl IntoView {
    view! {
        <div class="notice" role="status">
            <strong>"Save these recovery codes now. They will not be shown again."</strong>
            <p>"Each code signs you in once when you cannot use the app. Keep them away from this computer, for example in a password manager or on paper."</p>
        </div>
        <pre class="secret">{codes.join("\n")}</pre>
        <div><button type="button" on:click=move |_| done.run(())>"I saved the codes"</button></div>
    }
}

/// Password, then QR code and first app code, then the recovery codes.
#[component]
fn SetupSteps(#[prop(into)] on_done: Callback<()>) -> impl IntoView {
    let password = RwSignal::new(String::new());
    let code = RwSignal::new(String::new());
    let setup = RwSignal::new(None::<TwoFactorSetup>);
    let codes = RwSignal::new(None::<Vec<String>>);
    let err = RwSignal::new(None::<String>);
    let start = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let body = json!({ "password": password.get_untracked() });
        spawn_local(async move {
            match api::post::<TwoFactorSetup, _>("/auth/two-factor/setup", &body).await {
                Ok(s) => {
                    password.set(String::new());
                    setup.set(Some(s));
                }
                Err(e) if e.code == "invalid_credentials" => {
                    err.set(Some("The password is wrong.".into()));
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let enable = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let body = json!({ "code": code.get_untracked() });
        spawn_local(async move {
            match api::post::<RecoveryCodes, _>("/auth/two-factor/enable", &body).await {
                Ok(c) => codes.set(Some(c.recovery_codes)),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        {move || match (codes.get(), setup.get()) {
            (Some(c), _) => show_codes(c, on_done).into_any(),
            (None, Some(s)) => {
                let grouped = s.secret.as_bytes().chunks(4)
                    .map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ");
                // Four modules of white around the code, as scanners need.
                let view_box = format!("-4 -4 {0} {0}", s.qr_size + 8);
                view! {
                    <p>"Scan this code with an authenticator app, such as Google Authenticator, Microsoft Authenticator or Aegis."</p>
                    <svg class="qr" viewBox=view_box role="img" aria-label="QR code for the authenticator app" shape-rendering="crispEdges">
                        <path d=s.qr_path.clone()/>
                    </svg>
                    <p class="muted small">"Cannot scan it? Enter this key by hand: "<code>{grouped}</code></p>
                    <form class="form-grid" on:submit=enable>
                        <label>"6-digit code from the app"<input inputmode="numeric" autocomplete="one-time-code" required maxlength="8"
                            prop:value=code on:input=move |e| code.set(event_target_value(&e))/></label>
                        <div><button type="submit">"Turn on"</button></div>
                    </form>
                }.into_any()
            }
            (None, None) => view! {
                <form class="form-grid" on:submit=start>
                    <label>"Your current password"<input type="password" autocomplete="current-password" required
                        prop:value=password on:input=move |e| password.set(event_target_value(&e))/></label>
                    <div><button type="submit">"Continue"</button></div>
                </form>
            }.into_any(),
        }}
    }
}

/// Shown instead of the app while the server requires two-factor login and
/// the account has none.
#[component]
pub fn RequiredSetup() -> impl IntoView {
    let session = use_session();
    let refresh = move |()| {
        spawn_local(async move {
            if let Ok(me) = api::get::<Me>("/auth/me").await {
                session.set(Some(me));
            }
        });
    };
    let sign_out = move |_| {
        spawn_local(async move {
            let _ = api::send::<(), ()>("POST", "/auth/logout", None).await;
            session.set(None);
        });
    };
    view! {
        <div class="login-wrap">
            <div class="card login">
                <div class="brand"><BrandMark/><span>"INVOKER "<span class="thin">"UNIFIED"</span></span></div>
                <h1>"Set up two-factor login"</h1>
                <p class="muted">"Your administrator requires a second step at sign-in."</p>
                <SetupSteps on_done=refresh/>
                <button type="button" class="ghost" on:click=sign_out>"Sign out"</button>
            </div>
        </div>
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Panel {
    Setup,
    NewCodes,
    Disable,
}

#[component]
pub fn TwoFactorCard() -> impl IntoView {
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let status = LocalResource::new(move || {
        reload.track();
        async { api::get::<TwoFactorStatus>("/auth/two-factor").await }
    });
    let open = RwSignal::new(false);
    let panel = RwSignal::new(Panel::Setup);
    let show = move |p: Panel| {
        panel.set(p);
        open.set(true);
    };
    let title = Signal::derive(move || {
        match panel.get() {
            Panel::Setup => "Set up two-factor login",
            Panel::NewCodes => "New recovery codes",
            Panel::Disable => "Turn off two-factor login",
        }
        .to_owned()
    });
    let done = move |()| {
        open.set(false);
        reload.update(|n| *n += 1);
    };
    // Also when the panel is closed without pressing the button.
    Effect::new(move |was: Option<bool>| {
        let now = open.get();
        if was == Some(true) && !now {
            reload.update(|n| *n += 1);
        }
        now
    });
    view! {
        <section class="card">
            <div class="card-head"><h2>"Two-factor login"</h2></div>
            {move || match status.get() {
                None => view! { <p class="muted">"Loading…"</p> }.into_any(),
                Some(Err(e)) => view! { <p class="error">{e.message}</p> }.into_any(),
                Some(Ok(s)) if s.enabled => view! {
                    <p>{badge("badge ok", "On")}" Signing in needs your password and a code from your authenticator app."</p>
                    <p class=if s.recovery_codes_left < 3 { "" } else { "muted" }>{s.recovery_codes_left}" recovery codes left."</p>
                    <div class="toolbar">
                        <button type="button" class="button" on:click=move |_| show(Panel::NewCodes)>"New recovery codes"</button>
                        {(!s.required).then(|| view! {
                            <button type="button" class="ghost" on:click=move |_| show(Panel::Disable)>"Turn off"</button>
                        })}
                    </div>
                }.into_any(),
                Some(Ok(s)) if s.available => view! {
                    <p>{badge("badge", "Off")}" A stolen password is enough to sign in as you. Add a code from an app on your phone as a second step."</p>
                    <div><button type="button" on:click=move |_| show(Panel::Setup)>"Set up"</button></div>
                }.into_any(),
                Some(Ok(_)) => view! {
                    <p>{badge("badge", "Off")}" Not available: the server has no secrets master key. An administrator can configure one."</p>
                }.into_any(),
            }}
        </section>
        <DetailPanel open=open title=title>
            {move || match panel.get() {
                Panel::Setup => view! { <SetupSteps on_done=done/> }.into_any(),
                Panel::NewCodes => view! { <ConfirmBoth disable=false on_done=done/> }.into_any(),
                Panel::Disable => view! {
                    <ConfirmBoth disable=true on_done=move |()| { toasts.ok("Two-factor login is off."); done(()); }/>
                }.into_any(),
            }}
        </DetailPanel>
    }
}

/// Password and code, then new recovery codes or two-factor login off.
#[component]
fn ConfirmBoth(disable: bool, #[prop(into)] on_done: Callback<()>) -> impl IntoView {
    let password = RwSignal::new(String::new());
    let code = RwSignal::new(String::new());
    let codes = RwSignal::new(None::<Vec<String>>);
    let err = RwSignal::new(None::<String>);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let body = json!({ "password": password.get_untracked(), "code": code.get_untracked() });
        spawn_local(async move {
            let res = if disable {
                api::post::<(), _>("/auth/two-factor/disable", &body)
                    .await
                    .map(|()| None)
            } else {
                api::post::<RecoveryCodes, _>("/auth/two-factor/recovery-codes", &body)
                    .await
                    .map(|c| Some(c.recovery_codes))
            };
            code.set(String::new());
            match res {
                Ok(None) => on_done.run(()),
                Ok(new) => codes.set(new),
                Err(e) if e.code == "invalid_credentials" => {
                    err.set(Some("The password is wrong.".into()));
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        {move || match codes.get() {
            Some(c) => show_codes(c, on_done).into_any(),
            None => view! {
                <p class="muted">{if disable {
                    "Afterwards your password alone is enough to sign in."
                } else {
                    "Your old recovery codes stop working."
                }}</p>
                <form class="form-grid" on:submit=submit>
                    <label>"Your current password"<input type="password" autocomplete="current-password" required
                        prop:value=password on:input=move |e| password.set(event_target_value(&e))/></label>
                    <label>"Code from the app, or a recovery code"<input autocomplete="one-time-code" required maxlength="32"
                        prop:value=code on:input=move |e| code.set(event_target_value(&e))/></label>
                    <div><button type="submit" class=if disable { "danger" } else { "" }>{if disable { "Turn off" } else { "Create new codes" }}</button></div>
                </form>
            }.into_any(),
        }}
    }
}
