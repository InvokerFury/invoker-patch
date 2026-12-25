//! Settings: appearance in this browser, platform status, and links to the
//! areas that hold configuration. Server settings live in the
//! configuration file, so they are shown here but not edited.

use leptos::prelude::*;
use leptos::task::spawn_local;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;

use crate::api;
use crate::app::{ErrorBanner, use_brand, use_session};
use crate::components::{
    Icon, PageHeader, Segmented, ago, badge, error_box, humanize, loading_block, use_toasts,
};
use crate::theme;
use crate::types::{Branding, SlaPolicy, SourcesResponse};

const AREAS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/notifications/channels",
        "mail",
        "Notification channels",
        "Telegram and email delivery",
        "notifications.read",
    ),
    (
        "/notifications/rules",
        "bell",
        "Alert rules",
        "Who is told about what, and when",
        "notifications.read",
    ),
    (
        "/maintenance-windows",
        "calendar",
        "Maintenance windows",
        "When patch jobs may run",
        "patches.read",
    ),
    (
        "/host-groups",
        "layers",
        "Host groups",
        "Groups for filters, reports and routing",
        "hosts.read",
    ),
    (
        "/integrations",
        "plug",
        "Integrations",
        "Wazuh, Zabbix and other systems",
        "settings.read",
    ),
    (
        "/agent-updates",
        "download",
        "Agent updates",
        "Signed agent releases and rollout",
        "agents.update",
    ),
    (
        "/users",
        "users",
        "Users",
        "Accounts and their roles",
        "users.read",
    ),
    (
        "/roles",
        "key",
        "Roles",
        "What each role may do",
        "roles.read",
    ),
];

#[component]
pub fn SettingsPage() -> impl IntoView {
    let session = use_session();
    let mode = use_context::<RwSignal<String>>();
    let choice = RwSignal::new(theme::current());
    // Follow the switch in the top bar, and drive it from here.
    Effect::new(move || {
        if let Some(m) = mode {
            let now = m.get();
            if choice.get_untracked() != now {
                choice.set(now);
            }
        }
    });
    Effect::new(move || {
        let c = choice.get();
        if theme::current() != c {
            theme::apply(&c);
            if let Some(m) = mode {
                m.set(c);
            }
        }
    });
    let health = LocalResource::new(|| async { api::health().await });
    let policy = LocalResource::new(move || {
        let allowed = session.can("reports.read");
        async move {
            if allowed {
                Some(api::get::<SlaPolicy>("/compliance/policy").await)
            } else {
                None
            }
        }
    });
    let sources = LocalResource::new(move || {
        let allowed = session.can("cves.read");
        async move {
            if allowed {
                Some(api::get::<SourcesResponse>("/intel/sources").await)
            } else {
                None
            }
        }
    });
    view! {
        <PageHeader title="Settings" subtitle="Appearance, platform status and where each part is configured."/>
        <div class="grid">
            <section class="card">
                <div class="card-head"><h2>"Appearance"</h2></div>
                <p class="muted">"Saved in this browser."</p>
                <Segmented label="Theme" value=choice options=&[("dark", "Dark"), ("light", "Light")]/>
            </section>
            {session.can("settings.write").then(|| view! { <BrandingCard/> })}
            <section class="card">
                <div class="card-head"><h2>"Platform"</h2></div>
                {move || match health.get() {
                    None => loading_block(),
                    Some(r) => {
                        let (state, version) = match r {
                            Ok(h) => (badge("badge ok", humanize(&h.status)), h.version),
                            Err(e) => (badge("badge bad", e.message), "Not available".into()),
                        };
                        view! {
                            <dl>
                                <dt>"API"</dt><dd>{state}</dd>
                                <dt>"Version"</dt><dd>{version}</dd>
                                {move || sources.get().flatten().and_then(Result::ok).map(|s| {
                                    let newest = s.sources.iter().filter_map(|x| x.last_success_at.clone()).max();
                                    view! {
                                        <dt>"CVE data"</dt>
                                        <dd>{if s.current { badge("badge ok", "Current") } else { badge("badge warn", "Not current") }}</dd>
                                        <dt>"Last CVE sync"</dt><dd>{ago(newest.as_deref())}</dd>
                                    }
                                })}
                            </dl>
                        }.into_any()
                    }
                }}
            </section>
            {move || policy.get().flatten().map(|p| view! {
                <section class="card">
                    <div class="card-head"><h2>"Remediation targets"</h2></div>
                    {match p {
                        Err(e) => error_box(&e),
                        Ok(p) => view! {
                            <dl>
                                <dt>"Critical risk"</dt><dd>{days(p.critical_days)}</dd>
                                <dt>"High risk"</dt><dd>{days(p.high_days)}</dd>
                                <dt>"Medium risk"</dt><dd>{days(p.medium_days)}</dd>
                                <dt>"Low risk"</dt><dd>{days(p.low_days)}</dd>
                            </dl>
                            <p class="muted small" style:margin=".75rem 0 0">"Set under "<code>"[risk.sla]"</code>" in the server configuration."</p>
                        }.into_any(),
                    }}
                </section>
            })}
        </div>
        <h2 class="section-title">"Configuration"</h2>
        <div class="tiles" style:grid-template-columns="repeat(auto-fill, minmax(270px, 1fr))">
            {move || AREAS.iter().filter(|a| session.can(a.4)).map(|(href, icon, title, text, _)| view! {
                <a class="tile tone-accent" href=*href>
                    <span class="ic"><Icon name=*icon/></span>
                    <span class="body"><strong>{*title}</strong><span class="hint">{*text}</span></span>
                    <Icon name="chevron-right" class="icon sm"/>
                </a>
            }).collect_view()}
        </div>
    }
}

/// Reads a picked file as base64 into `out`.
fn read_base64(file: &web_sys::File, out: RwSignal<Option<String>>) {
    let Ok(reader) = web_sys::FileReader::new() else {
        return;
    };
    let source = reader.clone();
    let done = Closure::once_into_js(move || {
        let url = source.result().ok().and_then(|r| r.as_string());
        if let Some((_, b64)) = url.as_deref().and_then(|u| u.split_once("base64,")) {
            out.set(Some(b64.to_owned()));
        }
    });
    reader.set_onload(Some(done.unchecked_ref()));
    let _ = reader.read_as_data_url(file);
}

/// Name and logo of the organization. The form appears once the stored
/// values are there: saving it replaces both.
#[component]
fn BrandingCard() -> impl IntoView {
    let stored = LocalResource::new(|| async { api::get::<Branding>("/branding").await });
    view! {
        <section class="card">
            <div class="card-head"><h2>"Branding"</h2></div>
            <p class="muted">"Shown in the menu, on the login page and on PDF reports. Everyone who can open the login page sees it."</p>
            {move || match stored.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(current)) => view! { <BrandingForm current/> }.into_any(),
            }}
        </section>
    }
}

#[component]
fn BrandingForm(current: Branding) -> impl IntoView {
    let brand = use_brand();
    let toasts = use_toasts();
    let name = RwSignal::new(current.organization.unwrap_or_default());
    let logo = RwSignal::new(current.logo);
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let pick = move |ev: leptos::ev::Event| {
        err.set(None);
        let input = event_target::<web_sys::HtmlInputElement>(&ev);
        let file = input.files().and_then(|f| f.get(0));
        // The same file can be picked again.
        if let Some(f) = file {
            if f.type_() != "image/png" || f.size() > 256.0 * 1024.0 {
                err.set(Some("Choose a PNG file of at most 256 KB.".into()));
            } else {
                read_base64(&f, logo);
            }
        }
        input.set_value("");
    };
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        busy.set(true);
        err.set(None);
        let body = Branding {
            organization: Some(name.get_untracked()).filter(|n| !n.trim().is_empty()),
            logo: logo.get_untracked(),
        };
        spawn_local(async move {
            match api::send::<Branding, _>("PUT", "/branding", Some(&body)).await {
                Ok(b) => {
                    logo.set(b.logo.clone());
                    brand.0.set(b);
                    toasts.ok("Branding saved.");
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    view! {
            <form on:submit=save>
                <ErrorBanner err=err/>
                <label>"Organization"
                    <input maxlength="60" placeholder="None" prop:value=name on:input=move |e| name.set(event_target_value(&e))/>
                </label>
                <label>"Logo (PNG, at most 256 KB and 1024 by 1024 pixels)"
                    <input type="file" accept="image/png" on:change=pick/>
                </label>
                {move || logo.get().map(|l| view! {
                    <div class="logo-preview">
                        <img alt="Logo preview" src=format!("data:image/png;base64,{l}")/>
                        <button type="button" class="ghost small" on:click=move |_| logo.set(None)>"Remove logo"</button>
                    </div>
                })}
                <p><button type="submit" disabled=busy>"Save"</button></p>
            </form>
    }
}

pub fn days(n: u32) -> String {
    if n == 1 {
        "Within 24 hours".into()
    } else {
        format!("Within {n} days")
    }
}
