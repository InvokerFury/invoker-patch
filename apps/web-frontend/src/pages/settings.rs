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
use crate::pages::time_settings::TimeCard;
use crate::theme;
use crate::types::{Branding, ProxySetting, ProxyTest, SlaPolicy, SourcesResponse};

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
        "Wazuh and other systems",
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
                <Segmented label="Theme" value=choice options=&[("dark", "Dark"), ("light", "Light"), ("blue", "Blue")]/>
            </section>
            {session.can_shared("settings.write").then(|| view! { <TimeCard/><ProxyCard/><BrandingCard/> })}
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
pub(crate) fn read_base64(file: &web_sys::File, out: impl FnOnce(String) + 'static) {
    let Ok(reader) = web_sys::FileReader::new() else {
        return;
    };
    let source = reader.clone();
    let done = Closure::once_into_js(move || {
        let url = source.result().ok().and_then(|r| r.as_string());
        if let Some((_, b64)) = url.as_deref().and_then(|u| u.split_once("base64,")) {
            out(b64.to_owned());
        }
    });
    reader.set_onload(Some(done.unchecked_ref()));
    let _ = reader.read_as_data_url(file);
}

/// Internal networks, offered for a new setting.
const PRIVATE: &str = "localhost, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16";

#[component]
fn ProxyCard() -> impl IntoView {
    let reload = RwSignal::new(0u32);
    let stored = LocalResource::new(move || {
        reload.track();
        async { api::get::<ProxySetting>("/proxy").await }
    });
    view! {
        <section class="card">
            <div class="card-head"><h2>"Outbound proxy"</h2></div>
            <p class="muted">"For everything the server and the worker fetch or send over HTTP: CVE feeds, chat and webhook notifications, integrations and single sign-on. Email (SMTP) does not use it, and agents have a setting of their own."</p>
            {move || match stored.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(current)) => view! { <ProxyForm current reload/> }.into_any(),
            }}
        </section>
    }
}

#[component]
fn ProxyForm(current: ProxySetting, reload: RwSignal<u32>) -> impl IntoView {
    let toasts = use_toasts();
    let is_set = current.url.is_some();
    let url = RwSignal::new(current.url.clone().unwrap_or_default());
    let username = RwSignal::new(current.username.clone().unwrap_or_default());
    let password = RwSignal::new(String::new());
    let direct = RwSignal::new(if is_set {
        current.direct.join(", ")
    } else {
        PRIVATE.to_owned()
    });
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let tested = RwSignal::new(None::<ProxyTest>);
    let test = move || {
        busy.set(true);
        tested.set(None);
        spawn_local(async move {
            match api::send::<ProxyTest, ()>("POST", "/proxy/test", None).await {
                Ok(t) => tested.set(Some(t)),
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    let send = move |address: Option<String>| {
        busy.set(true);
        err.set(None);
        let text = |s: RwSignal<String>| Some(s.get_untracked()).filter(|s| !s.trim().is_empty());
        let list = |s: String| -> Vec<String> {
            s.split([',', ' ', '\n'])
                .map(str::trim)
                .filter(|w| !w.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let removed = address.is_none();
        let body = serde_json::json!({
            "url": address,
            "username": text(username),
            "password": Some(password.get_untracked()).filter(|p| !p.is_empty()),
            "direct": list(direct.get_untracked()),
        });
        spawn_local(async move {
            match api::send::<ProxySetting, _>("PUT", "/proxy", Some(&body)).await {
                Ok(_) => {
                    toasts.ok(if removed {
                        "Proxy removed."
                    } else {
                        "Proxy saved. The worker uses it within 15 seconds."
                    });
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        send(Some(url.get_untracked()).filter(|u| !u.trim().is_empty()));
    };
    let state = match (&current.url, &current.environment) {
        (Some(_), _) => None,
        (None, Some(e)) => Some(format!(
            "Now in use: {e}, from HTTPS_PROXY or HTTP_PROXY on the server. A proxy saved here replaces it."
        )),
        (None, None) => Some("Not set: connections are direct.".to_owned()),
    };
    view! {
        <form on:submit=save autocomplete="off">
            <ErrorBanner err=err/>
            {state.map(|s| view! { <p>{s}</p> })}
            <label>"Address"
                <input maxlength="300" placeholder="http://proxy.example.com:3128" prop:value=url on:input=move |e| url.set(event_target_value(&e))/>
            </label>
            <label>"User (optional)"
                <input maxlength="200" autocomplete="off" prop:value=username on:input=move |e| username.set(event_target_value(&e))/>
            </label>
            <label>"Password (optional)"
                <input type="password" maxlength="200" autocomplete="new-password"
                    placeholder=if current.has_password { "Stored; leave empty to keep it" } else { "" }
                    prop:value=password on:input=move |e| password.set(event_target_value(&e))/>
            </label>
            <label>"Reached without the proxy"
                <textarea rows="2" prop:value=direct on:input=move |e| direct.set(event_target_value(&e))></textarea>
            </label>
            <p class="muted small">"Names include everything below them. Add your internal servers by name, for example zabbix.example.com: names are not looked up to see whether their address is private."</p>
            {move || tested.get().map(|t| {
                let way = t.via.map_or_else(|| "directly".to_owned(), |v| format!("through {v}"));
                view! {
                    <p role="status">{if t.ok { view! { <span class="badge ok">"Works"</span> } } else { view! { <span class="badge bad">"Failed"</span> } }}
                        {format!(" {} {way}: {}", t.target, t.detail)}</p>
                }
            })}
            <div class="page-actions">
                <button type="submit" disabled=busy>"Save"</button>
                <button type="button" class="ghost" disabled=busy on:click=move |_| test()>"Test the saved setting"</button>
                {is_set.then(|| view! { <button type="button" class="ghost" disabled=busy on:click=move |_| send(None)>"Remove proxy"</button> })}
            </div>
        </form>
    }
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
                read_base64(&f, move |b| logo.set(Some(b)));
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
