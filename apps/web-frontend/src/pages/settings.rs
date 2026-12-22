//! Settings: appearance in this browser, platform status, and links to the
//! areas that hold configuration. Server settings live in the
//! configuration file, so they are shown here but not edited.

use leptos::prelude::*;

use crate::api;
use crate::app::use_session;
use crate::components::{
    Icon, PageHeader, Segmented, ago, badge, error_box, humanize, loading_block,
};
use crate::theme;
use crate::types::{SlaPolicy, SourcesResponse};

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

pub fn days(n: u32) -> String {
    if n == 1 {
        "Within 24 hours".into()
    } else {
        format!("Within {n} days")
    }
}
