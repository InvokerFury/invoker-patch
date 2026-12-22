use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::{A, Route, Router, Routes};
use leptos_router::path;

use crate::api;
use crate::pages::{
    account, agent_updates, audit, compliance, enrollment, hosts, integrations, intel, login,
    notifications, overview, patching, roles, users, vulns,
};
use crate::theme;
use crate::types::Me;

/// Session state shared through context.
#[derive(Clone, Copy)]
pub struct Session(pub RwSignal<Option<Me>>);

impl Session {
    pub fn can(&self, permission: &str) -> bool {
        self.0
            .with(|m| m.as_ref().is_some_and(|m| m.can(permission)))
    }

    pub fn set(&self, me: Option<Me>) {
        api::set_csrf(me.as_ref().and_then(|m| m.csrf_token.clone()));
        self.0.set(me);
    }
}

pub fn use_session() -> Session {
    expect_context::<Session>()
}

#[component]
pub fn App() -> impl IntoView {
    theme::apply(&theme::current());
    let session = Session(RwSignal::new(None));
    provide_context(session);
    let loaded = RwSignal::new(false);
    spawn_local(async move {
        if let Ok(me) = api::get::<Me>("/auth/me").await {
            session.set(Some(me));
        }
        loaded.set(true);
    });

    move || {
        if !loaded.get() {
            return view! { <p class="center muted">"Loading…"</p> }.into_any();
        }
        match session.0.get() {
            None => view! { <login::LoginPage/> }.into_any(),
            Some(me) if me.user.must_change_password => {
                view! { <account::ForcedPasswordChange/> }.into_any()
            }
            Some(_) => view! { <Shell/> }.into_any(),
        }
    }
}

#[component]
fn Shell() -> impl IntoView {
    let session = use_session();
    let theme_sig = RwSignal::new(theme::current());
    let toggle_theme = move |_| {
        let next = if theme_sig.get() == "dark" {
            "light"
        } else {
            "dark"
        };
        theme::apply(next);
        theme_sig.set(next.to_owned());
    };
    let logout = move |_| {
        spawn_local(async move {
            let _ = api::send::<(), ()>("POST", "/auth/logout", None).await;
            session.set(None);
        });
    };
    // Open high and critical alerts, refreshed every minute.
    let open_alerts = RwSignal::new(0i64);
    let poll = move || {
        if !session.can("notifications.read") {
            return;
        }
        spawn_local(async move {
            if let Ok(counts) = api::get::<Vec<crate::types::OpenCount>>("/alerts/summary").await {
                open_alerts.set(
                    counts
                        .iter()
                        .filter(|c| c.severity == "critical" || c.severity == "high")
                        .map(|c| c.count)
                        .sum(),
                );
            }
        });
    };
    poll();
    let handle = set_interval_with_handle(poll, std::time::Duration::from_secs(60)).ok();
    on_cleanup(move || {
        if let Some(h) = handle {
            h.clear();
        }
    });
    let username = move || {
        session.0.with(|m| {
            m.as_ref()
                .map(|m| m.user.username.clone())
                .unwrap_or_default()
        })
    };

    view! {
        <Router>
            <div class="layout">
                <nav class="sidebar" aria-label="Main">
                    <div class="brand">"Invoker Patch"</div>
                    <A href="/">"Overview"</A>
                    <Show when=move || session.can("hosts.read")><A href="/hosts">"Hosts"</A></Show>
                    <Show when=move || session.can("vulnerabilities.read")><A href="/vulnerabilities">"Vulnerabilities"</A></Show>
                    <Show when=move || session.can("cves.read")><A href="/intel">"CVE intelligence"</A></Show>
                    <Show when=move || session.can("patches.read")><A href="/patching">"Patch jobs"</A></Show>
                    <Show when=move || session.can("reports.read")><A href="/compliance">"Compliance"</A></Show>
                    <Show when=move || session.can("reports.read")><A href="/reports">"Reports"</A></Show>
                    <Show when=move || session.can("notifications.read")>
                        <A href="/notifications">"Notifications"
                            {move || (open_alerts.get() > 0).then(|| view! {
                                <span class="count" title="Open high and critical alerts">{open_alerts.get()}</span>
                            })}
                        </A>
                    </Show>
                    <Show when=move || session.can("agents.enroll")><A href="/enroll">"Enroll hosts"</A></Show>
                    <Show when=move || session.can("agents.update")><A href="/agent-updates">"Agent updates"</A></Show>
                    <Show when=move || session.can("settings.read")><A href="/integrations">"Integrations"</A></Show>
                    <Show when=move || session.can("users.read")><A href="/users">"Users"</A></Show>
                    <Show when=move || session.can("roles.read")><A href="/roles">"Roles"</A></Show>
                    <Show when=move || session.can("audit.read")><A href="/audit">"Audit log"</A></Show>
                    <A href="/account">"My account"</A>
                </nav>
                <div class="main">
                    <header class="topbar">
                        <span class="muted">"Signed in as " <strong>{username}</strong></span>
                        <button class="ghost" on:click=toggle_theme aria-label="Toggle colour theme">
                            {move || if theme_sig.get() == "dark" { "Light theme" } else { "Dark theme" }}
                        </button>
                        <button class="ghost" on:click=logout>"Sign out"</button>
                    </header>
                    <main>
                        <Routes fallback=|| view! { <p>"Page not found."</p> }>
                            <Route path=path!("/") view=overview::OverviewPage/>
                            <Route path=path!("/hosts") view=hosts::HostsPage/>
                            <Route path=path!("/hosts/:id") view=hosts::HostDetailPage/>
                            <Route path=path!("/host-groups") view=hosts::HostGroupsPage/>
                            <Route path=path!("/compliance") view=compliance::CompliancePage/>
                            <Route path=path!("/reports") view=compliance::ReportsPage/>
                            <Route path=path!("/vulnerabilities") view=vulns::VulnerabilitiesPage/>
                            <Route path=path!("/intel") view=intel::IntelPage/>
                            <Route path=path!("/cves/:id") view=intel::CveDetailPage/>
                            <Route path=path!("/patching") view=patching::PatchJobsPage/>
                            <Route path=path!("/patching/:id") view=patching::PatchJobPage/>
                            <Route path=path!("/maintenance-windows") view=patching::WindowsPage/>
                            <Route path=path!("/notifications") view=notifications::AlertsPage/>
                            <Route path=path!("/notifications/channels") view=notifications::ChannelsPage/>
                            <Route path=path!("/notifications/rules") view=notifications::RulesPage/>
                            <Route path=path!("/notifications/deliveries") view=notifications::DeliveriesPage/>
                            <Route path=path!("/enroll") view=enrollment::EnrollmentPage/>
                            <Route path=path!("/agent-updates") view=agent_updates::AgentUpdatesPage/>
                            <Route path=path!("/integrations") view=integrations::IntegrationsPage/>
                            <Route path=path!("/users") view=users::UsersPage/>
                            <Route path=path!("/roles") view=roles::RolesPage/>
                            <Route path=path!("/audit") view=audit::AuditPage/>
                            <Route path=path!("/account") view=account::AccountPage/>
                        </Routes>
                    </main>
                </div>
            </div>
        </Router>
    }
}

/// Renders an error banner when `err` holds a message.
#[component]
pub fn ErrorBanner(err: RwSignal<Option<String>>) -> impl IntoView {
    move || {
        err.get()
            .map(|e| view! { <div class="error" role="alert">{e}</div> })
    }
}
