use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::{Route, Router, Routes};
use leptos_router::path;

use crate::api;
use crate::components::{EmptyState, Shell, ToastHost, Toasts};
use crate::pages::{
    account, agent_updates, ai, aiops, alert_limits, applications, approvals, audit, availability,
    benchmarks, checks, compliance, customers, dashboard, dependencies, docker, enrollment,
    exceptions, external, frameworks, hosts, integrations, intel, inventory, login, maintenance,
    network, notifications, patch_schedules, patching, restarts, risks, roles, runbooks, settings,
    two_factor, users, vulns,
};
use crate::theme;
use crate::types::{Branding, Me};

/// The organization's own name and logo, shown next to the product's.
#[derive(Clone, Copy)]
pub struct Brand(pub RwSignal<Branding>);

pub fn use_brand() -> Brand {
    expect_context::<Brand>()
}

/// Session state shared through context.
#[derive(Clone, Copy)]
pub struct Session(pub RwSignal<Option<Me>>);

impl Session {
    pub fn can(&self, permission: &str) -> bool {
        self.0
            .with_untracked(|m| m.as_ref().is_some_and(|m| m.can(permission)))
    }

    /// May change something that all customers of the installation share.
    pub fn can_shared(&self, permission: &str) -> bool {
        self.can(permission)
            && self
                .0
                .with_untracked(|m| m.as_ref().is_some_and(|m| m.operator))
    }

    /// Whether a page that needs `permission` is offered; empty for everyone.
    /// Of several, divided by `|`, one is enough.
    pub fn shows(&self, permission: &str) -> bool {
        match permission {
            "" => true,
            "tenants.write" => self.can_shared(permission),
            p => p.split('|').any(|p| self.can(p)),
        }
    }

    /// Limited to the hosts of some groups: views of the whole fleet are
    /// not available.
    pub fn limited(&self) -> bool {
        self.0
            .with_untracked(|m| m.as_ref().is_some_and(|m| m.user.restricted_to_groups))
    }

    pub fn set(&self, me: Option<Me>) {
        api::set_session(me.as_ref());
        if let Some(m) = &me {
            crate::time::set(&m.time);
        }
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
    provide_context(Toasts::new());
    let brand = Brand(RwSignal::new(Branding::default()));
    provide_context(brand);
    spawn_local(async move {
        // Without it, the product's own mark is shown.
        if let Ok(b) = api::get::<Branding>("/branding").await {
            brand.0.set(b);
        }
    });
    let loaded = RwSignal::new(false);
    spawn_local(async move {
        if let Ok(me) = api::get::<Me>("/auth/me").await {
            session.set(Some(me));
        }
        loaded.set(true);
    });

    let page = move || {
        if !loaded.get() {
            return view! { <p class="center muted" role="status">"Loading…"</p> }.into_any();
        }
        match session.0.get() {
            None => view! { <login::LoginPage/> }.into_any(),
            Some(me) if me.user.must_change_password => {
                view! { <account::ForcedPasswordChange/> }.into_any()
            }
            Some(me) if me.two_factor_setup_required => {
                view! { <two_factor::RequiredSetup/> }.into_any()
            }
            Some(_) => view! { <Frame/> }.into_any(),
        }
    };
    view! { {page} <ToastHost/> }
}

#[component]
fn Frame() -> impl IntoView {
    view! {
        <Router>
            <Shell>
                <Routes fallback=|| view! {
                    <EmptyState icon="search" title="Page not found" text="The address does not match any page.">
                        <a class="button" href="/">"Go to the dashboard"</a>
                    </EmptyState>
                }>
                    <Route path=path!("/") view=dashboard::DashboardPage/>
                    <Route path=path!("/hosts") view=hosts::HostsPage/>
                    <Route path=path!("/hosts/:id") view=hosts::HostDetailPage/>
                    <Route path=path!("/host-groups") view=hosts::HostGroupsPage/>
                    <Route path=path!("/repositories") view=inventory::RepositoriesPage/>
                    <Route path=path!("/containers") view=docker::ContainersPage/>
                    <Route path=path!("/ai") view=ai::AskPage/>
                    <Route path=path!("/ai/settings") view=ai::AiSettingsPage/>
                    <Route path=path!("/aiops") view=aiops::AiopsPage/>
                    <Route path=path!("/applications") view=applications::ApplicationsPage/>
                    <Route path=path!("/availability") view=availability::AvailabilityPage/>
                    <Route path=path!("/aiops/external") view=external::ExternalPage/>
                    <Route path=path!("/aiops/network") view=network::NetworkPage/>
                    <Route path=path!("/aiops/network/:id") view=network::NetworkDevicePage/>
                    <Route path=path!("/aiops/checks") view=checks::ChecksPage/>
                    <Route path=path!("/runbooks") view=runbooks::RunbooksPage/>
                    <Route path=path!("/runbooks/runs") view=runbooks::RunbookRunsPage/>
                    <Route path=path!("/packages") view=inventory::PackagesPage/>
                    <Route path=path!("/benchmarks") view=benchmarks::BenchmarksPage/>
                    <Route path=path!("/compliance") view=compliance::CompliancePage/>
                    <Route path=path!("/frameworks") view=frameworks::FrameworksPage/>
                    <Route path=path!("/frameworks/:framework") view=frameworks::FrameworkPage/>
                    <Route path=path!("/frameworks/:framework/:control") view=frameworks::ControlPage/>
                    <Route path=path!("/evidence") view=frameworks::EvidencePage/>
                    <Route path=path!("/findings") view=frameworks::FindingsPage/>
                    <Route path=path!("/risks") view=risks::RisksPage/>
                    <Route path=path!("/risks/:id") view=risks::RiskPage/>
                    <Route path=path!("/reports") view=compliance::ReportsPage/>
                    <Route path=path!("/vulnerabilities") view=vulns::VulnerabilitiesPage/>
                    <Route path=path!("/exceptions") view=exceptions::ExceptionsPage/>
                    <Route path=path!("/intel") view=intel::IntelPage/>
                    <Route path=path!("/cves/:id") view=intel::CveDetailPage/>
                    <Route path=path!("/approvals") view=approvals::ApprovalsPage/>
                    <Route path=path!("/approvals/decisions") view=approvals::DecisionsPage/>
                    <Route path=path!("/approvals/policies") view=approvals::PoliciesPage/>
                    <Route path=path!("/service-restarts") view=restarts::ServiceRestartsPage/>
                    <Route path=path!("/patching") view=patching::PatchJobsPage/>
                    <Route path=path!("/patching/:id") view=patching::PatchJobPage/>
                    <Route path=path!("/patch-schedules") view=patch_schedules::PatchSchedulesPage/>
                    <Route path=path!("/maintenance") view=maintenance::MaintenancePage/>
                    <Route path=path!("/maintenance-windows") view=patching::WindowsPage/>
                    <Route path=path!("/notifications") view=notifications::AlertsPage/>
                    <Route path=path!("/notifications/channels") view=notifications::ChannelsPage/>
                    <Route path=path!("/notifications/rules") view=notifications::RulesPage/>
                    <Route path=path!("/notifications/dependencies") view=dependencies::DependenciesPage/>
                    <Route path=path!("/notifications/limits") view=alert_limits::AlertLimitsPage/>
                    <Route path=path!("/notifications/deliveries") view=notifications::DeliveriesPage/>
                    <Route path=path!("/enroll") view=enrollment::EnrollmentPage/>
                    <Route path=path!("/customers") view=customers::CustomersPage/>
                    <Route path=path!("/agent-updates") view=agent_updates::AgentUpdatesPage/>
                    <Route path=path!("/integrations") view=integrations::IntegrationsPage/>
                    <Route path=path!("/users") view=users::UsersPage/>
                    <Route path=path!("/roles") view=roles::RolesPage/>
                    <Route path=path!("/audit") view=audit::AuditPage/>
                    <Route path=path!("/account") view=account::AccountPage/>
                    <Route path=path!("/settings") view=settings::SettingsPage/>
                </Routes>
            </Shell>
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
