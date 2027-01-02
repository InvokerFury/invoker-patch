use axum::Router;
use axum::routing::{get, patch, post, put};
use tower_http::services::{ServeDir, ServeFile};

use crate::state::AppState;

pub mod agent_releases;
pub mod ai;
pub mod aiops;
pub mod alert_limits;
pub mod alerts;
pub mod applications;
pub mod audit;
pub mod audit_forwarding;
pub mod auth;
pub mod availability;
pub mod benchmarks;
pub mod branding;
pub mod checks;
pub mod compliance;
pub mod dependencies;
pub mod events;
pub mod exceptions;
pub mod external_checks;
pub mod fix;
pub mod fleet;
pub mod frameworks;
pub mod groups;
pub mod health;
pub mod hosts;
pub mod incidents;
pub mod integrations;
pub mod intel;
pub mod maintenance;
pub mod network_devices;
pub mod notifications;
pub mod oidc;
pub mod overview;
pub mod patch_schedules;
pub mod patches;
pub mod policies;
pub mod proxy;
pub mod report_schedules;
pub mod reports;
pub mod restarts;
pub mod risks;
pub mod roles;
pub mod runbooks;
pub mod sessions;
pub mod soc;
pub mod tenants;
pub mod time_settings;
pub mod tokens;
pub mod two_factor;
pub mod users;
pub mod version;
pub mod vulns;

/// Marks a route that works without a signed-in user. Every other route has to
/// ask for a `Principal` before it can see a customer's data.
macro_rules! before_login {
    () => {
        axum::middleware::from_fn(crate::middleware::platform_scope)
    };
}

pub fn api_v1() -> Router<AppState> {
    Router::new()
        .route("/auth/login", post(auth::login).layer(before_login!()))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/password", post(auth::change_password))
        .route("/auth/tokens", get(tokens::list).post(tokens::create))
        .route("/auth/tokens/{id}", axum::routing::delete(tokens::revoke))
        .route("/auth/methods", get(oidc::methods).layer(before_login!()))
        .route("/auth/oidc", get(oidc::status))
        .route("/auth/oidc/login", get(oidc::login).layer(before_login!()))
        .route(
            "/auth/oidc/callback",
            get(oidc::callback).layer(before_login!()),
        )
        .route("/auth/oidc/link", post(oidc::link))
        .route("/auth/oidc/unlink", post(oidc::unlink))
        .route("/auth/two-factor", get(two_factor::status))
        .route("/auth/two-factor/setup", post(two_factor::setup))
        .route("/auth/two-factor/enable", post(two_factor::enable))
        .route(
            "/auth/two-factor/recovery-codes",
            post(two_factor::recovery_codes),
        )
        .route("/auth/two-factor/disable", post(two_factor::disable))
        .route(
            "/users/{id}/two-factor",
            axum::routing::delete(two_factor::reset_user),
        )
        .route("/auth/sessions", get(sessions::list))
        .route(
            "/auth/sessions/{id}",
            axum::routing::delete(sessions::revoke),
        )
        .route(
            "/auth/sessions/revoke-others",
            post(sessions::revoke_others),
        )
        .route(
            "/users/{id}/sessions",
            axum::routing::delete(sessions::revoke_user),
        )
        .route(
            "/branding",
            get(branding::get).layer(before_login!()).put(branding::set),
        )
        .route(
            "/audit-forwarding",
            get(audit_forwarding::get).put(audit_forwarding::set),
        )
        .route("/audit-forwarding/test", post(audit_forwarding::test))
        .route("/proxy", get(proxy::get).put(proxy::set))
        .route("/version", get(version::get))
        .route("/proxy/test", post(proxy::test))
        .route(
            "/time-settings",
            get(time_settings::get).put(time_settings::set),
        )
        .route("/time-settings/check", post(time_settings::check))
        .route("/tenants", get(tenants::list).post(tenants::create))
        .route("/tenants/{id}", patch(tenants::update))
        .route("/users", get(users::list).post(users::create))
        .route("/users/{id}", get(users::get).patch(users::update))
        .route("/users/{id}/roles", put(users::set_roles))
        .route("/users/{id}/host-access", put(users::set_host_access))
        .route("/users/{id}/reset-password", post(users::reset_password))
        .route("/roles", get(roles::list).post(roles::create))
        .route(
            "/roles/{id}",
            get(roles::get).patch(roles::update).delete(roles::delete),
        )
        .route("/permissions", get(roles::permissions))
        .route("/audit-logs", get(audit::list))
        .route("/audit-logs/export", get(audit::export))
        .route("/events", get(events::stream))
        .route("/intel/sources", get(intel::sources))
        .route("/intel/sources/{provider}/sync", post(intel::request_sync))
        .route("/cves", get(intel::list))
        .route("/cves/summary", get(intel::summary))
        .route("/cves/changes", get(intel::changes))
        .route("/cves/{id}", get(intel::get))
        .route("/cves/{id}/hosts", get(vulns::affected_hosts))
        .route("/vulnerabilities", get(vulns::list))
        .route("/vulnerabilities/summary", get(vulns::summary))
        .route("/hosts/{id}/vulnerabilities", get(vulns::host_findings))
        .route(
            "/hosts/{id}/vulnerabilities/export",
            get(vulns::export_host_findings),
        )
        .route("/hosts/{id}/assess", post(vulns::request_assessment))
        .route(
            "/hosts/{id}/context",
            axum::routing::patch(vulns::set_context),
        )
        .route(
            "/agent-releases",
            get(agent_releases::list)
                .post(agent_releases::upload)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::middleware::RELEASE_UPLOAD_MAX_BYTES,
                )),
        )
        .route("/agent-releases/keys", get(agent_releases::keys))
        .route(
            "/agent-releases/{id}/withdraw",
            post(agent_releases::withdraw),
        )
        .route(
            "/agent-releases/{id}/rollout",
            post(agent_releases::rollout),
        )
        .route("/host-groups", get(groups::list).post(groups::create))
        .route(
            "/host-groups/{id}",
            put(groups::update).delete(groups::delete),
        )
        .route("/host-groups/{id}/members", put(groups::set_members))
        .route(
            "/host-groups/{id}/health-checks",
            put(groups::set_health_checks),
        )
        .route("/host-environments", get(groups::environments))
        .route("/benchmarks/summary", get(benchmarks::summary))
        .route("/benchmarks/hosts", get(benchmarks::hosts))
        .route("/benchmarks/rules", get(benchmarks::rules))
        .route("/benchmarks/scans", post(benchmarks::scan))
        .route("/benchmarks/schedule", put(benchmarks::set_schedule))
        .route("/hosts/{id}/benchmark", get(benchmarks::host))
        .route("/compliance/summary", get(compliance::summary))
        .route("/compliance/hosts", get(compliance::hosts))
        .route("/compliance/history", get(compliance::history))
        .route("/compliance/violations", get(compliance::violations))
        .route("/compliance/policy", get(compliance::policy))
        .route("/compliance/frameworks", get(frameworks::overview))
        .route(
            "/compliance/frameworks/{framework}/controls",
            get(frameworks::controls),
        )
        .route(
            "/compliance/frameworks/{framework}/controls/{control}",
            get(frameworks::control).put(frameworks::judge),
        )
        .route(
            "/compliance/frameworks/{framework}/controls/{control}/approve",
            post(frameworks::approve),
        )
        .route(
            "/compliance/frameworks/{framework}/changes",
            get(frameworks::changes),
        )
        .route("/compliance/owners", get(frameworks::owners))
        .route(
            "/compliance/findings",
            get(frameworks::findings).post(frameworks::add_finding),
        )
        .route(
            "/compliance/findings/{id}",
            axum::routing::put(frameworks::update_finding),
        )
        .route(
            "/compliance/evidence",
            get(frameworks::evidence)
                .post(frameworks::add_evidence)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::middleware::EVIDENCE_MAX_BYTES,
                )),
        )
        .route("/compliance/evidence/collect", post(frameworks::collect))
        .route(
            "/compliance/evidence/{id}",
            axum::routing::put(frameworks::link).delete(frameworks::delete_evidence),
        )
        .route("/compliance/evidence/{id}/file", get(frameworks::file))
        .route("/compliance/evidence/{id}/check", get(frameworks::check))
        .route("/compliance/evidence/{id}/review", post(frameworks::review))
        .route("/compliance/risks", get(risks::list).post(risks::add))
        .route("/compliance/risks/{id}", get(risks::one).put(risks::update))
        .route("/compliance/risks/{id}/approve", post(risks::approve))
        .route("/fleet/overview", get(fleet::overview))
        .route("/fleet/package-trend", get(fleet::package_trend))
        .route("/packages", get(fleet::packages))
        .route("/packages/hosts", get(fleet::package_hosts))
        .route("/repositories", get(fleet::repositories))
        .route("/containers", get(fleet::containers))
        .route("/reports/{kind}", get(reports::export))
        .route(
            "/report-schedules",
            get(report_schedules::list).post(report_schedules::create),
        )
        .route(
            "/report-schedules/{id}",
            get(report_schedules::get)
                .put(report_schedules::update)
                .delete(report_schedules::remove),
        )
        .route(
            "/report-schedules/{id}/run",
            post(report_schedules::run_now),
        )
        .route("/hosts", get(hosts::list))
        .route("/overview", get(overview::overview))
        .route("/hosts/summary", get(hosts::summary))
        .route("/hosts/{id}", get(hosts::get))
        .route("/hosts/{id}/identity", get(hosts::identity_report))
        .route("/hosts/{id}/packages", get(hosts::packages))
        .route("/hosts/{id}/updates", get(hosts::updates))
        .route("/hosts/{id}/package-changes", get(hosts::package_changes))
        .route("/hosts/{id}/repositories", get(hosts::repositories))
        .route("/hosts/{id}/services", get(hosts::services))
        .route("/hosts/{id}/docker", get(hosts::docker))
        .route("/hosts/{id}/metrics", get(aiops::host))
        .route("/hosts/{id}/containers/history", get(aiops::container))
        .route("/hosts/{id}/devices/history", get(aiops::device))
        .route("/hosts/{id}/forecasts", get(aiops::host_forecasts))
        .route(
            "/hosts/{id}/filesystems/history",
            get(aiops::host_filesystems),
        )
        .route("/aiops/forecasts", get(aiops::forecasts))
        .route("/availability", get(availability::get))
        .route(
            "/availability/applications",
            get(availability::applications),
        )
        .route(
            "/applications",
            get(applications::list).post(applications::create),
        )
        .route(
            "/applications/{id}",
            put(applications::update).delete(applications::delete),
        )
        .route("/aiops/overview", get(aiops::overview))
        .route("/aiops/hosts", get(aiops::hosts))
        .route("/aiops/metrics", get(aiops::trend))
        .route("/ai/settings", get(ai::settings).put(ai::save_settings))
        .route("/ai/usage", get(ai::usage))
        .route("/ai/tools", get(ai::list_tools))
        .route("/ai/status", get(ai::status))
        .route("/ai/questions", get(ai::questions).post(ai::ask))
        .route("/ai/questions/{id}", get(ai::question))
        .route("/ai/diagnoses", post(ai::diagnose))
        .route(
            "/ai/providers",
            get(ai::providers).post(ai::create_provider),
        )
        .route(
            "/ai/providers/{id}",
            put(ai::update_provider).delete(ai::delete_provider),
        )
        .route("/ai/providers/{id}/test", post(ai::test_provider))
        .route("/aiops/checks", get(checks::list).post(checks::create))
        .route("/aiops/checks/results", get(checks::results))
        .route(
            "/aiops/checks/{id}",
            put(checks::update).delete(checks::delete),
        )
        .route(
            "/aiops/external-checks",
            get(external_checks::list).post(external_checks::create),
        )
        .route(
            "/aiops/external-checks/{id}",
            put(external_checks::update).delete(external_checks::delete),
        )
        .route(
            "/aiops/external-checks/{id}/run",
            post(external_checks::run),
        )
        .route(
            "/aiops/external-checks/{id}/history",
            get(external_checks::history),
        )
        .route(
            "/aiops/network-devices",
            get(network_devices::list).post(network_devices::create),
        )
        .route(
            "/aiops/network-devices/{id}",
            get(network_devices::get)
                .put(network_devices::update)
                .delete(network_devices::delete),
        )
        .route(
            "/aiops/network-devices/{id}/run",
            post(network_devices::run),
        )
        .route(
            "/aiops/network-devices/{id}/ports",
            put(network_devices::watch),
        )
        .route(
            "/aiops/network-devices/{id}/traffic",
            get(network_devices::traffic),
        )
        .route("/hosts/{id}/revoke", post(hosts::revoke))
        .route("/hosts/{id}/identity/review", post(hosts::review_identity))
        .route(
            "/hosts/{id}/identity/copies/{copy}/adopt",
            post(hosts::adopt_copy),
        )
        .route("/hosts/{id}/recovery-token", post(hosts::recovery_token))
        .route(
            "/enrollment-tokens",
            get(hosts::list_tokens).post(hosts::create_token),
        )
        .route(
            "/enrollment-tokens/{id}",
            axum::routing::delete(hosts::revoke_token),
        )
        .route("/patch-jobs", get(patches::list).post(patches::create))
        .route("/patch-jobs/summary", get(patches::summary))
        .route("/patch-jobs/{id}", get(patches::get))
        .route("/patch-jobs/{id}/targets/{target_id}", get(patches::target))
        .route("/patch-jobs/{id}/approve", post(patches::approve))
        .route("/patch-jobs/{id}/reject", post(patches::reject))
        .route("/patch-jobs/{id}/start", post(patches::start))
        .route("/patch-jobs/{id}/cancel", post(patches::cancel))
        .route("/patch-jobs/{id}/replan", post(patches::replan))
        .route("/patch-jobs/{id}/retry", post(patches::retry))
        .route(
            "/patch-schedules",
            get(patch_schedules::list).post(patch_schedules::create),
        )
        .route(
            "/patch-schedules/{id}",
            get(patch_schedules::get)
                .put(patch_schedules::update)
                .delete(patch_schedules::remove),
        )
        .route("/patch-schedules/{id}/run", post(patch_schedules::run_now))
        .route(
            "/alert-dependencies",
            get(dependencies::list).post(dependencies::create),
        )
        .route(
            "/alert-dependencies/{id}",
            put(dependencies::update).delete(dependencies::delete),
        )
        .route(
            "/maintenance-periods",
            get(maintenance::list).post(maintenance::create),
        )
        .route(
            "/maintenance-periods/{id}",
            put(maintenance::update).delete(maintenance::delete),
        )
        .route("/maintenance-periods/{id}/end", post(maintenance::end))
        .route(
            "/maintenance-windows",
            get(patches::list_windows).post(patches::create_window),
        )
        .route(
            "/maintenance-windows/{id}",
            put(patches::update_window).delete(patches::delete_window),
        )
        .route(
            "/vulnerability-exceptions",
            get(exceptions::list).post(exceptions::create),
        )
        .route(
            "/vulnerability-exceptions/{id}/approve",
            post(exceptions::approve),
        )
        .route(
            "/vulnerability-exceptions/{id}/reject",
            post(exceptions::reject),
        )
        .route("/vulnerability-exceptions/{id}/end", post(exceptions::end))
        .route(
            "/service-restarts",
            get(restarts::list).post(restarts::create),
        )
        .route("/service-restarts/{id}/approve", post(restarts::approve))
        .route("/service-restarts/{id}/reject", post(restarts::reject))
        .route("/service-restarts/{id}/cancel", post(restarts::cancel))
        .route("/runbooks", get(runbooks::list).post(runbooks::create))
        .route(
            "/runbooks/{id}",
            put(runbooks::update).delete(runbooks::delete),
        )
        .route("/runbooks/{id}/versions", get(runbooks::versions))
        .route(
            "/runbook-runs",
            get(runbooks::list_runs).post(runbooks::start),
        )
        .route("/runbook-runs/{id}", get(runbooks::get_run))
        .route("/runbook-runs/{id}/approve", post(runbooks::approve))
        .route("/runbook-runs/{id}/reject", post(runbooks::reject))
        .route("/runbook-runs/{id}/cancel", post(runbooks::cancel))
        .route("/approvals", get(policies::waiting))
        .route("/decisions", get(policies::list_decisions))
        .route("/policies", get(policies::list).post(policies::create))
        .route(
            "/policies/{id}",
            put(policies::update).delete(policies::delete),
        )
        .route("/policies/{id}/approve", post(policies::approve))
        .route("/policies/{id}/reject", post(policies::reject))
        .route("/alert-kinds", get(alerts::kinds))
        .route(
            "/alert-limits",
            get(alert_limits::get).put(alert_limits::save),
        )
        .route(
            "/alert-rules",
            get(alerts::list_rules).post(alerts::create_rule),
        )
        .route(
            "/alert-rules/{id}",
            put(alerts::update_rule).delete(alerts::delete_rule),
        )
        .route("/alerts", get(alerts::list_alerts))
        .route("/alerts/summary", get(alerts::alert_summary))
        .route("/alerts/history", get(alerts::history))
        .route("/alerts/overview", get(alerts::overview))
        .route("/alerts/read-all", post(alerts::mark_all_read))
        .route("/alerts/{id}/read", post(alerts::mark_read))
        .route("/alerts/{id}/trace", get(alerts::trace))
        .route("/alerts/{id}/fix", get(fix::get))
        .route("/alerts/{id}/acknowledge", post(alerts::acknowledge))
        .route(
            "/integrations",
            get(integrations::list).post(integrations::create),
        )
        .route(
            "/integrations/{id}",
            get(integrations::get)
                .put(integrations::update)
                .delete(integrations::delete),
        )
        .route("/soc/ingest", post(soc::ingest))
        .route("/soc/events", get(soc::events))
        .route("/soc/events/summary", get(soc::events_summary))
        .route("/soc/events/{id}", get(soc::event))
        .route(
            "/soc/incidents",
            get(incidents::list).post(incidents::create),
        )
        .route("/soc/incidents/{id}", get(incidents::get))
        .route("/soc/incidents/{id}/assignees", get(incidents::assignees))
        .route("/soc/incidents/{id}/status", post(incidents::set_status))
        .route("/soc/incidents/{id}/assignee", post(incidents::assign))
        .route("/soc/incidents/{id}/comments", post(incidents::comment))
        .route(
            "/soc/incidents/{id}/triages",
            get(incidents::triages).post(incidents::triage),
        )
        .route(
            "/soc/mutes",
            get(incidents::mutes).post(incidents::create_mute),
        )
        .route(
            "/soc/mutes/{id}",
            axum::routing::delete(incidents::delete_mute),
        )
        .route("/soc/sources", get(soc::sources).post(soc::create_source))
        .route(
            "/soc/sources/{id}/incident-severity",
            axum::routing::put(soc::set_incident_severity),
        )
        .route(
            "/soc/sources/{id}",
            put(soc::update_source).delete(soc::delete_source),
        )
        .route("/soc/sources/{id}/token", post(soc::renew_token))
        .route("/integrations/{id}/test", post(integrations::test))
        .route("/integrations/{id}/sync", post(integrations::sync))
        .route("/integrations/{id}/hosts", get(integrations::hosts))
        .route(
            "/integrations/{id}/hosts/{external_id}/link",
            put(integrations::set_link),
        )
        .route(
            "/hosts/{id}/external-context",
            get(integrations::host_context),
        )
        .route("/notifications/health", get(notifications::health))
        .route(
            "/notification-channels",
            get(notifications::list_channels).post(notifications::create_channel),
        )
        .route(
            "/notification-channels/{id}",
            get(notifications::get_channel)
                .put(notifications::update_channel)
                .delete(notifications::delete_channel),
        )
        .route(
            "/notification-channels/{id}/test",
            post(notifications::test_channel),
        )
        .route(
            "/notification-deliveries",
            get(notifications::list_deliveries),
        )
        .route(
            "/notification-deliveries/summary",
            get(notifications::delivery_summary),
        )
        .route(
            "/notification-deliveries/{id}/retry",
            post(notifications::retry_delivery),
        )
        .route(
            "/agents/enroll",
            post(crate::agent_channel::enroll).layer(before_login!()),
        )
        .route("/openapi.json", get(crate::openapi::serve))
        // Unknown API paths must return JSON 404, never the SPA index.
        .fallback(health::not_found)
}

pub fn router(state: AppState) -> Router {
    let mut app = Router::new()
        .nest("/api/v1", api_v1())
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/metrics", get(health::metrics))
        .route_layer(axum::middleware::from_fn(crate::middleware::record_metrics))
        .fallback(health::not_found);

    if let Some(dir) = state.cfg.server.frontend_dir.clone() {
        let index = dir.join("index.html");
        app = app.fallback_service(
            tower::ServiceBuilder::new()
                .map_response(crate::middleware::name_charset)
                .service(
                    ServeDir::new(dir)
                        .precompressed_gzip()
                        .fallback(ServeFile::new(index)),
                ),
        );
    }
    crate::middleware::apply(app.with_state(state.clone()), &state)
}
