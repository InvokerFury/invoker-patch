//! OpenAPI document generated from handler annotations.

use axum::Json;
use utoipa::OpenApi;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};

use crate::routes;

#[derive(OpenApi)]
#[openapi(
    info(title = "Invoker Unified Platform API", description = "Linux patch management, monitoring, security operations and compliance"),
    paths(
        routes::health::live, routes::health::ready,
        routes::auth::login, routes::auth::logout, routes::auth::me, routes::auth::change_password,
        routes::sessions::list, routes::sessions::revoke, routes::sessions::revoke_others, routes::sessions::revoke_user,
        routes::oidc::methods, routes::oidc::status, routes::oidc::login, routes::oidc::callback, routes::oidc::link, routes::oidc::unlink,
        routes::two_factor::status, routes::two_factor::setup, routes::two_factor::enable, routes::two_factor::recovery_codes, routes::two_factor::disable, routes::two_factor::reset_user,
        routes::tokens::list, routes::tokens::create, routes::tokens::revoke,
        routes::users::list, routes::users::get, routes::users::create, routes::users::update,
        routes::users::set_roles, routes::users::set_host_access, routes::users::reset_password,
        routes::tenants::list, routes::tenants::create, routes::tenants::update,
        routes::branding::get, routes::branding::set,
        routes::audit_forwarding::get, routes::audit_forwarding::set, routes::audit_forwarding::test,
        routes::proxy::get, routes::proxy::set, routes::proxy::test,
        routes::events::stream,
        routes::roles::permissions, routes::roles::list, routes::roles::get, routes::roles::create,
        routes::roles::update, routes::roles::delete,
        routes::audit::list, routes::audit::export,
        routes::hosts::summary, routes::hosts::list, routes::hosts::get, routes::hosts::packages, routes::hosts::updates,
        routes::hosts::package_changes, routes::hosts::repositories, routes::hosts::services, routes::hosts::docker,
        routes::benchmarks::summary, routes::benchmarks::hosts, routes::benchmarks::rules, routes::benchmarks::host,
        routes::benchmarks::scan, routes::benchmarks::set_schedule, routes::hosts::revoke,
        routes::hosts::create_token, routes::hosts::list_tokens, routes::hosts::revoke_token,
        routes::intel::sources, routes::intel::request_sync, routes::intel::summary,
        routes::intel::list, routes::intel::get, routes::intel::changes,
        routes::fleet::overview, routes::fleet::package_trend, routes::fleet::packages,
        routes::fleet::package_hosts, routes::fleet::repositories, routes::fleet::containers,
        routes::overview::overview,
        routes::availability::get, routes::availability::applications,
        routes::applications::list, routes::applications::create, routes::applications::update, routes::applications::delete,
        routes::aiops::overview, routes::aiops::hosts, routes::aiops::trend, routes::aiops::host, routes::aiops::container, routes::aiops::device,
        routes::aiops::host_forecasts, routes::aiops::host_filesystems, routes::aiops::forecasts,
        routes::checks::list, routes::checks::create, routes::checks::update, routes::checks::delete,
        routes::checks::results,
        routes::external_checks::list, routes::external_checks::create, routes::external_checks::update,
        routes::external_checks::delete, routes::external_checks::run, routes::external_checks::history,
        routes::network_devices::list, routes::network_devices::create, routes::network_devices::get,
        routes::network_devices::update, routes::network_devices::delete, routes::network_devices::run,
        routes::network_devices::watch, routes::network_devices::traffic,
        routes::ai::settings, routes::ai::save_settings, routes::ai::usage, routes::ai::list_tools,
        routes::ai::status, routes::ai::questions, routes::ai::ask, routes::ai::question, routes::ai::diagnose,
        routes::ai::providers, routes::ai::create_provider, routes::ai::update_provider,
        routes::ai::delete_provider, routes::ai::test_provider,
        routes::vulns::summary, routes::vulns::list, routes::vulns::host_findings, routes::vulns::export_host_findings,
        routes::vulns::request_assessment,
        routes::vulns::affected_hosts, routes::vulns::set_context,
        routes::patches::summary, routes::patches::list, routes::patches::create, routes::patches::get, routes::patches::target,
        routes::patches::approve, routes::patches::reject, routes::patches::start,
        routes::patches::cancel, routes::patches::replan, routes::patches::retry,
        routes::dependencies::list, routes::dependencies::create, routes::dependencies::update, routes::dependencies::delete,
        routes::maintenance::list, routes::maintenance::create, routes::maintenance::update,
        routes::maintenance::delete, routes::maintenance::end,
        routes::patches::list_windows, routes::patches::create_window,
        routes::patches::update_window, routes::patches::delete_window,
        routes::notifications::list_channels, routes::notifications::get_channel,
        routes::notifications::create_channel, routes::notifications::update_channel,
        routes::notifications::delete_channel, routes::notifications::test_channel,
        routes::notifications::list_deliveries, routes::notifications::delivery_summary,
        routes::notifications::retry_delivery, routes::notifications::health,
        routes::alert_limits::get, routes::alert_limits::save,
        routes::alerts::kinds, routes::alerts::list_rules, routes::alerts::create_rule,
        routes::alerts::update_rule, routes::alerts::delete_rule, routes::alerts::list_alerts,
        routes::alerts::alert_summary, routes::alerts::history, routes::alerts::overview,
        routes::alerts::trace, routes::alerts::mark_read, routes::alerts::mark_all_read, routes::alerts::acknowledge,
        routes::fix::get,
        routes::agent_releases::list, routes::agent_releases::keys,
        routes::agent_releases::upload, routes::agent_releases::withdraw,
        routes::agent_releases::rollout,
        routes::groups::list, routes::groups::create, routes::groups::update,
        routes::groups::delete,
        routes::groups::set_health_checks, routes::groups::set_members, routes::groups::environments,
        routes::compliance::summary, routes::compliance::hosts, routes::compliance::history,
        routes::compliance::violations, routes::compliance::policy,
        routes::frameworks::overview, routes::frameworks::controls, routes::frameworks::control,
        routes::frameworks::judge, routes::frameworks::approve, routes::frameworks::changes,
        routes::frameworks::owners, routes::frameworks::findings, routes::frameworks::add_finding,
        routes::frameworks::update_finding, routes::frameworks::evidence, routes::frameworks::add_evidence,
        routes::frameworks::collect, routes::frameworks::link, routes::frameworks::delete_evidence,
        routes::frameworks::file, routes::frameworks::check, routes::frameworks::review,
        routes::risks::list, routes::risks::one, routes::risks::add, routes::risks::update, routes::risks::approve,
        routes::reports::export,
        routes::policies::waiting, routes::policies::list_decisions, routes::policies::list, routes::policies::create,
        routes::policies::update, routes::policies::delete, routes::policies::approve, routes::policies::reject,
        routes::restarts::list,
        routes::restarts::create,
        routes::restarts::approve,
        routes::restarts::reject,
        routes::restarts::cancel,
        routes::runbooks::list, routes::runbooks::create, routes::runbooks::update, routes::runbooks::delete,
        routes::runbooks::versions, routes::runbooks::list_runs, routes::runbooks::start, routes::runbooks::get_run,
        routes::runbooks::approve, routes::runbooks::reject, routes::runbooks::cancel,
        routes::exceptions::list,
        routes::exceptions::create,
        routes::exceptions::approve,
        routes::exceptions::reject,
        routes::exceptions::end,
        routes::patch_schedules::list,
        routes::patch_schedules::get,
        routes::patch_schedules::create,
        routes::patch_schedules::update,
        routes::patch_schedules::remove,
        routes::patch_schedules::run_now,
        routes::report_schedules::list,
        routes::report_schedules::get,
        routes::report_schedules::create,
        routes::report_schedules::update,
        routes::report_schedules::remove,
        routes::report_schedules::run_now,
        routes::integrations::list, routes::integrations::get, routes::integrations::create,
        routes::integrations::update, routes::integrations::delete, routes::integrations::test,
        routes::integrations::sync, routes::integrations::hosts, routes::integrations::set_link,
        routes::integrations::host_context,
        routes::soc::ingest, routes::soc::events, routes::soc::events_summary, routes::soc::event,
        routes::incidents::list, routes::incidents::get, routes::incidents::create, routes::incidents::set_status,
        routes::incidents::assignees, routes::incidents::assign, routes::incidents::comment,
        routes::incidents::triage, routes::incidents::triages,
        routes::incidents::mutes, routes::incidents::create_mute, routes::incidents::delete_mute,
        routes::soc::sources, routes::soc::create_source, routes::soc::update_source,
        routes::soc::delete_source, routes::soc::set_incident_severity, routes::soc::renew_token,
        crate::agent_channel::enroll,
    ),
    modifiers(&Security),
    tags(
        (name = "auth", description = "Sessions, passwords and API tokens"),
        (name = "users", description = "User administration"),
        (name = "roles", description = "Roles and permissions"),
        (name = "settings", description = "Platform settings"),
        (name = "audit", description = "Audit trail"),
        (name = "overview", description = "How every part of the platform is, in one answer"),
        (name = "hosts", description = "Hosts, package inventory and enrollment tokens"),
        (name = "ai", description = "Questions to the AI, its providers and limits"),
        (name = "aiops", description = "Resource metrics of hosts, their history, service checks, external checks and network devices"),
        (name = "intel", description = "CVE intelligence and source freshness"),
        (name = "vulnerabilities", description = "Vulnerability assessments of hosts"),
        (name = "benchmarks", description = "CIS benchmark scans with OpenSCAP"),
        (name = "patching", description = "Patch jobs, approvals and maintenance windows"),
        (name = "policies", description = "Waiting approvals, decisions and action policies"),
        (name = "notifications", description = "Notification channels, alerts and delivery history"),
        (name = "live", description = "Server-sent events that say what changed"),
        (name = "frameworks", description = "PCI DSS and ISO/IEC 27001: judgements, evidence, findings and risks"),
        (name = "reports", description = "Patch compliance and exportable reports"),
        (name = "security events", description = "Security events, their sources, and the webhook that receives them"),
        (name = "integrations", description = "Optional read-only Zabbix and Wazuh integrations"),
        (name = "agents", description = "Agent enrollment (token-authenticated)"),
        (name = "health", description = "Probes"),
    )
)]
pub struct ApiDoc;

struct Security;

impl utoipa::Modify for Security {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(
                crate::principal::SESSION_COOKIE,
            ))),
        );
        components.add_security_scheme(
            "api_token",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
        );
    }
}

pub fn document_json() -> anyhow::Result<String> {
    Ok(ApiDoc::openapi().to_pretty_json()?)
}

pub async fn serve() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}
