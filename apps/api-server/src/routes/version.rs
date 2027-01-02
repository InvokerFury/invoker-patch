//! The version of this server, and whether a newer one is published.

use axum::Json;
use axum::extract::State;
use invoker_agent_protocol::release::parse_version;
use invoker_database::repo::server_release;
use invoker_rbac::Permission;
use serde::Serialize;

use crate::error::ApiResult;
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Serialize, utoipa::ToSchema)]
pub struct ServerVersion {
    pub version: &'static str,
    /// A newer release, if there is one. Only for users of the operator with
    /// `settings.read`, who can do something about it.
    pub newer: Option<String>,
}

fn newer(found: &str, running: &str) -> bool {
    matches!((parse_version(found), parse_version(running)), (Some(f), Some(r)) if f > r)
}

/// The version of this server.
#[utoipa::path(get, path = "/api/v1/version", tag = "settings",
    responses((status = 200, body = ServerVersion)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<ServerVersion>> {
    let version = env!("CARGO_PKG_VERSION");
    let told =
        state.cfg.updates.enabled && principal.require_platform(Permission::SettingsRead).is_ok();
    let newer = if told {
        server_release::get(&state.pool)
            .await?
            .map(|r| r.version)
            .filter(|v| newer(v, version))
    } else {
        None
    };
    Ok(Json(ServerVersion { version, newer }))
}

#[cfg(test)]
mod tests {
    use super::newer;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(newer("0.11.0", "0.10.0"));
        assert!(newer("0.10.1", "0.10.0"));
        assert!(newer("1.0.0", "0.99.9"));
        assert!(!newer("0.10.0", "0.10.0"));
        assert!(!newer("0.9.9", "0.10.0"));
        assert!(!newer("latest", "0.10.0"));
    }
}
