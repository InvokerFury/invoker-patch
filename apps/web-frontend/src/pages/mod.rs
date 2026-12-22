pub mod account;
pub mod agent_updates;
pub mod audit;
pub mod compliance;
pub mod enrollment;
pub mod hosts;
pub mod integrations;
pub mod intel;
pub mod login;
pub mod notifications;
pub mod overview;
pub mod patching;
pub mod roles;
pub mod users;
pub mod vulns;

/// Format an RFC 3339 timestamp for tables: `2026-12-20 17:30`.
pub fn short_time(ts: &str) -> String {
    ts.get(..16)
        .map(|s| s.replace('T', " "))
        .unwrap_or_else(|| ts.to_owned())
}
