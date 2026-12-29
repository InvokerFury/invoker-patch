pub mod account;
pub mod agent_updates;
pub mod ai;
pub mod aiops;
pub mod alert_limits;
pub mod applications;
pub mod approvals;
pub mod audit;
pub mod availability;
pub mod benchmarks;
pub mod checks;
pub mod compliance;
pub mod customers;
pub mod dashboard;
pub mod dependencies;
pub mod devices;
pub mod docker;
pub mod enrollment;
pub mod exceptions;
pub mod external;
pub mod fix;
pub mod frameworks;
pub mod history;
pub mod hosts;
pub mod integrations;
pub mod intel;
pub mod inventory;
pub mod login;
pub mod maintenance;
pub mod network;
pub mod notifications;
pub mod patch_schedules;
pub mod patching;
pub mod report_schedules;
pub mod restarts;
pub mod risks;
pub mod roles;
pub mod runbooks;
pub mod servers;
pub mod settings;
pub mod sso;
pub mod two_factor;
pub mod users;
pub mod vulns;

/// Format an RFC 3339 timestamp for tables: `2026-12-20 17:30`.
pub fn short_time(ts: &str) -> String {
    ts.get(..16)
        .map(|s| s.replace('T', " "))
        .unwrap_or_else(|| ts.to_owned())
}

/// Name of a distribution id from os-release.
pub fn distro_name(id: &str) -> String {
    match id {
        "rhel" => "Red Hat Enterprise Linux".into(),
        "rocky" => "Rocky Linux".into(),
        "almalinux" => "AlmaLinux".into(),
        "ol" => "Oracle Linux".into(),
        "centos" => "CentOS Stream".into(),
        "debian" => "Debian".into(),
        "ubuntu" => "Ubuntu".into(),
        other => crate::components::capital(other),
    }
}

/// Distributions the platform supports, as filter options.
pub fn distro_options() -> Vec<(String, String)> {
    let mut out = vec![(String::new(), "All systems".to_owned())];
    for id in [
        "rhel",
        "rocky",
        "almalinux",
        "ol",
        "centos",
        "debian",
        "ubuntu",
    ] {
        out.push((id.to_owned(), distro_name(id)));
    }
    out
}
