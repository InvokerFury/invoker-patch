//! Role-based access control model.
//!
//! [`Permission`] is the single source of truth for permission codes. The
//! database seeds the same codes (see `migrations/`), and an integration test
//! asserts both lists stay identical. Authorisation decisions are always made
//! server-side with a [`PermissionSet`] loaded from the database.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

macro_rules! permissions {
    ($( $variant:ident => $code:literal, $desc:literal; )+) => {
        /// A single grantable capability.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, utoipa::ToSchema)]
        pub enum Permission {
            $(
                #[serde(rename = $code)]
                #[doc = $desc]
                $variant,
            )+
        }

        impl Permission {
            pub const ALL: &'static [Permission] = &[$(Permission::$variant),+];

            pub const fn code(self) -> &'static str {
                match self { $(Permission::$variant => $code),+ }
            }

            pub const fn description(self) -> &'static str {
                match self { $(Permission::$variant => $desc),+ }
            }
        }

        impl FromStr for Permission {
            type Err = UnknownPermission;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($code => Ok(Permission::$variant),)+
                    other => Err(UnknownPermission(other.to_owned())),
                }
            }
        }
    };
}

permissions! {
    UsersRead => "users.read", "View user accounts";
    UsersWrite => "users.write", "Create, update and disable user accounts";
    RolesRead => "roles.read", "View roles and permissions";
    RolesWrite => "roles.write", "Create and modify custom roles";
    AuditRead => "audit.read", "View the audit log";
    SettingsRead => "settings.read", "View platform settings";
    SettingsWrite => "settings.write", "Change platform settings and secrets";
    HostsRead => "hosts.read", "View hosts and agent status";
    HostsWrite => "hosts.write", "Edit host metadata, groups and criticality";
    AgentsEnroll => "agents.enroll", "Create enrollment tokens and revoke agents";
    AgentsUpdate => "agents.update", "Publish signed agent releases and roll out agent updates";
    InventoryRead => "inventory.read", "View package inventory";
    MetricsRead => "metrics.read", "View resource metrics of hosts";
    CvesRead => "cves.read", "View CVE intelligence and source status";
    CvesSync => "cves.sync", "Trigger CVE source synchronization";
    VulnerabilitiesRead => "vulnerabilities.read", "View vulnerability assessments";
    VulnerabilitiesTriage => "vulnerabilities.triage", "Accept risk or change triage status";
    BenchmarksScan => "benchmarks.scan", "Start CIS benchmark scans and set their schedule";
    PatchesRead => "patches.read", "View patch jobs and history";
    PatchesPlan => "patches.plan", "Create patch plans and dry-runs";
    PatchesApprove => "patches.approve", "Approve patch jobs";
    PatchesExecute => "patches.execute", "Execute approved patch jobs";
    RebootAuthorize => "reboot.authorize", "Authorize host reboots";
    MaintenanceWrite => "maintenance.write", "Manage maintenance windows, maintenance periods and patch policies";
    PoliciesRead => "policies.read", "View action policies and the record of decisions";
    PoliciesWrite => "policies.write", "Create, change and approve action policies";
    NotificationsRead => "notifications.read", "View notifications and delivery history";
    NotificationsWrite => "notifications.write", "Manage channels and alert rules";
    ReportsRead => "reports.read", "View and export reports";
    FrameworksWrite => "frameworks.write", "Judge controls of security frameworks, and manage evidence for them";
    TenantsWrite => "tenants.write", "Add, rename and pause the customers of the installation";
    RunbooksRead => "runbooks.read", "View runbooks, their runs and what they printed";
    RunbooksWrite => "runbooks.write", "Create, change and delete runbooks";
    RunbooksRun => "runbooks.run", "Start runbooks that only read, and ask for those that change a host";
    RunbooksApprove => "runbooks.approve", "Approve runbooks that change a host";
    SecurityEventsRead => "security_events.read", "Search security events";
    SecuritySourcesWrite => "security_sources.write", "Manage what sends security events";
    IncidentsWrite => "incidents.write", "Work on security incidents: assign, comment, close, mute rules";
    IntegrationsWrite => "integrations.write", "Configure external integrations";
    AiUse => "ai.use", "Ask the AI about what the user may see";
    AiWrite => "ai.write", "Turn AI on, and manage its providers and limits";
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("unknown permission `{0}`")]
pub struct UnknownPermission(pub String);

/// Built-in roles shipped with the platform. Custom roles are stored in the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinRole {
    Administrator,
    SecurityAnalyst,
    PatchOperator,
    Auditor,
}

impl BuiltinRole {
    pub const ALL: &'static [BuiltinRole] = &[
        BuiltinRole::Administrator,
        BuiltinRole::SecurityAnalyst,
        BuiltinRole::PatchOperator,
        BuiltinRole::Auditor,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            BuiltinRole::Administrator => "administrator",
            BuiltinRole::SecurityAnalyst => "security_analyst",
            BuiltinRole::PatchOperator => "patch_operator",
            BuiltinRole::Auditor => "auditor",
        }
    }

    pub fn permissions(self) -> PermissionSet {
        use Permission::*;
        let list: &[Permission] = match self {
            BuiltinRole::Administrator => Permission::ALL,
            BuiltinRole::SecurityAnalyst => &[
                HostsRead,
                InventoryRead,
                MetricsRead,
                CvesRead,
                CvesSync,
                VulnerabilitiesRead,
                VulnerabilitiesTriage,
                BenchmarksScan,
                PatchesRead,
                PatchesPlan,
                PoliciesRead,
                NotificationsRead,
                ReportsRead,
                FrameworksWrite,
                RunbooksRead,
                RunbooksRun,
                SecurityEventsRead,
                IncidentsWrite,
                AiUse,
            ],
            BuiltinRole::PatchOperator => &[
                HostsRead,
                InventoryRead,
                MetricsRead,
                CvesRead,
                VulnerabilitiesRead,
                BenchmarksScan,
                PatchesRead,
                PatchesPlan,
                PatchesExecute,
                PoliciesRead,
                NotificationsRead,
                RunbooksRead,
                RunbooksRun,
                AiUse,
            ],
            BuiltinRole::Auditor => &[
                UsersRead,
                RolesRead,
                AuditRead,
                SettingsRead,
                SecurityEventsRead,
                HostsRead,
                InventoryRead,
                MetricsRead,
                CvesRead,
                VulnerabilitiesRead,
                PatchesRead,
                PoliciesRead,
                NotificationsRead,
                ReportsRead,
            ],
        };
        list.iter().copied().collect()
    }
}

/// The effective permissions of a principal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionSet(BTreeSet<Permission>);

impl PermissionSet {
    pub fn contains(&self, p: Permission) -> bool {
        self.0.contains(&p)
    }

    pub fn contains_all(&self, ps: &[Permission]) -> bool {
        ps.iter().all(|p| self.contains(*p))
    }

    /// Returns `Err` naming the first missing permission.
    pub fn require(&self, p: Permission) -> Result<(), Forbidden> {
        if self.contains(p) {
            Ok(())
        } else {
            Err(Forbidden(p))
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = Permission> + '_ {
        self.0.iter().copied()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Build a set from database codes, ignoring codes unknown to this build
    /// (they can exist briefly during rolling upgrades).
    pub fn from_codes<I, S>(codes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        codes
            .into_iter()
            .filter_map(|c| c.as_ref().parse().ok())
            .collect()
    }

    /// True when every permission in `other` is also held by `self`.
    /// Used to stop users granting permissions they do not hold themselves.
    pub fn is_superset_of(&self, other: &PermissionSet) -> bool {
        other.0.is_subset(&self.0)
    }
}

impl FromIterator<Permission> for PermissionSet {
    fn from_iter<T: IntoIterator<Item = Permission>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("missing permission `{0}`")]
pub struct Forbidden(pub Permission);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_are_unique() {
        let mut seen = BTreeSet::new();
        for p in Permission::ALL {
            assert_eq!(p.code().parse::<Permission>(), Ok(*p));
            assert!(seen.insert(p.code()), "duplicate code {}", p.code());
            assert!(!p.description().is_empty());
        }
    }

    #[test]
    fn unknown_code_is_error() {
        assert!("root.everything".parse::<Permission>().is_err());
    }

    #[test]
    fn administrator_has_everything() {
        assert_eq!(
            BuiltinRole::Administrator.permissions().len(),
            Permission::ALL.len()
        );
    }

    #[test]
    fn auditor_is_read_only() {
        for p in BuiltinRole::Auditor.permissions().iter() {
            assert!(p.code().ends_with(".read"), "{p} is not read-only");
        }
    }

    #[test]
    fn operator_cannot_approve_or_reboot() {
        let ops = BuiltinRole::PatchOperator.permissions();
        assert!(ops.require(Permission::PatchesExecute).is_ok());
        assert_eq!(
            ops.require(Permission::PatchesApprove),
            Err(Forbidden(Permission::PatchesApprove))
        );
        assert!(!ops.contains(Permission::RebootAuthorize));
        assert!(!ops.contains(Permission::UsersWrite));
    }

    #[test]
    fn superset_check_prevents_escalation() {
        let analyst = BuiltinRole::SecurityAnalyst.permissions();
        let admin = BuiltinRole::Administrator.permissions();
        assert!(admin.is_superset_of(&analyst));
        assert!(!analyst.is_superset_of(&admin));
    }

    #[test]
    fn from_codes_ignores_unknown() {
        let set = PermissionSet::from_codes(["users.read", "bogus"]);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn serializes_as_code() {
        let json = serde_json::to_string(&Permission::PatchesApprove).expect("ser");
        assert_eq!(json, "\"patches.approve\"");
    }
}
