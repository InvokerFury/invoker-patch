//! Package inventory model shared by the agent and the server.
//!
//! Linux package versions must be compared with the package manager's own
//! rules ([`rpm::compare_evr`], [`dpkg::compare_versions`]); plain string or
//! semver comparison gives wrong answers (`1.10 > 1.9`, `1.0~rc1 < 1.0`).

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

pub mod diff;
pub mod dpkg;
pub mod modularity;
pub mod rpm;

pub use diff::{InventoryChange, diff};

/// Package format family, which decides version comparison semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageFormat {
    Rpm,
    Deb,
}

impl PackageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            PackageFormat::Rpm => "rpm",
            PackageFormat::Deb => "deb",
        }
    }
}

/// One installed package.
///
/// For RPM, `version` and `release` are separate and `epoch` is optional.
/// For Debian, `version` is the upstream version, `release` the Debian
/// revision (may be empty) and `epoch` the optional epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub epoch: Option<u32>,
    pub version: String,
    pub release: String,
    pub arch: String,
    /// Repository or archive the package came from, when known.
    #[serde(default)]
    pub repository: Option<String>,
    /// Unix timestamp of installation, when the package manager records it.
    #[serde(default)]
    pub installed_at: Option<i64>,
    /// Source package name (Debian `Source:`, RPM `SOURCERPM` without suffix).
    #[serde(default)]
    pub source_name: Option<String>,
    /// Source package version when it differs from the binary version
    /// (Debian binaries can carry their own epoch or a binNMU suffix).
    /// Distribution advisories list fixed *source* versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    /// RPM module stream the build belongs to, e.g. `nodejs:22`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
}

impl Package {
    /// Full version string in the format's native notation.
    pub fn evr(&self, format: PackageFormat) -> String {
        let epoch = self
            .epoch
            .filter(|e| *e > 0)
            .map(|e| format!("{e}:"))
            .unwrap_or_default();
        match (format, self.release.is_empty()) {
            (_, true) => format!("{epoch}{}", self.version),
            (PackageFormat::Rpm | PackageFormat::Deb, false) => {
                format!("{epoch}{}-{}", self.version, self.release)
            }
        }
    }

    /// Identity of a package slot on a host: name + architecture.
    pub fn key(&self) -> (&str, &str) {
        (&self.name, &self.arch)
    }

    pub fn compare_version(&self, other: &Package, format: PackageFormat) -> Ordering {
        match format {
            PackageFormat::Rpm => rpm::compare_evr(
                (self.epoch.unwrap_or(0), &self.version, Some(&self.release)),
                (
                    other.epoch.unwrap_or(0),
                    &other.version,
                    Some(&other.release),
                ),
            ),
            PackageFormat::Deb => dpkg::compare_parts(
                (self.epoch.unwrap_or(0), &self.version, &self.release),
                (other.epoch.unwrap_or(0), &other.version, &other.release),
            ),
        }
    }
}

/// Compare two full version strings of the given format.
pub fn compare(format: PackageFormat, a: &str, b: &str) -> Result<Ordering, VersionError> {
    match format {
        PackageFormat::Rpm => Ok(rpm::compare_evr_str(a, b)?),
        PackageFormat::Deb => Ok(dpkg::compare_versions(a, b)?),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VersionError {
    #[error("empty version")]
    Empty,
    #[error("invalid epoch `{0}`")]
    BadEpoch(String),
    #[error("version contains invalid character {0:?}")]
    BadChar(char),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(epoch: Option<u32>, v: &str, r: &str) -> Package {
        Package {
            name: "openssl".into(),
            epoch,
            version: v.into(),
            release: r.into(),
            arch: "x86_64".into(),
            repository: None,
            installed_at: None,
            source_name: None,
            source_version: None,
            module: None,
        }
    }

    #[test]
    fn evr_formatting() {
        assert_eq!(
            pkg(Some(1), "3.0.7", "27.el9").evr(PackageFormat::Rpm),
            "1:3.0.7-27.el9"
        );
        assert_eq!(
            pkg(None, "3.0.7", "27.el9").evr(PackageFormat::Rpm),
            "3.0.7-27.el9"
        );
        assert_eq!(pkg(Some(0), "1.2", "").evr(PackageFormat::Deb), "1.2");
    }

    #[test]
    fn package_comparison_uses_format_rules() {
        let a = pkg(None, "1.10", "1");
        let b = pkg(None, "1.9", "1");
        assert_eq!(a.compare_version(&b, PackageFormat::Rpm), Ordering::Greater);
        assert_eq!(a.compare_version(&b, PackageFormat::Deb), Ordering::Greater);
        assert_eq!(
            compare(PackageFormat::Deb, "1.0~rc1", "1.0"),
            Ok(Ordering::Less)
        );
    }
}
