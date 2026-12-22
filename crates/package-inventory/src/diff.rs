//! Inventory diffing between two snapshots of a host.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::Serialize;

use crate::{Package, PackageFormat};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum InventoryChange {
    Added {
        package: Package,
    },
    Removed {
        package: Package,
    },
    Upgraded {
        from: Package,
        to: Package,
    },
    Downgraded {
        from: Package,
        to: Package,
    },
    /// Same version, different metadata (e.g. repository or install time).
    Reinstalled {
        from: Package,
        to: Package,
    },
}

/// Compute changes from `old` to `new`, keyed by (name, arch). Several
/// versions of the same name+arch (e.g. installonly kernels) are matched by
/// exact EVR first; leftovers are reported as added/removed.
pub fn diff(format: PackageFormat, old: &[Package], new: &[Package]) -> Vec<InventoryChange> {
    let group = |list: &[Package]| {
        let mut m: BTreeMap<(String, String), Vec<Package>> = BTreeMap::new();
        for p in list {
            m.entry((p.name.clone(), p.arch.clone()))
                .or_default()
                .push(p.clone());
        }
        m
    };
    let mut old_g = group(old);
    let new_g = group(new);
    let mut out = Vec::new();

    for (key, mut news) in new_g {
        let mut olds = old_g.remove(&key).unwrap_or_default();
        // Exact version matches first.
        news.retain(|n| {
            match olds
                .iter()
                .position(|o| o.compare_version(n, format) == Ordering::Equal)
            {
                Some(pos) => {
                    let o = olds.remove(pos);
                    if o.repository != n.repository || o.installed_at != n.installed_at {
                        out.push(InventoryChange::Reinstalled {
                            from: o,
                            to: n.clone(),
                        });
                    }
                    false
                }
                None => true,
            }
        });
        // Pair remaining one-to-one as version changes.
        if olds.len() == 1 && news.len() == 1 {
            let (o, n) = (olds.remove(0), news.remove(0));
            out.push(match n.compare_version(&o, format) {
                Ordering::Less => InventoryChange::Downgraded { from: o, to: n },
                _ => InventoryChange::Upgraded { from: o, to: n },
            });
        }
        out.extend(
            olds.into_iter()
                .map(|package| InventoryChange::Removed { package }),
        );
        out.extend(
            news.into_iter()
                .map(|package| InventoryChange::Added { package }),
        );
    }
    for (_, olds) in old_g {
        out.extend(
            olds.into_iter()
                .map(|package| InventoryChange::Removed { package }),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, v: &str, r: &str) -> Package {
        Package {
            name: name.into(),
            epoch: None,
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
    fn detects_all_change_kinds() {
        let old = vec![
            p("openssl", "3.0.7", "24.el9"),
            p("bash", "5.1.8", "9.el9"),
            p("vim", "8.2", "1"),
            p("curl", "7.76.1", "29.el9"),
        ];
        let new = vec![
            p("openssl", "3.0.7", "27.el9"),
            p("bash", "5.1.8", "9.el9"),
            p("vim", "8.1", "1"),
            p("git", "2.43.5", "1.el9"),
        ];
        let changes = diff(PackageFormat::Rpm, &old, &new);
        assert_eq!(changes.len(), 4);
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, InventoryChange::Upgraded { to, .. } if to.name == "openssl"))
        );
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, InventoryChange::Downgraded { to, .. } if to.name == "vim"))
        );
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, InventoryChange::Added { package } if package.name == "git"))
        );
        assert!(
            changes.iter().any(
                |c| matches!(c, InventoryChange::Removed { package } if package.name == "curl")
            )
        );
    }

    #[test]
    fn multiple_kernels_are_matched_by_version() {
        let old = vec![
            p("kernel", "5.14.0", "427.13.1.el9_4"),
            p("kernel", "5.14.0", "427.20.1.el9_4"),
        ];
        let new = vec![
            p("kernel", "5.14.0", "427.20.1.el9_4"),
            p("kernel", "5.14.0", "427.40.1.el9_4"),
        ];
        let changes = diff(PackageFormat::Rpm, &old, &new);
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert!(matches!(&changes[0], InventoryChange::Upgraded { from, to }
            if from.release == "427.13.1.el9_4" && to.release == "427.40.1.el9_4"));
    }

    #[test]
    fn unchanged_inventory_produces_no_changes() {
        let inv = vec![p("a", "1", "1"), p("b", "2", "1")];
        assert!(diff(PackageFormat::Deb, &inv, &inv).is_empty());
    }
}
