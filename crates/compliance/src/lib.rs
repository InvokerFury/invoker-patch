//! What a framework asks for, and which data of the platform can be evidence
//! for it.
//!
//! Evidence never decides anything: a person judges whether a control is
//! implemented. The platform does not certify anybody.

mod catalogue;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Framework {
    PciDss,
    #[serde(rename = "iso_27001")]
    Iso27001,
}

/// What the platform can show by itself, from data that it really has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Collector {
    Accounts,
    AuditLog,
    Benchmarks,
    Capacity,
    Certificates,
    Changes,
    Incidents,
    Inventory,
    Monitoring,
    NetworkDevices,
    Patching,
    Risks,
    SecurityEvents,
    Vulnerabilities,
}

#[derive(Clone, Copy, Debug, Serialize, utoipa::ToSchema)]
pub struct Control {
    pub number: &'static str,
    /// In our words. The standard itself decides.
    pub title: &'static str,
    pub collectors: &'static [Collector],
}

impl Framework {
    pub const ALL: [Self; 2] = [Self::PciDss, Self::Iso27001];

    pub const fn id(self) -> &'static str {
        match self {
            Self::PciDss => "pci_dss",
            Self::Iso27001 => "iso_27001",
        }
    }

    /// The version that the catalogue follows. Another one is a new framework,
    /// so that earlier assessments keep their meaning.
    pub const fn version(self) -> &'static str {
        match self {
            Self::PciDss => "4.0.1",
            Self::Iso27001 => "2022",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::PciDss => "PCI DSS",
            Self::Iso27001 => "ISO/IEC 27001",
        }
    }

    /// Name and version as people write them.
    pub const fn edition(self) -> &'static str {
        match self {
            Self::PciDss => "PCI DSS 4.0.1",
            Self::Iso27001 => "ISO/IEC 27001:2022",
        }
    }

    pub const fn controls(self) -> &'static [Control] {
        match self {
            Self::PciDss => catalogue::PCI_DSS,
            Self::Iso27001 => catalogue::ISO_27001,
        }
    }

    pub fn control(self, number: &str) -> Option<&'static Control> {
        self.controls().iter().find(|c| c.number == number)
    }
}

impl Collector {
    /// The controls that it is evidence for, in every framework.
    pub fn controls(self) -> impl Iterator<Item = (Framework, &'static Control)> {
        Framework::ALL.into_iter().flat_map(move |f| {
            let mine = move |c: &&Control| c.collectors.contains(&self);
            f.controls().iter().filter(mine).map(move |c| (f, c))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_catalogues_are_complete() {
        let count = |f: Framework, start: &str| {
            let of = f.controls().iter().filter(|c| c.number.starts_with(start));
            of.count()
        };
        let families = [5, 3, 7, 2, 4, 5, 3, 6, 5, 7, 6, 10];
        for (i, n) in families.into_iter().enumerate() {
            assert_eq!(count(Framework::PciDss, &format!("{}.", i + 1)), n);
        }
        for (theme, n) in [("A.5.", 37), ("A.6.", 8), ("A.7.", 14), ("A.8.", 34)] {
            assert_eq!(count(Framework::Iso27001, theme), n, "{theme}");
        }
        assert_eq!(count(Framework::Iso27001, "A."), 93);
        assert_eq!(Framework::Iso27001.controls().len(), 93 + 23);
        for f in Framework::ALL {
            let numbers: HashSet<_> = f.controls().iter().map(|c| c.number).collect();
            assert_eq!(numbers.len(), f.controls().len());
            assert!(f.controls().iter().all(|c| c.title.len() <= 100));
        }
    }

    #[test]
    fn a_program_is_no_evidence_for_buildings_and_people() {
        for f in Framework::ALL {
            for c in f.controls() {
                let start = match f {
                    Framework::PciDss => c.number.starts_with("9."),
                    Framework::Iso27001 => {
                        c.number.starts_with("A.6.") || c.number.starts_with("A.7.")
                    }
                };
                assert!(!start || c.collectors.is_empty(), "{}", c.number);
            }
        }
        assert!(Collector::Accounts.controls().count() > 5);
    }
}
