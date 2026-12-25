//! CIS benchmark scans with OpenSCAP. A scan only checks and reports: there
//! is no operation, and no option, that changes a host to pass a rule.

use serde::{Deserialize, Serialize};

use crate::{ValidationError, check_text, invalid};

pub const MAX_RULES: usize = 3_000;

/// The profiles an agent can be asked to check. The agent maps them to the
/// names its installed content uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkProfile {
    CisLevel1Server,
    CisLevel2Server,
}

impl BenchmarkProfile {
    pub const ALL: &'static [Self] = &[Self::CisLevel1Server, Self::CisLevel2Server];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::CisLevel1Server => "cis_level1_server",
            Self::CisLevel2Server => "cis_level2_server",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.as_str() == s)
    }
}

/// Whether a host can run a scan, reported with the inventory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerStatus {
    /// The `oscap` program is installed.
    pub openscap: bool,
    /// Installed benchmark content for this operating system (file name).
    pub content: Option<String>,
}

impl ScannerStatus {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.content
            .as_deref()
            .map_or(Ok(()), |c| check_text("scanner.content", c, 128))
    }
}

/// Outcome of one rule. Rules that do not apply to the host are only counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleResult {
    Pass,
    Fail,
    /// The check could not tell, or has to be done by a person.
    Unclear,
}

impl RuleResult {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleResult::Pass => "pass",
            RuleResult::Fail => "fail",
            RuleResult::Unclear => "unclear",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSeverity {
    High,
    Medium,
    Low,
    Unknown,
}

impl RuleSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleSeverity::High => "high",
            RuleSeverity::Medium => "medium",
            RuleSeverity::Low => "low",
            RuleSeverity::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Short id of the content, such as `sshd_disable_root_login`.
    pub id: String,
    pub title: String,
    /// Section of the CIS benchmark, such as `5.1.20`, when the content has it.
    pub section: Option<String>,
    pub severity: RuleSeverity,
    pub result: RuleResult,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub profile: BenchmarkProfile,
    /// Title of the benchmark content, naming the operating system.
    pub benchmark: String,
    pub content_version: String,
    /// 0 to 100, as OpenSCAP computes it.
    pub score: f64,
    pub not_applicable: u32,
    pub rules: Vec<Rule>,
}

impl ScanReport {
    pub fn count(&self, r: RuleResult) -> usize {
        self.rules.iter().filter(|x| x.result == r).count()
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        check_text("scan.benchmark", &self.benchmark, 256)?;
        check_text("scan.content_version", &self.content_version, 64)?;
        if !(0.0..=100.0).contains(&self.score) {
            return Err(invalid("scan.score", "not between 0 and 100"));
        }
        if self.rules.len() > MAX_RULES || self.not_applicable > 100_000 {
            return Err(invalid("scan.rules", "too many"));
        }
        let mut seen = std::collections::HashSet::new();
        for r in &self.rules {
            let ok = !r.id.is_empty()
                && r.id.len() <= 200
                && r.id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
            if !ok || !seen.insert(r.id.as_str()) {
                return Err(invalid("scan.rules.id", "invalid or repeated"));
            }
            check_text("scan.rules.title", &r.title, 512)?;
            if let Some(s) = &r.section {
                check_text("scan.rules.section", s, 32)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_are_validated() {
        let rule = Rule {
            id: "sshd_disable_root_login".into(),
            title: "Disable SSH Root Login".into(),
            section: Some("5.1.20".into()),
            severity: RuleSeverity::Medium,
            result: RuleResult::Fail,
        };
        let ok = ScanReport {
            profile: BenchmarkProfile::CisLevel1Server,
            benchmark: "Guide".into(),
            content_version: "0.1.80".into(),
            score: 74.0,
            not_applicable: 3,
            rules: vec![rule.clone()],
        };
        assert_eq!(ok.validate(), Ok(()));
        let with = |f: fn(&mut ScanReport)| {
            let mut r = ok.clone();
            f(&mut r);
            r.validate().is_err()
        };
        assert!(with(|r| r.score = f64::NAN));
        assert!(with(|r| r.score = 101.0));
        assert!(with(|r| r.rules[0].id = "a b".into()));
        assert!(with(|r| r.rules[0].title = "a\nb".into()));
        assert!(with(|r| r.rules.push(r.rules[0].clone())));
        assert!(with(|r| r.benchmark = "x".repeat(300)));
        for p in BenchmarkProfile::ALL {
            assert_eq!(BenchmarkProfile::parse(p.as_str()), Some(*p));
            assert_eq!(
                serde_json::to_value(p).expect("json"),
                serde_json::json!(p.as_str())
            );
        }
    }
}
