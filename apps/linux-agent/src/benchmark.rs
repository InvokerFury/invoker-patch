//! CIS benchmark scans with OpenSCAP.
//!
//! The host needs the `oscap` program and the SCAP Security Guide content of
//! its distribution, both installed by the administrator. The agent chooses
//! the content file and the profile name itself; a job only says which of the
//! known profiles to check. `oscap` runs without `--remediate` and without
//! `--fetch-remote-resources`, so it neither changes the host nor uses the
//! network.
//!
//! The scan runs in a transient unit of its own. Inside the units of the
//! agent, with their private `/tmp` and read-only paths, several rules about
//! mounts would see the sandbox and not the host.

use std::collections::HashMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use invoker_agent_protocol::OsInfo;
use invoker_agent_protocol::benchmark::{
    BenchmarkProfile, MAX_RULES, Rule, RuleResult, RuleSeverity, ScanReport, ScannerStatus,
};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::collect::os;
use crate::exec;

const CONTENT_DIR: &str = "/usr/share/xml/scap/ssg/content";
const AGENT: &str = "/usr/local/bin/invoker-agent";
const RESULT: &str = "/var/lib/invoker-agent/benchmark-scan.json";
/// Hosts with many files take long: some rules look at every one of them.
const SCAN_LIMIT: Duration = Duration::from_secs(3600);

/// Resource limits only. A sandbox would change what the rules see.
const UNIT: &[&str] = &[
    "--quiet",
    "--wait",
    "--collect",
    "--description=Invoker Patch: CIS benchmark scan",
    "--property=Nice=15",
    "--property=IOSchedulingClass=idle",
    "--property=MemoryMax=50%",
    "--property=RuntimeMaxSec=3700",
    "--property=UMask=0077",
    AGENT,
    "benchmark-scan",
    "--out",
    RESULT,
];

/// Content files that fit the operating system, the best one first.
fn content_names(os: &OsInfo) -> Vec<String> {
    let major = os.version_id.split('.').next().unwrap_or_default();
    let products = match os.id.as_str() {
        "rhel" => vec![format!("rhel{major}")],
        "rocky" => vec![format!("rl{major}")],
        "almalinux" => vec![format!("almalinux{major}")],
        "centos" => vec![format!("cs{major}"), format!("centos{major}")],
        "ol" => vec![format!("ol{major}")],
        "fedora" => vec!["fedora".to_owned()],
        "debian" => vec![format!("debian{major}")],
        "ubuntu" => vec![format!("ubuntu{}", os.version_id.replace('.', ""))],
        _ => vec![],
    };
    products.iter().map(|p| format!("ssg-{p}-ds.xml")).collect()
}

fn content() -> Option<PathBuf> {
    content_names(&os::read_os_release())
        .iter()
        .map(|n| Path::new(CONTENT_DIR).join(n))
        .find(|p| p.is_file())
}

/// What a scan needs and this host has.
pub fn status() -> ScannerStatus {
    ScannerStatus {
        openscap: exec::which("oscap").is_some(),
        content: content().and_then(|p| Some(p.file_name()?.to_str()?.to_owned())),
    }
}

/// The names of a profile in RHEL-like, and in Debian and Ubuntu content.
fn profile_names(p: BenchmarkProfile) -> [&'static str; 2] {
    match p {
        BenchmarkProfile::CisLevel1Server => ["cis_server_l1", "cis_level1_server"],
        BenchmarkProfile::CisLevel2Server => ["cis", "cis_level2_server"],
    }
}

const PROFILE_PREFIX: &str = "xccdf_org.ssgproject.content_profile_";
const RULE_PREFIX: &str = "xccdf_org.ssgproject.content_rule_";

fn profile_id(content: &Path, p: BenchmarkProfile) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(content)
        .with_context(|| format!("reading {}", content.display()))?;
    profile_names(p)
        .iter()
        .map(|n| format!("{PROFILE_PREFIX}{n}"))
        .find(|id| text.contains(&format!("Profile id=\"{id}\"")))
        .with_context(|| format!("{} has no CIS profile of this level", content.display()))
}

/// Run a scan for a verified job.
pub async fn run(profile: BenchmarkProfile) -> anyhow::Result<ScanReport> {
    let installed = std::env::current_exe().is_ok_and(|p| p == Path::new(AGENT));
    if !(installed && Path::new("/run/systemd/system").is_dir()) {
        return tokio::task::spawn_blocking(move || scan(profile, &std::env::temp_dir()))
            .await
            .context("the scan ended abnormally")?;
    }
    // Never take the result of an earlier scan for this one.
    match std::fs::remove_file(RESULT) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).context("removing the old result");
        }
        _ => {}
    }
    let mut args = UNIT.to_vec();
    args.push(profile.as_str());
    let out = exec::run("systemd-run", &args, SCAN_LIMIT + Duration::from_secs(300)).await?;
    let result = std::fs::read(RESULT);
    let _ = std::fs::remove_file(RESULT);
    match result {
        Ok(json) => serde_json::from_slice::<Result<ScanReport, String>>(&json)
            .context("reading the result of the scan")?
            .map_err(anyhow::Error::msg),
        Err(_) => bail!("the scan {}", out.failure()),
    }
}

/// The transient unit: scan, and write the report or the reason it failed.
pub fn scan_to_file(profile: &str, out: &Path) -> anyhow::Result<()> {
    let profile = BenchmarkProfile::parse(profile).context("unknown profile")?;
    let dir = out.parent().context("no directory")?;
    let result = scan(profile, dir).map_err(|e| format!("{e:#}"));
    std::fs::write(out, serde_json::to_vec(&result)?)
        .with_context(|| format!("writing {}", out.display()))
}

/// A directory of its own that is removed again, also after an error.
struct Scratch(PathBuf);

impl Scratch {
    fn new(base: &Path) -> anyhow::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = base.join(format!("invoker-scan-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scan(profile: BenchmarkProfile, base: &Path) -> anyhow::Result<ScanReport> {
    let oscap = exec::which("oscap").context("OpenSCAP (oscap) is not installed")?;
    let content = content().context("no SCAP Security Guide content for this system")?;
    let id = profile_id(&content, profile)?;
    let scratch = Scratch::new(base)?;
    let (results, errors) = (scratch.0.join("results.xml"), scratch.0.join("errors.txt"));
    let mut child = std::process::Command::new(oscap)
        .args(["xccdf", "eval", "--profile", &id, "--results"])
        .arg(&results)
        .arg(&content)
        .env_clear()
        .env("PATH", exec::SEARCH_PATH)
        .env("LC_ALL", "C")
        .current_dir(&scratch.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&errors)?)
        .spawn()
        .context("starting oscap")?;
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if started.elapsed() > SCAN_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "the scan took longer than {} minutes",
                SCAN_LIMIT.as_secs() / 60
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    // 2: at least one rule did not pass.
    if !matches!(status.code(), Some(0 | 2)) {
        let text = std::fs::read(&errors).unwrap_or_default();
        bail!(
            "oscap failed ({status}): {}",
            exec::last_line(&String::from_utf8_lossy(&text))
        );
    }
    let file = std::fs::File::open(&results).context("oscap wrote no results")?;
    let report = parse(profile, std::io::BufReader::new(file))?;
    if report.rules.is_empty() {
        bail!("no rule of {} applies to this system", content.display());
    }
    Ok(report)
}

#[derive(Default)]
struct Known {
    title: String,
    section: Option<String>,
}

enum Text {
    None,
    Benchmark,
    Title,
    Section,
    Result,
    Score,
}

fn attr(e: &BytesStart<'_>, name: &str) -> Option<String> {
    let a = e.try_get_attribute(name).ok().flatten()?;
    let v = a
        .normalized_value(quick_xml::XmlVersion::Explicit1_0)
        .ok()?;
    Some(v.into_owned())
}

/// One line of printable text, at most `max` characters.
fn line(s: &str, max: usize) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Read an XCCDF result file: the rules first, then what the scan found.
fn parse(profile: BenchmarkProfile, input: impl BufRead) -> anyhow::Result<ScanReport> {
    let mut xml = Reader::from_reader(input);
    let mut buf = Vec::new();
    let mut known: HashMap<String, Known> = HashMap::new();
    let mut report = ScanReport {
        profile,
        benchmark: String::new(),
        content_version: String::new(),
        score: 0.0,
        not_applicable: 0,
        rules: vec![],
    };
    // Rule definition, or result, being read; and where its text goes.
    let mut rule: Option<(String, Known)> = None;
    let mut current: Option<(String, RuleSeverity)> = None;
    let mut target = Text::None;
    let mut text = String::new();
    let mut path: Vec<String> = vec![];
    let mut scored = false;
    loop {
        let ev = xml
            .read_event_into(&mut buf)
            .context("reading the results")?;
        match ev {
            Event::Start(ref e) => {
                let name = e.local_name().as_ref().to_owned();
                let parent = path.last().map(String::as_str).unwrap_or_default();
                match (parent, name.as_str()) {
                    (_, "Rule") => rule = attr(e, "id").map(|id| (id, Known::default())),
                    ("Rule", "title") => target = Text::Title,
                    ("Rule", "reference")
                        if attr(e, "href").is_some_and(|h| {
                            h.starts_with("https://www.cisecurity.org/benchmark/")
                        }) =>
                    {
                        target = Text::Section;
                    }
                    ("Benchmark", "title") => target = Text::Benchmark,
                    (_, "TestResult") => {
                        report.content_version = line(&attr(e, "version").unwrap_or_default(), 60);
                    }
                    ("TestResult", "rule-result") => {
                        let severity = match attr(e, "severity").as_deref() {
                            Some("high") => RuleSeverity::High,
                            Some("medium") => RuleSeverity::Medium,
                            Some("low" | "info") => RuleSeverity::Low,
                            _ => RuleSeverity::Unknown,
                        };
                        current = attr(e, "idref").map(|id| (id, severity));
                    }
                    ("rule-result", "result") => target = Text::Result,
                    ("TestResult", "score") => target = Text::Score,
                    _ => {}
                }
                path.push(name);
            }
            Event::Text(ref t) if !matches!(target, Text::None) && text.len() < 4096 => {
                text.push_str(&t.xml10_content());
            }
            Event::GeneralRef(ref r) if !matches!(target, Text::None) => {
                let c = if r.is_char_ref() {
                    r.resolve_char_ref().ok().flatten()
                } else {
                    match &**r {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => None,
                    }
                };
                text.extend(c);
            }
            Event::End(ref e) => {
                path.pop();
                let name = e.local_name();
                match (&target, name.as_ref()) {
                    (Text::Title, "title") => {
                        if let Some((_, k)) = &mut rule {
                            k.title = line(&text, 250);
                        }
                    }
                    (Text::Section, "reference") => {
                        if let Some((_, k)) = &mut rule {
                            k.section.get_or_insert_with(|| line(&text, 30));
                        }
                    }
                    (Text::Benchmark, "title") => report.benchmark = line(&text, 120),
                    (Text::Score, "score") => {
                        report.score = text.trim().parse().context("the score is not a number")?;
                        scored = true;
                    }
                    (Text::Result, "result") => {
                        let result = match text.trim() {
                            "pass" | "fixed" => Some(RuleResult::Pass),
                            "fail" => Some(RuleResult::Fail),
                            "error" | "unknown" | "notchecked" => Some(RuleResult::Unclear),
                            "notapplicable" => {
                                report.not_applicable += 1;
                                None
                            }
                            // Not part of the profile, or information only.
                            _ => None,
                        };
                        if let (Some(result), Some((id, severity))) = (result, current.take()) {
                            let k = known.remove(&id).unwrap_or_default();
                            let short = id.strip_prefix(RULE_PREFIX).unwrap_or(&id).to_owned();
                            report.rules.push(Rule {
                                title: if k.title.is_empty() {
                                    short.clone()
                                } else {
                                    k.title
                                },
                                id: short,
                                section: k.section.filter(|s| !s.is_empty()),
                                severity,
                                result,
                            });
                        }
                    }
                    (Text::None, "Rule") => {
                        if let Some((id, k)) = rule.take() {
                            known.insert(id, k);
                        }
                        buf.clear();
                        continue;
                    }
                    // Any other element, also one inside the text being read.
                    _ => {
                        buf.clear();
                        continue;
                    }
                }
                target = Text::None;
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    if !scored {
        bail!("the result file has no score");
    }
    if report.rules.len() > MAX_RULES {
        bail!("more than {MAX_RULES} rules");
    }
    report.score = report.score.clamp(0.0, 100.0);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_is_chosen_for_the_system() {
        let names = |id: &str, version: &str| {
            content_names(&OsInfo {
                id: id.into(),
                version_id: version.into(),
                ..Default::default()
            })
        };
        assert_eq!(names("rocky", "9.5"), ["ssg-rl9-ds.xml"]);
        assert_eq!(names("ubuntu", "24.04"), ["ssg-ubuntu2404-ds.xml"]);
        assert_eq!(names("debian", "12"), ["ssg-debian12-ds.xml"]);
        assert_eq!(names("centos", "9").len(), 2);
        assert!(names("arch", "").is_empty());
    }

    const RESULTS: &str = r#"<?xml version="1.0"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b">
  <title>Guide to the Secure Configuration of
     Example &amp; Co</title>
  <Profile id="p"><title>CIS</title></Profile>
  <Group id="g"><title>SSH</title>
    <Rule id="xccdf_org.ssgproject.content_rule_root_login" severity="medium">
      <title>Disable <sub idref="x"/>SSH Root &lt;Login&gt;</title>
      <description>Text <pre>PermitRootLogin</pre></description>
      <reference href="https://www.cisecurity.org/benchmark/ubuntu_linux/">5.1.20</reference>
      <reference href="https://www.cisecurity.org/controls/">4</reference>
      <fix>rm -rf /</fix>
    </Rule>
    <Rule id="xccdf_org.ssgproject.content_rule_other"><title>Other</title></Rule>
    <Rule id="xccdf_org.ssgproject.content_rule_by_hand"><title>By hand</title></Rule>
    <Rule id="xccdf_org.ssgproject.content_rule_away"><title>Away</title></Rule>
  </Group>
  <TestResult version="0.1.80" id="t">
    <title>OSCAP Scan Result</title>
    <rule-result idref="xccdf_org.ssgproject.content_rule_root_login" severity="high">
      <result>fail</result>
      <check system="s"><check-content-ref name="n" href="h"/></check>
    </rule-result>
    <rule-result idref="xccdf_org.ssgproject.content_rule_other" severity="low"><result>pass</result></rule-result>
    <rule-result idref="xccdf_org.ssgproject.content_rule_by_hand"><result>notchecked</result></rule-result>
    <rule-result idref="xccdf_org.ssgproject.content_rule_away"><result>notapplicable</result></rule-result>
    <rule-result idref="xccdf_org.ssgproject.content_rule_unselected"><result>notselected</result></rule-result>
    <score system="urn:xccdf:scoring:default" maximum="100.000000">74.026855</score>
  </TestResult>
</Benchmark>"#;

    #[test]
    fn results_are_read_with_title_and_section() {
        let r = parse(BenchmarkProfile::CisLevel1Server, RESULTS.as_bytes()).expect("report");
        assert_eq!(r.validate(), Ok(()));
        assert_eq!(
            r.benchmark,
            "Guide to the Secure Configuration of Example & Co"
        );
        assert_eq!(
            (r.content_version.as_str(), r.not_applicable),
            ("0.1.80", 1)
        );
        assert!((r.score - 74.026855).abs() < 1e-9);
        assert_eq!(r.rules.len(), 3);
        assert_eq!(
            r.rules[0],
            Rule {
                id: "root_login".into(),
                title: "Disable SSH Root <Login>".into(),
                section: Some("5.1.20".into()),
                severity: RuleSeverity::High,
                result: RuleResult::Fail,
            }
        );
        assert_eq!(r.rules[1].result, RuleResult::Pass);
        assert_eq!(r.rules[2].result, RuleResult::Unclear);
    }

    #[test]
    fn incomplete_results_are_an_error() {
        let cut = &RESULTS[..RESULTS.find("<score").expect("score")];
        assert!(parse(BenchmarkProfile::CisLevel1Server, cut.as_bytes()).is_err());
        assert!(parse(BenchmarkProfile::CisLevel1Server, "<Benchmark/>".as_bytes()).is_err());
    }
}
