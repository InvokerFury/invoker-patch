//! Everything that reads data from outside, as functions that take any bytes.
//!
//! A target fails by panicking: because the reader panicked, or because what
//! it accepted breaks a promise that others rely on, such as a length limit.
//! The test of this crate changes good examples at random and runs with the
//! other tests. The same targets run under a coverage-guided fuzzer, see
//! `docs/security/testing.md`.

use std::cmp::Ordering;

use invoker_agent_protocol as agent;
use invoker_ai::provider::{Kind, read_reply};
use invoker_cve_intelligence::{epss, kev, nvd, oracle, osv};
use invoker_external_checks::{Target as Check, end_in_whois, host_name};
use invoker_integrations::{wazuh as wazuh_api, zabbix};
use invoker_package_inventory::{PackageFormat, compare};
use invoker_reporting::logo::Logo;
use invoker_reporting::{Brand, Column, Report, csv_cell, safe_filename, to_csv, to_pdf};
use invoker_security_events::{MAX_RAW, MAX_TITLE, SecurityEvent, json, suricata, syslog, wazuh};
use serde_json::Value;
use time::{OffsetDateTime, UtcOffset};

pub struct Target {
    pub name: &'static str,
    /// Whether a reader accepted it.
    pub run: fn(&[u8]) -> bool,
    /// Good input, from which the tests make bad input.
    examples: &'static [&'static str],
}

/// A PNG file of one pixel.
const PNG: &[u8] =
    b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89\
    \0\0\0\rIDATx\x9cc\xf8\xcf\xc0\xf0\x1f\0\x05\0\x01\xff\x89\x99=\x1d\0\0\0\0IEND\xaeB`\x82";

impl Target {
    pub fn examples(&self) -> Vec<Vec<u8>> {
        match self.name {
            "logo" => vec![PNG.to_vec()],
            _ => self
                .examples
                .iter()
                .map(|e| e.as_bytes().to_vec())
                .collect(),
        }
    }
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "syslog",
        run: syslog_line,
        examples: &[
            "<34>1 2026-12-27T10:00:00.003Z web01 sshd 4711 ID47 [a@1 b=\"c\"] Failed password for root from 192.0.2.7 port 22 ssh2",
            "<38>Dec 27 10:00:00 web01 sshd[4711]: Accepted publickey for alice from 2001:db8::7 port 50022 ssh2",
            "<134>date=2026-12-27 time=10:00:00 devname=\"fw\" type=\"utm\" subtype=\"ips\" srcip=192.0.2.7 dstip=198.51.100.9 action=\"dropped\" msg=\"attack\"",
        ],
    },
    Target {
        name: "events",
        run: events,
        examples: &[
            r#"{"timestamp":"2026-12-27T10:00:00.000+0000","rule":{"level":10,"description":"sshd: brute force","id":"5712","mitre":{"id":["T1110"]}},"agent":{"id":"001","name":"web01"},"data":{"srcip":"192.0.2.7","srcuser":"root"},"id":"1.2","full_log":"x"}"#,
            r#"{"timestamp":"2026-12-27T10:00:00.000000+0000","flow_id":1,"event_type":"alert","src_ip":"192.0.2.7","src_port":1,"dest_ip":"198.51.100.9","dest_port":443,"alert":{"action":"allowed","signature_id":2001,"signature":"ET SCAN","severity":2}}"#,
            r#"{"time":"2026-12-27T10:00:00Z","title":"Login failed","host":"web01","severity":"high","source_ip":"192.0.2.7","user":"alice","password":"x"}"#,
        ],
    },
    Target {
        name: "feeds",
        run: feeds,
        examples: &[
            r#"{"title":"KEV","catalogVersion":"2026.12.27","dateReleased":"2026-12-27T00:00:00.000Z","count":1,"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"a","product":"b","vulnerabilityName":"c","dateAdded":"2026-12-01","shortDescription":"d","requiredAction":"e","dueDate":"2026-12-21","knownRansomwareCampaignUse":"Known","notes":""}]}"#,
            "#model_version:v2025.03.14,score_date:2026-12-27T00:00:00+0000\ncve,epss,percentile\nCVE-2024-0001,0.00043,0.09\n",
            r#"{"id":"RLSA-2024:0001","modified":"2026-12-27T00:00:00Z","published":"2026-12-26T00:00:00Z","related":["CVE-2024-0001"],"summary":"Important: x","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:3.0.7-25.el9_3"}]}]}],"references":[{"type":"ADVISORY","url":"https://example.com"}]}"#,
            r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-27T00:00:00.000","vulnerabilities":[{"cve":{"id":"CVE-2024-0001","published":"2024-01-01T00:00:00.000","lastModified":"2024-01-02T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"x"}],"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}"#,
            r#"<?xml version="1.0"?><oval_definitions><definitions><definition id="oval:com.oracle.elsa:def:20240001" class="patch"><metadata><title>ELSA-2024-0001: openssl security update (IMPORTANT)</title><reference source="elsa" ref_id="ELSA-2024-0001"/><advisory><severity>IMPORTANT</severity><issued date="2024-01-01"/><cve href="x">CVE-2024-0001</cve></advisory></metadata><criteria operator="AND"><criterion comment="Oracle Linux 9 is installed"/><criterion comment="openssl is earlier than 1:3.0.7-25.0.1.el9_3"/></criteria></definition></definitions></oval_definitions>"#,
        ],
    },
    Target {
        name: "monitoring",
        run: monitoring,
        examples: &[
            r#"[{"hostid":"1","host":"web01","name":"web01","status":"0","interfaces":[{"ip":"192.0.2.7","available":"1"}]}]"#,
            r#"[{"triggerid":"1","description":"Disk full","priority":"4","lastchange":"1798365600","lastEvent":{"eventid":"2","clock":"1798365600","acknowledged":"0"},"hosts":[{"hostid":"1"}]}]"#,
            r#"{"data":{"affected_items":[{"id":"001","name":"web01","ip":"192.0.2.7","status":"active","lastKeepAlive":"2026-12-27T10:00:00+00:00"}],"total_affected_items":1}}"#,
            r#"{"hits":{"hits":[{"_id":"a","_source":{"timestamp":"2026-12-27T10:00:00.000+0000","rule":{"level":10,"description":"x","id":"1"},"agent":{"id":"001","name":"web01"}},"sort":[1798365600000,"a"]}]}}"#,
        ],
    },
    Target {
        name: "versions",
        run: versions,
        examples: &[
            "1:3.0.7-25.el9_3\n1:3.0.7-25.el9_3.1\n3.0.7~rc1-1",
            "2:1.02-3ubuntu1.18\n2:1.02-3ubuntu1~18\n1.0+dfsg-1",
            "0:0-0\n00:00-00\n1.0^20260101-1",
            "000-050\n0.-1\n00:00-05",
        ],
    },
    Target {
        name: "redact",
        run: redact,
        examples: &[
            "token: [token-lice@example.com\u{1}-er",
            "password=hunter2 token: hunter2hunter2 mail alice@example.com card 4111 1111 1111 1111",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop url=postgres://u:p@db/x",
            "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY----- after",
        ],
    },
    Target {
        name: "reports",
        run: reports,
        examples: &[
            "=cmd|' /C calc'!A0\nweb01\nÄ\u{202e}gnp.exe\n../../etc/passwd",
            "a,b\"c\r\nSet-Cookie: x",
            "\"\r,ac\nbSet-Cookie: x",
        ],
    },
    Target {
        name: "agents",
        run: agents,
        examples: &[
            r#"{"token":"ipe_x","machine_id":"0123456789abcdef0123456789abcdef","hostname":"web01","agent_version":"0.6.0","protocol_version":1,"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----"}"#,
            r#"{"agent_version":"0.7.0","uptime_secs":60,"reboot_required":false,"load_average":[0.1,0.2,0.3],"health":{"last_inventory_at":1,"spooled_reports":0,"last_error":null,"rss_bytes":1}}"#,
            r#"{"samples":[{"at":1798365600,"period_secs":60,"cpu":{"used":2.5,"user":1.5,"system":1.0,"iowait":0.0,"steal":0.0,"cores":[2.5]},"load_average":[0.1,0.2,0.3],"memory":{"total_bytes":100,"available_bytes":50,"swap_total_bytes":0,"swap_used_bytes":0,"oom_kills":0},"disks":[{"name":"sda","read_bytes":1,"written_bytes":1,"reads":1.0,"writes":1.0,"busy":1.0,"latency_ms":1.0,"queue":0.0}],"filesystems":[{"mount_point":"/","filesystem":"xfs","total_bytes":10,"used_bytes":5,"available_bytes":5,"inodes_total":10,"inodes_used":1}],"interfaces":[{"name":"eth0","up":true,"physical":true,"rx_bytes":1,"tx_bytes":1,"rx_packets":1.0,"tx_packets":1.0,"errors":0.0,"drops":0.0}],"tcp":{"established":1,"retransmitted":0.0},"processes":[{"pid":1,"name":"systemd","cpu":0.1,"memory_bytes":1}]}]}"#,
            r#"{"collected_at":1798365600,"facts":{"hostname":"web01","fqdn":null,"machine_id":"0123456789abcdef0123456789abcdef","os":{"id":"rocky","id_like":["rhel"],"name":"Rocky Linux","version_id":"9.4","pretty_name":"Rocky Linux 9.4","codename":null},"kernel_version":"5.14.0","architecture":"x86_64","cpu":{"model":"x","logical_cores":2},"memory_total_bytes":2,"memory_available_bytes":1,"disks":[],"ip_addresses":["192.0.2.7"],"package_manager":"dnf","reboot_required":false,"uptime_secs":1},"format":"rpm","packages":[{"name":"openssl","epoch":1,"version":"3.0.7","release":"25.el9","arch":"x86_64"}],"repositories":[],"inventory_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
            r#"{"job_id":"00000000-0000-4000-8000-000000000001","outcome":"succeeded","started_at":1,"finished_at":2,"exit_code":0,"plan":null,"transaction":[],"reboot_required":false,"output":"Complete!","error":null}"#,
            r#"{"job":{"id":"00000000-0000-4000-8000-000000000001","agent_id":"00000000-0000-4000-8000-000000000001","issued_at":1,"expires_at":2,"operation":{"op":"dry_run","selection":{"kind":"packages","names":["openssl"]}}},"signature":"AAAA"}"#,
        ],
    },
    Target {
        name: "ai_answers",
        run: ai_answers,
        examples: &[
            r#"{"content":[{"type":"text","text":"{}"},{"type":"tool_use","id":"t1","name":"find_hosts","input":{"search":"web"}}],"stop_reason":"tool_use","usage":{"input_tokens":1,"output_tokens":2}}"#,
            r#"{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"{}"}]},{"type":"function_call","call_id":"c","name":"find_hosts","arguments":"{\"search\":\"web\"}"}],"usage":{"input_tokens":1,"output_tokens":2}}"#,
            r#"{"candidates":[{"content":{"parts":[{"text":"{}"},{"functionCall":{"name":"find_hosts","args":{"search":"web"}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":2}}"#,
            r#"{"choices":[{"message":{"content":"{}","tool_calls":[{"id":"c","function":{"name":"find_hosts","arguments":"{}"}}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
        ],
    },
    Target {
        name: "addresses",
        run: addresses,
        examples: &[
            r#"{"kind":"website","url":"https://www.example.com/a?b=c","status":200,"any_certificate":false}"#,
            "http://proxy.example.com:3128",
            "www.example.com",
        ],
    },
    Target {
        name: "whois",
        run: whois,
        examples: &[
            "Domain Name: EXAMPLE.COM\r\nRegistry Expiry Date: 2027-08-13T04:00:00Z\r\n",
            "[Expires on] 2027/08/31\nexpires: 02-Jan-2027\nrenewal date: 20270102",
        ],
    },
    Target {
        name: "logo",
        run: logo,
        // See `Target::examples`.
        examples: &[],
    },
];

fn as_json(data: &[u8]) -> Option<Value> {
    serde_json::from_slice(data).ok()
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_798_365_600).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// One line of limited length, safe to show and to store.
fn assert_line(what: &str, s: &str, max: usize) {
    assert!(s.chars().count() <= max, "{what} is too long: {s:?}");
    assert!(!s.chars().any(char::is_control), "{what}: {s:?}");
}

fn check_event(e: &SecurityEvent) {
    assert_line("title", &e.title, MAX_TITLE);
    assert!(!e.title.is_empty());
    assert!(e.raw.chars().count() <= MAX_RAW, "raw is too long");
    assert!(!e.raw.contains('\0'), "PostgreSQL stores no NUL");
    for (what, value, max) in [
        ("host", &e.host, 255),
        ("username", &e.username, 255),
        ("rule_id", &e.rule_id, 100),
        ("correlation_id", &e.correlation_id, 200),
    ] {
        if let Some(v) = value {
            assert_line(what, v, max);
        }
    }
    assert!(e.techniques.len() <= 20);
    assert!(e.confidence.is_none_or(|c| c <= 100));
    assert_eq!(e.fingerprint(), e.clone().fingerprint());
}

fn syslog_line(data: &[u8]) -> bool {
    let line = String::from_utf8_lossy(data);
    let event = syslog::parse(&line, UtcOffset::UTC, now());
    event.iter().for_each(check_event);
    event.is_some()
}

fn events(data: &[u8]) -> bool {
    let Some(v) = as_json(data) else {
        return false;
    };
    let read = [
        wazuh::parse(&v, None),
        suricata::parse(&v),
        json::parse(&v).ok(),
    ];
    read.iter().flatten().for_each(check_event);
    read.iter().any(Option::is_some)
}

fn feeds(data: &[u8]) -> bool {
    let mut all = Vec::new();
    let _ = oracle::for_each_advisory(data, |a| {
        all.push(a);
        Ok(())
    });
    kev::parse(data).is_ok()
        | epss::parse(data).is_ok_and(|s| !s.scores.is_empty())
        | nvd::parse_page(data).is_ok_and(|p| !p.items.is_empty())
        | osv::parse_record(data).is_ok_and(|a| a.is_some_and(|a| !a.affected.is_empty()))
        | !oracle::merge(all).is_empty()
}

fn monitoring(data: &[u8]) -> bool {
    let Some(v) = as_json(data) else {
        return false;
    };
    zabbix::parse_hosts(&v).is_ok_and(|h| !h.is_empty())
        | zabbix::parse_problems(&v).is_ok_and(|p| !p.is_empty())
        | wazuh_api::parse_agents(&v).is_ok_and(|(a, _)| !a.is_empty())
        | wazuh_api::parse_alerts(&v).is_ok_and(|(a, _)| !a.is_empty())
}

/// Whether an update is newer decides what gets installed: the comparison has
/// to be an order.
fn versions(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let list: Vec<&str> = text.lines().take(3).collect();
    let mut valid = 0;
    for format in [PackageFormat::Deb, PackageFormat::Rpm] {
        // To RPM, a version without a release equals each of its releases, so
        // only versions with one have an order.
        let ordered = |v: &&&str| {
            format == PackageFormat::Deb
                || v.trim()
                    .rsplit_once('-')
                    .is_some_and(|(_, r)| !r.is_empty())
        };
        for a in &list {
            match compare(format, a, a) {
                Ok(o) => {
                    assert_eq!(o, Ordering::Equal, "{a:?}");
                    valid += 1;
                }
                Err(_) => continue,
            }
            for b in &list {
                let (Ok(ab), Ok(ba)) = (compare(format, a, b), compare(format, b, a)) else {
                    continue;
                };
                assert_eq!(ab, ba.reverse(), "{format:?} {a:?} {b:?}");
                if !ordered(&a) || !ordered(&b) {
                    continue;
                }
                for c in list.iter().filter(ordered) {
                    if let (Ok(bc), Ok(ac)) = (compare(format, b, c), compare(format, a, c))
                        && ab != Ordering::Greater
                        && bc != Ordering::Greater
                    {
                        assert_ne!(ac, Ordering::Greater, "{format:?} {a:?} {b:?} {c:?}");
                    }
                }
            }
        }
    }
    valid >= 3
}

fn redact(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let (once, _) = invoker_redact::text(&text);
    let (_, again) = invoker_redact::text(&once);
    assert_eq!(again, 0, "a secret was left: {once:?}");
    // A known secret goes, whatever stands around it.
    let known = format!("ghp_{}", "A1b2C3d4E".repeat(4));
    let (out, _) = invoker_redact::text(&format!("{text} {known} {text}"));
    assert!(!out.contains(&known), "{out:?}");
    if let Some(mut v) = as_json(data) {
        invoker_redact::json(&mut v, 100);
    }
    once != text
}

fn reports(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let cell = csv_cell(&text);
    let value = cell.strip_prefix('"').unwrap_or(&cell);
    assert!(!value.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']));
    let name = safe_filename(&text);
    assert!(
        !name.contains(['/', '\\', '"', '\r', '\n', '\0']),
        "{name:?}"
    );
    let report = Report {
        title: text.chars().take(200).collect(),
        context: vec![text.to_string()],
        summary: vec![(text.to_string(), text.to_string())],
        columns: vec![Column::new("a", 1.0), Column::new("b", 2.0)],
        rows: vec![vec![text.to_string(), text.to_string()]; 2],
        omitted_rows: 1,
    };
    to_csv(&report);
    assert!(to_pdf(&report, "2026-12-27", &Brand::default()).starts_with(b"%PDF"));
    true
}

fn agents(data: &[u8]) -> bool {
    macro_rules! accepts {
        ($($t:ty),*) => { $(
            serde_json::from_slice::<$t>(data).is_ok_and(|v| {
                let ok = v.validate().is_ok();
                // What is accepted can be stored.
                assert!(!ok || serde_json::to_string(&v).is_ok());
                ok
            })
        )|* };
    }
    accepts!(
        agent::EnrollRequest,
        agent::Heartbeat,
        agent::InventoryReport,
        agent::telemetry::MetricsReport,
        agent::jobs::JobResult,
        agent::monitor::CheckReport,
        agent::benchmark::ScanReport,
        agent::docker::DockerReport
    ) | serde_json::from_slice::<agent::jobs::SignedJob>(data).is_ok()
}

fn ai_answers(data: &[u8]) -> bool {
    let Some(v) = as_json(data) else {
        return false;
    };
    let mut called = false;
    for kind in [Kind::Anthropic, Kind::Openai, Kind::Gemini, Kind::Ollama] {
        if let Ok(reply) = read_reply(kind, v.clone()) {
            for call in &reply.calls {
                called |= invoker_ai::tools::Call::parse(&call.name, &call.input).is_ok();
            }
        }
    }
    called
}

fn addresses(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let mut ok = invoker_egress::parse_url(&text).is_ok();
    ok |= invoker_integrations::validate_url(&text).is_ok();
    if let Ok(name) = host_name(&text) {
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._:[]".contains(&b)),
            "{name:?}"
        );
        assert_eq!(host_name(&name).as_ref(), Ok(&name), "not in one form");
        ok = true;
    }
    if let Some(Ok(check)) = as_json(data).map(Check::parse) {
        let stored = serde_json::to_value(&check).ok();
        let again = stored.clone().map(Check::parse);
        let again = again.and_then(Result::ok).map(serde_json::to_value);
        assert_eq!(again.and_then(Result::ok), stored, "not in one form");
        ok = true;
    }
    ok
}

fn whois(data: &[u8]) -> bool {
    end_in_whois(&String::from_utf8_lossy(data)).is_some()
}

fn logo(data: &[u8]) -> bool {
    let stored = Logo::sanitize(data);
    if let Ok(png) = &stored {
        assert!(Logo::decode(png).is_ok(), "the stored logo is not readable");
    }
    stored.is_ok()
}
