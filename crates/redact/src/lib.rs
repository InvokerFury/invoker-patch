//! Removes secrets and personal data from text: before it goes to an AI
//! provider, when it comes back from a model, and before security events are
//! stored.
//!
//! Patterns find what looks like a secret. They cannot find every one, so
//! tools also leave out fields that may hold secrets, such as raw log lines.

use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde_json::Value;

struct Rule {
    label: &'static str,
    pattern: Regex,
}

/// In order: a rule sees what the ones before it left. A group named `keep`
/// stays in the text.
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    [
        (
            "private key",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
        ),
        (
            "credentials",
            r"(?P<keep>\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://)[^\s/@]+@",
        ),
        (
            "credentials",
            r#"(?i)(?P<keep>\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?)(?:(?:bearer|basic|digest|token)\s+)?[^\s"',;]+"#,
        ),
        ("token", r"(?i)(?P<keep>\bbearer\s+)[a-z0-9._~+/=-]{12,}"),
        (
            "token",
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?",
        ),
        (
            "token",
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|ip[estcv]_[A-Za-z0-9_-]{43})",
        ),
        (
            "secret",
            r#"(?i)(?P<keep>(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)["']?\s*[:=]\s*)(?:\[[a-z ]+ removed\][a-z0-9_][^\s"',;&]*|"[^"]*"?(?:[a-z0-9_][^\s"',;&]*)?|'[^']*'?(?:[a-z0-9_][^\s"',;&]*)?|[^\s"',;&]+)"#,
        ),
        (
            "secret",
            r#"(?i)(?P<keep>--?(?:password|passwd|passphrase|pass|secret|token|api-?key)\s+)(?:\[[a-z ]+ removed\][a-z0-9_][^\s"',;&]*|"[^"]*"?(?:[a-z0-9_][^\s"',;&]*)?|'[^']*'?(?:[a-z0-9_][^\s"',;&]*)?|[^\s"']+)"#,
        ),
        (
            "email address",
            r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b",
        ),
    ]
    .into_iter()
    .filter_map(|(label, p)| Regex::new(p).ok().map(|pattern| Rule { label, pattern }))
    .collect()
});

static KEY_END: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"-----END [A-Z ]*PRIVATE KEY-----").ok());

static CARD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b[2-6](?:[ -]?[0-9]){12,18}\b").ok());

const UNITS: &[&str] = &[
    ".service",
    ".socket",
    ".timer",
    ".mount",
    ".automount",
    ".swap",
    ".target",
    ".path",
    ".slice",
    ".scope",
    ".device",
];

/// Whether the value of a field with this name is a secret.
fn secret_name(key: &str) -> bool {
    let k: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "credential",
        "credentials",
        "authorization",
    ]
    .iter()
    .any(|s| k.ends_with(s))
}

/// The check digit of payment card numbers.
fn luhn(digits: &str) -> bool {
    let sum: u32 = digits
        .bytes()
        .filter(u8::is_ascii_digit)
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0');
            match (i % 2, d * 2) {
                (0, _) => d,
                (_, x) if x > 9 => x - 9,
                (_, x) => x,
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// The text without secrets and invisible characters, and how many secrets
/// were removed.
pub fn text(s: &str) -> (String, usize) {
    clean(s, true, true)
}

/// The same, but email addresses stay: who logged in is what a security event
/// is about.
pub fn secrets(s: &str) -> (String, usize) {
    clean(s, false, true)
}

/// For the id of a record that is not kept as text: many long numbers pass
/// the check of card numbers.
pub fn secrets_in_id(s: &str) -> String {
    clean(s, false, false).0
}

fn clean(s: &str, addresses: bool, cards: bool) -> (String, usize) {
    let mut n = 0;
    let mut out: String = s.chars().filter(|c| visible(*c)).collect();
    for r in RULES.iter() {
        if r.label == "email address" && !addresses {
            continue;
        }
        let new = r.pattern.replace_all(&out, |c: &Captures<'_>| {
            let keep = c.name("keep").map_or("", |m| m.as_str());
            // `openvpn@client.service` is a unit of systemd.
            let unit = |s: &str| UNITS.iter().any(|u| s.ends_with(u));
            if r.label == "email address" && unit(&c[0]) {
                return c[0].to_owned();
            }
            // Text can pass here twice.
            // Only a whole mark with nothing after it counts: a secret can
            // also start with `[token`.
            let (from, to) = (c.get_match().start() + keep.len(), c.get_match().end());
            if RULES.iter().any(|r| {
                let mark = format!("[{} removed]", r.label);
                out[from..].starts_with(&mark) && to <= from + mark.len()
            }) {
                return c[0].to_owned();
            }
            n += 1;
            format!("{keep}[{} removed]", r.label)
        });
        if let std::borrow::Cow::Owned(new) = new {
            out = new;
        }
    }
    // The start of a key can be cut off. Whole keys are gone by now.
    if let Some(end) = KEY_END.as_ref().and_then(|r| r.find_iter(&out).last()) {
        n += 1;
        out = format!("[private key removed]{}", &out[end.end()..]);
    }
    if let Some(card) = CARD.as_ref().filter(|_| cards) {
        let new = card.replace_all(&out, |c: &Captures<'_>| {
            if luhn(&c[0]) {
                n += 1;
                "[card number removed]".to_owned()
            } else {
                c[0].to_owned()
            }
        });
        if let std::borrow::Cow::Owned(new) = new {
            out = new;
        }
    }
    (out, n)
}

/// Control characters and those that change the direction of text or hide in
/// it could show a person something else than the model read.
fn visible(c: char) -> bool {
    !(c.is_control() && c != '\n' && c != '\t'
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}'))
}

/// The same for every string in a JSON value, and for the whole value of a
/// field that is named like a secret. Strings are cut at `max` characters.
pub fn json(v: &mut Value, max: usize) -> usize {
    json_with(v, max, text)
}

/// [`json`] that leaves email addresses, like [`secrets`].
pub fn json_secrets(v: &mut Value, max: usize) -> usize {
    json_with(v, max, secrets)
}

fn json_with(v: &mut Value, max: usize, text: fn(&str) -> (String, usize)) -> usize {
    match v {
        Value::String(s) => {
            let (mut clean, n) = text(s);
            if let Some((at, _)) = clean.char_indices().nth(max) {
                clean.truncate(at);
                clean.push('…');
            }
            *s = clean;
            n
        }
        Value::Array(a) => a.iter_mut().map(|v| json_with(v, max, text)).sum(),
        Value::Object(o) => {
            // A name can hold what a value can.
            if o.keys().any(|k| text(k).0 != *k) {
                *o = std::mem::take(o)
                    .into_iter()
                    .map(|(k, v)| (text(&k).0, v))
                    .collect();
            }
            o.iter_mut()
                .map(|(k, v)| {
                    if secret_name(k) && !matches!(v, Value::Null | Value::Bool(_)) {
                        *v = Value::String("[secret removed]".into());
                        1
                    } else {
                        json_with(v, max, text)
                    }
                })
                .sum()
        }
        Value::Number(number) => {
            let (clean, n) = text(&number.to_string());
            if n > 0 {
                *v = Value::String(clean);
            }
            n
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_key_without_its_beginning_is_removed() {
        let (out, n) = text("bm90IGEga2V5\nmore\n-----END RSA PRIVATE KEY-----\nnext line");
        assert_eq!((out.as_str(), n), ("[private key removed]\nnext line", 1));
    }

    #[test]
    fn every_pattern_is_valid() {
        assert_eq!(RULES.len(), 9);
        assert!(CARD.is_some());
    }

    #[test]
    fn removes_secrets_and_keeps_the_rest() {
        // Made-up values, put together here so that the secret scan does not take them for real ones.
        let edge = |at: &str, kind: &str| format!("-----{at} {kind}PRIVATE KEY-----");
        let key = format!(
            "{}\nb3BlbnNz\n{}",
            edge("BEGIN", "OPENSSH "),
            edge("END", "OPENSSH ")
        );
        for (input, secret, left) in [
            (format!("found {key} in /root"), "b3BlbnNz", "in /root"),
            (
                "postgres://app:hunter2@db:5432/x".into(),
                "hunter2",
                "db:5432/x",
            ),
            (
                "Authorization: Bearer abcdef0123456789xyz".into(),
                "abcdef",
                "Authorization:",
            ),
            (
                format!("curl -H 'authorization: Basic {}' url", "dXNlcjpwYXNz"),
                "dXNlcjpwYXNz",
                "url",
            ),
            ("mysqld password=hunter2; retry".into(), "hunter2", "retry"),
            (
                r#"{"db_password": "hun ter2", "port": 1}"#.into(),
                "ter2",
                r#""port": 1"#,
            ),
            ("mysql --password hunter2 -h db".into(), "hunter2", "-h db"),
            ("API_KEY='hunter2' run".into(), "hunter2", "run"),
            (
                "key sk-ant-api03-abcdefghijklmnop used".into(),
                "abcdefgh",
                "used",
            ),
            ("id AKIAIOSFODNN7EXAMPLE used".into(), "IOSFODNN", "used"),
            (
                "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-_ end".into(),
                "eyJ",
                "end",
            ),
            ("mail to budi.s@example.co.id now".into(), "budi", "now"),
            ("card 4111 1111 1111 1111 ok".into(), "4111", "ok"),
            (format!("{}\ncut off", edge("BEGIN", "")), "cut off", ""),
        ] {
            let (out, n) = text(&input);
            assert!(n > 0, "{input}");
            assert!(!out.contains(secret), "{out}");
            assert!(out.contains(left), "{out}");
        }
    }

    #[test]
    fn events_keep_addresses_but_no_secrets() {
        let (out, n) = secrets("login of ana@example.com with password=hunter2");
        assert_eq!(
            (out.as_str(), n),
            ("login of ana@example.com with password=[secret removed]", 1)
        );
        let mut v = json!({"user": "ana@example.com", "token": "x"});
        assert_eq!(json_secrets(&mut v, 100), 1);
        assert_eq!(
            v,
            json!({"user": "ana@example.com", "token": "[secret removed]"})
        );
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for s in [
            "nginx.service failed on web-1 (10.0.0.4) at 2026-12-26T06:03:19Z",
            "openssl-3.0.7-28.el9_4.x86_64 fixes CVE-2024-6119",
            "order 4111 1111 1111 1112 has no valid check digit",
            "user@.service is a template",
            "https://example.com/a?b=c",
        ] {
            assert_eq!(text(s), (s.to_owned(), 0));
        }
    }

    #[test]
    fn hidden_characters_do_not_reach_the_model() {
        let (out, _) = text("a\u{202E}b\u{200B}c\u{1b}[31md\u{E0041}\n");
        assert_eq!(out, "abc[31md\n");
        // Nor do they hide a secret from the patterns.
        assert_eq!(
            text("pass\u{200B}word=hunter2").0,
            "password=[secret removed]"
        );
    }

    #[test]
    fn a_second_pass_changes_nothing() {
        let (once, n) = text("password=hunter2 token: x Authorization: Basic abc a@b.example");
        assert_eq!(n, 4);
        assert_eq!(text(&once), (once.clone(), 0));
    }

    #[test]
    fn a_secret_cannot_pass_as_removed() {
        for s in [
            "password=[tokenhunter2",
            "token: [secret-hunter2 x",
            "password=[token removed]hunter2",
            "password='a'hunter2 b",
            "--token \"a\"hunter2",
        ] {
            let (out, n) = text(s);
            assert_eq!(n, 1, "{out}");
            assert!(!out.contains("hunter2"), "{out}");
        }
    }

    #[test]
    fn units_of_systemd_are_not_addresses() {
        let s = "openvpn@client.service and backup@home.timer failed";
        assert_eq!(text(s), (s.to_owned(), 0));
        assert_eq!(text("mail ops@example.com").1, 1);
    }

    #[test]
    fn names_of_fields_are_cleaned() {
        let mut v = json!({"a\u{0}b": 1, "ops@example.com": 2});
        json(&mut v, 100);
        assert_eq!(v, json!({"ab": 1, "[email address removed]": 2}));
    }

    #[test]
    fn json_fields_named_like_a_secret() {
        let mut v = json!({"apiToken": {"a": 1}, "has_secret": true, "list": ["password: x", 3], "long": "abcdef"});
        assert_eq!(json(&mut v, 30), 2);
        assert_eq!(v["apiToken"], "[secret removed]");
        assert_eq!(v["has_secret"], true);
        assert_eq!(v["list"][0], "password: [secret removed]");
        let mut long = json!("abcdef");
        assert_eq!(json(&mut long, 3), 0);
        assert_eq!(long, "abc…");
    }
}
