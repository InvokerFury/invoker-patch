//! Changes good input at random and gives it to every reader. The numbers are
//! the same in each run, so a failure comes back. For a longer search with
//! other numbers:
//!
//! ```bash
//! INVOKER_FUZZ_ROUNDS=200000 INVOKER_FUZZ_SEED=7 cargo test --release -p invoker-hostile-input
//! ```

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use invoker_hostile_input::{TARGETS, Target};
use serde_json::{Value, json};

/// No single input may keep a reader busy for longer.
const SLOW: Duration = Duration::from_secs(2);

/// Splitmix64: good enough to choose changes.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// Below `n`, or 0 for `n = 0`.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

const PIECES: &[&[u8]] = &[
    b"\0",
    b"\xff",
    b"\xc3",
    b"\r\n",
    b"\"",
    b"\\",
    b"<",
    b">",
    b"[",
    b"]",
    b"{",
    b"}",
    b"%",
    b"'",
    b":",
    b"-",
    b"~",
    b"^",
    b"=",
    b"/",
    b"..",
    b" ",
    b"0",
    b"-1",
    b"1e999",
    b"NaN",
    b"99999999999999999999",
    b"9223372036854775807",
    b"4294967296",
    b"0000-00-00",
    b"9999-12-31T23:59:60Z",
    b"+99:99",
    b"&#0;",
    b"&amp;amp;",
    b"<!DOCTYPE x [<!ENTITY a \"b\">]>",
    "\u{202e}".as_bytes(),
    "\u{1F600}".as_bytes(),
    "\u{0130}".as_bytes(),
    "\u{2028}".as_bytes(),
];

fn change_bytes(r: &mut Random, data: &mut Vec<u8>, other: &[u8]) {
    let at = r.below(data.len() + 1);
    let end = (at + r.below(24)).min(data.len());
    match r.below(7) {
        0 if at < data.len() => data[at] ^= 1 << r.below(8),
        1 => drop(data.drain(at..end)),
        2 => {
            let part = data[at..end].to_vec();
            let times = 1 + r.below(40);
            data.splice(at..at, part.repeat(times));
        }
        3 => data.truncate(at),
        4 => {
            let from = r.below(other.len() + 1);
            data.truncate(at);
            data.extend_from_slice(&other[from..]);
        }
        5 => drop(data.splice(at..end, r.pick(PIECES).to_vec())),
        _ => drop(data.splice(at..at, r.pick(PIECES).to_vec())),
    }
}

/// Changes one value and leaves valid JSON.
fn change_json(r: &mut Random, v: &mut Value) {
    let deeper = r.below(8) > 0;
    match v {
        Value::Object(m) if deeper && !m.is_empty() => {
            let at = r.below(m.len());
            if let Some(v) = m.values_mut().nth(at) {
                change_json(r, v);
            }
        }
        Value::Array(a) if deeper && !a.is_empty() => {
            let at = r.below(a.len());
            change_json(r, &mut a[at]);
        }
        Value::String(s) if r.below(3) > 0 => {
            let mut bytes = std::mem::take(s).into_bytes();
            let other = bytes.clone();
            change_bytes(r, &mut bytes, &other);
            *s = String::from_utf8_lossy(&bytes).into_owned();
        }
        _ => {
            let same = v.clone();
            *v = match r.below(11) {
                0 => Value::Null,
                1 => json!(true),
                2 => json!(-1),
                3 => json!(u64::MAX),
                4 => json!(i64::MIN),
                5 => json!(1e308),
                6 => json!(""),
                7 => json!("x".repeat(20_000)),
                8 => json!([same, same]),
                9 => json!({ "a": same }),
                _ => json!([]),
            }
        }
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn try_all(target: &Target) {
    let rounds = number("INVOKER_FUZZ_ROUNDS", 3000);
    let mut r = Random(number("INVOKER_FUZZ_SEED", 1));
    let examples = target.examples();
    // Changing input that is refused at the first field would test little.
    let refused: Vec<_> = examples.iter().filter(|e| !(target.run)(e)).collect();
    assert!(
        refused.is_empty(),
        "examples no reader accepts:\n{}",
        refused
            .iter()
            .map(|e| e.escape_ascii().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    );
    for _ in 0..rounds {
        let mut data = r.pick(&examples).clone();
        for _ in 0..=r.below(4) {
            match serde_json::from_slice::<Value>(&data) {
                Ok(mut v) if r.below(4) > 0 => {
                    change_json(&mut r, &mut v);
                    data = v.to_string().into_bytes();
                }
                _ => {
                    let other = r.pick(&examples).clone();
                    change_bytes(&mut r, &mut data, &other);
                }
            }
        }
        data.truncate(200_000);
        let start = Instant::now();
        let ok = catch_unwind(AssertUnwindSafe(|| (target.run)(&data))).is_ok();
        let took = start.elapsed();
        assert!(
            ok && took < SLOW,
            "{} failed or was slow ({took:?}) with:\n{}",
            target.name,
            data.escape_ascii()
        );
    }
}

macro_rules! tests {
    ($($name:ident),* $(,)?) => {
        $(#[test]
        fn $name() {
            let name = stringify!($name);
            try_all(TARGETS.iter().find(|t| t.name == name).expect("target"));
        })*

        #[test]
        fn every_target_has_a_test() {
            let tested = [$(stringify!($name)),*];
            for t in TARGETS {
                assert!(tested.contains(&t.name), "{} has no test", t.name);
            }
        }
    };
}

tests!(
    syslog, events, feeds, monitoring, versions, redact, reports, agents, ai_answers, addresses,
    whois, logo,
);
