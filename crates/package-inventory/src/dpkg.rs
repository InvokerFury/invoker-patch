//! Debian version comparison, matching dpkg's `verrevcmp()` and
//! `dpkg --compare-versions` semantics.

use std::cmp::Ordering;

use crate::VersionError;

fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(b'~') => -1,
        Some(c) => i32::from(c) + 256,
    }
}

/// Compare an upstream version or revision string.
pub fn verrevcmp(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    let digit = |s: &[u8], k: usize| s.get(k).is_some_and(u8::is_ascii_digit);

    while i < a.len() || j < b.len() {
        let mut first_diff: i32 = 0;
        while (i < a.len() && !digit(a, i)) || (j < b.len() && !digit(b, j)) {
            let ac = order(a.get(i).copied());
            let bc = order(b.get(j).copied());
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        while digit(a, i) && digit(b, j) {
            if first_diff == 0 {
                first_diff = i32::from(a[i]) - i32::from(b[j]);
            }
            i += 1;
            j += 1;
        }
        if digit(a, i) {
            return Ordering::Greater;
        }
        if digit(b, j) {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// Parsed Debian version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebVersion<'a> {
    pub epoch: u32,
    pub upstream: &'a str,
    pub revision: &'a str,
}

/// Parse `[epoch:]upstream_version[-debian_revision]` following dpkg's rules.
pub fn parse(s: &str) -> Result<DebVersion<'_>, VersionError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(VersionError::Empty);
    }
    let (epoch, rest) = match s.split_once(':') {
        Some((e, rest)) => (
            e.parse()
                .map_err(|_| VersionError::BadEpoch(e.to_owned()))?,
            rest,
        ),
        None => (0, s),
    };
    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((u, r)) => (u, r),
        None => (rest, ""),
    };
    if upstream.is_empty() {
        return Err(VersionError::Empty);
    }
    if let Some(c) = upstream
        .chars()
        .chain(revision.chars())
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '~' | '-' | ':' | '_')))
    {
        return Err(VersionError::BadChar(c));
    }
    Ok(DebVersion {
        epoch,
        upstream,
        revision,
    })
}

pub fn compare_parts(a: (u32, &str, &str), b: (u32, &str, &str)) -> Ordering {
    a.0.cmp(&b.0)
        .then_with(|| verrevcmp(a.1, b.1))
        .then_with(|| verrevcmp(a.2, b.2))
}

/// Equivalent of `dpkg --compare-versions a cmp b`.
pub fn compare_versions(a: &str, b: &str) -> Result<Ordering, VersionError> {
    let a = parse(a)?;
    let b = parse(b)?;
    Ok(compare_parts(
        (a.epoch, a.upstream, a.revision),
        (b.epoch, b.upstream, b.revision),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    #[test]
    fn dpkg_vectors() {
        let cases: &[(&str, &str, Ordering)] = &[
            ("1.0", "1.0", Equal),
            ("1.0", "1.0-0", Equal),
            ("1.0-1", "1.0-2", Less),
            ("1.10", "1.9", Greater),
            ("1.0~rc1", "1.0", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0~~", "1.0~", Less),
            ("1.0~", "1.0", Less),
            ("1.0", "1.0+b1", Less),
            ("1.0+b1", "1.0.1", Less),
            ("1.0a", "1.0", Greater),
            ("1.0a", "1.0+", Less),
            ("1:1.0", "2.0", Greater),
            ("0:1.0", "1.0", Equal),
            ("001", "1", Equal),
            ("1.2.3-1ubuntu1", "1.2.3-1", Greater),
            ("1.2.3-1ubuntu1", "1.2.3-1ubuntu1.1", Less),
            ("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.9", Greater),
            ("2.36.1-8+deb11u1", "2.36.1-8", Greater),
            ("2.36.1-8+deb11u1", "2.36.1-8+deb11u2", Less),
            ("7.88.1-10+deb12u5", "7.88.1-10+deb12u12", Less),
            ("1.1.1f-1ubuntu2.20", "1.1.1f-1ubuntu2.3", Greater),
            ("a", "b", Less),
            ("A", "a", Less),
        ];
        for (a, b, want) in cases {
            assert_eq!(compare_versions(a, b), Ok(*want), "compare({a:?}, {b:?})");
            assert_eq!(
                compare_versions(b, a),
                Ok(want.reverse()),
                "compare({b:?}, {a:?})"
            );
        }
    }

    #[test]
    fn parsing() {
        assert_eq!(
            parse("1:2.3-4-5"),
            Ok(DebVersion {
                epoch: 1,
                upstream: "2.3-4",
                revision: "5"
            })
        );
        assert!(parse("x:1").is_err());
        assert!(parse("1.0 beta").is_err());
        assert!(parse("").is_err());
    }
}
