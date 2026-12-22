//! RPM module streams (`nodejs:22`, `postgresql:16`).
//!
//! RHEL-family distributions ship some packages in several parallel streams.
//! A build from one stream must only be compared with advisories for the
//! same stream: `nodejs-20.x` is not "older than" the `nodejs:22` fix, and
//! `nodejs-22.x` is not fixed because the `nodejs:20` fix is lower.

/// `name:stream` from an RPM `MODULARITYLABEL`
/// (`nodejs:22:9050020241113:rhel9`). `None` for non-modular packages.
pub fn stream_of_label(label: &str) -> Option<String> {
    let mut parts = label.trim().split(':');
    let (name, stream) = (parts.next()?, parts.next()?);
    (valid_part(name) && valid_part(stream)).then(|| format!("{name}:{stream}"))
}

/// Module builds carry a `module` tag in the release
/// (`1.module+el9.5.0+22`, `1.module_el8.6.0+2`).
pub fn is_modular_build(version: &str) -> bool {
    let release = version.rsplit_once('-').map_or(version, |(_, r)| r);
    release
        .split('.')
        .any(|p| p.starts_with("module+") || p.starts_with("module_"))
}

/// Streams named in an advisory title, e.g. `nodejs:22 security update` or
/// `virt:rhel and virt-devel:rhel security update`.
pub fn streams_in_title(title: &str) -> Vec<String> {
    let mut out: Vec<String> = title
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')' | '[' | ']'))
        .filter_map(|w| {
            let (name, stream) = w.split_once(':')?;
            (valid_part(name) && valid_part(stream) && !is_advisory_prefix(name))
                .then(|| w.to_owned())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether two `name:stream` values are the same stream. `virt-devel` is the
/// developer half of `virt` and shares its advisories, and Oracle names its
/// rebuild of the `rhel`/`rhel8` streams `ol`/`ol8`.
pub fn same_stream(a: &str, b: &str) -> bool {
    fn canonical(s: &str) -> (&str, &str) {
        let (name, stream) = s.split_once(':').unwrap_or((s, ""));
        let stream = stream
            .strip_prefix("rhel")
            .or_else(|| stream.strip_prefix("ol"))
            .filter(|rest| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit()))
            .unwrap_or(stream);
        (name.strip_suffix("-devel").unwrap_or(name), stream)
    }
    canonical(a) == canonical(b)
}

fn valid_part(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// `RHSA-2024` of an advisory id such as `RHSA-2024:1234`.
fn is_advisory_prefix(name: &str) -> bool {
    name.split_once('-').is_some_and(|(kind, year)| {
        kind.len() == 4
            && kind.bytes().all(|b| b.is_ascii_uppercase())
            && year.len() == 4
            && year.bytes().all(|b| b.is_ascii_digit())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(
            stream_of_label("nodejs:22:9050020241113:rhel9").as_deref(),
            Some("nodejs:22")
        );
        for bad in ["(none)", "", "nodejs", "a b:1:2:3", ":1"] {
            assert_eq!(stream_of_label(bad), None, "{bad}");
        }
    }

    #[test]
    fn modular_builds() {
        assert!(is_modular_build(
            "1:22.11.0-1.module+el9.5.0+90444+da6bb8b4"
        ));
        assert!(is_modular_build("1.0.5-18.module_el8.6.0+2867+72759d2f"));
        assert!(!is_modular_build("1:16.20.2-8.el9_4"));
        assert!(!is_modular_build("1.0-1.modules.el9"));
    }

    #[test]
    fn titles() {
        assert_eq!(
            streams_in_title("Red Hat Security Advisory: nodejs:20 security update"),
            ["nodejs:20"]
        );
        assert_eq!(
            streams_in_title("virt:ol and virt-devel:ol security update"),
            ["virt-devel:ol", "virt:ol"]
        );
        assert_eq!(
            streams_in_title("ELSA-2026-105341:  389-ds:1.4 security update (CRITICAL)"),
            ["389-ds:1.4"]
        );
        assert!(streams_in_title("RHSA-2024:1234 Important: squid update").is_empty());
    }

    #[test]
    fn stream_equality() {
        assert!(same_stream("virt-devel:rhel", "virt:rhel"));
        assert!(same_stream("container-tools:ol8", "container-tools:rhel8"));
        assert!(!same_stream("nodejs:20", "nodejs:22"));
        assert!(!same_stream("nodejs:20", "nginx:20"));
        assert!(!same_stream("go:old", "go:rheld"));
    }
}
