//! Debian/Ubuntu installed packages via `dpkg-query`.

use invoker_package_inventory::{Package, dpkg};

/// Format string passed to `dpkg-query -W -f`. Tab separated so names and
/// versions (which never contain tabs) split unambiguously.
pub const DPKG_QUERY_FORMAT: &str =
    "${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\n";

/// Parse `dpkg-query` output. Only packages whose current state is
/// "installed" (second status letter `i`) are kept; config-files-only and
/// half-installed entries are not real installations. Returns the packages
/// and the number of lines that could not be parsed.
pub fn parse_dpkg_query(text: &str) -> (Vec<Package>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let [name, version, arch, status, source] = f[..] else {
            bad += 1;
            continue;
        };
        if status.as_bytes().get(1) != Some(&b'i') {
            continue;
        }
        let Ok(v) = dpkg::parse(version) else {
            bad += 1;
            continue;
        };
        let source = source.trim();
        out.push(Package {
            name: name.to_owned(),
            epoch: (version.contains(':')).then_some(v.epoch),
            version: v.upstream.to_owned(),
            release: v.revision.to_owned(),
            arch: arch.to_owned(),
            repository: None,
            installed_at: None,
            source_name: (!source.is_empty() && source != name).then(|| source.to_owned()),
        });
    }
    (out, bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_installed_only() {
        let text = "bash\t5.2.21-2ubuntu4\tamd64\tii \tbash\n\
                    libssl3t64\t3.0.13-0ubuntu3.4\tamd64\tii \topenssl\n\
                    oldpkg\t1.0-1\tamd64\trc \toldpkg\n\
                    held\t1:2.3~rc1-0ubuntu1\tall\thi \theld\n\
                    noversion\t\tamd64\tii \tnoversion\n\
                    broken line\n";
        let (pkgs, bad) = parse_dpkg_query(text);
        assert_eq!(bad, 2);
        let names: Vec<_> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["bash", "libssl3t64", "held"]);
        assert_eq!(pkgs[0].version, "5.2.21");
        assert_eq!(pkgs[0].release, "2ubuntu4");
        assert_eq!(pkgs[0].source_name, None);
        assert_eq!(pkgs[1].source_name.as_deref(), Some("openssl"));
        assert_eq!(
            (pkgs[2].epoch, pkgs[2].version.as_str()),
            (Some(1), "2.3~rc1")
        );
    }

    #[test]
    fn native_package_without_revision() {
        let (pkgs, _) = parse_dpkg_query("adduser\t3.137ubuntu1\tall\tii \tadduser\n");
        assert_eq!(
            (pkgs[0].version.as_str(), pkgs[0].release.as_str()),
            ("3.137ubuntu1", "")
        );
    }
}
