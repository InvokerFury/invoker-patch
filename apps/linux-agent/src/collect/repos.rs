//! Configured package repositories.
//!
//! Repository files are parsed directly instead of asking the package manager,
//! so collection works offline and never refreshes metadata. Credentials in
//! URLs (`https://user:token@host/...`) are stripped before anything leaves
//! the host.

use std::fs;
use std::path::Path;

use invoker_agent_protocol::{MAX_REPOSITORIES, Repository};

/// Remove `user:pass@` from a URL and drop query strings, which some
/// vendors use for access tokens.
pub fn strip_credentials(url: &str) -> String {
    let url = url.trim();
    let url = url.split_once('?').map_or(url, |(u, _)| u);
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            if path.is_empty() && !rest.contains('/') {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}/{path}")
            }
        }
        None => url.to_owned(),
    }
}

/// Parse a yum/dnf `.repo` file (INI sections).
pub fn parse_yum_repo(text: &str) -> Vec<Repository> {
    let mut out: Vec<Repository> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(id) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push(Repository {
                id: id.trim().to_owned(),
                name: id.trim().to_owned(),
                enabled: true,
                url: None,
            });
            continue;
        }
        let Some(repo) = out.last_mut() else { continue };
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "name" => repo.name = v.to_owned(),
            "enabled" => repo.enabled = !matches!(v, "0" | "false" | "no" | "False"),
            "baseurl" | "mirrorlist" | "metalink" if repo.url.is_none() => {
                if let Some(first) = v.split_whitespace().next() {
                    repo.url = Some(strip_credentials(first));
                }
            }
            _ => {}
        }
    }
    out
}

/// One-line apt format: `deb [opts] URI suite [components...]`.
pub fn parse_apt_list(text: &str) -> Vec<Repository> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let mut line = raw.trim();
        let enabled = !line.starts_with('#');
        line = line.trim_start_matches('#').trim();
        let mut words = line.split_whitespace().peekable();
        if words.next() != Some("deb") {
            continue;
        }
        if words.peek().is_some_and(|w| w.starts_with('[')) {
            for w in words.by_ref() {
                if w.ends_with(']') {
                    break;
                }
            }
        }
        let (Some(uri), Some(suite)) = (words.next(), words.next()) else {
            continue;
        };
        if !uri.contains("://") && !uri.starts_with("cdrom:") {
            continue; // a commented-out prose line that happens to start with "deb"
        }
        // Commented-out entries are listed as disabled only if they look valid.
        let comps: Vec<&str> = words.collect();
        out.push(apt_repo(uri, suite, &comps, enabled));
    }
    out
}

/// deb822 format (`/etc/apt/sources.list.d/*.sources`), one stanza per
/// paragraph; a stanza may list several URIs and suites.
pub fn parse_deb822(text: &str) -> Vec<Repository> {
    let mut out = Vec::new();
    for stanza in text.split("\n\n") {
        let mut types = "";
        let mut uris = "";
        let mut suites = "";
        let mut comps = "";
        let mut enabled = true;
        for line in stanza.lines() {
            if line.starts_with('#') || line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "types" => types = v,
                "uris" => uris = v,
                "suites" => suites = v,
                "components" => comps = v,
                "enabled" => enabled = !matches!(v, "no" | "false" | "0"),
                _ => {}
            }
        }
        if !types.split_whitespace().any(|t| t == "deb") {
            continue;
        }
        let comps: Vec<&str> = comps.split_whitespace().collect();
        for uri in uris.split_whitespace() {
            for suite in suites.split_whitespace() {
                out.push(apt_repo(uri, suite, &comps, enabled));
            }
        }
    }
    out
}

fn apt_repo(uri: &str, suite: &str, comps: &[&str], enabled: bool) -> Repository {
    let url = strip_credentials(uri);
    let id = format!("{} {}", url.trim_end_matches('/'), suite);
    let name = if comps.is_empty() {
        id.clone()
    } else {
        format!("{id} {}", comps.join(" "))
    };
    Repository {
        id,
        name,
        enabled,
        url: Some(url),
    }
}

fn read_dir_sorted(dir: &Path, ext: &str) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(ext))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .collect()
}

fn finish(mut repos: Vec<Repository>) -> Vec<Repository> {
    let mut seen = std::collections::HashSet::new();
    repos.retain(|r| seen.insert(r.id.clone()));
    for r in &mut repos {
        r.id.truncate(256);
        r.name.truncate(512);
        r.name.retain(|c| !c.is_control());
        r.id.retain(|c| !c.is_control());
    }
    repos.truncate(MAX_REPOSITORIES);
    repos
}

pub fn yum_repositories() -> Vec<Repository> {
    finish(
        read_dir_sorted(Path::new("/etc/yum.repos.d"), "repo")
            .iter()
            .flat_map(|t| parse_yum_repo(t))
            .collect(),
    )
}

pub fn apt_repositories() -> Vec<Repository> {
    let mut repos = fs::read_to_string("/etc/apt/sources.list")
        .map(|t| parse_apt_list(&t))
        .unwrap_or_default();
    let dir = Path::new("/etc/apt/sources.list.d");
    repos.extend(
        read_dir_sorted(dir, "list")
            .iter()
            .flat_map(|t| parse_apt_list(t)),
    );
    repos.extend(
        read_dir_sorted(dir, "sources")
            .iter()
            .flat_map(|t| parse_deb822(t)),
    );
    finish(repos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_stripped() {
        assert_eq!(
            strip_credentials("https://user:s3cret@cdn.example.com/rhel9/$basearch/"),
            "https://cdn.example.com/rhel9/$basearch/"
        );
        assert_eq!(
            strip_credentials("https://mirror.example.com/x?token=abc"),
            "https://mirror.example.com/x"
        );
        assert_eq!(
            strip_credentials("https://a@b.example.com"),
            "https://b.example.com"
        );
        assert_eq!(strip_credentials("file:///srv/repo"), "file:///srv/repo");
    }

    #[test]
    fn yum_repo_file() {
        let t = "[baseos]\nname=Rocky Linux $releasever - BaseOS\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever\n#baseurl=http://dl.rockylinux.org/\nenabled=1\n\n[crb]\nname=CRB\nbaseurl=https://u:p@internal.example.com/crb/ https://backup/crb\nenabled=0\n";
        let r = parse_yum_repo(t);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].id, "baseos");
        assert_eq!(
            r[0].url.as_deref(),
            Some("https://mirrors.rockylinux.org/mirrorlist")
        );
        assert!(r[0].enabled);
        assert_eq!(
            r[1].url.as_deref(),
            Some("https://internal.example.com/crb/")
        );
        assert!(!r[1].enabled);
    }

    #[test]
    fn apt_one_line() {
        let t = "deb http://archive.ubuntu.com/ubuntu noble main restricted\n\
                 deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] https://u:p@repo.example.com/apt stable main\n\
                 # deb http://archive.ubuntu.com/ubuntu noble-backports main\n\
                 deb-src http://archive.ubuntu.com/ubuntu noble main\n\
                 # deb is the binary type, see sources.list(5)\n";
        let r = parse_apt_list(t);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].id, "http://archive.ubuntu.com/ubuntu noble");
        assert_eq!(r[1].url.as_deref(), Some("https://repo.example.com/apt"));
        assert!(!r[2].enabled);
    }

    #[test]
    fn deb822_sources() {
        let t = "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\nTypes: deb-src\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble\n\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\nEnabled: no\n";
        let r = parse_deb822(t);
        assert_eq!(r.len(), 3);
        assert_eq!(r[1].id, "http://archive.ubuntu.com/ubuntu noble-updates");
        assert!(!r[2].enabled);
    }
}
