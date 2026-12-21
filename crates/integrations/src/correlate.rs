//! Link external hosts to enrolled agents.
//!
//! Order of precedence:
//! 1. Manual links and exclusions made by an operator (never changed here).
//! 2. Host name: the external technical or visible name equals the agent's
//!    host name or its short form (before the first dot), case-insensitive,
//!    and exactly one agent matches.
//! 3. IP address: an external IP is one of the agent's addresses and
//!    exactly one agent has it.
//!
//! Ambiguous matches are left unlinked rather than guessed. An agent is
//! linked to at most one external host per integration.

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use crate::ExternalHost;

/// An enrolled agent as seen by correlation.
#[derive(Clone, Debug)]
pub struct Agent {
    pub id: Uuid,
    pub hostname: String,
    pub ips: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Hostname,
    Ip,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Hostname => "hostname",
            Method::Ip => "ip",
        }
    }
}

fn short(name: &str) -> String {
    name.split('.').next().unwrap_or(name).to_ascii_lowercase()
}

/// Automatic links for external hosts that have none yet.
///
/// `fixed` holds external ids whose link is decided (manual link or
/// exclusion) and `taken` the agents already linked to some external host
/// of this integration; neither is touched.
pub fn correlate(
    agents: &[Agent],
    external: &[ExternalHost],
    fixed: &HashSet<String>,
    taken: &HashSet<Uuid>,
) -> Vec<(String, Uuid, Method)> {
    let mut by_full: HashMap<String, Vec<Uuid>> = HashMap::new();
    let mut by_short: HashMap<String, Vec<Uuid>> = HashMap::new();
    let mut by_ip: HashMap<&str, Vec<Uuid>> = HashMap::new();
    for a in agents.iter().filter(|a| !taken.contains(&a.id)) {
        by_full
            .entry(a.hostname.to_ascii_lowercase())
            .or_default()
            .push(a.id);
        by_short.entry(short(&a.hostname)).or_default().push(a.id);
        for ip in &a.ips {
            by_ip.entry(ip.as_str()).or_default().push(a.id);
        }
    }
    let unique = |v: Option<&Vec<Uuid>>| -> Option<Uuid> {
        let v = v?;
        let mut ids: Vec<Uuid> = v.clone();
        ids.sort();
        ids.dedup();
        (ids.len() == 1).then(|| ids[0])
    };

    let mut proposed: Vec<(String, Uuid, Method)> = Vec::new();
    for h in external.iter().filter(|h| !fixed.contains(&h.external_id)) {
        let names = [Some(h.name.as_str()), h.display_name.as_deref()];
        let by_hostname = names.into_iter().flatten().find_map(|n| {
            let full = n.to_ascii_lowercase();
            unique(by_full.get(&full))
                .or_else(|| unique(by_short.get(&full)))
                .or_else(|| unique(by_short.get(&short(n))))
        });
        if let Some(id) = by_hostname {
            proposed.push((h.external_id.clone(), id, Method::Hostname));
            continue;
        }
        let ip_matches: HashSet<Uuid> = h
            .ips
            .iter()
            .filter_map(|ip| unique(by_ip.get(ip.as_str())))
            .collect();
        if ip_matches.len() == 1
            && let Some(id) = ip_matches.into_iter().next()
        {
            proposed.push((h.external_id.clone(), id, Method::Ip));
        }
    }

    // One external host per agent: drop agents claimed more than once.
    let mut count: HashMap<Uuid, usize> = HashMap::new();
    for (_, id, _) in &proposed {
        *count.entry(*id).or_default() += 1;
    }
    proposed.retain(|(_, id, _)| count[id] == 1);
    proposed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(id: &str, name: &str, ips: &[&str]) -> ExternalHost {
        ExternalHost {
            external_id: id.into(),
            name: name.into(),
            display_name: None,
            ips: ips.iter().map(|s| (*s).to_owned()).collect(),
            availability: "available",
            status: None,
            disabled: false,
        }
    }

    fn agent(n: u128, name: &str, ips: &[&str]) -> Agent {
        Agent {
            id: Uuid::from_u128(n),
            hostname: name.into(),
            ips: ips.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn hostname_then_ip_and_no_guessing() {
        let agents = vec![
            agent(1, "web-1.prod.example.com", &["10.0.0.5"]),
            agent(2, "db-1", &["10.0.0.6"]),
            agent(3, "app", &["10.0.0.7"]),
            agent(4, "app.staging", &["10.0.0.8"]),
            agent(5, "cache-a", &["10.0.0.9"]),
            agent(6, "cache-b", &["10.0.0.9"]),
        ];
        let external = vec![
            ext("1", "WEB-1", &[]),              // short name, case-insensitive
            ext("2", "database", &["10.0.0.6"]), // by IP
            ext("3", "app", &[]),                // two agents named app*: full name wins
            ext("4", "cache", &["10.0.0.9"]),    // IP shared by two agents: no link
            ext("5", "unknown", &["192.0.2.1"]),
        ];
        let links = correlate(&agents, &external, &HashSet::new(), &HashSet::new());
        assert_eq!(
            links,
            vec![
                ("1".into(), Uuid::from_u128(1), Method::Hostname),
                ("2".into(), Uuid::from_u128(2), Method::Ip),
                ("3".into(), Uuid::from_u128(3), Method::Hostname),
            ]
        );
    }

    #[test]
    fn manual_decisions_and_taken_agents_are_respected() {
        let agents = vec![agent(1, "web-1", &[]), agent(2, "web-2", &[])];
        let external = vec![ext("1", "web-1", &[]), ext("2", "web-2", &[])];
        let fixed: HashSet<String> = ["1".to_owned()].into();
        let taken: HashSet<Uuid> = [Uuid::from_u128(2)].into();
        assert!(correlate(&agents, &external, &fixed, &taken).is_empty());
    }

    #[test]
    fn one_external_host_per_agent() {
        let agents = vec![agent(1, "web-1", &["10.0.0.5"])];
        let external = vec![ext("1", "web-1", &[]), ext("2", "other", &["10.0.0.5"])];
        assert!(correlate(&agents, &external, &HashSet::new(), &HashSet::new()).is_empty());
    }
}
