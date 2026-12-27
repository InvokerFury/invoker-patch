//! The security documents name tests as proof. A name without a test proves
//! nothing.

use std::collections::BTreeSet;
use std::path::Path;

const DOCUMENTS: &[&str] = &["docs/security/testing.md", "docs/security/threat-model.md"];

fn functions(dir: &Path, into: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).expect("directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            functions(&path, into);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let source = std::fs::read_to_string(&path).expect("source");
            for line in source.lines() {
                if let Some((_, rest)) = line.split_once("fn ") {
                    let end = rest.find(|c: char| !c.is_alphanumeric() && c != '_');
                    into.insert(rest[..end.unwrap_or(rest.len())].to_owned());
                }
            }
        }
    }
}

/// Names in the documents that are no test.
const OTHER: &[&str] = &["must_change_password"];

/// `like_this`, with at least two underscores: settings and permissions have fewer.
fn named_tests(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2).filter(|w| {
        w.matches('_').count() >= 2 && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

#[test]
fn the_names_in_the_security_documents_exist() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut known = BTreeSet::new();
    functions(&root.join("apps"), &mut known);
    functions(&root.join("crates"), &mut known);
    let mut missing = Vec::new();
    for document in DOCUMENTS {
        let text = std::fs::read_to_string(root.join(document)).expect("document");
        // Code blocks have three marks and would shift the count.
        let text = text.replace("```", "");
        assert!(named_tests(&text).count() > 50, "{document}");
        missing.extend(
            named_tests(&text)
                .filter(|n| !known.contains(*n) && !OTHER.contains(n))
                .map(|n| format!("{document}: {n}")),
        );
    }
    assert!(missing.is_empty(), "no such test:\n{}", missing.join("\n"));
}
