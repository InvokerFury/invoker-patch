//! Password policy following NIST SP 800-63B: length over composition rules,
//! reject often used passwords and those made of the username or of words of
//! this product.

use sha2::{Digest, Sha256};

/// Often used passwords as sorted hash prefixes, see `data/README.md`.
static COMMON: &[u8] = include_bytes!("../data/common.bin");
const PREFIX: usize = 5;

/// Words that whoever guesses a password here tries first.
const CONTEXT: &[&str] = &[
    "invoker",
    "unified",
    "platform",
    "patch",
    "administrator",
    "admin",
    "password",
    "passw0rd",
    "p@ssw0rd",
    "changeme",
    "welcome",
    "letmein",
    "server",
    "linux",
    "root",
];

/// What has to be left of a password without [`CONTEXT`], in letters.
const MIN_OWN_LETTERS: usize = 4;

fn is_common(lower: &str) -> bool {
    let hash = Sha256::digest(lower.as_bytes());
    let (entries, _) = COMMON.as_chunks::<PREFIX>();
    entries
        .binary_search_by(|e| e.as_slice().cmp(&hash[..PREFIX]))
        .is_ok()
}

/// Whether a password is one of the words of [`CONTEXT`] with digits, signs
/// or a few letters around it, such as `InvokerPatch-2026!`.
fn is_context_word(lower: &str) -> bool {
    let mut rest = lower.to_owned();
    for word in CONTEXT {
        rest = rest.replace(word, " ");
    }
    rest.len() < lower.len() && rest.chars().filter(|c| c.is_alphabetic()).count() < MIN_OWN_LETTERS
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyViolation {
    #[error("password must be at least {0} characters")]
    TooShort(usize),
    #[error("password must be at most {0} characters")]
    TooLong(usize),
    #[error("password is too common")]
    Common,
    #[error("password is a word that is easy to guess here, with digits or signs added")]
    Context,
    #[error("password must not contain the username")]
    ContainsUsername,
    #[error("password must contain more than one distinct character class or be longer")]
    LowVariety,
}

#[derive(Debug, Clone)]
pub struct PasswordPolicy {
    pub min_length: usize,
    pub max_length: usize,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 12,
            max_length: 256,
        }
    }
}

impl PasswordPolicy {
    pub fn new(min_length: usize) -> Self {
        Self {
            min_length,
            ..Self::default()
        }
    }

    pub fn check(&self, password: &str, username: &str) -> Result<(), PolicyViolation> {
        let len = password.chars().count();
        if len < self.min_length {
            return Err(PolicyViolation::TooShort(self.min_length));
        }
        if len > self.max_length {
            return Err(PolicyViolation::TooLong(self.max_length));
        }
        let lower = password.to_lowercase();
        if is_common(&lower) {
            return Err(PolicyViolation::Common);
        }
        if is_context_word(&lower) {
            return Err(PolicyViolation::Context);
        }
        let user = username.trim().to_lowercase();
        if user.len() >= 3 && lower.contains(&user) {
            return Err(PolicyViolation::ContainsUsername);
        }
        let distinct: std::collections::HashSet<char> = password.chars().collect();
        if distinct.len() < 4 {
            return Err(PolicyViolation::LowVariety);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_long_passphrase() {
        assert!(
            PasswordPolicy::default()
                .check("tangerine-orbit-42-lantern", "alice")
                .is_ok()
        );
    }

    #[test]
    fn rejects_short() {
        assert_eq!(
            PasswordPolicy::default().check("Sh0rt!", "alice"),
            Err(PolicyViolation::TooShort(12))
        );
    }

    #[test]
    fn rejects_common_case_insensitive() {
        for p in [
            "QWERTY123456",
            "basketball11",
            "1qaz2wsx3edc",
            "iloveyou1234",
        ] {
            assert_eq!(
                PasswordPolicy::default().check(p, "alice"),
                Err(PolicyViolation::Common),
                "{p}"
            );
        }
    }

    #[test]
    fn the_list_of_common_passwords_is_complete_and_sorted() {
        let (entries, rest) = COMMON.as_chunks::<PREFIX>();
        assert!(rest.is_empty());
        assert!(entries.len() > 19_000, "{}", entries.len());
        assert!(entries.is_sorted());
    }

    #[test]
    fn rejects_words_of_this_product_with_decoration() {
        for p in [
            "InvokerPatch2026",
            "invoker-platform!1",
            "P@ssw0rd-2026-12",
            "Admin.Server.01",
        ] {
            assert_eq!(
                PasswordPolicy::default().check(p, "alice"),
                Err(PolicyViolation::Context),
                "{p}"
            );
        }
        // The same words are fine inside something of one's own.
        for p in ["patch-tangerine-orbit", "93184-20571-66204"] {
            assert_eq!(PasswordPolicy::default().check(p, "alice"), Ok(()), "{p}");
        }
    }

    #[test]
    fn rejects_username() {
        assert_eq!(
            PasswordPolicy::default().check("my-Alice-password-9", "alice"),
            Err(PolicyViolation::ContainsUsername)
        );
    }

    #[test]
    fn rejects_repeated_chars() {
        assert_eq!(
            PasswordPolicy::default().check("aaaaaaaaaaaaaaab", "bob"),
            Err(PolicyViolation::LowVariety)
        );
    }
}
