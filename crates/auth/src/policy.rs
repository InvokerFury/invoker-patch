//! Password policy following NIST SP 800-63B: length over composition rules,
//! reject known-common passwords and passwords derived from the username.

/// Small built-in blocklist of the most common passwords. Deployments can
/// extend this later with a breached-password corpus.
const COMMON: &[&str] = &[
    "password",
    "password1",
    "password123",
    "123456789012",
    "qwertyuiop",
    "letmein",
    "welcome",
    "administrator",
    "changeme",
    "iloveyou",
    "1q2w3e4r5t6y",
    "passw0rd",
    "qwerty123456",
    "admin123",
    "abc123456789",
    "000000000000",
    "111111111111",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyViolation {
    #[error("password must be at least {0} characters")]
    TooShort(usize),
    #[error("password must be at most {0} characters")]
    TooLong(usize),
    #[error("password is too common")]
    Common,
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
        if COMMON.iter().any(|c| lower == *c) {
            return Err(PolicyViolation::Common);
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
        assert_eq!(
            PasswordPolicy::default().check("QWERTY123456", "alice"),
            Err(PolicyViolation::Common)
        );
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
