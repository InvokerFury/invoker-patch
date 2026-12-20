use std::sync::OnceLock;

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};

/// Upper bound on accepted password length, to bound hashing cost.
pub const MAX_PASSWORD_BYTES: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("password exceeds {MAX_PASSWORD_BYTES} bytes")]
    TooLong,
    #[error("password hashing failed")]
    Hash,
}

fn hasher() -> Argon2<'static> {
    // Argon2id, v19, m=19 MiB, t=2, p=1 (RFC 9106 / OWASP recommended baseline).
    Argon2::default()
}

/// Hash a password with Argon2id and a random 16-byte salt. Returns a PHC string.
pub fn hash(password: &str) -> Result<String, PasswordError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordError::TooLong);
    }
    let hash: PasswordHash = hasher()
        .hash_password(password.as_bytes())
        .map_err(|_| PasswordError::Hash)?;
    Ok(hash.to_string())
}

/// Verify a password against a stored PHC string. Malformed hashes never verify.
pub fn verify(password: &str, phc: &str) -> bool {
    if password.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    hasher()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Spend the same time as a real verification when the account does not
/// exist, so response timing does not reveal valid usernames.
pub fn verify_dummy(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let phc = DUMMY.get_or_init(|| hash("invoker-dummy-password-for-timing").unwrap_or_default());
    let _ = verify(password, phc);
}

/// True if the stored hash uses parameters weaker than the current defaults.
pub fn needs_rehash(phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return true;
    };
    let current = argon2::Params::DEFAULT;
    let get = |k: &str| {
        parsed
            .params
            .get_decimal(k)
            .map(|v| v as u64)
            .unwrap_or_default()
    };
    parsed.algorithm.as_str() != "argon2id"
        || get("m") < u64::from(current.m_cost())
        || get("t") < u64::from(current.t_cost())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let phc = hash("correct horse battery staple").expect("hash");
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify("correct horse battery staple", &phc));
        assert!(!verify("wrong horse battery staple", &phc));
    }

    #[test]
    fn salts_are_unique() {
        let a = hash("same password here").expect("hash");
        let b = hash("same password here").expect("hash");
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_hash_never_verifies() {
        assert!(!verify("x", "not-a-hash"));
        assert!(!verify("x", ""));
    }

    #[test]
    fn overlong_password_rejected() {
        let long = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(matches!(hash(&long), Err(PasswordError::TooLong)));
    }

    #[test]
    fn rehash_detection() {
        let phc = hash("another long password").expect("hash");
        assert!(!needs_rehash(&phc));
        assert!(needs_rehash(
            "$argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"
        ));
        assert!(needs_rehash("garbage"));
    }
}
