//! Opaque random tokens. Only the SHA-256 hash of a token is stored; the
//! plaintext is shown to the client once.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const TOKEN_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Session,
    ApiToken,
    Csrf,
    /// One-time agent enrollment token.
    Enrollment,
    /// Lets a system send security events of one source.
    EventSource,
}

impl TokenKind {
    /// Prefixes make leaked tokens recognisable to secret scanners.
    pub const fn prefix(self) -> &'static str {
        match self {
            TokenKind::Session => "ips_",
            TokenKind::ApiToken => "ipt_",
            TokenKind::Csrf => "ipc_",
            TokenKind::Enrollment => "ipe_",
            TokenKind::EventSource => "ipv_",
        }
    }
}

pub struct GeneratedToken {
    /// Plaintext to return to the client once. Never log or persist this.
    pub plaintext: String,
    /// Hex SHA-256 of the plaintext, safe to store.
    pub hash: String,
}

impl std::fmt::Debug for GeneratedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedToken")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("system random number generator unavailable")]
pub struct RngError;

pub fn generate(kind: TokenKind) -> Result<GeneratedToken, RngError> {
    let mut buf = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut buf).map_err(|_| RngError)?;
    let plaintext = format!("{}{}", kind.prefix(), URL_SAFE_NO_PAD.encode(buf));
    let hash = hash_token(&plaintext);
    Ok(GeneratedToken { plaintext, hash })
}

pub fn hash_token(plaintext: &str) -> String {
    hex::encode(Sha256::digest(plaintext.as_bytes()))
}

/// Cheap syntactic check before touching the database.
pub fn looks_valid(kind: TokenKind, plaintext: &str) -> bool {
    plaintext.len() == kind.prefix().len() + 43
        && plaintext.starts_with(kind.prefix())
        && plaintext[kind.prefix().len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Constant-time string comparison for secrets.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_unique_and_valid() {
        let a = generate(TokenKind::ApiToken).expect("rng");
        let b = generate(TokenKind::ApiToken).expect("rng");
        assert_ne!(a.plaintext, b.plaintext);
        assert!(looks_valid(TokenKind::ApiToken, &a.plaintext));
        assert!(!looks_valid(TokenKind::Session, &a.plaintext));
        assert_eq!(hash_token(&a.plaintext), a.hash);
        assert_eq!(a.hash.len(), 64);
    }

    #[test]
    fn debug_does_not_leak_plaintext() {
        let t = generate(TokenKind::Session).expect("rng");
        assert!(!format!("{t:?}").contains(&t.plaintext));
    }

    #[test]
    fn rejects_malformed() {
        assert!(!looks_valid(TokenKind::Session, "ips_short"));
        assert!(!looks_valid(
            TokenKind::Session,
            &format!("ips_{}", "!".repeat(43))
        ));
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }
}
