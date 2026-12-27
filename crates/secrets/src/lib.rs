//! Encryption of secrets stored in the database, such as Telegram bot
//! tokens and SMTP passwords.
//!
//! Values are sealed with XChaCha20-Poly1305 under a 256-bit master key
//! that comes from the environment (`INVOKER_SECRETS__MASTER_KEY`), never
//! from the database. The record's identity (e.g. `channel:<uuid>`) is
//! bound as associated data, so a ciphertext copied to another row does not
//! decrypt. Each sealed value names the key that sealed it; older keys can
//! be kept for decryption while values are re-sealed under a new one
//! (rotation).
//!
//! Sealed format: `v1.<key-id>.<base64(nonce || ciphertext || tag)>`.

pub mod source;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};

const NONCE_LEN: usize = 24;
const VERSION: &str = "v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SecretError {
    #[error("the master key must be 32 bytes, base64-encoded")]
    BadKey,
    #[error("no master key is configured; set INVOKER_SECRETS__MASTER_KEY")]
    NoKey,
    #[error("the value was sealed with key {0}, which is not configured")]
    UnknownKey(String),
    #[error("the sealed value is malformed")]
    Malformed,
    #[error("the sealed value failed authentication (wrong key or record)")]
    Tampered,
    #[error("no random numbers available")]
    Random,
}

struct Key {
    id: String,
    cipher: XChaCha20Poly1305,
}

impl Key {
    fn parse(b64: &str) -> Result<Self, SecretError> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| SecretError::BadKey)?;
        if raw.len() != 32 {
            return Err(SecretError::BadKey);
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&raw).map_err(|_| SecretError::BadKey)?;
        // A short, non-secret fingerprint names the key in sealed values.
        let id =
            hex::encode(&Sha256::digest([b"invoker-secret-key:".as_slice(), &raw].concat())[..4]);
        Ok(Self { id, cipher })
    }
}

/// Seals and opens secrets. Cheap to clone behind an `Arc`.
pub struct SecretBox {
    current: Option<Key>,
    previous: Vec<Key>,
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBox")
            .field("key_id", &self.key_id())
            .field("previous_keys", &self.previous.len())
            .finish()
    }
}

impl SecretBox {
    /// `current` seals new values; `previous` keys only open old ones.
    pub fn new(current: Option<&str>, previous: &[String]) -> Result<Self, SecretError> {
        Ok(Self {
            current: current
                .filter(|k| !k.trim().is_empty())
                .map(Key::parse)
                .transpose()?,
            previous: previous
                .iter()
                .filter(|k| !k.trim().is_empty())
                .map(|k| Key::parse(k))
                .collect::<Result<_, _>>()?,
        })
    }

    /// A box without keys: every seal and open fails with [`SecretError::NoKey`].
    pub fn disabled() -> Self {
        Self {
            current: None,
            previous: vec![],
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.current.is_some()
    }

    pub fn key_id(&self) -> Option<&str> {
        self.current.as_ref().map(|k| k.id.as_str())
    }

    /// Whether values sealed with the key of this id can be opened.
    pub fn has_key(&self, id: &str) -> bool {
        self.current
            .iter()
            .chain(&self.previous)
            .any(|k| k.id == id)
    }

    /// Generate a new random master key (base64), e.g. for installation.
    pub fn generate_key() -> Result<String, SecretError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| SecretError::Random)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(raw))
    }

    /// Encrypt `plaintext` for the record named by `context`.
    pub fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError> {
        let key = self.current.as_ref().ok_or(SecretError::NoKey)?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| SecretError::Random)?;
        let ct = key
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| SecretError::Malformed)?;
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct);
        Ok(format!("{VERSION}.{}.{}", key.id, B64.encode(blob)))
    }

    /// Decrypt a value sealed for `context`.
    pub fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError> {
        let mut parts = sealed.splitn(3, '.');
        let (Some(VERSION), Some(id), Some(body)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(SecretError::Malformed);
        };
        let key = self
            .current
            .iter()
            .chain(self.previous.iter())
            .find(|k| k.id == id)
            .ok_or_else(|| {
                if self.current.is_none() && self.previous.is_empty() {
                    SecretError::NoKey
                } else {
                    SecretError::UnknownKey(id.to_owned())
                }
            })?;
        let blob = B64.decode(body).map_err(|_| SecretError::Malformed)?;
        if blob.len() < NONCE_LEN + 16 {
            return Err(SecretError::Malformed);
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| SecretError::Malformed)?;
        let pt = key
            .cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ct,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| SecretError::Tampered)?;
        String::from_utf8(pt).map_err(|_| SecretError::Malformed)
    }

    /// Whether a sealed value should be re-sealed under the current key.
    pub fn needs_rotation(&self, sealed: &str) -> bool {
        match (self.key_id(), sealed.split('.').nth(1)) {
            (Some(cur), Some(id)) => cur != id,
            _ => false,
        }
    }
}

/// Mask a secret for display: only its last 4 characters, if it is long
/// enough that this reveals little.
pub fn mask(secret: &str) -> String {
    let n = secret.chars().count();
    if n < 12 {
        "••••".to_owned()
    } else {
        let tail: String = secret.chars().skip(n - 4).collect();
        format!("••••{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        SecretBox::generate_key().expect("key")
    }

    #[test]
    fn seal_and_open_bound_to_context() {
        let b = SecretBox::new(Some(&key()), &[]).expect("box");
        let sealed = b.seal("channel:1", "123456:ABC-bot-token").expect("seal");
        assert!(sealed.starts_with("v1."));
        assert!(!sealed.contains("bot-token"));
        assert_eq!(
            b.open("channel:1", &sealed).expect("open"),
            "123456:ABC-bot-token"
        );
        // Copied to another record: refused.
        assert_eq!(b.open("channel:2", &sealed), Err(SecretError::Tampered));
        // Two seals of the same value differ (random nonce).
        assert_ne!(
            sealed,
            b.seal("channel:1", "123456:ABC-bot-token").expect("seal")
        );
        // Tampering is detected.
        let mut bad = sealed.clone();
        bad.pop();
        bad.push(if sealed.ends_with('A') { 'B' } else { 'A' });
        assert!(b.open("channel:1", &bad).is_err());
    }

    #[test]
    fn rotation_keeps_old_values_readable() {
        let old = key();
        let new = key();
        let b1 = SecretBox::new(Some(&old), &[]).expect("box");
        let sealed = b1.seal("c", "pw").expect("seal");
        let b2 = SecretBox::new(Some(&new), std::slice::from_ref(&old)).expect("box");
        assert!(b2.needs_rotation(&sealed));
        assert_eq!(b2.open("c", &sealed).expect("open"), "pw");
        assert!(!b2.needs_rotation(&b2.seal("c", "pw").expect("seal")));
        let b3 = SecretBox::new(Some(&new), &[]).expect("box");
        assert!(matches!(
            b3.open("c", &sealed),
            Err(SecretError::UnknownKey(_))
        ));
    }

    #[test]
    fn bad_and_missing_keys() {
        assert_eq!(
            SecretBox::new(Some("short"), &[]).err(),
            Some(SecretError::BadKey)
        );
        let none = SecretBox::disabled();
        assert_eq!(none.seal("c", "x"), Err(SecretError::NoKey));
        assert!(!format!("{:?}", SecretBox::new(Some(&key()), &[]).expect("b")).contains('='));
        assert_eq!(mask("123456789:AAEhBOweik6ad6PsVM"), "••••PsVM");
        assert_eq!(mask("short"), "••••");
    }
}
