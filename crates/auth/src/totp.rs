//! Time-based one-time codes (RFC 6238: SHA-1, 6 digits, 30 seconds, which
//! is what every authenticator app supports) and recovery codes.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::token::{RngError, constant_time_eq, hash_token};

const STEP_SECS: i64 = 30;
/// Steps accepted before and after the current one, for clock differences.
const SKEW: i64 = 1;
pub const RECOVERY_CODES: usize = 10;

/// A new 160-bit secret in base32, as authenticator apps expect it.
pub fn generate_secret() -> Result<String, RngError> {
    let mut buf = [0u8; 20];
    getrandom::fill(&mut buf).map_err(|_| RngError)?;
    Ok(BASE32_NOPAD.encode(&buf))
}

fn code_at(key: &[u8], step: i64) -> Option<String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest.last()? & 0x0f);
    let word: [u8; 4] = digest.get(offset..offset + 4)?.try_into().ok()?;
    let n = (u32::from_be_bytes(word) & 0x7fff_ffff) % 1_000_000;
    Some(format!("{n:06}"))
}

/// The code an authenticator app shows at `unix` seconds.
pub fn code(secret: &str, unix: i64) -> Option<String> {
    code_at(
        &BASE32_NOPAD.decode(secret.as_bytes()).ok()?,
        unix.div_euclid(STEP_SECS),
    )
}

/// The time step `input` belongs to, if it is a valid code around `unix`.
/// The caller must refuse a step it has accepted before.
pub fn verify(secret: &str, input: &str, unix: i64) -> Option<i64> {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).ok()?;
    let input: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let now = unix.div_euclid(STEP_SECS);
    let mut found = None;
    for step in now - SKEW..=now + SKEW {
        if constant_time_eq(&code_at(&key, step)?, &input) {
            found = Some(step);
        }
    }
    found
}

/// `otpauth://` address for the QR code.
pub fn uri(issuer: &str, account: &str, secret: &str) -> String {
    let (issuer, account) = (percent(issuer), percent(account));
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}\
         &algorithm=SHA1&digits=6&period=30"
    )
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Ten one-time codes of 80 random bits, like `ABCD-EFGH-IJKL-MNOP`.
pub fn generate_recovery_codes() -> Result<Vec<String>, RngError> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut buf = [0u8; 10];
            getrandom::fill(&mut buf).map_err(|_| RngError)?;
            let raw = BASE32_NOPAD.encode(&buf);
            Ok(format!(
                "{}-{}-{}-{}",
                &raw[..4],
                &raw[4..8],
                &raw[8..12],
                &raw[12..]
            ))
        })
        .collect()
}

/// Hash to store or look up; case, spaces and dashes do not matter.
/// `None` when the input cannot be a recovery code.
pub fn recovery_hash(input: &str) -> Option<String> {
    let raw: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (raw.len() == 16 && raw.bytes().all(|b| b.is_ascii_alphanumeric())).then(|| hash_token(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "12345678901234567890", the SHA-1 secret of RFC 6238 appendix B.
    const RFC: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn matches_the_rfc_test_vectors() {
        for (unix, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code(RFC, unix).as_deref(), Some(expected));
        }
    }

    #[test]
    fn accepts_one_step_of_clock_difference() {
        let now = 1_234_567_890;
        let c = code(RFC, now).expect("code");
        let step = now / 30;
        for shift in [-30, 0, 30] {
            assert_eq!(verify(RFC, &c, now + shift), Some(step));
        }
        assert_eq!(verify(RFC, &c, now + 61), None);
        assert_eq!(
            verify(RFC, &format!("{} {}", &c[..3], &c[3..]), now),
            Some(step)
        );
        for bad in ["", "12345", "1234567", "abcdef"] {
            assert_eq!(verify(RFC, bad, now), None);
        }
    }

    #[test]
    fn secrets_and_recovery_codes_are_random() {
        let s = generate_secret().expect("rng");
        assert_eq!(s.len(), 32);
        assert_ne!(s, generate_secret().expect("rng"));
        let codes = generate_recovery_codes().expect("rng");
        assert_eq!(codes.len(), RECOVERY_CODES);
        let hash = recovery_hash(&codes[0]).expect("hash");
        let typed = codes[0].to_lowercase().replace('-', " ");
        assert_eq!(recovery_hash(&typed), Some(hash.clone()));
        assert_ne!(recovery_hash(&codes[1]), Some(hash));
        assert_eq!(recovery_hash("123456"), None);
    }

    #[test]
    fn uri_escapes_names() {
        assert_eq!(
            uri("Invoker Patch", "a@b", "ABC"),
            "otpauth://totp/Invoker%20Patch:a%40b?secret=ABC&issuer=Invoker%20Patch&algorithm=SHA1&digits=6&period=30"
        );
    }
}
