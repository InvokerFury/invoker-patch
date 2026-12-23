//! Authentication primitives: Argon2id password hashing, password policy and
//! opaque bearer tokens (sessions, API tokens, CSRF tokens).
//!
//! Argon2 hashing is CPU and memory heavy; async callers must run
//! [`password::hash`] and [`password::verify`] on a blocking thread.

pub mod password;
pub mod policy;
pub mod token;
pub mod totp;

pub use password::PasswordError;
pub use policy::{PasswordPolicy, PolicyViolation};
pub use token::{GeneratedToken, TokenKind};
