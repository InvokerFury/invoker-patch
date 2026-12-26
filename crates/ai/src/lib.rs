//! What the platform needs to work with a language model: connections to
//! providers ([`provider`]), the closed list of tools a model may use
//! ([`tools`]) and the removal of secrets before text leaves the server
//! ([`redact`]).
//!
//! A model reads and proposes. Nothing here can change a host or a setting,
//! and nothing here decides what a user may see: the caller checks the
//! permission of each tool against the user who asked. See
//! `docs/architecture/adr/0012-ai-gateway.md`.

pub mod provider;
pub mod redact;
pub mod tools;
