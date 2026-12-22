//! Pure-Rust implementation of the VioletOS Agent companion protocol
//! (`docs/agent-protocol.md`).
//!
//! Designed to be cross-platform (Windows, Linux, macOS) with zero C/OpenSSL
//! build dependencies so it can power both a headless CLI/daemon and a Tauri v2
//! desktop UI.

pub mod crypto;
pub mod direct;
pub mod package;
pub mod record;
pub mod relay;
pub mod session;

pub const DEFAULT_RELAY_URL: &str = "https://relay.chariots.sh";
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
];
