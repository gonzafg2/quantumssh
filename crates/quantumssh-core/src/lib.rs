//! Core library of the `QuantumSSH` server.
//!
//! `QuantumSSH` is a memory-safe, post-quantum-first SSH server built
//! greenfield on existing cryptographic primitive crates (RFC-0003).
//! This crate holds all server logic; the `quantumssh` binary is a
//! thin entrypoint over it (ADR-0017).
//!
//! The crate is built with `unsafe_code = "forbid"` workspace-wide
//! (ADR-0018) and emits logs exclusively through the [`tracing`]
//! facade — it never installs a subscriber (ADR-0024).
//!
//! Protocol modules (wire framing, key exchange, transport state
//! machine, authentication, channels) land milestone by milestone;
//! only functional code is merged — the project forbids stubs.

pub mod account;
pub mod admission;
pub mod auth;
pub mod cert;
mod channel;
pub mod cipher;
mod composite;
mod exec;
// ADR-0060 §3: the only `cfg(fuzzing)` in first-party code. cargo-fuzz
// sets the flag; no other build does.
#[cfg(fuzzing)]
pub mod fuzzing;
pub mod host_key;
pub mod kex;
pub mod launcher;
pub mod pty;
pub mod server;
pub mod session_helper;
pub mod sftp;
// The residue tests' probe reads /proc (ADR-0061 §5, ADR-0075 §5).
#[cfg(all(test, target_os = "linux"))]
mod stack_probe;
pub mod transport;
pub mod wire;
