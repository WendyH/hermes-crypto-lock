//! Hermes Crypto Lock command-helper client.
//!
//! One run delivers one payload, or `--broker` keeps the lease in RAM and
//! serves local IPC for `key_cmd` and the Hermes secret-source plugin.

#![deny(clippy::print_stdout)]
#![deny(clippy::print_stderr)]
#![deny(unsafe_code)]

pub mod api;
pub mod broker;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod guard;
pub mod ipc;
pub mod logging;
pub mod output;
#[allow(unsafe_code)]
pub mod platform_cache;
#[allow(unsafe_code)]
pub mod proc;
pub mod run;
pub mod session;
pub mod tls;
