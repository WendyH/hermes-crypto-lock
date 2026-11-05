//! Hermes Crypto Lock command-helper client.
//!
//! One run delivers one payload; there is no daemon and no state.

#![deny(clippy::print_stdout)]
#![deny(clippy::print_stderr)]
#![deny(unsafe_code)]

pub mod api;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod guard;
pub mod logging;
pub mod output;
#[allow(unsafe_code)]
pub mod proc;
pub mod tls;
