//! `onl` — the OpenNetLimit command-line client (Rust port of `OpenNetLimit.CLI`).

pub mod api_key;
pub mod cli;
pub mod commands;
pub mod console;
pub mod diagnose;
pub mod jsonc;
pub mod jsonfmt;
pub mod mcp;
pub mod pipe;
pub mod selftest;
pub mod transport;
pub mod winhttp;
pub mod zip;

pub use cli::{run, App, Backend, Console, RealBackend};
