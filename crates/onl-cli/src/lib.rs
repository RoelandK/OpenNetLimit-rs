//! `onl` - the OpenNetLimit-RS command-line client (Rust port of `OpenNetLimit.CLI`).

pub mod api_key;
pub mod cli;
pub mod commands;
pub mod console;
pub mod data;
pub mod diagnose;
pub mod explain;
pub mod jsonc;
pub mod jsonfmt;
pub mod mcp;
pub mod missing;
pub mod pipe;
pub mod roundtrip;
pub mod selftest;
pub mod transport;
pub mod update;
pub mod winhttp;
pub mod zip;

pub use cli::{run, App, Backend, Console, RealBackend};
