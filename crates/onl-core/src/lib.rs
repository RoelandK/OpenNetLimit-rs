#![forbid(unsafe_code)]

//! Shared models, wire protocol definitions and utilities for OpenNetLimit.

pub mod byte_formatting;
pub mod env_helper;
pub mod ipc;
#[macro_use]
pub mod json_enum;
pub mod models;
pub mod process_names;
pub mod speed_text;
pub mod update_checker;
pub mod wildcard;
pub mod windows_folders;

pub use byte_formatting::{format_bytes, format_rate};
pub use env_helper::is_enabled;
pub use json_enum::*;
pub use process_names::normalize_process_name;
pub use speed_text::{try_parse as try_parse_speed, RateDisplayUnit, TypedSpeed};
pub use wildcard::wildcard_match;
pub use windows_folders::WindowsFolders;
