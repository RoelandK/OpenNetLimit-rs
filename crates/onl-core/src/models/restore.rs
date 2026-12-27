//! Backup/restore summary shapes, mirroring `Core/Models/RestoreResult.cs`.

use serde::{Deserialize, Serialize};

/// What restoring a backup changes: the setup before it, and the one it leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    /// It was only checked, so nothing changed.
    pub preview: bool,
    pub before: SetupCounts,
    pub after: SetupCounts,
}

/// How much a setup holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SetupCounts {
    pub rules: i32,
    pub alerts: i32,
    pub profiles: i32,
    /// Whether there's a whole-PC limit for every profile.
    pub pc_limit: bool,
    pub auto_pause_programs: i32,
    /// Whether Ask mode is turned on by hand, not by a metered connection.
    pub ask_mode: bool,
    pub metered_networks: i32,
}
