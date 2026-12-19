//! Persistent storage: state files under `%ProgramData%\OpenNetLimit` and the SQLite traffic
//! history database.

pub mod state_file_store;
pub mod traffic_stats_db;

pub use state_file_store::{StateFileStore, TrackedFileKind, TrackedFileState};
pub use traffic_stats_db::{
    ProcessTotalEntry, TrafficStatEntry, TrafficStatsDb, TrafficStatsError,
};
