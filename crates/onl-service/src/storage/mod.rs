//! Persistent storage: state files under `%ProgramData%\OpenNetLimit` and the SQLite traffic
//! history database.

pub mod data_folder_access;
pub mod setup_backup;
pub mod state_file_store;
pub mod traffic_stats_db;

pub use data_folder_access::{
    aces_allow_others_to_change, aces_allow_others_to_read, is_trusted_file, others_can_read_in,
    secure as secure_data_folder, AceEntry, DataFolderAccess, DataFolderState,
};
pub use setup_backup::SetupBackup;
pub use state_file_store::{StateFileStore, TrackedFileKind, TrackedFileState};
pub use traffic_stats_db::{
    ProcessTotalEntry, TrafficStatEntry, TrafficStatsDb, TrafficStatsError,
};
