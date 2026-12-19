pub mod protected_processes;

pub use protected_processes::{ProcessProtection, ProtectedProcesses, TokenCheck, NETWORKING_SERVICES};

use onl_core::models::ProcessTrafficInfo;

/// Read-only view of per-process traffic used by quota and alert tracking.
pub trait TrafficUsageSource: Send + Sync {
    fn get_all_processes(&self) -> Vec<ProcessTrafficInfo>;

    /// What every process moved since the service started, for counting quotas. Unlike
    /// `get_all_processes` it keeps processes that exited, under their name, path and services.
    fn get_usage_totals(&self) -> Vec<ProcessTrafficInfo> {
        self.get_all_processes()
    }
}

/// Which Windows services run in each process.
pub trait ServiceHostsSource: Send + Sync {
    /// The services running in the process as of the last read, or None when none were.
    fn services_in(&self, process_id: u32) -> Option<Vec<String>>;

    /// `services_in`, and a svchost the last read didn't have may trigger a background re-read.
    fn resolve(&self, process_id: u32, process_name: &str) -> Option<Vec<String>>;

    fn refresh(&self);

    /// Enables or disables fast service-list refresh while svchost processes are limited or blocked.
    fn set_fast_refresh(&self, _active: bool) {}
}
