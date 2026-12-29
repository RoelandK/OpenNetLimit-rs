pub mod authenticode_signer;
pub mod authenticode_signer_cache;
pub mod auto_pause_watcher;
pub mod connection_logger;
pub mod dns_domain_cache;
pub mod dns_resolver;
pub mod dns_response_parser;
pub mod etw_dns_watcher;
pub mod held_process;
pub mod icmp_ping;
pub mod limit_watch;
pub mod network_watcher;
pub mod nlm_networks;
pub mod process_families;
pub mod process_image;
pub mod process_token;
pub mod running_processes;
pub mod protected_processes;
pub mod service_hosts;
pub mod tls_hello;
pub mod traffic_monitor;
pub mod url_capture;

pub use authenticode_signer::verify_windows_authenticode_publisher;
pub use authenticode_signer_cache::{AuthenticodeSignerCache, PublisherVerifiedHandler};
pub use auto_pause_watcher::{AutoPauseDecision, AutoPauseEvaluation, AutoPauseWatcher};
pub use connection_logger::{ConnectionLogEntry, ConnectionLogger};
pub use dns_domain_cache::DnsDomainCache;
pub use dns_resolver::DnsResolver;
pub use dns_response_parser::{DnsRecord, DnsResponseParser};
pub use etw_dns_watcher::{EtwDnsCompletedEvent, EtwDnsParser, EtwDnsQueryEvent, EtwDnsWatcher};
pub use held_process::HeldState;
pub use icmp_ping::PingTargetState;
pub use limit_watch::{LimitWatch, Limited};
pub use network_watcher::NetworkWatcher;
pub use process_families::ProcessFamilies;
pub use process_token::TokenCheckCacheFn;
pub use running_processes::{read as read_running_processes, RunningProcess};
pub use protected_processes::{ProcessProtection, ProtectedProcesses, TokenCheck, NETWORKING_SERVICES};
pub use service_hosts::ServiceHosts;
pub use tls_hello::{normalize_domain, TlsHello, TlsHelloStep, TlsSegment};
pub use url_capture::{UrlCapture, UrlEventHandler};
pub use traffic_monitor::{TrafficMonitor, TrafficMonitorOptions};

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
