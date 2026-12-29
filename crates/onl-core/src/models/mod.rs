pub mod ask_mode;
pub mod auto_pause;
pub mod bandwidth_alert;
pub mod bandwidth_rule;
pub mod connection_history;
pub mod connection_info;
pub mod family_head;
pub mod geoip;
pub mod history_retention;
pub mod ip_names;
pub mod limit_overrun;
pub mod metered_networks;
pub mod network_state;
pub mod new_app;
pub mod pc_limit_suggestion;
pub mod plugin;
pub mod port_filter;
pub mod port_owner;
pub mod process_traffic;
pub mod process_verification;
pub mod profile;
pub mod quality;
pub mod restore;
pub mod snapshot;
pub mod traffic_priority;
pub mod url_log;
pub mod whole_pc_limit;

pub use ask_mode::*;
pub use auto_pause::*;
pub use bandwidth_alert::*;
pub use bandwidth_rule::*;
pub use connection_history::*;
pub use connection_info::*;
pub use family_head::*;
pub use geoip::*;
pub use history_retention::*;
pub use ip_names::*;
pub use limit_overrun::*;
pub use metered_networks::*;
pub use network_state::*;
pub use new_app::*;
pub use pc_limit_suggestion::*;
pub use plugin::*;
pub use port_filter::*;
pub use port_owner::*;
pub use process_traffic::*;
pub use process_verification::*;
pub use profile::*;
pub use quality::*;
pub use restore::*;
pub use snapshot::*;
pub use traffic_priority::*;
pub use url_log::*;
pub use whole_pc_limit::*;

use chrono::{DateTime, Utc};

pub(crate) fn utc_now() -> DateTime<Utc> {
    Utc::now()
}
