//! Packet interception: WinDivert handles, packet parsing/classification, the packet loop,
//! flow tracking, socket owners, tunnel adapters and driver lifecycle helpers.

pub mod cancel_token;
pub mod driver_preflight;
pub mod driver_signature;
pub mod driver_unloader;
pub mod flow_tracker;
pub mod lookup_port_tunnels;
pub mod os_socket_table;
pub mod packet_endpoints;
pub mod packet_scheduler;
pub mod route_hops;
pub mod socket_owners;
pub mod transition_servers;
pub mod tunnel_adapters;
pub mod udp_fragments;
pub mod windivert;
pub mod windivert_address;
pub mod windivert_driver_service;
pub mod windivert_interceptor;
pub mod windivert_open_exception;
pub mod windows_vpn_servers;

pub use cancel_token::{CancelToken, CancelledError};
pub use driver_preflight::{
    after_failed_retry, service_error, sleep_interruptible, DriverPreflight, FileExistsFn, InstallLockFn,
    MissingFileDiagnosis, PreflightError, SleepFn, INSTALL_MUTEX_NAME, PENDING_LIMIT,
};
pub use driver_signature::{
    check_driver_file, check_installed_driver, days_left_until, find_driver_file,
    format_driver_signature, locate_installed_driver_file, read_file_signature, report_from_signature,
    AuthenticodeSignature, DriverSignatureReport, DriverSignatureState, DriverSignatureStatus,
    SIGNATURE_WARNING_DAYS,
};
pub use driver_unloader::{
    holders_of_windivert, is_still_running, DriverHolder, DriverUnloader, HoldersFn, IsRunningFn, ProgramNamesFn,
    WhyLoaded, UNLOAD_LIMIT,
};
pub use flow_tracker::FlowTracker;
pub use lookup_port_tunnels::LookupPortTunnels;
pub use os_socket_table::OpenSocket;
pub use packet_endpoints::PacketEndpoints;
pub use packet_scheduler::{LeavingFn, PacketBatchSender, PacketLine, PacketScheduler, PacketTraffic};
pub use socket_owners::{ProcessIdentity, SocketOwners, SYSTEM_PROCESS_ID};
pub use tunnel_adapters::{
    read_adapters, Adapter as TunnelAdapter, ReadAdaptersFn, ReadServersFn, ReadTeredoPortFn, RunFn, Side as TunnelSide,
    TunnelAdapters,
};
pub use windivert::{
    default_driver_folder, driver_folder, driver_folder_from_modules, is_windivert_loaded, loaded_driver_folder,
    windows_error_message, WinDivertCallError, WinDivertHandle, BATCH_MAX, MTU_MAX, QUEUE_LENGTH_MAX, QUEUE_SIZE_MAX,
};
pub use windivert_address::{
    flow_key_of_address, flow_protocol_to_transport, flow_words_to_ip, ip_to_flow_words, WinDivertAddress,
    WINDIVERT_ADDRESS_SIZE, WINDIVERT_EVENT_FLOW_DELETED, WINDIVERT_EVENT_FLOW_ESTABLISHED, WINDIVERT_LAYER_FLOW,
    WINDIVERT_LAYER_NETWORK, WINDIVERT_LAYER_NETWORK_FORWARD,
};
pub use windivert_driver_service::{
    DriverService, DriverServiceError, DriverServiceState, WindowsDriverService,
};
pub use windivert_interceptor::{
    attribute, charge, charge_unowned, drops, filter_batch, handle_batch, header_bytes, limits_for, line_of,
    open_connections, parse_packet, send_kept, slice_packet_length, try_cache_dns_response, try_read_ip_header,
    BatchResult, CountryLookupFn, InterceptorStatus, KeptPackets, PacketFate, PacketInterceptor, PacketLimits,
    ParsedPacket, StartError, WinDivertInterceptor, FLOW_LAYER_FLAGS, FORWARD_LAYER_FLAGS, LOOKUP_PAYLOAD_MAX,
    NETWORK_BATCH_SIZE, NETWORK_BUFFER_BYTES, NETWORK_LAYER_FLAGS, NETWORK_QUEUE_BYTES, NETWORK_QUEUE_LENGTH,
    PACKET_FILTER, UNOWNED_TRAFFIC_ID,
};
pub use windivert_open_exception::{
    flags_to_string, WinDivertLayer, WinDivertOpenException, WINDIVERT_FLAG_DROP, WINDIVERT_FLAG_FRAGMENTS,
    WINDIVERT_FLAG_NO_INSTALL, WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SEND_ONLY, WINDIVERT_FLAG_SNIFF,
};
