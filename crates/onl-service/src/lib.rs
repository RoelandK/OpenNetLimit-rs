//! OpenNetLimit Windows service foundation: data paths, state files, SQLite traffic history,
//! named-pipe IPC server, REST API (router, loopback server, API key protection), declarative
//! webhook plugins, GeoIP/VirusTotal lookups and control-plane state.
//!
//! The engine host (`EngineWorker`, `Program`, `PeriodicMaintenanceRunner`) and the concrete
//! [`backend::ServiceBackend`] implementation wiring the packet engine to these pieces belong
//! to the next wave; everything here is usable and tested against [`backend::InMemoryBackend`].

pub mod api;
pub mod backend;
pub mod control;
pub mod driver_health;
pub mod engine_host;
pub mod geo;
pub mod http_client;
pub mod ipc;
pub mod logging;
pub mod paths;
pub mod plugins;
pub mod security;
pub mod speed_test;
pub mod storage;
pub mod sys_admin;
pub mod util;
pub mod windows_service;

pub use api::{
    tls_config_from_env, tls_config_from_values, ApiKeyError, ApiKeySettings, ApiKeyStore,
    BodyReadError, MemoryKeyStore, ProtectedKeyStore, RestApiOptions, RestApiRequest,
    RestApiResponse, RestApiRouter, RestApiServer, RestApiServerHandle, RestClientLimits,
    ServerStartError, TlsCertificateConfig, TlsConfigError, DEFAULT_API_URL, TLS_CERT_PEM_ENV,
    TLS_KEY_PEM_ENV, TLS_THUMBPRINT_ENV,
};
pub use backend::{
    BackendError, BackendErrorKind, InMemoryBackend, ServiceBackend,
};
pub use control::{ControlPlaneState, EnginePauseState};
pub use geo::{FreeIpApiGeoIpResolver, GeoIpOptions, IGeoIpResolver};
pub use http_client::{
    AddressPolicyFn, HttpError, HttpRequest, HttpResponse, HttpTransport, ResolverFn,
    SimpleHttpClient,
};
pub use ipc::{
    PipeClientIsElevatedFn, PipeError, PipeHandle, PipeIdentifyClientFn, PipeServer,
    PipeServerHandle,
};
pub use plugins::{PluginManager, PluginOptions};
pub use security::{
    IProcessVerifier, MemoryVirusTotalKeyStore, VirusTotalKeyError, VirusTotalKeySettings,
    VirusTotalKeyStore, VirusTotalOptions, VirusTotalVerifier,
};
pub use storage::{
    ProcessTotalEntry, StateFileStore, TrackedFileKind, TrackedFileState, TrafficStatEntry,
    TrafficStatsDb, TrafficStatsError,
};
