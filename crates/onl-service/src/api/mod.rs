//! REST API and protected API key settings (`API/*.cs`).

pub mod api_key_settings;
pub mod protected_key_store;
pub mod rest_api_options;
pub mod rest_api_request;
pub mod rest_api_router;
pub mod rest_api_server;
pub mod rest_client_limits;
pub mod rest_tls;

pub use api_key_settings::{
    ApiKeyError, ApiKeyInfo, ApiKeyList, ApiKeySettings, ApiKeyStore, MemoryKeyStore, RegisteredKey,
    MAX_KEY_NAME_LENGTH, MINIMUM_KEY_LENGTH,
};
pub use protected_key_store::{ProtectedKeyStore, CREDENTIAL_TARGET, VIRUSTOTAL_CREDENTIAL_TARGET};
pub use rest_api_options::{RestApiOptions, DEFAULT_API_URL};
pub use rest_api_request::{RestApiRequest, RestApiResponse};
pub use rest_api_router::{normalize_path, RestApiRouter};
pub use rest_api_server::{
    BodyReadError, RestApiServer, RestApiServerHandle, ServerStartError, IDLE_CLIENT_MS,
    LOOPBACK_CLIENT, MAX_BODY_BYTES,
};
pub use rest_client_limits::{
    RestClientLimits, HANDLERS_AT_ONCE, REQUESTS_PER_SECOND, REQUESTS_WAITING, REQUEST_BURST,
    WRONG_KEY_BURST, WRONG_KEY_REFILL_MS,
};
pub use rest_tls::{
    missing_certificate_message, tls_config_from_env, tls_config_from_values,
    TlsCertificateConfig, TlsConfigError, TLS_CERT_PEM_ENV, TLS_KEY_PEM_ENV,
    TLS_THUMBPRINT_ENV,
};
