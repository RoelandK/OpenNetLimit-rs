//! TLS certificate selection and termination for `https://` REST API prefixes.
//!
//! Upstream (`RestApiServer.cs`) relies on `HttpListener` (HTTP.sys), which uses whatever
//! certificate Windows has bound to the port with `netsh http add sslcert`. This Rust port has
//! its own socket listener and terminates TLS itself, so it needs the certificate directly:
//!
//! - `OPENNETLIMIT_TLS_CERT_PEM` and `OPENNETLIMIT_TLS_KEY_PEM`: PEM certificate chain (leaf
//!   first) and PKCS#8 private key, either as the PEM text itself or as paths to PEM files.
//! - `OPENNETLIMIT_TLS_THUMBPRINT`: SHA-1 thumbprint of a certificate with an accessible private
//!   key in the Windows certificate store (`LocalMachine\My`, then `CurrentUser\My`).
//!
//! The certificate configuration can also be supplied directly with
//! [`RestApiServer::with_tls_config`](super::RestApiServer::with_tls_config), which tests use.
//! HTTPS listener prefixes share one certificate (no SNI certificate selection).

use std::fmt;
use std::io;
use std::net::TcpStream;
use std::time::Duration;

pub const TLS_CERT_PEM_ENV: &str = "OPENNETLIMIT_TLS_CERT_PEM";
pub const TLS_KEY_PEM_ENV: &str = "OPENNETLIMIT_TLS_KEY_PEM";
pub const TLS_THUMBPRINT_ENV: &str = "OPENNETLIMIT_TLS_THUMBPRINT";

/// How the HTTPS listener's certificate is provided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsCertificateConfig {
    /// PEM certificate chain (leaf first) and PKCS#8 private key.
    Pem { cert_pem: Vec<u8>, key_pem: Vec<u8> },
    /// Normalized (uppercase, 40 hex digits) SHA-1 thumbprint of a Windows store certificate.
    Thumbprint(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfigError {
    message: String,
}

impl TlsConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TlsConfigError {}

/// Message used when an HTTPS prefix is configured but no certificate source is available.
/// Mentions every setting the user can provide and upstream's `netsh` binding.
pub fn missing_certificate_message() -> String {
    format!(
        "no TLS certificate is configured for HTTPS listeners. Set {TLS_CERT_PEM_ENV} and \
         {TLS_KEY_PEM_ENV} to PEM text or paths to PEM files (certificate chain with the leaf \
         first, and a PKCS#8 private key), or set {TLS_THUMBPRINT_ENV} to the SHA-1 thumbprint \
         of a certificate with a private key in the Windows LocalMachine\\My or CurrentUser\\My \
         certificate store. Upstream uses a certificate bound with `netsh http add sslcert \
         ipport=0.0.0.0:<port> certhash=<thumbprint> appid=<guid>`; this listener terminates TLS \
         itself, so provide the certificate with one of these settings."
    )
}

fn env_value(name: &str) -> Result<Option<String>, TlsConfigError> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(TlsConfigError::new(format!(
            "{name} is not valid Unicode"
        ))),
    }
}

/// Reads the TLS certificate settings from the environment. `Ok(None)` means no setting is
/// present (so HTTPS listeners cannot start); a partial or malformed setting is an error.
pub fn tls_config_from_env() -> Result<Option<TlsCertificateConfig>, TlsConfigError> {
    let cert = env_value(TLS_CERT_PEM_ENV)?;
    let key = env_value(TLS_KEY_PEM_ENV)?;
    let thumbprint = env_value(TLS_THUMBPRINT_ENV)?;
    tls_config_from_values(
        cert.as_deref(),
        key.as_deref(),
        thumbprint.as_deref(),
    )
}

/// Pure counterpart of [`tls_config_from_env`] for tests and callers with explicit values.
/// Empty or whitespace-only values count as unset.
pub fn tls_config_from_values(
    cert_pem: Option<&str>,
    key_pem: Option<&str>,
    thumbprint: Option<&str>,
) -> Result<Option<TlsCertificateConfig>, TlsConfigError> {
    let cert_pem = cert_pem.filter(|v| !v.trim().is_empty());
    let key_pem = key_pem.filter(|v| !v.trim().is_empty());
    let thumbprint = thumbprint.filter(|v| !v.trim().is_empty());

    if let Some(thumbprint) = thumbprint {
        if cert_pem.is_some() || key_pem.is_some() {
            return Err(TlsConfigError::new(format!(
                "set either {TLS_CERT_PEM_ENV}/{TLS_KEY_PEM_ENV} or {TLS_THUMBPRINT_ENV}, not both"
            )));
        }
        let normalized = normalize_thumbprint(thumbprint)?;
        return Ok(Some(TlsCertificateConfig::Thumbprint(normalized)));
    }

    match (cert_pem, key_pem) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(TlsConfigError::new(format!(
            "{TLS_CERT_PEM_ENV} is set without {TLS_KEY_PEM_ENV}; set both to enable HTTPS"
        ))),
        (None, Some(_)) => Err(TlsConfigError::new(format!(
            "{TLS_KEY_PEM_ENV} is set without {TLS_CERT_PEM_ENV}; set both to enable HTTPS"
        ))),
        (Some(cert), Some(key)) => {
            let cert_bytes = read_pem_source(cert, TLS_CERT_PEM_ENV)?;
            let key_bytes = read_pem_source(key, TLS_KEY_PEM_ENV)?;
            if !contains_bytes(&cert_bytes, b"-----BEGIN CERTIFICATE-----") {
                return Err(TlsConfigError::new(format!(
                    "{TLS_CERT_PEM_ENV} does not contain a PEM certificate \
                     (-----BEGIN CERTIFICATE-----)"
                )));
            }
            if !contains_bytes(&key_bytes, b"-----BEGIN PRIVATE KEY-----") {
                return Err(TlsConfigError::new(format!(
                    "{TLS_KEY_PEM_ENV} must be a PKCS#8 PEM private key \
                     (-----BEGIN PRIVATE KEY-----)"
                )));
            }
            Ok(Some(TlsCertificateConfig::Pem {
                cert_pem: cert_bytes,
                key_pem: key_bytes,
            }))
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn read_pem_source(raw: &str, env_name: &str) -> Result<Vec<u8>, TlsConfigError> {
    let trimmed = raw.trim();
    if contains_bytes(trimmed.as_bytes(), b"-----BEGIN") {
        let mut out = trimmed.as_bytes().to_vec();
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        return Ok(out);
    }
    let path = trimmed.trim_matches('"');
    let bytes = std::fs::read(path).map_err(|e| {
        TlsConfigError::new(format!(
            "{env_name} is neither inline PEM nor a readable PEM file: {e}"
        ))
    })?;
    if std::str::from_utf8(&bytes).is_err() {
        return Err(TlsConfigError::new(format!(
            "{env_name} file is not valid UTF-8 PEM text"
        )));
    }
    Ok(bytes)
}

fn normalize_thumbprint(raw: &str) -> Result<String, TlsConfigError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if cleaned.len() != 40 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(TlsConfigError::new(format!(
            "{TLS_THUMBPRINT_ENV} must be a 40-character hexadecimal SHA-1 certificate thumbprint"
        )));
    }
    Ok(cleaned.to_ascii_uppercase())
}

/// A server-side TLS acceptor plus the certificate material it must keep alive.
pub(crate) struct TlsContext {
    acceptor: AcceptorImpl,
}

enum AcceptorImpl {
    Native(native_tls::TlsAcceptor),
    #[cfg(windows)]
    Store(StoreAcceptor),
}

#[cfg(windows)]
struct StoreAcceptor {
    cred: schannel::schannel_cred::SchannelCred,
    _cert: schannel::cert_context::CertContext,
    _store: schannel::cert_store::CertStore,
}

impl TlsContext {
    pub(crate) fn from_config(config: &TlsCertificateConfig) -> Result<Self, TlsConfigError> {
        match config {
            TlsCertificateConfig::Pem { cert_pem, key_pem } => {
                let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    native_tls::Identity::from_pkcs8(cert_pem, key_pem)
                }));
                let identity = match built {
                    Ok(Ok(identity)) => identity,
                    Ok(Err(e)) => {
                        return Err(TlsConfigError::new(format!(
                            "could not load the HTTPS certificate and PKCS#8 private key: {e}"
                        )))
                    }
                    Err(_) => {
                        return Err(TlsConfigError::new(
                            "could not parse the HTTPS certificate or PKCS#8 private key PEM",
                        ))
                    }
                };
                let acceptor = native_tls::TlsAcceptor::new(identity).map_err(|e| {
                    TlsConfigError::new(format!("could not create the TLS acceptor: {e}"))
                })?;
                Ok(Self {
                    acceptor: AcceptorImpl::Native(acceptor),
                })
            }
            TlsCertificateConfig::Thumbprint(thumbprint) => {
                #[cfg(windows)]
                {
                    Ok(Self {
                        acceptor: AcceptorImpl::Store(store_acceptor(thumbprint)?),
                    })
                }
                #[cfg(not(windows))]
                {
                    let _ = thumbprint;
                    Err(TlsConfigError::new(
                        "certificate store thumbprints are only supported on Windows; set \
                         OPENNETLIMIT_TLS_CERT_PEM and OPENNETLIMIT_TLS_KEY_PEM instead",
                    ))
                }
            }
        }
    }

    pub(crate) fn accept(&self, stream: TcpStream) -> Result<AcceptedTlsStream, String> {
        match &self.acceptor {
            AcceptorImpl::Native(acceptor) => acceptor
                .accept(stream)
                .map(AcceptedTlsStream::Native)
                .map_err(|e| e.to_string()),
            #[cfg(windows)]
            AcceptorImpl::Store(store) => {
                let mut builder = schannel::tls_stream::Builder::new();
                builder
                    .accept(store.cred.clone(), stream)
                    .map(AcceptedTlsStream::Store)
                    .map_err(|e| match e {
                        schannel::tls_stream::HandshakeError::Failure(e) => e.to_string(),
                        schannel::tls_stream::HandshakeError::Interrupted(_) => {
                            "TLS handshake needs more data".to_string()
                        }
                    })
            }
        }
    }
}

#[cfg(windows)]
fn store_acceptor(thumbprint: &str) -> Result<StoreAcceptor, TlsConfigError> {
    use schannel::cert_store::CertStore;
    use schannel::schannel_cred::{Direction, SchannelCred};

    let mut opened_any = false;
    let mut open_errors: Vec<String> = Vec::new();
    for (location, open) in [
        (
            "LocalMachine\\My",
            CertStore::open_local_machine("My") as io::Result<CertStore>,
        ),
        ("CurrentUser\\My", CertStore::open_current_user("My")),
    ] {
        let store = match open {
            Ok(store) => store,
            Err(e) => {
                open_errors.push(format!("{location}: {e}"));
                continue;
            }
        };
        opened_any = true;
        for cert in store.certs() {
            let Ok(sha1) = cert.fingerprint(schannel::cert_context::HashAlgorithm::sha1()) else {
                continue;
            };
            let hex: String = sha1.iter().map(|b| format!("{b:02X}")).collect();
            if hex != thumbprint {
                continue;
            }
            if cert
                .private_key()
                .compare_key(true)
                .silent(true)
                .acquire()
                .is_err()
            {
                return Err(TlsConfigError::new(format!(
                    "certificate {thumbprint} in {location} has no accessible private key"
                )));
            }
            let mut builder = SchannelCred::builder();
            builder.cert(cert.clone());
            let cred = builder.acquire(Direction::Inbound).map_err(|e| {
                TlsConfigError::new(format!(
                    "could not create Schannel credentials for certificate {thumbprint}: {e}"
                ))
            })?;
            return Ok(StoreAcceptor {
                cred,
                _cert: cert,
                _store: store,
            });
        }
    }
    if !opened_any && !open_errors.is_empty() {
        return Err(TlsConfigError::new(format!(
            "could not open the Windows certificate store to find {thumbprint} ({})",
            open_errors.join("; ")
        )));
    }
    Err(TlsConfigError::new(format!(
        "no certificate with thumbprint {thumbprint} was found in LocalMachine\\My or \
         CurrentUser\\My"
    )))
}

/// A TLS stream accepted by the REST listener, over either `native-tls` or a Windows store
/// certificate accepted directly through Schannel.
pub(crate) enum AcceptedTlsStream {
    Native(native_tls::TlsStream<TcpStream>),
    #[cfg(windows)]
    Store(schannel::tls_stream::TlsStream<TcpStream>),
}

impl AcceptedTlsStream {
    pub(crate) fn set_socket_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            AcceptedTlsStream::Native(stream) => stream.get_ref().set_read_timeout(timeout),
            #[cfg(windows)]
            AcceptedTlsStream::Store(stream) => stream.get_ref().set_read_timeout(timeout),
        }
    }

    pub(crate) fn close(&mut self) {
        match self {
            AcceptedTlsStream::Native(stream) => {
                let _ = stream.shutdown();
                let _ = stream.get_ref().shutdown(std::net::Shutdown::Write);
            }
            #[cfg(windows)]
            AcceptedTlsStream::Store(stream) => {
                let _ = stream.shutdown();
                let _ = stream.get_ref().shutdown(std::net::Shutdown::Write);
            }
        }
    }
}

impl io::Read for AcceptedTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            AcceptedTlsStream::Native(stream) => stream.read(buf),
            #[cfg(windows)]
            AcceptedTlsStream::Store(stream) => stream.read(buf),
        }
    }
}

impl io::Write for AcceptedTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            AcceptedTlsStream::Native(stream) => stream.write(buf),
            #[cfg(windows)]
            AcceptedTlsStream::Store(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            AcceptedTlsStream::Native(stream) => stream.flush(),
            #[cfg(windows)]
            AcceptedTlsStream::Store(stream) => stream.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_settings_means_no_tls_config() {
        assert_eq!(tls_config_from_values(None, None, None).unwrap(), None);
        assert_eq!(
            tls_config_from_values(Some("  "), Some(""), Some("\t")).unwrap(),
            None
        );
    }

    #[test]
    fn inline_pem_values_are_kept_as_certificate_config() {
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let key = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----";
        let config = tls_config_from_values(Some(cert), Some(key), None)
            .unwrap()
            .expect("config");
        match config {
            TlsCertificateConfig::Pem { cert_pem, key_pem } => {
                assert!(String::from_utf8(cert_pem).unwrap().ends_with("-----END CERTIFICATE-----\n"));
                assert!(String::from_utf8(key_pem).unwrap().ends_with("-----END PRIVATE KEY-----\n"));
            }
            other => panic!("unexpected config: {other:?}"),
        }
    }

    #[test]
    fn pem_files_are_read_from_disk() {
        let dir = std::env::temp_dir().join(format!(
            "onl-tls-config-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(
            &cert_path,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(
            &key_path,
            "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let cert_s = cert_path.to_string_lossy().to_string();
        let key_s = key_path.to_string_lossy().to_string();
        let config = tls_config_from_values(Some(&cert_s), Some(&key_s), None)
            .unwrap()
            .expect("config");
        assert!(matches!(config, TlsCertificateConfig::Pem { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_or_malformed_pem_settings_are_rejected_with_clear_errors() {
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n";

        let err = tls_config_from_values(Some(cert), None, None).unwrap_err();
        assert!(err.to_string().contains(TLS_KEY_PEM_ENV), "{err}");
        let err = tls_config_from_values(None, Some(key), None).unwrap_err();
        assert!(err.to_string().contains(TLS_CERT_PEM_ENV), "{err}");

        let err = tls_config_from_values(Some("not a cert"), Some(key), None).unwrap_err();
        assert!(err.to_string().contains(TLS_CERT_PEM_ENV), "{err}");

        let rsa_key = "-----BEGIN RSA PRIVATE KEY-----\nBBBB\n-----END RSA PRIVATE KEY-----\n";
        let err = tls_config_from_values(Some(cert), Some(rsa_key), None).unwrap_err();
        assert!(err.to_string().contains("PKCS#8"), "{err}");

        let missing_path = std::env::temp_dir().join(format!(
            "onl-tls-missing-{}.pem",
            uuid::Uuid::new_v4().simple()
        ));
        let err = tls_config_from_values(
            Some(&missing_path.to_string_lossy()),
            Some(key),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains(TLS_CERT_PEM_ENV), "{err}");
    }

    #[test]
    fn thumbprint_is_normalized_and_validated() {
        let raw = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd";
        let config = tls_config_from_values(None, None, Some(raw)).unwrap().unwrap();
        assert_eq!(
            config,
            TlsCertificateConfig::Thumbprint(
                "AABBCCDDEEFF00112233445566778899AABBCCDD".to_string()
            )
        );
        let lower_no_sep = "aabbccddeeff00112233445566778899aabbccdd";
        assert_eq!(
            tls_config_from_values(None, None, Some(lower_no_sep)).unwrap(),
            Some(TlsCertificateConfig::Thumbprint(
                "AABBCCDDEEFF00112233445566778899AABBCCDD".to_string()
            ))
        );
        let err = tls_config_from_values(None, None, Some("abcd")).unwrap_err();
        assert!(err.to_string().contains(TLS_THUMBPRINT_ENV), "{err}");
        let err = tls_config_from_values(None, None, Some(&"zz".repeat(20))).unwrap_err();
        assert!(err.to_string().contains(TLS_THUMBPRINT_ENV), "{err}");
    }

    #[test]
    fn pem_and_thumbprint_together_are_rejected() {
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n";
        let thumb = "AABBCCDDEEFF00112233445566778899AABBCCDD";
        let err = tls_config_from_values(Some(cert), Some(key), Some(thumb)).unwrap_err();
        assert!(err.to_string().contains("not both"), "{err}");
    }

    #[test]
    fn invalid_pem_fails_when_creating_the_acceptor() {
        let config = TlsCertificateConfig::Pem {
            cert_pem: b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                .to_vec(),
            key_pem: b"-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n".to_vec(),
        };
        let err = TlsContext::from_config(&config).err().expect("error");
        assert!(
            err.to_string().contains("certificate") || err.to_string().contains("TLS"),
            "{err}"
        );
    }

    #[test]
    fn missing_certificate_message_names_settings_and_netsh() {
        let message = missing_certificate_message();
        assert!(message.contains(TLS_CERT_PEM_ENV));
        assert!(message.contains(TLS_KEY_PEM_ENV));
        assert!(message.contains(TLS_THUMBPRINT_ENV));
        assert!(message.contains("netsh http add sslcert"));
    }
}
