use super::PluginOptions;
use crate::http_client::{HttpRequest, HttpTransport, ParsedUrl, SimpleHttpClient};
use crate::logging;
use chrono::Utc;
use onl_core::models::{PluginDispatchEnvelope, PluginManifest};
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Loads, validates and dispatches webhook plugin manifests.
pub struct PluginManager {
    options: PluginOptions,
    transport: Arc<dyn HttpTransport>,
    plugins: Mutex<Vec<PluginManifest>>,
}

impl PluginManager {
    /// Production constructor: loads manifests from `options.plugin_directory` and dispatches
    /// over a safe HTTP client that blocks proxies, redirects and local/private targets.
    pub fn new(options: PluginOptions) -> Self {
        Self::with_transport(options, Arc::new(Self::create_safe_http_client()))
    }

    /// Injectable constructor used by tests and hosts with their own transport.
    pub fn with_transport(options: PluginOptions, transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            options,
            transport,
            plugins: Mutex::new(Vec::new()),
        }
    }

    /// HTTP client matching C#'s `CreateSafeHttpClient`: no proxy, no redirects, 10 second
    /// timeout, and every resolved address checked before connecting.
    pub fn create_safe_http_client() -> SimpleHttpClient {
        SimpleHttpClient::new().with_address_policy(Arc::new(|ip| !Self::is_disallowed_address(*ip)))
    }

    pub fn options(&self) -> &PluginOptions {
        &self.options
    }

    /// The loaded plugins as the pipe and REST API show them, without the webhooks' full
    /// addresses: only the scheme and host, since a webhook's address works like a password.
    pub fn get_plugins(&self) -> Vec<PluginManifest> {
        self.loaded().iter().map(Self::describe).collect()
    }

    fn loaded(&self) -> Vec<PluginManifest> {
        self.plugins.lock().clone()
    }

    /// A plugin as the pipe and REST API show it to any program on the PC.
    pub fn describe(plugin: &PluginManifest) -> PluginManifest {
        let mut shown = plugin.clone();
        let (url, hidden) = match plugin.webhook_url.as_deref() {
            Some(url) => match ParsedUrl::parse(url) {
                Ok(parsed) => {
                    let host = if parsed.host.contains(':') && !parsed.host.starts_with('[') {
                        format!("[{}]", parsed.host)
                    } else {
                        parsed.host.clone()
                    };
                    let base = format!("{}://{}", parsed.scheme, host);
                    let hidden = url.trim_end_matches('/') != base;
                    (base, hidden)
                }
                Err(_) => (String::new(), false),
            },
            None => (String::new(), false),
        };
        shown.webhook_url = Some(url);
        shown.webhook_path_hidden = hidden;
        shown
    }

    /// Reloads all `*.json` manifests in the plugin directory. Invalid manifests are skipped.
    pub fn reload(&self) -> Vec<PluginManifest> {
        if !self.options.enabled {
            self.plugins.lock().clear();
            return Vec::new();
        }
        let _ = std::fs::create_dir_all(&self.options.plugin_directory);
        if crate::storage::others_can_read_in(&self.options.plugin_directory, None) {
            logging::warn(format!(
                "Other accounts on this PC can read {} or a manifest in it, and a webhook's address works like a password. Let only administrators and SYSTEM read it",
                self.options.plugin_directory.display()
            ));
        }
        let mut loaded = Vec::new();
        let mut paths: Vec<std::path::PathBuf> = match std::fs::read_dir(&self.options.plugin_directory) {
            Ok(entries) => entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        paths.sort();
        for path in paths {
            let json = match std::fs::read_to_string(&path) {
                Ok(json) => json,
                Err(e) => {
                    logging::warn(format!("Failed to read plugin manifest {}: {e}", path.display()));
                    continue;
                }
            };
            let manifest: Option<PluginManifest> = match serde_json::from_str(&json) {
                Ok(manifest) => manifest,
                Err(e) => {
                    logging::warn(format!("Failed to load plugin manifest {}: {e}", path.display()));
                    continue;
                }
            };
            let Some(manifest) = manifest else {
                logging::warn(format!("Ignoring plugin manifest {}: manifest is empty", path.display()));
                continue;
            };
            if let Err(reason) = Self::validate_manifest(&manifest) {
                logging::warn(format!("Ignoring plugin manifest {}: {reason}", path.display()));
                continue;
            }
            loaded.push(Self::normalize(manifest));
        }
        *self.plugins.lock() = loaded;
        self.get_plugins()
    }

    /// Posts `payload` to every enabled plugin subscribed to `event_type` (`"*"` matches all).
    /// A webhook failure or timeout is logged and does not stop the following plugins.
    pub fn dispatch(&self, event_type: &str, payload: Option<&serde_json::Value>) {
        if !self.options.enabled {
            return;
        }
        let plugins = self.loaded();
        for plugin in plugins {
            if !plugin.enabled || !Self::is_subscribed(&plugin, event_type) {
                continue;
            }
            let Some(url) = plugin.webhook_url.as_deref() else {
                continue;
            };
            if ParsedUrl::parse(url).is_err() {
                continue;
            }
            let envelope = PluginDispatchEnvelope {
                plugin_id: plugin.id.clone(),
                event_type: event_type.to_string(),
                timestamp: Utc::now(),
                payload: payload.cloned(),
            };
            let body = match serde_json::to_vec_pretty(&envelope) {
                Ok(body) => body,
                Err(_) => continue,
            };
            let request = HttpRequest::new("POST", url, WEBHOOK_TIMEOUT)
                .header("Content-Type", "application/json; charset=utf-8")
                .body(body);
            match self.transport.send(&request) {
                Ok(response) if !(200..300).contains(&response.status) => {
                    logging::warn(format!(
                        "Plugin {} webhook returned {}",
                        plugin.id, response.status
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    logging::warn(format!(
                        "Plugin {} dispatch failed for {event_type}: {e}",
                        plugin.id
                    ));
                }
            }
        }
    }

    pub fn is_subscribed(plugin: &PluginManifest, event_type: &str) -> bool {
        plugin
            .event_subscriptions
            .iter()
            .any(|s| s == "*" || s.eq_ignore_ascii_case(event_type))
    }

    /// Validates a manifest the way `PluginManager.IsValid` does.
    pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), String> {
        if manifest.id.trim().is_empty() {
            return Err("id is required".to_string());
        }
        if manifest
            .id
            .chars()
            .any(|ch| !ch.is_alphanumeric() && ch != '-' && ch != '_' && ch != '.')
        {
            return Err("id contains unsupported characters".to_string());
        }
        if manifest.event_subscriptions.is_empty() {
            return Err("eventSubscriptions must not be empty".to_string());
        }
        let Some(url) = manifest.webhook_url.as_deref() else {
            return Err("webhookUrl must be an https:// address".to_string());
        };
        let parsed = ParsedUrl::parse(url).map_err(|_| "webhookUrl must be an https:// address".to_string())?;
        if parsed.scheme != "http" && parsed.scheme != "https" {
            return Err("webhookUrl must be an https:// address".to_string());
        }
        if Self::is_private_or_loopback(&parsed.host) {
            return Err("webhookUrl must not target loopback, private, or link-local addresses".to_string());
        }
        if parsed.scheme != "https" {
            let host = if parsed.host.contains(':') && !parsed.host.starts_with('[') {
                format!("[{}]", parsed.host)
            } else {
                parsed.host.clone()
            };
            return Err(format!(
                "{}://{} isn't encrypted, so anyone on the way there could read the webhook's address, which works like a password. Use an https:// address",
                parsed.scheme, host
            ));
        }
        Ok(())
    }

    pub fn normalize(mut manifest: PluginManifest) -> PluginManifest {
        manifest.id = manifest.id.trim().to_string();
        if manifest.name.trim().is_empty() {
            manifest.name = manifest.id.clone();
        } else {
            manifest.name = manifest.name.trim().to_string();
        }
        manifest.version = if manifest.version.trim().is_empty() {
            "1.0.0".to_string()
        } else {
            manifest.version.trim().to_string()
        };
        let mut seen: Vec<String> = Vec::new();
        let mut events = Vec::new();
        for raw in manifest.event_subscriptions {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if !seen.contains(&lower) {
                seen.push(lower);
                events.push(trimmed.to_string());
            }
        }
        manifest.event_subscriptions = events;
        manifest.webhook_url = manifest.webhook_url.map(|u| u.trim().to_string());
        manifest
    }

    /// Static host check used while validating manifests. Domain names are allowed here and
    /// checked again after DNS resolution when connecting.
    pub fn is_private_or_loopback(host: &str) -> bool {
        if host.trim().is_empty() {
            return true;
        }
        let trimmed = host.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return true;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower == "localhost"
            || lower == "ip6-localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
            || lower.ends_with(".localdomain")
        {
            return true;
        }
        let unbracketed = trimmed.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Self::is_disallowed_address(ip);
        }
        false
    }

    /// Mirrors `PluginManager.IsDisallowedAddress`: loopback, RFC1918, link-local, CGNAT,
    /// multicast/reserved, benchmarking, unique-local IPv6 and IPv6 forms that embed or reach
    /// local IPv4 addresses (NAT64, IPv4-compatible/translated, discard, Teredo, 6to4).
    pub fn is_disallowed_address(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::is_disallowed_address(IpAddr::V4(v4));
                }
                Self::is_disallowed_v6(v6)
            }
            IpAddr::V4(v4) => Self::is_disallowed_v4(v4),
        }
    }

    fn is_disallowed_v4(ip: Ipv4Addr) -> bool {
        let b = ip.octets();
        if ip.is_loopback() {
            return true;
        }
        b[0] == 0
            || b[0] == 10
            || (b[0] == 100 && (64..=127).contains(&b[1]))
            || b[0] == 127
            || (b[0] == 169 && b[1] == 254)
            || (b[0] == 172 && (16..=31).contains(&b[1]))
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 192 && b[1] == 0 && b[2] == 0)
            || (b[0] == 198 && (b[1] & 0xFE) == 18)
            || b[0] >= 224
    }

    fn is_disallowed_v6(ip: Ipv6Addr) -> bool {
        let b = ip.octets();
        if ip.is_loopback() || ip.is_unspecified() {
            return true;
        }
        // Link-local fe80::/10, site-local fec0::/10, multicast ff00::/8, unique-local fc00::/7.
        let first = b[0];
        let second = b[1];
        if first == 0xFE && (second & 0xC0) == 0x80 {
            return true;
        }
        if first == 0xFF {
            return true;
        }
        if (first & 0xFE) == 0xFC {
            return true;
        }
        if first == 0xFE && (second & 0xC0) == 0xC0 {
            // fec0::/10 (deprecated site-local)
            return true;
        }
        // 64:ff9b::/96 NAT64 well-known prefix.
        if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B {
            return true;
        }
        let zero_to_7 = b[..8].iter().all(|&x| x == 0);
        // ::/96 IPv4-compatible (and unspecified/loopback, already caught).
        if zero_to_7 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
            return true;
        }
        // ::ffff:0:0/96 IPv4-translated (SIIT).
        if zero_to_7 && b[8] == 0xFF && b[9] == 0xFF && b[10] == 0 && b[11] == 0 {
            return true;
        }
        // 100::/64 discard prefix.
        if b[0] == 0x01 && b[1] == 0x00 && b[2..8].iter().all(|&x| x == 0) {
            return true;
        }
        // 2001::/32 Teredo.
        if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 {
            return true;
        }
        // 2002::/16 6to4 embeds an IPv4 address in bytes 2..6.
        if b[0] == 0x20 && b[1] == 0x02 {
            return Self::is_disallowed_address(IpAddr::V4(Ipv4Addr::new(b[2], b[3], b[4], b[5])));
        }
        false
    }
}
