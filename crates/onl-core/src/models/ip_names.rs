//! Friendly names for IPv4 and IPv6 addresses, stored in `ip-names.json` by the service.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Most named addresses kept in `ip-names.json`.
pub const MAX_IP_NAMES: usize = 2_000;
/// Longest friendly name, in characters.
pub const MAX_IP_NAME_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpNameEntry {
    pub ip: String,
    pub name: String,
}

/// The shape of `ip-names.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct IpNamesFile {
    pub names: Vec<IpNameEntry>,
}

/// The `IP_NAMES` reply and `GET /api/v1/ip-names` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct IpNamesStatus {
    pub names: Vec<IpNameEntry>,
}

impl IpNamesStatus {
    pub fn lookup(&self, ip: &str) -> Option<&str> {
        let canonical = normalize_ip_name_ip(ip).ok()?;
        self.names
            .iter()
            .find(|entry| entry.ip == canonical)
            .map(|entry| entry.name.as_str())
    }
}

/// Accepts strictly one IPv4 or IPv6 literal and returns its canonical spelling.
pub fn normalize_ip_name_ip(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter an IPv4 or IPv6 address, like 192.168.1.10.".to_string());
    }
    if trimmed.contains('/') {
        return Err("Enter one IP address, not a subnet.".to_string());
    }
    let ip = trimmed
        .parse::<IpAddr>()
        .map_err(|_| "Enter one IPv4 or IPv6 address, like 192.168.1.10.".to_string())?;
    Ok(ip.to_string())
}

/// Trims and validates a friendly name (1 to 64 characters, no control characters).
pub fn normalize_ip_name_label(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a name for the IP address.".to_string());
    }
    if trimmed.chars().count() > MAX_IP_NAME_CHARS {
        return Err(format!(
            "Keep the name to {MAX_IP_NAME_CHARS} characters or fewer."
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("The name cannot contain control characters.".to_string());
    }
    Ok(trimmed.to_string())
}

/// Pulls the IP out of an endpoint like `192.0.2.10:443` or `[2001:db8::10]:443`.
pub fn ip_from_endpoint(endpoint: &str) -> Option<IpAddr> {
    let text = endpoint.trim();
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, _) = rest.split_once("]:")?;
        return host.parse::<IpAddr>().ok();
    }
    let (host, _) = text.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    host.parse::<IpAddr>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_literals_are_canonicalised_and_other_text_is_rejected() {
        assert_eq!(normalize_ip_name_ip(" 192.168.1.10 ").unwrap(), "192.168.1.10");
        assert_eq!(normalize_ip_name_ip("2001:0DB8::0010").unwrap(), "2001:db8::10");
        for bad in [
            "",
            "   ",
            "router.local",
            "192.168.1.10:443",
            "192.168.1.0/24",
            "https://8.8.8.8",
            "8.8.8.8 9.9.9.9",
        ] {
            assert!(normalize_ip_name_ip(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(normalize_ip_name_label("  Home server  ").unwrap(), "Home server");
        assert!(normalize_ip_name_label("").is_err());
        assert!(normalize_ip_name_label("   ").is_err());
        assert!(normalize_ip_name_label(&"x".repeat(MAX_IP_NAME_CHARS)).is_ok());
        assert!(normalize_ip_name_label(&"x".repeat(MAX_IP_NAME_CHARS + 1)).is_err());
        assert!(normalize_ip_name_label("bad\tname").is_err());
        assert!(normalize_ip_name_label("bad\nname").is_err());
    }

    #[test]
    fn endpoint_addresses_cover_ipv4_and_bracketed_ipv6() {
        assert_eq!(ip_from_endpoint("192.0.2.10:443").unwrap().to_string(), "192.0.2.10");
        assert_eq!(ip_from_endpoint("[2001:db8::10]:443").unwrap().to_string(), "2001:db8::10");
        assert_eq!(ip_from_endpoint("2001:db8::10").unwrap().to_string(), "2001:db8::10");
        assert!(ip_from_endpoint("example.com:443").is_none());
        assert!(ip_from_endpoint("").is_none());
    }

    #[test]
    fn status_lookup_uses_canonical_spelling_and_camel_case_round_trips() {
        let status = IpNamesStatus {
            names: vec![IpNameEntry {
                ip: "2001:db8::10".into(),
                name: "Home server".into(),
            }],
        };
        assert_eq!(status.lookup("2001:0DB8::0010"), Some("Home server"));
        assert_eq!(status.lookup("192.168.1.10"), None);
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"ip\":\"2001:db8::10\""), "{json}");
        let back: IpNamesStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(back, status);
        let empty: IpNamesStatus = serde_json::from_str("{}").unwrap();
        assert!(empty.names.is_empty());
    }
}
