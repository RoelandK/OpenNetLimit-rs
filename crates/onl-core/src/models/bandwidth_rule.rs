use super::{network_state::NetworkState, traffic_priority::TrafficPriority};
use crate::{
    impl_json_enum, normalize_process_name, wildcard_match, windows_folders::WindowsFolders,
};
use chrono::{DateTime, Datelike, Local, NaiveTime, TimeZone, Timelike, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::net::IpAddr;
use std::str::FromStr;
use uuid::Uuid;

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RuleAction {
    #[default]
    Limit = 0,
    Block = 1,
    Allow = 2,
}

impl_json_enum!(RuleAction {
    Limit = 0,
    Block = 1,
    Allow = 2,
});

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RuleDirection {
    #[default]
    Both = 0,
    Download = 1,
    Upload = 2,
}

impl_json_enum!(RuleDirection {
    Both = 0,
    Download = 1,
    Upload = 2,
});

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum QuotaPeriod {
    #[default]
    Daily = 0,
    Weekly = 1,
    Monthly = 2,
}

impl_json_enum!(QuotaPeriod {
    Daily = 0,
    Weekly = 1,
    Monthly = 2,
});

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum QuotaAction {
    #[default]
    Throttle = 0,
    Block = 1,
    WarnOnly = 2,
}

impl_json_enum!(QuotaAction {
    Throttle = 0,
    Block = 1,
    WarnOnly = 2,
});

/// Day of week numbered the way .NET's `DayOfWeek` is: Sunday = 0 ... Saturday = 6.
#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DayOfWeek {
    Sunday = 0,
    Monday = 1,
    Tuesday = 2,
    Wednesday = 3,
    Thursday = 4,
    Friday = 5,
    Saturday = 6,
}

impl_json_enum!(DayOfWeek {
    Sunday = 0,
    Monday = 1,
    Tuesday = 2,
    Wednesday = 3,
    Thursday = 4,
    Friday = 5,
    Saturday = 6,
});

impl DayOfWeek {
    fn from_chrono(weekday: chrono::Weekday) -> Self {
        match weekday {
            chrono::Weekday::Sun => DayOfWeek::Sunday,
            chrono::Weekday::Mon => DayOfWeek::Monday,
            chrono::Weekday::Tue => DayOfWeek::Tuesday,
            chrono::Weekday::Wed => DayOfWeek::Wednesday,
            chrono::Weekday::Thu => DayOfWeek::Thursday,
            chrono::Weekday::Fri => DayOfWeek::Friday,
            chrono::Weekday::Sat => DayOfWeek::Saturday,
        }
    }
}

/// A local time of day, serialized the way .NET's `TimeOnly` is ("HH:MM:SS").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeOfDay(pub NaiveTime);

impl TimeOfDay {
    pub fn from_hms(hour: u32, minute: u32, second: u32) -> Option<Self> {
        NaiveTime::from_hms_opt(hour, minute, second).map(TimeOfDay)
    }
}

impl Serialize for TimeOfDay {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.format("%H:%M:%S").to_string())
    }
}

impl<'de> Deserialize<'de> for TimeOfDay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let text = text.trim();
        for format in ["%H:%M:%S%.f", "%H:%M:%S", "%H:%M"] {
            if let Ok(time) = NaiveTime::parse_from_str(text, format) {
                return Ok(TimeOfDay(time));
            }
        }
        Err(serde::de::Error::custom(format!(
            "'{text}' is not a valid time of day"
        )))
    }
}

impl FromStr for TimeOfDay {
    type Err = chrono::ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        NaiveTime::parse_from_str(s, "%H:%M:%S%.f")
            .or_else(|_| NaiveTime::parse_from_str(s, "%H:%M"))
            .map(TimeOfDay)
    }
}

fn de_process_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(normalize_process_name(value.as_deref()))
}

fn de_service_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BandwidthRule {
    #[serde(default = "Uuid::new_v4")]
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,

    #[serde(deserialize_with = "de_process_name")]
    pub process_name: Option<String>,
    pub process_path: Option<String>,

    /// A Windows service, by its short name ("DoSvc", "BITS").
    #[serde(deserialize_with = "de_service_name")]
    pub service_name: Option<String>,

    pub action: RuleAction,
    pub direction: RuleDirection,

    pub download_bytes_per_second: i64,
    pub upload_bytes_per_second: i64,

    /// How the app shares the whole-PC limit with other apps when traffic fills it.
    pub traffic_priority: TrafficPriority,

    pub remote_address_filter: Option<String>,
    pub remote_port_filter: Option<i32>,
    pub protocol_filter: Option<String>,
    pub country_filter: Option<Vec<String>>,
    pub dns_domain_filter: Option<String>,

    pub active_from: Option<DateTime<Utc>>,
    pub active_until: Option<DateTime<Utc>>,

    pub schedule: Option<RuleSchedule>,

    /// The rule applies only while Windows counts the PC's connection as metered.
    pub metered_only: bool,

    /// The rule applies only while the PC is on one of these networks.
    pub network_names: Option<Vec<String>>,

    pub quota: Option<QuotaConfig>,

    pub profile_name: Option<String>,
    pub group_name: Option<String>,

    pub priority: i32,
}

impl Default for BandwidthRule {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            enabled: true,
            process_name: None,
            process_path: None,
            service_name: None,
            action: RuleAction::Limit,
            direction: RuleDirection::Both,
            download_bytes_per_second: 0,
            upload_bytes_per_second: 0,
            traffic_priority: TrafficPriority::Normal,
            remote_address_filter: None,
            remote_port_filter: None,
            protocol_filter: None,
            country_filter: None,
            dns_domain_filter: None,
            active_from: None,
            active_until: None,
            schedule: None,
            metered_only: false,
            network_names: None,
            quota: None,
            profile_name: None,
            group_name: None,
            priority: 0,
        }
    }
}

impl BandwidthRule {
    /// The process Windows runs shared services in.
    pub const SERVICE_HOST_NAME: &'static str = "svchost";

    /// The rule is on svchost itself, by name or by the file its path ends in, rather than on a
    /// service. Such a rule never matches, since a svchost is reached only through a service in
    /// it. A wildcard path that takes svchost in among other programs isn't one, and neither is
    /// a full path to a svchost.exe outside Windows' folders, which is some other program's copy
    /// whatever name the rule gives it.
    pub fn targets_service_host(&self) -> bool {
        if self.service_name.is_some() {
            return false;
        }
        let on_name = self
            .process_name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(Self::SERVICE_HOST_NAME));
        let path = self.process_path.as_deref().map(|p| p.trim().trim_matches('"'));
        let file = path.filter(|p| !p.is_empty()).and_then(crate::windows_folders::file_name);
        let Some(file) = file else {
            return on_name;
        };
        if file.contains('*') || file.contains('?') {
            return on_name;
        }
        if normalize_process_name(Some(&file))
            .is_none_or(|n| !n.eq_ignore_ascii_case(Self::SERVICE_HOST_NAME))
        {
            return on_name;
        }
        let folder = crate::windows_folders::directory_name(path.unwrap_or(""));
        if folder.as_deref().is_none_or(|f| f.is_empty() || f.contains('*') || f.contains('?'))
            || WindowsFolders::named_in(path)
        {
            return true;
        }
        // A copy. Rules match by path first, so a path a program can run from decides. One
        // written any other way never equals a program's, which leaves the name.
        on_name && !could_be_a_programs_path(self.process_path.as_deref().unwrap_or(""))
    }

    /// Windows' own svchost: one by that name with no path to go on, or one in Windows' folders.
    /// A copy anywhere else is some other program under its name, which rules reach like any other.
    pub fn is_service_host(process_name: &str, process_path: Option<&str>) -> bool {
        process_name.eq_ignore_ascii_case(Self::SERVICE_HOST_NAME)
            && (process_path.is_none() || WindowsFolders::contain(process_path))
    }

    /// The rule follows the network: metered only, or only on some networks, or both.
    pub fn has_network_condition(&self) -> bool {
        self.metered_only || self.network_names.as_ref().is_some_and(|n| !n.is_empty())
    }

    /// Whether the rule's network condition holds on `network`. A rule without one applies on any
    /// network. One with a condition doesn't while the network isn't known (None).
    pub fn applies_on(&self, network: Option<&NetworkState>) -> bool {
        if !self.has_network_condition() {
            return true;
        }
        let Some(network) = network else {
            return false;
        };
        if self.metered_only && !network.metered {
            return false;
        }
        let Some(names) = self.network_names.as_ref().filter(|n| !n.is_empty()) else {
            return true;
        };
        names.iter().any(|name| network.is_on(Some(name)))
    }

    pub fn matches_process(&self, process_name: &str, process_path: Option<&str>) -> bool {
        self.matches_process_services(process_name, process_path, None)
    }

    /// `services`: the services running in the process, None when there are none or they aren't known.
    pub fn matches_process_services(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
    ) -> bool {
        if let Some(service_name) = &self.service_name {
            let Some(services) = services else {
                return false;
            };
            return services.iter().any(|s| s.eq_ignore_ascii_case(service_name));
        }

        // A svchost runs Windows services, often several at once. Only a rule on one of them by
        // name covers it, so a rule on svchost or a path that takes it in can't slow them all.
        if Self::is_service_host(process_name, process_path) {
            return false;
        }

        if let (Some(rule_path), Some(proc_path)) = (&self.process_path, process_path) {
            if rule_path.contains('*') || rule_path.contains('?') {
                return wildcard_match(proc_path, rule_path);
            }
            return proc_path.eq_ignore_ascii_case(rule_path);
        }

        if let Some(name) = &self.process_name {
            return process_name.eq_ignore_ascii_case(name);
        }

        false
    }

    pub fn matches_connection(
        &self,
        remote_address: Option<&IpAddr>,
        remote_port: Option<i32>,
        protocol: Option<&str>,
    ) -> bool {
        if let (Some(filter), Some(protocol)) = (&self.protocol_filter, protocol) {
            if !filter.eq_ignore_ascii_case(protocol) {
                return false;
            }
        }

        if let (Some(filter), Some(port)) = (self.remote_port_filter, remote_port) {
            if filter != port {
                return false;
            }
        }

        if let (Some(filter), Some(remote_address)) = (&self.remote_address_filter, remote_address) {
            if filter.contains('/') {
                if !matches_cidr(remote_address, filter) {
                    return false;
                }
            } else {
                // Trimmed, as is_valid_remote_address_filter reads it.
                match filter.trim().parse::<IpAddr>() {
                    Ok(filter_ip) if filter_ip == *remote_address => {}
                    _ => return false,
                }
            }
        }

        true
    }

    /// Whether `filter` is a valid IP address or IP/prefix CIDR.
    pub fn is_valid_remote_address_filter(filter: &str) -> bool {
        let span = filter.trim();
        if span.is_empty() {
            return false;
        }
        let Some(slash) = span.find('/') else {
            return span.parse::<IpAddr>().is_ok();
        };
        if span[slash + 1..].contains('/') {
            return false;
        }
        let Ok(network) = span[..slash].parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix_len) = span[slash + 1..].trim().parse::<i32>() else {
            return false;
        };
        let max_bits = if network.is_ipv6() { 128 } else { 32 };
        (0..=max_bits).contains(&prefix_len)
    }

    pub fn has_connection_filters(&self) -> bool {
        self.remote_address_filter.is_some()
            || self.remote_port_filter.is_some()
            || self.protocol_filter.is_some()
            || self.country_filter.as_ref().is_some_and(|c| !c.is_empty())
            || self.dns_domain_filter.is_some()
    }

    pub fn matches_domain(&self, resolved_domain: Option<&str>) -> bool {
        self.matches_domain_aliases(resolved_domain, None)
    }

    /// Whether the domain filter takes in any name the address was looked up by: the name its
    /// address record has, or any alias (CNAME) that led to it. `other_names` None means only
    /// `resolved_domain` is known.
    pub fn matches_domain_aliases(
        &self,
        resolved_domain: Option<&str>,
        other_names: Option<&[String]>,
    ) -> bool {
        let Some(filter) = &self.dns_domain_filter else {
            return true;
        };
        if domain_matches_filter(filter, resolved_domain) {
            return true;
        }
        let Some(other_names) = other_names else {
            return false;
        };
        other_names
            .iter()
            .any(|name| domain_matches_filter(filter, Some(name)))
    }

    pub fn matches_country(&self, country_code: Option<&str>) -> bool {
        let Some(filter) = self.country_filter.as_ref().filter(|c| !c.is_empty()) else {
            return true;
        };
        let Some(code) = country_code else {
            return false;
        };
        filter.iter().any(|c| c.eq_ignore_ascii_case(code))
    }

    /// Whether the rule is on and in its hours and dates. The network condition isn't looked at here.
    pub fn is_active_now(&self) -> bool {
        self.is_active_at(Utc::now(), None)
    }

    /// `is_active_now()`, and its network condition holds on `network`.
    pub fn is_active_now_on(&self, network: Option<&NetworkState>) -> bool {
        self.is_active_at(Utc::now(), network)
    }

    pub fn is_active_at(&self, now_utc: DateTime<Utc>, network: Option<&NetworkState>) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(active_from) = self.active_from {
            if now_utc < active_from {
                return false;
            }
        }
        if let Some(active_until) = self.active_until {
            if now_utc > active_until {
                return false;
            }
        }
        if let Some(schedule) = &self.schedule {
            if !schedule.is_active_at(now_utc) {
                return false;
            }
        }
        self.applies_on(network)
    }

    pub fn clone_rule(&self) -> Self {
        self.clone()
    }
}

fn domain_matches_filter(filter: &str, resolved_domain: Option<&str>) -> bool {
    let Some(resolved) = resolved_domain else {
        return false;
    };
    if let Some(base) = filter.strip_prefix("*.") {
        let suffix = &filter[1..]; // ".example.com"
        resolved.len() >= suffix.len()
            && resolved[resolved.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
            || resolved.eq_ignore_ascii_case(base)
    } else {
        resolved.eq_ignore_ascii_case(filter)
    }
}

fn could_be_a_programs_path(path: &str) -> bool {
    if path != path.trim() {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.contains(&b'/') || bytes.contains(&0) {
        return false;
    }
    // path.IndexOf(@"\\", 1): no doubled backslash from index 1 on.
    if bytes.len() > 1 && bytes[1..].windows(2).any(|w| w == b"\\\\") {
        return false;
    }
    let fully_qualified = is_fully_qualified(path)
        || path
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(r"\Device\"));
    if !fully_qualified {
        return false;
    }
    !path.split('\\').any(|folder| folder == "." || folder == "..")
}

fn is_fully_qualified(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if let Some(rest) = path.strip_prefix(r"\\") {
        let mut parts = rest.split(['\\', '/']);
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        return !server.is_empty() && !share.is_empty() && server != "?" && server != ".";
    }
    false
}

fn matches_cidr(address: &IpAddr, cidr: &str) -> bool {
    let span = cidr.trim();
    let Some(slash) = span.find('/') else {
        return false;
    };
    if slash == 0 || slash == span.len() - 1 {
        return false;
    }
    let Ok(network) = span[..slash].parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix_len) = span[slash + 1..].trim().parse::<i32>() else {
        return false;
    };

    let (network_bytes, address_bytes): (Vec<u8>, Vec<u8>) = match (network, address) {
        (IpAddr::V4(n), IpAddr::V4(a)) => (n.octets().to_vec(), a.octets().to_vec()),
        (IpAddr::V6(n), IpAddr::V6(a)) => (n.octets().to_vec(), a.octets().to_vec()),
        _ => return false,
    };

    let max_bits = (network_bytes.len() * 8) as i32;
    if !(0..=max_bits).contains(&prefix_len) {
        return false;
    }

    let full_bytes = (prefix_len / 8) as usize;
    let remaining_bits = prefix_len % 8;

    for i in 0..full_bytes {
        if network_bytes[i] != address_bytes[i] {
            return false;
        }
    }
    if remaining_bits > 0 {
        let mask = (0xFFu8 << (8 - remaining_bits)) as u8;
        if (network_bytes[full_bytes] & mask) != (address_bytes[full_bytes] & mask) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct QuotaConfig {
    pub limit_bytes: i64,
    pub period: QuotaPeriod,
    pub on_exceeded: QuotaAction,
    pub throttle_bytes_per_second: i64,
    pub warning_percent: i32,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            limit_bytes: 0,
            period: QuotaPeriod::Daily,
            on_exceeded: QuotaAction::Throttle,
            throttle_bytes_per_second: 10 * 1024,
            warning_percent: 80,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RuleSchedule {
    pub start_time: Option<TimeOfDay>,
    pub end_time: Option<TimeOfDay>,
    pub active_days: Option<Vec<DayOfWeek>>,
}

impl RuleSchedule {
    pub fn is_active_at(&self, utc_now: DateTime<Utc>) -> bool {
        // The schedule's hours and days are local wall-clock time.
        let local_now = utc_now.with_timezone(&Local);

        if let Some(days) = self.active_days.as_ref().filter(|d| !d.is_empty()) {
            let today = DayOfWeek::from_chrono(local_now.weekday());
            if !days.contains(&today) {
                return false;
            }
        }

        if let (Some(start), Some(end)) = (self.start_time, self.end_time) {
            let now_time = TimeOfDay(
                NaiveTime::from_hms_opt(
                    local_now.hour(),
                    local_now.minute(),
                    local_now.second(),
                )
                .unwrap_or_default(),
            );
            if start <= end {
                return now_time >= start && now_time <= end;
            }
            return now_time >= start || now_time <= end;
        }

        true
    }

    pub fn is_active_at_local(&self, local_now: DateTime<Local>) -> bool {
        let utc = local_now.with_timezone(&Utc);
        self.is_active_at(utc)
    }
}

/// Local time helpers for callers that need to know the current period.
pub fn local_now() -> DateTime<Local> {
    Local::now()
}

/// Converts a UTC timestamp to the local time zone.
pub fn to_local(utc: DateTime<Utc>) -> DateTime<Local> {
    Local.from_utc_datetime(&utc.naive_utc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn rule() -> BandwidthRule {
        BandwidthRule::default()
    }

    #[test]
    fn defaults_match_original() {
        let r = rule();
        assert!(r.enabled);
        assert_eq!(r.action, RuleAction::Limit);
        assert_eq!(r.direction, RuleDirection::Both);
        assert_eq!(r.traffic_priority, TrafficPriority::Normal);
        assert!(!r.id.is_nil());
    }

    #[test]
    fn matches_process_by_name_and_path() {
        let mut r = rule();
        r.process_name = Some("steam".into());
        assert!(r.matches_process("Steam", None));
        assert!(!r.matches_process("zoom", None));

        let mut r = rule();
        r.process_path = Some(r"C:\Program Files\Steam\*.exe".into());
        assert!(r.matches_process("steam", Some(r"C:\Program Files\Steam\steam.exe")));
        assert!(!r.matches_process("steam", Some(r"C:\Other\steam.exe")));
    }

    #[test]
    fn service_rules_match_only_services() {
        let mut r = rule();
        r.service_name = Some("BITS".into());
        assert!(!r.matches_process("svchost", Some(r"C:\Windows\System32\svchost.exe")));
        let services = vec!["bits".to_string(), "DoSvc".to_string()];
        assert!(r.matches_process_services(
            "svchost",
            Some(r"C:\Windows\System32\svchost.exe"),
            Some(&services)
        ));
    }

    #[test]
    fn svchost_rules_never_match_services_host() {
        let mut r = rule();
        r.process_name = Some("svchost".into());
        assert!(r.targets_service_host());
        assert!(!r.matches_process("svchost", Some(r"C:\Windows\System32\svchost.exe")));

        let mut copy = rule();
        copy.process_name = Some("svchost".into());
        copy.process_path = Some(r"C:\Temp\svchost.exe".into());
        assert!(!copy.targets_service_host());
        assert!(copy.matches_process("svchost", Some(r"C:\Temp\svchost.exe")));
    }

    #[test]
    fn validates_remote_address_filters() {
        assert!(BandwidthRule::is_valid_remote_address_filter("1.2.3.4"));
        assert!(BandwidthRule::is_valid_remote_address_filter(" 10.0.0.0/8 "));
        assert!(BandwidthRule::is_valid_remote_address_filter("::1/128"));
        assert!(!BandwidthRule::is_valid_remote_address_filter("10.0.0.0/33"));
        assert!(!BandwidthRule::is_valid_remote_address_filter("example.com"));
        assert!(!BandwidthRule::is_valid_remote_address_filter(""));
    }

    #[test]
    fn matches_connection_filters() {
        let mut r = rule();
        r.remote_address_filter = Some("10.0.0.0/8".into());
        r.remote_port_filter = Some(443);
        r.protocol_filter = Some("TCP".into());
        let addr: IpAddr = Ipv4Addr::new(10, 1, 2, 3).into();
        assert!(r.matches_connection(Some(&addr), Some(443), Some("tcp")));
        assert!(!r.matches_connection(Some(&addr), Some(80), Some("tcp")));
        assert!(!r.matches_connection(Some(&addr), Some(443), Some("udp")));
        let other: IpAddr = Ipv4Addr::new(192, 168, 1, 1).into();
        assert!(!r.matches_connection(Some(&other), Some(443), Some("tcp")));
        let v6: IpAddr = Ipv6Addr::LOCALHOST.into();
        assert!(!r.matches_connection(Some(&v6), Some(443), Some("tcp")));
        // Missing details don't fail the filters.
        assert!(r.matches_connection(None, None, None));
    }

    #[test]
    fn matches_domains_and_wildcards() {
        let mut r = rule();
        r.dns_domain_filter = Some("*.example.com".into());
        assert!(r.matches_domain(Some("cdn.example.com")));
        assert!(r.matches_domain(Some("EXAMPLE.COM")));
        assert!(!r.matches_domain(Some("notexample.com")));
        assert!(!r.matches_domain(None));
        assert!(r.matches_domain_aliases(Some("other.net"), Some(&["cdn.example.com".to_string()])));

        let mut exact = rule();
        exact.dns_domain_filter = Some("example.com".into());
        assert!(exact.matches_domain(Some("Example.Com")));
        assert!(!exact.matches_domain(Some("www.example.com")));
    }

    #[test]
    fn network_conditions() {
        let mut r = rule();
        assert!(!r.has_network_condition());
        assert!(r.applies_on(None));

        r.metered_only = true;
        assert!(!r.applies_on(None));
        let metered = NetworkState { metered: true, network_names: vec![] };
        assert!(r.applies_on(Some(&metered)));
        let unmetered = NetworkState { metered: false, network_names: vec![] };
        assert!(!r.applies_on(Some(&unmetered)));

        r.network_names = Some(vec!["Home WiFi".into()]);
        assert!(r.applies_on(Some(&NetworkState {
            metered: true,
            network_names: vec![" home wifi ".into()]
        })));
        assert!(!r.applies_on(Some(&NetworkState {
            metered: true,
            network_names: vec!["Office".into()]
        })));
    }

    #[test]
    fn schedule_wraps_midnight() {
        let schedule = RuleSchedule {
            start_time: Some(TimeOfDay::from_hms(22, 0, 0).unwrap()),
            end_time: Some(TimeOfDay::from_hms(6, 0, 0).unwrap()),
            active_days: None,
        };
        let local = Local::now();
        let date = local.date_naive();
        let at = |h, m| -> DateTime<Utc> {
            Local
                .from_local_datetime(&date.and_hms_opt(h, m, 0).unwrap())
                .single()
                .unwrap()
                .with_timezone(&Utc)
        };
        assert!(schedule.is_active_at(at(23, 30)));
        assert!(schedule.is_active_at(at(5, 0)));
        assert!(!schedule.is_active_at(at(12, 0)));
    }
}
