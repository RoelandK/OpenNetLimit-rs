use super::{
    network_state::NetworkState, port_filter::PortFilter, traffic_priority::TrafficPriority,
};
use crate::{
    impl_json_enum, normalize_process_name, wildcard_match, windows_folders::WindowsFolders,
};
use chrono::{DateTime, Datelike, Days, Local, NaiveDate, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, OnceLock, RwLock};
use uuid::Uuid;

/// Cached Authenticode publisher lookup used when matching a rule with [`BandwidthRule::publisher_filter`].
pub type PublisherResolver = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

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

/// Which side of the network a rule is for, split as the whole-PC limit splits it. Traffic
/// within this PC is neither, so only `All` takes it in.
#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TrafficScope {
    #[default]
    All = 0,
    Internet = 1,
    Local = 2,
}

impl_json_enum!(TrafficScope {
    All = 0,
    Internet = 1,
    Local = 2,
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

    /// Every process of the program gets the rates (and a used-up data cap's slowdown) to
    /// itself. Off: the program's processes share them. A rule with a connection filter shares
    /// one limit for all it matches unless `limit_each_connection` is set, and so do the
    /// processes of a program that runs other apps.
    pub limit_each_process: bool,

    /// Every connection the rule matches gets the rule's rates to itself, instead of sharing
    /// one bucket with the other connections. Whole-PC share, priority and quota throttling
    /// still apply on top. Off unless set.
    pub limit_each_connection: bool,

    /// The programs it starts follow the rule with it and share its limit for as long as they
    /// run, and so do the ones those start. Off unless set.
    pub include_children: bool,

    /// How the app shares the whole-PC limit with other apps when traffic fills it.
    pub traffic_priority: TrafficPriority,

    /// Leaves what the rule matches out of the whole-PC speed limit. The rule's own rates still
    /// hold, and the traffic still counts toward every data cap.
    pub skip_pc_limit: bool,

    pub remote_address_filter: Option<String>,
    /// Remote ports the rule covers: a number (`443`), a range or a list. See [`PortFilter`].
    pub remote_port_filter: Option<PortFilter>,
    pub protocol_filter: Option<String>,
    pub country_filter: Option<Vec<String>>,
    pub dns_domain_filter: Option<String>,

    /// Optional verified Authenticode publisher name (e.g. `Discord Inc.`) required when matching
    /// path rules so wildcard patterns cannot be abused by unsigned or third-party lookalikes.
    pub publisher_filter: Option<String>,

    /// The rule covers only internet traffic or only the local network's. All unless set.
    pub traffic_scope: TrafficScope,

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

    /// What the user wrote down about the rule. Nothing goes by it.
    #[serde(deserialize_with = "de_note")]
    pub note: Option<String>,

    pub priority: i32,
}

fn de_note<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty()))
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
            limit_each_process: false,
            limit_each_connection: false,
            include_children: false,
            traffic_priority: TrafficPriority::Normal,
            skip_pc_limit: false,
            remote_address_filter: None,
            remote_port_filter: None,
            protocol_filter: None,
            country_filter: None,
            dns_domain_filter: None,
            publisher_filter: None,
            traffic_scope: TrafficScope::All,
            active_from: None,
            active_until: None,
            schedule: None,
            metered_only: false,
            network_names: None,
            quota: None,
            profile_name: None,
            group_name: None,
            note: None,
            priority: 0,
        }
    }
}

static DEFAULT_PUBLISHER_RESOLVER: OnceLock<RwLock<Option<PublisherResolver>>> = OnceLock::new();

fn default_publisher_resolver_lock() -> &'static RwLock<Option<PublisherResolver>> {
    DEFAULT_PUBLISHER_RESOLVER.get_or_init(|| RwLock::new(None))
}

impl BandwidthRule {
    /// The process Windows runs shared services in.
    pub const SERVICE_HOST_NAME: &'static str = "svchost";
    /// The longest a rule's note may be.
    pub const MAX_NOTE_LENGTH: usize = 500;

    /// Trims the note and turns a blank one into `None`, as the original's `Note` setter does.
    pub fn normalize_note(&mut self) {
        self.note = self
            .note
            .take()
            .map(|note| note.trim().to_string())
            .filter(|note| !note.is_empty());
    }

    /// Whether `include_children` means something here: not for a service, and not for the parts
    /// of Windows that start everything else.
    pub fn can_include_children(&self) -> bool {
        self.service_name.is_none()
            && !is_shell_program(self.process_name.as_deref(), self.process_path.as_deref())
    }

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

    /// Optional non-blocking cached Authenticode publisher lookup configured by the service host so
    /// two-argument [`Self::matches_process`] callers evaluate [`Self::publisher_filter`] without
    /// disk I/O. None by default (fail-closed).
    pub fn set_default_publisher_resolver(resolver: Option<PublisherResolver>) {
        *default_publisher_resolver_lock()
            .write()
            .unwrap_or_else(|e| e.into_inner()) = resolver;
    }

    fn default_publisher_resolver() -> Option<PublisherResolver> {
        default_publisher_resolver_lock()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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
        let resolver = Self::default_publisher_resolver();
        self.matches_process_services_with_resolver(process_name, process_path, services, resolver.as_ref())
    }

    /// Matches process/path/service identity without evaluating [`Self::publisher_filter`].
    pub fn matches_process_services_ignoring_publisher(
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

    /// Matches process/path/service identity plus any optional [`Self::publisher_filter`]. When a
    /// publisher filter is set, matching fails closed unless the verified publisher matches it
    /// case-insensitively.
    pub fn matches_process_services_with_resolver(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        resolver: Option<&PublisherResolver>,
    ) -> bool {
        if !self.matches_process_services_ignoring_publisher(process_name, process_path, services) {
            return false;
        }
        if self.publisher_filter.as_deref().is_none_or(|p| p.trim().is_empty()) {
            return true;
        }
        let verified = process_path
            .filter(|p| !p.trim().is_empty())
            .and_then(|path| resolver.and_then(|resolve| resolve(path)));
        self.matches_publisher(verified.as_deref())
    }

    /// Evaluates identity plus a supplied verified publisher (None fails closed when filtered).
    pub fn matches_process_services_with_publisher(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        verified_publisher: Option<&str>,
    ) -> bool {
        self.matches_process_services_ignoring_publisher(process_name, process_path, services)
            && self.matches_publisher(verified_publisher)
    }

    pub fn matches_publisher(&self, verified_publisher: Option<&str>) -> bool {
        let Some(filter) = self.publisher_filter.as_deref().filter(|f| !f.trim().is_empty()) else {
            return true;
        };
        let Some(verified) = verified_publisher.filter(|p| !p.trim().is_empty()) else {
            return false;
        };
        verified.trim().eq_ignore_ascii_case(filter.trim())
    }

    /// Whether the rule covers the process: it matches it, or it includes the programs a program
    /// starts and matches `head`.
    pub fn covers(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&super::FamilyHead>,
    ) -> bool {
        let resolver = Self::default_publisher_resolver();
        self.covers_with_resolver(process_name, process_path, services, head, resolver.as_ref())
    }

    pub fn covers_with_resolver(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&super::FamilyHead>,
        resolver: Option<&PublisherResolver>,
    ) -> bool {
        self.matches_process_services_with_resolver(process_name, process_path, services, resolver)
            || (self.include_children
                && head.is_some_and(|head| {
                    self.matches_process_services_with_resolver(&head.name, head.path.as_deref(), None, resolver)
                }))
    }

    /// Whether the rule has a temporary expiration (`active_until`) that has already passed.
    pub fn is_expired_at(&self, utc_now: DateTime<Utc>) -> bool {
        self.active_until.is_some_and(|until| utc_now > until)
    }

    pub fn matches_connection(
        &self,
        remote_address: Option<&IpAddr>,
        remote_port: Option<i32>,
        protocol: Option<&str>,
    ) -> bool {
        if let (Some(filter), Some(protocol)) = (&self.protocol_filter, protocol) {
            if !filter.trim().eq_ignore_ascii_case(protocol) {
                return false;
            }
        }

        if let (Some(filter), Some(port)) = (&self.remote_port_filter, remote_port) {
            if !filter.contains(port) {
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

    /// Whether the rule's traffic scope fits a connection on the given side of the network.
    /// `connection_scope` is `None` when it isn't known; `Some(TrafficScope::All)` is traffic
    /// that stays on this PC, which only an unrestricted rule takes in.
    pub fn matches_connection_in_scope(
        &self,
        remote_address: Option<&IpAddr>,
        remote_port: Option<i32>,
        protocol: Option<&str>,
        connection_scope: Option<TrafficScope>,
    ) -> bool {
        if self.traffic_scope != TrafficScope::All {
            if let Some(scope) = connection_scope {
                if scope != self.traffic_scope {
                    return false;
                }
            }
        }
        self.matches_connection(remote_address, remote_port, protocol)
    }

    /// Whether `filter` is a protocol traffic is matched by: Tcp or Udp.
    pub fn is_valid_protocol_filter(filter: &str) -> bool {
        let protocol = filter.trim();
        protocol.eq_ignore_ascii_case("Tcp") || protocol.eq_ignore_ascii_case("Udp")
    }

    /// Whether `filter` is a name a lookup can have: a host name, or one after `*.` for every
    /// name under it. An address like https://example.com/ or a * anywhere else never matches one.
    pub fn is_valid_domain_filter(filter: &str) -> bool {
        let name = filter.trim();
        let name = name.strip_prefix("*.").unwrap_or(name);
        !name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
            })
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
        self.traffic_scope != TrafficScope::All
            || self.remote_address_filter.is_some()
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

    /// Whether this rule applies under `active_profile`. Rules without a `profile_name` apply in
    /// every profile.
    pub fn applies_in_profile(&self, active_profile: Option<&str>) -> bool {
        let Some(profile_name) = self.profile_name.as_deref().map(str::trim).filter(|p| !p.is_empty()) else {
            return true;
        };
        active_profile.is_some_and(|active| {
            let active = active.trim();
            !active.is_empty() && profile_name.eq_ignore_ascii_case(active)
        })
    }

    /// `is_active_at`, and it applies under `active_profile`.
    pub fn is_active_for(
        &self,
        now_utc: DateTime<Utc>,
        network: Option<&NetworkState>,
        active_profile: &str,
    ) -> bool {
        self.applies_in_profile(Some(active_profile)) && self.is_active_at(now_utc, network)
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
    /// The day of the month a monthly quota starts over on, 1 to 31. A month without that day
    /// has it on its last. Daily and weekly quotas don't use it. The 1st unless set.
    pub reset_day: i32,
    pub on_exceeded: QuotaAction,
    pub throttle_bytes_per_second: i64,
    pub warning_percent: i32,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            limit_bytes: 0,
            period: QuotaPeriod::Daily,
            reset_day: 1,
            on_exceeded: QuotaAction::Throttle,
            throttle_bytes_per_second: 10 * 1024,
            warning_percent: 80,
        }
    }
}

impl QuotaConfig {
    /// The first day of the quota's period that `today` falls in.
    pub fn period_start_on(&self, today: NaiveDate) -> NaiveDate {
        QuotaConfig::period_start_on_with(self.period, self.reset_day, today)
    }

    /// The first day of the period `today` falls in: that day, that week's Monday, or the last
    /// `reset_day` of the month to come round. Periods start at midnight.
    pub fn period_start_on_with(period: QuotaPeriod, reset_day: i32, today: NaiveDate) -> NaiveDate {
        match period {
            QuotaPeriod::Weekly => {
                let back = (today.weekday().num_days_from_sunday() + 6) % 7;
                today.checked_sub_days(Days::new(back as u64)).unwrap_or(today)
            }
            QuotaPeriod::Monthly => {
                let start = reset_day_in(today, reset_day);
                if start <= today {
                    start
                } else {
                    let previous = if today.month() == 1 {
                        NaiveDate::from_ymd_opt(today.year() - 1, 12, 1)
                    } else {
                        NaiveDate::from_ymd_opt(today.year(), today.month() - 1, 1)
                    }
                    .unwrap_or(today);
                    reset_day_in(previous, reset_day)
                }
            }
            QuotaPeriod::Daily => today,
        }
    }

    /// The first day of the period after the one that began on `start`.
    pub fn next_period_start(period: QuotaPeriod, reset_day: i32, start: NaiveDate) -> NaiveDate {
        match period {
            QuotaPeriod::Weekly => start + Days::new(7),
            QuotaPeriod::Monthly => {
                let next = if start.month() == 12 {
                    NaiveDate::from_ymd_opt(start.year() + 1, 1, 1)
                } else {
                    NaiveDate::from_ymd_opt(start.year(), start.month() + 1, 1)
                }
                .unwrap_or(start);
                reset_day_in(next, reset_day)
            }
            QuotaPeriod::Daily => start + Days::new(1),
        }
    }
}

/// The reset day in the month `day` is in, or that month's last day when it hasn't got one.
fn reset_day_in(day: NaiveDate, reset_day: i32) -> NaiveDate {
    let next_month = if day.month() == 12 {
        NaiveDate::from_ymd_opt(day.year() + 1, 1, 1)
    } else {
        NaiveDate::from_ymd_opt(day.year(), day.month() + 1, 1)
    }
    .unwrap_or(day);
    let last = next_month - Days::new(1);
    let clipped = reset_day.clamp(1, last.day() as i32);
    NaiveDate::from_ymd_opt(day.year(), day.month(), clipped as u32).unwrap_or(day)
}

/// One stretch of a day. An end before the start is on the next day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ScheduleHours {
    pub start_time: Option<TimeOfDay>,
    pub end_time: Option<TimeOfDay>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RuleSchedule {
    pub start_time: Option<TimeOfDay>,
    pub end_time: Option<TimeOfDay>,
    /// More hours on the same days, beside `start_time` to `end_time`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub more_hours: Option<Vec<ScheduleHours>>,
    pub active_days: Option<Vec<DayOfWeek>>,
}

impl RuleSchedule {
    /// Whether `more_hours` can't work: a time is missing in them, or there are no hours for
    /// them to stand beside and the rule would be on all day.
    pub fn has_wrong_more_hours(&self) -> bool {
        self.more_hours.as_ref().is_some_and(|more| {
            !more.is_empty()
                && (self.start_time.is_none()
                    || self.end_time.is_none()
                    || more
                        .iter()
                        .any(|hours| hours.start_time.is_none() || hours.end_time.is_none()))
        })
    }

    /// Whether the schedule is on. Hours that run past midnight belong to the day they started
    /// on: Friday 22:00 to 06:00 ends on Saturday morning.
    pub fn is_active_at(&self, utc_now: DateTime<Utc>) -> bool {
        // The schedule's hours and days are local wall-clock time.
        let local_now = utc_now.with_timezone(&Local);

        let (Some(start), Some(end)) = (self.start_time, self.end_time) else {
            return self.is_active_day(local_now.weekday());
        };
        if self.is_within(start, end, local_now) {
            return true;
        }
        for hours in self.more_hours.iter().flatten() {
            if let (Some(from), Some(to)) = (hours.start_time, hours.end_time) {
                if self.is_within(from, to, local_now) {
                    return true;
                }
            }
        }
        false
    }

    fn is_within(&self, start: TimeOfDay, end: TimeOfDay, local_now: DateTime<Local>) -> bool {
        let now_time = TimeOfDay(local_now.time());
        if start <= end {
            return now_time >= start && now_time <= end && self.is_active_day(local_now.weekday());
        }
        if now_time >= start {
            return self.is_active_day(local_now.weekday());
        }
        now_time <= end
            && self.is_active_day((local_now - chrono::Duration::days(1)).weekday())
    }

    fn is_active_day(&self, weekday: chrono::Weekday) -> bool {
        match self.active_days.as_ref().filter(|days| !days.is_empty()) {
            None => true,
            Some(days) => days.contains(&DayOfWeek::from_chrono(weekday)),
        }
    }

    pub fn is_active_at_local(&self, local_now: DateTime<Local>) -> bool {
        let utc = local_now.with_timezone(&Utc);
        self.is_active_at(utc)
    }
}

/// The parts of Windows that start everything else: the desktop starts what people open, the
/// service manager starts the services. What they start has nothing to do with them, so a rule
/// that includes the programs a program starts never reaches through one of these.
pub fn is_shell_program(process_name: Option<&str>, process_path: Option<&str>) -> bool {
    let source = match process_path {
        Some(path) => crate::windows_folders::file_name(path).unwrap_or_default(),
        None => process_name.unwrap_or("").to_string(),
    };
    normalize_process_name(Some(&source)).is_some_and(|name| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "explorer" | "services" | "smss" | "svchost" | "userinit" | "wininit" | "winlogon"
        )
    })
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
    use crate::models::FamilyHead;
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
    fn publisher_filter_round_trips_and_old_files_default_to_none() {
        let mut r = rule();
        r.publisher_filter = Some("Valve".into());
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["publisherFilter"], "Valve");
        let back: BandwidthRule = serde_json::from_value(json).unwrap();
        assert_eq!(back.publisher_filter.as_deref(), Some("Valve"));
        let old: BandwidthRule = serde_json::from_str(r#"{"processName":"x"}"#).unwrap();
        assert_eq!(old.publisher_filter, None);
        assert!(old.matches_publisher(None));

        r.publisher_filter = Some(" Valve ".into());
        assert!(r.matches_publisher(Some("valve")));
        assert!(!r.matches_publisher(None));
        assert!(!r.matches_publisher(Some("")));
        assert!(!r.matches_publisher(Some("Other")));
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
        r.remote_port_filter = Some(PortFilter::from(443));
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
        let metered = NetworkState { metered_by_user: None, metered: true, network_names: vec![] };
        assert!(r.applies_on(Some(&metered)));
        let unmetered = NetworkState { metered_by_user: None, metered: false, network_names: vec![] };
        assert!(!r.applies_on(Some(&unmetered)));

        r.network_names = Some(vec!["Home WiFi".into()]);
        assert!(r.applies_on(Some(&NetworkState { metered_by_user: None,
            metered: true,
            network_names: vec![" home wifi ".into()]
        })));
        assert!(!r.applies_on(Some(&NetworkState { metered_by_user: None,
            metered: true,
            network_names: vec!["Office".into()]
        })));
    }

    fn local_at(date: chrono::NaiveDate, hour: u32, minute: u32) -> DateTime<Utc> {
        Local
            .from_local_datetime(&date.and_hms_opt(hour, minute, 0).unwrap())
            .earliest()
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn schedule_wraps_midnight() {
        let schedule = RuleSchedule {
            start_time: Some(TimeOfDay::from_hms(22, 0, 0).unwrap()),
            end_time: Some(TimeOfDay::from_hms(6, 0, 0).unwrap()),
            active_days: None,
            ..Default::default()
        };
        let date = Local::now().date_naive();
        assert!(schedule.is_active_at(local_at(date, 23, 30)));
        assert!(schedule.is_active_at(local_at(date, 5, 0)));
        assert!(!schedule.is_active_at(local_at(date, 12, 0)));
    }

    #[test]
    fn overnight_hours_belong_to_the_day_they_start_on() {
        // 1.3.1: Friday 22:00 to 06:00 covers early Saturday, not early Friday.
        let schedule = RuleSchedule {
            start_time: Some(TimeOfDay::from_hms(22, 0, 0).unwrap()),
            end_time: Some(TimeOfDay::from_hms(6, 0, 0).unwrap()),
            active_days: Some(vec![DayOfWeek::Friday]),
            ..Default::default()
        };
        let mut friday = Local::now().date_naive();
        while friday.weekday() != chrono::Weekday::Fri {
            friday -= chrono::Duration::days(1);
        }
        let saturday = friday + chrono::Duration::days(1);
        let thursday = friday - chrono::Duration::days(1);
        assert!(schedule.is_active_at(local_at(friday, 23, 0)));
        assert!(schedule.is_active_at(local_at(saturday, 5, 0)), "Friday's window runs into Saturday");
        assert!(!schedule.is_active_at(local_at(friday, 5, 0)), "early Friday belongs to Thursday's window");
        assert!(!schedule.is_active_at(local_at(thursday, 23, 0)));
        assert!(!schedule.is_active_at(local_at(saturday, 23, 0)), "Saturday is not an active day");
    }

    #[test]
    fn more_hours_add_more_stretches_on_the_same_days() {
        let schedule = RuleSchedule {
            start_time: Some(TimeOfDay::from_hms(8, 0, 0).unwrap()),
            end_time: Some(TimeOfDay::from_hms(12, 0, 0).unwrap()),
            more_hours: Some(vec![ScheduleHours {
                start_time: Some(TimeOfDay::from_hms(13, 0, 0).unwrap()),
                end_time: Some(TimeOfDay::from_hms(17, 0, 0).unwrap()),
            }]),
            active_days: None,
        };
        assert!(!schedule.has_wrong_more_hours());
        let today = Local::now().date_naive();
        assert!(schedule.is_active_at(local_at(today, 9, 0)));
        assert!(schedule.is_active_at(local_at(today, 14, 0)));
        assert!(!schedule.is_active_at(local_at(today, 12, 30)));
        assert!(!schedule.is_active_at(local_at(today, 18, 0)));

        // A stretch with a missing time, or more hours with no main hours, can't work.
        let missing_end = RuleSchedule {
            more_hours: Some(vec![ScheduleHours {
                start_time: Some(TimeOfDay::from_hms(13, 0, 0).unwrap()),
                end_time: None,
            }]),
            ..Default::default()
        };
        assert!(missing_end.has_wrong_more_hours());
        let no_main_hours = RuleSchedule {
            start_time: Some(TimeOfDay::from_hms(8, 0, 0).unwrap()),
            more_hours: Some(vec![ScheduleHours {
                start_time: Some(TimeOfDay::from_hms(13, 0, 0).unwrap()),
                end_time: Some(TimeOfDay::from_hms(17, 0, 0).unwrap()),
            }]),
            ..Default::default()
        };
        assert!(no_main_hours.has_wrong_more_hours());
        // JSON carries the extra stretches as "moreHours".
        let json = serde_json::to_value(&schedule).unwrap();
        assert_eq!(json["moreHours"][0]["startTime"], "13:00:00");
        assert_eq!(json["moreHours"][0]["endTime"], "17:00:00");
        let back: RuleSchedule = serde_json::from_value(json).unwrap();
        assert_eq!(back.more_hours.as_ref().unwrap().len(), 1);
        assert!(!back.has_wrong_more_hours());
    }

    #[test]
    fn port_ranges_protocol_and_scope_match_connections() {
        let mut r = rule();
        r.process_name = Some("steam".into());
        r.remote_port_filter = Some(PortFilter::parse("27015-27050, 80"));
        r.protocol_filter = Some(" Tcp ".into());
        r.traffic_scope = TrafficScope::Internet;
        assert!(r.matches_connection(None, Some(27020), Some("tcp")));
        assert!(r.matches_connection(None, Some(80), Some("TCP")));
        assert!(!r.matches_connection(None, Some(27051), Some("tcp")));
        assert!(!r.matches_connection(None, Some(80), Some("udp")));
        // Scope: an Internet-only rule skips local and on-PC traffic; unknown scope doesn't fail it.
        assert!(r.matches_connection_in_scope(None, Some(80), Some("tcp"), Some(TrafficScope::Internet)));
        assert!(!r.matches_connection_in_scope(None, Some(80), Some("tcp"), Some(TrafficScope::Local)));
        assert!(!r.matches_connection_in_scope(None, Some(80), Some("tcp"), Some(TrafficScope::All)));
        assert!(r.matches_connection_in_scope(None, Some(80), Some("tcp"), None));
        assert!(r.has_connection_filters());
        // An All-scope rule ignores the connection's side.
        r.traffic_scope = TrafficScope::All;
        assert!(r.matches_connection_in_scope(None, Some(80), Some("tcp"), Some(TrafficScope::Local)));
    }

    #[test]
    fn filter_validators_accept_what_can_match_and_nothing_else() {
        assert!(BandwidthRule::is_valid_protocol_filter("tcp"));
        assert!(BandwidthRule::is_valid_protocol_filter(" UDP "));
        assert!(!BandwidthRule::is_valid_protocol_filter("Sctp"));
        assert!(!BandwidthRule::is_valid_protocol_filter(""));

        assert!(BandwidthRule::is_valid_domain_filter("example.com"));
        assert!(BandwidthRule::is_valid_domain_filter(" *.example.com "));
        assert!(BandwidthRule::is_valid_domain_filter("my-host_1.example.co.uk"));
        assert!(!BandwidthRule::is_valid_domain_filter("https://example.com/"));
        assert!(!BandwidthRule::is_valid_domain_filter("a.*.com"));
        assert!(!BandwidthRule::is_valid_domain_filter("example..com"));
        assert!(!BandwidthRule::is_valid_domain_filter(""));
    }

    #[test]
    fn new_rule_fields_round_trip_and_default_for_old_files() {
        let mut r = rule();
        r.process_name = Some("steam".into());
        r.limit_each_process = true;
        r.limit_each_connection = true;
        r.include_children = true;
        r.skip_pc_limit = true;
        r.traffic_scope = TrafficScope::Local;
        r.note = Some("why it exists".into());
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["limitEachProcess"], true);
        assert_eq!(json["limitEachConnection"], true);
        assert_eq!(json["includeChildren"], true);
        assert_eq!(json["skipPcLimit"], true);
        assert_eq!(json["trafficScope"], 2);
        assert_eq!(json["note"], "why it exists");
        let back: BandwidthRule = serde_json::from_value(json).unwrap();
        assert!(back.limit_each_process && back.limit_each_connection && back.include_children && back.skip_pc_limit);
        assert_eq!(back.traffic_scope, TrafficScope::Local);
        assert_eq!(back.note.as_deref(), Some("why it exists"));

        // Names are accepted for the scope too, and old files without it get All and false flags.
        let named: BandwidthRule = serde_json::from_str(r#"{"processName":"zoom","trafficScope":"Internet"}"#).unwrap();
        assert_eq!(named.traffic_scope, TrafficScope::Internet);
        let old: BandwidthRule =
            serde_json::from_str(r#"{"processName":"zoom","remotePortFilter":443}"#).unwrap();
        assert_eq!(old.traffic_scope, TrafficScope::All);
        assert!(!old.limit_each_process && !old.limit_each_connection && !old.include_children && !old.skip_pc_limit);
        assert_eq!(old.note, None);
        assert!(old.matches_connection(None, Some(443), None));
        assert!(old.remote_port_filter.as_ref().unwrap().contains(443));

        // Note text is trimmed and a blank note becomes None when read.
        let noted: BandwidthRule =
            serde_json::from_str(r#"{"processName":"x","note":"  keep me  "}"#).unwrap();
        assert_eq!(noted.note.as_deref(), Some("keep me"));
        let blank: BandwidthRule = serde_json::from_str(r#"{"processName":"x","note":"   "}"#).unwrap();
        assert_eq!(blank.note, None);

        // Port lists survive JSON as text.
        let listed: BandwidthRule =
            serde_json::from_str(r#"{"processName":"x","remotePortFilter":"80, 443, 8000-8100"}"#).unwrap();
        assert!(listed.remote_port_filter.as_ref().unwrap().contains(8050));
        let value = serde_json::to_value(&listed).unwrap();
        assert_eq!(value["remotePortFilter"], "80, 443, 8000-8100");
    }

    #[test]
    fn covers_child_when_include_children_is_set() {
        let mut r = rule();
        r.process_name = Some("launcher".into());
        let head = FamilyHead {
            process_id: 10,
            started_at: 123,
            name: "launcher".into(),
            path: Some(r"C:\Games\launcher.exe".into()),
        };
        assert!(!r.covers("helper", Some(r"C:\Temp\helper.exe"), None, Some(&head)));
        r.include_children = true;
        assert!(r.covers("helper", Some(r"C:\Temp\helper.exe"), None, Some(&head)));
        assert!(r.covers("launcher", None, None, Some(&head)));
        let other = FamilyHead { name: "other".into(), ..head };
        assert!(!r.covers("helper", None, None, Some(&other)));
        assert!(!r.covers("helper", None, None, None));
    }

    #[test]
    fn monthly_reset_day_handles_short_months() {
        let cfg = |reset_day| QuotaConfig { period: QuotaPeriod::Monthly, reset_day, ..Default::default() };
        let date = |y, m, d| NaiveDate::from_ymd_opt(y, m, d).unwrap();
        // Reset on the 15th: before the 15th belongs to last month's period.
        assert_eq!(cfg(15).period_start_on(date(2025, 3, 10)), date(2025, 2, 15));
        assert_eq!(cfg(15).period_start_on(date(2025, 3, 15)), date(2025, 3, 15));
        assert_eq!(cfg(15).period_start_on(date(2025, 3, 20)), date(2025, 3, 15));
        // Days 29..31 mean the last day of a shorter month.
        assert_eq!(cfg(31).period_start_on(date(2025, 3, 15)), date(2025, 2, 28));
        assert_eq!(cfg(31).period_start_on(date(2025, 3, 31)), date(2025, 3, 31));
        assert_eq!(cfg(30).period_start_on(date(2024, 3, 15)), date(2024, 2, 29));
        assert_eq!(cfg(1).period_start_on(date(2025, 3, 10)), date(2025, 3, 1));
        // Next period start wraps the year and clamps again.
        assert_eq!(QuotaConfig::next_period_start(QuotaPeriod::Monthly, 31, date(2025, 1, 31)), date(2025, 2, 28));
        assert_eq!(QuotaConfig::next_period_start(QuotaPeriod::Monthly, 31, date(2025, 2, 28)), date(2025, 3, 31));
        assert_eq!(QuotaConfig::next_period_start(QuotaPeriod::Monthly, 15, date(2025, 12, 15)), date(2026, 1, 15));
        // Default is the 1st; old files without resetDay read as 1.
        let old: QuotaConfig = serde_json::from_str(r#"{"limitBytes":10}"#).unwrap();
        assert_eq!(old.reset_day, 1);
        let round = serde_json::to_value(&cfg(20)).unwrap();
        assert_eq!(round["resetDay"], 20);
    }

    #[test]
    fn shell_programs_and_services_cannot_include_children() {
        let mut r = rule();
        r.process_name = Some("steam".into());
        assert!(r.can_include_children());
        r.process_name = Some("explorer".into());
        assert!(!r.can_include_children());
        r.process_name = Some("something".into());
        r.process_path = Some(r"C:\Windows\explorer.exe".into());
        assert!(!r.can_include_children(), "judged by the file name when a path is known");
        r.process_path = None;
        r.process_name = Some("steam".into());
        r.service_name = Some("BITS".into());
        assert!(!r.can_include_children());
        assert!(is_shell_program(Some("svchost.exe"), None));
        assert!(!is_shell_program(Some("steam"), None));
    }
}
