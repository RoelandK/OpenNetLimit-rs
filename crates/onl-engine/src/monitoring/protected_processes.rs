//! Which processes rules leave alone. Slowing one of these would slow everything: DNS lookups,
//! address renewals, sign-ins, certificate checks.

use onl_core::WindowsFolders;

/// How far a process is kept out of rules and limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessProtection {
    /// Rules and limits apply.
    None,
    /// Windows' own, so no rule blocks or slows it. Its traffic still counts toward the whole-PC
    /// limit, since it can carry Windows Update, BITS, Delivery Optimization, file copies or a
    /// kernel VPN. Its DNS, DHCP and NTP don't.
    Windows,
    /// Only Windows networking runs in it (DNS, DHCP and the like), which nothing slows or counts.
    Networking,
}

/// What the token of a process with a Windows name says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenCheck {
    #[default]
    NotChecked,
    SystemOrService,
    User,
    Unreadable,
}

impl TokenCheck {
    pub fn from_bool(value: Option<bool>) -> Self {
        match value {
            Some(true) => TokenCheck::SystemOrService,
            Some(false) => TokenCheck::User,
            None => TokenCheck::NotChecked,
        }
    }
}

const NAMES: &[&str] = &["services", "lsass", "csrss", "wininit", "smss", "System", "ntoskrnl"];
const NETWORKING_NAMES: &[&str] = &["dns", "dhcp", "dnscache"];

/// Services that keep the svchost they run in out of every rule.
pub const NETWORKING_SERVICES: &[&str] = &[
    "Dnscache",
    "Dhcp",
    "nsi",
    "NlaSvc",
    "netprofm",
    "Wcmsvc",
    "NcbService",
    "iphlpsvc",
    "WinHttpAutoProxySvc",
    "BFE",
    "mpssvc",
    "IKEEXT",
    "PolicyAgent",
    "RasMan",
    "SstpSvc",
    "Wlansvc",
    "dot3svc",
    "EapHost",
    "Netlogon",
    "W32Time",
    "CryptSvc",
    "RpcSs",
    "RpcEptMapper",
    "DcomLaunch",
    "LSM",
    "SharedAccess",
    "icssvc",
    "hns",
];

fn contains_ignore_case(set: &[&str], value: &str) -> bool {
    set.iter().any(|item| item.eq_ignore_ascii_case(value))
}

fn is_service_host(process_name: &str) -> bool {
    process_name.eq_ignore_ascii_case("svchost")
}

pub struct ProtectedProcesses;

impl ProtectedProcesses {
    /// Whether `process_name` could ever be protected (used to skip token lookups for normal apps).
    pub fn may_be_protected(process_name: &str) -> bool {
        contains_ignore_case(NETWORKING_NAMES, process_name)
            || is_service_host(process_name)
            || contains_ignore_case(NAMES, process_name)
    }

    pub fn is_networking_service(service_name: &str) -> bool {
        contains_ignore_case(NETWORKING_SERVICES, service_name)
    }

    /// With what the token check found. A user's token gets no protection. A token that wouldn't
    /// open keeps it only for the protected kernel and PPL processes (lsass, csrss and the like)
    /// and for a svchost the service list vouches for.
    pub fn of(
        process_name: &str,
        services: Option<&[String]>,
        process_path: Option<&str>,
        token: TokenCheck,
    ) -> ProcessProtection {
        match token {
            TokenCheck::SystemOrService => Self::of_bool(process_name, services, process_path, Some(true)),
            TokenCheck::User => Self::of_bool(process_name, services, process_path, Some(false)),
            TokenCheck::Unreadable
                if contains_ignore_case(NAMES, process_name)
                    || (is_service_host(process_name) && services.is_some_and(|s| !s.is_empty())) =>
            {
                Self::of_bool(process_name, services, process_path, None)
            }
            TokenCheck::Unreadable => ProcessProtection::None,
            TokenCheck::NotChecked => Self::of_bool(process_name, services, process_path, None),
        }
    }

    pub fn of_bool(
        process_name: &str,
        services: Option<&[String]>,
        process_path: Option<&str>,
        is_system_or_service_token: Option<bool>,
    ) -> ProcessProtection {
        let networking_name = contains_ignore_case(NETWORKING_NAMES, process_name);
        let service_host = is_service_host(process_name);
        if !networking_name && !service_host && !contains_ignore_case(NAMES, process_name) {
            return ProcessProtection::None;
        }
        if is_system_or_service_token == Some(false) {
            return ProcessProtection::None;
        }
        if let Some(path) = process_path {
            // Only svchost runs legitimately from SysWOW64 (for 32-bit services). Networking
            // daemons (dns, dhcp, dnscache) and core OS binaries only ever run from System32.
            let in_allowed_folder = if service_host {
                WindowsFolders::contain(Some(path))
            } else {
                WindowsFolders::contain_system32(Some(path))
            };
            if !in_allowed_folder {
                return ProcessProtection::None;
            }
        }
        if networking_name {
            return if process_path.is_none() {
                ProcessProtection::Windows
            } else {
                ProcessProtection::Networking
            };
        }
        if !service_host {
            return ProcessProtection::Windows;
        }
        // A svchost whose services haven't been read yet is kept safe until they are.
        let Some(services) = services.filter(|s| !s.is_empty()) else {
            return ProcessProtection::Windows;
        };
        let networking = services
            .iter()
            .filter(|s| contains_ignore_case(NETWORKING_SERVICES, s))
            .count();
        if networking == 0 {
            ProcessProtection::None
        } else if networking == services.len() {
            ProcessProtection::Networking
        } else {
            ProcessProtection::Windows
        }
    }

    /// The services in the list that keep a svchost out of every rule.
    pub fn networking_in(services: Option<&[String]>) -> Vec<String> {
        services
            .map(|services| {
                services
                    .iter()
                    .filter(|s| contains_ignore_case(NETWORKING_SERVICES, s))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn services(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn normal_apps_are_not_protected() {
        assert_eq!(ProtectedProcesses::of("steam", None, None, TokenCheck::NotChecked), ProcessProtection::None);
        assert!(!ProtectedProcesses::may_be_protected("steam"));
        assert!(ProtectedProcesses::may_be_protected("Lsass"));
        assert!(ProtectedProcesses::may_be_protected("svchost"));
    }

    #[test]
    fn system_names_protected_only_from_windows_folders() {
        let path = Some(r"C:\Windows\System32\lsass.exe");
        assert_eq!(ProtectedProcesses::of("lsass", None, path, TokenCheck::NotChecked), ProcessProtection::Windows);
        let fake = Some(r"C:\Temp\lsass.exe");
        assert_eq!(ProtectedProcesses::of("lsass", None, fake, TokenCheck::NotChecked), ProcessProtection::None);
        // A user token gets no protection at all.
        assert_eq!(ProtectedProcesses::of("lsass", None, path, TokenCheck::User), ProcessProtection::None);
    }

    #[test]
    fn svchost_protection_depends_on_its_services() {
        let path = Some(r"C:\Windows\System32\svchost.exe");
        assert_eq!(ProtectedProcesses::of("svchost", None, path, TokenCheck::NotChecked), ProcessProtection::Windows);
        let bits = services(&["BITS"]);
        assert_eq!(ProtectedProcesses::of("svchost", Some(&bits), path, TokenCheck::NotChecked), ProcessProtection::None);
        let dns = services(&["Dnscache"]);
        assert_eq!(ProtectedProcesses::of("svchost", Some(&dns), path, TokenCheck::NotChecked), ProcessProtection::Networking);
        let mixed = services(&["Dnscache", "BITS"]);
        assert_eq!(ProtectedProcesses::of("svchost", Some(&mixed), path, TokenCheck::NotChecked), ProcessProtection::Windows);
        let fake = Some(r"C:\Temp\svchost.exe");
        assert_eq!(ProtectedProcesses::of("svchost", Some(&dns), fake, TokenCheck::NotChecked), ProcessProtection::None);
    }

    #[test]
    fn networking_daemons_only_from_system32() {
        let path = Some(r"C:\Windows\System32\dns.exe");
        assert_eq!(ProtectedProcesses::of("dns", None, path, TokenCheck::NotChecked), ProcessProtection::Networking);
        assert_eq!(ProtectedProcesses::of("dns", None, None, TokenCheck::NotChecked), ProcessProtection::Windows);
    }
}
