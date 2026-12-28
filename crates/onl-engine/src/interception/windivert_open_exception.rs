//! Error returned when a WinDivert handle can't be opened, carrying the layer, flags and Windows
//! error code so the failure can be explained to the user.

use std::fmt;

/// WinDivert layers (`WINDIVERT_LAYER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WinDivertLayer {
    Network,
    NetworkForward,
    Flow,
    Socket,
    Reflect,
}

impl WinDivertLayer {
    pub fn value(self) -> i32 {
        match self {
            WinDivertLayer::Network => 0,
            WinDivertLayer::NetworkForward => 1,
            WinDivertLayer::Flow => 2,
            WinDivertLayer::Socket => 3,
            WinDivertLayer::Reflect => 4,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            WinDivertLayer::Network => "Network",
            WinDivertLayer::NetworkForward => "NetworkForward",
            WinDivertLayer::Flow => "Flow",
            WinDivertLayer::Socket => "Socket",
            WinDivertLayer::Reflect => "Reflect",
        }
    }
}

impl fmt::Display for WinDivertLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// WinDivert open flags (`WINDIVERT_FLAG_*`).
pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_DROP: u64 = 0x0002;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;
pub const WINDIVERT_FLAG_SEND_ONLY: u64 = 0x0008;
pub const WINDIVERT_FLAG_NO_INSTALL: u64 = 0x0010;
pub const WINDIVERT_FLAG_FRAGMENTS: u64 = 0x0020;

pub fn flags_to_string(flags: u64) -> String {
    if flags == 0 {
        return "None".to_string();
    }
    let mut parts = Vec::new();
    if flags & WINDIVERT_FLAG_SNIFF != 0 {
        parts.push("Sniff");
    }
    if flags & WINDIVERT_FLAG_DROP != 0 {
        parts.push("Drop");
    }
    if flags & WINDIVERT_FLAG_RECV_ONLY != 0 {
        parts.push("RecvOnly");
    }
    if flags & WINDIVERT_FLAG_SEND_ONLY != 0 {
        parts.push("SendOnly");
    }
    if flags & WINDIVERT_FLAG_NO_INSTALL != 0 {
        parts.push("NoInstall");
    }
    if flags & WINDIVERT_FLAG_FRAGMENTS != 0 {
        parts.push("Fragments");
    }
    if parts.is_empty() {
        format!("0x{flags:x}")
    } else {
        parts.join(", ")
    }
}

/// Thrown when a WinDivert handle can't be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinDivertOpenException {
    pub layer: WinDivertLayer,
    pub flags: u64,
    pub native_error_code: i32,
    pub native_message: String,
    pub detail: Option<String>,
}

impl WinDivertOpenException {
    pub fn new(layer: WinDivertLayer, flags: u64, native_error_code: i32, native_message: impl Into<String>) -> Self {
        Self {
            layer,
            flags,
            native_error_code,
            native_message: native_message.into(),
            detail: None,
        }
    }

    pub fn with_detail(&self, detail: impl Into<String>) -> Self {
        let mut copy = self.clone();
        copy.detail = Some(detail.into());
        copy
    }

    /// Plain-language cause: `detail`, else what `native_error_code` usually means.
    pub fn reason(&self) -> String {
        match &self.detail {
            Some(detail) => detail.clone(),
            None => Self::describe_error(self.native_error_code).to_string(),
        }
    }

    /// Maps the WinDivertOpen error codes listed in the WinDivert 2.2 documentation to a cause
    /// the user can act on.
    pub fn describe_error(native_error_code: i32) -> &'static str {
        match native_error_code {
            2 | 3 => "Windows couldn't find a WinDivert driver file. Antivirus may have quarantined WinDivert64.sys, or another program's WinDivert driver registration points at a folder that no longer exists.",
            5 => "The service isn't running with administrator rights.",
            87 => "WinDivert rejected the layer and flag combination.",
            // Measured: a driver asked to stop while another program has it open stays loaded in
            // StopPending, and every new open fails with ERROR_NO_SUCH_DEVICE until it closes.
            433 => "The WinDivert driver is unloading but another program still has it open. Close that program (or restart Windows), then resume.",
            577 => "Windows rejected the WinDivert driver signature. Secure Boot policy or Memory Integrity (HVCI) can cause this.",
            654 => "A different WinDivert version is already loaded. Restart Windows and try again.",
            1060 => "The WinDivert driver service couldn't be registered.",
            1275 => "Security software or Memory Integrity (HVCI) blocked the WinDivert driver.",
            1753 => "The Base Filtering Engine service is stopped or disabled.",
            126 => "WinDivert.dll couldn't be loaded. It ships next to the service executable (or under runtimes\\win-x64\\native); reinstall OpenNetLimit-RS if it is missing.",
            _ => "WinDivert couldn't start.",
        }
    }

    fn message(&self) -> String {
        format!(
            "WinDivert could not open the {} layer (flags: {}): {} (Windows error {}). {}",
            self.layer,
            flags_to_string(self.flags),
            self.native_message,
            self.native_error_code,
            self.reason()
        )
    }
}

impl fmt::Display for WinDivertOpenException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for WinDivertOpenException {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_known_windows_errors() {
        for code in [2, 3, 5, 87, 433, 577, 1275] {
            assert_ne!(
                WinDivertOpenException::describe_error(-1),
                WinDivertOpenException::describe_error(code)
            );
        }
    }

    #[test]
    fn message_names_layer_flags_and_code() {
        let ex = WinDivertOpenException::new(WinDivertLayer::Flow, WINDIVERT_FLAG_SNIFF, 87, "The parameter is incorrect.");
        let text = ex.to_string();
        assert!(text.contains("Flow"));
        assert!(text.contains("Sniff"));
        assert!(text.contains("87"));
        assert_eq!(ex.native_error_code, 87);
    }

    #[test]
    fn found_cause_replaces_general_one() {
        let found = "The shared WinDivert driver service points at C:\\Old\\WinDivert64.sys, which no longer exists.";
        let ex = WinDivertOpenException::new(
            WinDivertLayer::Flow,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            2,
            "The system cannot find the file specified.",
        );
        let detailed = ex.with_detail(found);
        assert_eq!(detailed.reason(), found);
        assert!(detailed.to_string().contains(found));
        assert!(!detailed.to_string().contains(WinDivertOpenException::describe_error(2)));
        assert_eq!(detailed.native_error_code, 2);
        assert_eq!(detailed.layer, WinDivertLayer::Flow);
        assert_eq!(detailed.flags, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        assert_eq!(detailed.native_message, "The system cannot find the file specified.");
    }
}
