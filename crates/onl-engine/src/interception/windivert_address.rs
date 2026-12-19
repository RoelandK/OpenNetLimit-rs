//! The WinDivert packet address structure, kept as an opaque 64-byte blob with accessors for
//! the flag bits the engine reads.

/// `WINDIVERT_ADDRESS` from WinDivert 2.x (64 bytes): an 8-byte timestamp, 4 flag bytes, 4
/// reserved bytes and a 48-byte union (network/flow/socket/reflect data).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinDivertAddress {
    pub raw: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self { raw: [0u8; 64] }
    }
}

impl WinDivertAddress {
    pub const fn from_raw(raw: [u8; 64]) -> Self {
        Self { raw }
    }

    pub fn timestamp(&self) -> i64 {
        i64::from_le_bytes(self.raw[0..8].try_into().unwrap())
    }

    pub fn set_timestamp(&mut self, timestamp: i64) {
        self.raw[0..8].copy_from_slice(&timestamp.to_le_bytes());
    }

    /// The combined bitfield at bytes 8..12: Layer (bits 0-7), Event (bits 8-15), flags above.
    pub fn flags(&self) -> u32 {
        u32::from_le_bytes(self.raw[8..12].try_into().unwrap())
    }

    pub fn set_flags(&mut self, flags: u32) {
        self.raw[8..12].copy_from_slice(&flags.to_le_bytes());
    }

    pub fn layer(&self) -> u8 {
        (self.flags() & 0xFF) as u8
    }

    pub fn event(&self) -> u8 {
        ((self.flags() >> 8) & 0xFF) as u8
    }

    pub fn outbound(&self) -> bool {
        self.flags() & (1 << 17) != 0
    }

    pub fn set_outbound(&mut self, value: bool) {
        let mut flags = self.flags();
        if value {
            flags |= 1 << 17;
        } else {
            flags &= !(1 << 17);
        }
        self.set_flags(flags);
    }

    pub fn loopback(&self) -> bool {
        self.flags() & (1 << 18) != 0
    }

    pub fn set_loopback(&mut self, value: bool) {
        let mut flags = self.flags();
        if value {
            flags |= 1 << 18;
        } else {
            flags &= !(1 << 18);
        }
        self.set_flags(flags);
    }

    pub fn ipv6(&self) -> bool {
        self.flags() & (1 << 20) != 0
    }

    pub fn set_ipv6(&mut self, value: bool) {
        let mut flags = self.flags();
        if value {
            flags |= 1 << 20;
        } else {
            flags &= !(1 << 20);
        }
        self.set_flags(flags);
    }

    /// The network interface index from the union (first 4 bytes) when the layer is network.
    pub fn network_if_index(&self) -> u32 {
        u32::from_le_bytes(self.raw[16..20].try_into().unwrap())
    }

    /// Inbound packets wait in lane 0, outbound ones in lane 1.
    pub fn lane(&self) -> usize {
        if self.outbound() {
            1
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_bits_round_trip() {
        let mut addr = WinDivertAddress::default();
        assert!(!addr.outbound());
        assert_eq!(addr.lane(), 0);
        addr.set_outbound(true);
        addr.set_loopback(true);
        addr.set_ipv6(true);
        assert!(addr.outbound());
        assert!(addr.loopback());
        assert!(addr.ipv6());
        assert_eq!(addr.lane(), 1);
        addr.set_timestamp(-123456789);
        assert_eq!(addr.timestamp(), -123456789);
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 64);
    }
}
