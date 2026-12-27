//! Reads the host name an app asks for out of the first data it sends on a TCP connection: the
//! server_name in its TLS ClientHello (RFC 6066). It's the only name there is when the app looked
//! the address up in private. Encrypted Client Hello hides the real name and leaves its provider's.

use std::net::IpAddr;

/// As far into a connection as it looks. A hello is up to 2 KB, more when it resumes a session.
pub const MAX_BYTES: usize = 8 * 1024;
/// As many packets with data as it looks at.
pub const MAX_PACKETS: usize = 8;

const HANDSHAKE_RECORD: u8 = 0x16;
const CLIENT_HELLO: u8 = 1;
const LARGEST_RECORD: usize = 16 * 1024;

/// The TCP fields reading a hello needs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TlsSegment {
    pub sequence: u32,
    pub payload_length: usize,
}

/// What one packet of data left to look for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsHelloStep {
    /// The hello isn't all here yet; keep reading.
    NeedsMore,
    /// Nothing more to look for; `Some(name)` when a host name was found.
    Done(Option<String>),
}

/// Reads a TLS ClientHello host name from the first packets of a TCP connection.
#[derive(Debug, Clone, Default)]
pub struct TlsHello {
    start: Option<Vec<u8>>,
    length: usize,
    packets: usize,
    next: u32,
}

impl TlsHello {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the next packet with data the app sends. Returns `Done(name)` when there's nothing
    /// more to look for, with the host name if there was one.
    pub fn read(&mut self, segment: &TlsSegment, data: &[u8]) -> TlsHelloStep {
        if self.packets == 0 {
            self.next = segment.sequence;
        } else if self.packets >= MAX_PACKETS {
            return TlsHelloStep::Done(None);
        }
        self.packets += 1;
        if data.is_empty() {
            return TlsHelloStep::NeedsMore;
        }
        // Sent again, some or all of it was here before. One from further on has a gap in front.
        let seen = self.next.wrapping_sub(segment.sequence) as i32;
        if seen < 0 || seen as usize >= data.len() {
            return TlsHelloStep::NeedsMore;
        }
        let mut data = &data[seen as usize..];
        let room = MAX_BYTES.saturating_sub(self.length);
        if data.len() > room {
            data = &data[..room];
        }
        self.next = self.next.wrapping_add(data.len() as u32);

        if let Some(start) = &mut self.start {
            let end = (self.length + data.len()).min(MAX_BYTES);
            start[self.length..end].copy_from_slice(&data[..end - self.length]);
            self.length = end;
        }
        let (outcome, name, length) = match &self.start {
            Some(start) => {
                let (o, n) = find(&start[..self.length]);
                (o, n, self.length)
            }
            None => {
                let (o, n) = find(data);
                (o, n, data.len())
            }
        };
        if outcome == FindOutcome::NeedsMore && length < MAX_BYTES && self.packets < MAX_PACKETS {
            if self.start.is_none() {
                let mut start = vec![0u8; MAX_BYTES];
                start[..data.len()].copy_from_slice(data);
                self.length = data.len();
                self.start = Some(start);
            }
            return TlsHelloStep::NeedsMore;
        }
        match outcome {
            FindOutcome::Name => TlsHelloStep::Done(name),
            _ => TlsHelloStep::Done(None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FindOutcome {
    NeedsMore,
    NoName,
    Name,
}

/// Everything in here comes from the network, so every length is checked against what's there.
fn find(sent: &[u8]) -> (FindOutcome, Option<String>) {
    if sent.first() != Some(&HANDSHAKE_RECORD) {
        return (FindOutcome::NoName, None);
    }
    if sent.len() < 9 {
        return (FindOutcome::NeedsMore, None);
    }
    let record_length = u16::from_be_bytes([sent[3], sent[4]]) as usize;
    let hello_length = ((sent[6] as usize) << 16) | u16::from_be_bytes([sent[7], sent[8]]) as usize;
    // One spread over several records would be bigger than this looks at.
    if sent[1] != 3 || record_length > LARGEST_RECORD || sent[5] != CLIENT_HELLO || hello_length + 4 > record_length {
        return (FindOutcome::NoName, None);
    }

    let mut hello = &sent[9..];
    let whole = hello.len() >= hello_length;
    if whole {
        hello = &hello[..hello_length];
    }
    // What isn't there yet comes in the next packet, unless it's all here.
    let missing = if whole { FindOutcome::NoName } else { FindOutcome::NeedsMore };

    // The version and the random bytes, then the session ID, the ciphers and the compressions.
    const VERSION_AND_RANDOM: usize = 2 + 32;
    if hello.len() < VERSION_AND_RANDOM {
        return (missing, None);
    }
    hello = &hello[VERSION_AND_RANDOM..];
    let Some(rest) = take(&mut hello, 1) else { return (missing, None) };
    let _ = rest;
    if take(&mut hello, 2).is_none() || take(&mut hello, 1).is_none() || hello.len() < 2 {
        return (missing, None);
    }
    let extensions_length = u16::from_be_bytes([hello[0], hello[1]]) as usize;
    hello = &hello[2..];
    if hello.len() > extensions_length {
        hello = &hello[..extensions_length];
    }

    while hello.len() >= 2 {
        let kind = u16::from_be_bytes([hello[0], hello[1]]);
        hello = &hello[2..];
        let Some(extension) = take(&mut hello, 2) else { return (missing, None) };
        if kind != 0 {
            continue;
        }
        return match name_in(extension) {
            Some(name) => (FindOutcome::Name, Some(name)),
            None => (FindOutcome::NoName, None),
        };
    }
    (missing, None)
}

/// The host name in a server_name extension: a list of names, each with its kind, of which 0 is a host.
fn name_in(mut extension: &[u8]) -> Option<String> {
    let names = take(&mut extension, 2)?;
    if names.is_empty() || names[0] != 0 {
        return None;
    }
    let mut names = &names[1..];
    let host = take(&mut names, 2)?;
    if host.is_empty() {
        return None;
    }
    if !host
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let name = normalize_domain(&String::from_utf8_lossy(host));
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(name)
}

/// Takes a value that has its length in front, in one or two bytes. None when it isn't all there.
fn take<'a>(left: &mut &'a [u8], length_bytes: usize) -> Option<&'a [u8]> {
    if left.len() < length_bytes {
        return None;
    }
    let length = if length_bytes == 1 {
        left[0] as usize
    } else {
        u16::from_be_bytes([left[0], left[1]]) as usize
    };
    if left.len() - length_bytes < length {
        return None;
    }
    let value = &left[length_bytes..length_bytes + length];
    *left = &left[length_bytes + length..];
    Some(value)
}

/// A DNS name as stored and compared: trimmed, lower-cased, without a trailing dot.
pub fn normalize_domain(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(host: &str) -> Vec<u8> {
        let host = host.as_bytes();
        let mut ext_data = Vec::new();
        ext_data.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes()); // ServerNameList length
        ext_data.push(0); // name type: host_name
        ext_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext_data.extend_from_slice(host);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes()); // server_name extension
        extensions.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ext_data);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[3, 3]); // TLS 1.2
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session id
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        hello.extend_from_slice(&[1, 0]); // compression methods
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);

        let mut handshake = vec![CLIENT_HELLO];
        handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);
        let mut record = vec![HANDSHAKE_RECORD, 3, 1];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn reads_server_name_from_one_packet() {
        let data = client_hello("Updates.Example.COM");
        let mut hello = TlsHello::new();
        assert_eq!(
            hello.read(&TlsSegment { sequence: 100, payload_length: data.len() }, &data),
            TlsHelloStep::Done(Some("updates.example.com".to_string()))
        );
    }

    #[test]
    fn hello_split_over_packets_is_assembled() {
        let data = client_hello("cdn.example.com");
        let cut = data.len() / 2;
        let mut hello = TlsHello::new();
        assert_eq!(
            hello.read(&TlsSegment { sequence: 100, payload_length: cut }, &data[..cut]),
            TlsHelloStep::NeedsMore
        );
        // Retransmitted bytes already seen are skipped.
        assert_eq!(
            hello.read(&TlsSegment { sequence: 100, payload_length: cut }, &data[..cut]),
            TlsHelloStep::NeedsMore
        );
        assert_eq!(
            hello.read(
                &TlsSegment { sequence: 100 + cut as u32, payload_length: data.len() - cut },
                &data[cut..]
            ),
            TlsHelloStep::Done(Some("cdn.example.com".to_string()))
        );
    }

    #[test]
    fn non_tls_and_encrypted_or_invalid_names_give_no_name() {
        let mut hello = TlsHello::new();
        assert_eq!(
            hello.read(&TlsSegment { sequence: 1, payload_length: 5 }, b"GET /"),
            TlsHelloStep::Done(None)
        );
        // A host name that's an IP address, or has invalid characters, isn't used.
        for bad in ["1.2.3.4", "bad host", "https://example.com"] {
            let data = client_hello(bad);
            let mut hello = TlsHello::new();
            assert_eq!(
                hello.read(&TlsSegment { sequence: 1, payload_length: data.len() }, &data),
                TlsHelloStep::Done(None),
                "bad host {bad}"
            );
        }
        // A hello with no server_name extension is done without a name.
        let mut hello = TlsHello::new();
        let mut data = client_hello("example.com");
        let ext_len_at = 5 + 4 + 34 + 1 + 4 + 2;
        assert_eq!(
            &data[ext_len_at..ext_len_at + 2],
            &((data.len() - ext_len_at - 2) as u16).to_be_bytes()
        );
        // Extension type 0 (server_name) sits at ext_len_at + 2; change it to 1.
        data[ext_len_at + 3] = 1;
        assert_eq!(
            hello.read(&TlsSegment { sequence: 1, payload_length: data.len() }, &data),
            TlsHelloStep::Done(None)
        );
    }
}
