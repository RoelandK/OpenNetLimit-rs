//! Parses DNS responses into address records (A/AAAA) with their CNAME aliases.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The most records one response gives. Each address record also brought in every alias that
/// led to it, so one 64 KB response of many CNAMEs pointing at many addresses came to millions
/// of records, each one a write to the domain cache on the packet loop.
pub const MAX_RECORDS: usize = 64;

/// The most aliases kept for one address, besides the name its address record has.
pub const MAX_ALIASES_PER_ADDRESS: usize = super::dns_domain_cache::MAX_NAMES_PER_ADDRESS - 1;

/// The longest name DNS allows, in dotted form.
const MAX_NAME_LENGTH: usize = 255;

/// Namespace mirroring the C# static `DnsResponseParser` class.
pub struct DnsResponseParser;

impl DnsResponseParser {
    pub fn parse_response(payload: &[u8]) -> Vec<DnsRecord> {
        parse_response(payload)
    }

    pub fn try_read_question(message: &[u8]) -> Option<(u16, bool, String)> {
        try_read_question(message)
    }

    pub fn answering(records: &[DnsRecord], question: &str) -> Vec<DnsRecord> {
        answering(records, question)
    }
}

/// One address record learned from a DNS response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub domain: String,
    pub address: IpAddr,
    pub ttl: Duration,
    /// The name is a CNAME that led to the address, not the name the address record has.
    pub is_alias: bool,
}

/// The address records in `payload`, each one's aliases (CNAMEs that led to it, marked
/// `is_alias`) just before it. The record that owns the address comes last, so a cache written
/// in order keeps that name for it.
pub fn parse_response(payload: &[u8]) -> Vec<DnsRecord> {
    let mut records = Vec::new();
    if payload.len() < 12 {
        return records;
    }

    let flags = be16(payload, 2);
    if flags & 0x8000 == 0 {
        return records;
    }
    let qd_count = be16(payload, 4) as usize;
    let an_count = be16(payload, 6) as usize;
    if an_count == 0 {
        return records;
    }

    let mut offset = 12usize;
    // Skip question section
    for _ in 0..qd_count {
        if offset >= payload.len() {
            break;
        }
        match skip_name(payload, offset) {
            Some(next) => offset = next,
            None => return records,
        }
        if offset + 4 > payload.len() {
            return records;
        }
        offset += 4; // QTYPE + QCLASS
    }

    // Track CNAME aliases so A/AAAA records are mapped to both the canonical name and the
    // originally queried alias(es) (e.g. www.youtube.com -> CDN).
    let mut cname_aliases: Option<HashMap<String, Vec<String>>> = None;
    let mut address_records: Vec<DnsRecord> = Vec::new();

    for _ in 0..an_count {
        if offset >= payload.len() {
            break;
        }
        let Some((name, new_offset)) = read_name(payload, offset) else {
            break;
        };
        offset = new_offset;
        if offset + 10 > payload.len() {
            break;
        }
        let rtype = be16(payload, offset);
        offset += 2;
        offset += 2; // CLASS
        let ttl = be32(payload, offset);
        offset += 4;
        let rd_length = be16(payload, offset) as usize;
        offset += 2;
        if offset + rd_length > payload.len() {
            break;
        }

        if rtype == 1 && rd_length == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                payload[offset],
                payload[offset + 1],
                payload[offset + 2],
                payload[offset + 3],
            ));
            address_records.push(DnsRecord {
                domain: name,
                address: ip,
                ttl: Duration::from_secs(ttl.max(60) as u64),
                is_alias: false,
            });
        } else if rtype == 28 && rd_length == 16 {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&payload[offset..offset + 16]);
            address_records.push(DnsRecord {
                domain: name,
                address: IpAddr::V6(Ipv6Addr::from(bytes)),
                ttl: Duration::from_secs(ttl.max(60) as u64),
                is_alias: false,
            });
        } else if rtype == 5 && rd_length > 0 {
            if let Some((target, _)) = read_name(payload, offset) {
                if !target.is_empty() && !name.is_empty() {
                    let aliases = cname_aliases.get_or_insert_with(HashMap::new);
                    aliases.entry(target.to_lowercase()).or_default().push(name);
                }
            }
        }
        offset += rd_length;
    }

    for record in address_records {
        // Room for this record and its aliases, or nothing more fits.
        let room = MAX_RECORDS as isize - records.len() as isize - 1;
        if room < 0 {
            break;
        }
        if let Some(aliases) = &cname_aliases {
            if room > 0 {
                // Walk back through the CNAMEs that led here (bounded, so a loop ends) and put
                // each alias before the address record, nearest first.
                let limit = (room as usize).min(MAX_ALIASES_PER_ADDRESS);
                let mut added = 0usize;
                let mut visited: HashSet<String> = HashSet::new();
                visited.insert(record.domain.to_lowercase());
                let mut queue: VecDeque<String> = VecDeque::new();
                queue.push_back(record.domain.clone());
                let mut steps = 0usize;
                while let Some(current) = queue.pop_front() {
                    if steps >= 16 || added >= limit {
                        break;
                    }
                    steps += 1;
                    let Some(found) = aliases.get(&current.to_lowercase()) else {
                        continue;
                    };
                    for alias in found {
                        if added >= limit {
                            break;
                        }
                        if visited.insert(alias.to_lowercase()) {
                            records.push(DnsRecord {
                                domain: alias.clone(),
                                address: record.address,
                                ttl: record.ttl,
                                is_alias: true,
                            });
                            queue.push_back(alias.clone());
                            added += 1;
                        }
                    }
                }
            }
        }
        records.push(record);
    }

    records
}

/// The id of a DNS message, query or answer, whether it's an answer, and the name it asks
/// about. None when it doesn't ask about exactly one name, which every lookup Windows sends does.
pub fn try_read_question(message: &[u8]) -> Option<(u16, bool, String)> {
    if message.len() < 12 {
        return None;
    }
    let id = be16(message, 0);
    let is_response = message[2] & 0x80 != 0;
    if be16(message, 4) != 1 {
        return None;
    }
    let (name, _) = read_name(message, 12)?;
    if name.is_empty() || name.len() > MAX_NAME_LENGTH {
        return None;
    }
    Some((id, is_response, name))
}

/// The records of `parse_response` that answer `question`: an address record for that name, or
/// one its aliases lead to from it. Any other record in the answer is about a name nobody asked
/// for, and is left out with its aliases.
pub fn answering(records: &[DnsRecord], question: &str) -> Vec<DnsRecord> {
    let mut kept = Vec::with_capacity(records.len());
    let mut start = 0usize;
    for i in 0..records.len() {
        if records[i].is_alias {
            continue;
        }
        let mut asked = false;
        for candidate in &records[start..=i] {
            if candidate.domain.eq_ignore_ascii_case(question) {
                asked = true;
                break;
            }
        }
        if asked {
            kept.extend_from_slice(&records[start..=i]);
        }
        start = i + 1;
    }
    kept
}

fn skip_name(data: &[u8], mut offset: usize) -> Option<usize> {
    while offset < data.len() {
        let len = data[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xC0 == 0xC0 {
            return (offset + 2 <= data.len()).then_some(offset + 2);
        }
        offset += len as usize + 1;
    }
    None
}

fn read_name(data: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let max_jumps = 20usize;
    let mut jumps = 0usize;
    let mut saved_offset: Option<usize> = None;
    let mut first = true;

    while offset < data.len() && jumps < max_jumps {
        let len = data[offset];
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= data.len() {
                return None;
            }
            if saved_offset.is_none() {
                saved_offset = Some(offset + 2);
            }
            let target = (((len & 0x3F) as usize) << 8) | data[offset + 1] as usize;
            if target >= data.len() {
                return None;
            }
            offset = target;
            jumps += 1;
            continue;
        }
        offset += 1;
        let label_len = len as usize;
        if offset + label_len > data.len() {
            return None;
        }
        if !first {
            out.push('.');
        }
        first = false;
        for byte in &data[offset..offset + label_len] {
            out.push(*byte as char);
        }
        offset += label_len;
    }

    Some((out, saved_offset.unwrap_or(offset)))
}

fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn be32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_name(out: &mut Vec<u8>, name: &str) {
        for part in name.split('.') {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
        out.push(0);
    }

    fn message(id: u16, response: bool, question: &str, answers: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&(if response { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        write_name(&mut out, question);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        for (name, rtype, data) in answers {
            write_name(&mut out, name);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn response(domain: &str, ip: [u8; 4]) -> Vec<u8> {
        message(0x1234, true, domain, &[(domain, 1, &ip)])
    }

    #[test]
    fn parses_simple_a_record() {
        let records = parse_response(&response("test.com", [1, 2, 3, 4]));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].domain, "test.com");
        assert_eq!(records[0].address, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert!(!records[0].is_alias);
    }

    #[test]
    fn parses_aaaa_record() {
        let ip = "2001:db8::1".parse::<IpAddr>().unwrap();
        let IpAddr::V6(v6) = ip else { unreachable!() };
        let data = message(0x1234, true, "test.com", &[("test.com", 28, &v6.octets())]);
        let records = parse_response(&data);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].domain, "test.com");
        assert_eq!(records[0].address, ip);
    }

    #[test]
    fn ignores_queries_empty_and_truncated_payloads() {
        assert!(parse_response(&[]).is_empty());
        assert!(parse_response(&[0u8; 12]).is_empty());
        let mut truncated = vec![0u8; 12];
        truncated[2] = 0x81;
        truncated[3] = 0x80;
        truncated[7] = 1;
        assert!(parse_response(&truncated).is_empty());
        let mut oversized = vec![0u8; 70_000];
        oversized[2] = 0x81;
        oversized[3] = 0x80;
        assert!(parse_response(&oversized).is_empty());
    }

    #[test]
    fn invalid_pointer_does_not_panic() {
        let mut data = vec![0u8; 20];
        data[2] = 0x81;
        data[3] = 0x80;
        data[5] = 1;
        data[7] = 1;
        data[12] = 0xC0;
        data[13] = 0xFF;
        let _ = parse_response(&data);
    }

    #[test]
    fn resolves_cname_aliases_for_a_records() {
        let mut target = Vec::new();
        write_name(&mut target, "youtube-ui.l.google.com");
        let ip = [142u8, 250, 72, 206];
        let data = message(
            0x1234,
            true,
            "www.youtube.com",
            &[
                ("www.youtube.com", 5, &target),
                ("youtube-ui.l.google.com", 1, &ip),
            ],
        );
        let records = parse_response(&data);
        let parsed_ip: IpAddr = "142.250.72.206".parse().unwrap();
        assert!(records
            .iter()
            .any(|r| r.domain == "www.youtube.com" && r.address == parsed_ip && r.is_alias));
        assert!(records
            .iter()
            .any(|r| r.domain == "youtube-ui.l.google.com" && r.address == parsed_ip && !r.is_alias));
        assert_eq!(records.last().unwrap().domain, "youtube-ui.l.google.com");

        let cache = super::super::DnsDomainCache::new();
        cache.record_response(&records);
        assert_eq!(cache.lookup_domain(parsed_ip).as_deref(), Some("youtube-ui.l.google.com"));
        assert_eq!(
            cache.lookup_domains(parsed_ip).unwrap(),
            vec!["youtube-ui.l.google.com".to_string(), "www.youtube.com".to_string()]
        );
    }

    #[test]
    fn many_aliases_and_addresses_stay_within_caps() {
        let mut data = Vec::new();
        data.extend_from_slice(&0x1234u16.to_be_bytes());
        data.extend_from_slice(&0x8180u16.to_be_bytes());
        data.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT
        data.extend_from_slice(&300u16.to_be_bytes()); // ANCOUNT
        data.extend_from_slice(&0u16.to_be_bytes());
        data.extend_from_slice(&0u16.to_be_bytes());
        let mut target = Vec::new();
        write_name(&mut target, "cdn.example.net");
        for i in 0..200 {
            write_name(&mut data, &format!("a{i}.example.com"));
            data.extend_from_slice(&5u16.to_be_bytes());
            data.extend_from_slice(&1u16.to_be_bytes());
            data.extend_from_slice(&300u32.to_be_bytes());
            data.extend_from_slice(&(target.len() as u16).to_be_bytes());
            data.extend_from_slice(&target);
        }
        for i in 0..100u16 {
            write_name(&mut data, "cdn.example.net");
            data.extend_from_slice(&1u16.to_be_bytes());
            data.extend_from_slice(&1u16.to_be_bytes());
            data.extend_from_slice(&300u32.to_be_bytes());
            data.extend_from_slice(&4u16.to_be_bytes());
            data.extend_from_slice(&[10, 0, (i >> 8) as u8, i as u8]);
        }
        let records = parse_response(&data);
        assert!(records.len() <= MAX_RECORDS);
        let mut by_addr: HashMap<IpAddr, Vec<&DnsRecord>> = HashMap::new();
        for r in &records {
            by_addr.entry(r.address).or_default().push(r);
        }
        for group in by_addr.values() {
            assert!(group.iter().filter(|r| r.is_alias).count() <= MAX_ALIASES_PER_ADDRESS);
            assert_eq!(group.last().unwrap().domain, "cdn.example.net");
            assert!(!group.last().unwrap().is_alias);
        }
        let cache = super::super::DnsDomainCache::new();
        cache.record_response(&records);
        let first: IpAddr = "10.0.0.0".parse().unwrap();
        assert_eq!(cache.lookup_domain(first).as_deref(), Some("cdn.example.net"));
        assert!(cache.lookup_domains(first).unwrap().len() <= super::super::dns_domain_cache::MAX_NAMES_PER_ADDRESS);
    }

    #[test]
    fn question_reading_and_answering_filter_unrelated_records() {
        let mut edge = Vec::new();
        write_name(&mut edge, "edge.example.net");
        let data = message(
            0x0101,
            true,
            "www.example.com",
            &[
                ("www.example.com", 5, &edge),
                ("edge.example.net", 1, &[93, 184, 216, 34]),
                ("bank.example", 1, &[10, 6, 6, 6]),
                ("bank.example", 1, &[93, 184, 216, 35]),
            ],
        );
        let (id, is_response, name) = try_read_question(&data).unwrap();
        assert_eq!(id, 0x0101);
        assert!(is_response);
        assert_eq!(name, "www.example.com");
        let records = answering(&parse_response(&data), &name);
        assert!(records.iter().all(|r| r.domain != "bank.example"));
        assert!(records.iter().any(|r| r.domain == "www.example.com" && r.is_alias));
        assert!(records.iter().any(|r| r.domain == "edge.example.net" && !r.is_alias));

        // A query is not a response, and a message with no single question is rejected.
        let query = message(7, false, "example.com", &[]);
        let (_, resp, _) = try_read_question(&query).unwrap();
        assert!(!resp);
        assert!(try_read_question(&[0u8; 12]).is_none());
    }
}
