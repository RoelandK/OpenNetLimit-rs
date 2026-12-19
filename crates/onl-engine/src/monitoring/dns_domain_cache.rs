//! Maps IP addresses to domain names learned from DNS answers this PC asked for.

use super::dns_response_parser::{answering, parse_response, try_read_question, DnsRecord};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

pub const MAX_ENTRIES: usize = 50_000;
/// The most names kept for one address: the name its address record has, then aliases.
pub const MAX_NAMES_PER_ADDRESS: usize = 8;
const DEFAULT_TTL_MINUTES: i64 = 30;
/// The most lookups waiting for an answer at once.
pub const MAX_PENDING_QUERIES: usize = 1024;
/// How long a lookup waits for its answer.
pub const QUERY_WAIT_MS: i64 = 15_000;

#[derive(Debug, Clone)]
struct DomainEntry {
    domain: String,
    names: Vec<String>,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct QueryKey {
    local: IpAddr,
    local_port: u16,
    server: IpAddr,
    id: u16,
}

#[derive(Debug, Clone)]
struct PendingQuery {
    name: String,
    expires_at_ms: i64,
    seq: u64,
}

/// Learns the domain names of remote addresses from DNS queries and answers seen on the wire.
pub struct DnsDomainCache {
    ip_to_domain: Mutex<HashMap<IpAddr, DomainEntry>>,
    queries: Mutex<HashMap<QueryKey, PendingQuery>>,
    now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    pruning: AtomicBool,
    next_seq: AtomicU64,
}

impl Default for DnsDomainCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsDomainCache {
    pub fn new() -> Self {
        Self::with_now_ms(Box::new(|| crate::clock::monotonic_ms()))
    }

    /// `now_ms` is milliseconds on a monotonic clock; tests pass their own.
    pub fn with_now_ms(now_ms: Box<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            ip_to_domain: Mutex::new(HashMap::new()),
            queries: Mutex::new(HashMap::new()),
            now_ms,
            pruning: AtomicBool::new(false),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Lookups sent but not yet answered.
    pub fn pending_queries(&self) -> usize {
        self.queries.lock().len()
    }

    /// Remembers a lookup this PC sent from `local:local_port` to `server`, so its answer can be
    /// told from one nobody asked for.
    pub fn record_query(&self, local: IpAddr, local_port: u16, server: IpAddr, query: &[u8]) {
        let Some((id, is_response, name)) = try_read_question(query) else {
            return;
        };
        if is_response {
            return;
        }
        {
            let queries = self.queries.lock();
            if queries.len() >= MAX_PENDING_QUERIES {
                drop(queries);
                self.trim_queries();
            }
        }
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let expires_at_ms = (self.now_ms)() + QUERY_WAIT_MS;
        self.queries.lock().insert(
            QueryKey {
                local,
                local_port,
                server,
                id,
            },
            PendingQuery {
                name,
                expires_at_ms,
                seq,
            },
        );
    }

    /// Caches what an answer says when it answers a lookup `record_query` saw: from the server
    /// it went to, back to the port it came from, with its id and its name, and only the records
    /// that name leads to. Each lookup takes one answer. Returns true when it did and yielded at
    /// least one record.
    pub fn record_answer(&self, local: IpAddr, local_port: u16, server: IpAddr, response: &[u8]) -> bool {
        let Some((id, is_response, name)) = try_read_question(response) else {
            return false;
        };
        if !is_response {
            return false;
        }
        let key = QueryKey {
            local,
            local_port,
            server,
            id,
        };
        {
            let mut queries = self.queries.lock();
            let Some(pending) = queries.get(&key) else {
                return false;
            };
            if (self.now_ms)() >= pending.expires_at_ms || !pending.name.eq_ignore_ascii_case(&name) {
                return false;
            }
            queries.remove(&key);
        }
        let records = answering(&parse_response(response), &name);
        self.record_response(&records);
        !records.is_empty()
    }

    fn trim_queries(&self) {
        if self.pruning.swap(true, Ordering::SeqCst) {
            return;
        }
        struct Reset<'a>(&'a AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _reset = Reset(&self.pruning);
        let now = (self.now_ms)();
        let mut queries = self.queries.lock();
        queries.retain(|_, pending| now < pending.expires_at_ms);
        let target = MAX_PENDING_QUERIES * 9 / 10;
        if queries.len() <= target {
            return;
        }
        let mut to_remove = queries.len() - target;
        let mut by_seq: Vec<(u64, QueryKey)> = queries.iter().map(|(k, p)| (p.seq, *k)).collect();
        by_seq.sort_by_key(|(seq, _)| *seq);
        for (_, key) in by_seq {
            if to_remove == 0 {
                break;
            }
            if queries.remove(&key).is_some() {
                to_remove -= 1;
            }
        }
    }

    pub fn record_mapping(&self, ip: IpAddr, domain: &str, ttl: Option<Duration>) {
        let expiry = Utc::now() + ttl_to_chrono(ttl.unwrap_or_else(|| Duration::from_secs(DEFAULT_TTL_MINUTES as u64 * 60)));
        let mut map = self.ip_to_domain.lock();
        map.insert(
            ip,
            DomainEntry {
                domain: domain.to_string(),
                names: vec![domain.to_string()],
                expires_at: expiry,
            },
        );
        let over = map.len() > MAX_ENTRIES;
        drop(map);
        if over {
            self.trim_to_capacity();
        }
    }

    /// Records one parsed response: each address gets the name its address record has, which
    /// `lookup_domain` returns, and up to `MAX_NAMES_PER_ADDRESS` names in all with the aliases
    /// (CNAMEs) that led to it, which `lookup_domains` returns.
    pub fn record_response(&self, records: &[DnsRecord]) {
        if records.is_empty() {
            return;
        }
        struct Entry {
            primary: Option<String>,
            ttl: Duration,
            aliases: Vec<String>,
        }
        let mut by_address: HashMap<IpAddr, Entry> = HashMap::new();
        for record in records {
            let entry = by_address.entry(record.address).or_insert_with(|| Entry {
                primary: None,
                ttl: record.ttl,
                aliases: Vec::new(),
            });
            if record.is_alias {
                if entry.aliases.len() < MAX_NAMES_PER_ADDRESS
                    && !entry.aliases.iter().any(|a| a.eq_ignore_ascii_case(&record.domain))
                {
                    entry.aliases.push(record.domain.clone());
                }
            } else {
                // The last address record for it wins.
                entry.primary = Some(record.domain.clone());
                entry.ttl = record.ttl;
            }
        }

        let now = Utc::now();
        let mut map = self.ip_to_domain.lock();
        for (ip, entry) in by_address {
            let Some(domain) = entry.primary.or_else(|| entry.aliases.last().cloned()) else {
                continue;
            };
            let mut names = vec![domain.clone()];
            for alias in &entry.aliases {
                if names.len() >= MAX_NAMES_PER_ADDRESS {
                    break;
                }
                if !alias.eq_ignore_ascii_case(&domain) {
                    names.push(alias.clone());
                }
            }
            map.insert(
                ip,
                DomainEntry {
                    domain,
                    names,
                    expires_at: now + ttl_to_chrono(entry.ttl),
                },
            );
        }
        let over = map.len() > MAX_ENTRIES;
        drop(map);
        if over {
            self.trim_to_capacity();
        }
    }

    /// The name the address record for `ip` has, or None when none is known.
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        let map = self.ip_to_domain.lock();
        match map.get(&ip) {
            Some(entry) if Utc::now() < entry.expires_at => Some(entry.domain.clone()),
            _ => None,
        }
    }

    /// Every name `ip` was looked up by, `lookup_domain`'s first and then the aliases that led
    /// to it, at most `MAX_NAMES_PER_ADDRESS`. None when none is known.
    pub fn lookup_domains(&self, ip: IpAddr) -> Option<Vec<String>> {
        let map = self.ip_to_domain.lock();
        match map.get(&ip) {
            Some(entry) if Utc::now() < entry.expires_at => Some(entry.names.clone()),
            _ => None,
        }
    }

    pub fn prune_expired(&self) {
        let now = Utc::now();
        self.ip_to_domain.lock().retain(|_, entry| now < entry.expires_at);
    }

    fn trim_to_capacity(&self) {
        if self.pruning.swap(true, Ordering::SeqCst) {
            return;
        }
        struct Reset<'a>(&'a AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _reset = Reset(&self.pruning);
        let now = Utc::now();
        let mut map = self.ip_to_domain.lock();
        map.retain(|_, entry| now < entry.expires_at);
        let target = MAX_ENTRIES * 9 / 10;
        if map.len() <= target {
            return;
        }
        let mut oldest: Vec<(DateTime<Utc>, IpAddr)> = map.iter().map(|(ip, e)| (e.expires_at, *ip)).collect();
        oldest.sort_by_key(|(expires, _)| *expires);
        let to_remove = map.len() - target;
        for (_, ip) in oldest.into_iter().take(to_remove) {
            map.remove(&ip);
        }
    }

    pub fn count(&self) -> usize {
        self.ip_to_domain.lock().len()
    }
}

fn ttl_to_chrono(ttl: Duration) -> ChronoDuration {
    ChronoDuration::from_std(ttl).unwrap_or_else(|_| ChronoDuration::seconds(i64::MAX / 1000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn write_name(out: &mut Vec<u8>, name: &str) {
        for part in name.split('.') {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
        out.push(0);
    }

    fn query(id: u16, name: &str) -> Vec<u8> {
        message(id, false, name, &[])
    }

    fn answer(id: u16, name: &str, ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(v4) => message(id, true, name, &[(name, 1, &v4.octets())]),
            IpAddr::V6(v6) => message(id, true, name, &[(name, 28, &v6.octets())]),
        }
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

    fn pc() -> IpAddr {
        "192.168.1.27".parse().unwrap()
    }
    fn resolver() -> IpAddr {
        "1.1.1.1".parse().unwrap()
    }

    #[test]
    fn record_and_lookup_multiple_ips() {
        let cache = DnsDomainCache::new();
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "1.1.1.2".parse().unwrap();
        cache.record_mapping(ip1, "cdn.example.com", None);
        cache.record_mapping(ip2, "cdn.example.com", None);
        assert_eq!(cache.lookup_domain(ip1).as_deref(), Some("cdn.example.com"));
        assert_eq!(cache.lookup_domain(ip2).as_deref(), Some("cdn.example.com"));
        assert_eq!(cache.count(), 2);
        assert!(cache.lookup_domain("8.8.8.8".parse().unwrap()).is_none());
    }

    #[test]
    fn answer_only_counts_from_matching_server_port_id_and_name() {
        let cache = DnsDomainCache::new();
        cache.record_query(pc(), 51000, resolver(), &query(0x0101, "example.com"));
        assert!(!cache.record_answer(pc(), 51001, resolver(), &answer(0x0101, "example.com", "10.0.0.1".parse().unwrap())));
        assert!(!cache.record_answer(
            pc(),
            51000,
            "8.8.8.8".parse().unwrap(),
            &answer(0x0101, "example.com", "10.0.0.2".parse().unwrap())
        ));
        assert!(!cache.record_answer(pc(), 51000, resolver(), &answer(0x0102, "example.com", "10.0.0.3".parse().unwrap())));
        assert!(!cache.record_answer(pc(), 51000, resolver(), &answer(0x0101, "bank.example", "10.0.0.4".parse().unwrap())));
        assert_eq!(cache.count(), 0);
        let real: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(cache.record_answer(pc(), 51000, resolver(), &answer(0x0101, "Example.COM", real)));
        assert_eq!(cache.lookup_domain(real).as_deref(), Some("Example.COM"));
    }

    #[test]
    fn answer_is_taken_once_per_lookup() {
        let cache = DnsDomainCache::new();
        cache.record_query(pc(), 51000, resolver(), &query(0x0101, "example.com"));
        let real: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(cache.record_answer(pc(), 51000, resolver(), &answer(0x0101, "example.com", real)));
        let other: IpAddr = "10.6.6.6".parse().unwrap();
        assert!(!cache.record_answer(pc(), 51000, resolver(), &answer(0x0101, "example.com", other)));
        assert!(cache.lookup_domain(other).is_none());
        assert_eq!(cache.pending_queries(), 0);
    }

    #[test]
    fn lookup_unanswered_for_fifteen_seconds_is_forgotten() {
        let now = Arc::new(Mutex::new(1_000i64));
        let clock = now.clone();
        let cache = DnsDomainCache::with_now_ms(Box::new(move || *clock.lock()));
        cache.record_query(pc(), 51000, resolver(), &query(0x0101, "late.example"));
        cache.record_query(pc(), 51002, resolver(), &query(0x0202, "slow.example"));
        *now.lock() += QUERY_WAIT_MS - 1;
        assert!(cache.record_answer(pc(), 51002, resolver(), &answer(0x0202, "slow.example", "10.0.0.2".parse().unwrap())));
        *now.lock() += 1;
        assert!(!cache.record_answer(pc(), 51000, resolver(), &answer(0x0101, "late.example", "10.0.0.1".parse().unwrap())));
    }

    #[test]
    fn lookups_waiting_for_answer_stay_bounded() {
        let cache = DnsDomainCache::new();
        let total = MAX_PENDING_QUERIES * 4;
        for i in 0..total {
            cache.record_query(pc(), 1024 + i as u16, resolver(), &query(i as u16, &format!("n{i}.example")));
        }
        assert!(cache.pending_queries() >= 1 && cache.pending_queries() <= MAX_PENDING_QUERIES);
        let last = total - 1;
        assert!(cache.record_answer(
            pc(),
            1024 + last as u16,
            resolver(),
            &answer(last as u16, &format!("n{last}.example"), "10.0.0.1".parse().unwrap())
        ));
    }

    #[test]
    fn answers_and_questionless_messages_are_no_lookups() {
        let cache = DnsDomainCache::new();
        cache.record_query(pc(), 51000, resolver(), &answer(0x0101, "example.com", "10.0.0.1".parse().unwrap()));
        cache.record_query(pc(), 51001, resolver(), &[0u8; 12]);
        assert_eq!(cache.pending_queries(), 0);
    }
}
