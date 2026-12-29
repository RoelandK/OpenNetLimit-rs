//! SQLite traffic history, mirroring `Storage/TrafficStatsDb.cs`.
//!
//! The schema, table names, column names and the case-insensitive `APP_NAME` collation match
//! the original service, so an existing `traffic.db` stays readable by both.

use chrono::{DateTime, Duration, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use onl_core::models::{
    ConnectionEventRecord, ConnectionFlowRecord, ConnectionHistoryEvent, ConnectionHistoryQuery,
    HostAppUsage, HostUsageEntry, LatencyBucket, PcLimitSuggestion, SpeedTestResult, TrafficScope,
    TrafficUsageDelta, UrlLogEntry, UrlLogQuery,
};
use parking_lot::Mutex;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

/// Connection decision events are kept for a week; flow rows follow the hourly history retention.
pub const CONNECTION_EVENT_RETENTION_DAYS: i32 = 7;
/// Completed speed test results are kept for 90 days.
pub const SPEED_TEST_RETENTION_DAYS: i32 = 90;

fn rfc3339_utc(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_rfc3339_utc(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now))
}

/// The split of a total into internet and local traffic. All four are None when none of it is
/// split, because an older version counted it. When some of it is, they cover that part, and the
/// rest of the total is in none.
/// One hourly or daily row returned by [`TrafficStatsDb::get_hourly_stats`] and
/// [`TrafficStatsDb::get_daily_stats`]. JSON names match the C# `TrafficStatEntry`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStatEntry {
    pub process_name: String,
    pub period: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    #[serde(default)]
    pub internet_bytes_received: Option<i64>,
    #[serde(default)]
    pub internet_bytes_sent: Option<i64>,
    #[serde(default)]
    pub local_bytes_received: Option<i64>,
    #[serde(default)]
    pub local_bytes_sent: Option<i64>,
}

impl Default for TrafficStatEntry {
    fn default() -> Self {
        Self {
            process_name: String::new(),
            period: String::new(),
            bytes_received: 0,
            bytes_sent: 0,
            internet_bytes_received: None,
            internet_bytes_sent: None,
            local_bytes_received: None,
            local_bytes_sent: None,
        }
    }
}

/// One row of [`TrafficStatsDb::get_top_processes`]. JSON names match `ProcessTotalEntry`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTotalEntry {
    pub process_name: String,
    pub total_bytes_received: i64,
    pub total_bytes_sent: i64,
    #[serde(default)]
    pub internet_bytes_received: Option<i64>,
    #[serde(default)]
    pub internet_bytes_sent: Option<i64>,
    #[serde(default)]
    pub local_bytes_received: Option<i64>,
    #[serde(default)]
    pub local_bytes_sent: Option<i64>,
}

impl Default for ProcessTotalEntry {
    fn default() -> Self {
        Self {
            process_name: String::new(),
            total_bytes_received: 0,
            total_bytes_sent: 0,
            internet_bytes_received: None,
            internet_bytes_sent: None,
            local_bytes_received: None,
            local_bytes_sent: None,
        }
    }
}

#[derive(Debug)]
pub enum TrafficStatsError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
}

impl fmt::Display for TrafficStatsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrafficStatsError::Io(e) => write!(f, "{e}"),
            TrafficStatsError::Sqlite(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TrafficStatsError {}

impl From<std::io::Error> for TrafficStatsError {
    fn from(e: std::io::Error) -> Self {
        TrafficStatsError::Io(e)
    }
}

impl From<rusqlite::Error> for TrafficStatsError {
    fn from(e: rusqlite::Error) -> Self {
        TrafficStatsError::Sqlite(e)
    }
}

pub type TrafficStatsResult<T> = Result<T, TrafficStatsError>;

type ClockFn = Box<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// What a period moved, and how much of it was internet and local traffic. SUM leaves out the
/// rows that aren't split, and is NULL when none of them is.
const SUM_COLUMNS: &str = "SUM(bytes_received), SUM(bytes_sent), SUM(bytes_received - local_received), SUM(bytes_sent - local_sent), SUM(local_received), SUM(local_sent)";

/// [`SUM_COLUMNS`] for all apps together, where what went through a VPN counts once. The repeated
/// part counts for the PC in another app's row, a VPN's own, so the total of all apps leaves it out.
const PC_SUM_COLUMNS: &str = "SUM(bytes_received - repeated_received), SUM(bytes_sent - repeated_sent), SUM(bytes_received - repeated_received - local_received), SUM(bytes_sent - repeated_sent - local_sent), SUM(local_received), SUM(local_sent)";

fn nullable_i64(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Option<i64>> {
    row.get(column)
}

/// Thread-safe handle to `traffic.db`. Equivalent to the C# `TrafficStatsDb` class.
pub struct TrafficStatsDb {
    connection: Mutex<Option<Connection>>,
    clock: ClockFn,
}

impl TrafficStatsDb {
    /// Opens (creating if needed) the database at `db_path` and makes sure the schema exists.
    pub fn new(db_path: impl AsRef<Path>) -> TrafficStatsResult<Self> {
        Self::with_clock(db_path, Box::new(Utc::now))
    }

    /// Same as [`new`](Self::new) with an injectable clock (tests).
    pub fn with_clock(db_path: impl AsRef<Path>, clock: ClockFn) -> TrafficStatsResult<Self> {
        let db_path = db_path.as_ref();
        if let Some(dir) = db_path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
        let connection = Connection::open(db_path)?;
        // Windows names apps case-insensitively, so "Steam" and "steam" are one app. Like the
        // original, the collation lives on the connection only and the file stays plain SQLite.
        connection.create_collation("APP_NAME", |a: &str, b: &str| -> Ordering {
            a.to_lowercase().cmp(&b.to_lowercase())
        })?;
        Self::initialize_schema(&connection)?;
        Ok(Self {
            connection: Mutex::new(Some(connection)),
            clock,
        })
    }

    fn initialize_schema(connection: &Connection) -> rusqlite::Result<()> {
        connection.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS traffic_hourly (
                process_name TEXT NOT NULL,
                hour_utc TEXT NOT NULL,
                bytes_received INTEGER NOT NULL DEFAULT 0,
                bytes_sent INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (process_name, hour_utc)
            );
            CREATE TABLE IF NOT EXISTS traffic_daily (
                process_name TEXT NOT NULL,
                date_utc TEXT NOT NULL,
                bytes_received INTEGER NOT NULL DEFAULT 0,
                bytes_sent INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (process_name, date_utc)
            );
            CREATE TABLE IF NOT EXISTS line_speed_daily (
                date_utc TEXT NOT NULL PRIMARY KEY,
                highest_received INTEGER NOT NULL DEFAULT 0,
                highest_sent INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS connection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                process_id INTEGER NOT NULL DEFAULT 0,
                process_name TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL DEFAULT '',
                local_endpoint TEXT NOT NULL DEFAULT '',
                remote_endpoint TEXT NOT NULL DEFAULT '',
                remote_host TEXT,
                rule_name TEXT
            );
            CREATE TABLE IF NOT EXISTS connection_flows (
                protocol TEXT NOT NULL,
                local_address TEXT NOT NULL,
                local_port INTEGER NOT NULL,
                remote_address TEXT NOT NULL,
                remote_port INTEGER NOT NULL,
                established_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                process_id INTEGER NOT NULL DEFAULT 0,
                process_name TEXT NOT NULL DEFAULT '',
                process_path TEXT,
                host TEXT,
                bytes_received INTEGER NOT NULL DEFAULT 0,
                bytes_sent INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (protocol, local_address, local_port, remote_address, remote_port, established_at)
            );
            CREATE TABLE IF NOT EXISTS latency_minutes (
                minute_utc TEXT NOT NULL PRIMARY KEY,
                samples INTEGER NOT NULL DEFAULT 0,
                lost INTEGER NOT NULL DEFAULT 0,
                min_ms INTEGER,
                max_ms INTEGER,
                sum_ms INTEGER NOT NULL DEFAULT 0,
                jitter_sum REAL NOT NULL DEFAULT 0,
                jitter_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS speed_tests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                download_bps INTEGER NOT NULL DEFAULT 0,
                upload_bps INTEGER NOT NULL DEFAULT 0,
                ping_ms INTEGER,
                jitter_ms INTEGER,
                server TEXT NOT NULL DEFAULT '',
                error TEXT
            );
            CREATE TABLE IF NOT EXISTS url_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                direction TEXT NOT NULL DEFAULT '',
                process_id INTEGER NOT NULL DEFAULT 0,
                process_name TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL DEFAULT '',
                local_endpoint TEXT NOT NULL DEFAULT '',
                remote_endpoint TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL DEFAULT '',
                url TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_hourly_hour ON traffic_hourly(hour_utc);
            CREATE INDEX IF NOT EXISTS idx_daily_date ON traffic_daily(date_utc);
            CREATE INDEX IF NOT EXISTS idx_conn_events_ts ON connection_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_flows_last_seen ON connection_flows(last_seen_at);
            CREATE INDEX IF NOT EXISTS idx_flows_host ON connection_flows(host);
            CREATE INDEX IF NOT EXISTS idx_flows_process ON connection_flows(process_name);
            CREATE INDEX IF NOT EXISTS idx_speed_tests_finished ON speed_tests(finished_at);
            CREATE INDEX IF NOT EXISTS idx_url_events_ts ON url_events(timestamp);
            "#,
        )?;
        Self::add_missing_columns(connection)?;
        connection.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA busy_timeout=5000;
            "#,
        )
    }

    /// Adds the split columns to a database from before the split, leaving old rows unsplit:
    /// `local_received` and `local_sent` are NULL there (neither internet nor local), and the
    /// repeated columns default to 0. Adding more to an old row keeps its local part NULL, since
    /// the hour and the day of the update aren't split either.
    fn add_missing_columns(connection: &Connection) -> rusqlite::Result<()> {
        let transaction = connection.unchecked_transaction()?;
        for table in ["traffic_hourly", "traffic_daily"] {
            for (column, column_type) in [
                ("local_received", "INTEGER"),
                ("local_sent", "INTEGER"),
                ("repeated_received", "INTEGER NOT NULL DEFAULT 0"),
                ("repeated_sent", "INTEGER NOT NULL DEFAULT 0"),
            ] {
                let exists: i64 = transaction.query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = '{column}')"),
                    [],
                    |row| row.get(0),
                )?;
                if exists == 0 {
                    transaction.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {column_type};"))?;
                }
            }
        }
        transaction.commit()
    }

    fn with_connection<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> TrafficStatsResult<T> {
        let guard = self.connection.lock();
        let conn = guard
            .as_ref()
            .ok_or_else(|| TrafficStatsError::Sqlite(rusqlite::Error::InvalidQuery))?;
        Ok(f(conn)?)
    }

    fn read<T>(&self, closed: T, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> TrafficStatsResult<T> {
        let guard = self.connection.lock();
        match guard.as_ref() {
            Some(conn) => Ok(f(conn)?),
            None => Ok(closed),
        }
    }

    /// Records raw byte deltas for the current UTC hour and day. Zero-byte entries are skipped.
    pub fn record_usage(&self, usage: &TrafficUsageDelta) -> TrafficStatsResult<()> {
        let now = (self.clock)();
        // The interval counts in the UTC hour and day it moved in, however late it's written.
        // A stamp ahead of the service clock (the clock was set back) falls back to now.
        let at = if usage.timestamp > now { now } else { usage.timestamp };
        let hour_key = at.format("%Y-%m-%dT%H").to_string();
        let date_key = at.format("%Y-%m-%d").to_string();

        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(());
        };
        let transaction = conn.transaction()?;
        {
            let mut hourly = transaction.prepare(
                r#"
                INSERT INTO traffic_hourly (process_name, hour_utc, bytes_received, bytes_sent, local_received, local_sent,
                    repeated_received, repeated_sent)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(process_name, hour_utc) DO UPDATE SET
                    bytes_received = bytes_received + excluded.bytes_received,
                    bytes_sent = bytes_sent + excluded.bytes_sent,
                    local_received = local_received + excluded.local_received,
                    local_sent = local_sent + excluded.local_sent,
                    repeated_received = repeated_received + excluded.repeated_received,
                    repeated_sent = repeated_sent + excluded.repeated_sent
                "#,
            )?;
            let mut daily = transaction.prepare(
                r#"
                INSERT INTO traffic_daily (process_name, date_utc, bytes_received, bytes_sent, local_received, local_sent,
                    repeated_received, repeated_sent)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(process_name, date_utc) DO UPDATE SET
                    bytes_received = bytes_received + excluded.bytes_received,
                    bytes_sent = bytes_sent + excluded.bytes_sent,
                    local_received = local_received + excluded.local_received,
                    local_sent = local_sent + excluded.local_sent,
                    repeated_received = repeated_received + excluded.repeated_received,
                    repeated_sent = repeated_sent + excluded.repeated_sent
                "#,
            )?;
            if usage.line_download_bytes_per_second > 0
                || usage.line_upload_bytes_per_second > 0
            {
                transaction.execute(
                    r#"
                    INSERT INTO line_speed_daily (date_utc, highest_received, highest_sent)
                    VALUES (?1, ?2, ?3)
                    ON CONFLICT(date_utc) DO UPDATE SET
                        highest_received = MAX(highest_received, excluded.highest_received),
                        highest_sent = MAX(highest_sent, excluded.highest_sent)
                    "#,
                    params![
                        date_key,
                        usage.line_download_bytes_per_second,
                        usage.line_upload_bytes_per_second
                    ],
                )?;
            }
            for proc in &usage.processes {
                if proc.bytes_received == 0 && proc.bytes_sent == 0 {
                    continue;
                }
                hourly.execute(params![
                    proc.process_name,
                    hour_key,
                    proc.bytes_received,
                    proc.bytes_sent,
                    proc.local_bytes_received,
                    proc.local_bytes_sent,
                    proc.repeated_bytes_received,
                    proc.repeated_bytes_sent
                ])?;
                daily.execute(params![
                    proc.process_name,
                    date_key,
                    proc.bytes_received,
                    proc.bytes_sent,
                    proc.local_bytes_received,
                    proc.local_bytes_sent,
                    proc.repeated_bytes_received,
                    proc.repeated_bytes_sent
                ])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Writes a batch of connection-decision events and returns how many were inserted.
    pub fn record_connection_events(&self, events: &[ConnectionEventRecord]) -> TrafficStatsResult<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(0);
        };
        let transaction = conn.transaction()?;
        let mut written = 0usize;
        {
            let mut stmt = transaction.prepare(
                r#"
                INSERT INTO connection_events
                    (timestamp, process_id, process_name, action, protocol,
                     local_endpoint, remote_endpoint, remote_host, rule_name)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                "#,
            )?;
            for event in events {
                stmt.execute(params![
                    rfc3339_utc(event.timestamp),
                    event.process_id,
                    event.process_name,
                    event.action,
                    event.protocol,
                    event.local_endpoint,
                    event.remote_endpoint,
                    event.remote_domain,
                    event.rule_name
                ])?;
                written += 1;
            }
        }
        transaction.commit()?;
        Ok(written)
    }

    /// Inserts or updates the snapshot of each open flow, keyed by its 5-tuple and start time.
    pub fn upsert_connection_flows(&self, flows: &[ConnectionFlowRecord]) -> TrafficStatsResult<usize> {
        if flows.is_empty() {
            return Ok(0);
        }
        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(0);
        };
        let transaction = conn.transaction()?;
        let mut written = 0usize;
        {
            let mut stmt = transaction.prepare(
                r#"
                INSERT INTO connection_flows
                    (protocol, local_address, local_port, remote_address, remote_port,
                     established_at, last_seen_at, process_id, process_name, process_path,
                     host, bytes_received, bytes_sent)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                ON CONFLICT(protocol, local_address, local_port, remote_address, remote_port, established_at)
                DO UPDATE SET
                    last_seen_at = excluded.last_seen_at,
                    process_id = excluded.process_id,
                    process_name = excluded.process_name,
                    process_path = excluded.process_path,
                    host = COALESCE(excluded.host, connection_flows.host),
                    bytes_received = MAX(connection_flows.bytes_received, excluded.bytes_received),
                    bytes_sent = MAX(connection_flows.bytes_sent, excluded.bytes_sent)
                "#,
            )?;
            for flow in flows {
                stmt.execute(params![
                    flow.protocol,
                    flow.local_address,
                    flow.local_port as i64,
                    flow.remote_address,
                    flow.remote_port as i64,
                    rfc3339_utc(flow.established_at),
                    rfc3339_utc(flow.last_seen_at),
                    flow.process_id,
                    flow.process_name,
                    flow.process_path,
                    flow.host,
                    flow.bytes_received,
                    flow.bytes_sent
                ])?;
                written += 1;
            }
        }
        transaction.commit()?;
        Ok(written)
    }

    /// Persisted connection decisions, newest first.
    pub fn get_connection_history(
        &self,
        query: &ConnectionHistoryQuery,
    ) -> TrafficStatsResult<Vec<ConnectionHistoryEvent>> {
        let query = query.clone().normalized();
        let cutoff = rfc3339_utc((self.clock)() - Duration::days(query.days as i64));
        let mut sql = String::from(
            "SELECT id, timestamp, process_id, process_name, action, protocol, \
             local_endpoint, remote_endpoint, remote_host, rule_name \
             FROM connection_events WHERE timestamp >= ?",
        );
        let mut values: Vec<SqlValue> = vec![SqlValue::Text(cutoff)];
        if let Some(process) = query.process {
            sql.push_str(" AND lower(process_name) = lower(?)");
            values.push(SqlValue::Text(process));
        }
        if let Some(host) = query.host {
            let pattern = format!("%{}%", host.to_lowercase());
            sql.push_str(
                " AND (lower(COALESCE(remote_host, '')) LIKE ? OR lower(remote_endpoint) LIKE ?)",
            );
            values.push(SqlValue::Text(pattern.clone()));
            values.push(SqlValue::Text(pattern));
        }
        if let Some(action) = query.action {
            sql.push_str(" AND lower(action) = lower(?)");
            values.push(SqlValue::Text(action));
        }
        sql.push_str(" ORDER BY timestamp DESC, id DESC LIMIT ?");
        values.push(SqlValue::Integer(query.limit as i64));
        self.read(Vec::new(), |conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(values.iter()), |row| {
                let timestamp: String = row.get(1)?;
                Ok(ConnectionHistoryEvent {
                    sequence: row.get(0)?,
                    timestamp: parse_rfc3339_utc(&timestamp),
                    process_id: row.get(2)?,
                    process_name: row.get(3)?,
                    action: row.get(4)?,
                    protocol: row.get(5)?,
                    local_endpoint: row.get(6)?,
                    remote_endpoint: row.get(7)?,
                    remote_domain: row.get(8)?,
                    remote_ip_name: None,
                    rule_name: row.get(9)?,
                })
            })?;
            rows.collect()
        })
    }

    /// Writes a batch of observed URLs/hostnames and returns how many were inserted.
    pub fn record_url_events(&self, events: &[UrlLogEntry]) -> TrafficStatsResult<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(0);
        };
        let transaction = conn.transaction()?;
        let mut written = 0usize;
        {
            let mut stmt = transaction.prepare(
                r#"
                INSERT INTO url_events
                    (timestamp, direction, process_id, process_name, protocol,
                     local_endpoint, remote_endpoint, host, url, source)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
            )?;
            for event in events {
                stmt.execute(params![
                    rfc3339_utc(event.timestamp),
                    event.direction,
                    event.process_id,
                    event.process_name,
                    event.protocol,
                    event.local_endpoint,
                    event.remote_endpoint,
                    event.host,
                    event.url,
                    event.source
                ])?;
                written += 1;
            }
        }
        transaction.commit()?;
        Ok(written)
    }

    /// Observed URLs/hostnames, newest first, filtered by the query.
    pub fn get_url_events(&self, query: &UrlLogQuery) -> TrafficStatsResult<Vec<UrlLogEntry>> {
        let query = query.clone().normalized();
        let cutoff = rfc3339_utc((self.clock)() - Duration::days(query.days as i64));
        let mut sql = String::from(
            "SELECT id, timestamp, direction, process_id, process_name, protocol, \
             local_endpoint, remote_endpoint, host, url, source \
             FROM url_events WHERE timestamp >= ?",
        );
        let mut values: Vec<SqlValue> = vec![SqlValue::Text(cutoff)];
        if let Some(direction) = query.direction {
            sql.push_str(" AND direction = ?");
            values.push(SqlValue::Text(direction));
        }
        if let Some(process) = query.process {
            sql.push_str(" AND lower(process_name) = lower(?)");
            values.push(SqlValue::Text(process));
        }
        if let Some(search) = query.search {
            let pattern = format!("%{}%", search.to_lowercase());
            sql.push_str(
                " AND (lower(host) LIKE ? OR lower(url) LIKE ? OR lower(process_name) LIKE ? \
                 OR lower(remote_endpoint) LIKE ?)",
            );
            for _ in 0..4 {
                values.push(SqlValue::Text(pattern.clone()));
            }
        }
        sql.push_str(" ORDER BY timestamp DESC, id DESC LIMIT ?");
        values.push(SqlValue::Integer(query.limit as i64));
        self.read(Vec::new(), |conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(values.iter()), |row| {
                let timestamp: String = row.get(1)?;
                Ok(UrlLogEntry {
                    sequence: row.get(0)?,
                    timestamp: parse_rfc3339_utc(&timestamp),
                    direction: row.get(2)?,
                    process_id: row.get(3)?,
                    process_name: row.get(4)?,
                    protocol: row.get(5)?,
                    local_endpoint: row.get(6)?,
                    remote_endpoint: row.get(7)?,
                    host: row.get(8)?,
                    url: row.get(9)?,
                    source: row.get(10)?,
                })
            })?;
            rows.collect()
        })
    }

    /// Removes every row from the URL log.
    pub fn clear_url_events(&self) -> TrafficStatsResult<()> {
        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(());
        };
        conn.execute("DELETE FROM url_events", [])?;
        Ok(())
    }

    /// Hosts by bytes moved during the last `days`, with each app's share underneath.
    pub fn get_host_history(&self, days: i32, limit: usize) -> TrafficStatsResult<Vec<HostUsageEntry>> {
        let days = days.clamp(1, 3650);
        let limit = limit.clamp(1, 1_000) as i64;
        let cutoff = rfc3339_utc((self.clock)() - Duration::days(days as i64));
        self.read(Vec::new(), |conn| {
            let mut hosts: Vec<HostUsageEntry> = {
                let mut stmt = conn.prepare(
                    r#"
                    SELECT COALESCE(NULLIF(host, ''), remote_address) AS h,
                           SUM(bytes_received), SUM(bytes_sent), COUNT(*),
                           MIN(established_at), MAX(last_seen_at)
                    FROM connection_flows
                    WHERE last_seen_at >= ?1
                    GROUP BY h
                    ORDER BY SUM(bytes_received + bytes_sent) DESC, h ASC
                    LIMIT ?2
                    "#,
                )?;
                let rows = stmt.query_map(params![cutoff, limit], |row| {
                    let first: String = row.get(4)?;
                    let last: String = row.get(5)?;
                    Ok(HostUsageEntry {
                        host: row.get(0)?,
                        ip_name: None,
                        bytes_received: row.get(1)?,
                        bytes_sent: row.get(2)?,
                        connections: row.get(3)?,
                        first_seen: parse_rfc3339_utc(&first),
                        last_seen: parse_rfc3339_utc(&last),
                        apps: Vec::new(),
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut apps_by_host: HashMap<String, Vec<HostAppUsage>> = HashMap::new();
            {
                let mut stmt = conn.prepare(
                    r#"
                    SELECT COALESCE(NULLIF(host, ''), remote_address), process_name,
                           SUM(bytes_received), SUM(bytes_sent), COUNT(*), MAX(last_seen_at)
                    FROM connection_flows
                    WHERE last_seen_at >= ?1
                    GROUP BY 1, 2
                    ORDER BY 1 ASC, SUM(bytes_received + bytes_sent) DESC, process_name ASC
                    "#,
                )?;
                let rows = stmt.query_map(params![cutoff], |row| {
                    let last: String = row.get(5)?;
                    Ok((
                        row.get::<_, String>(0)?,
                        HostAppUsage {
                            process_name: row.get(1)?,
                            bytes_received: row.get(2)?,
                            bytes_sent: row.get(3)?,
                            connections: row.get(4)?,
                            last_seen: parse_rfc3339_utc(&last),
                        },
                    ))
                })?;
                for row in rows {
                    let (host, app) = row?;
                    apps_by_host.entry(host).or_default().push(app);
                }
            }
            for entry in &mut hosts {
                if let Some(apps) = apps_by_host.remove(&entry.host) {
                    entry.apps = apps;
                }
            }
            Ok(hosts)
        })
    }

    /// Adds one latency sample to its minute bucket. `rtt_ms` is None when the ping was lost;
    /// `jitter_ms` is the difference from the previous successful sample, when there was one.
    pub fn record_latency_sample(
        &self,
        at: DateTime<Utc>,
        rtt_ms: Option<i64>,
        jitter_ms: Option<i64>,
    ) -> TrafficStatsResult<()> {
        let minute = at.format("%Y-%m-%dT%H:%M").to_string();
        let lost = if rtt_ms.is_none() { 1 } else { 0 };
        let sum = rtt_ms.unwrap_or(0);
        let jitter_sum = jitter_ms.unwrap_or(0) as f64;
        let jitter_count = if rtt_ms.is_some() && jitter_ms.is_some() { 1 } else { 0 };
        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(());
        };
        conn.execute(
            r#"
            INSERT INTO latency_minutes
                (minute_utc, samples, lost, min_ms, max_ms, sum_ms, jitter_sum, jitter_count)
            VALUES (?1, 1, ?2, ?3, ?3, ?4, ?5, ?6)
            ON CONFLICT(minute_utc) DO UPDATE SET
                samples = samples + 1,
                lost = lost + excluded.lost,
                min_ms = CASE
                    WHEN excluded.min_ms IS NULL THEN min_ms
                    WHEN min_ms IS NULL THEN excluded.min_ms
                    ELSE MIN(min_ms, excluded.min_ms)
                END,
                max_ms = CASE
                    WHEN excluded.max_ms IS NULL THEN max_ms
                    WHEN max_ms IS NULL THEN excluded.max_ms
                    ELSE MAX(max_ms, excluded.max_ms)
                END,
                sum_ms = sum_ms + excluded.sum_ms,
                jitter_sum = jitter_sum + excluded.jitter_sum,
                jitter_count = jitter_count + excluded.jitter_count
            "#,
            params![minute, lost, rtt_ms, sum, jitter_sum, jitter_count],
        )?;
        Ok(())
    }

    /// Latency minute buckets from the last `hours`, oldest first.
    pub fn get_latency_buckets(&self, hours: i32) -> TrafficStatsResult<Vec<LatencyBucket>> {
        let hours = hours.clamp(1, 24 * 365);
        let cutoff = ((self.clock)() - Duration::hours(hours as i64))
            .format("%Y-%m-%dT%H:%M")
            .to_string();
        self.read(Vec::new(), |conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT minute_utc, samples, lost, min_ms, max_ms, sum_ms,
                       jitter_sum, jitter_count
                FROM latency_minutes
                WHERE minute_utc >= ?1
                ORDER BY minute_utc ASC
                "#,
            )?;
            let rows = stmt.query_map(params![cutoff], |row| {
                let samples: i64 = row.get(1)?;
                let lost: i64 = row.get(2)?;
                let success = (samples - lost).max(0);
                let sum_ms: i64 = row.get(5)?;
                let jitter_sum: f64 = row.get(6)?;
                let jitter_count: i64 = row.get(7)?;
                Ok(LatencyBucket {
                    minute_utc: row.get(0)?,
                    samples,
                    lost,
                    min_ms: row.get(3)?,
                    avg_ms: (success > 0).then(|| sum_ms as f64 / success as f64),
                    max_ms: row.get(4)?,
                    jitter_ms: (jitter_count > 0).then(|| jitter_sum / jitter_count as f64),
                })
            })?;
            rows.collect()
        })
    }

    /// Adds a completed or failed speed test to the history.
    pub fn record_speed_test(&self, result: &SpeedTestResult) -> TrafficStatsResult<()> {
        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(());
        };
        conn.execute(
            r#"
            INSERT INTO speed_tests
                (started_at, finished_at, download_bps, upload_bps, ping_ms, jitter_ms, server, error)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                rfc3339_utc(result.started_at),
                rfc3339_utc(result.finished_at),
                result.download_bytes_per_second,
                result.upload_bytes_per_second,
                result.ping_ms,
                result.jitter_ms,
                result.server,
                result.error
            ],
        )?;
        Ok(())
    }

    /// Recent speed tests, newest first.
    pub fn get_speed_tests(&self, limit: usize) -> TrafficStatsResult<Vec<SpeedTestResult>> {
        let limit = limit.clamp(1, 500) as i64;
        self.read(Vec::new(), |conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT started_at, finished_at, download_bps, upload_bps, ping_ms, jitter_ms, server, error
                FROM speed_tests
                ORDER BY finished_at DESC, id DESC
                LIMIT ?1
                "#,
            )?;
            let rows = stmt.query_map(params![limit], |row| {
                let started: String = row.get(0)?;
                let finished: String = row.get(1)?;
                Ok(SpeedTestResult {
                    started_at: parse_rfc3339_utc(&started),
                    finished_at: parse_rfc3339_utc(&finished),
                    download_bytes_per_second: row.get(2)?,
                    upload_bytes_per_second: row.get(3)?,
                    ping_ms: row.get(4)?,
                    jitter_ms: row.get(5)?,
                    server: row.get(6)?,
                    error: row.get(7)?,
                })
            })?;
            rows.collect()
        })
    }

    fn execute_stat_query(stmt: &mut rusqlite::Statement<'_>, params: impl rusqlite::Params) -> rusqlite::Result<Vec<TrafficStatEntry>> {
        let rows = stmt.query_map(params, |row| {
            Ok(TrafficStatEntry {
                process_name: row.get(0)?,
                period: row.get(1)?,
                bytes_received: row.get(2)?,
                bytes_sent: row.get(3)?,
                internet_bytes_received: nullable_i64(row, 4)?,
                internet_bytes_sent: nullable_i64(row, 5)?,
                local_bytes_received: nullable_i64(row, 6)?,
                local_bytes_sent: nullable_i64(row, 7)?,
            })
        })?;
        let mut results = Vec::new();
        for row in rows {
            results.push(row?);
        }
        Ok(results)
    }

    /// Hourly rows for one app (case-insensitive, with or without `.exe` handled by callers)
    /// or for all apps (`process_name` None, named "ALL") since `hours` ago.
    pub fn get_hourly_stats(
        &self,
        process_name: Option<&str>,
        hours: i32,
    ) -> TrafficStatsResult<Vec<TrafficStatEntry>> {
        let since = ((self.clock)() - Duration::hours(hours as i64))
            .format("%Y-%m-%dT%H")
            .to_string();
        self.read(Vec::new(), |conn| {
            if let Some(raw_name) = process_name {
                // Accept names typed with ".exe" (the API and CLI normalize; the table holds bare names).
                let name = onl_core::normalize_process_name(Some(raw_name))
                    .unwrap_or_else(|| raw_name.to_string());
                let mut stmt = conn.prepare(&format!(
                    r#"
                    SELECT MIN(process_name) as process_name, hour_utc, {SUM_COLUMNS}
                    FROM traffic_hourly
                    WHERE process_name = ?1 COLLATE APP_NAME AND hour_utc >= ?2
                    GROUP BY hour_utc
                    ORDER BY hour_utc
                    "#
                ))?;
                Self::execute_stat_query(&mut stmt, params![name.as_str(), since])
            } else {
                let mut stmt = conn.prepare(&format!(
                    r#"
                    SELECT 'ALL' as process_name, hour_utc, {PC_SUM_COLUMNS}
                    FROM traffic_hourly
                    WHERE hour_utc >= ?1
                    GROUP BY hour_utc
                    ORDER BY hour_utc
                    "#
                ))?;
                Self::execute_stat_query(&mut stmt, params![since])
            }
        })
    }

    /// Daily rows for one app or all apps since `days` ago.
    pub fn get_daily_stats(
        &self,
        process_name: Option<&str>,
        days: i32,
    ) -> TrafficStatsResult<Vec<TrafficStatEntry>> {
        let since = ((self.clock)() - Duration::days(days as i64))
            .format("%Y-%m-%d")
            .to_string();
        self.read(Vec::new(), |conn| {
            if let Some(raw_name) = process_name {
                let name = onl_core::normalize_process_name(Some(raw_name))
                    .unwrap_or_else(|| raw_name.to_string());
                let mut stmt = conn.prepare(&format!(
                    r#"
                    SELECT MIN(process_name) as process_name, date_utc as period, {SUM_COLUMNS}
                    FROM traffic_daily
                    WHERE process_name = ?1 COLLATE APP_NAME AND date_utc >= ?2
                    GROUP BY date_utc
                    ORDER BY date_utc
                    "#
                ))?;
                Self::execute_stat_query(&mut stmt, params![name.as_str(), since])
            } else {
                let mut stmt = conn.prepare(&format!(
                    r#"
                    SELECT 'ALL' as process_name, date_utc as period, {PC_SUM_COLUMNS}
                    FROM traffic_daily
                    WHERE date_utc >= ?1
                    GROUP BY date_utc
                    ORDER BY date_utc
                    "#
                ))?;
                Self::execute_stat_query(&mut stmt, params![since])
            }
        })
    }

    /// Bytes both ways since `since_utc` for the programs `counts` takes by name, from the start
    /// of that hour, and only in the hours `counts_hour` takes by their start in UTC when it's
    /// given. None when the history doesn't go back that far, or when only `scope`'s side of the
    /// network counts and some of it isn't split.
    pub fn get_usage_since(
        &self,
        since_utc: DateTime<Utc>,
        counts: impl Fn(&str) -> bool,
        scope: TrafficScope,
        counts_hour: Option<&dyn Fn(DateTime<Utc>) -> bool>,
    ) -> TrafficStatsResult<Option<i64>> {
        let since = since_utc.format("%Y-%m-%dT%H").to_string();
        self.read(None, |conn| {
            let exists: i64 = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM traffic_hourly WHERE hour_utc <= ?1);",
                params![since],
                |row| row.get(0),
            )?;
            if exists != 1 {
                return Ok(None);
            }
            let bytes = match scope {
                TrafficScope::Internet => "bytes_received + bytes_sent - local_received - local_sent",
                TrafficScope::Local => "local_received + local_sent",
                TrafficScope::All => "bytes_received + bytes_sent",
            };
            let mut stmt = conn.prepare(&format!(
                "SELECT process_name, hour_utc, {bytes} FROM traffic_hourly WHERE hour_utc >= ?1;"
            ))?;
            let rows = stmt.query_map(params![since], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })?;
            let mut total = 0i64;
            for row in rows {
                let (name, hour, value) = row?;
                if !counts(&name) {
                    continue;
                }
                if let Some(counts_hour) = counts_hour {
                    let parsed = NaiveDateTime::parse_from_str(&format!("{hour}:00:00"), "%Y-%m-%dT%H:%M:%S")
                        .ok()
                        .map(|naive| Utc.from_utc_datetime(&naive));
                    if parsed.is_some_and(|at| !counts_hour(at)) {
                        continue;
                    }
                }
                let Some(value) = value else {
                    return Ok(None);
                };
                total += value;
            }
            Ok(Some(total))
        })
    }

    /// A whole-PC limit from the highest speeds in the history.
    pub fn suggest_pc_limit(&self) -> TrafficStatsResult<PcLimitSuggestion> {
        self.read(PcLimitSuggestion::default(), |conn| {
            conn.query_row(
                "SELECT COALESCE(MAX(highest_received), 0), COALESCE(MAX(highest_sent), 0) FROM line_speed_daily",
                [],
                |row| Ok(PcLimitSuggestion::from_highest(row.get(0)?, row.get(1)?)),
            )
        })
    }

    /// Largest traffic users over the last `days`, ordered by total bytes descending.
    pub fn get_top_processes(&self, days: i32, limit: i32) -> TrafficStatsResult<Vec<ProcessTotalEntry>> {
        self.read(Vec::new(), |conn| {
            let mut stmt;
            if days == 1 {
                // Keep 24h top-apps aligned with get_hourly_stats (last 24 UTC hours, not 2 calendar days).
                let since = ((self.clock)() - Duration::hours(24))
                    .format("%Y-%m-%dT%H")
                    .to_string();
                stmt = conn.prepare(&format!(
                    r#"
                    SELECT MIN(process_name) as process_name, {SUM_COLUMNS}
                    FROM traffic_hourly
                    WHERE hour_utc >= ?1
                    GROUP BY process_name COLLATE APP_NAME
                    ORDER BY SUM(bytes_received) + SUM(bytes_sent) DESC
                    LIMIT ?2
                    "#
                ))?;
                let rows = stmt.query_map(params![since, limit], map_total_row)?;
                let mut results = Vec::new();
                for row in rows {
                    results.push(row?);
                }
                return Ok(results);
            }
            let since = ((self.clock)() - Duration::days(days as i64))
                .format("%Y-%m-%d")
                .to_string();
            stmt = conn.prepare(&format!(
                r#"
                SELECT MIN(process_name) as process_name, {SUM_COLUMNS}
                FROM traffic_daily
                WHERE date_utc >= ?1
                GROUP BY process_name COLLATE APP_NAME
                ORDER BY SUM(bytes_received) + SUM(bytes_sent) DESC
                LIMIT ?2
                "#
            ))?;
            let rows = stmt.query_map(params![since, limit], map_total_row)?;
            let mut results = Vec::new();
            for row in rows {
                results.push(row?);
            }
            Ok(results)
        })
    }

    /// Deletes hourly and daily rows older than `days` and checkpoints the WAL.
    pub fn purge_older_than(&self, days: i32) -> TrafficStatsResult<()> {
        self.purge_with_retention(days, days)
    }

    /// Deletes hourly rows older than `hourly_days` and daily totals older than `daily_days`
    /// (`0` keeps daily totals for good), in one transaction.
    pub fn purge_with_retention(&self, hourly_days: i32, daily_days: i32) -> TrafficStatsResult<()> {
        if hourly_days <= 0 && daily_days <= 0 {
            return Ok(());
        }
        let now = (self.clock)();
        let mut guard = self.connection.lock();
        let Some(conn) = guard.as_mut() else {
            return Ok(());
        };
        let transaction = conn.transaction()?;
        let event_cutoff = rfc3339_utc(now - Duration::days(CONNECTION_EVENT_RETENTION_DAYS as i64));
        transaction.execute(
            "DELETE FROM connection_events WHERE timestamp < ?1",
            params![event_cutoff],
        )?;
        transaction.execute(
            "DELETE FROM url_events WHERE timestamp < ?1",
            params![event_cutoff],
        )?;
        if hourly_days > 0 {
            let cutoff = now - Duration::days(hourly_days as i64);
            let hour_cutoff = cutoff.format("%Y-%m-%dT%H").to_string();
            transaction.execute(
                "DELETE FROM traffic_hourly WHERE hour_utc < ?1",
                params![hour_cutoff],
            )?;
            transaction.execute(
                "DELETE FROM connection_flows WHERE last_seen_at < ?1",
                params![rfc3339_utc(cutoff)],
            )?;
            transaction.execute(
                "DELETE FROM latency_minutes WHERE minute_utc < ?1",
                params![cutoff.format("%Y-%m-%dT%H:%M").to_string()],
            )?;
        }
        let speed_cutoff = rfc3339_utc(now - Duration::days(SPEED_TEST_RETENTION_DAYS as i64));
        transaction.execute(
            "DELETE FROM speed_tests WHERE finished_at < ?1",
            params![speed_cutoff],
        )?;
        if daily_days > 0 {
            let cutoff = now - Duration::days(daily_days as i64);
            let date_cutoff = cutoff.format("%Y-%m-%d").to_string();
            transaction.execute(
                "DELETE FROM traffic_daily WHERE date_utc < ?1",
                params![date_cutoff],
            )?;
            transaction.execute(
                "DELETE FROM line_speed_daily WHERE date_utc < ?1",
                params![date_cutoff],
            )?;
        }
        transaction.commit()?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Deletes hourly rows older than `days`. Zero or less does nothing.
    pub fn purge_hourly_older_than(&self, days: i32) -> TrafficStatsResult<()> {
        if days <= 0 {
            return Ok(());
        }
        self.purge_with_retention(days, 0)
    }

    /// Deletes daily totals older than `days`; zero keeps them for good.
    pub fn purge_daily_older_than(&self, days: i32) -> TrafficStatsResult<()> {
        if days <= 0 {
            return Ok(());
        }
        self.purge_with_retention(0, days)
    }

    /// Closes the database connection (idempotent). Dropping the value does the same.
    pub fn dispose(&self) {
        let conn = self.connection.lock().take();
        if let Some(conn) = conn {
            // Closing the last connection checkpoints the WAL. An explicit checkpoint makes
            // sure the -wal file is gone even if SQLite left it behind.
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            drop(conn);
        }
    }

    /// Whether this handle still holds an open connection (inverse of disposed).
    pub fn is_open(&self) -> bool {
        self.connection.lock().is_some()
    }

    /// Runs a query that returns one optional string; used by tests and diagnostics.
    pub fn schema_version_note(&self) -> TrafficStatsResult<Option<String>> {
        self.with_connection(|conn| {
            conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                .optional()
                .map(|v| v.map(|n| n.to_string()))
        })
    }
}

impl Drop for TrafficStatsDb {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn map_total_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessTotalEntry> {
    Ok(ProcessTotalEntry {
        process_name: row.get(0)?,
        total_bytes_received: row.get(1)?,
        total_bytes_sent: row.get(2)?,
        internet_bytes_received: nullable_i64(row, 3)?,
        internet_bytes_sent: nullable_i64(row, 4)?,
        local_bytes_received: nullable_i64(row, 5)?,
        local_bytes_sent: nullable_i64(row, 6)?,
    })
}
