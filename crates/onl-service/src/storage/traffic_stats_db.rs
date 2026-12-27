//! SQLite traffic history, mirroring `Storage/TrafficStatsDb.cs`.
//!
//! The schema, table names, column names and the case-insensitive `APP_NAME` collation match
//! the original service, so an existing `traffic.db` stays readable by both.

use chrono::{DateTime, Duration, NaiveDateTime, TimeZone, Utc};
use onl_core::models::{PcLimitSuggestion, TrafficScope, TrafficUsageDelta};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use std::cmp::Ordering;
use std::fmt;
use std::path::Path;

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
            CREATE INDEX IF NOT EXISTS idx_hourly_hour ON traffic_hourly(hour_utc);
            CREATE INDEX IF NOT EXISTS idx_daily_date ON traffic_daily(date_utc);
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
        if hourly_days > 0 {
            let cutoff = now - Duration::days(hourly_days as i64);
            let hour_cutoff = cutoff.format("%Y-%m-%dT%H").to_string();
            transaction.execute(
                "DELETE FROM traffic_hourly WHERE hour_utc < ?1",
                params![hour_cutoff],
            )?;
        }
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
