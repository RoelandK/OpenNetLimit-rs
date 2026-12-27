//! SQLite traffic history, mirroring `Storage/TrafficStatsDb.cs`.
//!
//! The schema, table names, column names and the case-insensitive `APP_NAME` collation match
//! the original service, so an existing `traffic.db` stays readable by both.

use chrono::{DateTime, Duration, Utc};
use onl_core::models::{PcLimitSuggestion, TrafficUsageDelta};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use std::cmp::Ordering;
use std::fmt;
use std::path::Path;

/// One hourly or daily row returned by [`TrafficStatsDb::get_hourly_stats`] and
/// [`TrafficStatsDb::get_daily_stats`]. JSON names match the C# `TrafficStatEntry`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStatEntry {
    pub process_name: String,
    pub period: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
}

impl Default for TrafficStatEntry {
    fn default() -> Self {
        Self {
            process_name: String::new(),
            period: String::new(),
            bytes_received: 0,
            bytes_sent: 0,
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
}

impl Default for ProcessTotalEntry {
    fn default() -> Self {
        Self {
            process_name: String::new(),
            total_bytes_received: 0,
            total_bytes_sent: 0,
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
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA busy_timeout=5000;
            "#,
        )
    }

    fn with_connection<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> TrafficStatsResult<T> {
        let guard = self.connection.lock();
        let conn = guard
            .as_ref()
            .ok_or_else(|| TrafficStatsError::Sqlite(rusqlite::Error::InvalidQuery))?;
        Ok(f(conn)?)
    }

    /// Records raw byte deltas for the current UTC hour and day. Zero-byte entries are skipped.
    pub fn record_usage(&self, usage: &TrafficUsageDelta) -> TrafficStatsResult<()> {
        let now = (self.clock)();
        let hour_key = now.format("%Y-%m-%dT%H").to_string();
        let date_key = now.format("%Y-%m-%d").to_string();

        let mut guard = self.connection.lock();
        let conn = guard
            .as_mut()
            .ok_or_else(|| TrafficStatsError::Sqlite(rusqlite::Error::InvalidQuery))?;
        let transaction = conn.transaction()?;
        {
            let mut hourly = transaction.prepare(
                r#"
                INSERT INTO traffic_hourly (process_name, hour_utc, bytes_received, bytes_sent)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(process_name, hour_utc) DO UPDATE SET
                    bytes_received = bytes_received + excluded.bytes_received,
                    bytes_sent = bytes_sent + excluded.bytes_sent
                "#,
            )?;
            let mut daily = transaction.prepare(
                r#"
                INSERT INTO traffic_daily (process_name, date_utc, bytes_received, bytes_sent)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(process_name, date_utc) DO UPDATE SET
                    bytes_received = bytes_received + excluded.bytes_received,
                    bytes_sent = bytes_sent + excluded.bytes_sent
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
                    proc.bytes_sent
                ])?;
                daily.execute(params![
                    proc.process_name,
                    date_key,
                    proc.bytes_received,
                    proc.bytes_sent
                ])?;
            }
        }
        transaction.commit()?;
        Ok(())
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
        self.with_connection(|conn| {
            let mut results = Vec::new();
            if let Some(raw_name) = process_name {
                // Accept names typed with ".exe" (the API and CLI normalize; the table holds bare names).
                let name = onl_core::normalize_process_name(Some(raw_name)).unwrap_or_else(|| raw_name.to_string());
                let mut stmt = conn.prepare(
                    r#"
                    SELECT MIN(process_name) as process_name, hour_utc,
                        SUM(bytes_received) as bytes_received,
                        SUM(bytes_sent) as bytes_sent
                    FROM traffic_hourly
                    WHERE process_name = ?1 COLLATE APP_NAME AND hour_utc >= ?2
                    GROUP BY hour_utc
                    ORDER BY hour_utc
                    "#,
                )?;
                let rows = stmt.query_map(params![name.as_str(), since], map_stat_row)?;
                for row in rows {
                    results.push(row?);
                }
            } else {
                let mut stmt = conn.prepare(
                    r#"
                    SELECT 'ALL' as process_name, hour_utc,
                        SUM(bytes_received) as bytes_received,
                        SUM(bytes_sent) as bytes_sent
                    FROM traffic_hourly
                    WHERE hour_utc >= ?1
                    GROUP BY hour_utc
                    ORDER BY hour_utc
                    "#,
                )?;
                let rows = stmt.query_map(params![since], map_stat_row)?;
                for row in rows {
                    results.push(row?);
                }
            }
            Ok(results)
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
        self.with_connection(|conn| {
            let mut results = Vec::new();
            if let Some(raw_name) = process_name {
                let name = onl_core::normalize_process_name(Some(raw_name)).unwrap_or_else(|| raw_name.to_string());
                let mut stmt = conn.prepare(
                    r#"
                    SELECT MIN(process_name) as process_name, date_utc as period,
                        SUM(bytes_received) as bytes_received,
                        SUM(bytes_sent) as bytes_sent
                    FROM traffic_daily
                    WHERE process_name = ?1 COLLATE APP_NAME AND date_utc >= ?2
                    GROUP BY date_utc
                    ORDER BY date_utc
                    "#,
                )?;
                let rows = stmt.query_map(params![name.as_str(), since], map_stat_row)?;
                for row in rows {
                    results.push(row?);
                }
            } else {
                let mut stmt = conn.prepare(
                    r#"
                    SELECT 'ALL' as process_name, date_utc as period,
                        SUM(bytes_received) as bytes_received,
                        SUM(bytes_sent) as bytes_sent
                    FROM traffic_daily
                    WHERE date_utc >= ?1
                    GROUP BY date_utc
                    ORDER BY date_utc
                    "#,
                )?;
                let rows = stmt.query_map(params![since], map_stat_row)?;
                for row in rows {
                    results.push(row?);
                }
            }
            Ok(results)
        })
    }

    /// A whole-PC limit from the highest speeds in the history.
    pub fn suggest_pc_limit(&self) -> TrafficStatsResult<PcLimitSuggestion> {
        self.with_connection(|conn| {
            conn.query_row(
                "SELECT COALESCE(MAX(highest_received), 0), COALESCE(MAX(highest_sent), 0) FROM line_speed_daily",
                [],
                |row| {
                    Ok(PcLimitSuggestion::from_highest(row.get(0)?, row.get(1)?))
                },
            )
        })
    }

    /// Largest traffic users over the last `days`, ordered by total bytes descending.
    pub fn get_top_processes(&self, days: i32, limit: i32) -> TrafficStatsResult<Vec<ProcessTotalEntry>> {
        let since = ((self.clock)() - Duration::days(days as i64))
            .format("%Y-%m-%d")
            .to_string();
        self.with_connection(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT MIN(process_name) as process_name,
                    SUM(bytes_received) as total_received,
                    SUM(bytes_sent) as total_sent
                FROM traffic_daily
                WHERE date_utc >= ?1
                GROUP BY process_name COLLATE APP_NAME
                ORDER BY (total_received + total_sent) DESC
                LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![since, limit], |row| {
                Ok(ProcessTotalEntry {
                    process_name: row.get(0)?,
                    total_bytes_received: row.get(1)?,
                    total_bytes_sent: row.get(2)?,
                })
            })?;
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
        let conn = guard
            .as_mut()
            .ok_or_else(|| TrafficStatsError::Sqlite(rusqlite::Error::InvalidQuery))?;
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

fn map_stat_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrafficStatEntry> {
    Ok(TrafficStatEntry {
        process_name: row.get(0)?,
        period: row.get(1)?,
        bytes_received: row.get(2)?,
        bytes_sent: row.get(3)?,
    })
}
