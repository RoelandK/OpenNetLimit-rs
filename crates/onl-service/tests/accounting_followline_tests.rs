use chrono::{TimeZone, Utc};
use onl_core::models::{ProcessUsageDelta, TrafficScope, TrafficUsageDelta};
use onl_service::storage::TrafficStatsDb;
use rusqlite::Connection;
use std::path::PathBuf;
use uuid::Uuid;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("onl_{tag}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn usage(processes: Vec<ProcessUsageDelta>) -> TrafficUsageDelta {
    let total_received = processes
        .iter()
        .map(|p| p.bytes_received - p.repeated_bytes_received)
        .sum();
    let total_sent = processes
        .iter()
        .map(|p| p.bytes_sent - p.repeated_bytes_sent)
        .sum();
    TrafficUsageDelta {
        processes,
        total_bytes_received: total_received,
        total_bytes_sent: total_sent,
        ..Default::default()
    }
}

#[test]
fn history_from_before_the_split_still_shows_and_counts_as_neither_internet_nor_local() {
    let tmp = TempDir::new("history_split_migration");
    let path = tmp.0.join("traffic.db");
    let now = Utc.with_ymd_and_hms(2026, 12, 24, 10, 30, 0).unwrap();
    {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(
            r#"
            CREATE TABLE traffic_hourly (process_name TEXT NOT NULL, hour_utc TEXT NOT NULL,
                bytes_received INTEGER NOT NULL DEFAULT 0, bytes_sent INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (process_name, hour_utc));
            CREATE TABLE traffic_daily (process_name TEXT NOT NULL, date_utc TEXT NOT NULL,
                bytes_received INTEGER NOT NULL DEFAULT 0, bytes_sent INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (process_name, date_utc));
            INSERT INTO traffic_hourly VALUES ('robocopy', '2026-12-24T09', 700, 70);
            INSERT INTO traffic_daily VALUES ('robocopy', '2026-12-24', 700, 70);
            "#,
        )
        .unwrap();
    }
    let db = TrafficStatsDb::with_clock(&path, Box::new(move || now)).unwrap();
    db.record_usage(&TrafficUsageDelta {
        timestamp: now,
        processes: vec![ProcessUsageDelta {
            process_id: 1,
            process_name: "robocopy".into(),
            bytes_received: 1000,
            bytes_sent: 100,
            local_bytes_received: 900,
            local_bytes_sent: 50,
            repeated_bytes_received: 0,
            repeated_bytes_sent: 0,
        }],
        ..Default::default()
    })
    .unwrap();

    let hours = db.get_hourly_stats(Some("robocopy"), 5).unwrap();
    assert_eq!(hours.len(), 2);
    assert_eq!(
        (hours[0].bytes_received, hours[0].internet_bytes_received, hours[0].local_bytes_received),
        (700, None, None)
    );
    assert_eq!(
        (hours[1].bytes_received, hours[1].internet_bytes_received, hours[1].local_bytes_received),
        (1000, Some(100), Some(900))
    );
    // The day of the update holds both, so none of it is split.
    let day = db.get_daily_stats(Some("robocopy"), 1).unwrap();
    assert_eq!(day.len(), 1);
    assert_eq!(
        (day[0].bytes_received, day[0].internet_bytes_received, day[0].local_bytes_received),
        (1700, None, None)
    );
    let top = db.get_top_processes(1, 20).unwrap();
    assert_eq!(top.len(), 1);
    assert_eq!(
        (
            top[0].total_bytes_received,
            top[0].total_bytes_sent,
            top[0].internet_bytes_received,
            top[0].internet_bytes_sent,
            top[0].local_bytes_received,
            top[0].local_bytes_sent
        ),
        (1700, 170, Some(100), Some(50), Some(900), Some(50))
    );

    assert_eq!(
        db.get_usage_since(now, |_| true, TrafficScope::Internet, None).unwrap(),
        Some(150)
    );
    assert_eq!(
        db.get_usage_since(now, |_| true, TrafficScope::Local, None).unwrap(),
        Some(950)
    );
    assert_eq!(
        db.get_usage_since(now, |_| true, TrafficScope::All, None).unwrap(),
        Some(1100)
    );
    assert_eq!(
        db.get_usage_since(now - chrono::Duration::hours(1), |_| true, TrafficScope::Internet, None)
            .unwrap(),
        None,
        "an unsplit row leaves the internet's side unknown"
    );
}

#[test]
fn what_went_through_a_vpn_is_in_the_total_of_all_apps_once_and_in_each_apps_row_in_full() {
    let tmp = TempDir::new("vpn_history");
    let db = TrafficStatsDb::new(tmp.0.join("traffic.db")).unwrap();
    let usage = usage(vec![
        ProcessUsageDelta {
            process_id: 1,
            process_name: "chrome".into(),
            bytes_received: 1000,
            bytes_sent: 100,
            local_bytes_received: 0,
            local_bytes_sent: 0,
            repeated_bytes_received: 1000,
            repeated_bytes_sent: 100,
        },
        ProcessUsageDelta {
            process_id: 2,
            process_name: "vpn".into(),
            bytes_received: 1050,
            bytes_sent: 105,
            ..ProcessUsageDelta::default()
        },
        ProcessUsageDelta {
            process_id: 3,
            process_name: "robocopy".into(),
            bytes_received: 40,
            bytes_sent: 4,
            local_bytes_received: 40,
            local_bytes_sent: 4,
            ..ProcessUsageDelta::default()
        },
    ]);
    db.record_usage(&usage).unwrap();
    db.record_usage(&usage).unwrap();

    for all in [
        db.get_hourly_stats(None, 1).unwrap().remove(0),
        db.get_daily_stats(None, 1).unwrap().remove(0),
    ] {
        assert_eq!((all.bytes_received, all.bytes_sent), (2180, 218));
        assert_eq!(
            (
                all.internet_bytes_received,
                all.internet_bytes_sent,
                all.local_bytes_received,
                all.local_bytes_sent
            ),
            (Some(2100), Some(210), Some(80), Some(8))
        );
    }
    let top = db.get_top_processes(1, 20).unwrap();
    assert_eq!(
        top.iter()
            .map(|app| (app.process_name.as_str(), app.total_bytes_received))
            .collect::<Vec<_>>(),
        vec![("vpn", 2100), ("chrome", 2000), ("robocopy", 80)]
    );
    let chrome = db.get_hourly_stats(Some("chrome"), 1).unwrap();
    assert_eq!(chrome.len(), 1);
    assert_eq!(chrome[0].bytes_received, 2000);
}

#[test]
fn usage_counts_in_its_own_utc_hour_and_get_usage_since_filters_by_hour() {
    let tmp = TempDir::new("usage_hours");
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 10, 30, 0).unwrap();
    let db = TrafficStatsDb::with_clock(tmp.0.join("traffic.db"), Box::new(move || now)).unwrap();
    let at = |hour: u32| Utc.with_ymd_and_hms(2026, 12, 15, hour, 0, 0).unwrap();
    let write = |hour: u32, received: i64| {
        db.record_usage(&TrafficUsageDelta {
            timestamp: at(hour),
            processes: vec![ProcessUsageDelta {
                process_id: 1,
                process_name: "chrome".into(),
                bytes_received: received,
                bytes_sent: 0,
                ..ProcessUsageDelta::default()
            }],
            ..Default::default()
        })
        .unwrap();
    };
    write(4, 100);
    write(5, 200);

    let since = at(5);
    assert_eq!(
        db.get_usage_since(since, |name| name.eq_ignore_ascii_case("chrome"), TrafficScope::All, None)
            .unwrap(),
        Some(200)
    );
    // An hour that's half over at that time counts whole.
    assert_eq!(
        db.get_usage_since(
            since + chrono::Duration::minutes(30),
            |_| true,
            TrafficScope::All,
            None
        )
        .unwrap(),
        Some(200)
    );
    // Only hours counts_hour accepts.
    let helper = |hour: chrono::DateTime<Utc>| {
        use chrono::Timelike;
        hour.hour() == 4
    };
    assert_eq!(
        db.get_usage_since(at(4), |_| true, TrafficScope::All, Some(&helper)).unwrap(),
        Some(100)
    );
    // History that starts later says it can't tell.
    assert_eq!(
        db.get_usage_since(at(3), |_| true, TrafficScope::All, None).unwrap(),
        None
    );
}

#[test]
fn disposed_db_returns_empty_and_ignores_writes_without_throwing() {
    let tmp = TempDir::new("disposed_db");
    let db = TrafficStatsDb::new(tmp.0.join("traffic.db")).unwrap();
    db.record_usage(&usage(vec![ProcessUsageDelta {
        process_id: 1,
        process_name: "chrome".into(),
        bytes_received: 1000,
        bytes_sent: 500,
        ..ProcessUsageDelta::default()
    }]))
    .unwrap();
    db.dispose();
    assert!(db.get_hourly_stats(Some("chrome"), 1).unwrap().is_empty());
    assert!(db.get_daily_stats(Some("chrome"), 1).unwrap().is_empty());
    assert!(db.get_top_processes(1, 20).unwrap().is_empty());
    db.record_usage(&usage(vec![ProcessUsageDelta {
        process_id: 1,
        process_name: "chrome".into(),
        bytes_received: 100,
        bytes_sent: 100,
        ..ProcessUsageDelta::default()
    }]))
    .unwrap();
    db.purge_older_than(30).unwrap();
}
