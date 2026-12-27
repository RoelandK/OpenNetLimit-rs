//! Notices a limit that isn't holding, from the speeds the traffic monitor samples. What shares a
//! limit is added up first, since it's the sum the limit holds.

use chrono::{DateTime, Utc};
use onl_core::models::{LimitOverrun, RuleDirection};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// How far past its limit an app has to be, in every sample.
pub const OVER_BY: f64 = 1.25;
/// For how long. A limit that goes this long without being over has recovered.
pub const LASTS_SECONDS: f64 = 10.0;

const WAYS: [RuleDirection; 2] = [RuleDirection::Download, RuleDirection::Upload];

/// A process with a limit on it, 0 for a direction that has none.
#[derive(Debug, Clone)]
pub struct Limited {
    pub process_id: u32,
    pub process_name: String,
    pub share: u32,
    pub download_limit: i64,
    pub upload_limit: i64,
    pub download_speed: i64,
    pub upload_speed: i64,
    pub rule_id: Option<Uuid>,
    pub rule_name: Option<String>,
}

impl Limited {
    pub fn limit_of(&self, way: RuleDirection) -> i64 {
        if way == RuleDirection::Upload { self.upload_limit } else { self.download_limit }
    }

    pub fn speed_of(&self, way: RuleDirection) -> i64 {
        if way == RuleDirection::Upload { self.upload_speed } else { self.download_speed }
    }
}

/// What one sample found.
#[derive(Debug, Default)]
pub struct WatchSample {
    /// The speed everything under the process's download limit moved, when the limit isn't holding.
    pub over_download: HashMap<u32, i64>,
    pub over_upload: HashMap<u32, i64>,
    /// Limits that just turned out not to hold, each with the process that moved the most.
    pub overruns: Vec<(LimitOverrun, u32)>,
}

struct Track {
    limit: i64,
    rule_id: Option<Uuid>,
    head_start: f64,
    over_seconds: f64,
    over_bytes: f64,
    within_seconds: f64,
    recorded: bool,
}

impl Track {
    fn new(limit: i64, rule_id: Option<Uuid>) -> Self {
        // A full bucket, what then waits its turn (up to 400 ms), and one 64 KB packet a full
        // bucket lets go whole.
        let head_start = limit.max(65_536) as f64 + limit as f64 * 0.4 + 65_535.0;
        Self {
            limit,
            rule_id,
            head_start,
            over_seconds: 0.0,
            over_bytes: 0.0,
            within_seconds: 0.0,
            recorded: false,
        }
    }

    fn average_speed(&self) -> i64 {
        if self.over_seconds <= 0.0 {
            0
        } else {
            (self.over_bytes / self.over_seconds).round() as i64
        }
    }

    /// Adds a sample. True while the limit has been passed for long enough to say so.
    fn add(&mut self, bytes_per_second: i64, seconds: f64) -> bool {
        if (bytes_per_second as f64) <= self.limit as f64 * OVER_BY {
            self.over_seconds = 0.0;
            self.over_bytes = 0.0;
            self.within_seconds += seconds;
            if self.within_seconds >= LASTS_SECONDS {
                self.recorded = false;
            }
            return false;
        }
        self.within_seconds = 0.0;
        self.over_seconds += seconds;
        self.over_bytes += bytes_per_second as f64 * seconds;
        self.over_seconds >= LASTS_SECONDS
            && self.over_bytes > self.limit as f64 * self.over_seconds + self.head_start
    }
}

#[derive(Default)]
pub struct LimitWatch {
    tracks: HashMap<(u32, RuleDirection), Track>,
}

impl LimitWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes one sample of every limited process, and says whether each limit is being passed.
    /// Returns the limits that just turned out not to hold, each with the process that moved the most.
    pub fn sample(&mut self, processes: &[Limited], seconds: f64, utc_now: DateTime<Utc>) -> WatchSample {
        let mut result = WatchSample::default();
        let mut seen: HashSet<(u32, RuleDirection)> = HashSet::new();
        let mut shares: Vec<u32> = Vec::new();
        for p in processes {
            if !shares.contains(&p.share) {
                shares.push(p.share);
            }
        }
        for share in shares {
            let together: Vec<&Limited> = processes.iter().filter(|p| p.share == share).collect();
            let Some(first) = together.first() else { continue };
            for way in WAYS {
                let limit = first.limit_of(way);
                let rule_id = first.rule_id;
                let rule_name = first.rule_name.clone();
                let speed: i64 = together.iter().map(|p| p.speed_of(way)).sum();
                let mut over = false;
                if limit > 0
                    && together.iter().all(|p| p.limit_of(way) == limit && p.rule_id == rule_id)
                {
                    let key = (share, way);
                    seen.insert(key);
                    let reset = !self
                        .tracks
                        .get(&key)
                        .is_some_and(|t| t.limit == limit && t.rule_id == rule_id);
                    if reset {
                        self.tracks.insert(key, Track::new(limit, rule_id));
                    } else if let Some(track) = self.tracks.get_mut(&key) {
                        over = track.add(speed, seconds);
                    }
                    if let Some(track) = self.tracks.get_mut(&key) {
                        if over && !track.recorded {
                            track.recorded = true;
                            let measured = track.average_speed();
                            let busiest = together
                                .iter()
                                .max_by_key(|p| p.speed_of(way))
                                .map(|p| p.process_id)
                                .unwrap_or(first.process_id);
                            result.overruns.push((
                                LimitOverrun {
                                    time: utc_now,
                                    process_name: first.process_name.clone(),
                                    rule_id,
                                    rule_name: rule_name.clone(),
                                    direction: way,
                                    limit_bytes_per_second: limit,
                                    measured_bytes_per_second: measured,
                                    adapter: None,
                                },
                                busiest,
                            ));
                        }
                    }
                }
                if over {
                    if way == RuleDirection::Upload {
                        result.over_upload.insert(share, speed);
                    } else {
                        result.over_download.insert(share, speed);
                    }
                }
            }
        }
        self.tracks.retain(|key, _| seen.contains(key));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limited(limit: i64, speed: i64) -> Limited {
        Limited {
            process_id: 10,
            process_name: "steam".into(),
            share: 10,
            download_limit: limit,
            upload_limit: 0,
            download_speed: speed,
            upload_speed: 0,
            rule_id: Some(Uuid::from_u128(7)),
            rule_name: Some("steam".into()),
        }
    }

    #[test]
    fn fires_after_ten_seconds_well_over_and_recovers() {
        let mut watch = LimitWatch::new();
        let now = Utc::now();
        let p = limited(100_000, 200_000);
        let mut samples = vec![];
        // The first sample only starts the track; the next ten count ten seconds over.
        for _ in 0..11 {
            samples.push(watch.sample(&[p.clone()], 1.0, now));
        }
        // 10 seconds over; average speed is 200 KB/s past a 100 KB/s limit.
        let last = samples.last().unwrap();
        assert_eq!(last.overruns.len(), 1);
        let (overrun, pid) = &last.overruns[0];
        assert_eq!(*pid, 10);
        assert_eq!(overrun.process_name, "steam");
        assert_eq!(overrun.limit_bytes_per_second, 100_000);
        assert_eq!(overrun.measured_bytes_per_second, 200_000);
        assert_eq!(overrun.direction, RuleDirection::Download);
        assert_eq!(last.over_download.get(&10), Some(&200_000));
        // No second event while it stays over.
        let again = watch.sample(&[p.clone()], 1.0, now);
        assert!(again.overruns.is_empty());
        assert_eq!(again.over_download.get(&10), Some(&200_000));
        // Under the limit for 10 seconds clears it, and going over again records once more.
        let calm = limited(100_000, 50_000);
        for _ in 0..10 {
            let s = watch.sample(&[calm.clone()], 1.0, now);
            assert!(s.over_download.is_empty());
        }
        let mut fired = false;
        for _ in 0..12 {
            if !watch.sample(&[p.clone()], 1.0, now).overruns.is_empty() {
                fired = true;
            }
        }
        assert!(fired);
    }

    #[test]
    fn small_or_brief_overage_does_not_fire() {
        let mut watch = LimitWatch::new();
        let now = Utc::now();
        // 110% of the limit is within tolerance.
        for _ in 0..15 {
            let s = watch.sample(&[limited(100_000, 110_000)], 1.0, now);
            assert!(s.overruns.is_empty());
            assert!(s.over_download.is_empty());
        }
        // 200% for only 5 seconds isn't long enough.
        for _ in 0..5 {
            let s = watch.sample(&[limited(100_000, 200_000)], 1.0, now);
            assert!(s.overruns.is_empty());
        }
    }

    #[test]
    fn changing_the_limit_resets_the_track() {
        let mut watch = LimitWatch::new();
        let now = Utc::now();
        for _ in 0..9 {
            watch.sample(&[limited(100_000, 200_000)], 1.0, now);
        }
        // Limit changed: the sample it changed in doesn't count.
        let s = watch.sample(&[limited(200_000, 400_000)], 1.0, now);
        assert!(s.overruns.is_empty());
        for _ in 0..9 {
            let s = watch.sample(&[limited(200_000, 400_000)], 1.0, now);
            assert!(s.overruns.is_empty());
        }
        let mut last = watch.sample(&[limited(200_000, 400_000)], 1.0, now);
        if last.overruns.is_empty() {
            last = watch.sample(&[limited(200_000, 400_000)], 1.0, now);
        }
        assert_eq!(last.overruns.len(), 1);
        assert_eq!(last.overruns[0].0.limit_bytes_per_second, 200_000);
    }
}
