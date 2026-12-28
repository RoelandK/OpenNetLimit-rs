//! Resizable column widths for the Applications table, saved per user next to the other UI
//! settings (`process-columns.json`). The first column (expand toggle) and last (Block) keep
//! small bounds; every divider in the header can be dragged and double-clicked to reset.

use crate::settings;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const COLUMN_COUNT: usize = 10;
pub const COL_EXPAND: usize = 0;
pub const COL_NAME: usize = 1;
pub const COL_PID: usize = 2;
pub const COL_DOWN: usize = 3;
pub const COL_UP: usize = 4;
pub const COL_TOTAL_DOWN: usize = 5;
pub const COL_TOTAL_UP: usize = 6;
pub const COL_LIMIT: usize = 7;
pub const COL_PRIORITY: usize = 8;
pub const COL_BLOCK: usize = 9;

/// The narrowest each column may be dragged to (the WPF DataGrid's own MinWidths where it had
/// them: 130 for Total Down, 170 for Limit, 96 for Priority, 84 for Block).
pub const MIN_WIDTHS: [f32; COLUMN_COUNT] = [30.0, 120.0, 46.0, 84.0, 84.0, 112.0, 84.0, 170.0, 96.0, 84.0];
pub const MAX_WIDTHS: [f32; COLUMN_COUNT] = [44.0, 760.0, 140.0, 220.0, 220.0, 240.0, 240.0, 420.0, 220.0, 160.0];

/// The designed widths. The name column stretches to fill spare room until the user resizes a
/// column; the sum (1010 px) fits the default 1120 px window without a horizontal scrollbar.
pub const DEFAULT_WIDTHS: [f32; COLUMN_COUNT] = [32.0, 196.0, 52.0, 88.0, 88.0, 112.0, 88.0, 172.0, 98.0, 84.0];

const FILE_NAME: &str = "process-columns.json";
const LEGACY_FILE_NAME: &str = "process-columns.txt";

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct ColumnsFile {
    customized: bool,
    widths: Vec<f32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcessColumns {
    pub widths: [f32; COLUMN_COUNT],
    /// Once the user resizes a column, their widths replace the default layout: the name column
    /// no longer stretches to fill the window, and a horizontal scrollbar appears when the
    /// columns need more room than the window has.
    pub customized: bool,
}

impl Default for ProcessColumns {
    fn default() -> Self {
        Self {
            widths: DEFAULT_WIDTHS,
            customized: false,
        }
    }
}

fn columns_path() -> PathBuf {
    settings::settings_file(FILE_NAME)
}

fn clamp_width(index: usize, value: f32) -> f32 {
    value.clamp(MIN_WIDTHS[index], MAX_WIDTHS[index])
}

impl ProcessColumns {
    /// Loads the saved widths, ignoring a missing or malformed file (falling back to defaults).
    pub fn load() -> Self {
        let path = columns_path();
        if let Some(file) = settings::read_json::<ColumnsFile>(&path) {
            return Self::from_file(&file).unwrap_or_default();
        }
        if !path.exists() {
            let legacy = settings::settings_file(LEGACY_FILE_NAME);
            if let Ok(text) = std::fs::read_to_string(&legacy) {
                if let Some(columns) = Self::parse_legacy(&text) {
                    columns.save();
                    let _ = std::fs::remove_file(legacy);
                    return columns;
                }
            }
        }
        Self::default()
    }

    fn from_file(file: &ColumnsFile) -> Option<Self> {
        if file.widths.len() != COLUMN_COUNT {
            return None;
        }
        let mut widths = [0.0f32; COLUMN_COUNT];
        for (index, value) in file.widths.iter().copied().enumerate() {
            if !value.is_finite() {
                return None;
            }
            widths[index] = clamp_width(index, value);
        }
        Some(Self {
            widths,
            customized: file.customized,
        })
    }

    fn parse_legacy(text: &str) -> Option<Self> {
        let mut parts = text.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty());
        let customized = match parts.next()? {
            "custom" => true,
            "default" => false,
            _ => return None,
        };
        let mut widths = Vec::with_capacity(COLUMN_COUNT);
        for _ in 0..COLUMN_COUNT {
            let value: f32 = parts.next()?.parse().ok()?;
            if !value.is_finite() {
                return None;
            }
            widths.push(value);
        }
        if parts.next().is_some() {
            return None;
        }
        Self::from_file(&ColumnsFile {
            customized,
            widths,
        })
    }

    fn to_file(&self) -> ColumnsFile {
        ColumnsFile {
            customized: self.customized,
            widths: self.widths.to_vec(),
        }
    }

    pub fn save(&self) {
        let path = columns_path();
        settings::write_json_best_effort(&path, &self.to_file());
        let _ = std::fs::remove_file(settings::settings_file(LEGACY_FILE_NAME));
    }

    /// Puts every column back to its designed width.
    pub fn reset(&mut self) {
        *self = Self::default();
        self.save();
    }

    /// The widths to draw with for a table area `available` wide, and the total table width. A
    /// default layout lets the name column take the spare room (or give way down to its minimum
    /// before a scrollbar is needed); a customised layout uses the saved widths as they are.
    pub fn effective(&self, available: f32) -> ([f32; COLUMN_COUNT], f32) {
        let mut widths = self.widths;
        if !self.customized {
            let others: f32 = widths
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != COL_NAME)
                .map(|(_, width)| *width)
                .sum();
            let name = (available - others).clamp(MIN_WIDTHS[COL_NAME], MAX_WIDTHS[COL_NAME]);
            widths[COL_NAME] = name;
            let total = (others + name).max(available);
            return (widths, total);
        }
        let total: f32 = widths.iter().sum();
        (widths, total)
    }

    /// Applies a drag of `delta` pixels on the right edge of column `boundary`. The first drag
    /// freezes the stretched default layout into custom widths so the column follows the pointer.
    pub fn drag(&mut self, boundary: usize, delta: f32, available: f32) {
        if boundary >= COLUMN_COUNT - 1 || delta == 0.0 {
            return;
        }
        if !self.customized {
            let (effective, _) = self.effective(available);
            self.widths = effective;
            self.customized = true;
        }
        self.widths[boundary] = clamp_width(boundary, self.widths[boundary] + delta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(widths: &[f32; COLUMN_COUNT]) -> f32 {
        widths.iter().sum()
    }

    #[test]
    fn defaults_fit_the_designed_window_and_name_stretches() {
        let columns = ProcessColumns::default();
        assert!(!columns.customized);
        assert!(sum(&DEFAULT_WIDTHS) <= 1020.0);
        // Even squeezed to their minimums, the columns still fit a 1120 px window's table area.
        assert!(sum(&MIN_WIDTHS) <= 940.0);
        // Wide window: spare room goes to the Name column and the table fills the area.
        let (wide, total) = columns.effective(1100.0);
        assert!((total - 1100.0).abs() < 0.01);
        assert!(wide[COL_NAME] > DEFAULT_WIDTHS[COL_NAME]);
        assert_eq!(wide[COL_PID], DEFAULT_WIDTHS[COL_PID]);
        // Narrow window: Name gives way down to its minimum before a scrollbar is needed.
        let (narrow, total) = columns.effective(900.0);
        assert_eq!(narrow[COL_NAME], MIN_WIDTHS[COL_NAME]);
        assert!(total > 900.0, "columns need a scrollbar when even the minimums don't fit");
        // The sum of the defaults fits 1040 px with room to spare.
        assert_eq!(sum(&DEFAULT_WIDTHS), 1010.0);
        // Every default is inside its own allowed range (so a saved layout round-trips exactly).
        for i in 0..COLUMN_COUNT {
            assert!(DEFAULT_WIDTHS[i] >= MIN_WIDTHS[i] && DEFAULT_WIDTHS[i] <= MAX_WIDTHS[i], "column {i}");
        }
    }

    #[test]
    fn first_drag_materializes_stretch_then_resizes_only_that_column() {
        let mut columns = ProcessColumns::default();
        let (before, _) = columns.effective(1100.0);
        let stretched_name = before[COL_NAME];
        assert!(stretched_name > DEFAULT_WIDTHS[COL_NAME]);

        columns.drag(COL_DOWN, 20.0, 1100.0);
        assert!(columns.customized);
        assert_eq!(columns.widths[COL_DOWN], DEFAULT_WIDTHS[COL_DOWN] + 20.0);
        assert_eq!(columns.widths[COL_NAME], stretched_name);
        // Other columns untouched.
        assert_eq!(columns.widths[COL_PID], DEFAULT_WIDTHS[COL_PID]);

        // Dragging the Name divider shrinks it directly now.
        columns.drag(COL_NAME, -30.0, 1100.0);
        assert_eq!(columns.widths[COL_NAME], stretched_name - 30.0);

        // Customized widths no longer stretch: effective equals stored and can scroll.
        let (after, total) = columns.effective(1100.0);
        assert_eq!(after, columns.widths);
        assert!((total - sum(&columns.widths)).abs() < 0.01);
    }

    #[test]
    fn drags_clamp_to_minimum_and_maximum() {
        let mut columns = ProcessColumns::default();
        columns.drag(COL_LIMIT, -10_000.0, 1100.0);
        assert_eq!(columns.widths[COL_LIMIT], MIN_WIDTHS[COL_LIMIT]);
        columns.drag(COL_PID, 10_000.0, 1100.0);
        assert_eq!(columns.widths[COL_PID], MAX_WIDTHS[COL_PID]);
        // The last column has no right-hand divider to drag, and a zero drag changes nothing.
        let before = columns.widths;
        columns.drag(COLUMN_COUNT - 1, 50.0, 1100.0);
        columns.drag(COL_NAME, 0.0, 1100.0);
        assert_eq!(columns.widths, before);
    }

    #[test]
    fn parse_save_round_trip_and_bad_files_fall_back() {
        let mut columns = ProcessColumns {
            widths: DEFAULT_WIDTHS,
            customized: true,
        };
        columns.widths[COL_DOWN] = 131.5;
        columns.widths[COL_LIMIT] = 210.0;
        let json = serde_json::to_string(&columns.to_file()).unwrap();
        let file: ColumnsFile = serde_json::from_str(&json).unwrap();
        let parsed = ProcessColumns::from_file(&file).unwrap();
        assert!(parsed.customized);
        assert_eq!(parsed.widths, columns.widths);

        let defaults = ProcessColumns::from_file(&ColumnsFile {
            customized: false,
            widths: DEFAULT_WIDTHS.to_vec(),
        })
        .unwrap();
        assert!(!defaults.customized);
        assert_eq!(defaults.widths, DEFAULT_WIDTHS);

        // Legacy text files still migrate when the JSON is missing.
        let mut text = String::from("custom");
        for width in columns.widths {
            text.push(',');
            text.push_str(&format!("{width:.1}"));
        }
        let migrated = ProcessColumns::parse_legacy(&text).unwrap();
        assert!(migrated.customized);
        assert_eq!(migrated.widths, columns.widths);
        let mut default_text = String::from("default");
        for width in DEFAULT_WIDTHS {
            default_text.push(',');
            default_text.push_str(&format!("{width:.1}"));
        }
        assert_eq!(ProcessColumns::parse_legacy(&default_text).unwrap().widths, DEFAULT_WIDTHS);

        // A missing or wrong number of widths, or garbage, falls back to defaults.
        assert!(ProcessColumns::parse_legacy("default").is_none());
        assert!(ProcessColumns::parse_legacy("garbage").is_none());
        assert!(ProcessColumns::parse_legacy("custom,1,2,3").is_none());
        assert!(ProcessColumns::parse_legacy("custom,1,2,3,4,5,6,7,8,9,NaN").is_none());
        assert!(ProcessColumns::from_file(&ColumnsFile { customized: true, widths: vec![100.0; 3] }).is_none());
        // Out-of-range values are clamped when read.
        let clamped = ProcessColumns::from_file(&ColumnsFile {
            customized: true,
            widths: vec![999.0; COLUMN_COUNT],
        })
        .unwrap();
        assert_eq!(clamped.widths, MAX_WIDTHS);
    }
}
