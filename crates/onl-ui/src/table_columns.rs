//! Resizable column widths for the Applications table, saved per user next to the other UI
//! settings (`process-columns.txt`). The first column (expand toggle) and last (Block) keep
//! small bounds; every divider in the header can be dragged and double-clicked to reset.

use crate::settings;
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

const FILE_NAME: &str = "process-columns.txt";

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
        let Ok(text) = std::fs::read_to_string(columns_path()) else {
            return Self::default();
        };
        Self::parse(&text).unwrap_or_default()
    }

    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty());
        let customized = match parts.next()? {
            "custom" => true,
            "default" => false,
            _ => return None,
        };
        let mut widths = [0.0f32; COLUMN_COUNT];
        for (index, slot) in widths.iter_mut().enumerate() {
            let value: f32 = parts.next()?.parse().ok()?;
            if !value.is_finite() {
                return None;
            }
            *slot = clamp_width(index, value);
        }
        if parts.next().is_some() {
            return None;
        }
        Some(Self { widths, customized })
    }

    pub fn save(&self) {
        let mut text = String::from(if self.customized { "custom" } else { "default" });
        for width in self.widths {
            text.push(',');
            text.push_str(&format!("{width:.1}"));
        }
        let path = columns_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, text);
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
        let mut text = String::from("custom");
        for width in columns.widths {
            text.push(',');
            text.push_str(&format!("{width:.1}"));
        }
        let parsed = ProcessColumns::parse(&text).unwrap();
        assert!(parsed.customized);
        assert_eq!(parsed.widths, columns.widths);
        let mut default_text = String::from("default");
        for width in DEFAULT_WIDTHS {
            default_text.push(',');
            default_text.push_str(&format!("{width:.1}"));
        }
        let defaults = ProcessColumns::parse(&default_text).unwrap();
        assert!(!defaults.customized);
        assert_eq!(defaults.widths, DEFAULT_WIDTHS);
        // A marker without widths, or garbage, is ignored.
        assert!(ProcessColumns::parse("default").is_none());
        assert!(ProcessColumns::parse("garbage").is_none());
        assert!(ProcessColumns::parse("custom,1,2,3").is_none());
        assert!(ProcessColumns::parse("custom,1,2,3,4,5,6,7,8,9,NaN").is_none());
        assert!(ProcessColumns::parse("").is_none());
        // Out-of-range values are clamped when read.
        let clamped = ProcessColumns::parse("custom,999,999,999,999,999,999,999,999,999,999").unwrap();
        assert_eq!(clamped.widths, MAX_WIDTHS);
    }
}
