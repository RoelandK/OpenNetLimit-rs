//! Remembers the Applications table's sort column and direction across restarts, saved per user
//! in `process-sort.json` (OpenNetLimit 1.3.1 behaviour).

use crate::process_view::{SortColumn, SortDirection};
use crate::settings;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const FILE_NAME: &str = "process-sort.json";
const LEGACY_FILE_NAME: &str = "process-sort.txt";

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct SortFile {
    column: String,
    direction: String,
}

fn sort_path() -> PathBuf {
    settings::settings_file(FILE_NAME)
}

fn column_name(column: SortColumn) -> &'static str {
    match column {
        SortColumn::Name => "name",
        SortColumn::Pid => "pid",
        SortColumn::Download => "download",
        SortColumn::Upload => "upload",
        SortColumn::TotalDown => "total_down",
        SortColumn::TotalUp => "total_up",
    }
}

fn direction_name(direction: SortDirection) -> &'static str {
    match direction {
        SortDirection::Ascending => "asc",
        SortDirection::Descending => "desc",
    }
}

fn parse_column(text: &str) -> Option<SortColumn> {
    match text.trim().to_ascii_lowercase().as_str() {
        "name" => Some(SortColumn::Name),
        "pid" => Some(SortColumn::Pid),
        "download" => Some(SortColumn::Download),
        "upload" => Some(SortColumn::Upload),
        "total_down" | "totaldown" => Some(SortColumn::TotalDown),
        "total_up" | "totalup" => Some(SortColumn::TotalUp),
        _ => None,
    }
}

fn parse_direction(text: &str) -> Option<SortDirection> {
    match text.trim().to_ascii_lowercase().as_str() {
        "asc" | "ascending" => Some(SortDirection::Ascending),
        "desc" | "descending" => Some(SortDirection::Descending),
        _ => None,
    }
}

fn parse_file(file: &SortFile) -> Option<(SortColumn, SortDirection)> {
    Some((parse_column(&file.column)?, parse_direction(&file.direction)?))
}

/// Loads the saved sort choice, or `None` when there is no usable file (callers fall back to
/// download speed, descending).
pub fn load() -> Option<(SortColumn, SortDirection)> {
    let path = sort_path();
    if let Some(file) = settings::read_json::<SortFile>(&path) {
        return parse_file(&file);
    }
    if !path.exists() {
        let legacy = settings::settings_file(LEGACY_FILE_NAME);
        if let Ok(text) = std::fs::read_to_string(&legacy) {
            let parsed = parse_legacy(&text);
            if let Some((column, direction)) = parsed {
                save(column, direction);
                let _ = std::fs::remove_file(legacy);
            }
            return parsed;
        }
    }
    None
}

fn parse_legacy(text: &str) -> Option<(SortColumn, SortDirection)> {
    let mut parts = text.split_whitespace();
    let column = parse_column(parts.next()?)?;
    let direction = parse_direction(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((column, direction))
}

pub fn save(column: SortColumn, direction: SortDirection) {
    let file = SortFile {
        column: column_name(column).to_string(),
        direction: direction_name(direction).to_string(),
    };
    settings::write_json_best_effort(&sort_path(), &file);
    let _ = std::fs::remove_file(settings::settings_file(LEGACY_FILE_NAME));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_column_and_direction_round_trips_through_json() {
        let columns = [
            SortColumn::Name,
            SortColumn::Pid,
            SortColumn::Download,
            SortColumn::Upload,
            SortColumn::TotalDown,
            SortColumn::TotalUp,
        ];
        for column in columns {
            for direction in [SortDirection::Ascending, SortDirection::Descending] {
                let file = SortFile {
                    column: column_name(column).to_string(),
                    direction: direction_name(direction).to_string(),
                };
                let json = serde_json::to_string(&file).unwrap();
                let back: SortFile = serde_json::from_str(&json).unwrap();
                assert_eq!(parse_file(&back), Some((column, direction)), "{json}");
            }
        }
    }

    #[test]
    fn parse_accepts_variants_and_ignores_bad_files() {
        assert_eq!(parse_legacy("  NAME   Asc\n"), Some((SortColumn::Name, SortDirection::Ascending)));
        assert_eq!(parse_legacy("totaldown desc"), Some((SortColumn::TotalDown, SortDirection::Descending)));
        assert_eq!(parse_legacy("upload ascending"), Some((SortColumn::Upload, SortDirection::Ascending)));
        for bad in ["", "download", "bogus asc", "download sideways", "download asc extra"] {
            assert_eq!(parse_legacy(bad), None, "{bad:?}");
        }
        let parsed = parse_file(&SortFile {
            column: "  Download ".into(),
            direction: " DESC ".into(),
        });
        assert_eq!(parsed, Some((SortColumn::Download, SortDirection::Descending)));
        assert_eq!(
            parse_file(&SortFile {
                column: "bogus".into(),
                direction: "asc".into(),
            }),
            None
        );
    }
}
