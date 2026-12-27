//! Remembers the Applications table's sort column and direction across restarts, saved per user
//! in `process-sort.txt` (OpenNetLimit 1.3.1 behaviour).

use crate::process_view::{SortColumn, SortDirection};
use crate::settings;
use std::path::PathBuf;

const FILE_NAME: &str = "process-sort.txt";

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

/// Loads the saved sort choice, or `None` when there is no usable file (callers fall back to
/// download speed, descending).
pub fn load() -> Option<(SortColumn, SortDirection)> {
    let text = std::fs::read_to_string(sort_path()).ok()?;
    parse(&text)
}

fn parse(text: &str) -> Option<(SortColumn, SortDirection)> {
    let mut parts = text.split_whitespace();
    let column = match parts.next()?.to_ascii_lowercase().as_str() {
        "name" => SortColumn::Name,
        "pid" => SortColumn::Pid,
        "download" => SortColumn::Download,
        "upload" => SortColumn::Upload,
        "total_down" | "totaldown" => SortColumn::TotalDown,
        "total_up" | "totalup" => SortColumn::TotalUp,
        _ => return None,
    };
    let direction = match parts.next()?.to_ascii_lowercase().as_str() {
        "asc" | "ascending" => SortDirection::Ascending,
        "desc" | "descending" => SortDirection::Descending,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((column, direction))
}

pub fn save(column: SortColumn, direction: SortDirection) {
    let path = sort_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, format!("{} {}\n", column_name(column), direction_name(direction)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_column_and_direction_round_trips_through_text() {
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
                let text = format!("{} {}\n", column_name(column), direction_name(direction));
                assert_eq!(parse(&text), Some((column, direction)), "{text:?}");
            }
        }
    }

    #[test]
    fn parse_accepts_variants_and_ignores_bad_files() {
        assert_eq!(parse("  NAME   Asc\n"), Some((SortColumn::Name, SortDirection::Ascending)));
        assert_eq!(parse("totaldown desc"), Some((SortColumn::TotalDown, SortDirection::Descending)));
        assert_eq!(parse("upload ascending"), Some((SortColumn::Upload, SortDirection::Ascending)));
        for bad in ["", "download", "bogus asc", "download sideways", "download asc extra"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
