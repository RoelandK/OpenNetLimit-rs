/// The engine names processes the way Windows does, without ".exe" ("steam"). Rules and alerts
/// store names in that form, so "steam.exe" typed in the CLI, the REST API or an import matches.
pub fn normalize_process_name(name: Option<&str>) -> Option<String> {
    let trimmed = name?.trim();
    if trimmed.len() > 4 && trimmed[trimmed.len() - 4..].eq_ignore_ascii_case(".exe") {
        Some(trimmed[..trimmed.len() - 4].to_string())
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_exe_suffix() {
        assert_eq!(normalize_process_name(Some("steam.exe")).as_deref(), Some("steam"));
        assert_eq!(normalize_process_name(Some("  Steam.EXE ")).as_deref(), Some("Steam"));
        assert_eq!(normalize_process_name(Some("svchost")).as_deref(), Some("svchost"));
        assert_eq!(normalize_process_name(Some(".exe")).as_deref(), Some(".exe"));
        assert_eq!(normalize_process_name(None), None);
    }
}
