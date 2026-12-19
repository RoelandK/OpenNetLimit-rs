/// Reads a truthy environment-style switch: "1", "true", "yes" or "on" (any case).
pub fn is_enabled(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true") | Some("yes") | Some("on")
    )
}
