use onl_core::models::{AskAnswer, AskChoice, AskPrompt, BandwidthRule, RuleAction, RuleDirection};

/// The rule an answer in Ask mode adds.
pub struct AskRules;

impl AskRules {
    /// A rule on the program by name and path, so another program going by the same name is
    /// still asked about. Not for `AskChoice::AllowOnce`, which adds no rule.
    pub fn rule_for(prompt: &AskPrompt, answer: &AskAnswer) -> Result<BandwidthRule, String> {
        let use_wildcard = answer.use_wildcard_path
            && prompt
                .suggested_wildcard_path
                .as_deref()
                .is_some_and(|path| !path.trim().is_empty());
        let target_path = if use_wildcard {
            prompt.suggested_wildcard_path.clone()
        } else {
            prompt
                .process_path
                .as_deref()
                .filter(|path| !path.trim().is_empty())
                .map(str::to_string)
        };
        let publisher_filter = match answer
            .publisher_filter
            .as_deref()
            .map(str::trim)
            .filter(|publisher| !publisher.is_empty())
        {
            Some(publisher) => Some(publisher.to_string()),
            None if use_wildcard => prompt
                .verified_publisher
                .as_deref()
                .map(str::trim)
                .filter(|publisher| !publisher.is_empty())
                .map(str::to_string),
            None => None,
        };

        let mut rule = BandwidthRule {
            name: prompt.process_name.clone(),
            process_name: Some(prompt.process_name.clone()),
            process_path: target_path,
            publisher_filter,
            direction: RuleDirection::Both,
            ..Default::default()
        };
        match answer.choice {
            AskChoice::Allow => rule.action = RuleAction::Allow,
            AskChoice::Block => rule.action = RuleAction::Block,
            AskChoice::Limit => {
                let download = answer.download_bytes_per_second.max(0);
                let upload = answer.upload_bytes_per_second.max(0);
                if download == 0 && upload == 0 {
                    return Err("Give a download or upload limit, or choose Allow.".to_string());
                }
                rule.action = RuleAction::Limit;
                rule.download_bytes_per_second = download;
                rule.upload_bytes_per_second = upload;
            }
            AskChoice::AllowOnce => return Err(format!("{:?} adds no rule.", answer.choice)),
        }
        Ok(rule)
    }

    /// The path Ask mode offers for a program whose own path won't be the same next time:
    /// - a signed updater in a user's or Windows' temp folder gets the whole temp folder (`\*`),
    ///   only when a publisher is known, since any program can put a file there;
    /// - versioned folders (e.g. `app-1.2.3`, `131.0.6778.205`, MSIX package folders) get a
    ///   wildcard segment.
    pub fn suggest_for_ask(process_path: Option<&str>, publisher: Option<&str>) -> Option<String> {
        let path = process_path.unwrap_or("");
        if let Some(temp) = temp_folder_of(path) {
            return publisher
                .filter(|p| !p.trim().is_empty())
                .map(|_| format!("{temp}\\*"));
        }
        suggest_wildcard_path(path)
    }
}

/// Matches the original's temp-folder regex:
/// `^[A-Z]:\\(?:.+?\\AppData\\Local\\Temp|Windows\\(?:System)?Temp)(?=\\[^\\])`.
fn temp_folder_of(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() < 5
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        return None;
    }
    let lower = path.to_ascii_lowercase();
    let has_child = |end: usize| {
        bytes.get(end) == Some(&b'\\')
            && bytes.get(end + 1).is_some_and(|next| *next != b'\\')
    };

    // Root Windows\Temp and Windows\SystemTemp.
    for root_marker in ["\\windows\\systemtemp", "\\windows\\temp"] {
        if lower[2..].starts_with(root_marker) {
            let end = 2 + root_marker.len();
            if has_child(end) {
                return Some(path[..end].to_string());
            }
        }
    }

    // Any ...\AppData\Local\Temp with a segment before AppData.
    const APPDATA_TEMP: &str = "\\appdata\\local\\temp";
    let mut search_from = 0;
    while let Some(relative) = lower[search_from..].find(APPDATA_TEMP) {
        let index = search_from + relative;
        if index > 3 {
            let end = index + APPDATA_TEMP.len();
            if has_child(end) {
                return Some(path[..end].to_string());
            }
        }
        search_from = index + 1;
    }
    None
}

fn suggest_wildcard_path(process_path: &str) -> Option<String> {
    if process_path.trim().is_empty() {
        return None;
    }
    let trimmed = process_path.trim();
    if trimmed.contains('*') || trimmed.contains('?') {
        return None;
    }
    let sep = if trimmed.contains('\\') { '\\' } else { '/' };
    let segments: Vec<&str> = trimmed.split(['\\', '/']).collect();
    if segments.len() < 3 {
        return None;
    }
    let mut changed = false;
    let mut out: Vec<String> = segments.iter().map(|s| s.to_string()).collect();
    // Skip index 0 (drive/root) and last index (executable filename).
    for i in 1..segments.len() - 1 {
        let seg = segments[i];
        if seg.is_empty() {
            continue;
        }
        if let Some(msix) = msix_wildcard(seg) {
            out[i] = msix;
            changed = true;
            continue;
        }
        if let Some(prefix) = versioned_prefix(seg) {
            out[i] = format!("{prefix}*");
            changed = true;
            continue;
        }
        if is_pure_version(seg) {
            out[i] = "*".to_string();
            changed = true;
        }
    }
    changed.then(|| out.join(&sep.to_string()))
}

/// MSIX / WindowsApps folder: `PackageName_1.2.3.4_x64__publisherHash`.
fn msix_wildcard(seg: &str) -> Option<String> {
    let (before_pub, pub_hash) = seg.rsplit_once("__")?;
    if pub_hash.len() != 13 || !pub_hash.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let (before_platform, platform) = before_pub.rsplit_once('_')?;
    if platform.is_empty() || !platform.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let (package, version) = before_platform.rsplit_once('_')?;
    if package.is_empty()
        || !package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let parts: Vec<&str> = version.split('.').collect();
    if !(2..=5).contains(&parts.len())
        || !parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(format!("{package}_*__{pub_hash}"))
}

fn versioned_prefix(seg: &str) -> Option<String> {
    // Longest first so "version" wins over "v" and "release" over "rel".
    const PREFIXES: &[&str] = &["version", "release", "build", "app", "ver", "rel", "v"];
    let lower = seg.to_ascii_lowercase();
    for prefix in PREFIXES {
        if !lower.starts_with(prefix) {
            continue;
        }
        let after = &lower[prefix.len()..];
        let separator_len = match after.as_bytes().first() {
            Some(b'-' | b'_' | b'.') => 1,
            _ => 0,
        };
        let rest = &after[separator_len..];
        if rest.starts_with(|c: char| c.is_ascii_digit()) && is_version_like(rest) {
            let end = prefix.len() + separator_len;
            return Some(seg[..end].to_string());
        }
    }
    None
}

/// Matches `\d+(?:\.\d+)+(?:[-_.][A-Za-z0-9]+)*`.
fn is_version_like(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    let mut dot_groups = 0;
    while i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
        i += 1;
        while i < len && bytes[i].is_ascii_digit() {
            i += 1;
        }
        dot_groups += 1;
    }
    if dot_groups < 1 {
        return false;
    }
    while i < len {
        if !matches!(bytes[i], b'-' | b'.' | b'_') {
            return false;
        }
        i += 1;
        let start = i;
        while i < len && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    true
}

/// Matches `\d+(?:\.\d+){1,4}(?:[-_.][A-Za-z0-9]+)?`.
fn is_pure_version(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    let mut dot_groups = 0;
    while i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
        i += 1;
        while i < len && bytes[i].is_ascii_digit() {
            i += 1;
        }
        dot_groups += 1;
    }
    if !(1..=4).contains(&dot_groups) {
        return false;
    }
    if i == len {
        return true;
    }
    if !matches!(bytes[i], b'-' | b'.' | b'_') {
        return false;
    }
    i += 1;
    i < len && bytes[i..].iter().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt() -> AskPrompt {
        AskPrompt {
            process_name: "newapp".into(),
            process_path: Some(r"C:\Apps\newapp.exe".into()),
            ..Default::default()
        }
    }

    #[test]
    fn builds_rules_for_each_answer() {
        let allow = AskRules::rule_for(&prompt(), &AskAnswer { choice: AskChoice::Allow, ..Default::default() }).unwrap();
        assert_eq!(allow.action, RuleAction::Allow);
        assert_eq!(allow.process_name.as_deref(), Some("newapp"));
        assert_eq!(allow.process_path.as_deref(), Some(r"C:\Apps\newapp.exe"));

        let block = AskRules::rule_for(&prompt(), &AskAnswer { choice: AskChoice::Block, ..Default::default() }).unwrap();
        assert_eq!(block.action, RuleAction::Block);

        let limit = AskRules::rule_for(
            &prompt(),
            &AskAnswer { choice: AskChoice::Limit, download_bytes_per_second: 8192, upload_bytes_per_second: -5, ..Default::default() },
        )
        .unwrap();
        assert_eq!(limit.action, RuleAction::Limit);
        assert_eq!(limit.download_bytes_per_second, 8192);
        assert_eq!(limit.upload_bytes_per_second, 0);

        assert!(AskRules::rule_for(
            &prompt(),
            &AskAnswer { choice: AskChoice::Limit, download_bytes_per_second: 0, upload_bytes_per_second: 0, ..Default::default() },
        )
        .is_err());
        assert!(AskRules::rule_for(&prompt(), &AskAnswer { choice: AskChoice::AllowOnce, ..Default::default() }).is_err());
    }

    #[test]
    fn suggested_wildcard_covers_versioned_and_signed_temp_folders() {
        let versioned = r"C:\Program Files\Vendor\app-1.2.9165\app.exe";
        assert_eq!(
            AskRules::suggest_for_ask(Some(versioned), None).as_deref(),
            Some(r"C:\Program Files\Vendor\app-*\app.exe")
        );
        assert_eq!(AskRules::suggest_for_ask(Some(r"C:\Program Files\Vendor\app.exe"), None), None);
        assert_eq!(
            AskRules::suggest_for_ask(Some(r"C:\Users\me\AppData\Local\Temp\setup-1\updater.exe"), None),
            None,
            "an unsigned temp program can't cover the whole temp folder"
        );
        assert_eq!(
            AskRules::suggest_for_ask(Some(r"C:\Users\me\AppData\Local\Temp\setup-1\updater.exe"), Some("Contoso")).as_deref(),
            Some(r"C:\Users\me\AppData\Local\Temp\*")
        );
        assert_eq!(
            AskRules::suggest_for_ask(Some(r"C:\Windows\Temp\updater.exe"), Some("Contoso")).as_deref(),
            Some(r"C:\Windows\Temp\*")
        );
        assert_eq!(
            AskRules::suggest_for_ask(Some(r"C:\Windows\SystemTemp\updater.exe"), Some("Contoso")).as_deref(),
            Some(r"C:\Windows\SystemTemp\*")
        );
    }

    #[test]
    fn wildcard_suggestions_match_versioned_and_msix_folders() {
        let cases = [
            (r"C:\Users\me\AppData\Local\Discord\app-1.0.9165\Discord.exe", Some(r"C:\Users\me\AppData\Local\Discord\app-*\Discord.exe")),
            (r"C:\Users\me\AppData\Local\slack\app-4.41.97\slack.exe", Some(r"C:\Users\me\AppData\Local\slack\app-*\slack.exe")),
            (r"C:\Program Files\Google\Chrome\Application\131.0.6778.205\chrome.exe", Some(r"C:\Program Files\Google\Chrome\Application\*\chrome.exe")),
            (r"C:\Tools\mytool\v2.3.4\tool.exe", Some(r"C:\Tools\mytool\v*\tool.exe")),
            (
                r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe",
                Some(r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_*__8wekyb3d8bbwe\WindowsTerminal.exe"),
            ),
            (r"C:\Program Files\Mozilla Firefox\firefox.exe", None),
            (r"C:\Users\me\AppData\Local\Discord\app-*\Discord.exe", None),
            (r"C:\app-1.2.3.exe", None),
            (r"C:\Tools\mytool\1.foo\tool.exe", None),
        ];
        for (input, expected) in cases {
            assert_eq!(AskRules::suggest_for_ask(Some(input), None).as_deref(), expected, "{input}");
        }
        assert_eq!(AskRules::suggest_for_ask(None, None), None);
        assert_eq!(AskRules::suggest_for_ask(Some(""), None), None);
    }

    #[test]
    fn rule_uses_prompt_suggestion_and_attaches_publisher_filter() {
        let path = r"C:\Users\me\AppData\Local\Discord\app-1.0.9165\Discord.exe";
        let prompt = AskPrompt {
            process_name: "Discord".into(),
            process_path: Some(path.into()),
            suggested_wildcard_path: Some(r"C:\Users\me\AppData\Local\Discord\app-*\Discord.exe".into()),
            verified_publisher: Some("Discord Inc.".into()),
            ..Default::default()
        };
        let wildcard = AskRules::rule_for(
            &prompt,
            &AskAnswer { choice: AskChoice::Allow, use_wildcard_path: true, ..Default::default() },
        )
        .unwrap();
        assert_eq!(wildcard.process_path.as_deref(), Some(r"C:\Users\me\AppData\Local\Discord\app-*\Discord.exe"));
        assert_eq!(wildcard.publisher_filter.as_deref(), Some("Discord Inc."));

        // Exact path keeps no forced publisher constraint unless the answer names one.
        let exact = AskRules::rule_for(
            &prompt,
            &AskAnswer { choice: AskChoice::Allow, use_wildcard_path: false, ..Default::default() },
        )
        .unwrap();
        assert_eq!(exact.process_path.as_deref(), Some(path));
        assert_eq!(exact.publisher_filter, None);

        let explicit = AskRules::rule_for(
            &prompt,
            &AskAnswer {
                choice: AskChoice::Block,
                publisher_filter: Some("  Contoso  ".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(explicit.process_path.as_deref(), Some(path));
        assert_eq!(explicit.publisher_filter.as_deref(), Some("Contoso"));
    }

    #[test]
    fn signed_temp_updater_rule_covers_temp_folder_with_publisher() {
        let updater = AskPrompt {
            process_name: "updater".into(),
            process_path: Some(r"C:\Users\me\AppData\Local\Temp\setup-1\updater.exe".into()),
            suggested_wildcard_path: Some(r"C:\Users\me\AppData\Local\Temp\*".into()),
            verified_publisher: Some("Contoso".into()),
            ..Default::default()
        };
        let rule = AskRules::rule_for(
            &updater,
            &AskAnswer { choice: AskChoice::Allow, use_wildcard_path: true, ..Default::default() },
        )
        .unwrap();
        assert_eq!(rule.process_path.as_deref(), Some(r"C:\Users\me\AppData\Local\Temp\*"));
        assert_eq!(rule.publisher_filter.as_deref(), Some("Contoso"));

        // With no suggestion (unsigned temp program) the answer still only covers its own path.
        let unsigned = AskPrompt {
            process_name: "updater".into(),
            process_path: Some(r"C:\Users\me\AppData\Local\Temp\setup-1\updater.exe".into()),
            suggested_wildcard_path: None,
            verified_publisher: None,
            ..Default::default()
        };
        let own = AskRules::rule_for(
            &unsigned,
            &AskAnswer {
                choice: AskChoice::Allow,
                use_wildcard_path: true,
                publisher_filter: Some("Contoso".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(own.process_path.as_deref(), Some(r"C:\Users\me\AppData\Local\Temp\setup-1\updater.exe"));
        assert_eq!(own.publisher_filter.as_deref(), Some("Contoso"));
    }
}
