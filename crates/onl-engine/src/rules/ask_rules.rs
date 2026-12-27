use onl_core::models::{AskAnswer, AskChoice, AskPrompt, BandwidthRule, RuleAction, RuleDirection};

/// The rule an answer in Ask mode adds.
pub struct AskRules;

impl AskRules {
    /// A rule on the program by name and path, so another program going by the same name is
    /// still asked about. Not for `AskChoice::AllowOnce`, which adds no rule.
    pub fn rule_for(prompt: &AskPrompt, answer: &AskAnswer) -> Result<BandwidthRule, String> {
        let mut rule = BandwidthRule {
            name: prompt.process_name.clone(),
            process_name: Some(prompt.process_name.clone()),
            process_path: prompt
                .process_path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string),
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
        if answer.use_wildcard_path {
            if let Some(path) = Self::suggest_for_ask(prompt.process_path.as_deref(), answer.publisher_filter.as_deref()) {
                rule.process_path = Some(path);
            }
        }
        Ok(rule)
    }

    /// The path Ask mode offers for a program whose own path won't be the same next time:
    /// - a signed updater in a user's or Windows' temp folder gets the whole temp folder (`\*`),
    ///   only when a publisher is known, since any program can put a file there;
    /// - versioned folders (e.g. `app-1.2.3`, `131.0.6778.205`) get a wildcard segment.
    pub fn suggest_for_ask(process_path: Option<&str>, publisher: Option<&str>) -> Option<String> {
        let path = process_path?.trim();
        if path.is_empty() || path.contains('*') || path.contains('?') {
            return None;
        }
        if let Some(temp) = temp_folder_of(path) {
            return publisher
                .filter(|p| !p.trim().is_empty())
                .map(|_| format!("{temp}\\*"));
        }
        suggest_wildcard_path(path)
    }
}

fn temp_folder_of(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    if !(lower.len() > 3 && lower.as_bytes()[1] == b':' && lower.as_bytes()[2] == b'\\') {
        return None;
    }
    let segments: Vec<&str> = path.split('\\').collect();
    if segments.len() < 4 {
        return None;
    }
    let mut end: Option<usize> = None;
    for i in 0..segments.len() {
        let seg = segments[i].to_ascii_lowercase();
        if seg == "temp"
            && (i >= 4
                && segments[i - 1].eq_ignore_ascii_case("local")
                && segments[i - 2].eq_ignore_ascii_case("appdata")
                || i >= 2 && segments[i - 1].eq_ignore_ascii_case("windows"))
        {
            end = Some(i);
            break;
        }
        if seg == "systemtemp" && i >= 2 && segments[i - 1].eq_ignore_ascii_case("windows") {
            end = Some(i);
            break;
        }
    }
    let end = end?;
    if end + 1 >= segments.len() {
        return None;
    }
    Some(segments[..=end].join("\\"))
}

fn suggest_wildcard_path(path: &str) -> Option<String> {
    let sep = if path.contains('\\') { '\\' } else { '/' };
    let segments: Vec<&str> = path.split(['\\', '/']).collect();
    if segments.len() < 3 {
        return None;
    }
    let mut changed = false;
    let mut out: Vec<String> = segments.iter().map(|s| s.to_string()).collect();
    for i in 1..segments.len() - 1 {
        let seg = segments[i];
        if seg.is_empty() {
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

fn versioned_prefix(seg: &str) -> Option<String> {
    const PREFIXES: &[&str] = &["version", "release", "app", "ver", "rel", "build", "v"];
    let lower = seg.to_ascii_lowercase();
    for prefix in PREFIXES {
        if !lower.starts_with(prefix) {
            continue;
        }
        let after = &lower[prefix.len()..];
        let (separator, rest) = match after.as_bytes().first() {
            Some(b'-' | b'_' | b'.') => (&after[..1], &after[1..]),
            _ => ("", after),
        };
        if rest.starts_with(|c: char| c.is_ascii_digit()) && is_version_like(rest) {
            return Some(format!("{prefix}{separator}"));
        }
    }
    None
}

fn is_version_like(text: &str) -> bool {
    let core = text.split(['-', '_']).next().unwrap_or(text);
    let mut parts = core.split('.');
    let first = parts.next().unwrap_or("");
    !first.is_empty()
        && first.chars().all(|c| c.is_ascii_digit())
        && parts.clone().count() >= 1
        && parts.all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric()))
}

fn is_pure_version(seg: &str) -> bool {
    let core = seg.split(['-', '_']).next().unwrap_or(seg);
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() >= 2
        && parts.len() <= 5
        && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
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

        let updater = AskPrompt {
            process_name: "updater".into(),
            process_path: Some(r"C:\Users\me\AppData\Local\Temp\setup-1\updater.exe".into()),
            ..Default::default()
        };
        let rule = AskRules::rule_for(
            &updater,
            &AskAnswer {
                choice: AskChoice::Allow,
                use_wildcard_path: true,
                publisher_filter: Some("Contoso".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rule.process_path.as_deref(), Some(r"C:\Users\me\AppData\Local\Temp\*"));
        // Without a publisher the answer still only covers its own path.
        let own = AskRules::rule_for(
            &updater,
            &AskAnswer { choice: AskChoice::Allow, use_wildcard_path: true, ..Default::default() },
        )
        .unwrap();
        assert_eq!(own.process_path.as_deref(), Some(r"C:\Users\me\AppData\Local\Temp\setup-1\updater.exe"));
    }
}
