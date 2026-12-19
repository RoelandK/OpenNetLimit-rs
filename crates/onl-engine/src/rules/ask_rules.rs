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
        Ok(rule)
    }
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
}
