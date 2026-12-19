//! Pure argument parsing and request-body builders shared with the command handlers, ported from
//! the `internal static` helpers in `Program.cs`.

use crate::jsonfmt::OrderedObject;
use crate::selftest::normalize_guid;
use crate::transport::escape_data_string;
use serde_json::Value;

/// `Program.GetArg`: the value after the first case-insensitive `name` token that has one.
pub fn get_arg(args: &[String], name: &str, default: Option<&str>) -> Option<String> {
    if args.len() >= 2 {
        for i in 0..args.len() - 1 {
            if args[i].eq_ignore_ascii_case(name) {
                return Some(args[i + 1].clone());
            }
        }
    }
    default.map(str::to_string)
}

/// `args.Contains(flag, StringComparer.OrdinalIgnoreCase)`.
pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a.eq_ignore_ascii_case(flag))
}

/// `TryKilobytes`: absent flag means 0; otherwise a whole number above 0 that fits in bytes.
pub fn try_kilobytes(args: &[String], flag: &str) -> Result<i64, String> {
    let Some(value) = get_arg(args, flag, None) else {
        return Ok(0);
    };
    let parsed = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse::<i64>().ok()
    } else {
        None
    };
    match parsed {
        Some(kb) if kb > 0 && kb <= i64::MAX / 1024 => Ok(kb),
        _ => Err(format!(
            "Error: {flag} value '{value}' is not a whole number of KB/s above 0"
        )),
    }
}

/// The whole-PC limit that `pc-limit set` asks for, from KB/s on the command line. A direction
/// left out has no limit.
pub fn pc_limit_body(args: &[String]) -> Result<OrderedObject, String> {
    let download = try_kilobytes(args, "--download")?;
    let upload = try_kilobytes(args, "--upload")?;
    if download == 0 && upload == 0 {
        return Err(
            "Error: give --download, --upload or both. To turn the limit off, run `onl pc-limit off`."
                .to_string(),
        );
    }
    let mut body = OrderedObject::new();
    body.insert("downloadBytesPerSecond", Value::from(download * 1024));
    body.insert("uploadBytesPerSecond", Value::from(upload * 1024));
    body.insert("includeLan", Value::from(has_flag(args, "--include-lan")));
    Ok(body)
}

/// The answer `ask answer <id> allow|once|block|limit` sends, with the limit's rates from KB/s.
pub fn ask_answer_body(args: &[String]) -> Result<OrderedObject, String> {
    if args.len() < 2 {
        return Err(
            "Error: give the prompt's id (from `onl ask`) and allow, once, block or limit."
                .to_string(),
        );
    }
    let Some(id) = normalize_guid(&args[0]) else {
        return Err(
            "Error: give the prompt's id (from `onl ask`) and allow, once, block or limit."
                .to_string(),
        );
    };
    let choice = match args[1].to_ascii_lowercase().as_str() {
        "allow" => "Allow",
        "once" | "allow-once" => "AllowOnce",
        "block" => "Block",
        "limit" => "Limit",
        _ => {
            return Err(format!(
                "Error: '{}' isn't an answer. Use allow, once, block or limit.",
                args[1]
            ))
        }
    };
    let mut body = OrderedObject::new();
    body.insert("id", Value::from(id));
    body.insert("choice", Value::from(choice));
    if choice != "Limit" {
        return Ok(body);
    }
    let download = try_kilobytes(args, "--download")?;
    let upload = try_kilobytes(args, "--upload")?;
    if download == 0 && upload == 0 {
        return Err("Error: a limit needs --download, --upload or both, in KB/s.".to_string());
    }
    body.insert("downloadBytesPerSecond", Value::from(download * 1024));
    body.insert("uploadBytesPerSecond", Value::from(upload * 1024));
    Ok(body)
}

/// What `rules add` puts the rule on: the app from `--process` or the Windows service from
/// `--service`. Exactly one must be given.
pub fn rule_target(args: &[String]) -> Result<OrderedObject, String> {
    let process = get_arg(args, "--process", None);
    let service = get_arg(args, "--service", None);
    if process.is_some() == service.is_some() {
        return Err("Error: give --process or --service (one of them)".to_string());
    }
    let mut body = OrderedObject::new();
    match service {
        Some(service) => body.insert("serviceName", Value::from(service)),
        None => body.insert("processName", Value::from(process.unwrap_or_default())),
    }
    Ok(body)
}

/// Puts the network a rule follows into its body: `--metered-only`, and one `--network` per
/// network name. Each name is taken whole, commas and all, since a Wi-Fi name can hold one.
pub fn add_network_condition(args: &[String], body: &mut OrderedObject) -> Result<(), String> {
    let mut networks: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if !args[i].eq_ignore_ascii_case("--network") {
            i += 1;
            continue;
        }
        let name = args.get(i + 1);
        let valid = match name {
            Some(n) => !n.trim().is_empty() && !n.starts_with("--"),
            None => false,
        };
        if !valid {
            return Err(
                "Error: --network needs the network's name as Windows shows it (in quotes when it has spaces)"
                    .to_string(),
            );
        }
        networks.push(name.unwrap().clone());
        i += 2;
    }
    if has_flag(args, "--metered-only") {
        body.insert("meteredOnly", Value::from(true));
    }
    if !networks.is_empty() {
        body.insert(
            "networkNames",
            Value::Array(networks.into_iter().map(Value::from).collect()),
        );
    }
    Ok(())
}

/// Parses a `long` the way `long.TryParse(string, out long)` does (integer style: optional
/// surrounding whitespace and sign).
fn parse_integer_i64(text: &str) -> Option<i64> {
    text.trim().parse::<i64>().ok()
}

fn parse_integer_i32(text: &str) -> Option<i32> {
    text.trim().parse::<i32>().ok()
}

/// Builds the `POST /api/v1/rules` body that `rules add` sends.
pub fn add_rule_body(args: &[String]) -> Result<OrderedObject, String> {
    let mut body = rule_target(args)?;

    if let Some(download) = get_arg(args, "--download", None) {
        let Some(value) = parse_integer_i64(&download) else {
            return Err(format!(
                "Error: --download value '{download}' is not a valid number"
            ));
        };
        body.insert(
            "downloadBytesPerSecond",
            Value::from(value.wrapping_mul(1024)),
        );
    }

    if let Some(upload) = get_arg(args, "--upload", None) {
        let Some(value) = parse_integer_i64(&upload) else {
            return Err(format!(
                "Error: --upload value '{upload}' is not a valid number"
            ));
        };
        body.insert(
            "uploadBytesPerSecond",
            Value::from(value.wrapping_mul(1024)),
        );
    }

    body.insert(
        "action",
        Value::from(get_arg(args, "--action", Some("Limit")).unwrap_or_else(|| "Limit".into())),
    );

    if let Some(priority) = get_arg(args, "--priority", None) {
        let known = ["Low", "Normal", "High"]
            .into_iter()
            .find(|p| p.eq_ignore_ascii_case(&priority));
        let Some(known) = known else {
            return Err(format!(
                "Error: --priority value '{priority}' isn't Low, Normal or High"
            ));
        };
        body.insert("trafficPriority", Value::from(known));
    }

    if let Some(group) = get_arg(args, "--group", None) {
        body.insert("groupName", Value::from(group));
    }
    if let Some(name) = get_arg(args, "--name", None) {
        body.insert("name", Value::from(name));
    }
    if let Some(protocol) = get_arg(args, "--protocol", None) {
        body.insert("protocolFilter", Value::from(protocol));
    }
    if let Some(ip) = get_arg(args, "--ip", None) {
        body.insert("remoteAddressFilter", Value::from(ip));
    }
    if let Some(port) = get_arg(args, "--port", None) {
        let Some(value) = parse_integer_i32(&port) else {
            return Err(format!(
                "Error: --port value '{port}' is not a valid number"
            ));
        };
        body.insert("remotePortFilter", Value::from(value));
    }

    add_network_condition(args, &mut body)?;
    Ok(body)
}

/// The REST path `stats <top|hourly|daily> ...` asks for, or `None` for an unknown subcommand.
pub fn stats_path(args: &[String]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    // App names can hold spaces or '&', so they go into the query string escaped.
    let process = escape_data_string(&get_arg(args, "--process", Some("")).unwrap_or_default());
    let csv = if has_flag(args, "--csv") {
        "&format=csv"
    } else {
        ""
    };
    let days = get_arg(args, "--days", Some("7")).unwrap_or_else(|| "7".into());
    let limit = get_arg(args, "--limit", Some("20")).unwrap_or_else(|| "20".into());
    let hours = get_arg(args, "--hours", Some("24")).unwrap_or_else(|| "24".into());
    let daily_days = get_arg(args, "--days", Some("30")).unwrap_or_else(|| "30".into());
    match args[0].to_ascii_lowercase().as_str() {
        "top" => Some(format!(
            "/api/v1/stats/top?days={days}&limit={limit}"
        )),
        "hourly" => Some(format!(
            "/api/v1/stats/hourly?processName={process}&hours={hours}{csv}"
        )),
        "daily" => Some(format!(
            "/api/v1/stats/daily?processName={process}&days={daily_days}{csv}"
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn get_arg_finds_first_occurrence_case_insensitively_and_ignores_a_trailing_flag() {
        let a = args(&["--download", "10", "--DOWNLOAD", "20", "--upload"]);
        assert_eq!(get_arg(&a, "--download", None).as_deref(), Some("10"));
        assert_eq!(get_arg(&a, "--upload", None), None);
        assert_eq!(get_arg(&a, "--upload", Some("5")).as_deref(), Some("5"));
        assert_eq!(get_arg(&[], "--x", Some("d")).as_deref(), Some("d"));
        assert_eq!(get_arg(&args(&["--x"]), "--x", Some("d")).as_deref(), Some("d"));
    }

    #[test]
    fn pc_limit_set_turns_kilobytes_into_bytes() {
        let down = pc_limit_body(&args(&["--download", "1024"])).unwrap();
        let up = pc_limit_body(&args(&["--upload", "64", "--include-lan"])).unwrap();
        let down_json: Value = serde_json::from_str(&down.compact()).unwrap();
        assert_eq!(down_json["downloadBytesPerSecond"], 1_048_576i64);
        assert_eq!(down_json["uploadBytesPerSecond"], 0);
        assert_eq!(down_json["includeLan"], false);
        assert_eq!(
            down.compact(),
            r#"{"downloadBytesPerSecond":1048576,"uploadBytesPerSecond":0,"includeLan":false}"#
        );
        let up_json: Value = serde_json::from_str(&up.compact()).unwrap();
        assert_eq!(up_json["downloadBytesPerSecond"], 0);
        assert_eq!(up_json["uploadBytesPerSecond"], 65_536);
        assert_eq!(up_json["includeLan"], true);
        assert_eq!(
            up.compact(),
            r#"{"downloadBytesPerSecond":0,"uploadBytesPerSecond":65536,"includeLan":true}"#
        );
    }

    #[test]
    fn pc_limit_set_with_no_rate_points_at_off() {
        let err = pc_limit_body(&args(&["--include-lan"])).unwrap_err();
        assert!(err.contains("onl pc-limit off"), "{err}");
    }

    #[test]
    fn pc_limit_set_with_a_bad_rate_says_which_one() {
        for value in ["0", "-5", "1.5", "abc", "9007199254740993", " 12"] {
            let err = pc_limit_body(&args(&["--download", value])).unwrap_err();
            assert!(
                err.contains(&format!("--download value '{value}'")),
                "{value}: {err}"
            );
        }
        let err = pc_limit_body(&args(&["--upload", "0"])).unwrap_err();
        assert!(err.contains("--upload value '0'"), "{err}");
    }

    #[test]
    fn pc_limit_accepts_max_kilobytes_that_fit_in_bytes() {
        let body = pc_limit_body(&args(&["--download", "9007199254740991"])).unwrap();
        let json: Value = serde_json::from_str(&body.compact()).unwrap();
        assert_eq!(json["downloadBytesPerSecond"], 9007199254740991i64 * 1024);
    }

    #[test]
    fn ask_answer_builds_allow_once_block_and_limit_bodies() {
        let id = "7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10";
        let allow = ask_answer_body(&args(&[id, "allow"])).unwrap();
        assert_eq!(
            allow.compact(),
            format!(r#"{{"id":"{id}","choice":"Allow"}}"#)
        );
        let once = ask_answer_body(&args(&[id, "once"])).unwrap();
        assert_eq!(
            once.compact(),
            format!(r#"{{"id":"{id}","choice":"AllowOnce"}}"#)
        );
        let allow_once = ask_answer_body(&args(&[id, "ALLOW-ONCE"])).unwrap();
        assert_eq!(
            allow_once.compact(),
            format!(r#"{{"id":"{id}","choice":"AllowOnce"}}"#)
        );
        let block = ask_answer_body(&args(&[id, "block"])).unwrap();
        assert_eq!(
            block.compact(),
            format!(r#"{{"id":"{id}","choice":"Block"}}"#)
        );
        let limit = ask_answer_body(&args(&[id, "limit", "--download", "512", "--upload", "64"])).unwrap();
        assert_eq!(
            limit.compact(),
            format!(
                r#"{{"id":"{id}","choice":"Limit","downloadBytesPerSecond":524288,"uploadBytesPerSecond":65536}}"#
            )
        );
        let download_only = ask_answer_body(&args(&[id, "limit", "--download", "1"])).unwrap();
        assert_eq!(
            download_only.compact(),
            format!(
                r#"{{"id":"{id}","choice":"Limit","downloadBytesPerSecond":1024,"uploadBytesPerSecond":0}}"#
            )
        );
    }

    #[test]
    fn ask_answer_normalizes_guid_formats() {
        let upper = "7D3C1C55-1F0E-4A43-9A32-2F3F1B0F5A10";
        let body = ask_answer_body(&args(&[upper, "allow"])).unwrap();
        assert_eq!(
            body.compact(),
            r#"{"id":"7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10","choice":"Allow"}"#
        );
    }

    #[test]
    fn ask_answer_rejects_missing_id_bad_choice_and_limit_without_rates() {
        let id = "7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10";
        let e = ask_answer_body(&args(&[id])).unwrap_err();
        assert_eq!(
            e,
            "Error: give the prompt's id (from `onl ask`) and allow, once, block or limit."
        );
        let e = ask_answer_body(&args(&["not-a-guid", "allow"])).unwrap_err();
        assert!(e.contains("give the prompt's id"));
        let e = ask_answer_body(&args(&[id, "maybe"])).unwrap_err();
        assert_eq!(e, "Error: 'maybe' isn't an answer. Use allow, once, block or limit.");
        let e = ask_answer_body(&args(&[id, "limit"])).unwrap_err();
        assert_eq!(e, "Error: a limit needs --download, --upload or both, in KB/s.");
        let e = ask_answer_body(&args(&[id, "limit", "--download", "0"])).unwrap_err();
        assert!(e.contains("--download value '0'"));
    }

    #[test]
    fn rule_target_requires_exactly_one_of_process_or_service() {
        let e = rule_target(&args(&[])).unwrap_err();
        assert_eq!(e, "Error: give --process or --service (one of them)");
        let e = rule_target(&args(&["--process", "a", "--service", "BITS"])).unwrap_err();
        assert_eq!(e, "Error: give --process or --service (one of them)");
        let p = rule_target(&args(&["--process", "steam.exe"])).unwrap();
        assert_eq!(p.compact(), r#"{"processName":"steam.exe"}"#);
        let s = rule_target(&args(&["--service", "DoSvc"])).unwrap();
        assert_eq!(s.compact(), r#"{"serviceName":"DoSvc"}"#);
    }

    #[test]
    fn network_condition_takes_names_whole_and_metered_flag() {
        let mut body = OrderedObject::new();
        add_network_condition(
            &args(&["--network", "Home, WiFi", "--metered-only", "--network", "Network 2"]),
            &mut body,
        )
        .unwrap();
        assert_eq!(
            body.compact(),
            r#"{"meteredOnly":true,"networkNames":["Home, WiFi","Network 2"]}"#
        );

        let mut body = OrderedObject::new();
        add_network_condition(&args(&["--metered-only"]), &mut body).unwrap();
        assert_eq!(body.compact(), r#"{"meteredOnly":true}"#);

        let mut body = OrderedObject::new();
        add_network_condition(&args(&[]), &mut body).unwrap();
        assert_eq!(body.compact(), "{}");
    }

    #[test]
    fn network_condition_rejects_missing_or_flag_like_name() {
        for a in [
            vec!["--network"],
            vec!["--network", ""],
            vec!["--network", "   "],
            vec!["--network", "--metered-only"],
            vec!["--network", "Home", "--network"],
        ] {
            let mut body = OrderedObject::new();
            let err = add_network_condition(&args(&a), &mut body).unwrap_err();
            assert_eq!(
                err,
                "Error: --network needs the network's name as Windows shows it (in quotes when it has spaces)"
            );
        }
    }

    #[test]
    fn rules_add_builds_full_body_in_csharp_order() {
        let body = add_rule_body(&args(&[
            "--process",
            "steam",
            "--download",
            "512",
            "--upload",
            "64",
            "--action",
            "Block",
            "--priority",
            "high",
            "--group",
            "Games",
            "--name",
            "Steam games",
            "--protocol",
            "Tcp",
            "--ip",
            "10.0.0.1/8",
            "--port",
            "443",
            "--metered-only",
            "--network",
            "Home WiFi",
        ]))
        .unwrap();
        assert_eq!(
            body.compact(),
            r#"{"processName":"steam","downloadBytesPerSecond":524288,"uploadBytesPerSecond":65536,"action":"Block","trafficPriority":"High","groupName":"Games","name":"Steam games","protocolFilter":"Tcp","remoteAddressFilter":"10.0.0.1/8","remotePortFilter":443,"meteredOnly":true,"networkNames":["Home WiFi"]}"#
        );
    }

    #[test]
    fn rules_add_defaults_action_to_limit_and_omits_absent_fields() {
        let body = add_rule_body(&args(&["--service", "BITS", "--download", "1024"])).unwrap();
        assert_eq!(
            body.compact(),
            r#"{"serviceName":"BITS","downloadBytesPerSecond":1048576,"action":"Limit"}"#
        );
        // long.TryParse accepts surrounding whitespace and a sign.
        let body = add_rule_body(&args(&["--process", "x", "--download", " 10 ", "--upload", "+2"])).unwrap();
        assert_eq!(
            body.compact(),
            r#"{"processName":"x","downloadBytesPerSecond":10240,"uploadBytesPerSecond":2048,"action":"Limit"}"#
        );
    }

    #[test]
    fn rules_add_reports_bad_numbers_and_priority() {
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--download", "abc"])).unwrap_err(),
            "Error: --download value 'abc' is not a valid number"
        );
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--upload", "1.5"])).unwrap_err(),
            "Error: --upload value '1.5' is not a valid number"
        );
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--priority", "Urgent"])).unwrap_err(),
            "Error: --priority value 'Urgent' isn't Low, Normal or High"
        );
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--port", "https"])).unwrap_err(),
            "Error: --port value 'https' is not a valid number"
        );
        assert!(add_rule_body(&args(&["--process", "x", "--network"])).is_err());
    }

    #[test]
    fn rules_add_negative_rates_are_passed_through_like_csharp() {
        // long.TryParse accepts negatives; the service rejects them with a 400.
        let body = add_rule_body(&args(&["--process", "x", "--download", "-1"])).unwrap();
        let json: Value = serde_json::from_str(&body.compact()).unwrap();
        assert_eq!(json["downloadBytesPerSecond"], -1024);
    }

    #[test]
    fn stats_path_matches_csharp_defaults_and_escaping() {
        assert_eq!(
            stats_path(&args(&["top"])).as_deref(),
            Some("/api/v1/stats/top?days=7&limit=20")
        );
        assert_eq!(
            stats_path(&args(&["top", "--days", "30", "--limit", "5"])).as_deref(),
            Some("/api/v1/stats/top?days=30&limit=5")
        );
        assert_eq!(
            stats_path(&args(&["hourly"])).as_deref(),
            Some("/api/v1/stats/hourly?processName=&hours=24")
        );
        assert_eq!(
            stats_path(&args(&["daily", "--process", "steam.exe", "--days", "30", "--csv"])).as_deref(),
            Some("/api/v1/stats/daily?processName=steam.exe&days=30&format=csv")
        );
        assert_eq!(
            stats_path(&args(&["hourly", "--process", "My App & Co", "--hours", "48"])).as_deref(),
            Some("/api/v1/stats/hourly?processName=My%20App%20%26%20Co&hours=48")
        );
        // --csv only applies to hourly/daily in the URL, but --days/--limit defaults are per-command.
        assert_eq!(
            stats_path(&args(&["TOP", "--CSV"])).as_deref(),
            Some("/api/v1/stats/top?days=7&limit=20")
        );
        assert_eq!(stats_path(&args(&["bogus"])), None);
        assert_eq!(stats_path(&args(&[])), None);
    }
}
