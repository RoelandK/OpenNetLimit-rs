//! Pure argument parsing and request-body builders shared with the command handlers, ported from
//! the `internal static` helpers in `Program.cs` and `CommandOptions.cs` (OpenNetLimit 1.3.1).

use crate::jsonfmt::OrderedObject;
use crate::selftest::normalize_guid;
use crate::transport::escape_data_string;
use chrono::{DateTime, Local, TimeZone, Utc};
use onl_core::models::{BandwidthRule, PortFilter, TrafficScope};
use onl_core::speed_text::{try_parse as try_parse_speed, RateDisplayUnit};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------------------------
// Strict option parsing (`CommandOptions.cs`)
// ---------------------------------------------------------------------------------------------

/// The options and plain arguments a command was given, read strictly. An option the command
/// doesn't have, one with no value after it, or an argument it has no use for is an error: a
/// dropped --port or --ip would otherwise leave a rule that covers far more than was asked for.
#[derive(Debug, Clone, Default)]
pub struct CommandOptions {
    values: Vec<(String, Vec<String>)>,
    switches: Vec<String>,
    /// The arguments that aren't options or an option's value, in order.
    pub arguments: Vec<String>,
}

fn contains_ci(list: &[&str], arg: &str) -> bool {
    list.iter().any(|o| o.eq_ignore_ascii_case(arg))
}

/// Reads `args`. `Err` carries the line to print on stderr (already starting with "Error: ").
pub fn parse_options(
    args: &[String],
    valued: &[&str],
    repeated: &[&str],
    switches: &[&str],
    max_arguments: usize,
) -> Result<CommandOptions, String> {
    let mut options = CommandOptions::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if contains_ci(switches, arg) {
            options.switches.push(arg.to_ascii_lowercase());
            i += 1;
            continue;
        }
        let once = contains_ci(valued, arg);
        if once || contains_ci(repeated, arg) {
            if i + 1 >= args.len()
                || args[i + 1].trim().is_empty()
                || args[i + 1].starts_with("--")
            {
                return Err(format!("Error: {arg} needs a value after it"));
            }
            let key = arg.to_ascii_lowercase();
            if let Some((_, existing)) = options.values.iter_mut().find(|(k, _)| *k == key) {
                if once {
                    return Err(format!("Error: {arg} was given twice"));
                }
                existing.push(args[i + 1].clone());
            } else {
                options.values.push((key, vec![args[i + 1].clone()]));
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            return Err(format!(
                "Error: there's no {arg} option here. Run `onl help` for the ones there are."
            ));
        }
        if options.arguments.len() >= max_arguments {
            return Err(format!(
                "Error: '{arg}' isn't expected here. A value with spaces in it needs quotes around it."
            ));
        }
        options.arguments.push(arg.clone());
        i += 1;
    }
    Ok(options)
}

impl CommandOptions {
    pub fn parse(
        args: &[String],
        valued: &[&str],
        repeated: &[&str],
        switches: &[&str],
        max_arguments: usize,
    ) -> Result<Self, String> {
        parse_options(args, valued, repeated, switches, max_arguments)
    }

    /// The option's value, or None when it wasn't given.
    pub fn value(&self, option: &str) -> Option<&str> {
        let key = option.to_ascii_lowercase();
        self.values
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| v.first())
            .map(String::as_str)
    }

    /// Every value the option was given, in order.
    pub fn values(&self, option: &str) -> Vec<&str> {
        let key = option.to_ascii_lowercase();
        self.values
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    pub fn has(&self, option: &str) -> bool {
        let key = option.to_ascii_lowercase();
        self.switches.iter().any(|s| *s == key)
    }
}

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

/// Reads a speed option into bytes a second, or None when it isn't there. A bare number is in KB/s.
pub fn try_speed_option(
    options: &CommandOptions,
    flag: &str,
    allow_zero: bool,
) -> Result<Option<i64>, String> {
    let Some(value) = options.value(flag) else {
        return Ok(None);
    };
    let parsed = try_parse_speed(value, RateDisplayUnit::BytesPerSecond);
    let Some(speed) = parsed.filter(|s| allow_zero || s.bytes_per_second != 0) else {
        let suffix = if allow_zero { "" } else { " above 0" };
        return Err(format!(
            "Error: {flag} value '{value}' is not a speed{suffix}. Use a whole number of KB/s, like 1500, or say the unit, like 20Mbps or 2.5MB/s"
        ));
    };
    // The app shows the speed back in both units while it's typed. Nothing does here, and a
    // guess that's wrong is a limit eight times off.
    if speed.either_unit {
        return Err(format!(
            "Error: {flag} value '{value}' could mean bits or bytes. Write 20Mbps for megabits or 2.5MB/s for megabytes"
        ));
    }
    Ok(Some(speed.bytes_per_second))
}

fn parse_digits_i64(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

fn parse_digits_u32(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok()
}

fn parse_digits_u16(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok()
}

// ---------------------------------------------------------------------------------------------
// PC limit / ask
// ---------------------------------------------------------------------------------------------

/// The whole-PC limit that `pc-limit set` asks for, in bytes a second. A direction left out has
/// no limit.
pub fn pc_limit_body_from(options: &CommandOptions) -> Result<OrderedObject, String> {
    let download = try_speed_option(options, "--download", false)?;
    let upload = try_speed_option(options, "--upload", false)?;
    if download.is_none() && upload.is_none() {
        return Err(
            "Error: give --download, --upload or both. To turn the limit off, run `onl pc-limit off`."
                .to_string(),
        );
    }
    let mut body = OrderedObject::new();
    body.insert("downloadBytesPerSecond", Value::from(download.unwrap_or(0)));
    body.insert("uploadBytesPerSecond", Value::from(upload.unwrap_or(0)));
    body.insert("includeLan", Value::from(options.has("--include-lan")));
    body.insert("followLine", Value::from(options.has("--follow-line")));
    Ok(body)
}

pub fn pc_limit_body(args: &[String]) -> Result<OrderedObject, String> {
    let options = parse_options(
        args,
        &["--download", "--upload"],
        &[],
        &["--include-lan", "--follow-line"],
        0,
    )?;
    pc_limit_body_from(&options)
}

/// What `ask metered on|off` sends.
pub fn ask_metered_body(args: &[String]) -> Result<OrderedObject, String> {
    let options = parse_options(args, &[], &[], &[], 1)?;
    let choice = options
        .arguments
        .first()
        .map(|a| a.to_ascii_lowercase())
        .unwrap_or_default();
    let mut body = OrderedObject::new();
    match choice.as_str() {
        "on" => body.insert("askWhenMetered", Value::from(true)),
        "off" => body.insert("askWhenMetered", Value::from(false)),
        _ => {
            return Err("Error: say on or off, like `onl ask metered on`.".to_string());
        }
    }
    Ok(body)
}

/// The answer `ask answer <id> allow|once|block|limit` sends.
pub fn ask_answer_body(args: &[String]) -> Result<OrderedObject, String> {
    let options = parse_options(args, &["--download", "--upload"], &[], &[], 2)?;
    let id = options
        .arguments
        .first()
        .and_then(|a| normalize_guid(a));
    let Some(id) = id else {
        return Err(
            "Error: give the prompt's id (from `onl ask`) and allow, once, block or limit."
                .to_string(),
        );
    };
    if options.arguments.len() < 2 {
        return Err(
            "Error: give the prompt's id (from `onl ask`) and allow, once, block or limit."
                .to_string(),
        );
    }
    let choice = match options.arguments[1].to_ascii_lowercase().as_str() {
        "allow" => "Allow",
        "once" | "allow-once" => "AllowOnce",
        "block" => "Block",
        "limit" => "Limit",
        other => {
            return Err(format!(
                "Error: '{other}' isn't an answer. Use allow, once, block or limit."
            ))
        }
    };
    let mut body = OrderedObject::new();
    body.insert("id", Value::from(id));
    body.insert("choice", Value::from(choice));
    if choice != "Limit" {
        if options.value("--download").is_some() || options.value("--upload").is_some() {
            return Err(
                "Error: --download and --upload only go with the limit answer.".to_string(),
            );
        }
        return Ok(body);
    }
    let download = try_speed_option(&options, "--download", false)?;
    let upload = try_speed_option(&options, "--upload", false)?;
    if download.is_none() && upload.is_none() {
        return Err("Error: a limit needs --download, --upload or both.".to_string());
    }
    body.insert("downloadBytesPerSecond", Value::from(download.unwrap_or(0)));
    body.insert("uploadBytesPerSecond", Value::from(upload.unwrap_or(0)));
    Ok(body)
}

// ---------------------------------------------------------------------------------------------
// Rules add / remove / import
// ---------------------------------------------------------------------------------------------

/// `ProfilesState.TryNormalizeName`: a profile name as the service stores it, or why it can't be one.
pub fn normalize_profile_name(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("Profile name cannot be empty.".to_string());
    }
    let trimmed = raw.trim();
    if trimmed == "." || trimmed == ".." {
        return Err("Profile name cannot be \".\" or \"..\".".to_string());
    }
    if trimmed.chars().count() > 64 {
        return Err("Profile name cannot exceed 64 characters.".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err("Profile name cannot contain control characters or path separators.".to_string());
    }
    if trimmed.eq_ignore_ascii_case("Default") {
        Ok("Default".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

/// What `rules add` puts the rule on: the app from `--process` or the Windows service from
/// `--service`. Exactly one must be given.
pub fn rule_target_from(options: &CommandOptions) -> Result<OrderedObject, String> {
    let process = options.value("--process");
    let service = options.value("--service");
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

pub fn rule_target(args: &[String]) -> Result<OrderedObject, String> {
    let options = parse_options(args, &["--process", "--service"], &[], &[], 0)?;
    rule_target_from(&options)
}

/// Puts the network a rule follows into its body: `--metered-only`, and one `--network` per name.
pub fn add_network_condition_from(
    options: &CommandOptions,
    body: &mut OrderedObject,
) -> Result<(), String> {
    let networks: Vec<String> = options
        .values("--network")
        .into_iter()
        .map(str::to_string)
        .collect();
    if options.has("--metered-only") {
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

/// `RuleDuration.TryParse`: positive `<number><unit>` segments (s, m, h, d) up to 365 days.
pub fn parse_duration_seconds(text: &str) -> Option<i64> {
    const MAX_SECONDS: i64 = 365 * 86400;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut total: i64 = 0;
    let mut saw_any = false;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i >= bytes.len() {
            return None;
        }
        let value = trimmed[start..i].parse::<i64>().ok()?;
        let unit = bytes[i] as char;
        i += 1;
        let multiplier: i64 = match unit.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            _ => return None,
        };
        if value > MAX_SECONDS / multiplier {
            return None;
        }
        let add = value * multiplier;
        if total > MAX_SECONDS - add {
            return None;
        }
        total += add;
        saw_any = true;
    }
    if !saw_any || total <= 0 {
        None
    } else {
        Some(total)
    }
}

/// `RuleDuration.TryParseCountryCodes`: comma/space separated 2-letter codes, uppercase, distinct.
pub fn parse_country_codes(text: &str) -> Option<Vec<String>> {
    if text.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut list: Vec<String> = Vec::new();
    for part in text.split([',', ';', ' ', '\t']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.chars().count() != 2 || !part.chars().all(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        let upper = part.to_ascii_uppercase();
        if !list.contains(&upper) {
            list.push(upper);
        }
    }
    Some(list)
}

fn parse_hour_part(text: &str) -> Option<String> {
    let mut parts = text.split(':');
    let hour = parts.next()?;
    let minute = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if hour.is_empty() || hour.len() > 2 || !hour.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if minute.len() != 2 || !minute.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: u32 = hour.parse().ok()?;
    let m: u32 = minute.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(format!("{h:02}:{m:02}:00"))
}

fn day_name(value: &str) -> Option<&'static str> {
    const DAYS: [&str; 7] = [
        "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
    ];
    if value.chars().count() < 3 {
        return None;
    }
    DAYS.into_iter()
        .find(|d| d.to_ascii_lowercase().starts_with(&value.to_ascii_lowercase()))
}

fn add_schedule(
    options: &CommandOptions,
    body: &mut OrderedObject,
) -> Result<(), String> {
    let mut hours: Vec<Value> = Vec::new();
    for value in options.values("--hours") {
        let parts: Vec<&str> = value.split('-').map(str::trim).collect();
        let parsed = match parts.as_slice() {
            [from, to] => parse_hour_part(from).zip(parse_hour_part(to)),
            _ => None,
        };
        let Some((start, end)) = parsed else {
            return Err(format!(
                "Error: --hours value '{value}' isn't a start and an end like 08:00-12:00"
            ));
        };
        hours.push(json!({"startTime": start, "endTime": end}));
    }
    let mut days: Vec<String> = Vec::new();
    if let Some(days_text) = options.value("--days") {
        for value in days_text.split(',').map(str::trim) {
            let Some(day) = day_name(value) else {
                return Err(format!(
                    "Error: --days value '{value}' isn't a day. Use names like Mon,Tue,Wed"
                ));
            };
            days.push(day.to_string());
        }
    }
    if hours.is_empty() && days.is_empty() {
        return Ok(());
    }
    let mut schedule = serde_json::Map::new();
    if let Some(first) = hours.first() {
        if let Some(obj) = first.as_object() {
            for (k, v) in obj {
                schedule.insert(k.clone(), v.clone());
            }
        }
    }
    if hours.len() > 1 {
        schedule.insert("moreHours".to_string(), Value::Array(hours[1..].to_vec()));
    }
    if !days.is_empty() {
        schedule.insert(
            "activeDays".to_string(),
            Value::Array(days.into_iter().map(Value::from).collect()),
        );
    }
    body.insert("schedule", Value::Object(schedule));
    Ok(())
}

pub const ADD_RULE_OPTIONS: [&str; 19] = [
    "--process", "--service", "--download", "--upload", "--action", "--priority", "--group",
    "--profile", "--name", "--scope", "--protocol", "--ip", "--port", "--domain", "--country",
    "--publisher", "--duration", "--note", "--days",
];

/// Builds the `POST /api/v1/rules` body that `rules add` sends.
pub fn add_rule_body_at(args: &[String], utc_now: Option<DateTime<Utc>>) -> Result<OrderedObject, String> {
    let options = parse_options(
        args,
        &ADD_RULE_OPTIONS,
        &["--network", "--hours"],
        &["--metered-only", "--each-process", "--each-connection", "--include-children", "--skip-pc-limit"],
        0,
    )?;
    let mut body = rule_target_from(&options)?;

    let download = try_speed_option(&options, "--download", true)?;
    let upload = try_speed_option(&options, "--upload", true)?;
    if let Some(bytes) = download {
        body.insert("downloadBytesPerSecond", Value::from(bytes));
    }
    if let Some(bytes) = upload {
        body.insert("uploadBytesPerSecond", Value::from(bytes));
    }

    body.insert(
        "action",
        Value::from(options.value("--action").unwrap_or("Limit")),
    );
    if options.has("--each-process") {
        body.insert("limitEachProcess", Value::from(true));
    }
    if options.has("--each-connection") {
        body.insert("limitEachConnection", Value::from(true));
    }
    if options.has("--include-children") {
        body.insert("includeChildren", Value::from(true));
    }
    if options.has("--skip-pc-limit") {
        body.insert("skipPcLimit", Value::from(true));
    }

    if let Some(priority) = options.value("--priority") {
        let known = ["Low", "Normal", "High"]
            .into_iter()
            .find(|p| p.eq_ignore_ascii_case(priority));
        let Some(known) = known else {
            return Err(format!(
                "Error: --priority value '{priority}' isn't Low, Normal or High"
            ));
        };
        body.insert("trafficPriority", Value::from(known));
    }
    if let Some(group) = options.value("--group") {
        body.insert("groupName", Value::from(group));
    }
    if let Some(profile) = options.value("--profile") {
        let normalized = normalize_profile_name(profile)
            .map_err(|e| format!("Error: --profile: {e}"))?;
        body.insert("profileName", Value::from(normalized));
    }
    if let Some(name) = options.value("--name") {
        body.insert("name", Value::from(name));
    }
    if let Some(note) = options.value("--note") {
        body.insert("note", Value::from(note));
    }
    if let Some(scope) = options.value("--scope") {
        let known = match scope.to_ascii_lowercase().as_str() {
            "all" => TrafficScope::All,
            "internet" => TrafficScope::Internet,
            "local" => TrafficScope::Local,
            _ => {
                return Err(format!(
                    "Error: --scope value '{scope}' isn't All, Internet or Local"
                ))
            }
        };
        let name = match known {
            TrafficScope::All => "All",
            TrafficScope::Internet => "Internet",
            TrafficScope::Local => "Local",
        };
        body.insert("trafficScope", Value::from(name));
    }
    if let Some(protocol) = options.value("--protocol") {
        if !BandwidthRule::is_valid_protocol_filter(protocol) {
            return Err(format!(
                "Error: --protocol value '{protocol}' isn't Tcp or Udp"
            ));
        }
        body.insert("protocolFilter", Value::from(protocol.trim()));
    }
    if let Some(publisher) = options.value("--publisher") {
        body.insert("publisherFilter", Value::from(publisher.trim()));
    }
    if let Some(ip) = options.value("--ip") {
        if !BandwidthRule::is_valid_remote_address_filter(ip) {
            return Err(format!(
                "Error: --ip value '{ip}' isn't an IP address or a range like 10.0.0.0/8"
            ));
        }
        body.insert("remoteAddressFilter", Value::from(ip.trim()));
    }
    if let Some(port) = options.value("--port") {
        let parsed = PortFilter::parse(port);
        if let Some(wrong) = parsed.error() {
            return Err(format!(
                "Error: --port value '{port}' won't do. {wrong}"
            ));
        }
        match parsed.number() {
            Some(number) => body.insert("remotePortFilter", Value::from(number)),
            None => body.insert("remotePortFilter", Value::from(parsed.text())),
        }
    }
    if let Some(domain) = options.value("--domain") {
        if !BandwidthRule::is_valid_domain_filter(domain) {
            return Err(format!(
                "Error: --domain value '{domain}' isn't a domain name like example.com, or *.example.com for everything under it"
            ));
        }
        body.insert("dnsDomainFilter", Value::from(domain.trim()));
    }
    if let Some(country) = options.value("--country") {
        let Some(codes) = parse_country_codes(country) else {
            return Err(format!(
                "Error: --country value '{country}' must be comma-separated 2-letter country codes (for example US,DE)"
            ));
        };
        body.insert(
            "countryFilter",
            Value::Array(codes.into_iter().map(Value::from).collect()),
        );
    }
    if let Some(duration) = options.value("--duration") {
        let Some(seconds) = parse_duration_seconds(duration) else {
            return Err(format!(
                "Error: --duration value '{duration}' isn't valid (use forms like 15m, 1h, 4h, 1h30m, or 2d)"
            ));
        };
        let now = utc_now.unwrap_or_else(Utc::now);
        let until = now + chrono::Duration::seconds(seconds);
        body.insert(
            "activeUntil",
            Value::from(until.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)),
        );
    }

    add_schedule(&options, &mut body)?;
    add_network_condition_from(&options, &mut body)?;
    Ok(body)
}

pub fn add_rule_body(args: &[String]) -> Result<OrderedObject, String> {
    add_rule_body_at(args, None)
}

// ---------------------------------------------------------------------------------------------
// Stats
// ---------------------------------------------------------------------------------------------

/// The request a stats command makes; `Err` carries the line to print on stderr.
pub fn stats_path(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return Err("Error: say which stats: top, hourly or daily.".to_string());
    }
    let period = args[0].to_ascii_lowercase();
    let rest = &args[1..];
    let options = match period.as_str() {
        "top" => parse_options(rest, &["--days", "--limit"], &[], &[], 0)?,
        "hourly" => parse_options(rest, &["--process", "--hours"], &[], &["--csv"], 0)?,
        "daily" => parse_options(rest, &["--process", "--days"], &[], &["--csv"], 0)?,
        _ => {
            return Err(format!(
                "Error: there are no '{}' stats. Use top, hourly or daily.",
                args[0]
            ))
        }
    };
    for option in ["--days", "--hours", "--limit"] {
        if let Some(value) = options.value(option) {
            match parse_digits_i64(value) {
                Some(number) if number >= 1 => {}
                _ => {
                    return Err(format!(
                        "Error: {option} value '{value}' is not a whole number above 0"
                    ))
                }
            }
        }
    }
    // App names can hold spaces or '&', so they go into the query string escaped.
    let process = escape_data_string(options.value("--process").unwrap_or(""));
    let csv = if options.has("--csv") { "&format=csv" } else { "" };
    Ok(match period.as_str() {
        "top" => format!(
            "/api/v1/stats/top?days={}&limit={}",
            options.value("--days").unwrap_or("7"),
            options.value("--limit").unwrap_or("20")
        ),
        "hourly" => format!(
            "/api/v1/stats/hourly?processName={process}&hours={}{csv}",
            options.value("--hours").unwrap_or("24")
        ),
        _ => format!(
            "/api/v1/stats/daily?processName={process}&days={}{csv}",
            options.value("--days").unwrap_or("30")
        ),
    })
}

// ---------------------------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------------------------

/// What `profile when <name> --program x --network y` sends.
pub fn profile_triggers_body(args: &[String]) -> Result<(String, OrderedObject), String> {
    let options = parse_options(
        args,
        &[],
        &["--program", "--network"],
        &["--clear"],
        1,
    )?;
    let programs = options.values("--program");
    let networks = options.values("--network");
    let clear = options.has("--clear");
    if options.arguments.is_empty() || (programs.is_empty() && networks.is_empty() && !clear) {
        return Err("Error: give a profile and what switches to it, like `onl profile when Gaming --program steam`. --clear empties its lists.".to_string());
    }
    let mut body = OrderedObject::new();
    if !programs.is_empty() || clear {
        body.insert(
            "programs",
            Value::Array(programs.into_iter().map(Value::from).collect()),
        );
    }
    if !networks.is_empty() || clear {
        body.insert(
            "networks",
            Value::Array(networks.into_iter().map(Value::from).collect()),
        );
    }
    Ok((options.arguments[0].clone(), body))
}

/// What `profile pc-limit <name> --download x --upload y` sends; None body for `--clear`.
pub fn profile_pc_limit(args: &[String]) -> Result<(String, Option<OrderedObject>), String> {
    if args.len() < 2 || args[0].starts_with('-') {
        return Err("Error: give a profile and its limit, like `onl profile pc-limit Gaming --download 1024`. --clear takes its own limit away.".to_string());
    }
    if args.len() == 2 && args[1].eq_ignore_ascii_case("--clear") {
        return Ok((args[0].clone(), None));
    }
    let body = pc_limit_body(&args[1..])?;
    Ok((args[0].clone(), Some(body)))
}

// ---------------------------------------------------------------------------------------------
// History retention
// ---------------------------------------------------------------------------------------------

pub const HISTORY_MIN_HOURLY_DAYS: i64 = 30;
pub const HISTORY_MAX_HOURLY_DAYS: i64 = 365;
pub const HISTORY_MIN_DAILY_DAYS: i64 = 90;
pub const HISTORY_MAX_DAILY_DAYS: i64 = 3650;

fn parse_days_option(
    flag_for_error: &str,
    value: &str,
    daily: bool,
) -> Result<i64, String> {
    if daily && value.eq_ignore_ascii_case("keep") {
        return Ok(0);
    }
    let parsed = parse_digits_i64(value).filter(|n| *n > 0);
    match parsed {
        Some(days) => Ok(days),
        None => {
            let extra = if daily {
                ". To keep daily totals for good, use keep"
            } else {
                ""
            };
            Err(format!(
                "Error: {flag_for_error} value '{value}' is not a number of days, like 90{extra}"
            ))
        }
    }
}

fn validate_retention(hourly: Option<i64>, daily: Option<i64>) -> Result<(), String> {
    let h = hourly.unwrap_or(90);
    let d = daily.unwrap_or(90);
    if !(HISTORY_MIN_HOURLY_DAYS..=HISTORY_MAX_HOURLY_DAYS).contains(&h) {
        return Err(format!(
            "Error: Hourly history is kept for 30 to 365 days, not {h}."
        ));
    }
    if d != 0 && !(HISTORY_MIN_DAILY_DAYS..=HISTORY_MAX_DAILY_DAYS).contains(&d) {
        return Err(format!(
            "Error: Daily totals are kept for 90 to 3650 days, or `keep` to keep them for good, not {d}."
        ));
    }
    Ok(())
}

/// What `history set` asks for, as (hourlyDays, dailyDays), with None left as it is.
pub fn history_change(args: &[String]) -> Result<(Option<i64>, Option<i64>), String> {
    let options = parse_options(args, &["--hourly", "--daily"], &[], &[], 0)?;
    let hourly = match options.value("--hourly") {
        Some(v) => Some(parse_days_option("--hourly", v, false)?),
        None => None,
    };
    let daily = match options.value("--daily") {
        Some(v) => Some(parse_days_option("--daily", v, true)?),
        None => None,
    };
    if hourly.is_none() && daily.is_none() {
        return Err("Error: give --hourly, --daily or both, in days. --daily keep keeps daily totals for good.".to_string());
    }
    validate_retention(hourly, daily)?;
    Ok((hourly, daily))
}

/// `history --keep-hourly N [--keep-daily N]` alias: maps to the same change.
pub fn history_keep_change(args: &[String]) -> Result<(Option<i64>, Option<i64>), String> {
    let options = parse_options(args, &["--keep-hourly", "--keep-daily"], &[], &[], 0)?;
    let hourly = match options.value("--keep-hourly") {
        Some(v) => Some(parse_days_option("--keep-hourly", v, false)?),
        None => None,
    };
    let daily = match options.value("--keep-daily") {
        Some(v) => Some(parse_days_option("--keep-daily", v, true)?),
        None => None,
    };
    if hourly.is_none() && daily.is_none() {
        return Err("Error: give --keep-hourly, --keep-daily or both, in days.".to_string());
    }
    validate_retention(hourly, daily)?;
    Ok((hourly, daily))
}

pub fn history_body(hourly: Option<i64>, daily: Option<i64>) -> OrderedObject {
    let mut body = OrderedObject::new();
    if let Some(h) = hourly {
        body.insert("hourlyDays", Value::from(h));
    }
    if let Some(d) = daily {
        body.insert("dailyDays", Value::from(d));
    }
    body
}

/// What a change that keeps less removes, when, and the command that stops it. None when nothing
/// goes that would have stayed.
pub fn history_removal_note(reply: &str) -> Option<String> {
    let value: Value = serde_json::from_str(reply).ok()?;
    let hourly_days = value.get("hourlyDays")?.as_i64()?;
    let daily_days = value.get("dailyDays")?.as_i64()?;
    let previous = value.get("previous")?;
    let before_hourly = previous.get("hourlyDays")?.as_i64()?;
    let before_daily = previous.get("dailyDays")?.as_i64()?;
    let next_text = value.get("nextCleanupAt")?.as_str()?;
    let next = DateTime::parse_from_rfc3339(next_text)
        .ok()?
        .with_timezone(&Utc);

    let mut goes: Vec<String> = Vec::new();
    let mut back = "onl history set".to_string();
    if hourly_days < before_hourly {
        goes.push(format!("hourly history older than {hourly_days} days"));
        back.push_str(&format!(" --hourly {before_hourly}"));
    }
    let shortens_daily = daily_days != 0 && (before_daily == 0 || daily_days < before_daily);
    if shortens_daily {
        goes.push(format!(
            "daily totals older than {daily_days} days"
        ));
        if before_daily == 0 {
            back.push_str(" --daily keep");
        } else {
            back.push_str(&format!(" --daily {before_daily}"));
        }
    }
    if goes.is_empty() {
        return None;
    }
    let local = next.with_timezone(&Local);
    let at = local.format("%Y-%m-%d %H:%M").to_string();
    Some(format!(
        "The next cleanup, after {at}, removes {}. To keep it, run `{back}` before then.",
        goes.join(" and ")
    ))
}

/// Parse a next-cleanup timestamp from a status reply (helper for tests/integration).
pub fn parse_utc(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|d| d.with_timezone(&Utc))
        .or_else(|| Utc.timestamp_opt(text.parse().ok()?, 0).single())
}

// ---------------------------------------------------------------------------------------------
// Auto-pause watchlist
// ---------------------------------------------------------------------------------------------

pub const AUTO_PAUSE_MAX_ENTRIES: usize = 128;
pub const AUTO_PAUSE_MAX_NAME_LENGTH: usize = 128;

pub fn normalize_auto_pause_name(raw: &str) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    let mut trimmed = raw.trim().to_string();
    if trimmed.to_ascii_lowercase().ends_with(".exe") {
        trimmed = trimmed[..trimmed.len() - 4].trim().to_string();
    }
    if trimmed.is_empty() || trimmed.chars().count() > AUTO_PAUSE_MAX_NAME_LENGTH {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '*' | '?' | '/' | '\\' | ':'))
    {
        return None;
    }
    Some(trimmed)
}

pub fn normalize_auto_pause_names(raw: &[String]) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    for candidate in raw {
        let Some(name) = normalize_auto_pause_name(candidate) else {
            continue;
        };
        if result.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            continue;
        }
        result.push(name);
        if result.len() >= AUTO_PAUSE_MAX_ENTRIES {
            break;
        }
    }
    result
}

fn split_process_list(text: &str) -> Vec<&str> {
    text.split(|c| matches!(c, '\r' | '\n' | ',' | ';'))
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_process_list(text: &str) -> Vec<String> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let parts: Vec<String> = split_process_list(text)
        .into_iter()
        .map(str::to_string)
        .collect();
    normalize_auto_pause_names(&parts)
}

pub fn invalid_process_names(text: &str) -> Vec<String> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    split_process_list(text)
        .into_iter()
        .filter(|name| !name.trim().is_empty() && normalize_auto_pause_name(name).is_none())
        .map(|name| name.trim().to_string())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoPauseConfig {
    pub enabled: bool,
    pub processes: Vec<String>,
}

impl Default for AutoPauseConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            processes: Vec::new(),
        }
    }
}

impl AutoPauseConfig {
    pub fn normalized(&self) -> Self {
        Self {
            enabled: self.enabled,
            processes: normalize_auto_pause_names(&self.processes),
        }
    }

    pub fn parse_json(json: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
        let Some(obj) = value.as_object() else {
            return Err("auto-pause configuration must be a JSON object".to_string());
        };
        if obj.keys().any(|k| k.eq_ignore_ascii_case("error")) {
            return Err("auto-pause payload is an error response".to_string());
        }
        let has_enabled = obj
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("enabled") && v.is_boolean());
        let has_processes = obj
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("processes") && v.is_array());
        if !has_enabled && !has_processes {
            return Err("auto-pause configuration must specify enabled or processes".to_string());
        }
        let enabled = obj
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case("enabled") && v.is_boolean())
            .and_then(|(_, v)| v.as_bool())
            .unwrap_or(true);
        let processes: Vec<String> = obj
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case("processes") && v.is_array())
            .and_then(|(_, v)| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if processes.len() > AUTO_PAUSE_MAX_ENTRIES {
            return Err(format!(
                "auto-pause watchlist cannot exceed {AUTO_PAUSE_MAX_ENTRIES} entries"
            ));
        }
        Ok(Self {
            enabled,
            processes,
        }
        .normalized())
    }

    pub fn to_body(&self) -> String {
        let mut body = OrderedObject::new();
        body.insert("enabled", Value::from(self.enabled));
        body.insert(
            "processes",
            Value::Array(self.processes.iter().cloned().map(Value::from).collect()),
        );
        body.pretty()
    }
}

/// Applies one `auto-pause ...` subcommand to `current`. `Err` carries the stderr line.
pub fn apply_auto_pause_args(
    current: &AutoPauseConfig,
    args: &[String],
) -> Result<AutoPauseConfig, String> {
    let mut next = current.normalized();
    let Some(verb_arg) = args.first() else {
        return Err("Error: unknown auto-pause subcommand ''. Use list, on, off, add, remove, set, or clear.".to_string());
    };
    let verb = verb_arg.to_ascii_lowercase();
    if verb != "set" {
        let max_arguments = if matches!(verb.as_str(), "add" | "remove" | "rm") {
            1
        } else {
            0
        };
        parse_options(&args[1..], &[], &[], &[], max_arguments)?;
    }
    match verb.as_str() {
        "on" => {
            next.enabled = true;
            Ok(next)
        }
        "off" => {
            next.enabled = false;
            Ok(next)
        }
        "clear" => {
            next.processes.clear();
            Ok(next)
        }
        "add" => {
            let Some(raw) = args.get(1) else {
                return Err("Error: give a process name to add (e.g. `onl auto-pause add VALORANT-Win64-Shipping`).".to_string());
            };
            let Some(name) = normalize_auto_pause_name(raw) else {
                return Err(format!("Error: '{raw}' is not a valid process name."));
            };
            if !next.processes.iter().any(|p| p.eq_ignore_ascii_case(&name)) {
                if next.processes.len() >= AUTO_PAUSE_MAX_ENTRIES {
                    return Err(format!(
                        "Error: auto-pause watchlist cannot exceed {AUTO_PAUSE_MAX_ENTRIES} entries."
                    ));
                }
                next.processes.push(name);
            }
            Ok(next)
        }
        "remove" | "rm" => {
            let Some(raw) = args.get(1) else {
                return Err("Error: give a process name to remove.".to_string());
            };
            let Some(name) = normalize_auto_pause_name(raw) else {
                return Err(format!("Error: '{raw}' is not a valid process name."));
            };
            next.processes.retain(|p| !p.eq_ignore_ascii_case(&name));
            Ok(next)
        }
        "set" => {
            if args.len() < 2 {
                return Err("Error: give a comma-separated list of process names.".to_string());
            }
            let list = args[1..].join(",");
            let invalid = invalid_process_names(&list);
            if !invalid.is_empty() {
                return Err(format!(
                    "Error: '{}' can't be a process name. The list wasn't changed.",
                    invalid.join("', '")
                ));
            }
            next.processes = parse_process_list(&list);
            Ok(next)
        }
        _ => Err(format!(
            "Error: unknown auto-pause subcommand '{}'. Use list, on, off, add, remove, set, or clear.",
            args[0]
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// Metered networks
// ---------------------------------------------------------------------------------------------

pub fn parse_metered_names(json: &str) -> Result<Vec<String>, String> {
    let value: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    let Some(obj) = value.as_object() else {
        return Err("send the networks' names: {\"names\": [\"My phone\"]}".to_string());
    };
    let names_value = obj
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("names"))
        .map(|(_, v)| v)
        .and_then(|v| v.as_array());
    let Some(names) = names_value else {
        return Err("send the networks' names: {\"names\": [\"My phone\"]}".to_string());
    };
    if names.len() > AUTO_PAUSE_MAX_ENTRIES {
        return Err(format!(
            "the list can hold up to {AUTO_PAUSE_MAX_ENTRIES} networks"
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for name in names.iter().filter_map(|v| v.as_str()) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.iter().any(|n| n.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
        if out.len() >= AUTO_PAUSE_MAX_ENTRIES {
            break;
        }
    }
    Ok(out)
}

pub fn change_metered_names(
    current: &[String],
    names: &[String],
    add: bool,
) -> Vec<String> {
    let others: Vec<String> = current
        .iter()
        .filter(|name| !names.iter().any(|n| n.eq_ignore_ascii_case(name)))
        .cloned()
        .collect();
    let mut combined = others;
    if add {
        combined.extend(names.iter().cloned());
    }
    let mut out: Vec<String> = Vec::new();
    for name in combined {
        let trimmed = name.trim();
        if trimmed.is_empty() || out.iter().any(|n| n.eq_ignore_ascii_case(trimmed)) {
            continue;
        }
        out.push(trimmed.to_string());
        if out.len() >= AUTO_PAUSE_MAX_ENTRIES {
            break;
        }
    }
    out
}

pub fn metered_names_body(names: &[String]) -> OrderedObject {
    let mut body = OrderedObject::new();
    body.insert(
        "names",
        Value::Array(names.iter().cloned().map(Value::from).collect()),
    );
    body
}

// ---------------------------------------------------------------------------------------------
// Connections close
// ---------------------------------------------------------------------------------------------

/// (pid, optional local port) for `connections close`.
pub fn parse_close_connections(args: &[String]) -> Result<(u32, Option<u16>), String> {
    let options = parse_options(args, &["--pid", "--local-port"], &[], &[], 0)?;
    let Some(process_id) = options.value("--pid").and_then(parse_digits_u32) else {
        return Err("Error: say whose connections with --pid <id>".to_string());
    };
    let local_port = match options.value("--local-port") {
        Some(port) => match parse_digits_u16(port) {
            Some(p) => Some(p),
            None => {
                return Err(format!(
                    "Error: --local-port value '{port}' is not a port"
                ))
            }
        },
        None => None,
    };
    Ok((process_id, local_port))
}

/// The TCP connections among `open` to close, and how many there were.
pub fn tcp_connections_to_close(open: &[Value], local_port: Option<u16>) -> Vec<Value> {
    open.iter()
        .filter(|conn| {
            let protocol = conn
                .get("protocol")
                .and_then(|p| p.as_str())
                .or_else(|| {
                    conn.get("flowKey")
                        .and_then(|k| k.get("protocol"))
                        .and_then(|p| p.as_str().or_else(|| match p.as_i64() {
                            Some(0) => Some("Tcp"),
                            Some(1) => Some("Udp"),
                            _ => None,
                        }))
                })
                .unwrap_or("");
            if !protocol.eq_ignore_ascii_case("Tcp") {
                return false;
            }
            let port = local_port.unwrap_or(0);
            if port == 0 {
                return true;
            }
            let conn_port = conn
                .get("localPort")
                .and_then(|p| p.as_u64())
                .or_else(|| {
                    conn.get("flowKey")
                        .and_then(|k| k.get("localPort"))
                        .and_then(|p| p.as_u64())
                });
            conn_port == Some(port as u64)
        })
        .cloned()
        .collect()
}

pub fn parse_open_connections(body: &str) -> Result<Vec<Value>, String> {
    let value: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    match value {
        Value::Array(items) => Ok(items),
        _ => Err("the service's open connections couldn't be read".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn options_read_strictly_and_report_bad_ones() {
        let ok = parse_options(
            &args(&["--download", "10", "--flag", "--upload", "20", "file"]),
            &["--download"],
            &["--upload"],
            &["--flag"],
            1,
        )
        .unwrap();
        assert_eq!(ok.value("--download"), Some("10"));
        assert_eq!(ok.values("--upload"), vec!["20"]);
        assert_eq!(ok.arguments, vec!["file".to_string()]);
        assert!(ok.has("--FLAG"));
        let repeated = parse_options(
            &args(&["--download", "10", "--DOWNLOAD", "20"]),
            &["--download"],
            &[],
            &[],
            0,
        )
        .unwrap_err();
        assert_eq!(repeated, "Error: --DOWNLOAD was given twice");

        let repeated_once = parse_options(&args(&["--download", "1", "--download", "2"]), &["--download"], &[], &[], 0).unwrap_err();
        assert_eq!(repeated_once, "Error: --download was given twice");

        let missing = parse_options(&args(&["--download"]), &["--download"], &[], &[], 0).unwrap_err();
        assert_eq!(missing, "Error: --download needs a value after it");
        let flag_value = parse_options(&args(&["--download", "--upload", "2"]), &["--download", "--upload"], &[], &[], 0).unwrap_err();
        assert_eq!(flag_value, "Error: --download needs a value after it");

        let unknown = parse_options(&args(&["--bogus", "1"]), &[], &[], &[], 0).unwrap_err();
        assert_eq!(unknown, "Error: there's no --bogus option here. Run `onl help` for the ones there are.");

        let extra = parse_options(&args(&["a", "b"]), &[], &[], &[], 1).unwrap_err();
        assert_eq!(extra, "Error: 'b' isn't expected here. A value with spaces in it needs quotes around it.");
    }

    #[test]
    fn speeds_accept_units_and_ask_about_ambiguous_units() {
        assert_eq!(try_parse_speed("20 Mbps", RateDisplayUnit::BytesPerSecond).unwrap().bytes_per_second, 2_500_000);
        let o = parse_options(&args(&["--download", "2.5 MB/s", "--upload", "512"]), &["--download", "--upload"], &[], &[], 0).unwrap();
        assert_eq!(try_speed_option(&o, "--download", false).unwrap(), Some(2_621_440));
        assert_eq!(try_speed_option(&o, "--upload", false).unwrap(), Some(524_288));
        let ambiguous = parse_options(&args(&["--download", "20mb"]), &["--download"], &[], &[], 0).unwrap();
        assert_eq!(
            try_speed_option(&ambiguous, "--download", false).unwrap_err(),
            "Error: --download value '20mb' could mean bits or bytes. Write 20Mbps for megabits or 2.5MB/s for megabytes"
        );
        let bad = parse_options(&args(&["--upload", "1.5"]), &["--upload"], &[], &[], 0).unwrap();
        assert_eq!(
            try_speed_option(&bad, "--upload", false).unwrap_err(),
            "Error: --upload value '1.5' is not a speed above 0. Use a whole number of KB/s, like 1500, or say the unit, like 20Mbps or 2.5MB/s"
        );
    }

    #[test]
    fn pc_limit_set_builds_body_with_speeds_and_flags() {
        let body = pc_limit_body(&args(&["--download", "1024", "--upload", "64 KB/s", "--include-lan", "--follow-line"])).unwrap();
        assert_eq!(
            body.compact(),
            r#"{"downloadBytesPerSecond":1048576,"uploadBytesPerSecond":65536,"includeLan":true,"followLine":true}"#
        );
        let err = pc_limit_body(&args(&["--include-lan"])).unwrap_err();
        assert!(err.contains("onl pc-limit off"), "{err}");
        for value in ["0", "-5", "1.5", "abc"] {
            let err = pc_limit_body(&args(&["--download", value])).unwrap_err();
            assert!(err.contains(&format!("--download value '{value}'")), "{value}: {err}");
        }
        assert!(pc_limit_body(&args(&["--bogus"])).unwrap_err().contains("there's no --bogus option"));
    }

    #[test]
    fn ask_answer_builds_allow_once_block_and_limit_bodies() {
        let id = "7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10";
        let allow = ask_answer_body(&args(&[id, "allow"])).unwrap();
        assert_eq!(allow.compact(), format!(r#"{{"id":"{id}","choice":"Allow"}}"#));
        let once = ask_answer_body(&args(&[id, "ALLOW-ONCE"])).unwrap();
        assert_eq!(once.compact(), format!(r#"{{"id":"{id}","choice":"AllowOnce"}}"#));
        let block = ask_answer_body(&args(&[id, "block"])).unwrap();
        assert_eq!(block.compact(), format!(r#"{{"id":"{id}","choice":"Block"}}"#));
        let limit = ask_answer_body(&args(&[id, "limit", "--download", "512", "--upload", "20 Mbps"])).unwrap();
        assert_eq!(
            limit.compact(),
            format!(r#"{{"id":"{id}","choice":"Limit","downloadBytesPerSecond":524288,"uploadBytesPerSecond":2500000}}"#)
        );
        let err = ask_answer_body(&args(&[id, "allow", "--download", "1"])).unwrap_err();
        assert_eq!(err, "Error: --download and --upload only go with the limit answer.");
        let err = ask_answer_body(&args(&[id, "limit"])).unwrap_err();
        assert_eq!(err, "Error: a limit needs --download, --upload or both.");
        let err = ask_answer_body(&args(&[id, "maybe"])).unwrap_err();
        assert_eq!(err, "Error: 'maybe' isn't an answer. Use allow, once, block or limit.");
        let err = ask_answer_body(&args(&["not-a-guid", "allow"])).unwrap_err();
        assert!(err.contains("give the prompt's id"));
    }

    #[test]
    fn ask_metered_builds_on_off_and_refuses_other() {
        assert_eq!(ask_metered_body(&args(&["on"])).unwrap().compact(), r#"{"askWhenMetered":true}"#);
        assert_eq!(ask_metered_body(&args(&["OFF"])).unwrap().compact(), r#"{"askWhenMetered":false}"#);
        assert_eq!(
            ask_metered_body(&args(&["maybe"])).unwrap_err(),
            "Error: say on or off, like `onl ask metered on`."
        );
    }

    #[test]
    fn rule_target_requires_exactly_one_of_process_or_service() {
        assert_eq!(rule_target(&args(&[])).unwrap_err(), "Error: give --process or --service (one of them)");
        assert_eq!(
            rule_target(&args(&["--process", "a", "--service", "BITS"])).unwrap_err(),
            "Error: give --process or --service (one of them)"
        );
        assert_eq!(rule_target(&args(&["--process", "steam.exe"])).unwrap().compact(), r#"{"processName":"steam.exe"}"#);
        assert_eq!(rule_target(&args(&["--service", "DoSvc"])).unwrap().compact(), r#"{"serviceName":"DoSvc"}"#);
    }

    #[test]
    fn rules_add_builds_full_body_in_csharp_order() {
        let body = add_rule_body(&args(&[
            "--process", "steam", "--download", "512", "--upload", "20 Mbps", "--action", "Block",
            "--each-process", "--each-connection", "--include-children", "--skip-pc-limit", "--priority", "high",
            "--group", "Games", "--profile", "gaming", "--name", "Steam games", "--note", "why",
            "--scope", "internet", "--protocol", "tcp", "--publisher", " Valve ",
            "--ip", "10.0.0.1/8", "--port", "27015-27050,443", "--domain", "*.example.com",
            "--country", "us,de,US", "--metered-only", "--network", "Home WiFi", "--network", "Office",
        ]))
        .unwrap();
        assert_eq!(
            body.compact(),
            r#"{"processName":"steam","downloadBytesPerSecond":524288,"uploadBytesPerSecond":2500000,"action":"Block","limitEachProcess":true,"limitEachConnection":true,"includeChildren":true,"skipPcLimit":true,"trafficPriority":"High","groupName":"Games","profileName":"gaming","name":"Steam games","note":"why","trafficScope":"Internet","protocolFilter":"tcp","publisherFilter":"Valve","remoteAddressFilter":"10.0.0.1/8","remotePortFilter":"27015-27050, 443","dnsDomainFilter":"*.example.com","countryFilter":["US","DE"],"meteredOnly":true,"networkNames":["Home WiFi","Office"]}"#
        );
    }

    #[test]
    fn rules_add_port_single_is_number_and_bad_port_explains() {
        let body = add_rule_body(&args(&["--process", "x", "--port", " 443 "])).unwrap();
        assert_eq!(body.compact(), r#"{"processName":"x","action":"Limit","remotePortFilter":443}"#);
        let err = add_rule_body(&args(&["--process", "x", "--port", "99999"])).unwrap_err();
        assert!(err.contains("--port value '99999' won't do. Port 99999 doesn't exist"), "{err}");
        let err = add_rule_body(&args(&["--process", "x", "--port", "443-"])).unwrap_err();
        assert!(err.contains("--port value '443-'"), "{err}");
    }

    #[test]
    fn rules_add_schedule_hours_days_and_duration() {
        let now = DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z").unwrap().with_timezone(&Utc);
        let body = add_rule_body_at(
            &args(&[
                "--process", "x", "--hours", "8:00-12:00", "--hours", "13:00-17:30",
                "--days", "mon,wed,fri", "--duration", "1h30m",
            ]),
            Some(now),
        )
        .unwrap();
        let json: Value = serde_json::from_str(&body.compact()).unwrap();
        assert_eq!(json["activeUntil"], "2026-12-27T13:30:00Z");
        assert_eq!(json["schedule"]["startTime"], "08:00:00");
        assert_eq!(json["schedule"]["endTime"], "12:00:00");
        assert_eq!(
            json["schedule"]["moreHours"],
            serde_json::json!([{"startTime": "13:00:00", "endTime": "17:30:00"}])
        );
        assert_eq!(
            json["schedule"]["activeDays"],
            serde_json::json!(["Monday", "Wednesday", "Friday"])
        );
        let err = add_rule_body(&args(&["--process", "x", "--hours", "8-12"])).unwrap_err();
        assert_eq!(err, "Error: --hours value '8-12' isn't a start and an end like 08:00-12:00");
        let err = add_rule_body(&args(&["--process", "x", "--hours", "08:00-12:00", "--days", "Funday"])).unwrap_err();
        assert_eq!(err, "Error: --days value 'Funday' isn't a day. Use names like Mon,Tue,Wed");
        let err = add_rule_body(&args(&["--process", "x", "--duration", "0m"])).unwrap_err();
        assert!(err.contains("--duration value '0m' isn't valid"));
    }

    #[test]
    fn rules_add_validates_scope_protocol_ip_domain_country_profile() {
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--scope", "wan"])).unwrap_err(),
            "Error: --scope value 'wan' isn't All, Internet or Local"
        );
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--protocol", "Icmp"])).unwrap_err(),
            "Error: --protocol value 'Icmp' isn't Tcp or Udp"
        );
        assert!(add_rule_body(&args(&["--process", "x", "--ip", "example.com"])).unwrap_err().contains("--ip value 'example.com'"));
        assert!(add_rule_body(&args(&["--process", "x", "--domain", "https://example.com"])).unwrap_err().contains("--domain value"));
        assert!(add_rule_body(&args(&["--process", "x", "--country", "USA"])).unwrap_err().contains("--country value 'USA'"));
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--profile", "a/b"])).unwrap_err(),
            "Error: --profile: Profile name cannot contain control characters or path separators."
        );
        assert_eq!(
            add_rule_body(&args(&["--process", "x", "--download", "fast"])).unwrap_err(),
            "Error: --download value 'fast' is not a speed. Use a whole number of KB/s, like 1500, or say the unit, like 20Mbps or 2.5MB/s"
        );
    }

    #[test]
    fn rules_add_defaults_and_absent_fields() {
        let body = add_rule_body(&args(&["--service", "BITS", "--download", "1024", "--upload", "0"])).unwrap();
        assert_eq!(
            body.compact(),
            r#"{"serviceName":"BITS","downloadBytesPerSecond":1048576,"uploadBytesPerSecond":0,"action":"Limit"}"#
        );
        assert!(add_rule_body(&args(&["--bogus", "1"])).is_err());
        assert!(add_rule_body(&args(&["--process", "x", "--metered", "true"])).is_err());
        assert!(add_rule_body(&args(&["--process", "x", "--network"])).is_err());
    }

    #[test]
    fn stats_path_matches_defaults_strictness_and_escaping() {
        assert_eq!(stats_path(&args(&["top"])).unwrap(), "/api/v1/stats/top?days=7&limit=20");
        assert_eq!(
            stats_path(&args(&["top", "--days", "30", "--limit", "5"])).unwrap(),
            "/api/v1/stats/top?days=30&limit=5"
        );
        assert_eq!(
            stats_path(&args(&["hourly", "--process", "My App & Co", "--hours", "48"])).unwrap(),
            "/api/v1/stats/hourly?processName=My%20App%20%26%20Co&hours=48"
        );
        assert_eq!(
            stats_path(&args(&["daily", "--process", "steam.exe", "--days", "30", "--csv"])).unwrap(),
            "/api/v1/stats/daily?processName=steam.exe&days=30&format=csv"
        );
        assert_eq!(
            stats_path(&args(&["hourly", "--days", "7"])).unwrap_err(),
            "Error: there's no --days option here. Run `onl help` for the ones there are."
        );
        assert_eq!(
            stats_path(&args(&["top", "--days", "0"])).unwrap_err(),
            "Error: --days value '0' is not a whole number above 0"
        );
        assert_eq!(
            stats_path(&args(&["weekly"])).unwrap_err(),
            "Error: there are no 'weekly' stats. Use top, hourly or daily."
        );
        assert_eq!(stats_path(&args(&[])).unwrap_err(), "Error: say which stats: top, hourly or daily.");
    }

    #[test]
    fn profile_helpers_build_triggers_and_pc_limit() {
        let (name, body) = profile_triggers_body(&args(&["Gaming", "--program", "steam", "--program", "game.exe"])).unwrap();
        assert_eq!(name, "Gaming");
        assert_eq!(body.compact(), r#"{"programs":["steam","game.exe"]}"#);
        let (_, cleared) = profile_triggers_body(&args(&["Gaming", "--clear"])).unwrap();
        assert_eq!(cleared.compact(), r#"{"programs":[],"networks":[]}"#);
        assert!(profile_triggers_body(&args(&["Gaming"])).unwrap_err().contains("give a profile and what switches to it"));
        assert_eq!(normalize_profile_name(" default ").unwrap(), "Default");
        assert!(normalize_profile_name("..").is_err());
        let (name, body) = profile_pc_limit(&args(&["Gaming", "--download", "20 Mbps"])).unwrap();
        assert_eq!(name, "Gaming");
        assert_eq!(body.unwrap().compact(), r#"{"downloadBytesPerSecond":2500000,"uploadBytesPerSecond":0,"includeLan":false,"followLine":false}"#);
        assert!(profile_pc_limit(&args(&["Gaming", "--clear"])).unwrap().1.is_none());
        assert!(profile_pc_limit(&args(&[])).is_err());
    }

    #[test]
    fn history_change_validates_and_builds_body() {
        assert_eq!(history_change(&args(&["--hourly", "30"])).unwrap(), (Some(30), None));
        assert_eq!(history_change(&args(&["--daily", "keep"])).unwrap(), (None, Some(0)));
        assert_eq!(history_body(Some(30), Some(0)).compact(), r#"{"hourlyDays":30,"dailyDays":0}"#);
        assert_eq!(
            history_change(&args(&[])).unwrap_err(),
            "Error: give --hourly, --daily or both, in days. --daily keep keeps daily totals for good."
        );
        assert_eq!(
            history_change(&args(&["--hourly", "10"])).unwrap_err(),
            "Error: Hourly history is kept for 30 to 365 days, not 10."
        );
        assert_eq!(
            history_change(&args(&["--daily", "30"])).unwrap_err(),
            "Error: Daily totals are kept for 90 to 3650 days, or `keep` to keep them for good, not 30."
        );
        assert_eq!(
            history_change(&args(&["--daily", "often"])).unwrap_err(),
            "Error: --daily value 'often' is not a number of days, like 90. To keep daily totals for good, use keep"
        );
        assert_eq!(history_keep_change(&args(&["--keep-hourly", "60", "--keep-daily", "keep"])).unwrap(), (Some(60), Some(0)));
    }

    #[test]
    fn history_removal_note_names_what_goes_and_how_to_undo() {
        let before = Utc::now() + chrono::Duration::days(1);
        let reply = format!(
            r#"{{"hourlyDays":30,"dailyDays":90,"nextCleanupAt":"{}","previous":{{"hourlyDays":90,"dailyDays":0}}}}"#,
            before.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
        let note = history_removal_note(&reply).unwrap();
        assert!(note.contains("removes hourly history older than 30 days and daily totals older than 90 days"), "{note}");
        assert!(note.contains("`onl history set --hourly 90 --daily keep`"), "{note}");
        let none = r#"{"hourlyDays":90,"dailyDays":90,"nextCleanupAt":"2030-01-01T00:00:00Z","previous":{"hourlyDays":90,"dailyDays":90}}"#;
        assert!(history_removal_note(none).is_none());
        assert!(history_removal_note("not json").is_none());
    }

    #[test]
    fn auto_pause_parses_and_applies_each_verb() {
        let current = AutoPauseConfig::parse_json(r#"{"enabled":true,"processes":["VALORANT-Win64-Shipping.exe"]}"#).unwrap();
        assert_eq!(current.processes, vec!["VALORANT-Win64-Shipping".to_string()]);
        let added = apply_auto_pause_args(&current, &args(&["add", "game.exe"])).unwrap();
        assert_eq!(added.processes, vec!["VALORANT-Win64-Shipping".to_string(), "game".to_string()]);
        let removed = apply_auto_pause_args(&added, &args(&["remove", "GAME"])).unwrap();
        assert_eq!(removed.processes, vec!["VALORANT-Win64-Shipping".to_string()]);
        assert!(!apply_auto_pause_args(&current, &args(&["off"])).unwrap().enabled);
        assert!(apply_auto_pause_args(&current, &args(&["clear"])).unwrap().processes.is_empty());
        let set = apply_auto_pause_args(&current, &args(&["set", "a.exe, b", "c"])).unwrap();
        assert_eq!(set.processes, vec!["a".to_string(), "b".to_string(), "c".to_string()]);
        assert_eq!(
            apply_auto_pause_args(&current, &args(&["add", "bad/name"])).unwrap_err(),
            "Error: 'bad/name' is not a valid process name."
        );
        assert_eq!(
            apply_auto_pause_args(&current, &args(&["set", "ok,bad*name"])).unwrap_err(),
            "Error: 'bad*name' can't be a process name. The list wasn't changed."
        );
        assert!(apply_auto_pause_args(&current, &args(&["add"])).unwrap_err().contains("give a process name to add"));
        assert!(apply_auto_pause_args(&current, &args(&["add", "a", "b"])).unwrap_err().contains("isn't expected here"));
        assert!(apply_auto_pause_args(&current, &args(&["on", "--x"])).is_err());
        assert!(apply_auto_pause_args(&current, &args(&["zap"])).unwrap_err().contains("unknown auto-pause subcommand 'zap'"));
        assert!(AutoPauseConfig::parse_json(r#"{"error":"nope"}"#).is_err());
    }

    #[test]
    fn metered_names_change_case_insensitively() {
        let current = vec!["Home WiFi".to_string(), "Office".to_string()];
        assert_eq!(
            change_metered_names(&current, &["office".into(), "My phone".into()], true),
            vec!["Home WiFi", "office", "My phone"]
        );
        assert_eq!(change_metered_names(&current, &["HOME WIFI".into()], false), vec!["Office"]);
        assert_eq!(parse_metered_names(r#"{"Names":["A","a"," B "]}"#).unwrap(), vec!["A", "B"]);
        assert!(parse_metered_names("{}").is_err());
    }

    #[test]
    fn close_connections_parses_and_filters_tcp() {
        assert_eq!(parse_close_connections(&args(&["--pid", "0123"])).unwrap(), (123, None));
        assert_eq!(parse_close_connections(&args(&["--pid", "123", "--local-port", "443"])).unwrap(), (123, Some(443)));
        assert_eq!(parse_close_connections(&args(&[])).unwrap_err(), "Error: say whose connections with --pid <id>");
        assert_eq!(parse_close_connections(&args(&["--pid", "1", "--local-port", "70000"])).unwrap_err(), "Error: --local-port value '70000' is not a port");
        let open: Vec<Value> = serde_json::from_str(r#"[
            {"protocol":"Tcp","localPort":443,"remotePort":5000},
            {"protocol":"Udp","localPort":443,"remotePort":5000},
            {"protocol":"TCP","localPort":8080,"remotePort":5000}
        ]"#).unwrap();
        let tcp = tcp_connections_to_close(&open, None);
        assert_eq!(tcp.len(), 2);
        let one = tcp_connections_to_close(&open, Some(443));
        assert_eq!(one.len(), 1);
    }
}
