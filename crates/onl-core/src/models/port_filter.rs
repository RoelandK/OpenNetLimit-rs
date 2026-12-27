//! Remote-port filters written the way people write them: one port (`443`), a range
//! (`27015-27050`) or a list of both (`80, 443, 8000-8100`). Ported from the OpenNetLimit 1.3.1
//! `PortFilter` model, including its JSON form: a plain number when the text is only a number,
//! otherwise the text itself.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// What's wrong with ports as someone wrote them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortFilterProblem {
    #[default]
    None,
    /// Nothing where a port belongs: an empty filter, or a comma with nothing beside it.
    Missing,
    NotAPort,
    OutOfRange,
    /// A range with its higher port first, which would cover nothing.
    Backwards,
}

/// The remote ports a rule covers. Read once and never changed; `contains` is a few comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortFilter {
    /// The ports in the order they were written, like "80, 443, 8000-8100", or the text as it
    /// came when it can't be read.
    text: String,
    /// Lowest first, with ones that overlap or follow on merged. Empty when unreadable.
    ports: Vec<(i32, i32)>,
    problem: PortFilterProblem,
    wrong_part: String,
}

impl Default for PortFilter {
    fn default() -> Self {
        Self::parse("")
    }
}

fn is_ascii_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// The same ports lowest first, with the ones that overlap or follow on made one.
fn join_overlapping(mut ports: Vec<(i32, i32)>) -> Vec<(i32, i32)> {
    ports.sort_by_key(|&(first, _)| first);
    let mut joined: Vec<(i32, i32)> = Vec::with_capacity(ports.len());
    for (first, last) in ports {
        if let Some(previous) = joined.last_mut() {
            if first <= previous.1 + 1 {
                previous.1 = previous.1.max(last);
                continue;
            }
        }
        joined.push((first, last));
    }
    joined
}

impl PortFilter {
    /// Reads ports as people write them. One it can't read says so in [`problem`](Self::problem)
    /// and covers no port.
    pub fn parse(text: &str) -> Self {
        let wrong = |problem: PortFilterProblem, part: &str| Self {
            text: text.to_string(),
            ports: Vec::new(),
            problem,
            wrong_part: part.to_string(),
        };
        let parts: Vec<&str> = text.split(',').collect();
        let mut ranges: Vec<(i32, i32)> = Vec::with_capacity(parts.len());
        let mut written: Vec<String> = Vec::with_capacity(parts.len());
        for part in parts {
            let part = part.trim();
            if part.is_empty() {
                return wrong(PortFilterProblem::Missing, part);
            }
            let (first_text, last_text) = match part.find('-') {
                Some(dash) => (part[..dash].trim(), part[dash + 1..].trim()),
                None => (part, part),
            };
            if !is_ascii_digits(first_text) || !is_ascii_digits(last_text) {
                return wrong(PortFilterProblem::NotAPort, part);
            }
            // Too many digits for a port is only a port that's far too high.
            let Ok(first) = first_text.parse::<i64>() else {
                return wrong(PortFilterProblem::OutOfRange, first_text);
            };
            let Ok(last) = last_text.parse::<i64>() else {
                return wrong(PortFilterProblem::OutOfRange, last_text);
            };
            if !(1..=65535).contains(&first) {
                return wrong(PortFilterProblem::OutOfRange, first_text);
            }
            if !(1..=65535).contains(&last) {
                return wrong(PortFilterProblem::OutOfRange, last_text);
            }
            if first > last {
                return wrong(PortFilterProblem::Backwards, part);
            }
            let (first, last) = (first as i32, last as i32);
            written.push(if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            });
            ranges.push((first, last));
        }
        Self {
            text: written.join(", "),
            ports: join_overlapping(ranges),
            problem: PortFilterProblem::None,
            wrong_part: String::new(),
        }
    }

    /// The ports in the order they were written, or the text as it came when unreadable.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn problem(&self) -> PortFilterProblem {
        self.problem
    }

    pub fn wrong_part(&self) -> &str {
        &self.wrong_part
    }

    /// Why the text can't be read, in words, or `None`.
    pub fn error(&self) -> Option<String> {
        match self.problem {
            PortFilterProblem::None => None,
            PortFilterProblem::Missing if self.text.trim().is_empty() => {
                Some("The port filter is empty.".to_string())
            }
            PortFilterProblem::Missing => Some(format!(
                "\"{}\" has a comma with no port beside it.",
                self.text
            )),
            PortFilterProblem::OutOfRange => Some(format!(
                "Port {} doesn't exist. Ports go from 1 to 65535.",
                self.wrong_part
            )),
            PortFilterProblem::Backwards => Some(format!(
                "The port range {} is backwards. The lower port goes first.",
                self.wrong_part
            )),
            PortFilterProblem::NotAPort => Some(format!(
                "\"{}\" isn't a port. Use one like 443, a range like 27015-27050, or a list like 80, 443, 8000-8100.",
                self.wrong_part
            )),
        }
    }

    /// The one number the text is, or `None` for a range or a list. Files and API clients from
    /// before there were lists use a number, so one port is still written as one, a wrong one
    /// included.
    pub fn number(&self) -> Option<i32> {
        self.text.trim().parse::<i32>().ok()
    }

    /// Whether `port` is one of the covered ports.
    pub fn contains(&self, port: i32) -> bool {
        self.ports
            .iter()
            .any(|&(first, last)| port >= first && port <= last)
    }
}

impl fmt::Display for PortFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl From<i32> for PortFilter {
    fn from(port: i32) -> Self {
        Self::parse(&port.to_string())
    }
}

impl From<&str> for PortFilter {
    fn from(text: &str) -> Self {
        Self::parse(text)
    }
}

impl Serialize for PortFilter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.number() {
            Some(port) => serializer.serialize_i64(port as i64),
            None => serializer.serialize_str(&self.text),
        }
    }
}

impl<'de> Deserialize<'de> for PortFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PortFilterVisitor;
        const MESSAGE: &str =
            "A port filter is a number like 443, or text like \"80, 443, 8000-8100\".";

        impl<'de> serde::de::Visitor<'de> for PortFilterVisitor {
            type Value = PortFilter;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a port number or a port filter string")
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<PortFilter, E> {
                match i32::try_from(value) {
                    Ok(port) => Ok(PortFilter::parse(&port.to_string())),
                    Err(_) => Err(E::custom(MESSAGE)),
                }
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<PortFilter, E> {
                match i32::try_from(value) {
                    Ok(port) => Ok(PortFilter::parse(&port.to_string())),
                    Err(_) => Err(E::custom(MESSAGE)),
                }
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<PortFilter, E> {
                Ok(PortFilter::parse(value))
            }
        }

        deserializer.deserialize_any(PortFilterVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_ports_ranges_and_lists() {
        let one = PortFilter::parse("443");
        assert_eq!(one.problem(), PortFilterProblem::None);
        assert_eq!(one.text(), "443");
        assert_eq!(one.number(), Some(443));
        assert!(one.contains(443));
        assert!(!one.contains(444));

        let range = PortFilter::parse(" 27015 - 27050 ");
        assert_eq!(range.problem(), PortFilterProblem::None);
        assert_eq!(range.text(), "27015-27050");
        assert_eq!(range.number(), None);
        assert!(range.contains(27015));
        assert!(range.contains(27050));
        assert!(!range.contains(27051));

        let list = PortFilter::parse("80, 443, 8000-8100");
        assert_eq!(list.text(), "80, 443, 8000-8100");
        assert!(list.contains(80) && list.contains(443) && list.contains(8050));
        assert!(!list.contains(81) && !list.contains(7999));
        assert_eq!(list.error(), None);
    }

    #[test]
    fn overlaps_and_adjacent_ports_are_merged_for_lookups() {
        let filter = PortFilter::parse("8000-8010, 8011-8020, 9000, 8005-8008");
        assert!(filter.contains(8000) && filter.contains(8015) && filter.contains(8020));
        assert!(!filter.contains(8021));
        assert_eq!(filter.text(), "8000-8010, 8011-8020, 9000, 8005-8008");
    }

    #[test]
    fn reports_what_is_wrong() {
        let empty = PortFilter::parse("  ");
        assert_eq!(empty.problem(), PortFilterProblem::Missing);
        assert_eq!(empty.error().as_deref(), Some("The port filter is empty."));
        assert!(!empty.contains(80));

        let gap = PortFilter::parse("80, ,443");
        assert_eq!(gap.problem(), PortFilterProblem::Missing);
        assert!(gap.error().unwrap().contains("comma with no port beside it"));

        let text = PortFilter::parse("http");
        assert_eq!(text.problem(), PortFilterProblem::NotAPort);
        assert!(text.error().unwrap().contains("\"http\" isn't a port"));

        let range = PortFilter::parse("27050-27015");
        assert_eq!(range.problem(), PortFilterProblem::Backwards);
        assert!(range.error().unwrap().contains("backwards"));

        for out in ["0", "65536", "999999999999999999999999", "80-70000"] {
            let filter = PortFilter::parse(out);
            assert_eq!(filter.problem(), PortFilterProblem::OutOfRange, "{out}");
            assert!(filter.error().unwrap().contains("1 to 65535"), "{out}");
        }
        // A single port that is out of range still round-trips as a number.
        assert_eq!(PortFilter::parse("70000").number(), Some(70000));
    }

    #[test]
    fn json_is_a_number_for_one_port_and_text_otherwise() {
        let one: PortFilter = serde_json::from_str("443").unwrap();
        assert_eq!(one.text(), "443");
        assert_eq!(serde_json::to_string(&one).unwrap(), "443");

        let list: PortFilter = serde_json::from_str("\"80,443,8000-8100\"").unwrap();
        assert_eq!(list.text(), "80, 443, 8000-8100");
        assert_eq!(
            serde_json::to_string(&list).unwrap(),
            "\"80, 443, 8000-8100\""
        );

        // Unreadable text is kept as written and still serializes as text.
        let bad: PortFilter = serde_json::from_str("\"http\"").unwrap();
        assert_eq!(bad.problem(), PortFilterProblem::NotAPort);
        assert_eq!(serde_json::to_string(&bad).unwrap(), "\"http\"");

        // A number too big for an int is refused like the original's converter.
        assert!(serde_json::from_str::<PortFilter>("99999999999").is_err());
        assert!(serde_json::from_str::<PortFilter>("null").is_err());
        assert!(serde_json::from_str::<PortFilter>("true").is_err());
        assert!(serde_json::from_str::<PortFilter>("[]").is_err());
    }
}
