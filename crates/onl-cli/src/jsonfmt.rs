//! JSON formatting helpers that keep the original property order, matching how the C# CLI
//! formats service replies (System.Text.Json indented output preserves the order the service sent).

use serde_json::Value;

/// Re-indents (2 spaces) or compacts a JSON document. Returns `None` when `input` isn't valid JSON.
/// Property order, number spellings and string escapes are preserved as they came in.
pub fn format_json(input: &str, pretty: bool) -> Option<String> {
    let mut f = Formatter {
        bytes: input.as_bytes(),
        i: 0,
        out: String::with_capacity(input.len() + 16),
        pretty,
    };
    f.skip_ws();
    f.value(0)?;
    f.skip_ws();
    if f.i != f.bytes.len() {
        return None;
    }
    Some(f.out)
}

/// Pretty-prints JSON the way `onl` prints service replies, or returns the text unchanged when it
/// isn't JSON (matching `Program.PrintFormatted`).
pub fn pretty_or_raw(text: &str) -> String {
    match format_json(text, true) {
        Some(pretty) => pretty,
        None => text.to_string(),
    }
}

struct Formatter<'a> {
    bytes: &'a [u8],
    i: usize,
    out: String,
    pretty: bool,
}

impl<'a> Formatter<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn indent(&mut self, level: usize) {
        for _ in 0..level * 2 {
            self.out.push(' ');
        }
    }

    fn value(&mut self, level: usize) -> Option<()> {
        match self.peek()? {
            b'{' => self.object(level),
            b'[' => self.array(level),
            b'"' => self.string(),
            b't' => self.literal("true"),
            b'f' => self.literal("false"),
            b'n' => self.literal("null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, text: &str) -> Option<()> {
        if self.bytes[self.i..].starts_with(text.as_bytes()) {
            self.i += text.len();
            self.out.push_str(text);
            Some(())
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<()> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.i += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        // Input is valid UTF-8 and number tokens are ASCII.
        let text = std::str::from_utf8(&self.bytes[start..self.i]).ok()?;
        self.out.push_str(text);
        Some(())
    }

    fn string(&mut self) -> Option<()> {
        let start = self.i;
        if self.peek() != Some(b'"') {
            return None;
        }
        self.i += 1;
        loop {
            let b = self.peek()?;
            match b {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    self.i += 1;
                    let esc = self.peek()?;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.i += 1,
                        b'u' => {
                            self.i += 1;
                            for _ in 0..4 {
                                match self.peek()? {
                                    b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => self.i += 1,
                                    _ => return None,
                                }
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => self.i += 1,
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.i]).ok()?;
        self.out.push_str(text);
        Some(())
    }

    fn object(&mut self, level: usize) -> Option<()> {
        self.i += 1; // {
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.out.push_str("{}");
            return Some(());
        }
        self.out.push('{');
        if self.pretty {
            self.out.push('\n');
        }
        loop {
            self.skip_ws();
            if self.pretty {
                self.indent(level + 1);
            }
            self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.i += 1;
            self.out.push(':');
            if self.pretty {
                self.out.push(' ');
            }
            self.skip_ws();
            self.value(level + 1)?;
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.i += 1;
                    self.out.push(',');
                    if self.pretty {
                        self.out.push('\n');
                    }
                }
                b'}' => {
                    self.i += 1;
                    if self.pretty {
                        self.out.push('\n');
                        self.indent(level);
                    }
                    self.out.push('}');
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, level: usize) -> Option<()> {
        self.i += 1; // [
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.out.push_str("[]");
            return Some(());
        }
        self.out.push('[');
        if self.pretty {
            self.out.push('\n');
        }
        loop {
            self.skip_ws();
            if self.pretty {
                self.indent(level + 1);
            }
            self.value(level + 1)?;
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.i += 1;
                    if self.pretty {
                        self.out.push_str(",\n");
                    } else {
                        self.out.push(',');
                    }
                }
                b']' => {
                    self.i += 1;
                    if self.pretty {
                        self.out.push('\n');
                        self.indent(level);
                    }
                    self.out.push(']');
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

/// An object whose fields keep the order they were inserted in, like the C# `Dictionary<string, object>`
/// bodies the CLI builds for POST/PUT requests.
#[derive(Debug, Clone, Default)]
pub struct OrderedObject {
    fields: Vec<(String, Value)>,
}

impl OrderedObject {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: &str, value: impl Into<Value>) {
        self.fields.push((key.to_string(), value.into()));
    }

    pub fn compact(&self) -> String {
        let mut out = String::from("{");
        for (idx, (key, value)) in self.fields.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into()));
            out.push(':');
            out.push_str(&serde_json::to_string(value).unwrap_or_else(|_| "null".into()));
        }
        out.push('}');
        out
    }

    pub fn pretty(&self) -> String {
        format_json(&self.compact(), true).unwrap_or_else(|| self.compact())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pretty_keeps_key_order_and_lexemes() {
        let src = r#"{"b":1,"a":[1,2,{"z":true,"y":null}],"big":123456789012345678901234567890,"empty":{},"list":[]}"#;
        let expected = "{\n  \"b\": 1,\n  \"a\": [\n    1,\n    2,\n    {\n      \"z\": true,\n      \"y\": null\n    }\n  ],\n  \"big\": 123456789012345678901234567890,\n  \"empty\": {},\n  \"list\": []\n}";
        assert_eq!(format_json(src, true).unwrap(), expected);
    }

    #[test]
    fn invalid_json_returns_none() {
        assert!(format_json("not json", true).is_none());
        assert!(format_json("{\"a\":1,}", true).is_none());
        assert!(format_json("{\"a\":1} trailing", true).is_none());
        assert!(format_json("", true).is_none());
        assert!(format_json("[1,2", true).is_none());
    }

    #[test]
    fn compact_removes_whitespace_and_preserves_order() {
        let src = "{\n  \"processName\": \"steam\"\n}";
        assert_eq!(format_json(src, false).unwrap(), "{\"processName\":\"steam\"}");
    }

    #[test]
    fn pretty_or_raw_falls_back_to_input() {
        assert_eq!(pretty_or_raw("plain text"), "plain text");
        assert_eq!(pretty_or_raw("{\"a\":1}"), "{\n  \"a\": 1\n}");
    }

    #[test]
    fn ordered_object_serializes_fields_in_insertion_order() {
        let mut o = OrderedObject::new();
        o.insert("uploadBytesPerSecond", Value::from(65536));
        o.insert("downloadBytesPerSecond", Value::from(0));
        o.insert("includeLan", Value::from(true));
        o.insert("networkNames", serde_json::json!(["Home WiFi", "Work"]));
        assert_eq!(
            o.compact(),
            r#"{"uploadBytesPerSecond":65536,"downloadBytesPerSecond":0,"includeLan":true,"networkNames":["Home WiFi","Work"]}"#
        );
        assert_eq!(
            o.pretty(),
            "{\n  \"uploadBytesPerSecond\": 65536,\n  \"downloadBytesPerSecond\": 0,\n  \"includeLan\": true,\n  \"networkNames\": [\n    \"Home WiFi\",\n    \"Work\"\n  ]\n}"
        );
    }
}
