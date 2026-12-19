//! A small order-preserving JSON parser that also accepts comments and trailing commas, as the
//! C# diagnostics redactor does (`JsonDocumentOptions { CommentHandling = Skip, AllowTrailingCommas = true }`).

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Node::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Node::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Node]> {
        match self {
            Node::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Node)]> {
        match self {
            Node::Object(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Node::Null)
    }

    /// Indented JSON (2 spaces), like `JsonSerializerOptions { WriteIndented = true }`.
    pub fn to_pretty(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    /// Single-line JSON.
    pub fn to_compact(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out);
        out
    }

    fn write_pretty(&self, out: &mut String, level: usize) {
        match self {
            Node::Null => out.push_str("null"),
            Node::Bool(true) => out.push_str("true"),
            Node::Bool(false) => out.push_str("false"),
            Node::Number(n) => out.push_str(n),
            Node::String(s) => out.push_str(&json_quote(s)),
            Node::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    indent(out, level + 1);
                    item.write_pretty(out, level + 1);
                }
                out.push('\n');
                indent(out, level);
                out.push(']');
            }
            Node::Object(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    indent(out, level + 1);
                    out.push_str(&json_quote(key));
                    out.push_str(": ");
                    value.write_pretty(out, level + 1);
                }
                out.push('\n');
                indent(out, level);
                out.push('}');
            }
        }
    }

    fn write_compact(&self, out: &mut String) {
        match self {
            Node::Null => out.push_str("null"),
            Node::Bool(true) => out.push_str("true"),
            Node::Bool(false) => out.push_str("false"),
            Node::Number(n) => out.push_str(n),
            Node::String(s) => out.push_str(&json_quote(s)),
            Node::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact(out);
                }
                out.push(']');
            }
            Node::Object(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_quote(key));
                    out.push(':');
                    value.write_compact(out);
                }
                out.push('}');
            }
        }
    }
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level * 2 {
        out.push(' ');
    }
}

fn json_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Parses JSON with `//` and `/* */` comments and trailing commas allowed.
pub fn parse(input: &str) -> Result<Node, String> {
    let mut p = Parser {
        chars: input.chars().collect(),
        i: 0,
    };
    p.skip_trivia();
    let node = p.value()?;
    p.skip_trivia();
    if p.i != p.chars.len() {
        return Err(format!("unexpected trailing content at position {}", p.i));
    }
    Ok(node)
}

struct Parser {
    chars: Vec<char>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.i += 1;
        }
        c
    }

    fn skip_trivia(&mut self) {
        loop {
            while matches!(self.peek(), Some(c) if c.is_whitespace()) {
                self.i += 1;
            }
            if self.peek() == Some('/') {
                match self.chars.get(self.i + 1).copied() {
                    Some('/') => {
                        self.i += 2;
                        while let Some(c) = self.peek() {
                            if c == '\n' || c == '\r' {
                                break;
                            }
                            self.i += 1;
                        }
                        continue;
                    }
                    Some('*') => {
                        self.i += 2;
                        while self.i < self.chars.len() {
                            if self.peek() == Some('*') && self.chars.get(self.i + 1) == Some(&'/') {
                                self.i += 2;
                                break;
                            }
                            self.i += 1;
                        }
                        continue;
                    }
                    _ => break,
                }
            }
            break;
        }
    }

    fn value(&mut self) -> Result<Node, String> {
        match self.peek() {
            Some('{') => self.object(),
            Some('[') => self.array(),
            Some('"') => Ok(Node::String(self.string()?)),
            Some('t') => {
                self.literal("true")?;
                Ok(Node::Bool(true))
            }
            Some('f') => {
                self.literal("false")?;
                Ok(Node::Bool(false))
            }
            Some('n') => {
                self.literal("null")?;
                Ok(Node::Null)
            }
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            Some(c) => Err(format!("unexpected '{c}' at position {}", self.i)),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn literal(&mut self, text: &str) -> Result<(), String> {
        for expected in text.chars() {
            if self.bump() != Some(expected) {
                return Err(format!("invalid literal at position {}", self.i));
            }
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Node, String> {
        let start = self.i;
        if self.peek() == Some('-') {
            self.i += 1;
        }
        match self.peek() {
            Some('0') => self.i += 1,
            Some('1'..='9') => {
                while matches!(self.peek(), Some('0'..='9')) {
                    self.i += 1;
                }
            }
            _ => return Err(format!("invalid number at position {}", self.i)),
        }
        if self.peek() == Some('.') {
            self.i += 1;
            if !matches!(self.peek(), Some('0'..='9')) {
                return Err(format!("invalid number at position {}", self.i));
            }
            while matches!(self.peek(), Some('0'..='9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.i += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some('0'..='9')) {
                return Err(format!("invalid number at position {}", self.i));
            }
            while matches!(self.peek(), Some('0'..='9')) {
                self.i += 1;
            }
        }
        Ok(Node::Number(self.chars[start..self.i].iter().collect()))
    }

    fn string(&mut self) -> Result<String, String> {
        if self.bump() != Some('"') {
            return Err("expected string".to_string());
        }
        let mut out = String::new();
        loop {
            let c = self.bump().ok_or_else(|| "unterminated string".to_string())?;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self.bump().ok_or_else(|| "unterminated escape".to_string())?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let first = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&first)
                                && self.peek() == Some('\\')
                                && self.chars.get(self.i + 1) == Some(&'u')
                            {
                                self.i += 2;
                                let second = self.hex4()?;
                                if (0xDC00..=0xDFFF).contains(&second) {
                                    let combined = 0x10000
                                        + (((first - 0xD800) as u32) << 10)
                                        + (second - 0xDC00) as u32;
                                    out.push(char::from_u32(combined).unwrap_or('\u{fffd}'));
                                } else {
                                    out.push('\u{fffd}');
                                }
                            } else {
                                out.push(char::from_u32(first as u32).unwrap_or('\u{fffd}'));
                            }
                        }
                        other => {
                            return Err(format!("invalid escape '\\{other}' at position {}", self.i))
                        }
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(format!("control character in string at position {}", self.i))
                }
                c => out.push(c),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let c = self.bump().ok_or_else(|| "unterminated unicode escape".to_string())?;
            let digit = c
                .to_digit(16)
                .ok_or_else(|| format!("invalid unicode escape at position {}", self.i))?;
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }

    fn object(&mut self) -> Result<Node, String> {
        self.i += 1; // {
        let mut fields: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_trivia();
            if self.peek() == Some('}') {
                self.i += 1;
                return Ok(Node::Object(fields));
            }
            let key = self.string()?;
            self.skip_trivia();
            if self.bump() != Some(':') {
                return Err(format!("expected ':' at position {}", self.i));
            }
            self.skip_trivia();
            let value = self.value()?;
            // Later duplicate keys overwrite earlier ones, as JsonNode does.
            if let Some(existing) = fields.iter_mut().find(|(k, _)| *k == key) {
                existing.1 = value;
            } else {
                fields.push((key, value));
            }
            self.skip_trivia();
            match self.peek() {
                Some(',') => {
                    self.i += 1;
                }
                Some('}') => {
                    self.i += 1;
                    return Ok(Node::Object(fields));
                }
                _ => return Err(format!("expected ',' or '}}' at position {}", self.i)),
            }
        }
    }

    fn array(&mut self) -> Result<Node, String> {
        self.i += 1; // [
        let mut items = Vec::new();
        loop {
            self.skip_trivia();
            if self.peek() == Some(']') {
                self.i += 1;
                return Ok(Node::Array(items));
            }
            items.push(self.value()?);
            self.skip_trivia();
            match self.peek() {
                Some(',') => {
                    self.i += 1;
                }
                Some(']') => {
                    self.i += 1;
                    return Ok(Node::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at position {}", self.i)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_trailing_commas_and_keeps_order() {
        let node = parse(
            r#"// header
            [
              {"b":1,"a":"x", // trailing comment
               "nested":{"k":[true,false,null],},},
            ]"#,
        )
        .unwrap();
        let arr = node.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let obj = arr[0].as_object().unwrap();
        assert_eq!(obj[0].0, "b");
        assert_eq!(obj[1].0, "a");
        assert_eq!(obj[2].0, "nested");
        assert_eq!(
            node.to_compact(),
            r#"[{"b":1,"a":"x","nested":{"k":[true,false,null]}}]"#
        );
        assert_eq!(
            node.to_pretty(),
            "[\n  {\n    \"b\": 1,\n    \"a\": \"x\",\n    \"nested\": {\n      \"k\": [\n        true,\n        false,\n        null\n      ]\n    }\n  }\n]"
        );
    }

    #[test]
    fn decodes_string_escapes_and_surrogates() {
        let node = parse(r#""C:\\Users\\Bob\n\u00e9 \ud83d\ude00""#).unwrap();
        assert_eq!(node.as_str().unwrap(), "C:\\Users\\Bob\n\u{e9} \u{1f600}");
        assert_eq!(node.to_compact(), "\"C:\\\\Users\\\\Bob\\n\u{e9} \u{1f600}\"");
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(parse("").is_err());
        assert!(parse("{").is_err());
        assert!(parse("{\"a\":}").is_err());
        assert!(parse("[1 2]").is_err());
        assert!(parse("{\"a\":1} x").is_err());
        assert!(parse("\"unterminated").is_err());
    }

    #[test]
    fn parses_plain_values() {
        assert_eq!(parse("null").unwrap(), Node::Null);
        assert_eq!(parse(" true ").unwrap(), Node::Bool(true));
        assert_eq!(parse("-12.5e3").unwrap(), Node::Number("-12.5e3".into()));
        assert!(parse("01").is_err());
        assert_eq!(parse("{}").unwrap().to_pretty(), "{}");
        assert_eq!(parse("[]").unwrap().to_pretty(), "[]");
    }
}
