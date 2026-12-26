//! Top-level analysis of a JSON document held in a string property.
//!
//! The document is checked against the RFC 8259 grammar without recursion, so a
//! deeply nested but valid document is accepted however deep it goes. Only the
//! kind of the top-level value and, for an object, the kinds of its members are
//! returned; nested values are validated and then discarded.

use std::collections::BTreeMap;

/// The kind of a JSON value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonKind {
    Object,
    Array,
    String,
    Number,
    Boolean,
    Null,
}

impl JsonKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            JsonKind::Object => "object",
            JsonKind::Array => "array",
            JsonKind::String => "string",
            JsonKind::Number => "number",
            JsonKind::Boolean => "boolean",
            JsonKind::Null => "null",
        }
    }
}

/// The top level of a valid JSON document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonTopLevel {
    pub kind: JsonKind,
    /// Members of a top-level object by decoded name. A repeated name keeps
    /// the kind of its last occurrence, as JSON object parsers do. Empty for
    /// any other kind.
    pub members: BTreeMap<String, JsonKind>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    Object,
    Array,
}

/// The top level of `text`, or `None` when `text` is not a single JSON value
/// surrounded only by JSON whitespace.
#[must_use]
pub fn json_top_level(text: &str) -> Option<JsonTopLevel> {
    let mut scanner = Scanner { text, pos: 0 };
    let mut containers: Vec<Container> = Vec::new();
    let mut top_kind = None;
    let mut members = BTreeMap::new();
    let mut top_level_key: Option<String> = None;

    'value: loop {
        scanner.skip_whitespace();
        let kind = scanner.peek_value_kind()?;
        if containers.is_empty() {
            top_kind = Some(kind);
        } else if containers.len() == 1 && containers[0] == Container::Object {
            members.insert(top_level_key.take()?, kind);
        }
        match kind {
            JsonKind::Object => {
                scanner.pos += 1;
                containers.push(Container::Object);
                scanner.skip_whitespace();
                if !scanner.eat(b'}') {
                    top_level_key = scanner.member_key(containers.len() == 1)?;
                    continue 'value;
                }
                containers.pop();
            }
            JsonKind::Array => {
                scanner.pos += 1;
                containers.push(Container::Array);
                scanner.skip_whitespace();
                if !scanner.eat(b']') {
                    continue 'value;
                }
                containers.pop();
            }
            JsonKind::String => {
                scanner.string(false)?;
            }
            JsonKind::Number => scanner.number()?,
            JsonKind::Boolean | JsonKind::Null => scanner.literal()?,
        }

        loop {
            scanner.skip_whitespace();
            let Some(container) = containers.last().copied() else {
                let kind = top_kind?;
                return (scanner.pos == text.len()).then_some(JsonTopLevel { kind, members });
            };
            match (container, scanner.next_byte()?) {
                (Container::Array, b',') => continue 'value,
                (Container::Object, b',') => {
                    scanner.skip_whitespace();
                    top_level_key = scanner.member_key(containers.len() == 1)?;
                    continue 'value;
                }
                (Container::Array, b']') | (Container::Object, b'}') => {
                    containers.pop();
                }
                _ => return None,
            }
        }
    }
}

struct Scanner<'a> {
    text: &'a str,
    pos: usize,
}

impl Scanner<'_> {
    fn bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn eat(&mut self, expected: u8) -> bool {
        let matched = self.peek() == Some(expected);
        if matched {
            self.pos += 1;
        }
        matched
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek_value_kind(&self) -> Option<JsonKind> {
        match self.peek()? {
            b'{' => Some(JsonKind::Object),
            b'[' => Some(JsonKind::Array),
            b'"' => Some(JsonKind::String),
            b'-' | b'0'..=b'9' => Some(JsonKind::Number),
            b't' | b'f' => Some(JsonKind::Boolean),
            b'n' => Some(JsonKind::Null),
            _ => None,
        }
    }

    /// A member name followed by its colon. The name is decoded only when it
    /// belongs to the top-level object; the outer `None` means invalid JSON.
    fn member_key(&mut self, decode: bool) -> Option<Option<String>> {
        if self.peek() != Some(b'"') {
            return None;
        }
        let key = self.string(decode)?;
        self.skip_whitespace();
        self.eat(b':').then_some(key)
    }

    /// A string starting at the opening quote; the decoded text when `decode`.
    fn string(&mut self, decode: bool) -> Option<Option<String>> {
        self.pos += 1;
        let mut decoded = decode.then(String::new);
        let mut segment_start = self.pos;
        loop {
            match self.peek()? {
                b'"' => {
                    if let Some(decoded) = decoded.as_mut() {
                        decoded.push_str(&self.text[segment_start..self.pos]);
                    }
                    self.pos += 1;
                    return Some(decoded);
                }
                b'\\' => {
                    if let Some(decoded) = decoded.as_mut() {
                        decoded.push_str(&self.text[segment_start..self.pos]);
                    }
                    self.pos += 1;
                    let escaped = self.escape()?;
                    if let Some(decoded) = decoded.as_mut() {
                        decoded.push(escaped);
                    }
                    segment_start = self.pos;
                }
                0x00..=0x1f => return None,
                _ => self.pos += 1,
            }
        }
    }

    /// The character an escape sequence stands for, after its backslash. A
    /// lone UTF-16 surrogate is valid JSON and decodes to U+FFFD.
    fn escape(&mut self) -> Option<char> {
        let escaped = match self.next_byte()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let unit = self.hex_unit()?;
                if (0xD800..0xDC00).contains(&unit) && self.bytes().get(self.pos..self.pos + 2) == Some(b"\\u") {
                    let checkpoint = self.pos;
                    self.pos += 2;
                    let low = self.hex_unit()?;
                    if (0xDC00..0xE000).contains(&low) {
                        let code_point = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                        return Some(char::from_u32(code_point).unwrap_or(char::REPLACEMENT_CHARACTER));
                    }
                    self.pos = checkpoint;
                }
                char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER)
            }
            _ => return None,
        };
        Some(escaped)
    }

    fn hex_unit(&mut self) -> Option<u32> {
        let digits = self.text.get(self.pos..self.pos + 4)?;
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        self.pos += 4;
        u32::from_str_radix(digits, 16).ok()
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Option<()> {
        self.eat(b'-');
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.eat(b'.') && self.digits() == 0 {
            return None;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        Some(())
    }

    fn literal(&mut self) -> Option<()> {
        let rest = &self.bytes()[self.pos..];
        let length = [b"true".as_slice(), b"false", b"null"].into_iter().find(|word| rest.starts_with(word))?.len();
        self.pos += length;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(top_level: &JsonTopLevel) -> Vec<(&str, JsonKind)> {
        top_level.members.iter().map(|(name, kind)| (name.as_str(), *kind)).collect()
    }

    fn nested_arrays(depth: usize) -> String {
        format!(r#"{{"panels": {}{}}}"#, "[".repeat(depth), "]".repeat(depth))
    }

    #[test]
    fn object_members_are_reported_with_their_kinds() {
        let top_level = json_top_level(r#"{"panels": [], "n": 1, "s": "x", "b": true, "z": null, "o": {}}"#)
            .expect("document is valid JSON");
        assert_eq!(top_level.kind, JsonKind::Object);
        assert_eq!(
            members(&top_level),
            [
                ("b", JsonKind::Boolean),
                ("n", JsonKind::Number),
                ("o", JsonKind::Object),
                ("panels", JsonKind::Array),
                ("s", JsonKind::String),
                ("z", JsonKind::Null),
            ]
        );
    }

    #[test]
    fn scalar_and_array_documents_have_no_members() {
        for (text, kind) in [("[1, 2]", JsonKind::Array), ("\"x\"", JsonKind::String), ("-0.5e+3", JsonKind::Number)] {
            let top_level = json_top_level(text).unwrap_or_else(|| panic!("{text} is valid JSON"));
            assert_eq!(top_level.kind, kind, "{text}");
            assert!(top_level.members.is_empty(), "{text}");
        }
    }

    #[test]
    fn repeated_member_keeps_the_last_kind() {
        let top_level = json_top_level(r#"{"panels": [], "panels": {}}"#).expect("document is valid JSON");
        assert_eq!(members(&top_level), [("panels", JsonKind::Object)]);
    }

    #[test]
    fn member_names_are_decoded() {
        let top_level =
            json_top_level(r#"{"pan\u0065ls": [], "\ud83d\ude00": 1, "\ud800": 2}"#).expect("document is valid JSON");
        assert_eq!(
            members(&top_level),
            [("panels", JsonKind::Array), ("\u{fffd}", JsonKind::Number), ("\u{1f600}", JsonKind::Number)]
        );
    }

    #[test]
    fn nested_members_are_not_reported() {
        let top_level =
            json_top_level(r#"{"panels": [{"title": "a", "config": {"x": [1]}}]}"#).expect("document is valid JSON");
        assert_eq!(members(&top_level), [("panels", JsonKind::Array)]);
    }

    #[test]
    fn deeply_nested_valid_document_is_accepted() {
        for depth in [127, 128, 129, 100_000] {
            let top_level = json_top_level(&nested_arrays(depth)).unwrap_or_else(|| panic!("depth {depth} is valid"));
            assert_eq!(members(&top_level), [("panels", JsonKind::Array)], "depth {depth}");
        }
    }

    #[test]
    fn deeply_nested_unbalanced_document_is_rejected() {
        for depth in [127, 128, 129, 100_000] {
            let text = format!(r#"{{"panels": {}{}}}"#, "[".repeat(depth), "]".repeat(depth - 1));
            assert_eq!(json_top_level(&text), None, "depth {depth}");
        }
    }

    #[test]
    fn surrounding_json_whitespace_is_accepted() {
        assert!(json_top_level(" \t\r\n{\"panels\": []} \n").is_some());
    }

    #[test]
    fn invalid_documents_are_rejected() {
        for text in [
            "",
            " ",
            "{",
            "{\"panels\": [}",
            "{\"panels\": []} {}",
            "{\"panels\": [],}",
            "[1,]",
            "{panels: []}",
            "{'panels': []}",
            "{\"panels\" []}",
            "{\"a\": 1 \"b\": 2}",
            "\u{feff}{}",
            "\u{a0}{}",
            "\"tab\there\"",
            "\"bad \\x escape\"",
            "\"\\u12\"",
            "\"unterminated",
            "01",
            "1.",
            ".5",
            "1e",
            "+1",
            "-",
            "tru",
            "nul",
            "True",
            "NaN",
            "Infinity",
            "[1 2]",
            "{\"a\":1}}",
            "]",
        ] {
            assert_eq!(json_top_level(text), None, "{text:?} must be rejected");
        }
    }

    #[test]
    fn valid_scalars_inside_containers_are_accepted() {
        for text in [
            r#"{"panels": [0, -0, 1.5, 2e10, 3E-2, -4.0e+1, 1e400]}"#,
            r#"{"panels": [true, false, null, "", "\"\\\/\b\f\n\r\t\u00e9"]}"#,
            r#"{"panels": [[], {}, [{}], {"a": []}]}"#,
        ] {
            assert!(json_top_level(text).is_some(), "{text} must be accepted");
        }
    }
}
