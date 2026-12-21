//! Minimal, dependency-free JSON value used by the ÆTHER Ontology for persistence,
//! the agent tool surface and canonical hashing.
//!
//! The core crate does not depend on `serde_json`; this module is deliberately small:
//! objects keep their keys sorted (deterministic output), numbers are `f64` and integers
//! are printed without a fractional part, and parsing enforces a nesting depth limit so
//! hostile input cannot exhaust the stack.

use std::collections::BTreeMap;

use crate::AetherError;

/// Maximum nesting depth accepted by [`Json::parse`].
pub const MAX_DEPTH: usize = 48;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn obj(pairs: impl IntoIterator<Item = (&'static str, Json)>) -> Json {
        Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    pub fn str(s: impl Into<String>) -> Json {
        Json::Str(s.into())
    }

    pub fn int(n: i64) -> Json {
        Json::Num(n as f64)
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(n) if n.is_finite() && n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 => {
                Some(*n as i64)
            }
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Obj(m) => Some(m),
            _ => None,
        }
    }

    /// Compact canonical JSON text (sorted keys, no insignificant whitespace).
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Num(n) => write_num(*n, out),
            Json::Str(s) => write_str(s, out),
            Json::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Json::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    /// Parses JSON text. Rejects trailing data and nesting deeper than [`MAX_DEPTH`].
    pub fn parse(text: &str) -> Result<Json, AetherError> {
        let mut p = Parser { b: text.as_bytes(), i: 0, depth: 0 };
        p.skip_ws();
        let v = p.value()?;
        p.skip_ws();
        if p.i != p.b.len() {
            return Err(AetherError::malformed("trailing data after JSON value"));
        }
        Ok(v)
    }
}

fn write_num(n: f64, out: &mut String) {
    if !n.is_finite() {
        out.push_str("null");
    } else if n.fract() == 0.0 && (-9.007_199_254_740_992e15..=9.007_199_254_740_992e15).contains(&n) {
        out.push_str(&format!("{}", n as i64));
    } else {
        out.push_str(&format!("{n}"));
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn expect(&mut self, c: u8) -> Result<(), AetherError> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(AetherError::malformed("invalid JSON syntax"))
        }
    }

    fn literal(&mut self, word: &str, v: Json) -> Result<Json, AetherError> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(AetherError::malformed("invalid JSON literal"))
        }
    }

    fn value(&mut self) -> Result<Json, AetherError> {
        match self.peek() {
            None => Err(AetherError::malformed("unexpected end of JSON")),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b'[') => self.array(),
            Some(b'{') => self.object(),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(_) => Err(AetherError::malformed("invalid JSON value")),
        }
    }

    fn enter(&mut self) -> Result<(), AetherError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(AetherError::malformed("JSON nesting too deep"));
        }
        Ok(())
    }

    fn array(&mut self) -> Result<Json, AetherError> {
        self.enter()?;
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Arr(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(AetherError::malformed("unterminated JSON array")),
            }
        }
        self.depth -= 1;
        Ok(Json::Arr(items))
    }

    fn object(&mut self) -> Result<Json, AetherError> {
        self.enter()?;
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(AetherError::malformed("JSON object keys must be strings"));
            }
            let key = self.string()?;
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            let val = self.value()?;
            if map.insert(key, val).is_some() {
                return Err(AetherError::malformed("duplicate JSON object key"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(AetherError::malformed("unterminated JSON object")),
            }
        }
        self.depth -= 1;
        Ok(Json::Obj(map))
    }

    fn number(&mut self) -> Result<Json, AetherError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        if self.peek() == Some(b'0') && self.b.get(self.i + 1).is_some_and(|c| c.is_ascii_digit()) {
            return Err(AetherError::malformed("JSON numbers may not have leading zeros"));
        }
        let digits = |p: &mut Self| {
            let s = p.i;
            while p.peek().is_some_and(|c| c.is_ascii_digit()) {
                p.i += 1;
            }
            p.i > s
        };
        if !digits(self) {
            return Err(AetherError::malformed("invalid JSON number"));
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !digits(self) {
                return Err(AetherError::malformed("invalid JSON number"));
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if !digits(self) {
                return Err(AetherError::malformed("invalid JSON number"));
            }
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| AetherError::malformed("invalid JSON number"))?;
        let n: f64 = text.parse().map_err(|_| AetherError::malformed("invalid JSON number"))?;
        if !n.is_finite() {
            return Err(AetherError::malformed("JSON number out of range"));
        }
        Ok(Json::Num(n))
    }

    fn string(&mut self) -> Result<String, AetherError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(AetherError::malformed("unterminated JSON string"));
            };
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let Some(e) = self.peek() else {
                        return Err(AetherError::malformed("unterminated JSON escape"));
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let ch = if (0xD800..0xDC00).contains(&hi) {
                                if self.peek() != Some(b'\\') || self.b.get(self.i + 1) != Some(&b'u') {
                                    return Err(AetherError::malformed("unpaired JSON surrogate"));
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(AetherError::malformed("unpaired JSON surrogate"));
                                }
                                let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                char::from_u32(cp).ok_or_else(|| AetherError::malformed("invalid JSON code point"))?
                            } else {
                                char::from_u32(hi).ok_or_else(|| AetherError::malformed("invalid JSON code point"))?
                            };
                            out.push(ch);
                        }
                        _ => return Err(AetherError::malformed("invalid JSON escape")),
                    }
                }
                c if c < 0x20 => return Err(AetherError::malformed("control character in JSON string")),
                c if c < 0x80 => out.push(c as char),
                _ => {
                    // Multi-byte UTF-8 sequence: hand the remainder to the UTF-8 decoder.
                    let start = self.i - 1;
                    let width = if c >= 0xF0 {
                        4
                    } else if c >= 0xE0 {
                        3
                    } else {
                        2
                    };
                    if start + width > self.b.len() {
                        return Err(AetherError::malformed("invalid UTF-8 in JSON string"));
                    }
                    let s = std::str::from_utf8(&self.b[start..start + width])
                        .map_err(|_| AetherError::malformed("invalid UTF-8 in JSON string"))?;
                    out.push_str(s);
                    self.i = start + width;
                }
            }
        }
        Ok(out)
    }

    fn hex4(&mut self) -> Result<u32, AetherError> {
        if self.i + 4 > self.b.len() {
            return Err(AetherError::malformed("short JSON unicode escape"));
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| AetherError::malformed("invalid JSON escape"))?;
        let v = u32::from_str_radix(s, 16).map_err(|_| AetherError::malformed("invalid JSON escape"))?;
        self.i += 4;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_nested_values() {
        let text = r#"{"b":[1,2.5,true,false,null,"x"],"a":{"z":"\u00e9\ud83d\ude00\n"}}"#;
        let v = Json::parse(text).expect("parse");
        let again = Json::parse(&v.to_text()).expect("reparse");
        assert_eq!(v, again);
        assert_eq!(v.get("b").and_then(Json::as_arr).map(|a| a.len()), Some(6));
        assert_eq!(v.get("a").and_then(|o| o.get("z")).and_then(Json::as_str), Some("é😀\n"));
    }

    #[test]
    fn canonical_output_sorts_keys_and_integers() {
        let v = Json::obj([("b", Json::int(2)), ("a", Json::Num(1.5)), ("c", Json::str("q\""))]);
        assert_eq!(v.to_text(), r#"{"a":1.5,"b":2,"c":"q\""}"#);
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in ["", "{", "[1,]", "{\"a\":1} x", "\"unterminated", "01", "tru", "{\"a\":1,\"a\":2}"] {
            assert!(Json::parse(bad).is_err(), "should reject {bad:?}");
        }
        let deep = format!("{}1{}", "[".repeat(MAX_DEPTH + 2), "]".repeat(MAX_DEPTH + 2));
        assert!(Json::parse(&deep).is_err());
    }

    #[test]
    fn integer_conversion_requires_whole_numbers() {
        assert_eq!(Json::Num(3.0).as_i64(), Some(3));
        assert_eq!(Json::Num(3.5).as_i64(), None);
        assert_eq!(Json::Num(f64::NAN).as_f64(), None);
        assert_eq!(Json::Bool(true).as_bool(), Some(true));
        assert!(Json::Null.as_obj().is_none());
    }
}
