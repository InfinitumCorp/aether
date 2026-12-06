//! Loader for the vendored inf512-v1 known-answer vectors.
//!
//! The JSON is parsed without external crates (no serde in this crate's dependency
//! tree beyond what the crypto stacks already pull): only flat fields of string,
//! number and one-level arrays are needed. Keeping this tiny avoids a serde
//! dependency for test-only data while still consuming the exact upstream file.

/// Loads and parses the vendored vector file.
pub fn load() -> Value {
    Value::load()
}

/// Minimal lazily-parsed view over `third_party/inf512-v1/vectors/inf512-v1.json`.
///
/// Only what the tests need: named top-level keys whose values are either objects
/// with scalar/array members or arrays of such objects. Values expose `.as_str()`,
/// `.as_u64()`, indexing by key and iteration for arrays/objects.
pub struct Value {
    raw: String,
}

impl Value {
    /// Parses the vendored vector file, embedded at compile time.
    pub fn load() -> Value {
        const VECTORS: &str = include_str!("../third_party/inf512-v1/vectors/inf512-v1.json");
        let mut p = Parser { s: VECTORS, i: 0 };
        let v = p.value();
        p.skip_ws();
        assert!(p.i >= p.s.len(), "trailing bytes in vectors file");
        v
    }

    pub fn as_str(&self) -> Option<&str> {
        self.raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')).map(trim_unescaped)
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.raw.parse().ok()
    }

    pub fn as_array(&self) -> Vec<Value> {
        debug_assert!(self.raw.starts_with('['));
        split_commas(&self.raw[1..self.raw.len() - 1]).into_iter().map(Value::new).collect()
    }

    /// Object member lookup: `v["gcm"]`, `case["master"]`.
    #[allow(clippy::needless_lifetimes)]
    pub fn get(&self, key: &str) -> Value {
        debug_assert!(self.raw.starts_with('{'));
        for pair in split_commas(&self.raw[1..self.raw.len() - 1]) {
            if let Some(colon) = find_top_level_colon(&pair) {
                let k = Value::new(pair[..colon].trim());
                if k.as_str() == Some(key) {
                    return Value::new(pair[colon + 1..].trim());
                }
            }
        }
        panic!("key not found in vectors: {key}");
    }

    fn new(raw: &str) -> Value {
        Value { raw: raw.trim().to_owned() }
    }
}

impl std::ops::Index<&str> for Value {
    type Output = Value;
    fn index(&self, key: &str) -> &Value {
        // `get` panics on a missing key; box so Index can hand back a reference.
        match self.get(key) {
            v => Box::leak(Box::new(v)),
        }
    }
}

impl std::ops::Index<usize> for Value {
    type Output = Value;
    fn index(&self, i: usize) -> &Value {
        let arr = self.as_array();
        Box::leak(Box::new(arr.into_iter().nth(i).unwrap_or_else(|| panic!("index {i} out of range"))))
    }
}

fn trim_unescaped(s: &str) -> &str {
    // Vector strings contain no escapes; assert so any future drift surfaces loudly.
    debug_assert!(!s.contains('\\'), "unexpected escape in vectors");
    s
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.s.as_bytes().get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Value {
        self.skip_ws();
        let start = self.i;
        match self.s.as_bytes()[self.i] {
            b'{' | b'[' => {
                let mut depth = 0usize;
                let mut in_str = false;
                while self.i < self.s.len() {
                    let b = self.s.as_bytes()[self.i];
                    if in_str {
                        if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' | b'[' => depth += 1,
                            b'}' | b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    self.i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    self.i += 1;
                }
                Value::new(&self.s[start..self.i])
            }
            b'"' => {
                self.i += 1;
                while self.s.as_bytes()[self.i] != b'"' {
                    self.i += 1;
                }
                self.i += 1;
                Value::new(&self.s[start..self.i])
            }
            _ => {
                while self.i < self.s.len()
                    && !matches!(self.s.as_bytes()[self.i], b',' | b'}' | b']')
                {
                    self.i += 1;
                }
                Value::new(self.s[start..self.i].trim())
            }
        }
    }
}

/// Splits on commas at bracket depth 0, outside strings.
fn split_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut start = 0usize;
    for (i, &b) in s.as_bytes().iter().enumerate() {
        if in_str {
            if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                b',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    out.push(&s[start..]);
    out.into_iter().filter(|x| !x.trim().is_empty()).collect()
}

fn find_top_level_colon(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_str = false;
    for (i, &b) in s.as_bytes().iter().enumerate() {
        if in_str {
            if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                b':' if depth == 0 => return Some(i),
                _ => {}
            }
        }
    }
    None
}
