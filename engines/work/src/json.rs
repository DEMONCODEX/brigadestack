//! A JSON value model and codec that match CPython's `json` module byte for byte.
//!
//! The Python CLI writes every shared file with `json.dumps(..., sort_keys=True)`
//! and the default `ensure_ascii=True`, and it hashes rows with the compact
//! variant. A general-purpose serializer differs in non-ASCII escaping, float
//! rendering and big-integer handling, any of which would change bytes or
//! digests on a file both implementations write. This codec keeps integers as
//! their decimal text (Python integers are unbounded) and renders floats the way
//! `float.__repr__` does.

use std::collections::BTreeMap;
use std::fmt;

/// Nesting deeper than this is refused; CPython raises `RecursionError` near 1000.
const MAX_DEPTH: usize = 512;
/// CPython refuses to convert a decimal string longer than this to an `int`.
const MAX_INT_DIGITS: usize = 4300;

/// A JSON value. Object keys are kept sorted, which is the order every Python
/// writer of these files emits.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// A decimal integer in canonical form (`-?(0|[1-9][0-9]*)`, never `-0`).
    Int(String),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Map),
}

pub type Map = BTreeMap<String, Value>;

/// Why a document could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub offset: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.message, self.offset)
    }
}

impl std::error::Error for ParseError {}

impl Value {
    pub fn int(value: i64) -> Value {
        Value::Int(value.to_string())
    }

    pub fn str(value: impl Into<String>) -> Value {
        Value::Str(value.into())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Map> {
        match self {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The value as an `i64` when it is an integer (not a bool, not a float) in range.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(text) => text.parse().ok(),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// `obj.get(key)` for an object, `None` for anything else.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|map| map.get(key))
    }

    /// Python truthiness: `None`, `False`, zero, and empty containers are falsy.
    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(flag) => *flag,
            Value::Int(text) => text != "0",
            Value::Float(number) => *number != 0.0,
            Value::Str(text) => !text.is_empty(),
            Value::Array(items) => !items.is_empty(),
            Value::Object(map) => !map.is_empty(),
        }
    }

    /// Python's `str(value)`.
    pub fn py_str(&self) -> String {
        match self {
            Value::Str(text) => text.clone(),
            other => other.py_repr(),
        }
    }

    /// Python's `repr(value)` for the value `json.loads` would have produced.
    pub fn py_repr(&self) -> String {
        match self {
            Value::Null => "None".to_string(),
            Value::Bool(true) => "True".to_string(),
            Value::Bool(false) => "False".to_string(),
            Value::Int(text) => text.clone(),
            Value::Float(number) => float_repr(*number, "inf", "-inf", "nan"),
            Value::Str(text) => str_repr(text),
            Value::Array(items) => {
                let inner: Vec<String> = items.iter().map(Value::py_repr).collect();
                format!("[{}]", inner.join(", "))
            }
            Value::Object(map) => {
                let inner: Vec<String> = map
                    .iter()
                    .map(|(key, value)| format!("{}: {}", str_repr(key), value.py_repr()))
                    .collect();
                format!("{{{}}}", inner.join(", "))
            }
        }
    }

    /// Python's `type(value).__name__` for the decoded value.
    pub fn py_type_name(&self) -> &'static str {
        match self {
            Value::Null => "NoneType",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "float",
            Value::Str(_) => "str",
            Value::Array(_) => "list",
            Value::Object(_) => "dict",
        }
    }

    /// Python's `==` between two decoded values: `1 == 1.0 == True`, containers
    /// compare element-wise, and everything else must match in type and value.
    pub fn py_eq(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Null, Value::Null) => true,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.py_eq(y))
            }
            (Value::Object(a), Value::Object(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(key, x)| b.get(key).is_some_and(|y| x.py_eq(y)))
            }
            _ => match (self.numeric(), other.numeric()) {
                (Some(Numeric::Int(a)), Some(Numeric::Int(b))) => a == b,
                (Some(Numeric::Float(a)), Some(Numeric::Float(b))) => a == b,
                (Some(Numeric::Int(a)), Some(Numeric::Float(b)))
                | (Some(Numeric::Float(b)), Some(Numeric::Int(a))) => int_equals_float(&a, b),
                _ => false,
            },
        }
    }

    fn numeric(&self) -> Option<Numeric> {
        match self {
            Value::Bool(flag) => Some(Numeric::Int(if *flag { "1" } else { "0" }.to_string())),
            Value::Int(text) => Some(Numeric::Int(text.clone())),
            Value::Float(number) => Some(Numeric::Float(*number)),
            _ => None,
        }
    }

    /// `json.dumps(value, indent=2, sort_keys=True)`.
    pub fn to_pretty(&self) -> String {
        let mut out = String::new();
        write_value(&mut out, self, Style::Pretty, 0);
        out
    }

    /// `json.dumps(value, sort_keys=True)` (`", "` and `": "` separators).
    pub fn to_line(&self) -> String {
        let mut out = String::new();
        write_value(&mut out, self, Style::Line, 0);
        out
    }

    /// `json.dumps(value, sort_keys=True, separators=(",", ":"))`.
    pub fn to_compact(&self) -> String {
        let mut out = String::new();
        write_value(&mut out, self, Style::Compact, 0);
        out
    }
}

enum Numeric {
    Int(String),
    Float(f64),
}

/// Whether the decimal integer `int` equals `float` exactly.
fn int_equals_float(int: &str, float: f64) -> bool {
    if !float.is_finite() || float.fract() != 0.0 {
        return false;
    }
    match int.parse::<i128>() {
        // Every integral f64 below 2^127 converts to i128 without loss.
        Ok(value) => float.abs() < 1.7e38 && value == float as i128,
        Err(_) => false,
    }
}

/// `int(text) + 1` on a canonical decimal integer of any size.
pub fn int_add_one(text: &str) -> String {
    if let Ok(value) = text.parse::<i128>() {
        if let Some(next) = value.checked_add(1) {
            return next.to_string();
        }
    }
    let negative = text.starts_with('-');
    let mut digits: Vec<u8> = text
        .trim_start_matches('-')
        .bytes()
        .map(|b| b - b'0')
        .collect();
    if negative {
        // Magnitude decreases; a canonical value this large never reaches zero.
        for digit in digits.iter_mut().rev() {
            if *digit == 0 {
                *digit = 9;
            } else {
                *digit -= 1;
                break;
            }
        }
    } else {
        let mut carry = true;
        for digit in digits.iter_mut().rev() {
            if *digit == 9 {
                *digit = 0;
            } else {
                *digit += 1;
                carry = false;
                break;
            }
        }
        if carry {
            digits.insert(0, 1);
        }
    }
    let body: String = digits.iter().map(|d| char::from(b'0' + d)).collect();
    let body = body.trim_start_matches('0');
    format!(
        "{}{}",
        if negative { "-" } else { "" },
        if body.is_empty() { "0" } else { body }
    )
}

/// `shlex.quote`.
pub fn shlex_quote(text: &str) -> String {
    if text.is_empty() {
        return "''".to_string();
    }
    let safe = |ch: char| ch.is_ascii_alphanumeric() || "_@%+=:,./-".contains(ch);
    if text.chars().all(safe) {
        return text.to_string();
    }
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Value::Str(value.to_string())
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Value::Str(value)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Value::Bool(value)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Value::int(value)
    }
}

impl From<usize> for Value {
    fn from(value: usize) -> Self {
        Value::Int(value.to_string())
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Value::Float(value)
    }
}

impl From<Vec<Value>> for Value {
    fn from(value: Vec<Value>) -> Self {
        Value::Array(value)
    }
}

impl From<Map> for Value {
    fn from(value: Map) -> Self {
        Value::Object(value)
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Value::Null, Into::into)
    }
}

/// Build an object from `(key, value)` pairs.
pub fn object<I, K, V>(pairs: I) -> Value
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<Value>,
{
    Value::Object(
        pairs
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect(),
    )
}

/// Build an array of strings.
pub fn string_array<I, S>(items: I) -> Value
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    Value::Array(
        items
            .into_iter()
            .map(|item| Value::Str(item.into()))
            .collect(),
    )
}

/// Python's `str.strip()`: Unicode whitespace plus the ASCII separators `\x1c`-`\x1f`.
pub fn py_strip(text: &str) -> &str {
    text.trim_matches(py_is_space)
}

pub fn py_is_space(ch: char) -> bool {
    ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch)
}

fn str_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python rounds an exact halfway case to the even digit; Rust's shortest
/// formatting rounds it up. When the value sits exactly between two candidates
/// of the shortest length and both read back as the same float, pick the even
/// one, as `repr` does.
fn tie_to_even(magnitude: f64, digits: String) -> String {
    // Two candidates of one length can both round-trip only near full precision.
    if digits.len() < 15 {
        return digits;
    }
    // A double's exact decimal expansion has at most 767 significant digits.
    let exact = format!("{magnitude:.800e}");
    let (mantissa, exponent) = exact
        .split_once('e')
        .expect("LowerExp always has an exponent");
    let expansion: String = mantissa.chars().filter(|ch| *ch != '.').collect();
    let expansion = expansion.trim_end_matches('0');
    if expansion.len() != digits.len() + 1 || !expansion.ends_with('5') {
        return digits;
    }
    let lower = &expansion[..digits.len()];
    let last_is_even = lower
        .bytes()
        .last()
        .is_some_and(|digit| (digit - b'0') % 2 == 0);
    if !last_is_even || lower == digits {
        return digits;
    }
    let candidate = format!("{}.{}e{exponent}", &lower[..1], &lower[1..]);
    match candidate.parse::<f64>() {
        Ok(parsed) if parsed == magnitude => lower.to_string(),
        _ => digits,
    }
}

/// `float.__repr__`, with the spelling of the non-finite values chosen by the caller.
fn float_repr(number: f64, inf: &str, neg_inf: &str, nan: &str) -> String {
    if number.is_nan() {
        return nan.to_string();
    }
    if number.is_infinite() {
        return if number > 0.0 { inf } else { neg_inf }.to_string();
    }
    if number == 0.0 {
        return if number.is_sign_negative() {
            "-0.0"
        } else {
            "0.0"
        }
        .to_string();
    }
    // `{:e}` yields the shortest digits that round-trip, as `repr` does.
    let scientific = format!("{:e}", number.abs());
    let (mantissa, exponent) = scientific
        .split_once('e')
        .expect("LowerExp always has an exponent");
    let exponent: i32 = exponent.parse().expect("LowerExp exponent is an integer");
    let digits: String = mantissa.chars().filter(|ch| *ch != '.').collect();
    let digits = tie_to_even(number.abs(), digits);
    let sign = if number < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exponent) {
        let body = if exponent < 0 {
            format!("0.{}{}", "0".repeat((-exponent - 1) as usize), digits)
        } else {
            let whole = exponent as usize + 1;
            if digits.len() <= whole {
                format!("{}{}.0", digits, "0".repeat(whole - digits.len()))
            } else {
                format!("{}.{}", &digits[..whole], &digits[whole..])
            }
        };
        return format!("{sign}{body}");
    }
    let mantissa = if digits.len() == 1 {
        digits
    } else {
        format!("{}.{}", &digits[..1], &digits[1..])
    };
    let exp_sign = if exponent < 0 { '-' } else { '+' };
    format!("{sign}{mantissa}e{exp_sign}{:02}", exponent.abs())
}

#[derive(Clone, Copy, PartialEq)]
enum Style {
    Pretty,
    Line,
    Compact,
}

fn write_value(out: &mut String, value: &Value, style: Style, depth: usize) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(text) => out.push_str(text),
        Value::Float(number) => out.push_str(&float_repr(*number, "Infinity", "-Infinity", "NaN")),
        Value::Str(text) => write_string(out, text),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                write_separator(out, style, depth + 1, index == 0);
                write_value(out, item, style, depth + 1);
            }
            write_close(out, style, depth);
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                write_separator(out, style, depth + 1, index == 0);
                write_string(out, key);
                out.push_str(if style == Style::Compact { ":" } else { ": " });
                write_value(out, item, style, depth + 1);
            }
            write_close(out, style, depth);
            out.push('}');
        }
    }
}

fn write_separator(out: &mut String, style: Style, depth: usize, first: bool) {
    match style {
        Style::Pretty => {
            if !first {
                out.push(',');
            }
            out.push('\n');
            out.push_str(&"  ".repeat(depth));
        }
        Style::Line => {
            if !first {
                out.push_str(", ");
            }
        }
        Style::Compact => {
            if !first {
                out.push(',');
            }
        }
    }
}

fn write_close(out: &mut String, style: Style, depth: usize) {
    if style == Style::Pretty {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// Decode one JSON document the way `json.loads` does.
///
/// Accepts `NaN`, `Infinity` and `-Infinity`, keeps the last of duplicate keys,
/// and rejects trailing data, raw control characters in strings, and a UTF-8
/// byte-order mark. Unlike CPython it also rejects an unpaired `\uD800`-style
/// surrogate, which a Rust string cannot hold.
pub fn parse(text: &str) -> Result<Value, ParseError> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        text,
        pos: 0,
    };
    parser.skip_whitespace();
    let value = parser.value(0)?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(parser.error("extra data"));
    }
    Ok(value)
}

/// Decode UTF-8 bytes; invalid UTF-8 is a parse error.
pub fn parse_bytes(bytes: &[u8]) -> Result<Value, ParseError> {
    let text = std::str::from_utf8(bytes).map_err(|err| ParseError {
        message: "invalid UTF-8".to_string(),
        offset: err.valid_up_to(),
    })?;
    parse(text)
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn error(&self, message: &str) -> ParseError {
        ParseError {
            message: message.to_string(),
            offset: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, literal: &str) -> bool {
        if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        match self.peek() {
            None => Err(self.error("expecting value")),
            Some(b'"') => {
                self.pos += 1;
                self.string().map(Value::Str)
            }
            Some(b'{') => {
                self.pos += 1;
                self.object(depth)
            }
            Some(b'[') => {
                self.pos += 1;
                self.array(depth)
            }
            Some(b'n') if self.eat("null") => Ok(Value::Null),
            Some(b't') if self.eat("true") => Ok(Value::Bool(true)),
            Some(b'f') if self.eat("false") => Ok(Value::Bool(false)),
            Some(b'N') if self.eat("NaN") => Ok(Value::Float(f64::NAN)),
            Some(b'I') if self.eat("Infinity") => Ok(Value::Float(f64::INFINITY)),
            Some(b'-') if self.eat("-Infinity") => Ok(Value::Float(f64::NEG_INFINITY)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.error("expecting value")),
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => {
                self.pos = start;
                return Err(self.error("expecting value"));
            }
        }
        let mut is_float = false;
        // CPython's number regex makes the fraction and exponent optional
        // groups: a `.` or `e` not followed by digits ends the number there.
        if self.peek() == Some(b'.') && matches!(self.bytes.get(self.pos + 1), Some(b'0'..=b'9')) {
            self.pos += 1;
            self.digits();
            is_float = true;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mark = self.pos;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                self.pos = mark;
            } else {
                is_float = true;
            }
        }
        let lexeme = &self.text[start..self.pos];
        if is_float {
            let number: f64 = lexeme.parse().map_err(|_| self.error("invalid number"))?;
            return Ok(Value::Float(number));
        }
        if lexeme.len() > MAX_INT_DIGITS {
            return Err(self.error("integer has too many digits"));
        }
        Ok(Value::Int(if lexeme == "-0" {
            "0".to_string()
        } else {
            lexeme.to_string()
        }))
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let end = self.pos + 4;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| self.error("invalid \\uXXXX escape"))?;
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err(self.error("invalid \\uXXXX escape"));
        }
        let text = std::str::from_utf8(slice).expect("hex digits are ASCII");
        let unit = u32::from_str_radix(text, 16).expect("validated hex digits");
        self.pos = end;
        Ok(unit)
    }

    fn string(&mut self) -> Result<String, ParseError> {
        let mut out = String::new();
        loop {
            let start = self.pos;
            while let Some(byte) = self.peek() {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            out.push_str(&self.text[start..self.pos]);
            match self.peek() {
                None => return Err(self.error("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let escape = self
                        .peek()
                        .ok_or_else(|| self.error("unterminated string"))?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&unit) {
                                if !self.eat("\\u") {
                                    return Err(self.error("unpaired surrogate escape"));
                                }
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return Err(self.error("unpaired surrogate escape"));
                                }
                                0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00)
                            } else {
                                unit
                            };
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.error("unpaired surrogate escape"))?;
                            out.push(ch);
                        }
                        _ => {
                            self.pos -= 1;
                            return Err(self.error("invalid \\escape"));
                        }
                    }
                }
                Some(_) => return Err(self.error("invalid control character in string")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.error("expecting ',' delimiter")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        let mut map = Map::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error("expecting property name enclosed in double quotes"));
            }
            self.pos += 1;
            let key = self.string()?;
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return Err(self.error("expecting ':' delimiter"));
            }
            self.pos += 1;
            self.skip_whitespace();
            let value = self.value(depth + 1)?;
            map.insert(key, value);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err(self.error("expecting ',' delimiter")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_render_like_python_repr() {
        let cases: &[(f64, &str)] = &[
            // Exact halfway cases round to the even digit, as in Python.
            (0.500_007_629_394_531_25, "0.5000076293945312"),
            (1.000_015_258_789_062_5, "1.0000152587890625"),
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1.5, "1.5"),
            (100.0, "100.0"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e16, "1.5e+16"),
            (1.2345678901234568e17, "1.2345678901234568e+17"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e-5, "1.5e-05"),
            (1e-100, "1e-100"),
            (-2.5, "-2.5"),
            (-0.0, "-0.0"),
            (123456.789, "123456.789"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
        ];
        for (number, expected) in cases {
            assert_eq!(Value::Float(*number).to_line(), *expected);
        }
        assert_eq!(Value::Float(f64::NAN).to_line(), "NaN");
    }

    #[test]
    fn strings_escape_like_ensure_ascii() {
        let value = Value::str("caf\u{e9} \u{1f600} \"q\" \\ \n\t\u{01}\u{7f}/");
        assert_eq!(
            value.to_line(),
            r#""caf\u00e9 \ud83d\ude00 \"q\" \\ \n\t\u0001\u007f/""#
        );
    }

    #[test]
    fn layouts_match_python_dumps() {
        let value = parse(r#"{"b": [1, {"x": null}], "a": {}, "c": [], "d": true}"#).unwrap();
        assert_eq!(
            value.to_line(),
            r#"{"a": {}, "b": [1, {"x": null}], "c": [], "d": true}"#
        );
        assert_eq!(
            value.to_compact(),
            r#"{"a":{},"b":[1,{"x":null}],"c":[],"d":true}"#
        );
        assert_eq!(
            value.to_pretty(),
            "{\n  \"a\": {},\n  \"b\": [\n    1,\n    {\n      \"x\": null\n    }\n  ],\n  \"c\": [],\n  \"d\": true\n}"
        );
    }

    #[test]
    fn integers_keep_arbitrary_precision() {
        let big = "123456789012345678901234567890";
        assert_eq!(parse(big).unwrap(), Value::Int(big.to_string()));
        assert_eq!(parse(big).unwrap().to_line(), big);
        assert_eq!(parse("-0").unwrap(), Value::Int("0".to_string()));
        assert_eq!(parse("1.50").unwrap().to_line(), "1.5");
        assert_eq!(parse("1E3").unwrap().to_line(), "1000.0");
    }

    #[test]
    fn parser_follows_python_leniency_and_strictness() {
        assert!(matches!(parse("NaN").unwrap(), Value::Float(n) if n.is_nan()));
        assert_eq!(parse("-Infinity").unwrap(), Value::Float(f64::NEG_INFINITY));
        assert_eq!(
            parse(r#"{"a": 1, "a": 2}"#).unwrap().get("a"),
            Some(&Value::int(2))
        );
        assert_eq!(parse(r#""\ud83d\ude00""#).unwrap(), Value::str("\u{1f600}"));
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "01",
            "1 2",
            "'a'",
            "\"a\nb\"",
            "\u{feff}{}",
            r#""\ud800""#,
            "tru",
            "1.",
            "-",
            "[1 2]",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} should not parse");
        }
        assert!(parse_bytes(&[b'"', 0xff, b'"']).is_err());
        let deep = "[".repeat(600) + &"]".repeat(600);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn python_equality_and_helpers() {
        assert!(Value::int(1).py_eq(&Value::Float(1.0)));
        assert!(Value::Bool(true).py_eq(&Value::int(1)));
        assert!(!Value::int(1).py_eq(&Value::str("1")));
        assert!(!Value::Null.py_eq(&Value::Bool(false)));
        assert!(
            parse("[1, {\"a\": 2.0}]")
                .unwrap()
                .py_eq(&parse("[1.0, {\"a\": 2}]").unwrap())
        );
        assert_eq!(int_add_one("41"), "42");
        assert_eq!(int_add_one("-1"), "0");
        assert_eq!(
            int_add_one("999999999999999999999999999999999999999999"),
            "1000000000000000000000000000000000000000000"
        );
        assert_eq!(shlex_quote("abc-1.2"), "abc-1.2");
        assert_eq!(shlex_quote("a b"), "'a b'");
        assert_eq!(shlex_quote("it's"), "'it'\"'\"'s'");
        assert_eq!(shlex_quote(""), "''");
    }

    #[test]
    fn python_str_and_truthiness() {
        assert_eq!(Value::int(5).py_str(), "5");
        assert_eq!(Value::Bool(true).py_str(), "True");
        assert_eq!(Value::Null.py_str(), "None");
        assert_eq!(
            parse(r#"["a", 1, {"k": null}]"#).unwrap().py_str(),
            "['a', 1, {'k': None}]"
        );
        assert!(!Value::int(0).is_truthy());
        assert!(!Value::str("").is_truthy());
        assert!(Value::str(" ").is_truthy());
        assert_eq!(py_strip(" \u{1f}x\u{a0}\n"), "x");
    }
}
