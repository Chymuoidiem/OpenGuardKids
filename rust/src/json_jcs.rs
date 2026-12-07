use pyo3::exceptions::{PyRecursionError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyInt, PyList, PyMapping, PySequence, PyString, PyTuple};
use std::collections::BTreeMap;

const MAX_DEPTH: usize = 200;
const INT_MIN_JCS: i128 = -(1i128 << 53) + 1;
const INT_MAX_JCS: i128 = (1i128 << 53) - 1;

pub fn extract_bytes_like(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.cast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Ok(ba) = obj.cast::<PyByteArray>() {
        return Ok(ba.to_vec());
    }
    if let Ok(mv) = obj.extract::<Vec<u8>>() {
        return Ok(mv);
    }
    Err(PyTypeError::new_err("Expected bytes-like object"))
}

struct JsonParser<'a, 'py> {
    py: Python<'py>,
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a, 'py> JsonParser<'a, 'py> {
    fn new(py: Python<'py>, src: &'a [u8]) -> Self {
        Self { py, src, pos: 0, depth: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> PyResult<Py<PyAny>> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(PyValueError::new_err("Extra data after JSON value"));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> PyResult<Py<PyAny>> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(PyValueError::new_err("Unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                let s = self.parse_string()?;
                Ok(PyString::new(self.py, &s).into_any().unbind())
            }
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(PyBool::new(self.py, true).to_owned().into_any().unbind())
                } else {
                    Err(PyValueError::new_err("Invalid JSON literal"))
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(PyBool::new(self.py, false).to_owned().into_any().unbind())
                } else {
                    Err(PyValueError::new_err("Invalid JSON literal"))
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(self.py.None())
                } else {
                    Err(PyValueError::new_err("Invalid JSON literal"))
                }
            }
            b'N' | b'I' => Err(PyValueError::new_err("Non-finite JSON number")),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(PyValueError::new_err("Unexpected character in JSON")),
        }
    }

    fn parse_object(&mut self) -> PyResult<Py<PyAny>> {
        if self.depth >= MAX_DEPTH {
            return Err(PyRecursionError::new_err("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let dict = PyDict::new(self.py);
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(dict.into_any().unbind());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                self.depth -= 1;
                return Err(PyValueError::new_err("Expected JSON object key string"));
            }
            let key = self.parse_string()?;
            let py_key = PyString::new(self.py, &key);
            if dict.contains(&py_key)? {
                self.depth -= 1;
                return Err(PyValueError::new_err("Duplicate JSON property"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                self.depth -= 1;
                return Err(PyValueError::new_err("Expected ':' in JSON object"));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            dict.set_item(py_key, value)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(dict.into_any().unbind());
                }
                _ => {
                    self.depth -= 1;
                    return Err(PyValueError::new_err("Expected ',' or '}' in JSON object"));
                }
            }
        }
    }

    fn parse_array(&mut self) -> PyResult<Py<PyAny>> {
        if self.depth >= MAX_DEPTH {
            return Err(PyRecursionError::new_err("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '['
        let list = PyList::empty(self.py);
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(list.into_any().unbind());
        }
        loop {
            let value = self.parse_value()?;
            list.append(value)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(list.into_any().unbind());
                }
                _ => {
                    self.depth -= 1;
                    return Err(PyValueError::new_err("Expected ',' or ']' in JSON array"));
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> PyResult<u16> {
        if self.pos + 4 > self.src.len() {
            return Err(PyValueError::new_err("Truncated \\uXXXX escape"));
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let d = match self.src[self.pos + i] {
                b'0'..=b'9' => (self.src[self.pos + i] - b'0') as u16,
                b'a'..=b'f' => (self.src[self.pos + i] - b'a' + 10) as u16,
                b'A'..=b'F' => (self.src[self.pos + i] - b'A' + 10) as u16,
                _ => return Err(PyValueError::new_err("Invalid hex digit in \\u escape")),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> PyResult<String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        let start = self.pos;
        let mut chunk_start = start;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                let tail = std::str::from_utf8(&self.src[chunk_start..self.pos])
                    .map_err(|_| PyValueError::new_err("Invalid UTF-8 in JSON string"))?;
                out.push_str(tail);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(PyValueError::new_err("Unescaped control character in JSON string"));
            }
            if b == b'\\' {
                let prefix = std::str::from_utf8(&self.src[chunk_start..self.pos])
                    .map_err(|_| PyValueError::new_err("Invalid UTF-8 in JSON string"))?;
                out.push_str(prefix);
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(PyValueError::new_err("Unterminated escape in JSON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.src[self.pos..].starts_with(b"\\u") {
                                return Err(PyValueError::new_err("Unpaired high surrogate in JSON string"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(PyValueError::new_err("Invalid low surrogate in JSON string"));
                            }
                            let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| PyValueError::new_err("Invalid surrogate code point"))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(PyValueError::new_err("Unpaired low surrogate in JSON string"));
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| PyValueError::new_err("Invalid code point"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(PyValueError::new_err("Invalid JSON escape sequence")),
                }
                chunk_start = self.pos;
                continue;
            }
            self.pos += 1;
        }
        Err(PyValueError::new_err("Unterminated JSON string"))
    }

    fn parse_number(&mut self) -> PyResult<Py<PyAny>> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
            if self.src[self.pos..].starts_with(b"Infinity") {
                return Err(PyValueError::new_err("Non-finite JSON number"));
            }
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(PyValueError::new_err("Leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(PyValueError::new_err("Invalid JSON number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(PyValueError::new_err("Invalid fractional JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(PyValueError::new_err("Invalid exponent in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| PyValueError::new_err("Invalid UTF-8 in number"))?;
        if is_float {
            let f: f64 = text
                .parse()
                .map_err(|_| PyValueError::new_err("Invalid JSON float"))?;
            if !f.is_finite() {
                return Err(PyValueError::new_err("Non-finite JSON number"));
            }
            Ok(PyFloat::new(self.py, f).into_any().unbind())
        } else if let Ok(v) = text.parse::<i64>() {
            Ok(v.into_pyobject(self.py)?.into_any().unbind())
        } else if let Ok(v) = text.parse::<u64>() {
            Ok(v.into_pyobject(self.py)?.into_any().unbind())
        } else {
            let builtins = self.py.import("builtins")?;
            let py_int = builtins.getattr("int")?.call1((text,))?;
            Ok(py_int.unbind())
        }
    }
}

pub fn parse_json_bytes(py: Python<'_>, raw: &[u8], max_bytes: usize) -> PyResult<Py<PyAny>> {
    if raw.len() > max_bytes {
        return Err(PyValueError::new_err("JSON exceeds size limit"));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| PyValueError::new_err(format!("Invalid UTF-8 in JSON: {e}")))?;
    let mut parser = JsonParser::new(py, text.as_bytes());
    parser.parse_root()
}

#[pyfunction]
#[pyo3(signature = (raw, *, max_bytes=262144))]
pub fn parse_json(py: Python<'_>, raw: &Bound<'_, PyAny>, max_bytes: usize) -> PyResult<Py<PyAny>> {
    let buf = extract_bytes_like(raw)?;
    parse_json_bytes(py, &buf, max_bytes)
}

#[pyfunction]
pub fn unique_object(py: Python<'_>, pairs: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let result = PyDict::new(py);
    for item in pairs.try_iter()? {
        let pair = item?;
        let (k, v): (Bound<'_, PyAny>, Bound<'_, PyAny>) = pair.extract()?;
        if result.contains(&k)? {
            return Err(PyValueError::new_err("Duplicate JSON property"));
        }
        result.set_item(k, v)?;
    }
    Ok(result.unbind())
}

#[pyfunction]
pub fn invalid_constant(_val: &Bound<'_, PyAny>) -> PyResult<()> {
    Err(PyValueError::new_err("Non-finite JSON number"))
}

fn jcs_escape_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = format!("\\u{code:04x}");
                out.extend_from_slice(hex.as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

pub fn jcs_format_float(f: f64, out: &mut Vec<u8>) -> PyResult<()> {
    if !f.is_finite() {
        return Err(PyValueError::new_err("Non-finite float is not representable in JCS"));
    }
    if f == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    if f < 0.0 {
        out.push(b'-');
        return jcs_format_float(-f, out);
    }
    let sci = format!("{f:e}");
    let (mantissa, exp_part) = sci
        .split_once('e')
        .ok_or_else(|| PyValueError::new_err("Float formatting failed"))?;
    let exp_val: i32 = exp_part
        .parse()
        .map_err(|_| PyValueError::new_err("Invalid float exponent"))?;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp_val + 1;
    if k <= n && n <= 21 {
        out.extend_from_slice(digits.as_bytes());
        for _ in 0..(n - k) {
            out.push(b'0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.extend_from_slice(digits[..split].as_bytes());
        out.push(b'.');
        out.extend_from_slice(digits[split..].as_bytes());
    } else if -6 < n && n <= 0 {
        out.extend_from_slice(b"0.");
        for _ in 0..(-n) {
            out.push(b'0');
        }
        out.extend_from_slice(digits.as_bytes());
    } else if k == 1 {
        out.extend_from_slice(digits.as_bytes());
        out.push(b'e');
        if exp_val >= 0 {
            out.push(b'+');
        }
        out.extend_from_slice(exp_val.to_string().as_bytes());
    } else {
        out.extend_from_slice(digits[..1].as_bytes());
        out.push(b'.');
        out.extend_from_slice(digits[1..].as_bytes());
        out.push(b'e');
        if exp_val >= 0 {
            out.push(b'+');
        }
        out.extend_from_slice(exp_val.to_string().as_bytes());
    }
    Ok(())
}

fn canonical_write(obj: &Bound<'_, PyAny>, out: &mut Vec<u8>, depth: usize) -> PyResult<()> {
    if depth >= MAX_DEPTH {
        return Err(PyRecursionError::new_err("Maximum recursion depth exceeded"));
    }
    if obj.is_none() {
        out.extend_from_slice(b"null");
        return Ok(());
    }
    if obj.is_instance_of::<PyBool>() {
        let b: bool = obj.extract()?;
        out.extend_from_slice(if b { b"true" } else { b"false" });
        return Ok(());
    }
    if obj.is_instance_of::<PyInt>() {
        let n: i128 = obj.extract()?;
        if !(INT_MIN_JCS..=INT_MAX_JCS).contains(&n) {
            return Err(PyValueError::new_err(format!(
                "{n} exceeds safe integer domain for JSON floats"
            )));
        }
        out.extend_from_slice(n.to_string().as_bytes());
        return Ok(());
    }
    if obj.is_instance_of::<PyString>() {
        let s: String = obj.extract()?;
        jcs_escape_str(&s, out);
        return Ok(());
    }
    if obj.is_instance_of::<PyFloat>() {
        let f: f64 = obj.extract()?;
        return jcs_format_float(f, out);
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        if dict.is_empty() {
            out.extend_from_slice(b"{}");
            return Ok(());
        }
        let mut entries: Vec<(Vec<u16>, String, Bound<'_, PyAny>)> = Vec::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            if !k.is_instance_of::<PyString>() {
                return Err(PyValueError::new_err("Object keys must be strings"));
            }
            let key_str: String = k.extract()?;
            let utf16: Vec<u16> = key_str.encode_utf16().collect();
            entries.push((utf16, key_str, v));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        out.push(b'{');
        for (idx, (_, key_str, v)) in entries.into_iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            jcs_escape_str(&key_str, out);
            out.push(b':');
            canonical_write(&v, out, depth + 1)?;
        }
        out.push(b'}');
        return Ok(());
    }
    if let Ok(list) = obj.cast::<PyList>() {
        if list.is_empty() {
            out.extend_from_slice(b"[]");
            return Ok(());
        }
        out.push(b'[');
        for (idx, elem) in list.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            canonical_write(&elem, out, depth + 1)?;
        }
        out.push(b']');
        return Ok(());
    }
    if let Ok(tup) = obj.cast::<PyTuple>() {
        if tup.is_empty() {
            out.extend_from_slice(b"[]");
            return Ok(());
        }
        out.push(b'[');
        for (idx, elem) in tup.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            canonical_write(&elem, out, depth + 1)?;
        }
        out.push(b']');
        return Ok(());
    }
    if let Ok(mapping) = obj.cast::<PyMapping>() {
        let items = mapping.items()?;
        let mut entries: Vec<(Vec<u16>, String, Bound<'_, PyAny>)> = Vec::with_capacity(items.len());
        for pair in items.iter() {
            let (k, v): (Bound<'_, PyAny>, Bound<'_, PyAny>) = pair.extract()?;
            if !k.is_instance_of::<PyString>() {
                return Err(PyValueError::new_err("Object keys must be strings"));
            }
            let key_str: String = k.extract()?;
            let utf16: Vec<u16> = key_str.encode_utf16().collect();
            entries.push((utf16, key_str, v));
        }
        if entries.is_empty() {
            out.extend_from_slice(b"{}");
            return Ok(());
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        out.push(b'{');
        for (idx, (_, key_str, v)) in entries.into_iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            jcs_escape_str(&key_str, out);
            out.push(b':');
            canonical_write(&v, out, depth + 1)?;
        }
        out.push(b'}');
        return Ok(());
    }
    if !obj.is_instance_of::<PyBytes>() && !obj.is_instance_of::<PyByteArray>() {
        if let Ok(seq) = obj.cast::<PySequence>() {
            let len = seq.len()?;
            if len == 0 {
                out.extend_from_slice(b"[]");
                return Ok(());
            }
            out.push(b'[');
            for i in 0..len {
                if i > 0 {
                    out.push(b',');
                }
                let elem = seq.get_item(i)?;
                canonical_write(&elem, out, depth + 1)?;
            }
            out.push(b']');
            return Ok(());
        }
    }
    Err(PyValueError::new_err("Object is not JCS-serializable"))
}

pub fn canonical_vec(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    canonical_write(obj, &mut out, 0)?;
    Ok(out)
}

#[pyfunction]
pub fn canonical<'py>(py: Python<'py>, value: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    let bytes = canonical_vec(value)?;
    Ok(PyBytes::new(py, &bytes))
}

// ============================================================================
// Pure-Rust GIL-free JSON AST + Compact & RFC 8785 Serializer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self, JsonVal::Null)
    }

    #[inline]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonVal::Int(n) => Some(*n),
            JsonVal::UInt(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonVal::Float(f) => Some(*f),
            JsonVal::Int(n) => Some(*n as f64),
            JsonVal::UInt(n) => Some(*n as f64),
            _ => None,
        }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Array(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Object(m) => Some(m),
            _ => None,
        }
    }

    #[inline]
    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Object(m) => Some(m),
            _ => None,
        }
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_object().and_then(|m| m.get(key))
    }

    pub fn write_compact(&self, out: &mut Vec<u8>) {
        match self {
            JsonVal::Null => out.extend_from_slice(b"null"),
            JsonVal::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
            JsonVal::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
            JsonVal::UInt(n) => out.extend_from_slice(n.to_string().as_bytes()),
            JsonVal::Float(f) => {
                if jcs_format_float(*f, out).is_err() {
                    out.extend_from_slice(b"null");
                }
            }
            JsonVal::Str(s) => jcs_escape_str(s, out),
            JsonVal::Array(arr) => {
                out.push(b'[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    item.write_compact(out);
                }
                out.push(b']');
            }
            JsonVal::Object(map) => {
                out.push(b'{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    jcs_escape_str(k, out);
                    out.push(b':');
                    v.write_compact(out);
                }
                out.push(b'}');
            }
        }
    }

    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        self.write_compact(&mut out);
        out
    }

    pub fn to_json_string(&self) -> String {
        // SAFETY: write_compact only emits valid UTF-8.
        unsafe { String::from_utf8_unchecked(self.to_json_bytes()) }
    }

    fn write_pretty(&self, out: &mut Vec<u8>, indent: usize, level: usize) {
        match self {
            JsonVal::Null => out.extend_from_slice(b"null"),
            JsonVal::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
            JsonVal::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
            JsonVal::UInt(n) => out.extend_from_slice(n.to_string().as_bytes()),
            JsonVal::Float(f) => {
                if jcs_format_float(*f, out).is_err() {
                    out.extend_from_slice(b"null");
                }
            }
            JsonVal::Str(s) => jcs_escape_str(s, out),
            JsonVal::Array(arr) => {
                if arr.is_empty() {
                    out.extend_from_slice(b"[]");
                    return;
                }
                out.extend_from_slice(b"[\n");
                let child_pad = (level + 1) * indent;
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b",\n");
                    }
                    out.resize(out.len() + child_pad, b' ');
                    item.write_pretty(out, indent, level + 1);
                }
                out.push(b'\n');
                out.resize(out.len() + level * indent, b' ');
                out.push(b']');
            }
            JsonVal::Object(map) => {
                if map.is_empty() {
                    out.extend_from_slice(b"{}");
                    return;
                }
                out.extend_from_slice(b"{\n");
                let child_pad = (level + 1) * indent;
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b",\n");
                    }
                    out.resize(out.len() + child_pad, b' ');
                    jcs_escape_str(k, out);
                    out.extend_from_slice(b": ");
                    v.write_pretty(out, indent, level + 1);
                }
                out.push(b'\n');
                out.resize(out.len() + level * indent, b' ');
                out.push(b'}');
            }
        }
    }

    pub fn to_json_pretty_string(&self, indent: usize) -> String {
        let mut out = Vec::with_capacity(512);
        self.write_pretty(&mut out, indent, 0);
        // SAFETY: write_pretty only emits valid UTF-8.
        unsafe { String::from_utf8_unchecked(out) }
    }

    fn write_jcs(&self, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
        if depth >= MAX_DEPTH {
            return Err("Maximum recursion depth exceeded".to_string());
        }
        match self {
            JsonVal::Null => out.extend_from_slice(b"null"),
            JsonVal::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
            JsonVal::Int(n) => {
                let n128 = *n as i128;
                if !(INT_MIN_JCS..=INT_MAX_JCS).contains(&n128) {
                    return Err(format!("{n} exceeds safe integer domain for JSON floats"));
                }
                out.extend_from_slice(n.to_string().as_bytes());
            }
            JsonVal::UInt(n) => {
                let n128 = *n as i128;
                if !(INT_MIN_JCS..=INT_MAX_JCS).contains(&n128) {
                    return Err(format!("{n} exceeds safe integer domain for JSON floats"));
                }
                out.extend_from_slice(n.to_string().as_bytes());
            }
            JsonVal::Float(f) => {
                jcs_format_float(*f, out).map_err(|e| e.to_string())?;
            }
            JsonVal::Str(s) => jcs_escape_str(s, out),
            JsonVal::Array(arr) => {
                out.push(b'[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    item.write_jcs(out, depth + 1)?;
                }
                out.push(b']');
            }
            JsonVal::Object(map) => {
                if map.is_empty() {
                    out.extend_from_slice(b"{}");
                    return Ok(());
                }
                let mut entries: Vec<(Vec<u16>, &String, &JsonVal)> =
                    Vec::with_capacity(map.len());
                for (k, v) in map.iter() {
                    entries.push((k.encode_utf16().collect(), k, v));
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                out.push(b'{');
                for (i, (_, k, v)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    jcs_escape_str(k, out);
                    out.push(b':');
                    v.write_jcs(out, depth + 1)?;
                }
                out.push(b'}');
            }
        }
        Ok(())
    }

    pub fn to_jcs_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(256);
        self.write_jcs(&mut out, 0)?;
        Ok(out)
    }

    pub fn to_py(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self {
            JsonVal::Null => Ok(py.None()),
            JsonVal::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any().unbind()),
            JsonVal::Int(n) => Ok((*n).into_pyobject(py)?.into_any().unbind()),
            JsonVal::UInt(n) => Ok((*n).into_pyobject(py)?.into_any().unbind()),
            JsonVal::Float(f) => Ok(PyFloat::new(py, *f).into_any().unbind()),
            JsonVal::Str(s) => Ok(PyString::new(py, s).into_any().unbind()),
            JsonVal::Array(arr) => {
                let list = PyList::empty(py);
                for item in arr {
                    list.append(item.to_py(py)?)?;
                }
                Ok(list.into_any().unbind())
            }
            JsonVal::Object(map) => {
                let dict = PyDict::new(py);
                for (k, v) in map {
                    dict.set_item(k.as_str(), v.to_py(py)?)?;
                }
                Ok(dict.into_any().unbind())
            }
        }
    }

    pub fn from_py(obj: &Bound<'_, PyAny>) -> PyResult<JsonVal> {
        Self::from_py_depth(obj, 0)
    }

    fn from_py_depth(obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<JsonVal> {
        if depth >= MAX_DEPTH {
            return Err(PyRecursionError::new_err("Maximum recursion depth exceeded"));
        }
        if obj.is_none() {
            return Ok(JsonVal::Null);
        }
        if obj.is_instance_of::<PyBool>() {
            return Ok(JsonVal::Bool(obj.extract()?));
        }
        if obj.is_instance_of::<PyInt>() {
            if let Ok(n) = obj.extract::<i64>() {
                return Ok(JsonVal::Int(n));
            }
            if let Ok(u) = obj.extract::<u64>() {
                return Ok(JsonVal::UInt(u));
            }
            return Err(PyValueError::new_err("Integer out of 64-bit JSON range"));
        }
        if obj.is_instance_of::<PyFloat>() {
            let f: f64 = obj.extract()?;
            if !f.is_finite() {
                return Err(PyValueError::new_err("Non-finite JSON float"));
            }
            return Ok(JsonVal::Float(f));
        }
        if obj.is_instance_of::<PyString>() {
            return Ok(JsonVal::Str(obj.extract()?));
        }
        if let Ok(dict) = obj.cast::<PyDict>() {
            let mut map = BTreeMap::new();
            for (k, v) in dict.iter() {
                let ks: String = k.extract()?;
                map.insert(ks, Self::from_py_depth(&v, depth + 1)?);
            }
            return Ok(JsonVal::Object(map));
        }
        if let Ok(list) = obj.cast::<PyList>() {
            let mut out = Vec::with_capacity(list.len());
            for elem in list.iter() {
                out.push(Self::from_py_depth(&elem, depth + 1)?);
            }
            return Ok(JsonVal::Array(out));
        }
        if let Ok(tup) = obj.cast::<PyTuple>() {
            let mut out = Vec::with_capacity(tup.len());
            for elem in tup.iter() {
                out.push(Self::from_py_depth(&elem, depth + 1)?);
            }
            return Ok(JsonVal::Array(out));
        }
        if let Ok(mapping) = obj.cast::<PyMapping>() {
            let mut map = BTreeMap::new();
            for pair in mapping.items()?.iter() {
                let (k, v): (String, Bound<'_, PyAny>) = pair.extract()?;
                map.insert(k, Self::from_py_depth(&v, depth + 1)?);
            }
            return Ok(JsonVal::Object(map));
        }
        Err(PyValueError::new_err("Object is not JSON-serializable"))
    }
}

struct PureJsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
    reject_duplicates: bool,
}

impl<'a> PureJsonParser<'a> {
    fn new(src: &'a [u8], reject_duplicates: bool) -> Self {
        Self {
            src,
            pos: 0,
            depth: 0,
            reject_duplicates,
        }
    }

    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err("Extra data after JSON value".to_string());
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("Unexpected end of JSON input".to_string());
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("Invalid JSON literal".to_string())
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("Invalid JSON literal".to_string())
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("Invalid JSON literal".to_string())
                }
            }
            b'N' | b'I' => Err("Non-finite JSON number".to_string()),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("Unexpected character in JSON".to_string()),
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        if self.depth >= MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                self.depth -= 1;
                return Err("Expected JSON object key string".to_string());
            }
            let key = self.parse_string()?;
            if self.reject_duplicates && map.contains_key(&key) {
                self.depth -= 1;
                return Err("Duplicate JSON property".to_string());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                self.depth -= 1;
                return Err("Expected ':' in JSON object".to_string());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => {
                    self.depth -= 1;
                    return Err("Expected ',' or '}' in JSON object".to_string());
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        if self.depth >= MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.depth += 1;
        self.pos += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Array(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Array(arr));
                }
                _ => {
                    self.depth -= 1;
                    return Err("Expected ',' or ']' in JSON array".to_string());
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.src.len() {
            return Err("Truncated \\uXXXX escape".to_string());
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let d = match self.src[self.pos + i] {
                b'0'..=b'9' => (self.src[self.pos + i] - b'0') as u16,
                b'a'..=b'f' => (self.src[self.pos + i] - b'a' + 10) as u16,
                b'A'..=b'F' => (self.src[self.pos + i] - b'A' + 10) as u16,
                _ => return Err("Invalid hex digit in \\u escape".to_string()),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                let tail = std::str::from_utf8(&self.src[chunk_start..self.pos])
                    .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                out.push_str(tail);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("Unescaped control character in JSON string".to_string());
            }
            if b == b'\\' {
                let prefix = std::str::from_utf8(&self.src[chunk_start..self.pos])
                    .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                out.push_str(prefix);
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err("Unterminated escape in JSON string".to_string());
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.src[self.pos..].starts_with(b"\\u") {
                                return Err("Unpaired high surrogate in JSON string".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("Invalid low surrogate in JSON string".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "Invalid surrogate code point".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("Unpaired low surrogate in JSON string".to_string());
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "Invalid code point".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("Invalid JSON escape sequence".to_string()),
                }
                chunk_start = self.pos;
                continue;
            }
            self.pos += 1;
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
            if self.src[self.pos..].starts_with(b"Infinity") {
                return Err("Non-finite JSON number".to_string());
            }
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("Leading zero in JSON number".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("Invalid JSON number".to_string()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("Invalid fractional JSON number".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("Invalid exponent in JSON number".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in number".to_string())?;
        if is_float {
            let f: f64 = text.parse().map_err(|_| "Invalid JSON float".to_string())?;
            if !f.is_finite() {
                return Err("Non-finite JSON number".to_string());
            }
            Ok(JsonVal::Float(f))
        } else if let Ok(v) = text.parse::<i64>() {
            Ok(JsonVal::Int(v))
        } else if let Ok(v) = text.parse::<u64>() {
            Ok(JsonVal::UInt(v))
        } else {
            let f: f64 = text.parse().map_err(|_| "Invalid JSON number".to_string())?;
            if !f.is_finite() {
                return Err("Non-finite JSON number".to_string());
            }
            Ok(JsonVal::Float(f))
        }
    }
}

pub fn parse_json_val(raw: &[u8], max_bytes: usize) -> Result<JsonVal, String> {
    if raw.len() > max_bytes {
        return Err("JSON exceeds size limit".to_string());
    }
    let text = std::str::from_utf8(raw).map_err(|e| format!("Invalid UTF-8 in JSON: {e}"))?;
    let mut parser = PureJsonParser::new(text.as_bytes(), true);
    parser.parse_root()
}

pub fn parse_json_val_relaxed(raw: &[u8]) -> Result<JsonVal, String> {
    let text = std::str::from_utf8(raw).map_err(|e| format!("Invalid UTF-8 in JSON: {e}"))?;
    let mut parser = PureJsonParser::new(text.as_bytes(), false);
    parser.parse_root()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_json_roundtrip_and_jcs() {
        let v = parse_json_val(br#"{"b":1,"a":[true,null,"xin ch\u00e0o"]}"#, 4096).unwrap();
        assert_eq!(v.get("b").and_then(|x| x.as_i64()), Some(1));
        assert_eq!(
            String::from_utf8(v.to_jcs_bytes().unwrap()).unwrap(),
            r#"{"a":[true,null,"xin chào"],"b":1}"#
        );
        assert!(parse_json_val(br#"{"a":1,"a":2}"#, 4096).is_err());
    }
}
