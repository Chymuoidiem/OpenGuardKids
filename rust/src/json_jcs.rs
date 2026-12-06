use pyo3::exceptions::{PyRecursionError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyInt, PyList, PyMapping, PySequence, PyString, PyTuple};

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
