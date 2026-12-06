use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyDict, PyList, PySet};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::json_jcs::{extract_bytes_like, parse_json_bytes};
use crate::sa;
use crate::security::{ct_eq_bytes, decrypt_aead, encrypt_aead, new_uuid_v4, random_bytes, sha256_hex};
use crate::server_core::{default_draft, save_revision, TransactionCtx};
use crate::time_tz::{now_unix_secs, utc_text_from_ts};

pub const API_PREFIX: &str = "/api/v1";
pub const SESSION_SECONDS: i64 = 12 * 3600;
const COOKIE_NAME: &str = "__Host-ogk_session";
const CSRF_COOKIE_NAME: &str = "__Host-ogk_csrf";
const MAX_JSON_BYTES: usize = 256 * 1024;
const DASHBOARD_CSP: &str = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

pub fn is_token_43(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 43
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

pub fn is_csrf_token_ascii(s: &str) -> bool {
    !s.is_empty() && s.len() <= 140 && s.is_ascii()
}

// ---------------------------------------------------------------------------
// Pure-Rust Base32 + SHA-1 + HMAC-SHA1 + TOTP (RFC 4226 / RFC 6238 / RFC 3174)
// ---------------------------------------------------------------------------

pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5) + 8);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u64;
        let b1 = if i + 1 < data.len() { data[i + 1] as u64 } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] as u64 } else { 0 };
        let b3 = if i + 3 < data.len() { data[i + 3] as u64 } else { 0 };
        let b4 = if i + 4 < data.len() { data[i + 4] as u64 } else { 0 };
        let chunk = (b0 << 32) | (b1 << 24) | (b2 << 16) | (b3 << 8) | b4;
        let rem = data.len() - i;
        let chars = match rem {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for j in 0..8 {
            if j < chars {
                let idx = ((chunk >> (35 - j * 5)) & 0x1f) as usize;
                out.push(ALPHABET[idx] as char);
            } else {
                out.push('=');
            }
        }
        i += 5;
    }
    out
}

pub fn base32_decode(secret: &str) -> Result<Vec<u8>, String> {
    let cleaned = secret.trim().trim_end_matches('=');
    let mut buf: u64 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    for ch in cleaned.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err("Invalid Base32 character".to_string()),
        } as u64;
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in [h0, h1, h2, h3, h4].into_iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        k_pad[..20].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(84);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

pub fn hotp_6digits(secret_b32: &str, counter: u64) -> Result<String, String> {
    let key = base32_decode(secret_b32)?;
    let mac = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let bin_code = (((mac[offset] & 0x7f) as u32) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    let code = bin_code % 1_000_000;
    Ok(format!("{code:06}"))
}

pub fn url_quote(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn format_provisioning_uri(login: &str, secret: &str) -> String {
    let issuer = url_quote("OpenGuard Kids");
    let label = url_quote(login);
    format!("otpauth://totp/{issuer}:{label}?secret={secret}&issuer={issuer}")
}

// ---------------------------------------------------------------------------
// LiveHub (live.py)
// ---------------------------------------------------------------------------

struct LiveHubState {
    closed: bool,
    versions: HashMap<String, i64>,
    waiters: HashMap<String, Vec<(Py<PyAny>, Py<PyAny>)>>,
}

#[pyclass]
pub struct LiveHub {
    inner: Mutex<LiveHubState>,
}

#[pymethods]
impl LiveHub {
    #[new]
    fn new() -> Self {
        Self {
            inner: Mutex::new(LiveHubState {
                closed: false,
                versions: HashMap::new(),
                waiters: HashMap::new(),
            }),
        }
    }

    fn version(&self, child_id: &str) -> i64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard.versions.get(child_id).unwrap_or(&0)
    }

    fn subscribe(&self, child_id: &str, loop_obj: Py<PyAny>, event_obj: Py<PyAny>) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return false;
        }
        guard
            .waiters
            .entry(child_id.to_string())
            .or_default()
            .push((loop_obj, event_obj));
        true
    }

    fn unsubscribe(&self, py: Python<'_>, child_id: &str, loop_obj: &Bound<'_, PyAny>, event_obj: &Bound<'_, PyAny>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let remove_key = if let Some(list) = guard.waiters.get_mut(child_id) {
            list.retain(|(l, e)| !(l.bind(py).is(loop_obj) && e.bind(py).is(event_obj)));
            list.is_empty()
        } else {
            false
        };
        if remove_key {
            guard.waiters.remove(child_id);
        }
    }

    fn publish(&self, py: Python<'_>, child_id: &str) {
        let targets: Vec<(Py<PyAny>, Py<PyAny>)> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let v = guard.versions.entry(child_id.to_string()).or_insert(0);
            *v += 1;
            guard
                .waiters
                .get(child_id)
                .map(|v| {
                    v.iter()
                        .map(|(l, e)| (l.clone_ref(py), e.clone_ref(py)))
                        .collect()
                })
                .unwrap_or_default()
        };
        for (loop_obj, event_obj) in targets {
            if let Ok(set_fn) = event_obj.bind(py).getattr("set") {
                let _ = loop_obj.bind(py).call_method1("call_soon_threadsafe", (set_fn,));
            }
        }
    }

    fn close(&self, py: Python<'_>) {
        let targets: Vec<(Py<PyAny>, Py<PyAny>)> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            let all: Vec<_> = guard
                .waiters
                .values()
                .flat_map(|v| v.iter().map(|(l, e)| (l.clone_ref(py), e.clone_ref(py))))
                .collect();
            guard.waiters.clear();
            all
        };
        for (loop_obj, event_obj) in targets {
            if let Ok(set_fn) = event_obj.bind(py).getattr("set") {
                let _ = loop_obj.bind(py).call_method1("call_soon_threadsafe", (set_fn,));
            }
        }
    }
}

#[pyfunction]
#[pyo3(signature = (request, child_id=None))]
pub fn live_publish(request: &Bound<'_, PyAny>, child_id: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
    let Some(cid_obj) = child_id else {
        return Ok(());
    };
    if cid_obj.is_none() {
        return Ok(());
    }
    let cid_str = cid_obj.str()?.extract::<String>()?;
    if cid_str.is_empty() {
        return Ok(());
    }
    let state = request.getattr("app")?.getattr("state")?;
    if let Ok(hub) = state.getattr("live") {
        if !hub.is_none() {
            hub.call_method1("publish", (cid_str,))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// http.py helpers & functions
// ---------------------------------------------------------------------------

fn api_error(py: Python<'_>, status: u16, code: &str, message: &str, retry: Option<i64>) -> PyErr {
    if let Ok(m) = py.import("server.app.http") {
        if let Ok(cls) = m.getattr("ApiError") {
            let kw = PyDict::new(py);
            if let Some(r) = retry {
                let _ = kw.set_item("retry", r);
            }
            if let Ok(inst) = cls.call((status, code, message), Some(&kw)) {
                return PyErr::from_value(inst);
            }
        }
    }
    PyValueError::new_err(message.to_string())
}

pub fn err_missing(py: Python<'_>) -> PyErr {
    api_error(py, 404, "not_found", "Không tìm thấy tài nguyên.", None)
}
pub fn err_unauthorized(py: Python<'_>) -> PyErr {
    api_error(
        py,
        401,
        "unauthorized",
        "Thông tin xác thực không hợp lệ hoặc đã hết hạn.",
        None,
    )
}
pub fn err_forbidden(py: Python<'_>) -> PyErr {
    api_error(
        py,
        403,
        "forbidden",
        "Phiên hiện tại không có quyền thực hiện thao tác.",
        None,
    )
}

#[pyfunction]
#[pyo3(signature = (request, error, fields=None))]
pub fn http_error_response(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    error: &Bound<'_, PyAny>,
    fields: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let json_resp = py.import("fastapi.responses")?.getattr("JSONResponse")?;
    let headers = PyDict::new(py);
    let retry = error.getattr("retry")?;
    if !retry.is_none() {
        headers.set_item("Retry-After", retry.str()?)?;
    }
    let body = PyDict::new(py);
    body.set_item("code", error.getattr("code")?)?;
    body.set_item("message_vi", error.getattr("message")?)?;
    body.set_item("request_id", request.getattr("state")?.getattr("request_id")?)?;
    let f_val = match fields {
        Some(f) if !f.is_none() => f.clone().unbind(),
        _ => PyList::empty(py).into_any().unbind(),
    };
    body.set_item("field_errors", f_val)?;

    let kw = PyDict::new(py);
    kw.set_item("status_code", error.getattr("status")?)?;
    kw.set_item("headers", headers)?;
    Ok(json_resp.call((body,), Some(&kw))?.unbind())
}

#[pyfunction]
pub fn http_engine(request: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    Ok(request.getattr("app")?.getattr("state")?.getattr("engine")?.unbind())
}

#[pyfunction]
pub fn http_settings(request: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    Ok(request.getattr("app")?.getattr("state")?.getattr("settings")?.unbind())
}

#[pyfunction]
pub fn http_now(request: &Bound<'_, PyAny>) -> PyResult<i64> {
    let val: f64 = request
        .getattr("app")?
        .getattr("state")?
        .getattr("clock")?
        .call0()?
        .extract()?;
    Ok(val.floor() as i64)
}

#[pyfunction]
pub fn http_peer(request: &Bound<'_, PyAny>) -> PyResult<String> {
    let client = request.getattr("client")?;
    if client.is_none() {
        return Ok("unknown".to_string());
    }
    client.getattr("host")?.extract::<String>()
}

#[pyfunction]
pub fn http_rate(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    purpose: &str,
    subject: &str,
    limit: i64,
    seconds: i64,
) -> PyResult<()> {
    let timestamp = http_now(request)?;
    let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
    let subj_msg = format!("{purpose}:{subject}");
    let key = crate::security::keyed_hash(&mkey, "rate", &subj_msg)?;
    let sa_mod = py.import("sqlalchemy")?;
    let delete_fn = sa_mod.getattr("delete")?;
    let rb_cls = py.import("server.app.models")?.getattr("RateBucket")?;
    let eng = http_engine(request)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&rb_cls,))?
                .call_method1("where", (sa::le(&rb_cls.getattr("expires_at")?, timestamp)?,))?,),
        )?;
        let bucket = db.call_method1("get", (&rb_cls, &key))?;
        if bucket.is_none() {
            let kw = PyDict::new(py);
            kw.set_item("subject", &key)?;
            kw.set_item("window_start", timestamp)?;
            kw.set_item("expires_at", timestamp + seconds)?;
            kw.set_item("hits", 1i64)?;
            db.call_method1("add", (rb_cls.call((), Some(&kw))?,))?;
        } else {
            let hits: i64 = bucket.getattr("hits")?.extract()?;
            if hits >= limit {
                let exp: i64 = bucket.getattr("expires_at")?.extract()?;
                return Err(api_error(
                    py,
                    429,
                    "rate_limited",
                    "Quá nhiều yêu cầu.",
                    Some(exp - timestamp),
                ));
            }
            bucket.setattr("hits", hits + 1)?;
        }
        Ok(())
    })();

    let none = py.None().into_bound(py);
    match res {
        Ok(()) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(())
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            Err(err)
        }
    }
}

#[pyfunction]
pub fn http_cookie_token(request: &Bound<'_, PyAny>, name: &str) -> PyResult<String> {
    let cookies = request.getattr("cookies")?;
    let value: String = cookies.call_method1("get", (name, ""))?.extract()?;
    if is_token_43(&value) {
        Ok(value)
    } else {
        Ok(String::new())
    }
}

#[pyfunction]
pub fn http_require_origin(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<()> {
    let req_origin: Option<String> = request
        .getattr("headers")?
        .call_method1("get", ("origin",))?
        .extract()?;
    let cfg_origin: String = http_settings(request)?.bind(py).getattr("origin")?.extract()?;
    if req_origin.as_deref() != Some(cfg_origin.as_str()) {
        return Err(api_error(py, 403, "origin", "Origin không hợp lệ.", None));
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (request, session=None))]
pub fn http_require_csrf(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    session: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    http_require_origin(py, request)?;
    let cookies = request.getattr("cookies")?;
    let headers = request.getattr("headers")?;
    let cookie: String = cookies.call_method1("get", (CSRF_COOKIE_NAME, ""))?.extract()?;
    let presented: String = headers.call_method1("get", ("X-CSRF-Token", ""))?.extract()?;

    if !is_csrf_token_ascii(&cookie) || !presented.is_ascii() {
        return Err(api_error(py, 403, "csrf", "Mã CSRF không hợp lệ.", None));
    }
    if ct_eq_bytes(cookie.as_bytes(), presented.as_bytes()) {
        let sess = session.filter(|s| !s.is_none());
        if let Some(s) = sess {
            let sess_csrf_hash: String = s.getattr("csrf_hash")?.extract()?;
            let cookie_hash = sha256_hex(cookie.as_bytes());
            if ct_eq_bytes(sess_csrf_hash.as_bytes(), cookie_hash.as_bytes()) {
                return Ok(());
            }
        } else {
            let pieces: Vec<&str> = cookie.split('.').collect();
            if pieces.len() == 3 {
                let (nonce, expires, mac) = (pieces[0], pieces[1], pieces[2]);
                if is_token_43(nonce)
                    && !expires.is_empty()
                    && expires.bytes().all(|b| b.is_ascii_digit())
                {
                    if let Ok(exp_i64) = expires.parse::<i64>() {
                        if exp_i64 > http_now(request)? {
                            let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
                            let signed_part = format!("{nonce}.{expires}");
                            let expected =
                                crate::security::keyed_hash(&mkey, "csrf-bootstrap", &signed_part)?;
                            if ct_eq_bytes(mac.as_bytes(), expected.as_bytes()) {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
    }
    Err(api_error(py, 403, "csrf", "Mã CSRF không hợp lệ.", None))
}

#[pyfunction]
#[pyo3(signature = (db, request, *, roles=None, write=false, required=true))]
pub fn http_browser(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    roles: Option<&Bound<'_, PyAny>>,
    write: bool,
    required: bool,
) -> PyResult<Py<PyAny>> {
    let value = http_cookie_token(request, COOKIE_NAME)?;
    let row = if value.is_empty() {
        py.None().into_bound(py)
    } else {
        let models = py.import("server.app.models")?;
        let user_cls = models.getattr("User")?;
        let sess_cls = models.getattr("AuthSession")?;
        let select_fn = py.import("sqlalchemy")?.getattr("select")?;
        let stamp = http_now(request)?;
        let token_digest = sha256_hex(value.as_bytes());

        let stmt = select_fn
            .call1((&user_cls, &sess_cls))?
            .call_method1(
                "join",
                (
                    &sess_cls,
                    sa::eq(&sess_cls.getattr("user_id")?, user_cls.getattr("id")?)?,
                ),
            )?
            .call_method1(
                "where",
                (
                    sa::eq(&sess_cls.getattr("token_hash")?, &token_digest)?,
                    sess_cls.getattr("revoked_at")?.call_method1("is_", (py.None(),))?,
                    sa::gt(&sess_cls.getattr("expires_at")?, stamp)?,
                ),
            )?;
        db.call_method1("execute", (stmt,))?.call_method0("one_or_none")?
    };

    if row.is_none() {
        if required {
            return Err(err_unauthorized(py));
        }
        return Ok(py.None());
    }
    let user = row.get_item(0)?;
    let session = row.get_item(1)?;
    let s_role: String = session.getattr("role")?.extract()?;
    let u_role: String = user.getattr("role")?.extract()?;
    let scope_id = session.getattr("child_scope_id")?;

    if s_role != u_role
        && !(u_role == "parent" && s_role == "child-view" && !scope_id.is_none())
    {
        return Err(err_unauthorized(py));
    }
    if let Some(rset) = roles {
        if !rset.is_none() && !rset.contains(&s_role)? {
            return Err(err_forbidden(py));
        }
    }
    if write {
        http_require_csrf(py, request, Some(&session))?;
    }
    let browser_cls = py.import("server.app.http")?.getattr("Browser")?;
    Ok(browser_cls.call1((user, session))?.unbind())
}

#[pyfunction]
#[pyo3(signature = (response, name, value, seconds, *, http_only))]
pub fn http_set_cookie(
    py: Python<'_>,
    response: &Bound<'_, PyAny>,
    name: &str,
    value: &str,
    seconds: i64,
    http_only: bool,
) -> PyResult<()> {
    let kw = PyDict::new(py);
    kw.set_item("max_age", seconds)?;
    kw.set_item("secure", true)?;
    kw.set_item("httponly", http_only)?;
    kw.set_item("samesite", "lax")?;
    kw.set_item("path", "/")?;
    response.call_method("set_cookie", (name, value), Some(&kw))?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (db, response, user, timestamp, *, scope=None))]
pub fn http_mint_session(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
    user: &Bound<'_, PyAny>,
    timestamp: i64,
    scope: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let val = URL_SAFE_NO_PAD.encode(random_bytes(32)?);
    let csrf = URL_SAFE_NO_PAD.encode(random_bytes(32)?);
    let scope_active = scope.is_some_and(|s| !s.is_none());
    let lifetime = if scope_active { 1800 } else { SESSION_SECONDS };
    let u_role: String = user.getattr("role")?.extract()?;
    let role = if scope_active {
        "child-view".to_string()
    } else {
        u_role
    };
    let uid = user.getattr("id")?;
    let sess_cls = py.import("server.app.models")?.getattr("AuthSession")?;
    let scope_val = match scope {
        Some(s) if !s.is_none() => s.clone().unbind(),
        _ => py.None(),
    };
    let kw = PyDict::new(py);
    kw.set_item("token_hash", sha256_hex(val.as_bytes()))?;
    kw.set_item("user_id", &uid)?;
    kw.set_item("role", &role)?;
    kw.set_item("csrf_hash", sha256_hex(csrf.as_bytes()))?;
    kw.set_item("child_scope_id", &scope_val)?;
    kw.set_item("created_at", timestamp)?;
    kw.set_item("expires_at", timestamp + lifetime)?;
    db.call_method1("add", (sess_cls.call((), Some(&kw))?,))?;

    http_set_cookie(py, response, COOKIE_NAME, &val, lifetime, true)?;
    http_set_cookie(py, response, CSRF_COOKIE_NAME, &csrf, lifetime, false)?;

    let out = PyDict::new(py);
    out.set_item("user_id", uid)?;
    out.set_item("role", role)?;
    out.set_item("child_scope_id", scope_val)?;
    out.set_item("expires_at", utc_text_from_ts(timestamp + lifetime))?;
    out.set_item("csrf_token", csrf)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn http_active_device(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let auth: String = request
        .getattr("headers")?
        .call_method1("get", ("authorization", ""))?
        .extract()?;
    let (scheme, val) = auth.split_once(' ').unwrap_or(("", ""));
    if !scheme.eq_ignore_ascii_case("bearer") || !is_token_43(val) {
        return Err(err_unauthorized(py));
    }
    let models = py.import("server.app.models")?;
    let dev_cls = models.getattr("Device")?;
    let cred_cls = models.getattr("DeviceCredential")?;
    let child_cls = models.getattr("Child")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let stamp = http_now(request)?;

    let stmt = select_fn
        .call1((&dev_cls, &cred_cls))?
        .call_method1(
            "join",
            (
                &cred_cls,
                sa::eq(&cred_cls.getattr("device_id")?, dev_cls.getattr("id")?)?,
            ),
        )?
        .call_method1(
            "join",
            (
                &child_cls,
                sa::eq(&dev_cls.getattr("child_id")?, child_cls.getattr("id")?)?,
            ),
        )?
        .call_method1(
            "where",
            (
                sa::eq(&cred_cls.getattr("access_hash")?, sha256_hex(val.as_bytes()))?,
                sa::gt(&cred_cls.getattr("access_expires")?, stamp)?,
                cred_cls.getattr("revoked_at")?.call_method1("is_", (py.None(),))?,
                cred_cls.getattr("rotated_at")?.call_method1("is_", (py.None(),))?,
                sa::eq(&dev_cls.getattr("status")?, "active")?,
                sa::eq(&child_cls.getattr("lifecycle")?, "active")?,
            ),
        )?;
    let row = db.call_method1("execute", (stmt,))?.call_method0("one_or_none")?;
    if row.is_none() {
        return Err(err_unauthorized(py));
    }
    Ok(row.unbind())
}

#[pyfunction]
pub fn http_child_query(py: Python<'_>, actor: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let child_cls = py.import("server.app.models")?.getattr("Child")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let query = select_fn
        .call1((&child_cls,))?
        .call_method1("where", (sa::eq(&child_cls.getattr("lifecycle")?, "active")?,))?;
    let session = actor.getattr("session")?;
    let role: String = session.getattr("role")?.extract()?;
    if role == "parent" {
        let uid = actor.getattr("user")?.getattr("id")?;
        return Ok(query
            .call_method1("where", (sa::eq(&child_cls.getattr("parent_id")?, uid)?,))?
            .unbind());
    }
    if role == "child-view" {
        let scid = session.getattr("child_scope_id")?;
        return Ok(query
            .call_method1("where", (sa::eq(&child_cls.getattr("id")?, scid)?,))?
            .unbind());
    }
    Err(err_forbidden(py))
}

#[pyfunction]
pub fn http_owned_child(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    actor: &Bound<'_, PyAny>,
    child_id: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let child_cls = py.import("server.app.models")?.getattr("Child")?;
    let q_obj = http_child_query(py, actor)?;
    let cid_str = child_id.str()?.extract::<String>()?;
    let stmt = q_obj
        .bind(py)
        .call_method1("where", (sa::eq(&child_cls.getattr("id")?, cid_str)?,))?;
    let child = db.call_method1("scalar", (stmt,))?;
    if child.is_none() {
        return Err(err_missing(py));
    }
    Ok(child.unbind())
}

#[pyfunction]
pub fn http_device_query(py: Python<'_>, actor: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let models = py.import("server.app.models")?;
    let dev_cls = models.getattr("Device")?;
    let child_cls = models.getattr("Child")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let cq = http_child_query(py, actor)?;
    let subq = cq
        .bind(py)
        .call_method1("with_only_columns", (child_cls.getattr("id")?,))?;
    let stmt = select_fn
        .call1((&dev_cls,))?
        .call_method1("where", (dev_cls.getattr("child_id")?.call_method1("in_", (subq,))?,))?;
    Ok(stmt.unbind())
}

#[pyfunction]
pub fn http_owned_device(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    actor: &Bound<'_, PyAny>,
    device_id: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let dev_cls = py.import("server.app.models")?.getattr("Device")?;
    let dq = http_device_query(py, actor)?;
    let did_str = device_id.str()?.extract::<String>()?;
    let stmt = dq
        .bind(py)
        .call_method1("where", (sa::eq(&dev_cls.getattr("id")?, did_str)?,))?;
    let device = db.call_method1("scalar", (stmt,))?;
    if device.is_none() {
        return Err(err_missing(py));
    }
    Ok(device.unbind())
}

#[pyfunction]
#[pyo3(signature = (db, request, actor, action, target, *, child_id=None, old=None, new=None))]
pub fn http_audit(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    actor: &Bound<'_, PyAny>,
    action: &str,
    target: &Bound<'_, PyAny>,
    child_id: Option<&Bound<'_, PyAny>>,
    old: Option<&Bound<'_, PyAny>>,
    new: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let entry = new_uuid_v4()?;
    let mkey = extract_bytes_like(&http_settings(request)?.bind(py).getattr("master_key")?)?;
    let ip = http_peer(request)?;
    let aad = format!("audit/{entry}/ip");
    let cipher = encrypt_aead(py, &mkey, aad.as_bytes(), ip.as_bytes())?;
    let audit_cls = py.import("server.app.models")?.getattr("Audit")?;
    let kw = PyDict::new(py);
    kw.set_item("id", entry)?;
    kw.set_item("actor", actor)?;
    kw.set_item("action", action)?;
    kw.set_item("target", target)?;
    kw.set_item(
        "child_id",
        match child_id {
            Some(c) if !c.is_none() => c.clone().unbind(),
            _ => py.None(),
        },
    )?;
    kw.set_item("timestamp", http_now(request)?)?;
    kw.set_item(
        "old_redacted",
        match old {
            Some(v) if !v.is_none() => v.clone().unbind(),
            _ => py.None(),
        },
    )?;
    kw.set_item(
        "new_redacted",
        match new {
            Some(v) if !v.is_none() => v.clone().unbind(),
            _ => py.None(),
        },
    )?;
    kw.set_item("source_ip_cipher", pyo3::types::PyBytes::new(py, &cipher))?;
    db.call_method1("add", (audit_cls.call((), Some(&kw))?,))?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (db, query, column, cursor, limit, serialize, *, descending=false))]
pub fn http_page(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    query: &Bound<'_, PyAny>,
    column: &Bound<'_, PyAny>,
    cursor: &Bound<'_, PyAny>,
    limit: usize,
    serialize: &Bound<'_, PyAny>,
    descending: bool,
) -> PyResult<Py<PyDict>> {
    let mut q = query.clone();
    if !cursor.is_none() && cursor.is_truthy()? {
        let cond = if descending {
            sa::lt(column, cursor)?
        } else {
            sa::gt(column, cursor)?
        };
        q = q.call_method1("where", (cond,))?;
    }
    let ord = if descending {
        column.call_method0("desc")?
    } else {
        column.clone()
    };
    q = q
        .call_method1("order_by", (ord,))?
        .call_method1("limit", ((limit + 1) as i64,))?;
    let values: Vec<Bound<'_, PyAny>> = db
        .call_method1("scalars", (q,))?
        .call_method0("all")?
        .try_iter()?
        .collect::<PyResult<_>>()?;

    let items = PyList::empty(py);
    let take_n = values.len().min(limit);
    for v in &values[..take_n] {
        items.append(serialize.call1((v,))?)?;
    }
    let next_cursor = if values.len() > limit {
        let col_key: String = column.getattr("key")?.extract()?;
        values[limit - 1].getattr(col_key.as_str())?.unbind()
    } else {
        py.None()
    };
    let out = PyDict::new(py);
    out.set_item("items", items)?;
    out.set_item("next_cursor", next_cursor)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn api_mw_is_api_http(scope: &Bound<'_, PyAny>) -> PyResult<bool> {
    let ty: String = scope.get_item("type")?.extract()?;
    if ty != "http" {
        return Ok(false);
    }
    let path: String = scope.get_item("path")?.extract()?;
    Ok(path.starts_with("/api/v1/"))
}

#[pyfunction]
pub fn api_mw_prepare_headers(
    py: Python<'_>,
    message: &Bound<'_, PyAny>,
    request_id: &str,
) -> PyResult<()> {
    let ty: String = message.get_item("type")?.extract()?;
    if ty == "http.response.start" {
        let new_list = PyList::empty(py);
        if let Ok(hdrs) = message.call_method1("get", ("headers", PyList::empty(py))) {
            for item in hdrs.try_iter()? {
                new_list.append(item?)?;
            }
        }
        new_list.append((
            pyo3::types::PyBytes::new(py, b"cache-control"),
            pyo3::types::PyBytes::new(py, b"no-store"),
        ))?;
        new_list.append((
            pyo3::types::PyBytes::new(py, b"x-request-id"),
            pyo3::types::PyBytes::new(py, request_id.as_bytes()),
        ))?;
        new_list.append((
            pyo3::types::PyBytes::new(py, b"x-content-type-options"),
            pyo3::types::PyBytes::new(py, b"nosniff"),
        ))?;
        message.set_item("headers", new_list)?;
    }
    Ok(())
}

#[pyfunction]
pub fn api_mw_check_request(
    py: Python<'_>,
    scope: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<(bool, bool)> {
    let scheme: String = scope.get_item("scheme")?.extract()?;
    if scheme != "https" {
        return Err(api_error(py, 400, "https_required", "API yêu cầu HTTPS.", None));
    }
    let method: String = scope.get_item("method")?.extract()?;
    let has_body = matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    let _ = request;
    Ok((true, has_body))
}

#[pyfunction]
pub fn api_mw_validate_body(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    chunks: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let bytes = extract_bytes_like(chunks)?;
    if bytes.is_empty() {
        return Ok(());
    }
    let ct: String = request
        .getattr("headers")?
        .call_method1("get", ("content-type", ""))?
        .extract()?;
    let media = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if media != "application/json" {
        return Err(api_error(
            py,
            415,
            "content_type",
            "Yêu cầu nội dung application/json.",
            None,
        ));
    }
    if let Err(err) = parse_json_bytes(py, &bytes, MAX_JSON_BYTES) {
        if err.is_instance_of::<PyValueError>(py)
            || err.is_instance_of::<pyo3::exceptions::PyRecursionError>(py)
        {
            return Err(api_error(
                py,
                400,
                "malformed_json",
                "JSON không hợp lệ.",
                None,
            ));
        }
        return Err(err);
    }
    Ok(())
}

#[pyfunction]
pub fn api_mw_too_large_error(py: Python<'_>) -> PyErr {
    api_error(py, 413, "body_too_large", "Nội dung yêu cầu quá lớn.", None)
}

// ---------------------------------------------------------------------------
// auth.py functions
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn auth_find_user(py: Python<'_>, db: &Bound<'_, PyAny>, login: &str) -> PyResult<Py<PyAny>> {
    let user_cls = py.import("server.app.models")?.getattr("User")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let stmt = select_fn
        .call1((&user_cls,))?
        .call_method1("where", (sa::eq(&user_cls.getattr("login_normalized")?, login)?,))?;
    Ok(db.call_method1("scalar", (stmt,))?.unbind())
}

#[pyfunction]
pub fn auth_create_parent(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    login: &str,
    password_hash: &str,
    display_name: &str,
    timestamp: i64,
) -> PyResult<Py<PyAny>> {
    let models = py.import("server.app.models")?;
    let user_cls = models.getattr("User")?;
    let pp_cls = models.getattr("ParentProfile")?;
    let uid = new_uuid_v4()?;

    let u_kw = PyDict::new(py);
    u_kw.set_item("id", &uid)?;
    u_kw.set_item("role", "parent")?;
    u_kw.set_item("login_normalized", login)?;
    u_kw.set_item("password_hash", password_hash)?;
    u_kw.set_item("created_at", timestamp)?;
    let user = user_cls.call((), Some(&u_kw))?;
    db.call_method1("add", (&user,))?;
    db.call_method0("flush")?;

    let p_kw = PyDict::new(py);
    p_kw.set_item("user_id", &uid)?;
    p_kw.set_item("display_name", display_name)?;
    db.call_method1("add", (pp_cls.call((), Some(&p_kw))?,))?;
    db.call_method0("flush")?;
    Ok(user.unbind())
}

#[pyfunction]
pub fn auth_totp_key(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    record: &Bound<'_, PyAny>,
) -> PyResult<String> {
    let mkey = extract_bytes_like(&http_settings(request)?.bind(py).getattr("master_key")?)?;
    let uid: String = record.getattr("user_id")?.extract()?;
    let aad = format!("totp/{uid}/secret");
    let enc = extract_bytes_like(&record.getattr("encrypted_secret")?)?;
    let plain = decrypt_aead(py, &mkey, aad.as_bytes(), &enc)?;
    String::from_utf8(plain).map_err(|_| PyValueError::new_err("Invalid UTF-8 in TOTP secret"))
}

#[pyfunction]
pub fn auth_provisioning_uri(user: &Bound<'_, PyAny>, secret: &str) -> PyResult<String> {
    let login: String = user.getattr("login_normalized")?.extract()?;
    Ok(format_provisioning_uri(&login, secret))
}

#[pyfunction]
pub fn auth_totp_status(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let totp_cls = py.import("server.app.models")?.getattr("Totp")?;
    let roles = PySet::new(py, ["parent"])?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let uid = actor_obj.bind(py).getattr("user")?.getattr("id")?;
        let record = db.call_method1("get", (&totp_cls, uid))?;
        let enabled = !record.is_none() && record.getattr("enabled")?.is_truthy()?;
        let out = PyDict::new(py);
        out.set_item("enabled", enabled)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn auth_totp_qr(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let totp_cls = py.import("server.app.models")?.getattr("Totp")?;
    let roles = PySet::new(py, ["parent"])?;
    let uri = (|| -> PyResult<String> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let user = actor_obj.bind(py).getattr("user")?;
        let uid = user.getattr("id")?;
        let record = db.call_method1("get", (&totp_cls, uid))?;
        if record.is_none()
            || record.getattr("enabled")?.is_truthy()?
            || record.getattr("pending_until")?.extract::<i64>()? <= http_now(request)?
        {
            return Err(err_unauthorized(py));
        }
        let secret = auth_totp_key(py, request, &record)?;
        auth_provisioning_uri(&user, &secret)
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    let uri = uri?;

    let qrcode = py.import("qrcode")?;
    let factory = py.import("qrcode.image.svg")?.getattr("SvgPathFillImage")?;
    let kw = PyDict::new(py);
    kw.set_item("image_factory", factory)?;
    let qr = qrcode.getattr("make")?.call((uri,), Some(&kw))?;
    let svg = qr.call_method0("to_string")?;

    let resp_cls = py.import("fastapi")?.getattr("Response")?;
    let r_kw = PyDict::new(py);
    let hdrs = PyDict::new(py);
    hdrs.set_item("Content-Security-Policy", "default-src 'none'; sandbox")?;
    r_kw.set_item("media_type", "image/svg+xml")?;
    r_kw.set_item("headers", hdrs)?;
    Ok(resp_cls.call((svg,), Some(&r_kw))?.unbind())
}

#[pyfunction]
pub fn auth_accept_otp(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    record: &Bound<'_, PyAny>,
    candidate: Option<&str>,
    timestamp: i64,
) -> PyResult<bool> {
    let Some(cand) = candidate else {
        return Ok(false);
    };
    if cand.is_empty() {
        return Ok(false);
    }
    let secret = auth_totp_key(py, request, record)?;
    let current = (timestamp.div_euclid(30)) as u64;
    let last_step: Option<i64> = record.getattr("last_step")?.extract()?;
    for step_u64 in [current, current.saturating_sub(1), current + 1] {
        let step = step_u64 as i64;
        if last_step.is_none_or(|ls| step > ls) {
            if let Ok(expected) = hotp_6digits(&secret, step_u64) {
                if ct_eq_bytes(expected.as_bytes(), cand.as_bytes()) {
                    record.setattr("last_step", step)?;
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[pyfunction]
pub fn auth_accept_second_factor(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    user: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    timestamp: i64,
) -> PyResult<bool> {
    let models = py.import("server.app.models")?;
    let totp_cls = models.getattr("Totp")?;
    let rec_cls = models.getattr("RecoveryCode")?;
    let uid = user.getattr("id")?;
    let record = db.call_method1("get", (&totp_cls, &uid))?;
    let otp: Option<String> = body.getattr("otp")?.extract()?;
    let recovery_code: Option<String> = body.getattr("recovery_code")?.extract()?;

    if record.is_none() || !record.getattr("enabled")?.is_truthy()? {
        return Ok(otp.as_deref().is_none_or(|s| s.is_empty())
            && recovery_code.as_deref().is_none_or(|s| s.is_empty()));
    }
    if let Some(rc) = &recovery_code {
        if !rc.is_empty() && otp.as_deref().is_none_or(|s| s.is_empty()) {
            let recovery = db.call_method1("get", (&rec_cls, sha256_hex(rc.as_bytes())))?;
            if !recovery.is_none()
                && recovery.getattr("user_id")?.eq(&uid)?
                && recovery.getattr("used_at")?.is_none()
            {
                recovery.setattr("used_at", timestamp)?;
                http_audit(py, db, request, &uid, "totp.recovery_used", &uid, None, None, None)?;
                return Ok(true);
            }
            return Ok(false);
        }
    }
    if recovery_code.as_deref().is_some_and(|s| !s.is_empty()) {
        return Ok(false);
    }
    auth_accept_otp(py, request, &record, otp.as_deref(), timestamp)
}

#[pyfunction]
pub fn auth_use_capability(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    actor: &Bound<'_, PyAny>,
    raw_token: &str,
    purpose: &str,
    timestamp: i64,
) -> PyResult<()> {
    let reauth_cls = py.import("server.app.models")?.getattr("Reauth")?;
    let record = db.call_method1("get", (&reauth_cls, sha256_hex(raw_token.as_bytes())))?;
    if record.is_none() {
        return Err(err_forbidden(py));
    }
    let sess_hash: String = record.getattr("session_hash")?.extract()?;
    let actor_sess_hash: String = actor.getattr("session")?.getattr("token_hash")?.extract()?;
    let rec_purpose: String = record.getattr("purpose")?.extract()?;
    let used_at = record.getattr("used_at")?;
    let expires_at: i64 = record.getattr("expires_at")?.extract()?;
    if sess_hash != actor_sess_hash
        || rec_purpose != purpose
        || !used_at.is_none()
        || expires_at <= timestamp
    {
        return Err(err_forbidden(py));
    }
    record.setattr("used_at", timestamp)?;
    Ok(())
}

#[pyfunction]
pub fn auth_csrf(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let actor_res = (|| -> PyResult<Option<String>> {
        let actor_obj = http_browser(py, &db, request, None, false, false)?;
        let actor = actor_obj.bind(py);
        if !actor.is_none() {
            let value = http_cookie_token(request, CSRF_COOKIE_NAME)?;
            let sess_hash: String = actor.getattr("session")?.getattr("csrf_hash")?.extract()?;
            if value.is_empty() || !ct_eq_bytes(sess_hash.as_bytes(), sha256_hex(value.as_bytes()).as_bytes()) {
                return Err(err_unauthorized(py));
            }
            return Ok(Some(value));
        }
        Ok(None)
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    if let Some(val) = actor_res? {
        let out = PyDict::new(py);
        out.set_item("csrf_token", val)?;
        return Ok(out.unbind());
    }

    let expires = http_now(request)? + 900;
    let tok = URL_SAFE_NO_PAD.encode(random_bytes(32)?);
    let unsigned = format!("{tok}.{expires}");
    let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
    let mac = crate::security::keyed_hash(&mkey, "csrf-bootstrap", &unsigned)?;
    let value = format!("{unsigned}.{mac}");
    http_set_cookie(py, response, CSRF_COOKIE_NAME, &value, 900, false)?;
    let out = PyDict::new(py);
    out.set_item("csrf_token", value)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn auth_register(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let cfg = http_settings(request)?;
    if !cfg.bind(py).getattr("allow_registration")?.is_truthy()? {
        return Err(err_forbidden(py));
    }
    let ip = http_peer(request)?;
    http_rate(py, request, "register-ip", &ip, 5, 3600)?;

    let eng = http_engine(request)?;
    let sess_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;
    {
        let sess = sess_cls.call1((&eng,))?;
        let db = sess.call_method0("__enter__")?;
        let check = (|| -> PyResult<()> {
            let actor_obj = http_browser(py, &db, request, None, false, false)?;
            let actor_bound = actor_obj.bind(py);
            let session = if actor_bound.is_none() {
                None
            } else {
                Some(actor_bound.getattr("session")?)
            };
            http_require_csrf(py, request, session.as_ref())
        })();
        let none = py.None().into_bound(py);
        let _ = sess.call_method1("__exit__", (&none, &none, &none));
        check?;
    }

    let login: String = body.getattr("login")?.extract::<String>()?.to_lowercase();
    let pw: String = body.getattr("password")?.extract()?;
    let display_name: Option<String> = body.getattr("display_name")?.extract()?;
    let sec_mod = py.import("server.app.security")?;
    let password_hash: String = sec_mod.getattr("passwords")?.call_method1("hash", (pw,))?.extract()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        if !auth_find_user(py, db, &login)?.bind(py).is_none() {
            return Err(api_error(
                py,
                409,
                "registration_conflict",
                "Không thể đăng ký tên đăng nhập này.",
                None,
            ));
        }
        let stamp = http_now(request)?;
        let user_obj = auth_create_parent(
            py,
            db,
            &login,
            &password_hash,
            display_name.as_deref().unwrap_or(&login),
            stamp,
        )?;
        let uid = user_obj.bind(py).getattr("id")?;
        http_audit(py, db, request, &uid, "parent.registered", &uid, None, None, None)?;
        let out = PyDict::new(py);
        out.set_item("user_id", uid)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(v) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(v)
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            Err(err)
        }
    }
}

#[pyfunction]
#[pyo3(signature = (body, request, response=None, *, uninstall_proof=None))]
pub fn auth_verify_login(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    response: Option<&Bound<'_, PyAny>>,
    uninstall_proof: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let ip = http_peer(request)?;
    http_rate(py, request, "login-ip", &ip, 10, 60)?;
    let normalized = body.getattr("login")?.extract::<String>()?.to_lowercase();
    let eng = http_engine(request)?;
    let sess_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;

    let (password_hash, known_user): (String, Option<String>) = {
        let sess = sess_cls.call1((&eng,))?;
        let db = sess.call_method0("__enter__")?;
        let snap = (|| -> PyResult<(String, Option<String>)> {
            if uninstall_proof.is_none() {
                let actor_obj = http_browser(py, &db, request, None, false, false)?;
                let actor_bound = actor_obj.bind(py);
                let session = if actor_bound.is_none() {
                    None
                } else {
                    Some(actor_bound.getattr("session")?)
                };
                http_require_csrf(py, request, session.as_ref())?;
            }
            let snapshot_obj = auth_find_user(py, &db, &normalized)?;
            let snapshot = snapshot_obj.bind(py);
            if snapshot.is_none() {
                let dummy: String = request
                    .getattr("app")?
                    .getattr("state")?
                    .getattr("dummy_password_hash")?
                    .extract()?;
                Ok((dummy, None))
            } else {
                Ok((
                    snapshot.getattr("password_hash")?.extract()?,
                    Some(snapshot.getattr("id")?.extract()?),
                ))
            }
        })();
        let none = py.None().into_bound(py);
        let _ = sess.call_method1("__exit__", (&none, &none, &none));
        snap?
    };

    http_rate(py, request, "login-account", &normalized, 15, 900)?;
    let sec_mod = py.import("server.app.security")?;
    let passwords = sec_mod.getattr("passwords")?;
    let candidate: String = body.getattr("password")?.extract()?;
    let valid_password = crate::security::password_ok(py, &passwords, &password_hash, &candidate)?;
    let timestamp = http_now(request)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let result_obj: PyResult<Py<PyAny>> = (|| {
        let db = db_obj.bind(py);
        let actor_bound = if uninstall_proof.is_none() {
            let ao = http_browser(py, db, request, None, false, false)?;
            let ab = ao.bind(py).clone();
            let sess_opt = if ab.is_none() {
                None
            } else {
                Some(ab.getattr("session")?)
            };
            http_require_csrf(py, request, sess_opt.as_ref())?;
            Some(ab)
        } else {
            None
        };

        let user_obj = auth_find_user(py, db, &normalized)?;
        let user = user_obj.bind(py);
        if !user.is_none() {
            let uid: String = user.getattr("id")?.extract()?;
            let u_ph: String = user.getattr("password_hash")?.extract()?;
            let locked_until: Option<i64> = user.getattr("locked_until")?.extract()?;
            if known_user.as_deref() == Some(uid.as_str())
                && u_ph == password_hash
                && locked_until.is_none_or(|lu| lu <= timestamp)
            {
                if locked_until.is_some() {
                    user.setattr("failed_count", 0i64)?;
                    user.setattr("locked_until", py.None())?;
                }
                if valid_password
                    && auth_accept_second_factor(py, db, request, user, body, timestamp)?
                {
                    user.setattr("failed_count", 0i64)?;
                    if let Some(proof) = uninstall_proof {
                        let dev_mod = py.import("server.app.devices")?;
                        let r = dev_mod.getattr("authorize_local_removal")?.call1((
                            db,
                            request,
                            user,
                            proof,
                            timestamp,
                        ))?;
                        return Ok(r.unbind());
                    } else {
                        if let Some(ab) = actor_bound {
                            if !ab.is_none() {
                                ab.getattr("session")?.setattr("revoked_at", timestamp)?;
                            }
                        }
                        let uid_py = user.getattr("id")?;
                        http_audit(py, db, request, &uid_py, "auth.login", &uid_py, None, None, None)?;
                        let resp = response.unwrap();
                        let res = http_mint_session(py, db, resp, user, timestamp, None)?;
                        return Ok(res.into_any());
                    }
                } else {
                    let fc: i64 = user.getattr("failed_count")?.extract::<i64>()? + 1;
                    user.setattr("failed_count", fc)?;
                    if fc == 5 {
                        user.setattr("locked_until", timestamp + 900)?;
                        let uid_py = user.getattr("id")?;
                        http_audit(py, db, request, &uid_py, "auth.locked", &uid_py, None, None, None)?;
                    }
                }
            }
        }
        Ok(py.None())
    })();

    let none = py.None().into_bound(py);
    let result = match result_obj {
        Ok(r) => {
            tx.__exit__(py, &none, &none, &none)?;
            r
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    if result.is_none(py) {
        return Err(err_unauthorized(py));
    }
    Ok(result)
}

#[pyfunction]
pub fn auth_me(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, None, false, true)?;
        let actor = actor_obj.bind(py);
        let session = actor.getattr("session")?;
        let exp: i64 = session.getattr("expires_at")?.extract()?;
        let out = PyDict::new(py);
        out.set_item("user_id", actor.getattr("user")?.getattr("id")?)?;
        out.set_item("role", session.getattr("role")?)?;
        out.set_item("child_scope_id", session.getattr("child_scope_id")?)?;
        out.set_item("expires_at", utc_text_from_ts(exp))?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn auth_logout(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let eng = http_engine(request)?;
    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, None, true, true)?;
        actor_obj
            .bind(py)
            .getattr("session")?
            .setattr("revoked_at", http_now(request)?)?;
        Ok(())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(()) => tx.__exit__(py, &none, &none, &none)?,
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    for name in [COOKIE_NAME, CSRF_COOKIE_NAME] {
        let kw = PyDict::new(py);
        kw.set_item("secure", true)?;
        kw.set_item("httponly", name == COOKIE_NAME)?;
        kw.set_item("samesite", "lax")?;
        kw.set_item("path", "/")?;
        response.call_method("delete_cookie", (name,), Some(&kw))?;
    }
    Ok(())
}

#[pyfunction]
pub fn auth_reauthenticate(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;
    let roles = PySet::new(py, ["parent"])?;
    let (user_id, password_hash): (String, String) = {
        let sess = sess_cls.call1((&eng,))?;
        let db = sess.call_method0("__enter__")?;
        let info = (|| -> PyResult<(String, String)> {
            let actor_obj = http_browser(py, &db, request, Some(&roles), true, true)?;
            let user = actor_obj.bind(py).getattr("user")?;
            Ok((user.getattr("id")?.extract()?, user.getattr("password_hash")?.extract()?))
        })();
        let none = py.None().into_bound(py);
        let _ = sess.call_method1("__exit__", (&none, &none, &none));
        info?
    };

    let ip = http_peer(request)?;
    http_rate(py, request, "reauth-ip", &ip, 15, 900)?;
    http_rate(py, request, "reauth", &user_id, 5, 900)?;

    let passwords = py.import("server.app.security")?.getattr("passwords")?;
    let candidate: String = body.getattr("password")?.extract()?;
    let valid_password = crate::security::password_ok(py, &passwords, &password_hash, &candidate)?;

    let models = py.import("server.app.models")?;
    let totp_cls = models.getattr("Totp")?;
    let reauth_cls = models.getattr("Reauth")?;
    let otp: Option<String> = body.getattr("otp")?.extract()?;
    let purpose: String = body.getattr("purpose")?.extract()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let user = actor.getattr("user")?;
        let uid: String = user.getattr("id")?.extract()?;
        let cur_ph: String = user.getattr("password_hash")?.extract()?;
        let timestamp = http_now(request)?;
        let record = db.call_method1("get", (&totp_cls, &uid))?;
        let totp_failed = !record.is_none()
            && record.getattr("enabled")?.is_truthy()?
            && !auth_accept_otp(py, request, &record, otp.as_deref(), timestamp)?;
        if !valid_password || cur_ph != password_hash || totp_failed {
            return Err(err_unauthorized(py));
        }
        let raw = URL_SAFE_NO_PAD.encode(random_bytes(32)?);
        let kw = PyDict::new(py);
        kw.set_item("token_hash", sha256_hex(raw.as_bytes()))?;
        kw.set_item("session_hash", actor.getattr("session")?.getattr("token_hash")?)?;
        kw.set_item("purpose", &purpose)?;
        kw.set_item("expires_at", timestamp + 300)?;
        db.call_method1("add", (reauth_cls.call((), Some(&kw))?,))?;
        let out = PyDict::new(py);
        out.set_item("reauth_token", raw)?;
        out.set_item("expires_at", utc_text_from_ts(timestamp + 300))?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(v) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(v)
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            Err(err)
        }
    }
}

#[pyfunction]
pub fn auth_totp_setup(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let totp_cls = py.import("server.app.models")?.getattr("Totp")?;
    let raw_tok: String = body.getattr("reauth_token")?.extract()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let timestamp = http_now(request)?;
        auth_use_capability(py, db, actor, &raw_tok, "totp-setup", timestamp)?;

        let user = actor.getattr("user")?;
        let uid: String = user.getattr("id")?.extract()?;
        let mut record = db.call_method1("get", (&totp_cls, &uid))?;
        if !record.is_none() && record.getattr("enabled")?.is_truthy()? {
            return Err(api_error(py, 409, "totp_enabled", "TOTP đang được bật.", None));
        }
        let secret = base32_encode(&random_bytes(20)?);
        if record.is_none() {
            let kw = PyDict::new(py);
            kw.set_item("user_id", &uid)?;
            record = totp_cls.call((), Some(&kw))?;
            db.call_method1("add", (&record,))?;
        }
        let mkey = extract_bytes_like(&http_settings(request)?.bind(py).getattr("master_key")?)?;
        let aad = format!("totp/{uid}/secret");
        let enc = encrypt_aead(py, &mkey, aad.as_bytes(), secret.as_bytes())?;
        record.setattr("encrypted_secret", pyo3::types::PyBytes::new(py, &enc))?;
        record.setattr("pending_until", timestamp + 300)?;
        record.setattr("last_step", py.None())?;

        let uri = auth_provisioning_uri(&user, &secret)?;
        let out = PyDict::new(py);
        out.set_item("secret", secret)?;
        out.set_item("otpauth_uri", uri)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(v) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(v)
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            Err(err)
        }
    }
}

#[pyfunction]
pub fn auth_totp_verify(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;
    let roles = PySet::new(py, ["parent"])?;
    let user_id: String = {
        let sess = sess_cls.call1((&eng,))?;
        let db = sess.call_method0("__enter__")?;
        let r = (|| -> PyResult<String> {
            let actor = http_browser(py, &db, request, Some(&roles), true, true)?;
            actor.bind(py).getattr("user")?.getattr("id")?.extract()
        })();
        let none = py.None().into_bound(py);
        let _ = sess.call_method1("__exit__", (&none, &none, &none));
        r?
    };

    let ip = http_peer(request)?;
    http_rate(py, request, "totp-verify-ip", &ip, 15, 300)?;
    http_rate(py, request, "totp-verify", &user_id, 5, 300)?;

    let sa_mod = py.import("sqlalchemy")?;
    let delete_fn = sa_mod.getattr("delete")?;
    let update_fn = sa_mod.getattr("update")?;
    let models = py.import("server.app.models")?;
    let totp_cls = models.getattr("Totp")?;
    let rec_cls = models.getattr("RecoveryCode")?;
    let sess_cls_m = models.getattr("AuthSession")?;
    let reauth_cls = models.getattr("Reauth")?;
    let otp: String = body.getattr("otp")?.extract()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let uid = actor.getattr("user")?.getattr("id")?;
        let sess_tok_hash = actor.getattr("session")?.getattr("token_hash")?;
        let timestamp = http_now(request)?;
        let record = db.call_method1("get", (&totp_cls, &uid))?;
        if record.is_none()
            || record.getattr("enabled")?.is_truthy()?
            || record.getattr("pending_until")?.extract::<i64>()? <= timestamp
            || !auth_accept_otp(py, request, &record, Some(otp.as_str()), timestamp)?
        {
            return Err(err_unauthorized(py));
        }
        record.setattr("enabled", true)?;
        record.setattr("pending_until", py.None())?;

        let mut recovery = Vec::with_capacity(8);
        let rc_objs = PyList::empty(py);
        for _ in 0..8 {
            let raw = URL_SAFE_NO_PAD.encode(random_bytes(32)?);
            let kw = PyDict::new(py);
            kw.set_item("code_hash", sha256_hex(raw.as_bytes()))?;
            kw.set_item("user_id", &uid)?;
            rc_objs.append(rec_cls.call((), Some(&kw))?)?;
            recovery.push(raw);
        }
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&rec_cls,))?
                .call_method1("where", (sa::eq(&rec_cls.getattr("user_id")?, &uid)?,))?,),
        )?;
        db.call_method1("add_all", (rc_objs,))?;

        let upd = update_fn
            .call1((&sess_cls_m,))?
            .call_method1(
                "where",
                (
                    sa::eq(&sess_cls_m.getattr("user_id")?, &uid)?,
                    sa::ne(&sess_cls_m.getattr("token_hash")?, &sess_tok_hash)?,
                    sess_cls_m.getattr("revoked_at")?.call_method1("is_", (py.None(),))?,
                ),
            )?;
        let ukw = PyDict::new(py);
        ukw.set_item("revoked_at", timestamp)?;
        db.call_method1("execute", (upd.call_method("values", (), Some(&ukw))?,))?;

        db.call_method1(
            "execute",
            (delete_fn
                .call1((&reauth_cls,))?
                .call_method1("where", (sa::eq(&reauth_cls.getattr("session_hash")?, &sess_tok_hash)?,))?,),
        )?;
        http_audit(py, db, request, &uid, "totp.enabled", &uid, None, None, None)?;

        let out = PyDict::new(py);
        out.set_item("enabled", true)?;
        out.set_item("recovery_codes", recovery)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(v) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(v)
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            Err(err)
        }
    }
}

#[pyfunction]
pub fn auth_totp_disable(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let sa_mod = py.import("sqlalchemy")?;
    let delete_fn = sa_mod.getattr("delete")?;
    let models = py.import("server.app.models")?;
    let totp_cls = models.getattr("Totp")?;
    let rec_cls = models.getattr("RecoveryCode")?;
    let reauth_cls = models.getattr("Reauth")?;
    let raw_tok: String = body.getattr("reauth_token")?.extract()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let uid = actor.getattr("user")?.getattr("id")?;
        let sh = actor.getattr("session")?.getattr("token_hash")?;
        auth_use_capability(py, db, actor, &raw_tok, "totp-disable", http_now(request)?)?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&totp_cls,))?
                .call_method1("where", (sa::eq(&totp_cls.getattr("user_id")?, &uid)?,))?,),
        )?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&rec_cls,))?
                .call_method1("where", (sa::eq(&rec_cls.getattr("user_id")?, &uid)?,))?,),
        )?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&reauth_cls,))?
                .call_method1("where", (sa::eq(&reauth_cls.getattr("session_hash")?, sh)?,))?,),
        )?;
        http_audit(py, db, request, &uid, "totp.disabled", &uid, None, None, None)?;
        Ok(())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(()) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(())
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            Err(err)
        }
    }
}

#[pyfunction]
pub fn auth_child_session(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let cid_obj = body.getattr("child_id")?;
        let child_obj = http_owned_child(py, db, actor, &cid_obj)?;
        let ts = http_now(request)?;
        actor.getattr("session")?.setattr("revoked_at", ts)?;
        let cid = child_obj.bind(py).getattr("id")?;
        let user = actor.getattr("user")?;
        http_mint_session(py, db, response, &user, ts, Some(&cid))
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(v) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(v)
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            Err(err)
        }
    }
}

// ---------------------------------------------------------------------------
// main.py, serve.py, seed/__init__.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn main_browser_rate(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<()> {
    let path: String = request.getattr("url")?.getattr("path")?.extract()?;
    if matches!(
        path.as_str(),
        "/api/v1/auth/csrf"
            | "/api/v1/auth/login"
            | "/api/v1/auth/register"
            | "/api/v1/auth/device/refresh"
            | "/api/v1/enroll/complete"
    ) {
        return Ok(());
    }
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let res = (|| -> PyResult<()> {
        let actor_obj = http_browser(py, &db, request, None, false, false)?;
        let actor = actor_obj.bind(py);
        if !actor.is_none() {
            let method: String = request.getattr("method")?.extract()?;
            let read = method == "GET";
            let uid: String = actor.getattr("user")?.getattr("id")?.extract()?;
            http_rate(
                py,
                request,
                if read { "browser-read" } else { "browser-write" },
                &uid,
                if read { 120 } else { 30 },
                60,
            )?;
        }
        Ok(())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn main_validation_error(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    error: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let errors = error.call_method0("errors")?;
    let fields = PyList::empty(py);
    for issue in errors.try_iter()? {
        let iss = issue?;
        let loc = iss.get_item("loc")?;
        let mut parts = Vec::new();
        for (i, part) in loc.try_iter()?.enumerate() {
            let p = part?;
            if i > 0 {
                parts.push(p.str()?.extract::<String>()?);
            }
        }
        let d = PyDict::new(py);
        d.set_item("field", parts.join("."))?;
        d.set_item("code", iss.get_item("type")?)?;
        fields.append(d)?;
    }
    let err_obj = api_error(py, 422, "schema", "Dữ liệu không đúng định dạng.", None);
    http_error_response(py, request, err_obj.value(py).as_any(), Some(fields.as_any()))
}

#[pyfunction]
pub fn main_database_error(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    error: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let mut code: i64 = 0;
    if let Ok(orig) = error.getattr("orig") {
        if let Ok(sc) = orig.getattr("sqlite_errorcode") {
            if let Ok(Some(v)) = sc.extract::<Option<i64>>() {
                code = v & 0xff;
            }
        }
    }
    if code == 5 || code == 6 {
        let err_obj = api_error(py, 503, "database_busy", "Hãy thử lại.", Some(1));
        return http_error_response(py, request, err_obj.value(py).as_any(), None);
    }
    Err(PyErr::from_value(error.clone()))
}

#[pyfunction]
pub fn main_http_error(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    error: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let path: String = request.getattr("url")?.getattr("path")?.extract()?;
    if !path.starts_with("/api/v1/") {
        return Ok(py.None());
    }
    let status: u16 = error.getattr("status_code")?.extract()?;
    let err_obj = api_error(py, status, "http_error", "Yêu cầu không hợp lệ.", None);
    let resp_obj = http_error_response(py, request, err_obj.value(py).as_any(), None)?;
    let resp = resp_obj.bind(py);
    let hdrs = error.getattr("headers")?;
    if !hdrs.is_none() {
        resp.getattr("headers")?.call_method1("update", (hdrs,))?;
    }
    Ok(resp_obj)
}

#[pyfunction]
pub fn main_f1_page(py: Python<'_>, dashboard_dir: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let dir_str = dashboard_dir.str()?.extract::<String>()?;
    let html = std::fs::read_to_string(PathBuf::from(dir_str).join("index.html"))
        .map_err(|e| pyo3::exceptions::PyOSError::new_err(format!("{e}")))?;
    let cls = py.import("fastapi.responses")?.getattr("HTMLResponse")?;
    let hdrs = PyDict::new(py);
    hdrs.set_item("Cache-Control", "no-store")?;
    hdrs.set_item("X-Content-Type-Options", "nosniff")?;
    hdrs.set_item("Referrer-Policy", "no-referrer")?;
    hdrs.set_item("X-Frame-Options", "DENY")?;
    hdrs.set_item("Content-Security-Policy", DASHBOARD_CSP)?;
    let kw = PyDict::new(py);
    kw.set_item("headers", hdrs)?;
    Ok(cls.call((html,), Some(&kw))?.unbind())
}

#[pyfunction]
pub fn main_dashboard_script(py: Python<'_>, dashboard_dir: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let p = dashboard_dir.call_method1("joinpath", ("dashboard.js",))?;
    let cls = py.import("fastapi.responses")?.getattr("FileResponse")?;
    let hdrs = PyDict::new(py);
    hdrs.set_item("X-Content-Type-Options", "nosniff")?;
    let kw = PyDict::new(py);
    kw.set_item("media_type", "text/javascript")?;
    kw.set_item("headers", hdrs)?;
    Ok(cls.call((p,), Some(&kw))?.unbind())
}

#[pyfunction]
pub fn main_privacy_page(
    py: Python<'_>,
    docs_dir: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let path: String = request.getattr("url")?.getattr("path")?.extract()?;
    let name = if path.ends_with("/child") {
        "PRIVACY_CHILD.md"
    } else {
        "PRIVACY.md"
    };
    let dir_str = docs_dir.str()?.extract::<String>()?;
    let content = std::fs::read_to_string(PathBuf::from(dir_str).join(name))
        .map_err(|e| pyo3::exceptions::PyOSError::new_err(format!("{e}")))?;
    let cls = py.import("fastapi.responses")?.getattr("PlainTextResponse")?;
    let hdrs = PyDict::new(py);
    hdrs.set_item("X-Content-Type-Options", "nosniff")?;
    let kw = PyDict::new(py);
    kw.set_item("headers", hdrs)?;
    Ok(cls.call((content,), Some(&kw))?.unbind())
}

#[pyfunction]
pub fn serve_tls_config(
    py: Python<'_>,
    app: &Bound<'_, PyAny>,
    host: &str,
    port: u16,
    cert: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ssl_mod = py.import("ssl")?;
    let uvicorn = py.import("uvicorn")?;
    let kw = PyDict::new(py);
    kw.set_item("host", host)?;
    kw.set_item("port", port)?;
    kw.set_item("ssl_certfile", cert.str()?)?;
    kw.set_item("ssl_keyfile", key.str()?)?;
    kw.set_item("ssl_version", ssl_mod.getattr("PROTOCOL_TLS_SERVER")?)?;
    kw.set_item("proxy_headers", false)?;
    kw.set_item("access_log", false)?;
    kw.set_item("ws", "websockets-sansio")?;
    kw.set_item("ws_max_size", 4096i64)?;
    kw.set_item("timeout_graceful_shutdown", 4i64)?;
    let cfg = uvicorn.getattr("Config")?.call((app,), Some(&kw))?;
    cfg.call_method0("load")?;
    cfg.getattr("ssl")?
        .setattr("minimum_version", ssl_mod.getattr("TLSVersion")?.getattr("TLSv1_2")?)?;
    Ok(cfg.unbind())
}

#[pyfunction]
pub fn serve_main(py: Python<'_>) -> PyResult<()> {
    let argparse = py.import("argparse")?;
    let kw = PyDict::new(py);
    kw.set_item("description", "Serve the OpenGuard Kids API over HTTPS.")?;
    let parser = argparse.getattr("ArgumentParser")?.call((), Some(&kw))?;

    let add_str = |flag: &str, def: Option<&str>, req: bool| -> PyResult<()> {
        let d = PyDict::new(py);
        if let Some(dv) = def {
            d.set_item("default", dv)?;
        }
        if req {
            d.set_item("required", true)?;
        }
        parser.call_method("add_argument", (flag,), Some(&d))?;
        Ok(())
    };
    add_str("--host", Some("127.0.0.1"), false)?;
    let pkw = PyDict::new(py);
    pkw.set_item("default", 8443i64)?;
    pkw.set_item("type", py.import("builtins")?.getattr("int")?)?;
    parser.call_method("add_argument", ("--port",), Some(&pkw))?;
    add_str("--cert", None, true)?;
    add_str("--key", None, true)?;

    let args = parser.call_method0("parse_args")?;
    let main_mod = py.import("server.app.main")?;
    let app = main_mod.getattr("create_app")?.call0()?;
    let host: String = args.getattr("host")?.extract()?;
    let port: u16 = args.getattr("port")?.extract()?;
    let cert = args.getattr("cert")?;
    let key = args.getattr("key")?;
    let tls_cfg = serve_tls_config(py, &app, &host, port, &cert, &key)?;
    py.import("uvicorn")?
        .getattr("Server")?
        .call1((tls_cfg,))?
        .call_method0("run")?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (settings, password, *, timestamp=None))]
pub fn seed_demo(
    py: Python<'_>,
    settings: &Bound<'_, PyAny>,
    password: &str,
    timestamp: Option<i64>,
) -> PyResult<bool> {
    let demo = settings.getattr("demo")?.is_truthy()?;
    let origin: String = settings.getattr("origin")?.extract()?;
    let urlsplit = py.import("urllib.parse")?.getattr("urlsplit")?;
    let host: Option<String> = urlsplit.call1((origin,))?.getattr("hostname")?.extract()?;
    if !demo || !matches!(host.as_deref(), Some("localhost" | "127.0.0.1" | "::1")) {
        return Err(PyValueError::new_err(
            "Demo seed requires OGK_DEMO=1 and a loopback origin.",
        ));
    }
    let char_len = password.chars().count();
    if !(10..=128).contains(&char_len) {
        return Err(PyValueError::new_err(
            "Use a demo password from 10 to 128 characters.",
        ));
    }
    let db_url: String = settings.getattr("database_url")?.extract()?;
    let make_engine = py.import("server.app.db")?.getattr("make_engine")?;
    let database = make_engine.call1((db_url,))?;
    let ts = timestamp.unwrap_or_else(now_unix_secs);

    let res = (|| -> PyResult<bool> {
        let passwords = py.import("server.app.security")?.getattr("passwords")?;
        let password_hash: String = passwords.call_method1("hash", (password,))?.extract()?;
        let models = py.import("server.app.models")?;
        let child_cls = models.getattr("Child")?;
        let policy_mod = py.import("server.app.policy")?;

        let mut tx = TransactionCtx::new(database.clone().unbind());
        let db_obj = tx.__enter__(py)?;
        let run = (|| -> PyResult<bool> {
            let db = db_obj.bind(py);
            let existing_obj = auth_find_user(py, db, "demo.parent")?;
            let existing = existing_obj.bind(py);
            if !existing.is_none() {
                let role: String = existing.getattr("role")?.extract()?;
                if role != "parent" {
                    return Err(PyValueError::new_err(
                        "The demo login is occupied by another role.",
                    ));
                }
                return Ok(false);
            }
            let user_obj =
                auth_create_parent(py, db, "demo.parent", &password_hash, "Phụ huynh demo", ts)?;
            let uid: String = user_obj.bind(py).getattr("id")?.extract()?;
            for nickname in ["Sao Mai", "Mây"] {
                let kw = PyDict::new(py);
                kw.set_item("id", new_uuid_v4()?)?;
                kw.set_item("parent_id", &uid)?;
                kw.set_item("nickname", nickname)?;
                kw.set_item("age_band", "6-11")?;
                kw.set_item("timezone", "Asia/Ho_Chi_Minh")?;
                let child = child_cls.call((), Some(&kw))?;
                db.call_method1("add", (&child,))?;
                db.call_method0("flush")?;
                let draft = default_draft(
                    py,
                    &policy_mod.getattr("PolicyDraft")?,
                    &policy_mod.getattr("Quota")?,
                    &policy_mod.getattr("SlotMatrix")?,
                    &child,
                )?;
                save_revision(
                    py,
                    db,
                    &models.getattr("Policy")?,
                    &models.getattr("PolicyVersion")?,
                    &models.getattr("Outbox")?,
                    &child,
                    draft.bind(py),
                    &uid,
                    ts.into_pyobject(py)?.as_any(),
                    None,
                )?;
            }
            Ok(true)
        })();
        let none = py.None().into_bound(py);
        match run {
            Ok(b) => {
                tx.__exit__(py, &none, &none, &none)?;
                Ok(b)
            }
            Err(err) => {
                let ty = err.get_type(py).into_any();
                let val = err.value(py).clone().into_any();
                let _ = tx.__exit__(py, &ty, &val, &none);
                Err(err)
            }
        }
    })();
    let _ = database.call_method0("dispose");
    res
}

#[pyfunction]
pub fn seed_main(py: Python<'_>) -> PyResult<()> {
    let cfg = py
        .import("server.app.config")?
        .getattr("Settings")?
        .call_method0("from_env")?;
    let pw = match std::env::var("OGK_DEMO_PASSWORD") {
        Ok(v) if !v.is_empty() => v,
        _ => py
            .import("getpass")?
            .getattr("getpass")?
            .call1(("Demo password: ",))?
            .extract()?,
    };
    let created = seed_demo(py, &cfg, &pw, None)?;
    crate::cli_launchers::py_print(
        py,
        format!(
            "{}: demo.parent",
            if created { "Created" } else { "Already exists" }
        ),
    )?;
    Ok(())
}

// Keep unused lint clean cleanly when optional Bool helpers used elsewhere
#[allow(dead_code)]
fn _unused_bool_check(b: &Bound<'_, PyBool>) -> bool {
    b.is_true()
}

#[pyfunction]
#[pyo3(signature = (slf, status, code, message, retry=None))]
pub fn api_error_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    status: &Bound<'_, PyAny>,
    code: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    retry: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    slf.setattr("status", status)?;
    slf.setattr("code", code)?;
    slf.setattr("message", message)?;
    slf.setattr("retry", retry.map(|r| r.clone().unbind()).unwrap_or_else(|| py.None()))?;
    Ok(())
}

fn api_error_instance(py: Python<'_>, status: u16, code: &str, message: &str) -> PyResult<Py<PyAny>> {
    Ok(py
        .import("server.app.http")?
        .getattr("ApiError")?
        .call1((status, code, message))?
        .unbind())
}

#[pyfunction]
pub fn http_missing(py: Python<'_>) -> PyResult<Py<PyAny>> {
    api_error_instance(py, 404, "not_found", "Không tìm thấy tài nguyên.")
}

#[pyfunction]
pub fn http_unauthorized(py: Python<'_>) -> PyResult<Py<PyAny>> {
    api_error_instance(
        py,
        401,
        "unauthorized",
        "Thông tin xác thực không hợp lệ hoặc đã hết hạn.",
    )
}

#[pyfunction]
pub fn http_forbidden(py: Python<'_>) -> PyResult<Py<PyAny>> {
    api_error_instance(
        py,
        403,
        "forbidden",
        "Phiên hiện tại không có quyền thực hiện thao tác.",
    )
}

#[pyfunction]
pub fn api_mw_init(slf: &Bound<'_, PyAny>, app: &Bound<'_, PyAny>) -> PyResult<()> {
    slf.setattr("app", app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_and_totp_rfc6238() {
        // RFC 6238 / RFC 4226 ASCII secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let b32 = base32_encode(b"12345678901234567890");
        assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&b32).unwrap(), b"12345678901234567890");
        // Counter 1 => RFC 4226 expected 287082 (modulo 1e6 -> "287082")
        assert_eq!(hotp_6digits(&b32, 1).unwrap(), "287082");
        assert_eq!(
            format_provisioning_uri("parent+1@example.com", "JBSWY3DPEHPK3PXP"),
            "otpauth://totp/OpenGuard%20Kids:parent%2B1%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenGuard%20Kids"
        );
    }
}
