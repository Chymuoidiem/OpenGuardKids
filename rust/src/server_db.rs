//! Pure-Rust Zero-GIL SQLite + Policy + Quota + Report Server Engine.
//!
//! Executes hot-path server routes directly against the unified SQLite WAL database
//! via `sqlite_native::NativeDbPool` inside `py.detach()`, avoiding Python GIL
//! contention, SQLAlchemy ORM overhead, and cross-FFI `agent.filter_policy` round-trips
//! while preserving 100% behavioral parity with every HTTP contract and privacy rule.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use crate::json_jcs::{extract_bytes_like, parse_json_val_relaxed, JsonVal};
use crate::security::{
    bytes_to_hex, ct_eq_bytes, hmac_sha256_bytes, new_uuid_v4, sha256_hex,
};
#[cfg(windows)]
use crate::security::{decrypt_aead_native, encrypt_aead_native};
use crate::server_http_auth::{is_csrf_token_ascii, is_token_43};
use crate::server_quota_reports::sanitize_csv_cell_str;
use crate::sqlite_native::{ensure_sqlite_loaded, NativeDbPool, SqlConn, SqlErr, SqlParam};
use crate::time_tz::{
    civil_from_days, day_bounds_fixed, days_from_civil, format_ymd, local_parts_fixed,
    local_parts_for_ts, parse_ymd, utc_text_from_ts, weekday_from_days,
};

const ACTIVITY_AGE: i64 = 90 * 86400;
const STUDY_POOL: &str = "study";
const COOKIE_NAME: &str = "__Host-ogk_session";
const CSRF_COOKIE_NAME: &str = "__Host-ogk_csrf";
const AGENT_APP_NAME: &str = "OpenGuard Kids";
const DEFAULT_CATALOG_CSV: &str = include_str!("../../agent/domain_catalog.csv");

const CHILD_AUDIT_ACTIONS_SQL: &str =
    "('policy.updated','policy.applied','quota.pause','quota.pause_cancelled',\
      'quota.task_created','quota.task_approved','quota.task_rejected',\
      'quota.offline_reserved','agent.command_created','agent.request_reviewed')";

pub const CATEGORY_ORDER: &[(&str, &str)] = &[
    ("education", "giáo dục"),
    ("entertainment", "giải trí"),
    ("social", "mạng xã hội"),
    ("games", "trò chơi"),
    ("age_inappropriate", "không phù hợp lứa tuổi"),
    ("adult", "nội dung người lớn"),
    ("gambling", "cờ bạc"),
    ("violence", "bạo lực"),
    ("uncategorized", "chưa phân loại"),
];

static CACHED_API_ERROR_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_RESPONSE_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static DEFAULT_CATALOG_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();

pub fn cached_api_error_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_API_ERROR_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("server.app.http")?.getattr("ApiError")?;
    let _ = CACHED_API_ERROR_CLS.set(c.clone().unbind());
    Ok(c)
}

pub fn cached_response_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_RESPONSE_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("fastapi")?.getattr("Response")?;
    let _ = CACHED_RESPONSE_CLS.set(c.clone().unbind());
    Ok(c)
}

pub fn make_api_error(
    py: Python<'_>,
    status: u16,
    code: &str,
    message: &str,
    retry: Option<i64>,
) -> PyErr {
    if let Ok(cls) = cached_api_error_cls(py) {
        let kw = PyDict::new(py);
        if let Some(r) = retry {
            let _ = kw.set_item("retry", r);
        }
        if let Ok(inst) = cls.call((status, code, message), Some(&kw)) {
            return PyErr::from_value(inst);
        }
    }
    PyValueError::new_err(message.to_string())
}

// ---------------------------------------------------------------------------
// Error type & SQLite Pool extraction
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum DbApiErr {
    Api {
        status: u16,
        code: &'static str,
        message: String,
        retry: Option<i64>,
    },
    Sql(SqlErr),
    Value(String),
}

impl From<SqlErr> for DbApiErr {
    fn from(e: SqlErr) -> Self {
        DbApiErr::Sql(e)
    }
}

impl DbApiErr {
    #[inline]
    pub fn api(status: u16, code: &'static str, msg: impl Into<String>) -> Self {
        DbApiErr::Api {
            status,
            code,
            message: msg.into(),
            retry: None,
        }
    }

    #[inline]
    pub fn missing() -> Self {
        Self::api(404, "not_found", "Không tìm thấy tài nguyên.")
    }

    #[inline]
    pub fn unauthorized() -> Self {
        Self::api(
            401,
            "unauthorized",
            "Thông tin xác thực không hợp lệ hoặc đã hết hạn.",
        )
    }

    #[inline]
    pub fn forbidden() -> Self {
        Self::api(
            403,
            "forbidden",
            "Phiên hiện tại không có quyền thực hiện thao tác.",
        )
    }

    #[inline]
    pub fn conflict() -> Self {
        Self::api(
            409,
            "operation_conflict",
            "Mã thao tác đã được dùng với nội dung khác.",
        )
    }

    pub fn into_pyerr(self, py: Python<'_>) -> PyErr {
        match self {
            DbApiErr::Api {
                status,
                code,
                message,
                retry,
            } => make_api_error(py, status, code, &message, retry),
            DbApiErr::Sql(e) => PyRuntimeError::new_err(e.to_string()),
            DbApiErr::Value(m) => PyValueError::new_err(m),
        }
    }
}

pub fn get_native_pool(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<NativeDbPool> {
    let state = request.getattr("app")?.getattr("state")?;
    if let Ok(pool_any) = state.getattr("native_db") {
        if !pool_any.is_none() {
            if let Ok(pool_ref) = pool_any.extract::<PyRef<'_, NativeDbPool>>() {
                return Ok(pool_ref.clone());
            }
        }
    }
    ensure_sqlite_loaded(py);
    let url: String = state.getattr("settings")?.getattr("database_url")?.extract()?;
    let pool = NativeDbPool::py_new(py, &url)?;
    let _ = state.setattr("native_db", Py::new(py, pool.clone())?);
    Ok(pool)
}

#[derive(Clone)]
pub struct ReqCtx {
    pub pool: NativeDbPool,
    pub master_key: Vec<u8>,
    pub cfg_origin: String,
    pub now: i64,
    pub peer_ip: String,
    pub session_cookie: String,
    pub csrf_cookie: String,
    pub presented_csrf: String,
    pub req_origin: Option<String>,
    pub auth_header: String,
    pub if_none_match: Option<String>,
}

impl ReqCtx {
    pub fn extract(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Self> {
        let pool = get_native_pool(py, request)?;
        let state = request.getattr("app")?.getattr("state")?;
        let settings = state.getattr("settings")?;
        let master_key = extract_bytes_like(&settings.getattr("master_key")?)?;
        let cfg_origin: String = settings.getattr("origin")?.extract()?;
        let now_f: f64 = state.getattr("clock")?.call0()?.extract()?;
        let now = now_f.floor() as i64;
        let client = request.getattr("client")?;
        let peer_ip = if client.is_none() {
            "unknown".to_string()
        } else {
            client.getattr("host")?.extract::<String>()?
        };
        let headers = request.getattr("headers")?;
        let auth_header: String = headers.call_method1("get", ("authorization", ""))?.extract()?;
        let req_origin: Option<String> = headers.call_method1("get", ("origin",))?.extract()?;
        let presented_csrf: String = headers
            .call_method1("get", ("X-CSRF-Token", ""))?
            .extract()?;
        let if_none_match: Option<String> = headers
            .call_method1("get", ("if-none-match",))?
            .extract()?;

        let (session_cookie, csrf_cookie) = if let Ok(cookies) = request.getattr("cookies") {
            let sc: String = cookies
                .call_method1("get", (COOKIE_NAME, ""))?
                .extract()?;
            let cc: String = cookies
                .call_method1("get", (CSRF_COOKIE_NAME, ""))?
                .extract()?;
            (
                if is_token_43(&sc) { sc } else { String::new() },
                cc,
            )
        } else {
            (String::new(), String::new())
        };

        Ok(Self {
            pool,
            master_key,
            cfg_origin,
            now,
            peer_ip,
            session_cookie,
            csrf_cookie,
            presented_csrf,
            req_origin,
            auth_header,
            if_none_match,
        })
    }

    /// Lightweight extraction when only pool + master_key + now are needed (e.g. `http_rate`).
    pub fn extract_rate(
        py: Python<'_>,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<(NativeDbPool, Vec<u8>, i64)> {
        let pool = get_native_pool(py, request)?;
        let state = request.getattr("app")?.getattr("state")?;
        let master_key = extract_bytes_like(&state.getattr("settings")?.getattr("master_key")?)?;
        let now_f: f64 = state.getattr("clock")?.call0()?.extract()?;
        Ok((pool, master_key, now_f.floor() as i64))
    }

    pub fn bearer_token(&self) -> Option<&str> {
        let (scheme, val) = self.auth_header.split_once(' ').unwrap_or(("", ""));
        if scheme.eq_ignore_ascii_case("bearer") && is_token_43(val) {
            Some(val)
        } else {
            None
        }
    }

    pub fn has_auth_header(&self) -> bool {
        !self.auth_header.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Crypto, Timezone, Catalog & JSON Helpers
// ---------------------------------------------------------------------------

#[inline]
pub fn keyed_hash_native(key: &[u8], purpose: &str, value: &str) -> String {
    let mut msg = Vec::with_capacity(8 + purpose.len() + value.len());
    msg.extend_from_slice(b"OGK:");
    msg.extend_from_slice(purpose.as_bytes());
    msg.extend_from_slice(b":v1\0");
    msg.extend_from_slice(value.as_bytes());
    bytes_to_hex(&hmac_sha256_bytes(key, &msg))
}

fn encrypt_aead_sync(key: &[u8], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, DbApiErr> {
    #[cfg(windows)]
    {
        encrypt_aead_native(key, aad, plain).map_err(DbApiErr::Value)
    }
    #[cfg(not(windows))]
    {
        let _ = (key, aad, plain);
        Err(DbApiErr::Value("Windows required".to_string()))
    }
}

fn decrypt_aead_sync(key: &[u8], aad: &[u8], cipher: &[u8]) -> Result<Vec<u8>, DbApiErr> {
    #[cfg(windows)]
    {
        decrypt_aead_native(key, aad, cipher).map_err(|(_, m)| DbApiErr::Value(m))
    }
    #[cfg(not(windows))]
    {
        let _ = (key, aad, cipher);
        Err(DbApiErr::Value("Windows required".to_string()))
    }
}

fn new_uuid_sync() -> Result<String, DbApiErr> {
    new_uuid_v4().map_err(|e| DbApiErr::Value(e.to_string()))
}

fn quota_grant_mac_json(key: &[u8], payload: &JsonVal) -> Result<String, DbApiErr> {
    let canon = payload.to_jcs_bytes().map_err(DbApiErr::Value)?;
    let mut msg = Vec::with_capacity(13 + canon.len());
    msg.extend_from_slice(b"OGK:quota:v1\0");
    msg.extend_from_slice(&canon);
    Ok(URL_SAFE_NO_PAD.encode(hmac_sha256_bytes(key, &msg)))
}

fn policy_sig_json(key: &[u8], unsigned_env: &JsonVal) -> Result<String, DbApiErr> {
    let canon = unsigned_env.to_jcs_bytes().map_err(DbApiErr::Value)?;
    let mut msg = Vec::with_capacity(14 + canon.len());
    msg.extend_from_slice(b"OGK:policy:v1\0");
    msg.extend_from_slice(&canon);
    Ok(URL_SAFE_NO_PAD.encode(hmac_sha256_bytes(key, &msg)))
}

/// Zero-GIL for `Asia/Ho_Chi_Minh` / `UTC` / fixed zones; falls back via `Python::attach` for DST zones.
pub fn local_parts_any(ts: i64, tz_name: &str) -> Result<(i64, u32, u32, u32, u32, u32, u32), DbApiErr> {
    if let Some(parts) = local_parts_fixed(ts, tz_name) {
        return Ok(parts);
    }
    Python::attach(|py| local_parts_for_ts(py, ts, tz_name).map_err(|e| DbApiErr::Value(e.to_string())))
}

/// Zero-GIL for fixed zones; falls back via `Python::attach` for DST zones.
pub fn day_bounds_any(y: i64, m: u32, d: u32, tz_name: &str) -> Result<(i64, i64), DbApiErr> {
    if let Some(bounds) = day_bounds_fixed(y, m, d, tz_name) {
        return Ok(bounds);
    }
    let iso = format_ymd(y, m, d);
    Python::attach(|py| {
        let s = pyo3::types::PyString::new(py, &iso);
        crate::time_tz::day_bounds(py, s.as_any(), tz_name)
            .map_err(|e| DbApiErr::Value(e.to_string()))
    })
}

fn default_catalog() -> &'static HashMap<String, String> {
    DEFAULT_CATALOG_MAP.get_or_init(|| {
        let mut map = HashMap::with_capacity(128);
        let mut lines = DEFAULT_CATALOG_CSV.lines().filter(|l| !l.trim().is_empty());
        let Some(header) = lines.next() else {
            return map;
        };
        let hcols: Vec<&str> = header.split(',').map(|s| s.trim()).collect();
        let dom_idx = hcols.iter().position(|&c| c == "domain").unwrap_or(0);
        let cat_idx = hcols.iter().position(|&c| c == "category").unwrap_or(1);
        for line in lines {
            let cols: Vec<&str> = line.split(',').map(|s| s.trim().trim_matches('"')).collect();
            if cols.len() > dom_idx.max(cat_idx) {
                let d = cols[dom_idx].trim_end_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    map.insert(d, cols[cat_idx].to_string());
                }
            }
        }
        map
    })
}

#[inline]
fn j_obj(pairs: impl IntoIterator<Item = (&'static str, JsonVal)>) -> JsonVal {
    let mut m = BTreeMap::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    JsonVal::Object(m)
}

#[inline]
fn j_opt_str(v: Option<String>) -> JsonVal {
    match v {
        Some(s) => JsonVal::Str(s),
        None => JsonVal::Null,
    }
}

#[inline]
fn j_opt_i64(v: Option<i64>) -> JsonVal {
    match v {
        Some(n) => JsonVal::Int(n),
        None => JsonVal::Null,
    }
}

fn json_to_py_dict(py: Python<'_>, val: JsonVal) -> PyResult<Py<PyDict>> {
    let obj = val.to_py(py)?;
    obj.cast_bound::<PyDict>(py)
        .map(|d| d.clone().unbind())
        .map_err(|_| PyRuntimeError::new_err("Expected JSON object"))
}

// ---------------------------------------------------------------------------
// Core Native Data Structs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct NativeBrowser {
    user_id: String,
    session_role: String,
    child_scope_id: Option<String>,
    csrf_hash: String,
    expires_at: i64,
}

#[derive(Clone, Debug)]
struct NativeDevice {
    id: String,
    child_id: String,
    status: String,
    enrolled_at: i64,
    last_seen: Option<i64>,
    current_policy_version: i64,
    credential_epoch: i64,
}

#[derive(Clone, Debug)]
struct NativeChild {
    id: String,
    nickname: String,
    age_band: String,
    timezone: String,
    lifecycle: String,
}

#[derive(Clone, Debug)]
struct NativeRevision {
    version: i64,
    payload: JsonVal,
    digest: String,
}

#[derive(Clone, Debug)]
struct NativeQuotaAccount {
    pool: String,
    base_sec: Option<i64>,
    reward_sec: i64,
    consumed_sec: i64,
    reserved_sec: i64,
    version: i64,
}

impl NativeQuotaAccount {
    #[inline]
    fn available(&self) -> Option<i64> {
        self.base_sec
            .map(|b| (b + self.reward_sec - self.consumed_sec - self.reserved_sec).max(0))
    }
}

fn serialize_child_json(c: &NativeChild) -> JsonVal {
    j_obj([
        ("id", JsonVal::Str(c.id.clone())),
        ("nickname", JsonVal::Str(c.nickname.clone())),
        ("age_band", JsonVal::Str(c.age_band.clone())),
        ("timezone", JsonVal::Str(c.timezone.clone())),
        ("lifecycle", JsonVal::Str(c.lifecycle.clone())),
    ])
}

fn serialize_device_json(d: &NativeDevice) -> JsonVal {
    j_obj([
        ("id", JsonVal::Str(d.id.clone())),
        ("child_id", JsonVal::Str(d.child_id.clone())),
        ("status", JsonVal::Str(d.status.clone())),
        ("enrolled_at", JsonVal::Str(utc_text_from_ts(d.enrolled_at))),
        (
            "last_seen",
            match d.last_seen {
                Some(ls) => JsonVal::Str(utc_text_from_ts(ls)),
                None => JsonVal::Null,
            },
        ),
        ("current_policy_version", JsonVal::Int(d.current_policy_version)),
    ])
}

fn serialize_pool_json(base: Option<i64>, reward: i64, consumed: i64, reserved: i64) -> JsonVal {
    j_obj([
        ("base", j_opt_i64(base)),
        ("reward", JsonVal::Int(reward)),
        ("consumed", JsonVal::Int(consumed)),
        ("reserved", JsonVal::Int(reserved)),
        (
            "available",
            j_opt_i64(base.map(|b| (b + reward - consumed - reserved).max(0))),
        ),
    ])
}

fn day_quota_summary_json(
    day_iso: &str,
    base: Option<i64>,
    reward: i64,
    used: i64,
    reserved: i64,
    study_used: i64,
    blocked_apps: i64,
    blocked_domains: i64,
) -> JsonVal {
    j_obj([
        ("day", JsonVal::Str(day_iso.to_string())),
        ("used_sec", JsonVal::Int(used + study_used)),
        ("common_used_sec", JsonVal::Int(used)),
        ("study_used_sec", JsonVal::Int(study_used)),
        ("quota_sec", j_opt_i64(base)),
        ("reward_sec", JsonVal::Int(reward)),
        ("reserved_sec", JsonVal::Int(reserved)),
        (
            "remaining_sec",
            j_opt_i64(base.map(|b| (b + reward - used).max(0))),
        ),
        (
            "available_sec",
            j_opt_i64(base.map(|b| (b + reward - used - reserved).max(0))),
        ),
        ("blocked_apps", JsonVal::Int(blocked_apps)),
        ("blocked_domains", JsonVal::Int(blocked_domains)),
    ])
}

// ---------------------------------------------------------------------------
// Core SQLite Primitives (0 GIL)
// ---------------------------------------------------------------------------

pub fn rate_check_conn(
    conn: &mut SqlConn,
    master_key: &[u8],
    purpose: &str,
    subject: &str,
    limit: i64,
    seconds: i64,
    timestamp: i64,
) -> Result<(), DbApiErr> {
    let subj_msg = format!("{purpose}:{subject}");
    let key = keyed_hash_native(master_key, "rate", &subj_msg);
    conn.immediate_tx(|tx| {
        tx.execute(
            "DELETE FROM rate_buckets WHERE expires_at <= ?1",
            &[SqlParam::Int(timestamp)],
        )?;
        let row = tx.query_one(
            "SELECT hits, expires_at FROM rate_buckets WHERE subject = ?1",
            &[SqlParam::Str(&key)],
        )?;
        match row {
            None => {
                tx.execute(
                    "INSERT INTO rate_buckets (subject, window_start, expires_at, hits) VALUES (?1, ?2, ?3, 1)",
                    &[
                        SqlParam::Str(&key),
                        SqlParam::Int(timestamp),
                        SqlParam::Int(timestamp + seconds),
                    ],
                )?;
                Ok(())
            }
            Some(r) => {
                let hits = r.i64_at(0);
                let exp = r.i64_at(1);
                if hits >= limit {
                    return Err(DbApiErr::Api {
                        status: 429,
                        code: "rate_limited",
                        message: "Quá nhiều yêu cầu.".to_string(),
                        retry: Some(exp - timestamp),
                    });
                }
                tx.execute(
                    "UPDATE rate_buckets SET hits = ?1 WHERE subject = ?2",
                    &[SqlParam::Int(hits + 1), SqlParam::Str(&key)],
                )?;
                Ok(())
            }
        }
    })
}

pub fn native_rate_check(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    purpose: &str,
    subject: &str,
    limit: i64,
    seconds: i64,
) -> PyResult<()> {
    let (pool, master_key, timestamp) = ReqCtx::extract_rate(py, request)?;
    let purpose_s = purpose.to_string();
    let subject_s = subject.to_string();
    py.detach(move || {
        let mut conn = pool.checkout()?;
        rate_check_conn(&mut conn, &master_key, &purpose_s, &subject_s, limit, seconds, timestamp)
    })
    .map_err(|e| e.into_pyerr(py))
}

fn require_csrf_native(ctx: &ReqCtx, session: Option<&NativeBrowser>) -> Result<(), DbApiErr> {
    if ctx.req_origin.as_deref() != Some(ctx.cfg_origin.as_str()) {
        return Err(DbApiErr::api(403, "origin", "Origin không hợp lệ."));
    }
    if !is_csrf_token_ascii(&ctx.csrf_cookie) || !ctx.presented_csrf.is_ascii() {
        return Err(DbApiErr::api(403, "csrf", "Mã CSRF không hợp lệ."));
    }
    if ct_eq_bytes(ctx.csrf_cookie.as_bytes(), ctx.presented_csrf.as_bytes()) {
        if let Some(sess) = session {
            let cookie_hash = sha256_hex(ctx.csrf_cookie.as_bytes());
            if ct_eq_bytes(sess.csrf_hash.as_bytes(), cookie_hash.as_bytes()) {
                return Ok(());
            }
        } else {
            let pieces: Vec<&str> = ctx.csrf_cookie.split('.').collect();
            if pieces.len() == 3 {
                let (nonce, expires, mac) = (pieces[0], pieces[1], pieces[2]);
                if is_token_43(nonce)
                    && !expires.is_empty()
                    && expires.bytes().all(|b| b.is_ascii_digit())
                {
                    if let Ok(exp_i64) = expires.parse::<i64>() {
                        if exp_i64 > ctx.now {
                            let signed_part = format!("{nonce}.{expires}");
                            let expected =
                                keyed_hash_native(&ctx.master_key, "csrf-bootstrap", &signed_part);
                            if ct_eq_bytes(mac.as_bytes(), expected.as_bytes()) {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
    }
    Err(DbApiErr::api(403, "csrf", "Mã CSRF không hợp lệ."))
}

fn auth_browser_conn(
    conn: &mut SqlConn,
    ctx: &ReqCtx,
    roles: Option<&[&str]>,
    write: bool,
    required: bool,
) -> Result<Option<NativeBrowser>, DbApiErr> {
    if ctx.session_cookie.is_empty() {
        if required {
            return Err(DbApiErr::unauthorized());
        }
        return Ok(None);
    }
    let token_digest = sha256_hex(ctx.session_cookie.as_bytes());
    let row = conn.query_one(
        "SELECT u.id, u.role, s.role, s.child_scope_id, s.csrf_hash, s.expires_at \
         FROM users u JOIN auth_sessions s ON s.user_id = u.id \
         WHERE s.token_hash = ?1 AND s.revoked_at IS NULL AND s.expires_at > ?2",
        &[SqlParam::Str(&token_digest), SqlParam::Int(ctx.now)],
    )?;
    let Some(r) = row else {
        if required {
            return Err(DbApiErr::unauthorized());
        }
        return Ok(None);
    };
    let user_id = r.str_at(0).to_string();
    let u_role = r.str_at(1);
    let s_role = r.str_at(2).to_string();
    let child_scope_id = r.opt_str(3).map(|s| s.to_string());
    let csrf_hash = r.str_at(4).to_string();
    let expires_at = r.i64_at(5);

    if s_role != u_role && !(u_role == "parent" && s_role == "child-view" && child_scope_id.is_some())
    {
        return Err(DbApiErr::unauthorized());
    }
    if let Some(allowed) = roles {
        if !allowed.iter().any(|&a| a == s_role.as_str()) {
            return Err(DbApiErr::forbidden());
        }
    }
    let browser = NativeBrowser {
        user_id,
        session_role: s_role,
        child_scope_id,
        csrf_hash,
        expires_at,
    };
    if write {
        require_csrf_native(ctx, Some(&browser))?;
    }
    Ok(Some(browser))
}

fn auth_device_conn(conn: &mut SqlConn, ctx: &ReqCtx) -> Result<NativeDevice, DbApiErr> {
    let Some(tok) = ctx.bearer_token() else {
        return Err(DbApiErr::unauthorized());
    };
    let digest = sha256_hex(tok.as_bytes());
    let row = conn.query_one(
        "SELECT d.id, d.child_id, d.status, d.enrolled_at, d.last_seen, \
                d.current_policy_version, d.credential_epoch \
         FROM devices d \
         JOIN device_credentials dc ON dc.device_id = d.id \
         JOIN children c ON d.child_id = c.id \
         WHERE dc.access_hash = ?1 \
           AND dc.access_expires > ?2 \
           AND dc.revoked_at IS NULL \
           AND dc.rotated_at IS NULL \
           AND d.status = 'active' \
           AND c.lifecycle = 'active'",
        &[SqlParam::Str(&digest), SqlParam::Int(ctx.now)],
    )?;
    let Some(r) = row else {
        return Err(DbApiErr::unauthorized());
    };
    Ok(NativeDevice {
        id: r.str_at(0).to_string(),
        child_id: r.str_at(1).to_string(),
        status: r.str_at(2).to_string(),
        enrolled_at: r.i64_at(3),
        last_seen: r.opt_i64(4),
        current_policy_version: r.i64_at(5),
        credential_epoch: r.i64_at(6),
    })
}

fn owned_child_conn(
    conn: &mut SqlConn,
    actor: &NativeBrowser,
    child_id: &str,
) -> Result<NativeChild, DbApiErr> {
    let row = if actor.session_role == "parent" {
        conn.query_one(
            "SELECT id, nickname, age_band, timezone, lifecycle FROM children \
             WHERE lifecycle = 'active' AND parent_id = ?1 AND id = ?2",
            &[SqlParam::Str(&actor.user_id), SqlParam::Str(child_id)],
        )?
    } else if actor.session_role == "child-view" {
        let Some(scope) = actor.child_scope_id.as_deref() else {
            return Err(DbApiErr::missing());
        };
        if scope != child_id {
            return Err(DbApiErr::missing());
        }
        conn.query_one(
            "SELECT id, nickname, age_band, timezone, lifecycle FROM children \
             WHERE lifecycle = 'active' AND id = ?1",
            &[SqlParam::Str(child_id)],
        )?
    } else {
        return Err(DbApiErr::forbidden());
    };
    let Some(r) = row else {
        return Err(DbApiErr::missing());
    };
    Ok(NativeChild {
        id: r.str_at(0).to_string(),
        nickname: r.str_at(1).to_string(),
        age_band: r.str_at(2).to_string(),
        timezone: r.str_at(3).to_string(),
        lifecycle: r.str_at(4).to_string(),
    })
}

fn owned_device_conn(
    conn: &mut SqlConn,
    actor: &NativeBrowser,
    device_id: &str,
) -> Result<NativeDevice, DbApiErr> {
    let row = if actor.session_role == "parent" {
        conn.query_one(
            "SELECT d.id, d.child_id, d.status, d.enrolled_at, d.last_seen, \
                    d.current_policy_version, d.credential_epoch \
             FROM devices d JOIN children c ON d.child_id = c.id \
             WHERE c.lifecycle = 'active' AND c.parent_id = ?1 AND d.id = ?2",
            &[SqlParam::Str(&actor.user_id), SqlParam::Str(device_id)],
        )?
    } else if actor.session_role == "child-view" {
        let Some(scope) = actor.child_scope_id.as_deref() else {
            return Err(DbApiErr::missing());
        };
        conn.query_one(
            "SELECT d.id, d.child_id, d.status, d.enrolled_at, d.last_seen, \
                    d.current_policy_version, d.credential_epoch \
             FROM devices d JOIN children c ON d.child_id = c.id \
             WHERE c.lifecycle = 'active' AND c.id = ?1 AND d.id = ?2",
            &[SqlParam::Str(scope), SqlParam::Str(device_id)],
        )?
    } else {
        return Err(DbApiErr::forbidden());
    };
    let Some(r) = row else {
        return Err(DbApiErr::missing());
    };
    Ok(NativeDevice {
        id: r.str_at(0).to_string(),
        child_id: r.str_at(1).to_string(),
        status: r.str_at(2).to_string(),
        enrolled_at: r.i64_at(3),
        last_seen: r.opt_i64(4),
        current_policy_version: r.i64_at(5),
        credential_epoch: r.i64_at(6),
    })
}

fn child_context_conn(
    conn: &mut SqlConn,
    ctx: &ReqCtx,
    child_id: &str,
) -> Result<NativeChild, DbApiErr> {
    if ctx.has_auth_header() {
        let dev = auth_device_conn(conn, ctx)?;
        if dev.child_id != child_id {
            return Err(DbApiErr::missing());
        }
        let row = conn.query_one(
            "SELECT id, nickname, age_band, timezone, lifecycle FROM children WHERE id = ?1",
            &[SqlParam::Str(&dev.child_id)],
        )?;
        let Some(r) = row else {
            return Err(DbApiErr::missing());
        };
        return Ok(NativeChild {
            id: r.str_at(0).to_string(),
            nickname: r.str_at(1).to_string(),
            age_band: r.str_at(2).to_string(),
            timezone: r.str_at(3).to_string(),
            lifecycle: r.str_at(4).to_string(),
        });
    }
    let actor = auth_browser_conn(conn, ctx, Some(&["parent", "child-view"]), false, true)?
        .ok_or_else(DbApiErr::unauthorized)?;
    owned_child_conn(conn, &actor, child_id)
}

fn audit_conn(
    conn: &mut SqlConn,
    ctx: &ReqCtx,
    actor: &str,
    action: &str,
    target: &str,
    child_id: Option<&str>,
    old_val: Option<&JsonVal>,
    new_val: Option<&JsonVal>,
) -> Result<(), DbApiErr> {
    let entry = new_uuid_sync()?;
    let aad = format!("audit/{entry}/ip");
    let cipher = encrypt_aead_sync(&ctx.master_key, aad.as_bytes(), ctx.peer_ip.as_bytes())?;
    let old_s = old_val.map(|v| v.to_json_string());
    let new_s = new_val.map(|v| v.to_json_string());
    conn.execute(
        "INSERT INTO audit_logs \
         (id, actor, action, child_id, target, timestamp, source_ip_cipher, old_redacted, new_redacted) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        &[
            SqlParam::Str(&entry),
            SqlParam::Str(actor),
            SqlParam::Str(action),
            SqlParam::from(child_id),
            SqlParam::Str(target),
            SqlParam::Int(ctx.now),
            SqlParam::Blob(&cipher),
            SqlParam::from(old_s.as_deref()),
            SqlParam::from(new_s.as_deref()),
        ],
    )?;
    Ok(())
}

fn current_revision_conn(conn: &mut SqlConn, child_id: &str) -> Result<Option<NativeRevision>, DbApiErr> {
    let row = conn.query_one(
        "SELECT pv.id, pv.version, pv.payload, pv.digest, pv.created_at, pv.effective_at \
         FROM policy_versions pv \
         JOIN policies p ON p.child_id = pv.child_id AND p.current_version = pv.version \
         WHERE p.child_id = ?1",
        &[SqlParam::Str(child_id)],
    )?;
    let Some(r) = row else {
        return Ok(None);
    };
    let payload_str = r.str_at(2);
    let payload = parse_json_val_relaxed(payload_str.as_bytes())
        .map_err(|e| DbApiErr::Value(format!("Invalid policy JSON: {e}")))?;
    Ok(Some(NativeRevision {
        version: r.i64_at(1),
        payload,
        digest: r.str_at(3).to_string(),
    }))
}

fn applied_policy_conn(
    conn: &mut SqlConn,
    child_id: &str,
    start: i64,
) -> Result<Option<NativeRevision>, DbApiErr> {
    let row = conn.query_one(
        "SELECT id, version, payload, digest, created_at, effective_at \
         FROM policy_versions \
         WHERE child_id = ?1 AND effective_at < ?2 \
         ORDER BY version DESC LIMIT 1",
        &[SqlParam::Str(child_id), SqlParam::Int(start)],
    )?;
    let Some(r) = row else {
        return Ok(None);
    };
    let payload = parse_json_val_relaxed(r.str_at(2).as_bytes())
        .map_err(|e| DbApiErr::Value(format!("Invalid policy JSON: {e}")))?;
    Ok(Some(NativeRevision {
        version: r.i64_at(1),
        payload,
        digest: r.str_at(3).to_string(),
    }))
}

fn current_device_key_conn(
    conn: &mut SqlConn,
    master_key: &[u8],
    device_id: &str,
    timestamp: i64,
) -> Result<Option<(String, Vec<u8>)>, DbApiErr> {
    let row = conn.query_one(
        "SELECT key_id, encrypted_hmac_key FROM device_policy_keys \
         WHERE device_id = ?1 AND activate_at <= ?2 AND retire_at IS NULL",
        &[SqlParam::Str(device_id), SqlParam::Int(timestamp)],
    )?;
    let Some(r) = row else {
        return Ok(None);
    };
    let key_id = r.str_at(0).to_string();
    let enc = r.blob_at(1);
    let aad = format!("policy/{device_id}/{key_id}");
    let plain = decrypt_aead_sync(master_key, aad.as_bytes(), enc)?;
    Ok(Some((key_id, plain)))
}

fn pause_until_conn(conn: &mut SqlConn, child_id: &str, stamp: i64) -> Result<i64, DbApiErr> {
    Ok(conn
        .query_scalar_i64(
            "SELECT MAX(ends_at) FROM parental_pauses \
             WHERE child_id = ?1 AND cancelled_at IS NULL AND starts_at <= ?2 AND ends_at > ?2",
            &[SqlParam::Str(child_id), SqlParam::Int(stamp)],
        )?
        .unwrap_or(0))
}

fn open_reservations_conn(
    conn: &mut SqlConn,
    child_id: &str,
    day_iso: &str,
    stamp: i64,
) -> Result<JsonVal, DbApiErr> {
    let rows = conn.query_all(
        "SELECT id, device_id, mode, expires_at FROM quota_leases \
         WHERE child_id = ?1 AND day = ?2 AND state = 'open'",
        &[SqlParam::Str(child_id), SqlParam::Str(day_iso)],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(j_obj([
            ("id", JsonVal::Str(r.str_at(0).to_string())),
            ("device_id", JsonVal::Str(r.str_at(1).to_string())),
            ("mode", JsonVal::Str(r.str_at(2).to_string())),
            ("expired_unsettled", JsonVal::Bool(r.i64_at(3) <= stamp)),
        ]));
    }
    Ok(JsonVal::Array(out))
}

fn device_presences_conn(
    conn: &mut SqlConn,
    child_id: &str,
    stamp: i64,
) -> Result<JsonVal, DbApiErr> {
    let rows = conn.query_all(
        "SELECT d.id, d.status, d.current_policy_version, \
                ap.last_heartbeat, ap.agent_state, ap.queued_events \
         FROM devices d \
         LEFT OUTER JOIN agent_presence ap ON ap.device_id = d.id \
         WHERE d.child_id = ?1 \
         ORDER BY d.enrolled_at, d.id",
        &[SqlParam::Str(child_id)],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let status = r.str_at(1).to_string();
        let last_hb = r.opt_i64(3);
        let online = status == "active" && last_hb.is_some_and(|hb| hb > stamp - 125);
        out.push(j_obj([
            ("id", JsonVal::Str(r.str_at(0).to_string())),
            ("status", JsonVal::Str(status)),
            ("online", JsonVal::Bool(online)),
            ("last_heartbeat", j_opt_i64(last_hb)),
            ("agent_state", j_opt_str(r.opt_str(4).map(|s| s.to_string()))),
            ("queued_events", JsonVal::Int(r.opt_i64(5).unwrap_or(0))),
            ("applied_version", JsonVal::Int(r.i64_at(2))),
        ]));
    }
    Ok(JsonVal::Array(out))
}

fn notify_child_conn(conn: &mut SqlConn, child_id: &str, stamp: i64) -> Result<(), DbApiErr> {
    let rows = conn.query_all(
        "SELECT id FROM devices WHERE child_id = ?1 AND status = 'active'",
        &[SqlParam::Str(child_id)],
    )?;
    for r in rows {
        let did = r.str_at(0);
        let oid = new_uuid_sync()?;
        conn.execute(
            "INSERT INTO outbox (id, topic, target, payload, created_at) VALUES (?1, 'agent.command', ?2, '{}', ?3)",
            &[SqlParam::Str(&oid), SqlParam::Str(did), SqlParam::Int(stamp)],
        )?;
    }
    Ok(())
}

fn bonus_seconds_conn(
    conn: &mut SqlConn,
    child_id: &str,
    tz: &str,
    timestamp: i64,
) -> Result<i64, DbApiErr> {
    let (y, m, d, _, _, _, _) = local_parts_any(timestamp, tz)?;
    let day_iso = format_ymd(y, m, d);
    if let Some(rew) = conn.query_scalar_i64(
        "SELECT reward_sec FROM quota_accounts WHERE child_id = ?1 AND day = ?2 AND pool = 'common'",
        &[SqlParam::Str(child_id), SqlParam::Str(&day_iso)],
    )? {
        return Ok(rew);
    }
    let (start, end) = day_bounds_any(y, m, d, tz)?;
    let cnt = conn
        .query_scalar_i64(
            "SELECT COUNT(*) FROM agent_commands \
             WHERE child_id = ?1 AND kind = 'add_15_minutes' AND status = 'applied' \
               AND created_at >= ?2 AND created_at < ?3",
            &[SqlParam::Str(child_id), SqlParam::Int(start), SqlParam::Int(end)],
        )?
        .unwrap_or(0);
    Ok(900 * cnt)
}

// ---------------------------------------------------------------------------
// Pure-Rust Policy / Category / Schedule / Budget Engine (0 GIL, 0 FFI)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum StudySetting {
    SharedSchedule,
    Window(usize, usize),
}

fn study_setting_json(policy: &JsonVal) -> Option<StudySetting> {
    let study = policy.get("access")?.get("study")?;
    if study.is_null() {
        return None;
    }
    if let Some(s) = study.as_str() {
        if s == "shared_schedule" {
            return Some(StudySetting::SharedSchedule);
        }
        return None;
    }
    let start = study.get("start_slot")?.as_i64()? as usize;
    let end = study.get("end_slot")?.as_i64()? as usize;
    Some(StudySetting::Window(start, end))
}

fn policy_tz(policy: &JsonVal) -> &str {
    policy
        .get("timezone")
        .and_then(|v| v.as_str())
        .unwrap_or("Asia/Ho_Chi_Minh")
}

fn lease_pools_json(policy: &JsonVal, group: Option<&str>) -> Vec<String> {
    if group == Some("education") && study_setting_json(policy).is_some() {
        return vec![STUDY_POOL.to_string()];
    }
    match group {
        Some(g) if !g.is_empty() => vec!["common".to_string(), format!("group:{g}")],
        _ => vec!["common".to_string()],
    }
}

fn quota_limit_json(
    policy: &JsonVal,
    y: i64,
    m: u32,
    d: u32,
    pool: &str,
) -> Result<Option<i64>, DbApiErr> {
    if pool == "common" {
        let wd = weekday_from_days(days_from_civil(y, m, d));
        let q_key = if wd >= 5 { "weekend_sec" } else { "weekday_sec" };
        let amount = policy.get("quota").and_then(|q| q.get(q_key)).and_then(|v| v.as_i64());
        let warnings = policy.get("warnings");
        let gm = warnings
            .and_then(|w| w.get("grace_mode"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let gd = warnings
            .and_then(|w| w.get("grace_duration_sec"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        return Ok(match amount {
            Some(a) if gm == "after_quota" => Some(a + gd),
            other => other,
        });
    }
    let target_pool = if pool == STUDY_POOL {
        "group:education"
    } else {
        pool
    };
    if let Some(gbs) = policy.get("group_budgets").and_then(|v| v.as_array()) {
        for r in gbs {
            if let Some(gid) = r.get("group_id").and_then(|v| v.as_str()) {
                if format!("group:{gid}") == target_pool {
                    return Ok(r.get("daily_limit_sec").and_then(|v| v.as_i64()));
                }
            }
        }
    }
    Err(DbApiErr::api(
        422,
        "group",
        "Nhóm ứng dụng chưa có trong chính sách.",
    ))
}

#[inline]
fn category_name_vi(category: &str) -> &'static str {
    for &(k, v) in CATEGORY_ORDER {
        if k == category {
            return v;
        }
    }
    "chưa phân loại"
}

#[inline]
fn category_budget_group(category: &str) -> Option<&'static str> {
    match category {
        "games" => Some("games"),
        "education" => Some("education"),
        _ => None,
    }
}

fn schedule_slot_open(policy: &JsonVal, weekday: usize, slot: usize) -> bool {
    policy
        .get("schedule")
        .and_then(|s| s.get("days"))
        .and_then(|d| d.as_array())
        .and_then(|days| days.get(weekday))
        .and_then(|day| day.as_array())
        .and_then(|slots| slots.get(slot))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn study_slot_open_json(policy: &JsonVal, weekday: usize, slot: usize) -> bool {
    let Some(setting) = study_setting_json(policy) else {
        return false;
    };
    if !schedule_slot_open(policy, weekday, slot) {
        return false;
    }
    match setting {
        StudySetting::SharedSchedule => true,
        StudySetting::Window(s, e) => slot >= s && slot < e,
    }
}

fn category_action_json(policy: &JsonVal, category: &str) -> String {
    if let Some(acc) = policy.get("access").filter(|v| !v.is_null()) {
        if acc.get("category_filter_enabled").and_then(|v| v.as_bool()) == Some(false) {
            return "allow".to_string();
        }
    }
    if category == "uncategorized" {
        let action = policy
            .get("default_unknown_domain_action")
            .and_then(|v| v.as_str())
            .unwrap_or("allow");
        return if action == "block_with_review" {
            "block".to_string()
        } else {
            action.to_string()
        };
    }
    let def = match category {
        "education" => "allow",
        "entertainment" | "games" => "timed",
        _ => "block",
    };
    if let Some(act) = policy
        .get("access")
        .and_then(|a| a.get("category_actions"))
        .and_then(|ca| ca.get(category))
        .and_then(|v| v.as_str())
    {
        return act.to_string();
    }
    def.to_string()
}

fn category_slot_open_json(policy: &JsonVal, category: &str, weekday: usize, slot: usize) -> bool {
    if let Some(acc) = policy.get("access").filter(|v| !v.is_null()) {
        let preset = acc.get("preset").and_then(|v| v.as_str());
        if category == "games" && preset == Some("balanced") && weekday < 5 {
            return false;
        }
        if let Some(win) = acc
            .get("category_windows")
            .and_then(|cw| cw.get(category))
            .filter(|v| !v.is_null())
        {
            let s = win.get("start_slot").and_then(|v| v.as_i64()).unwrap_or(0) as usize;
            let e = win.get("end_slot").and_then(|v| v.as_i64()).unwrap_or(0) as usize;
            if !(slot >= s && slot < e) {
                return false;
            }
        }
    }
    schedule_slot_open(policy, weekday, slot)
}

fn decide_category_json(
    policy: &JsonVal,
    category: &str,
    weekday: usize,
    slot: usize,
    budget_avail: bool,
) -> (&'static str, String) {
    if let Some(acc) = policy.get("access").filter(|v| !v.is_null()) {
        if acc.get("category_filter_enabled").and_then(|v| v.as_bool()) == Some(false) {
            return ("allow", "Phụ huynh đã tắt bộ lọc theo danh mục.".to_string());
        }
    }
    let action = category_action_json(policy, category);
    if action == "allow" {
        return ("allow", format!("Cho phép nhóm {}.", category_name_vi(category)));
    }
    if action == "timed" {
        if let Some(acc) = policy.get("access").filter(|v| !v.is_null()) {
            if category == "games"
                && acc.get("preset").and_then(|v| v.as_str()) == Some("balanced")
                && weekday < 5
            {
                return ("block", "Trò chơi chỉ được mở vào cuối tuần.".to_string());
            }
        }
        if category_slot_open_json(policy, category, weekday, slot) && budget_avail {
            return ("allow", "Đang trong thời gian được phép.".to_string());
        }
        return (
            "block",
            "Đã ngoài lịch hoặc không còn thời gian sử dụng.".to_string(),
        );
    }
    ("block", format!("Trang thuộc nhóm {}.", category_name_vi(category)))
}

fn next_slot_change_json(
    policy: &JsonVal,
    category: &str,
    stamp: i64,
    reset_at: i64,
    tz_name: &str,
    is_open: bool,
    study: bool,
) -> Result<Option<i64>, DbApiErr> {
    let (_, _, _, _, mm, ss, _) = local_parts_any(stamp, tz_name)?;
    let timed = category_action_json(policy, category) == "timed";
    let slot_seconds = 1800i64;
    let mut point = stamp + slot_seconds - ((mm as i64 % 30) * 60 + ss as i64);
    while point < reset_at {
        let (_, _, _, hh, m2, _, wd) = local_parts_any(point, tz_name)?;
        let slot = (hh * 2 + m2 / 30) as usize;
        let open_web = if !timed {
            true
        } else {
            category_slot_open_json(policy, category, wd as usize, slot)
        };
        let study_ok = if !study {
            true
        } else {
            study_slot_open_json(policy, wd as usize, slot)
        };
        if (open_web && study_ok) != is_open {
            return Ok(Some(point));
        }
        point += slot_seconds;
    }
    Ok(if is_open { Some(reset_at) } else { None })
}

/// Pure-Rust computation of `allowed_categories_today` (zero Python calls, zero GIL).
pub fn compute_allowed_categories_json(
    policy: &JsonVal,
    accounts: &HashMap<String, (i64, i64)>, // pool -> (reward_sec, consumed_sec)
    today_rem: Option<i64>,
    stamp: i64,
    reset_at: i64,
    paused: bool,
) -> Result<JsonVal, DbApiErr> {
    let mut groups: HashMap<String, Option<i64>> = HashMap::new();
    if let Some(gbs) = policy.get("group_budgets").and_then(|v| v.as_array()) {
        for r in gbs {
            if let Some(gid) = r.get("group_id").and_then(|v| v.as_str()) {
                let lim = r.get("daily_limit_sec").and_then(|v| v.as_i64());
                groups.insert(format!("group:{gid}"), lim);
            }
        }
    }
    let separate_study = study_setting_json(policy).is_some();

    let group_remaining = |group: &str, is_study: bool| -> Option<i64> {
        let pk = format!("group:{group}");
        let base = groups.get(&pk).copied().flatten()?;
        let lookup = if is_study { STUDY_POOL } else { pk.as_str() };
        if let Some(&(rew, cons)) = accounts.get(lookup) {
            Some((base + rew - cons).max(0))
        } else {
            Some(base)
        }
    };

    let remaining_budget = |group_opt: Option<&str>| -> (Option<i64>, Option<&'static str>) {
        if group_opt == Some("education") && separate_study {
            return (group_remaining("education", true), Some("study"));
        }
        let mut best: Option<(i64, &'static str)> = None;
        if let Some(tr) = today_rem {
            best = Some((tr, "common"));
        }
        if let Some(g) = group_opt {
            if let Some(gr) = group_remaining(g, false) {
                if best.is_none_or(|b| gr < b.0) {
                    best = Some((gr, "group"));
                }
            }
        }
        match best {
            Some((v, basis)) => (Some(v), Some(basis)),
            None => (None, None),
        }
    };

    let tz_name = policy_tz(policy);
    let (_, _, _, hh, mm, _, weekday) = local_parts_any(stamp, tz_name)?;
    let slot = (hh * 2 + mm / 30) as usize;
    let wd = weekday as usize;

    let mut rows = Vec::with_capacity(CATEGORY_ORDER.len());
    for &(category, _) in CATEGORY_ORDER {
        let study = separate_study && category == "education";
        let action = category_action_json(policy, category);
        let bg_opt = category_budget_group(category);
        let (budget, budget_basis) = remaining_budget(bg_opt);
        let (d_action, mut reason) =
            decide_category_json(policy, category, wd, slot, budget != Some(0));
        let study_open = if !study {
            true
        } else {
            budget != Some(0) && study_slot_open_json(policy, wd, slot)
        };
        let allowed = paused || (d_action == "allow" && study_open);

        let mut state: &'static str = if allowed { "allowed" } else { "blocked" };
        let mut remaining_sec: Option<i64> = if allowed { None } else { Some(0) };
        let mut remaining_basis: Option<&'static str> = None;
        let mut reset_at_out: Option<i64> = None;
        let mut opens_at: Option<i64> = None;
        let mut closes_at: Option<i64> = None;
        if paused {
            reason = "Đang tạm dừng giới hạn.".to_string();
            state = "paused";
        } else if action == "timed" || (study && action == "allow") {
            reset_at_out = Some(reset_at);
            if allowed {
                let ca = next_slot_change_json(policy, category, stamp, reset_at, tz_name, true, study)?
                    .unwrap_or(reset_at);
                closes_at = Some(ca);
                let sched_rem = ca - stamp;
                if budget.is_none() || sched_rem <= budget.unwrap() {
                    remaining_sec = Some(sched_rem);
                    remaining_basis = Some("schedule");
                } else {
                    remaining_sec = budget;
                    remaining_basis = budget_basis;
                }
            } else if budget == Some(0) {
                state = "exhausted";
            } else {
                state = "outside_schedule";
                opens_at = next_slot_change_json(policy, category, stamp, reset_at, tz_name, false, study)?;
                if study {
                    reason = "Ngoài khung giờ học tập hoặc khung giờ website.".to_string();
                }
            }
        }

        rows.push(j_obj([
            ("category", JsonVal::Str(category.to_string())),
            ("allowed", JsonVal::Bool(allowed)),
            ("state", JsonVal::Str(state.to_string())),
            ("remaining_sec", j_opt_i64(remaining_sec)),
            (
                "remaining_basis",
                j_opt_str(remaining_basis.map(|s| s.to_string())),
            ),
            ("reset_at", j_opt_i64(reset_at_out)),
            ("opens_at", j_opt_i64(opens_at)),
            ("closes_at", j_opt_i64(closes_at)),
            ("uses_study", JsonVal::Bool(study)),
            ("reason", JsonVal::Str(reason)),
        ]));
    }
    Ok(JsonVal::Array(rows))
}

fn allowed_categories_conn(
    conn: &mut SqlConn,
    child_id: &str,
    policy: &JsonVal,
    today_day: &str,
    today_rem: Option<i64>,
    stamp: i64,
    reset_at: i64,
    paused: bool,
) -> Result<JsonVal, DbApiErr> {
    let rows = conn.query_all(
        "SELECT pool, reward_sec, consumed_sec FROM quota_accounts \
         WHERE child_id = ?1 AND day = ?2",
        &[SqlParam::Str(child_id), SqlParam::Str(today_day)],
    )?;
    let mut accounts: HashMap<String, (i64, i64)> = HashMap::with_capacity(rows.len());
    for r in rows {
        accounts.insert(r.str_at(0).to_string(), (r.i64_at(1), r.i64_at(2)));
    }
    compute_allowed_categories_json(policy, &accounts, today_rem, stamp, reset_at, paused)
}

// ---------------------------------------------------------------------------
// Quota Ledger & Account Primitives (0 GIL)
// ---------------------------------------------------------------------------

fn quota_entry_conn(
    conn: &mut SqlConn,
    child_id: &str,
    day: &str,
    pool: &str,
    operation: &str,
    kind: &str,
    stamp: i64,
    entitled: Option<i64>,
    reserved: i64,
    consumed: i64,
) -> Result<(), DbApiErr> {
    let id = new_uuid_sync()?;
    conn.execute(
        "INSERT INTO quota_ledger \
         (id, child_id, day, pool, operation, kind, entitled, reserved, consumed, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        &[
            SqlParam::Str(&id),
            SqlParam::Str(child_id),
            SqlParam::Str(day),
            SqlParam::Str(pool),
            SqlParam::Str(operation),
            SqlParam::Str(kind),
            SqlParam::from(entitled),
            SqlParam::Int(reserved),
            SqlParam::Int(consumed),
            SqlParam::Int(stamp),
        ],
    )?;
    Ok(())
}

fn quota_account_conn(
    conn: &mut SqlConn,
    child_id: &str,
    y: i64,
    m: u32,
    d: u32,
    day_iso: &str,
    pool: &str,
    rev: &NativeRevision,
    stamp: i64,
) -> Result<NativeQuotaAccount, DbApiErr> {
    let amount = quota_limit_json(&rev.payload, y, m, d, pool)?;
    let existing = conn.query_one(
        "SELECT base_sec, reward_sec, consumed_sec, reserved_sec, version \
         FROM quota_accounts WHERE child_id = ?1 AND day = ?2 AND pool = ?3",
        &[
            SqlParam::Str(child_id),
            SqlParam::Str(day_iso),
            SqlParam::Str(pool),
        ],
    )?;
    if let Some(r) = existing {
        let mut acc = NativeQuotaAccount {
            pool: pool.to_string(),
            base_sec: r.opt_i64(0),
            reward_sec: r.i64_at(1),
            consumed_sec: r.i64_at(2),
            reserved_sec: r.i64_at(3),
            version: r.i64_at(4),
        };
        if acc.version < rev.version {
            let tz = policy_tz(&rev.payload);
            let (ty, tm, td, _, _, _, _) = local_parts_any(stamp, tz)?;
            let today_iso = format_ymd(ty, tm, td);
            if day_iso >= today_iso.as_str() {
                let base_op = format!("base/{child_id}/{day_iso}/{}", rev.version);
                quota_entry_conn(
                    conn, child_id, day_iso, pool, &base_op, "base", stamp, amount, 0, 0,
                )?;
                conn.execute(
                    "UPDATE quota_accounts SET base_sec = ?1, version = ?2 \
                     WHERE child_id = ?3 AND day = ?4 AND pool = ?5",
                    &[
                        SqlParam::from(amount),
                        SqlParam::Int(rev.version),
                        SqlParam::Str(child_id),
                        SqlParam::Str(day_iso),
                        SqlParam::Str(pool),
                    ],
                )?;
                acc.base_sec = amount;
                acc.version = rev.version;
            }
        }
        return Ok(acc);
    }

    let mut reward_sec = 0i64;
    conn.execute(
        "INSERT INTO quota_accounts \
         (child_id, day, pool, base_sec, reward_sec, consumed_sec, reserved_sec, version) \
         VALUES (?1, ?2, ?3, ?4, 0, 0, 0, ?5)",
        &[
            SqlParam::Str(child_id),
            SqlParam::Str(day_iso),
            SqlParam::Str(pool),
            SqlParam::from(amount),
            SqlParam::Int(rev.version),
        ],
    )?;
    let base_op = format!("base/{child_id}/{day_iso}/{}", rev.version);
    quota_entry_conn(
        conn, child_id, day_iso, pool, &base_op, "base", stamp, amount, 0, 0,
    )?;

    if pool == "common" {
        let tz = policy_tz(&rev.payload);
        let (start, end) = day_bounds_any(y, m, d, tz)?;
        let cmds = conn.query_all(
            "SELECT id FROM agent_commands \
             WHERE child_id = ?1 AND kind = 'add_15_minutes' AND status = 'applied' \
               AND created_at >= ?2 AND created_at < ?3",
            &[SqlParam::Str(child_id), SqlParam::Int(start), SqlParam::Int(end)],
        )?;
        for c in cmds {
            let cid_s = c.str_at(0);
            reward_sec += 900;
            quota_entry_conn(
                conn,
                child_id,
                day_iso,
                pool,
                &format!("command/{cid_s}"),
                "reward",
                stamp,
                Some(900),
                0,
                0,
            )?;
        }
        if reward_sec > 0 {
            conn.execute(
                "UPDATE quota_accounts SET reward_sec = ?1 \
                 WHERE child_id = ?2 AND day = ?3 AND pool = ?4",
                &[
                    SqlParam::Int(reward_sec),
                    SqlParam::Str(child_id),
                    SqlParam::Str(day_iso),
                    SqlParam::Str(pool),
                ],
            )?;
        }
    }

    Ok(NativeQuotaAccount {
        pool: pool.to_string(),
        base_sec: amount,
        reward_sec,
        consumed_sec: 0,
        reserved_sec: 0,
        version: rev.version,
    })
}

fn quota_reward_conn(
    conn: &mut SqlConn,
    child_id: &str,
    seconds: i64,
    operation: &str,
    stamp: i64,
) -> Result<String, DbApiErr> {
    let rev = current_revision_conn(conn, child_id)?.ok_or_else(DbApiErr::missing)?;
    let tz = policy_tz(&rev.payload);
    let (y, m, d, _, _, _, _) = local_parts_any(stamp, tz)?;
    let day_iso = format_ymd(y, m, d);
    let acc = quota_account_conn(conn, child_id, y, m, d, &day_iso, "common", &rev, stamp)?;
    let exists = conn.query_one(
        "SELECT id FROM quota_ledger WHERE operation = ?1 AND pool = 'common'",
        &[SqlParam::Str(operation)],
    )?;
    if exists.is_none() {
        conn.execute(
            "UPDATE quota_accounts SET reward_sec = ?1 \
             WHERE child_id = ?2 AND day = ?3 AND pool = 'common'",
            &[
                SqlParam::Int(acc.reward_sec + seconds),
                SqlParam::Str(child_id),
                SqlParam::Str(&day_iso),
            ],
        )?;
        quota_entry_conn(
            conn,
            child_id,
            &day_iso,
            "common",
            operation,
            "reward",
            stamp,
            Some(seconds),
            0,
            0,
        )?;
    }
    Ok(day_iso)
}

// ---------------------------------------------------------------------------
// 1. Reports: Live Snapshot, Full Report, Weekly CSV (0 GIL)
// ---------------------------------------------------------------------------

fn live_report_conn(
    conn: &mut SqlConn,
    child: &NativeChild,
    stamp: i64,
    include_devices: bool,
) -> Result<JsonVal, DbApiErr> {
    let rev = current_revision_conn(conn, &child.id)?.ok_or_else(DbApiErr::missing)?;
    let (ty, tm, td, _, _, _, _) = local_parts_any(stamp, &child.timezone)?;
    let today_iso = format_ymd(ty, tm, td);
    let (start, end) = day_bounds_any(ty, tm, td, &child.timezone)?;

    let mut pools_order: Vec<String> = vec!["common".to_string()];
    let mut seen: HashSet<String> = HashSet::from(["common".to_string()]);
    if let Some(gbs) = rev.payload.get("group_budgets").and_then(|v| v.as_array()) {
        for row in gbs {
            if let Some(gid) = row.get("group_id").and_then(|v| v.as_str()) {
                let lp = lease_pools_json(&rev.payload, Some(gid));
                if let Some(last) = lp.last() {
                    if seen.insert(last.clone()) {
                        pools_order.push(last.clone());
                    }
                }
            }
        }
    }

    let acc_rows = conn.query_all(
        "SELECT pool, reward_sec, consumed_sec, reserved_sec FROM quota_accounts \
         WHERE child_id = ?1 AND day = ?2",
        &[SqlParam::Str(&child.id), SqlParam::Str(&today_iso)],
    )?;
    let mut accounts: HashMap<String, (i64, i64, i64)> = HashMap::with_capacity(acc_rows.len());
    let mut cat_accounts: HashMap<String, (i64, i64)> = HashMap::with_capacity(acc_rows.len());
    for r in acc_rows {
        let p = r.str_at(0).to_string();
        let rew = r.i64_at(1);
        let cons = r.i64_at(2);
        let res = r.i64_at(3);
        cat_accounts.insert(p.clone(), (rew, cons));
        accounts.insert(p, (rew, cons, res));
    }

    let mut pools_map = BTreeMap::new();
    let mut common_vals: (Option<i64>, i64, i64, i64) = (None, 0, 0, 0);
    for pool in &pools_order {
        let base = quota_limit_json(&rev.payload, ty, tm, td, pool)?;
        let (rew, cons, res) = accounts.get(pool).copied().unwrap_or((0, 0, 0));
        if pool == "common" {
            common_vals = (base, rew, cons, res);
        }
        pools_map.insert(pool.clone(), serialize_pool_json(base, rew, cons, res));
    }
    let study_used = accounts.get(STUDY_POOL).map(|x| x.1).unwrap_or(0);

    let block_rows = conn.query_all(
        "SELECT type, COUNT(*) FROM events \
         WHERE child_id = ?1 AND ts >= ?2 AND ts <= ?3 \
           AND type IN ('blocked_app', 'blocked_domain') \
         GROUP BY type",
        &[
            SqlParam::Str(&child.id),
            SqlParam::Int(start),
            SqlParam::Int(stamp),
        ],
    )?;
    let mut blocked_apps = 0i64;
    let mut blocked_domains = 0i64;
    for r in block_rows {
        match r.str_at(0) {
            "blocked_app" => blocked_apps = r.i64_at(1),
            "blocked_domain" => blocked_domains = r.i64_at(1),
            _ => {}
        }
    }

    let today_rem = common_vals
        .0
        .map(|b| (b + common_vals.1 - common_vals.2).max(0));
    let today_summary = day_quota_summary_json(
        &today_iso,
        common_vals.0,
        common_vals.1,
        common_vals.2,
        common_vals.3,
        study_used,
        blocked_apps,
        blocked_domains,
    );
    let pause = pause_until_conn(conn, &child.id, stamp)?;
    let allowed_cats = compute_allowed_categories_json(
        &rev.payload,
        &cat_accounts,
        today_rem,
        stamp,
        end,
        pause != 0,
    )?;

    let mut out = BTreeMap::new();
    out.insert("timezone".to_string(), JsonVal::Str(child.timezone.clone()));
    out.insert("day".to_string(), JsonVal::Str(today_iso.clone()));
    out.insert("today".to_string(), today_summary);
    out.insert("pause_until".to_string(), JsonVal::Int(pause));
    out.insert("policy_version".to_string(), JsonVal::Int(rev.version));
    out.insert("day_reset_at".to_string(), JsonVal::Int(end));
    out.insert(
        "separate_study".to_string(),
        JsonVal::Bool(study_setting_json(&rev.payload).is_some()),
    );
    out.insert("allowed_categories_today".to_string(), allowed_cats);
    if include_devices {
        out.insert("pools".to_string(), JsonVal::Object(pools_map));
        out.insert(
            "reservations".to_string(),
            open_reservations_conn(conn, &child.id, &today_iso, stamp)?,
        );
        out.insert(
            "devices".to_string(),
            device_presences_conn(conn, &child.id, stamp)?,
        );
        let pr = conn
            .query_scalar_i64(
                "SELECT COUNT(*) FROM agent_child_requests WHERE child_id = ?1 AND status = 'pending'",
                &[SqlParam::Str(&child.id)],
            )?
            .unwrap_or(0);
        out.insert("pending_requests".to_string(), JsonVal::Int(pr));
    }
    Ok(JsonVal::Object(out))
}

pub fn native_rep_live_snapshot_val(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    child_id: &str,
) -> PyResult<JsonVal> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.to_string();
    py.detach(move || {
        let mut conn = ctx.pool.checkout()?;
        conn.read_tx(|tx| {
            let actor = auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                .ok_or_else(DbApiErr::unauthorized)?;
            let inc_dev = actor.session_role == "parent";
            let child = owned_child_conn(tx, &actor, &cid)?;
            live_report_conn(tx, &child, ctx.now, inc_dev)
        })
    })
    .map_err(|e| e.into_pyerr(py))
}

pub fn native_rep_live_snapshot(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    child_id: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let cid = child_id.str()?.extract::<String>()?;
    let val = native_rep_live_snapshot_val(py, request, &cid)?;
    json_to_py_dict(py, val)
}

fn rank_json(counter: &HashMap<String, i64>, field: &'static str) -> JsonVal {
    let mut entries: Vec<(&String, i64)> = counter.iter().map(|(k, &v)| (k, v)).collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let mut out = Vec::with_capacity(entries.len().min(10));
    for (name, val) in entries.into_iter().take(10) {
        out.push(j_obj([
            ("name", JsonVal::Str(name.clone())),
            (field, JsonVal::Int(val)),
        ]));
    }
    JsonVal::Array(out)
}

fn domain_suffixes(domain: &str) -> Vec<&str> {
    let mut out = Vec::with_capacity(6);
    if !domain.contains('.') {
        return out;
    }
    out.push(domain);
    for (i, &b) in domain.as_bytes().iter().enumerate() {
        if b == b'.' {
            let rest = &domain[i + 1..];
            if rest.contains('.') {
                out.push(rest);
            }
        }
    }
    out
}

fn full_report_conn(
    conn: &mut SqlConn,
    child: &NativeChild,
    stamp: i64,
    week_ymd: Option<(i64, u32, u32)>,
    include_devices: bool,
) -> Result<JsonVal, DbApiErr> {
    let rev = current_revision_conn(conn, &child.id)?.ok_or_else(DbApiErr::missing)?;
    let (ty, tm, td, _, _, _, _) = local_parts_any(stamp, &child.timezone)?;
    let today_days = days_from_civil(ty, tm, td);
    let today_iso = format_ymd(ty, tm, td);

    let w_days = match week_ymd {
        Some((wy, wm, wd)) => days_from_civil(wy, wm, wd),
        None => today_days,
    };
    let monday_days = w_days - (weekday_from_days(w_days) as i64);
    if monday_days > today_days || monday_days + 7 <= today_days - 90 {
        return Err(DbApiErr::api(
            422,
            "report_week",
            "Tuần đã chọn nằm ngoài phạm vi báo cáo.",
        ));
    }

    let first_days = (monday_days - 21).min(today_days);
    let last_days = (monday_days + 6).max(today_days);
    let first_iso = {
        let (y, m, d) = civil_from_days(first_days);
        format_ymd(y, m, d)
    };
    let last_iso = {
        let (y, m, d) = civil_from_days(last_days);
        format_ymd(y, m, d)
    };

    let day_count = (last_days - first_days + 1) as usize;
    let mut days_info: Vec<(i64, String, (i64, i64))> = Vec::with_capacity(day_count);
    let mut bounds_map: HashMap<i64, (i64, i64, String)> = HashMap::with_capacity(day_count);
    for dv in first_days..=last_days {
        let (y, m, d) = civil_from_days(dv);
        let iso = format_ymd(y, m, d);
        let (bs, be) = day_bounds_any(y, m, d, &child.timezone)?;
        bounds_map.insert(dv, (bs, be, iso.clone()));
        days_info.push((dv, iso, (bs, be)));
    }

    let cutoff = stamp - ACTIVITY_AGE;
    let acc_rows = conn.query_all(
        "SELECT day, pool, base_sec, reward_sec, consumed_sec, reserved_sec \
         FROM quota_accounts \
         WHERE child_id = ?1 AND pool IN ('common', 'study') AND day BETWEEN ?2 AND ?3",
        &[
            SqlParam::Str(&child.id),
            SqlParam::Str(&first_iso),
            SqlParam::Str(&last_iso),
        ],
    )?;
    let mut accounts: HashMap<(String, String), (Option<i64>, i64, i64, i64)> =
        HashMap::with_capacity(acc_rows.len());
    for r in acc_rows {
        accounts.insert(
            (r.str_at(0).to_string(), r.str_at(1).to_string()),
            (r.opt_i64(2), r.i64_at(3), r.i64_at(4), r.i64_at(5)),
        );
    }

    let allow_rows = conn.query_all(
        "SELECT ql.device_id, ql.day, SUM(la.consumed) \
         FROM quota_leases ql \
         JOIN lease_allocations la ON la.lease_id = ql.id \
         WHERE ql.child_id = ?1 AND la.pool IN ('common', 'study') \
           AND ql.day BETWEEN ?2 AND ?3 \
         GROUP BY ql.device_id, ql.day",
        &[
            SqlParam::Str(&child.id),
            SqlParam::Str(&first_iso),
            SqlParam::Str(&last_iso),
        ],
    )?;
    let mut allowance: HashMap<(String, String), i64> = HashMap::with_capacity(allow_rows.len());
    for r in allow_rows {
        allowance.insert(
            (r.str_at(0).to_string(), r.str_at(1).to_string()),
            r.opt_i64(2).unwrap_or(0),
        );
    }

    let first_start = days_info[0].2 .0;
    let ev_rows = conn.query_all(
        "SELECT ts, device_id, type, subject, duration_sec FROM events \
         WHERE child_id = ?1 AND ts > ?2 AND ts >= ?3 AND ts <= ?4 \
           AND type IN ('app_stop', 'domain_query', 'blocked_app', 'blocked_domain') \
         ORDER BY ts, device_id, subject, duration_sec DESC",
        &[
            SqlParam::Str(&child.id),
            SqlParam::Int(cutoff),
            SqlParam::Int(first_start),
            SqlParam::Int(stamp),
        ],
    )?;

    let mut apps: HashMap<i64, HashMap<String, i64>> = HashMap::new();
    let mut domains: HashMap<i64, HashMap<String, i64>> = HashMap::new();
    let mut blocks: HashMap<i64, (i64, i64)> = HashMap::new();
    let mut ends: HashMap<(String, String), i64> = HashMap::new();
    let mut blocked_examples: Vec<(String, String, i64)> = Vec::new();

    for ev in ev_rows {
        let ts = ev.i64_at(0);
        let etype = ev.str_at(2);
        let subj = ev.str_at(3).to_string();
        let (ey, em, ed, _, _, _, _) = local_parts_any(ts, &child.timezone)?;
        let e_days = days_from_civil(ey, em, ed);
        if etype == "app_stop" {
            let did = ev.str_at(1).to_string();
            let dur = ev.i64_at(4);
            let day_end_bound = bounds_map.get(&e_days).map(|x| x.1).unwrap_or(ts + dur);
            let e_iso = bounds_map
                .get(&e_days)
                .map(|x| x.2.clone())
                .unwrap_or_else(|| format_ymd(ey, em, ed));
            let key = (did, e_iso);
            let start = ts.max(*ends.get(&key).unwrap_or(&0));
            let end = (ts + dur).min(day_end_bound).min(stamp + 1);
            let rem_allow = *allowance.get(&key).unwrap_or(&0);
            let seconds = (end - start).max(0).min(rem_allow);
            if seconds > 0 {
                *apps.entry(e_days).or_default().entry(subj).or_insert(0) += seconds;
                allowance.insert(key.clone(), rem_allow - seconds);
                ends.insert(key, end);
            }
        } else if etype == "domain_query" {
            *domains.entry(e_days).or_default().entry(subj).or_insert(0) += 1;
        } else {
            let entry = blocks.entry(e_days).or_insert((0, 0));
            if etype == "blocked_app" {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
            if e_days == today_days {
                blocked_examples.push((etype.to_string(), subj, ts));
                if blocked_examples.len() > 5 {
                    blocked_examples.remove(0);
                }
            }
        }
    }

    let mut daily: HashMap<i64, JsonVal> = HashMap::with_capacity(day_count);
    let mut daily_used: HashMap<i64, i64> = HashMap::with_capacity(day_count);
    let mut today_rem_val: Option<i64> = None;

    for (dv, iso, (_, end)) in days_info.iter().rev() {
        let (y, m, d) = civil_from_days(*dv);
        let row = if *end > cutoff {
            accounts.get(&(iso.clone(), "common".to_string()))
        } else {
            None
        };
        let study = if *end > cutoff {
            accounts.get(&(iso.clone(), STUDY_POOL.to_string()))
        } else {
            None
        };
        let base = if *dv >= today_days {
            quota_limit_json(&rev.payload, y, m, d, "common")?
        } else if let Some(r) = row {
            r.0
        } else if let Some(hist) = applied_policy_conn(conn, &child.id, *end)? {
            quota_limit_json(&hist.payload, y, m, d, "common")?
        } else {
            None
        };
        let (reward, used, reserved) = match row {
            Some(r) => (r.1, r.2, r.3),
            None => (0, 0, 0),
        };
        let study_used = study.map(|s| s.2).unwrap_or(0);
        let (ba, bd) = blocks.get(dv).copied().unwrap_or((0, 0));
        daily_used.insert(*dv, used + study_used);
        if *dv == today_days {
            today_rem_val = base.map(|b| (b + reward - used).max(0));
        }
        daily.insert(
            *dv,
            day_quota_summary_json(iso, base, reward, used, reserved, study_used, ba, bd),
        );
    }

    let mut weekly_apps: HashMap<String, i64> = HashMap::new();
    let mut weekly_domains: HashMap<String, i64> = HashMap::new();
    let mut selected_list = Vec::with_capacity(7);
    for i in 0..7i64 {
        let dv = monday_days + i;
        if let Some(m) = apps.get(&dv) {
            for (k, &v) in m {
                *weekly_apps.entry(k.clone()).or_insert(0) += v;
            }
        }
        if let Some(m) = domains.get(&dv) {
            for (k, &v) in m {
                *weekly_domains.entry(k.clone()).or_insert(0) += v;
            }
        }
        if let Some(dval) = daily.get(&dv) {
            selected_list.push(dval.clone());
        }
    }

    // Domain rules + default catalog classification for today's domains
    let mut domain_rules: HashMap<&str, (&str, bool, Option<&str>)> = HashMap::new();
    if let Some(dr_arr) = rev.payload.get("domain_rules").and_then(|v| v.as_array()) {
        for r in dr_arr {
            if let Some(dom) = r.get("domain").and_then(|v| v.as_str()) {
                let act = r.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let inc_sub = r
                    .get("include_subdomains")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let cat = r.get("category").and_then(|v| v.as_str());
                domain_rules.insert(dom, (act, inc_sub, cat));
            }
        }
    }
    let catalog = default_catalog();
    let mut categories: BTreeMap<String, i64> = BTreeMap::new();
    if let Some(today_doms) = domains.get(&today_days) {
        for (dom, &count) in today_doms {
            let parents = domain_suffixes(dom);
            let mut matched_cat: Option<String> = None;
            for (idx, p) in parents.iter().enumerate() {
                if let Some(&(act, inc_sub, cat)) = domain_rules.get(p) {
                    if idx == 0 || inc_sub {
                        if act == "category" {
                            if let Some(c) = cat {
                                matched_cat = Some(c.to_string());
                            }
                        }
                        break;
                    }
                }
            }
            let cat = match matched_cat {
                Some(c) => c,
                None => {
                    let mut found = "uncategorized".to_string();
                    for p in &parents {
                        if let Some(c) = catalog.get(*p) {
                            found = c.clone();
                            break;
                        }
                    }
                    found
                }
            };
            *categories.entry(cat).or_insert(0) += count;
        }
    }

    let mut weekly_list = Vec::with_capacity(4);
    for offset in -3..=0i64 {
        let ws = monday_days + offset * 7;
        let (wy, wm, wd) = civil_from_days(ws);
        let mut sum_u = 0i64;
        for i in 0..7i64 {
            sum_u += daily_used.get(&(ws + i)).copied().unwrap_or(0);
        }
        weekly_list.push(j_obj([
            ("week", JsonVal::Str(format_ymd(wy, wm, wd))),
            ("used_sec", JsonVal::Int(sum_u)),
        ]));
    }

    let mut today_cats = Vec::with_capacity(categories.len());
    for (key, count) in categories {
        today_cats.push(j_obj([
            ("name", JsonVal::Str(category_name_vi(&key).to_string())),
            ("queries", JsonVal::Int(count)),
        ]));
    }

    let rb_start = blocked_examples.len().saturating_sub(5);
    let mut recent_blocks = Vec::with_capacity(5);
    for (kind, subj, ts) in blocked_examples[rb_start..].iter().rev() {
        recent_blocks.push(j_obj([
            ("type", JsonVal::Str(kind.clone())),
            ("subject", JsonVal::Str(subj.clone())),
            ("ts", JsonVal::Int(*ts)),
        ]));
    }

    let pause_u = pause_until_conn(conn, &child.id, stamp)?;
    let day_reset_at = bounds_map[&today_days].1;
    let monday_iso = {
        let (y, m, d) = civil_from_days(monday_days);
        format_ymd(y, m, d)
    };
    let allowed_cats = allowed_categories_conn(
        conn,
        &child.id,
        &rev.payload,
        &today_iso,
        today_rem_val,
        stamp,
        day_reset_at,
        pause_u != 0,
    )?;

    let empty_map = HashMap::new();
    let today_apps_map = apps.get(&today_days).unwrap_or(&empty_map);

    let mut result = BTreeMap::new();
    result.insert("timezone".to_string(), JsonVal::Str(child.timezone.clone()));
    result.insert("week".to_string(), JsonVal::Str(monday_iso));
    result.insert(
        "today".to_string(),
        daily.get(&today_days).cloned().unwrap_or(JsonVal::Null),
    );
    result.insert("days".to_string(), JsonVal::Array(selected_list));
    result.insert("weeks".to_string(), JsonVal::Array(weekly_list));
    result.insert("top_apps".to_string(), rank_json(&weekly_apps, "seconds"));
    result.insert(
        "top_domains".to_string(),
        rank_json(&weekly_domains, "queries"),
    );
    result.insert("today_apps".to_string(), rank_json(today_apps_map, "seconds"));
    result.insert("today_categories".to_string(), JsonVal::Array(today_cats));
    result.insert("recent_blocks".to_string(), JsonVal::Array(recent_blocks));
    result.insert("pause_until".to_string(), JsonVal::Int(pause_u));
    result.insert("policy_version".to_string(), JsonVal::Int(rev.version));
    result.insert("day_reset_at".to_string(), JsonVal::Int(day_reset_at));
    result.insert(
        "separate_study".to_string(),
        JsonVal::Bool(study_setting_json(&rev.payload).is_some()),
    );
    result.insert("allowed_categories_today".to_string(), allowed_cats);
    if include_devices {
        result.insert(
            "devices".to_string(),
            device_presences_conn(conn, &child.id, stamp)?,
        );
    }
    Ok(JsonVal::Object(result))
}

fn extract_opt_ymd(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Option<(i64, u32, u32)>> {
    let Some(v) = obj else {
        return Ok(None);
    };
    if v.is_none() {
        return Ok(None);
    }
    if let Ok(s) = v.extract::<String>() {
        return Ok(Some(parse_ymd(&s).map_err(PyValueError::new_err)?));
    }
    let y: i64 = v.getattr("year")?.extract()?;
    let m: u32 = v.getattr("month")?.extract()?;
    let d: u32 = v.getattr("day")?.extract()?;
    Ok(Some((y, m, d)))
}

pub fn native_rep_read_report(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    week: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let week_ymd = extract_opt_ymd(week)?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let inc_dev = actor.session_role == "parent";
                let child = owned_child_conn(tx, &actor, &cid)?;
                full_report_conn(tx, &child, ctx.now, week_ymd, inc_dev)
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

fn push_csv_field(out: &mut String, field: &str) {
    if !field.contains([',', '"', '\r', '\n']) {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_csv_field(out, f);
    }
    out.push_str("\r\n");
}

pub fn native_rep_weekly_csv(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    week: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let week_ymd = extract_opt_ymd(Some(week))?;
    let (wk, csv_bytes) = py
        .detach(move || -> Result<(String, Vec<u8>), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            let data = conn.read_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), false, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                full_report_conn(tx, &child, ctx.now, week_ymd, false)
            })?;

            let mut csv_buf = String::with_capacity(2048);
            csv_buf.push('\u{feff}');
            push_csv_row(
                &mut csv_buf,
                &[
                    "section",
                    "timezone",
                    "week",
                    "day",
                    "subject",
                    "used_sec",
                    "quota_sec",
                    "reward_sec",
                    "reserved_sec",
                    "remaining_sec",
                    "available_sec",
                    "dns_queries",
                    "blocked_apps",
                    "blocked_domains",
                ],
            );
            let tz = data.get("timezone").and_then(|v| v.as_str()).unwrap_or("");
            let wk = data.get("week").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let opt_i = |d: &JsonVal, k: &str| -> String {
                d.get(k)
                    .and_then(|v| v.as_i64())
                    .map(|n| n.to_string())
                    .unwrap_or_default()
            };
            if let Some(days) = data.get("days").and_then(|v| v.as_array()) {
                for row in days {
                    let d_s = row.get("day").and_then(|v| v.as_str()).unwrap_or("");
                    let used_s = opt_i(row, "used_sec");
                    let quota_s = match row.get("quota_sec").and_then(|v| v.as_i64()) {
                        Some(n) => n.to_string(),
                        None => "unlimited".to_string(),
                    };
                    let rew_s = opt_i(row, "reward_sec");
                    let res_s = opt_i(row, "reserved_sec");
                    let rem_s = opt_i(row, "remaining_sec");
                    let av_s = opt_i(row, "available_sec");
                    let ba_s = opt_i(row, "blocked_apps");
                    let bd_s = opt_i(row, "blocked_domains");
                    push_csv_row(
                        &mut csv_buf,
                        &[
                            "day", tz, &wk, d_s, "", &used_s, &quota_s, &rew_s, &res_s, &rem_s,
                            &av_s, "", &ba_s, &bd_s,
                        ],
                    );
                }
            }
            if let Some(apps) = data.get("top_apps").and_then(|v| v.as_array()) {
                for row in apps {
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let safe_name = sanitize_csv_cell_str(name);
                    let secs = opt_i(row, "seconds");
                    push_csv_row(
                        &mut csv_buf,
                        &["app", tz, &wk, "", &safe_name, &secs, "", "", "", "", "", "", "", ""],
                    );
                }
            }
            if let Some(doms) = data.get("top_domains").and_then(|v| v.as_array()) {
                for row in doms {
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let safe_name = sanitize_csv_cell_str(name);
                    let q = opt_i(row, "queries");
                    push_csv_row(
                        &mut csv_buf,
                        &["domain", tz, &wk, "", &safe_name, "", "", "", "", "", "", &q, "", ""],
                    );
                }
            }
            Ok((wk, csv_buf.into_bytes()))
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;

    let resp_cls = cached_response_cls(py)?;
    let hdrs = PyDict::new(py);
    hdrs.set_item(
        "Content-Disposition",
        format!("attachment; filename=\"openguard-{wk}.csv\""),
    )?;
    let kw = PyDict::new(py);
    kw.set_item("media_type", "text/csv")?;
    kw.set_item("headers", hdrs)?;
    Ok(resp_cls
        .call((PyBytes::new(py, &csv_bytes),), Some(&kw))?
        .unbind())
}

// ---------------------------------------------------------------------------
// 2. Quota Hot Routes (0 GIL)
// ---------------------------------------------------------------------------

pub fn native_quota_balances(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    day: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let day_ymd = extract_opt_ymd(day)?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let child = child_context_conn(tx, &ctx, &cid)?;
                let rev = current_revision_conn(tx, &child.id)?.ok_or_else(DbApiErr::missing)?;
                let tz = policy_tz(&rev.payload);
                let (ty, tm, td, _, _, _, _) = local_parts_any(ctx.now, tz)?;
                let today_days = days_from_civil(ty, tm, td);
                let (cy, cm, cd, chosen_iso, chosen_days) = match day_ymd {
                    Some((y, m, d)) => (y, m, d, format_ymd(y, m, d), days_from_civil(y, m, d)),
                    None => (ty, tm, td, format_ymd(ty, tm, td), today_days),
                };
                if chosen_days < today_days - 7 || chosen_days > today_days + 2 {
                    return Err(DbApiErr::api(
                        422,
                        "quota_day",
                        "Ngày nằm ngoài phạm vi ngân sách.",
                    ));
                }

                let mut pools = vec!["common".to_string()];
                if let Some(gbs) = rev.payload.get("group_budgets").and_then(|v| v.as_array()) {
                    for gb in gbs {
                        if let Some(gid) = gb.get("group_id").and_then(|v| v.as_str()) {
                            let lp = lease_pools_json(&rev.payload, Some(gid));
                            if let Some(last) = lp.last() {
                                pools.push(last.clone());
                            }
                        }
                    }
                }
                let mut pools_map = BTreeMap::new();
                for pool in pools {
                    let acc = quota_account_conn(
                        tx, &child.id, cy, cm, cd, &chosen_iso, &pool, &rev, ctx.now,
                    )?;
                    pools_map.insert(
                        pool,
                        serialize_pool_json(
                            acc.base_sec,
                            acc.reward_sec,
                            acc.consumed_sec,
                            acc.reserved_sec,
                        ),
                    );
                }
                let pause_u = pause_until_conn(tx, &child.id, ctx.now)?;
                let resv = open_reservations_conn(tx, &child.id, &chosen_iso, ctx.now)?;
                Ok(j_obj([
                    ("day", JsonVal::Str(chosen_iso)),
                    ("pause_until", JsonVal::Int(pause_u)),
                    ("pools", JsonVal::Object(pools_map)),
                    ("reservations", resv),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

struct LeaseReserveArgs {
    operation: String,
    request_hash: String,
    day: (i64, u32, u32, String),
    version: Option<i64>,
    group_id: Option<String>,
    requested_sec: i64,
    mode: &'static str,
}

fn quota_reserve_conn(
    conn: &mut SqlConn,
    master_key: &[u8],
    device: &NativeDevice,
    args: &LeaseReserveArgs,
    stamp: i64,
) -> Result<JsonVal, DbApiErr> {
    if let Some(old) = conn.query_one(
        "SELECT device_id, epoch, request_hash, envelope FROM quota_leases WHERE id = ?1",
        &[SqlParam::Str(&args.operation)],
    )? {
        if old.str_at(0) != device.id
            || old.i64_at(1) != device.credential_epoch
            || old.str_at(2) != args.request_hash
        {
            return Err(DbApiErr::conflict());
        }
        return parse_json_val_relaxed(old.str_at(3).as_bytes())
            .map_err(|e| DbApiErr::Value(format!("Invalid envelope JSON: {e}")));
    }

    let rev = current_revision_conn(conn, &device.child_id)?.ok_or_else(DbApiErr::missing)?;
    let tz = policy_tz(&rev.payload);
    let (ty, tm, td, _, _, _, _) = local_parts_any(stamp, tz)?;
    let today_days = days_from_civil(ty, tm, td);
    let (dy, dm, dd, ref draft_day_iso) = args.day;
    let draft_days = days_from_civil(dy, dm, dd);

    let bad_window = if args.mode == "online" {
        draft_days != today_days || args.version != Some(rev.version)
    } else {
        draft_days < today_days || draft_days > today_days + 2
    };
    if bad_window {
        return Err(DbApiErr::api(
            409,
            "quota_day_version",
            "Cần đồng bộ ngày và chính sách hiện tại.",
        ));
    }

    let pools = lease_pools_json(&rev.payload, args.group_id.as_deref());
    if args.mode == "online" {
        let unsettled = conn
            .query_scalar_i64(
                "SELECT COUNT(*) FROM quota_leases ql \
                 JOIN lease_allocations la ON la.lease_id = ql.id \
                 WHERE ql.device_id = ?1 AND ql.mode = 'online' \
                   AND ql.state = 'open' AND la.pool = ?2",
                &[SqlParam::Str(&device.id), SqlParam::Str(&pools[0])],
            )?
            .unwrap_or(0);
        if unsettled >= 2 {
            return Err(DbApiErr::api(
                409,
                "reconcile_first",
                "Đối soát các lease trước khi nhận thêm.",
            ));
        }
    }

    let mut rows: Vec<NativeQuotaAccount> = Vec::with_capacity(pools.len());
    for pool in &pools {
        rows.push(quota_account_conn(
            conn,
            &device.child_id,
            dy,
            dm,
            dd,
            draft_day_iso,
            pool,
            &rev,
            stamp,
        )?);
    }

    let mut min_sec = args.requested_sec;
    let mut exhausted: Vec<&str> = Vec::new();
    for r in &rows {
        if let Some(av) = r.available() {
            if av < min_sec {
                min_sec = av;
            }
            if av == 0 {
                exhausted.push(&r.pool);
            }
        }
    }
    if min_sec <= 0 {
        return Err(DbApiErr::api(409, "quota_exhausted", exhausted.join(",")));
    }

    let (start, end) = day_bounds_any(dy, dm, dd, tz)?;
    let expires = end.min(stamp + if args.mode == "online" { 30 } else { 259200 });
    let (key_id, key_bytes) = current_device_key_conn(conn, master_key, &device.id, stamp)?
        .ok_or_else(DbApiErr::missing)?;

    let device_consumed = conn
        .query_scalar_i64(
            "SELECT SUM(la.consumed) FROM lease_allocations la \
             JOIN quota_leases ql ON ql.id = la.lease_id \
             WHERE ql.device_id = ?1 AND ql.day = ?2 AND la.pool = 'common'",
            &[SqlParam::Str(&device.id), SqlParam::Str(draft_day_iso)],
        )?
        .unwrap_or(0);

    let mut rem_map = BTreeMap::new();
    for r in &rows {
        let v = match r.base_sec {
            None => JsonVal::Null,
            Some(b) => JsonVal::Int((b + r.reward_sec - r.consumed_sec).max(0)),
        };
        rem_map.insert(r.pool.clone(), v);
    }

    let payload = j_obj([
        ("id", JsonVal::Str(args.operation.clone())),
        ("device_id", JsonVal::Str(device.id.clone())),
        ("child_id", JsonVal::Str(device.child_id.clone())),
        ("credential_epoch", JsonVal::Int(device.credential_epoch)),
        ("version", JsonVal::Int(rev.version)),
        ("day", JsonVal::Str(draft_day_iso.clone())),
        ("mode", JsonVal::Str(args.mode.to_string())),
        (
            "pools",
            JsonVal::Array(pools.iter().cloned().map(JsonVal::Str).collect()),
        ),
        ("seconds", JsonVal::Int(min_sec)),
        ("valid_from", JsonVal::Int(start.max(stamp))),
        ("expires_at", JsonVal::Int(expires)),
        ("key_id", JsonVal::Str(key_id)),
        ("device_consumed", JsonVal::Int(device_consumed)),
        ("remaining", JsonVal::Object(rem_map)),
    ]);

    let mac = quota_grant_mac_json(&key_bytes, &payload)?;
    let envelope = j_obj([("payload", payload), ("mac", JsonVal::Str(mac))]);
    let env_json = envelope.to_json_string();

    conn.execute(
        "INSERT INTO quota_leases \
         (id, device_id, child_id, day, mode, epoch, version, expires_at, state, request_hash, envelope) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', ?9, ?10)",
        &[
            SqlParam::Str(&args.operation),
            SqlParam::Str(&device.id),
            SqlParam::Str(&device.child_id),
            SqlParam::Str(draft_day_iso),
            SqlParam::Str(args.mode),
            SqlParam::Int(device.credential_epoch),
            SqlParam::Int(rev.version),
            SqlParam::Int(expires),
            SqlParam::Str(&args.request_hash),
            SqlParam::Str(&env_json),
        ],
    )?;

    let grant_op = format!("grant/{}", args.operation);
    for r in &rows {
        conn.execute(
            "UPDATE quota_accounts SET reserved_sec = ?1 \
             WHERE child_id = ?2 AND day = ?3 AND pool = ?4",
            &[
                SqlParam::Int(r.reserved_sec + min_sec),
                SqlParam::Str(&device.child_id),
                SqlParam::Str(draft_day_iso),
                SqlParam::Str(&r.pool),
            ],
        )?;
        quota_entry_conn(
            conn,
            &device.child_id,
            draft_day_iso,
            &r.pool,
            &grant_op,
            "reserve",
            stamp,
            Some(0),
            min_sec,
            0,
        )?;
        conn.execute(
            "INSERT INTO lease_allocations (lease_id, pool, granted, consumed) \
             VALUES (?1, ?2, ?3, 0)",
            &[
                SqlParam::Str(&args.operation),
                SqlParam::Str(&r.pool),
                SqlParam::Int(min_sec),
            ],
        )?;
    }

    Ok(envelope)
}

fn extract_reserve_args(
    py: Python<'_>,
    draft: &Bound<'_, PyAny>,
    mode: &'static str,
) -> PyResult<LeaseReserveArgs> {
    let operation = draft.getattr("operation_id")?.str()?.extract::<String>()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let draft_dump = draft.call_method("model_dump", (), Some(&dk))?;
    let mut jmap = match JsonVal::from_py(&draft_dump)? {
        JsonVal::Object(m) => m,
        _ => return Err(PyValueError::new_err("Invalid lease draft")),
    };
    jmap.insert("mode".to_string(), JsonVal::Str(mode.to_string()));
    let canon = JsonVal::Object(jmap)
        .to_jcs_bytes()
        .map_err(PyValueError::new_err)?;
    let request_hash = sha256_hex(&canon);

    let day_obj = draft.getattr("day")?;
    let (dy, dm, dd) = extract_opt_ymd(Some(&day_obj))?
        .ok_or_else(|| PyValueError::new_err("Missing day"))?;
    let day_iso = format_ymd(dy, dm, dd);
    let version = if mode == "online" {
        Some(draft.getattr("version")?.extract::<i64>()?)
    } else {
        None
    };
    let group_id: Option<String> = draft.getattr("group_id")?.extract()?;
    let requested_sec: i64 = draft.getattr("requested_sec")?.extract()?;
    Ok(LeaseReserveArgs {
        operation,
        request_hash,
        day: (dy, dm, dd, day_iso),
        version,
        group_id,
        requested_sec,
        mode,
    })
}

pub fn native_quota_online_lease(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ctx = ReqCtx::extract(py, request)?;
    let args = extract_reserve_args(py, body, "online")?;
    let (cid, env) = py
        .detach(move || -> Result<(String, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                "quota-lease",
                &dev_auth.id,
                30,
                60,
                ctx.now,
            )?;
            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let env = quota_reserve_conn(tx, &ctx.master_key, &device, &args, ctx.now)?;
                Ok((device.child_id, env))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    env.to_py(py)
}

pub fn native_quota_offline_grant(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ctx = ReqCtx::extract(py, request)?;
    let args = extract_reserve_args(py, body, "offline")?;
    let body_did = body.getattr("device_id")?.str()?.extract::<String>()?;
    let (cid, env) = py
        .detach(move || -> Result<(String, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let device = owned_device_conn(tx, &actor, &body_did)?;
                if device.status != "active" {
                    return Err(DbApiErr::missing());
                }
                let env = quota_reserve_conn(tx, &ctx.master_key, &device, &args, ctx.now)?;
                audit_conn(
                    tx,
                    &ctx,
                    &actor.user_id,
                    "quota.offline_reserved",
                    &args.operation,
                    Some(&device.child_id),
                    None,
                    None,
                )?;
                notify_child_conn(tx, &device.child_id, ctx.now)?;
                Ok((device.child_id, env))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    env.to_py(py)
}

pub fn native_quota_usage(
    py: Python<'_>,
    lease_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let lid_str = lease_id.str()?.extract::<String>()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let dumped = body.call_method("model_dump", (), Some(&dk))?;
    let hashed = sha256_hex(
        &JsonVal::from_py(&dumped)?
            .to_jcs_bytes()
            .map_err(PyValueError::new_err)?,
    );
    let seq: i64 = body.getattr("sequence")?.extract()?;
    let cumulative: i64 = body.getattr("cumulative")?.extract()?;
    let group_cum: Option<i64> = body.getattr("group_cumulative")?.extract()?;
    let sealed: bool = body.getattr("sealed")?.extract()?;

    let (cid, val) = py
        .detach(move || -> Result<(String, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                "quota-usage",
                &dev_auth.id,
                90,
                60,
                ctx.now,
            )?;
            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let lease = tx.query_one(
                    "SELECT device_id, child_id, day, epoch, state FROM quota_leases WHERE id = ?1",
                    &[SqlParam::Str(&lid_str)],
                )?;
                let Some(lrow) = lease else {
                    return Err(DbApiErr::missing());
                };
                if lrow.str_at(0) != device.id || lrow.i64_at(3) != device.credential_epoch {
                    return Err(DbApiErr::missing());
                }
                let l_cid = lrow.str_at(1).to_string();
                let l_day = lrow.str_at(2).to_string();
                let l_state = lrow.str_at(4).to_string();

                if let Some(rec) = tx.query_one(
                    "SELECT digest FROM lease_receipts WHERE lease_id = ?1 AND sequence = ?2",
                    &[SqlParam::Str(&lid_str), SqlParam::Int(seq)],
                )? {
                    if rec.str_at(0) != hashed {
                        return Err(DbApiErr::conflict());
                    }
                    return Ok((
                        device.child_id,
                        j_obj([
                            ("accepted", JsonVal::Bool(true)),
                            ("closed", JsonVal::Bool(l_state == "closed")),
                        ]),
                    ));
                }

                let last = tx
                    .query_scalar_i64(
                        "SELECT MAX(sequence) FROM lease_receipts WHERE lease_id = ?1",
                        &[SqlParam::Str(&lid_str)],
                    )?
                    .unwrap_or(0);
                let alloc_rows = tx.query_all(
                    "SELECT pool, granted, consumed FROM lease_allocations WHERE lease_id = ?1",
                    &[SqlParam::Str(&lid_str)],
                )?;
                let total_for = |pool: &str| -> i64 {
                    if pool == "common" || pool == STUDY_POOL || group_cum.is_none() {
                        cumulative
                    } else {
                        group_cum.unwrap()
                    }
                };

                let mut invalid = l_state == "closed" || seq <= last;
                if !invalid {
                    for a in &alloc_rows {
                        let p = a.str_at(0);
                        let gr = a.i64_at(1);
                        let cons = a.i64_at(2);
                        let tot = total_for(p);
                        if tot < cons || tot > gr {
                            invalid = true;
                            break;
                        }
                    }
                }
                if invalid {
                    return Err(DbApiErr::api(
                        409,
                        "usage_conflict",
                        "Số liệu đã chốt hoặc không tăng đơn điệu.",
                    ));
                }

                let op = format!("usage/{lid_str}/{seq}");
                let kind = if sealed { "close" } else { "consume" };
                for a in &alloc_rows {
                    let p = a.str_at(0);
                    let gr = a.i64_at(1);
                    let prev_cons = a.i64_at(2);
                    let tot = total_for(p);
                    let delta = tot - prev_cons;
                    let released = if sealed { gr - tot } else { 0 };
                    tx.execute(
                        "UPDATE quota_accounts \
                         SET consumed_sec = consumed_sec + ?1, reserved_sec = reserved_sec - ?2 \
                         WHERE child_id = ?3 AND day = ?4 AND pool = ?5",
                        &[
                            SqlParam::Int(delta),
                            SqlParam::Int(delta + released),
                            SqlParam::Str(&l_cid),
                            SqlParam::Str(&l_day),
                            SqlParam::Str(p),
                        ],
                    )?;
                    tx.execute(
                        "UPDATE lease_allocations SET consumed = ?1 \
                         WHERE lease_id = ?2 AND pool = ?3",
                        &[
                            SqlParam::Int(tot),
                            SqlParam::Str(&lid_str),
                            SqlParam::Str(p),
                        ],
                    )?;
                    quota_entry_conn(
                        tx,
                        &l_cid,
                        &l_day,
                        p,
                        &op,
                        kind,
                        ctx.now,
                        Some(0),
                        -delta - released,
                        delta,
                    )?;
                }
                if sealed {
                    tx.execute(
                        "UPDATE quota_leases SET state = 'closed' WHERE id = ?1",
                        &[SqlParam::Str(&lid_str)],
                    )?;
                }
                tx.execute(
                    "INSERT INTO lease_receipts (lease_id, sequence, digest) VALUES (?1, ?2, ?3)",
                    &[
                        SqlParam::Str(&lid_str),
                        SqlParam::Int(seq),
                        SqlParam::Str(&hashed),
                    ],
                )?;

                Ok((
                    device.child_id,
                    j_obj([
                        ("accepted", JsonVal::Bool(true)),
                        ("closed", JsonVal::Bool(sealed)),
                    ]),
                ))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_outstanding(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let rows = tx.query_all(
                    "SELECT ql.envelope, \
                            (SELECT MAX(la.consumed) FROM lease_allocations la WHERE la.lease_id = ql.id), \
                            (SELECT MAX(lr.sequence) FROM lease_receipts lr WHERE lr.lease_id = ql.id) \
                     FROM quota_leases ql \
                     WHERE ql.device_id = ?1 AND ql.epoch = ?2 AND ql.state = 'open'",
                    &[
                        SqlParam::Str(&device.id),
                        SqlParam::Int(device.credential_epoch),
                    ],
                )?;
                let mut items = Vec::with_capacity(rows.len());
                for r in rows {
                    let env = parse_json_val_relaxed(r.str_at(0).as_bytes())
                        .map_err(|e| DbApiErr::Value(format!("Invalid envelope JSON: {e}")))?;
                    items.push(j_obj([
                        ("envelope", env),
                        ("consumed", j_opt_i64(r.opt_i64(1))),
                        ("sequence", JsonVal::Int(r.opt_i64(2).unwrap_or(0))),
                    ]));
                }
                Ok(j_obj([("items", JsonVal::Array(items))]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_claim_warning(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let (by, bm, bd) = extract_opt_ymd(Some(&body.getattr("day")?))?
        .ok_or_else(|| PyValueError::new_err("Missing day"))?;
    let body_iso = format_ymd(by, bm, bd);
    let body_ver: i64 = body.getattr("version")?.extract()?;
    let thr: i64 = body.getattr("threshold")?.extract()?;

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let rev = current_revision_conn(tx, &device.child_id)?
                    .ok_or_else(DbApiErr::missing)?;
                let tz = policy_tz(&rev.payload);
                let (ty, tm, td, _, _, _, _) = local_parts_any(ctx.now, tz)?;
                let today_iso = format_ymd(ty, tm, td);
                if body_iso != today_iso || body_ver != rev.version {
                    return Err(DbApiErr::conflict());
                }
                let existing = tx.query_one(
                    "SELECT device_id FROM quota_warnings \
                     WHERE child_id = ?1 AND day = ?2 AND version = ?3 AND threshold = ?4",
                    &[
                        SqlParam::Str(&device.child_id),
                        SqlParam::Str(&body_iso),
                        SqlParam::Int(body_ver),
                        SqlParam::Int(thr),
                    ],
                )?;
                let claimed = match existing {
                    Some(r) => r.str_at(0) == device.id,
                    None => {
                        tx.execute(
                            "INSERT INTO quota_warnings (child_id, day, version, threshold, device_id) \
                             VALUES (?1, ?2, ?3, ?4, ?5)",
                            &[
                                SqlParam::Str(&device.child_id),
                                SqlParam::Str(&body_iso),
                                SqlParam::Int(body_ver),
                                SqlParam::Int(thr),
                                SqlParam::Str(&device.id),
                            ],
                        )?;
                        true
                    }
                };
                Ok(j_obj([("claimed", JsonVal::Bool(claimed))]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_security_signal(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let code: String = body.getattr("code")?.extract()?;
    let ts: i64 = body.getattr("ts")?.extract()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let dumped = body.call_method("model_dump", (), Some(&dk))?;
    let hashed = sha256_hex(
        &JsonVal::from_py(&dumped)?
            .to_jcs_bytes()
            .map_err(PyValueError::new_err)?,
    );

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                "agent-security",
                &dev_auth.id,
                20,
                60,
                ctx.now,
            )?;
            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let key = sha256_hex(format!("security/{}/{op_str}", device.id).as_bytes());
                if let Some(old) = tx.query_one(
                    "SELECT request_hash FROM operation_receipts WHERE scope = ?1",
                    &[SqlParam::Str(&key)],
                )? {
                    if old.str_at(0) != hashed {
                        return Err(DbApiErr::conflict());
                    }
                } else {
                    let act = format!("agent.{code}");
                    let anew = j_obj([("ts", JsonVal::Int(ts))]);
                    audit_conn(
                        tx,
                        &ctx,
                        &device.id,
                        &act,
                        &device.id,
                        Some(&device.child_id),
                        None,
                        Some(&anew),
                    )?;
                    tx.execute(
                        "INSERT INTO operation_receipts (scope, request_hash, result_ref, expires_at) \
                         VALUES (?1, ?2, ?3, ?4)",
                        &[
                            SqlParam::Str(&key),
                            SqlParam::Str(&hashed),
                            SqlParam::Str(&device.id),
                            SqlParam::Int(ctx.now + 90 * 86400),
                        ],
                    )?;
                }
                Ok(j_obj([("accepted", JsonVal::Bool(true))]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_pause(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                let existing = tx.query_one(
                    "SELECT child_id, ends_at, cancelled_at FROM parental_pauses WHERE id = ?1",
                    &[SqlParam::Str(&op_str)],
                )?;
                let (ends_at, cancelled) = match existing {
                    Some(r) => {
                        if r.str_at(0) != child.id {
                            return Err(DbApiErr::conflict());
                        }
                        (r.i64_at(1), r.opt_i64(2).is_some())
                    }
                    None => {
                        let ends = ctx.now + 7200;
                        tx.execute(
                            "INSERT INTO parental_pauses (id, child_id, starts_at, ends_at) \
                             VALUES (?1, ?2, ?3, ?4)",
                            &[
                                SqlParam::Str(&op_str),
                                SqlParam::Str(&child.id),
                                SqlParam::Int(ctx.now),
                                SqlParam::Int(ends),
                            ],
                        )?;
                        audit_conn(
                            tx,
                            &ctx,
                            &actor.user_id,
                            "quota.pause",
                            &op_str,
                            Some(&child.id),
                            None,
                            None,
                        )?;
                        notify_child_conn(tx, &child.id, ctx.now)?;
                        (ends, false)
                    }
                };
                Ok(j_obj([
                    ("id", JsonVal::Str(op_str)),
                    ("ends_at", JsonVal::Int(ends_at)),
                    ("cancelled", JsonVal::Bool(cancelled)),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(child_id))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_cancel_pause(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    py.detach(move || {
        let mut conn = ctx.pool.checkout()?;
        conn.immediate_tx(|tx| {
            let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), true, true)?
                .ok_or_else(DbApiErr::unauthorized)?;
            let child = owned_child_conn(tx, &actor, &cid)?;
            tx.execute(
                "UPDATE parental_pauses SET cancelled_at = ?1 \
                 WHERE child_id = ?2 AND cancelled_at IS NULL",
                &[SqlParam::Int(ctx.now), SqlParam::Str(&child.id)],
            )?;
            audit_conn(
                tx,
                &ctx,
                &actor.user_id,
                "quota.pause_cancelled",
                &child.id,
                Some(&child.id),
                None,
                None,
            )?;
            notify_child_conn(tx, &child.id, ctx.now)?;
            Ok(())
        })
    })
    .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(child_id))?;
    let out = PyDict::new(py);
    out.set_item("ends_at", 0i64)?;
    Ok(out.unbind())
}

fn task_view_native(
    id: &str,
    title: &str,
    desc_cipher: &[u8],
    reward_sec: i64,
    deadline: i64,
    raw_state: &str,
    approved_day: Option<&str>,
    stamp: i64,
    master_key: &[u8],
) -> Result<JsonVal, DbApiErr> {
    let aad = format!("task/{id}");
    let plain = decrypt_aead_sync(master_key, aad.as_bytes(), desc_cipher)?;
    let desc =
        String::from_utf8(plain).map_err(|_| DbApiErr::Value("Invalid task UTF-8".to_string()))?;
    let state = if deadline <= stamp && (raw_state == "open" || raw_state == "submitted") {
        "expired"
    } else {
        raw_state
    };
    Ok(j_obj([
        ("id", JsonVal::Str(id.to_string())),
        ("title", JsonVal::Str(title.to_string())),
        ("description", JsonVal::Str(desc)),
        ("reward_sec", JsonVal::Int(reward_sec)),
        ("deadline", JsonVal::Int(deadline)),
        ("state", JsonVal::Str(state.to_string())),
        (
            "approved_day",
            j_opt_str(approved_day.map(|s| s.to_string())),
        ),
    ]))
}

pub fn native_quota_create_task(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let dumped = body.call_method("model_dump", (), Some(&dk))?;
    let hashed = sha256_hex(
        &JsonVal::from_py(&dumped)?
            .to_jcs_bytes()
            .map_err(PyValueError::new_err)?,
    );
    let title: String = body.getattr("title")?.extract()?;
    let desc: String = body.getattr("description")?.extract()?;
    let reward_sec: i64 = body.getattr("reward_sec")?.extract()?;
    let deadline: i64 = body.getattr("deadline")?.extract()?;

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                if let Some(r) = tx.query_one(
                    "SELECT child_id, title, description_cipher, reward_sec, deadline, state, \
                            request_hash, approved_day FROM parent_tasks WHERE id = ?1",
                    &[SqlParam::Str(&op_str)],
                )? {
                    if r.str_at(0) != child.id || r.str_at(6) != hashed {
                        return Err(DbApiErr::conflict());
                    }
                    return task_view_native(
                        &op_str,
                        r.str_at(1),
                        r.blob_at(2),
                        r.i64_at(3),
                        r.i64_at(4),
                        r.str_at(5),
                        r.opt_str(7),
                        ctx.now,
                        &ctx.master_key,
                    );
                }
                if deadline <= ctx.now {
                    return Err(DbApiErr::api(
                        422,
                        "deadline",
                        "Hạn nhiệm vụ phải ở tương lai.",
                    ));
                }
                let aad = format!("task/{op_str}");
                let cipher = encrypt_aead_sync(&ctx.master_key, aad.as_bytes(), desc.as_bytes())?;
                tx.execute(
                    "INSERT INTO parent_tasks \
                     (id, child_id, title, description_cipher, reward_sec, deadline, state, request_hash) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', ?7)",
                    &[
                        SqlParam::Str(&op_str),
                        SqlParam::Str(&child.id),
                        SqlParam::Str(&title),
                        SqlParam::Blob(&cipher),
                        SqlParam::Int(reward_sec),
                        SqlParam::Int(deadline),
                        SqlParam::Str(&hashed),
                    ],
                )?;
                audit_conn(
                    tx,
                    &ctx,
                    &actor.user_id,
                    "quota.task_created",
                    &op_str,
                    Some(&child.id),
                    None,
                    None,
                )?;
                task_view_native(
                    &op_str,
                    &title,
                    &cipher,
                    reward_sec,
                    deadline,
                    "open",
                    None,
                    ctx.now,
                    &ctx.master_key,
                )
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_list_tasks(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let child = child_context_conn(tx, &ctx, &cid)?;
                let rows = tx.query_all(
                    "SELECT id, title, description_cipher, reward_sec, deadline, state, approved_day \
                     FROM parent_tasks WHERE child_id = ?1 ORDER BY deadline DESC LIMIT 100",
                    &[SqlParam::Str(&child.id)],
                )?;
                let mut items = Vec::with_capacity(rows.len());
                for r in rows {
                    items.push(task_view_native(
                        r.str_at(0),
                        r.str_at(1),
                        r.blob_at(2),
                        r.i64_at(3),
                        r.i64_at(4),
                        r.str_at(5),
                        r.opt_str(6),
                        ctx.now,
                        &ctx.master_key,
                    )?);
                }
                Ok(j_obj([("items", JsonVal::Array(items))]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_submit_task(
    py: Python<'_>,
    task_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let tid = task_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let row = tx.query_one(
                    "SELECT child_id, title, description_cipher, reward_sec, deadline, state, approved_day \
                     FROM parent_tasks WHERE id = ?1",
                    &[SqlParam::Str(&tid)],
                )?;
                let Some(r) = row else {
                    return Err(DbApiErr::missing());
                };
                if r.str_at(0) != device.child_id {
                    return Err(DbApiErr::missing());
                }
                let dl = r.i64_at(4);
                let st = r.str_at(5);
                if dl <= ctx.now || (st != "open" && st != "submitted") {
                    return Err(DbApiErr::conflict());
                }
                tx.execute(
                    "UPDATE parent_tasks SET state = 'submitted' WHERE id = ?1",
                    &[SqlParam::Str(&tid)],
                )?;
                task_view_native(
                    &tid,
                    r.str_at(1),
                    r.blob_at(2),
                    r.i64_at(3),
                    dl,
                    "submitted",
                    r.opt_str(6),
                    ctx.now,
                    &ctx.master_key,
                )
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_quota_decide_task(
    py: Python<'_>,
    task_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let tid = task_id.str()?.extract::<String>()?;
    let approve: bool = body.getattr("approve")?.extract()?;

    let (pub_cid, val) = py
        .detach(move || -> Result<(Option<String>, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let row = tx.query_one(
                    "SELECT child_id, title, description_cipher, reward_sec, deadline, state, approved_day \
                     FROM parent_tasks WHERE id = ?1",
                    &[SqlParam::Str(&tid)],
                )?;
                let Some(r) = row else {
                    return Err(DbApiErr::missing());
                };
                let r_cid = r.str_at(0).to_string();
                let _ = owned_child_conn(tx, &actor, &r_cid)?;
                let new_state = if approve { "approved" } else { "rejected" };
                let r_state = r.str_at(5);
                if r_state == new_state {
                    let view = task_view_native(
                        &tid,
                        r.str_at(1),
                        r.blob_at(2),
                        r.i64_at(3),
                        r.i64_at(4),
                        r_state,
                        r.opt_str(6),
                        ctx.now,
                        &ctx.master_key,
                    )?;
                    return Ok((None, view));
                }
                let dl = r.i64_at(4);
                if r_state != "submitted" || dl <= ctx.now {
                    return Err(DbApiErr::conflict());
                }
                let mut app_day: Option<String> = r.opt_str(6).map(|s| s.to_string());
                if approve {
                    let rew = r.i64_at(3);
                    let day = quota_reward_conn(tx, &r_cid, rew, &format!("task/{tid}"), ctx.now)?;
                    app_day = Some(day);
                }
                tx.execute(
                    "UPDATE parent_tasks SET state = ?1, approved_day = ?2 WHERE id = ?3",
                    &[
                        SqlParam::Str(new_state),
                        SqlParam::from(app_day.as_deref()),
                        SqlParam::Str(&tid),
                    ],
                )?;
                audit_conn(
                    tx,
                    &ctx,
                    &actor.user_id,
                    &format!("quota.task_{new_state}"),
                    &tid,
                    Some(&r_cid),
                    None,
                    None,
                )?;
                notify_child_conn(tx, &r_cid, ctx.now)?;
                let view = task_view_native(
                    &tid,
                    r.str_at(1),
                    r.blob_at(2),
                    r.i64_at(3),
                    dl,
                    new_state,
                    app_day.as_deref(),
                    ctx.now,
                    &ctx.master_key,
                )?;
                Ok((Some(r_cid), view))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    if let Some(cid) = pub_cid {
        crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    }
    json_to_py_dict(py, val)
}

// ---------------------------------------------------------------------------
// 3. Agent Control Plane Hot Routes (0 GIL)
// ---------------------------------------------------------------------------

pub fn native_ac_authenticate(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    path_device: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let ctx = ReqCtx::extract(py, request)?;
    let pd_str = match path_device {
        Some(pd) if !pd.is_none() => Some(pd.str()?.extract::<String>()?),
        _ => None,
    };
    py.detach(move || {
        let mut conn = ctx.pool.checkout()?;
        conn.read_tx(|tx| {
            let dev = auth_device_conn(tx, &ctx)?;
            if let Some(ref pd) = pd_str {
                if dev.id != *pd {
                    return Err(DbApiErr::missing());
                }
            }
            Ok(dev.id)
        })
    })
    .map_err(|e| e.into_pyerr(py))
}

pub fn native_ac_hint(
    py: Python<'_>,
    websocket: &Bound<'_, PyAny>,
    device_id: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> {
    let ctx = ReqCtx::extract(py, websocket)?;
    let did_str = device_id.str()?.extract::<String>()?;
    let (ver, marker, count) = py
        .detach(move || -> Result<(i64, Option<i64>, i64), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                if device.id != did_str {
                    return Err(DbApiErr::missing());
                }
                let ver = tx
                    .query_scalar_i64(
                        "SELECT current_version FROM policies WHERE child_id = ?1",
                        &[SqlParam::Str(&device.child_id)],
                    )?
                    .ok_or_else(DbApiErr::missing)?;
                let marker = tx.query_scalar_i64(
                    "SELECT MAX(created_at) FROM outbox WHERE target = ?1 AND topic = 'agent.command'",
                    &[SqlParam::Str(&device.id)],
                )?;
                let count = match marker {
                    Some(m) => tx
                        .query_scalar_i64(
                            "SELECT COUNT(*) FROM outbox \
                             WHERE target = ?1 AND topic = 'agent.command' AND created_at = ?2",
                            &[SqlParam::Str(&device.id), SqlParam::Int(m)],
                        )?
                        .unwrap_or(0),
                    None => 0,
                };
                Ok((ver, marker, count))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    Ok((
        ver.into_pyobject(py)?.into_any().unbind(),
        match marker {
            Some(m) => m.into_pyobject(py)?.into_any().unbind(),
            None => py.None(),
        },
        count.into_pyobject(py)?.into_any().unbind(),
    ))
}

fn command_row_json(r: &crate::sqlite_native::SqlRow, override_status: Option<&str>) -> JsonVal {
    j_obj([
        ("id", JsonVal::Str(r.str_at(0).to_string())),
        ("device_id", JsonVal::Str(r.str_at(1).to_string())),
        ("child_id", JsonVal::Str(r.str_at(2).to_string())),
        ("kind", JsonVal::Str(r.str_at(3).to_string())),
        ("created_at", JsonVal::Int(r.i64_at(4))),
        ("expires_at", JsonVal::Int(r.i64_at(5))),
        (
            "status",
            JsonVal::Str(override_status.unwrap_or_else(|| r.str_at(6)).to_string()),
        ),
        ("result", j_opt_str(r.opt_str(7).map(|s| s.to_string()))),
        ("applied_at", j_opt_i64(r.opt_i64(8))),
    ])
}

fn request_row_json(r: &crate::sqlite_native::SqlRow) -> JsonVal {
    j_obj([
        ("id", JsonVal::Str(r.str_at(0).to_string())),
        ("kind", JsonVal::Str(r.str_at(1).to_string())),
        ("domain", j_opt_str(r.opt_str(2).map(|s| s.to_string()))),
        ("status", JsonVal::Str(r.str_at(3).to_string())),
        ("feedback", j_opt_str(r.opt_str(4).map(|s| s.to_string()))),
        ("created_at", JsonVal::Int(r.i64_at(5))),
    ])
}

struct HeartbeatData {
    boot_id: String,
    sequence: i64,
    policy_version: i64,
    agent_state: String,
    tray_present: bool,
    queued_events: i64,
    quota_used_sec: Option<i64>,
}

pub fn native_ac_control(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    heartbeat: bool,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let body_did = body.getattr("device_id")?.str()?.extract::<String>()?;
    let nonce: String = body.getattr("nonce")?.extract()?;
    let hb_data = if heartbeat {
        Some(HeartbeatData {
            boot_id: body.getattr("boot_id")?.str()?.extract::<String>()?,
            sequence: body.getattr("sequence")?.extract()?,
            policy_version: body.getattr("policy_version")?.extract()?,
            agent_state: body.getattr("agent_state")?.extract()?,
            tray_present: body.getattr("tray_present")?.is_truthy()?,
            queued_events: body.getattr("queued_events")?.extract()?,
            quota_used_sec: body.getattr("quota_used_sec")?.extract()?,
        })
    } else {
        None
    };

    let (cid, val) = py
        .detach(move || -> Result<(String, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
            if dev_auth.id != body_did {
                return Err(DbApiErr::missing());
            }
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                if heartbeat { "heartbeat" } else { "agent-control" },
                &dev_auth.id,
                if heartbeat { 6 } else { 45 },
                60,
                ctx.now,
            )?;

            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                if let Some(ref hb) = hb_data {
                    let existing = tx.query_one(
                        "SELECT boot_id, sequence, last_heartbeat FROM agent_presence WHERE device_id = ?1",
                        &[SqlParam::Str(&device.id)],
                    )?;
                    let prev_hb = match existing {
                        Some(r) => {
                            let r_boot = r.str_at(0);
                            let r_seq = r.i64_at(1);
                            if r_boot == hb.boot_id && hb.sequence <= r_seq {
                                return Err(DbApiErr::api(
                                    409,
                                    "stale_heartbeat",
                                    "Nhịp tim đã được xử lý hoặc đến sai thứ tự.",
                                ));
                            }
                            if r_boot == hb.boot_id {
                                Some(r.i64_at(2))
                            } else {
                                None
                            }
                        }
                        None => None,
                    };
                    tx.execute(
                        "INSERT INTO agent_presence \
                         (device_id, last_heartbeat, previous_heartbeat, boot_id, sequence, \
                          policy_version, agent_state, tray_present, queued_events, quota_used_sec) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
                         ON CONFLICT(device_id) DO UPDATE SET \
                           last_heartbeat = excluded.last_heartbeat, \
                           previous_heartbeat = excluded.previous_heartbeat, \
                           boot_id = excluded.boot_id, \
                           sequence = excluded.sequence, \
                           policy_version = excluded.policy_version, \
                           agent_state = excluded.agent_state, \
                           tray_present = excluded.tray_present, \
                           queued_events = excluded.queued_events, \
                           quota_used_sec = excluded.quota_used_sec",
                        &[
                            SqlParam::Str(&device.id),
                            SqlParam::Int(ctx.now),
                            SqlParam::from(prev_hb),
                            SqlParam::Str(&hb.boot_id),
                            SqlParam::Int(hb.sequence),
                            SqlParam::Int(hb.policy_version),
                            SqlParam::Str(&hb.agent_state),
                            SqlParam::from(hb.tray_present),
                            SqlParam::Int(hb.queued_events),
                            SqlParam::from(hb.quota_used_sec),
                        ],
                    )?;
                    tx.execute(
                        "UPDATE devices SET last_seen = ?1 WHERE id = ?2",
                        &[SqlParam::Int(ctx.now), SqlParam::Str(&device.id)],
                    )?;
                }

                tx.execute(
                    "UPDATE agent_commands SET status = 'expired', result = 'expired' \
                     WHERE device_id = ?1 AND status IN ('pending', 'delivered') AND expires_at <= ?2",
                    &[SqlParam::Str(&device.id), SqlParam::Int(ctx.now)],
                )?;

                let waiting = tx.query_all(
                    "SELECT id, device_id, child_id, kind, created_at, expires_at, status, result, applied_at \
                     FROM agent_commands \
                     WHERE device_id = ?1 AND status IN ('pending', 'delivered') \
                     ORDER BY created_at",
                    &[SqlParam::Str(&device.id)],
                )?;
                let mut cmds = Vec::with_capacity(waiting.len());
                if !waiting.is_empty() {
                    tx.execute(
                        "UPDATE agent_commands SET status = 'delivered' \
                         WHERE device_id = ?1 AND status = 'pending'",
                        &[SqlParam::Str(&device.id)],
                    )?;
                    for r in &waiting {
                        cmds.push(command_row_json(r, Some("delivered")));
                    }
                }

                let latest_ver = tx
                    .query_scalar_i64(
                        "SELECT current_version FROM policies WHERE child_id = ?1",
                        &[SqlParam::Str(&device.child_id)],
                    )?
                    .ok_or_else(DbApiErr::missing)?;
                let tz_row = tx
                    .query_one(
                        "SELECT timezone FROM children WHERE id = ?1",
                        &[SqlParam::Str(&device.child_id)],
                    )?
                    .ok_or_else(DbApiErr::missing)?;
                let tz = tz_row.str_at(0).to_string();
                let bonus = bonus_seconds_conn(tx, &device.child_id, &tz, ctx.now)?;
                let pause_u = pause_until_conn(tx, &device.child_id, ctx.now)?;

                Ok((
                    device.child_id,
                    j_obj([
                        ("device_id", JsonVal::Str(device.id)),
                        ("credential_epoch", JsonVal::Int(device.credential_epoch)),
                        ("nonce", JsonVal::Str(nonce)),
                        ("server_time", JsonVal::Int(ctx.now)),
                        ("latest_version", JsonVal::Int(latest_ver)),
                        ("bonus_seconds_today", JsonVal::Int(bonus)),
                        ("pause_until", JsonVal::Int(pause_u)),
                        ("commands", JsonVal::Array(cmds)),
                    ]),
                ))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    if heartbeat {
        crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    }
    json_to_py_dict(py, val)
}

#[inline]
fn is_legacy_agent_subject(s: &str) -> bool {
    matches!(
        s,
        "OpenGuardKids"
            | "screen_time"
            | "schedule"
            | "eye_break"
            | "parent_command"
            | "child_request"
    )
}

pub fn native_ac_batch_events(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let batch_id_py = body.getattr("batch_id")?;
    let batch_str = batch_id_py.str()?.extract::<String>()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;

    let mut events_json: Vec<JsonVal> = Vec::new();
    for ev in body.getattr("events")?.try_iter()? {
        let d = ev?.call_method("model_dump", (), Some(&dk))?;
        events_json.push(JsonVal::from_py(&d)?);
    }
    let count = events_json.len();

    let notify = py
        .detach(move || -> Result<Option<String>, DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                "agent-events",
                &dev_auth.id,
                60,
                60,
                ctx.now,
            )?;

            let canon = JsonVal::Array(events_json.clone())
                .to_jcs_bytes()
                .map_err(DbApiErr::Value)?;
            let request_hash = sha256_hex(&canon);
            let receipt_key =
                sha256_hex(format!("agent-events/{}/{batch_str}", dev_auth.id).as_bytes());

            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                if let Some(ex) = tx.query_one(
                    "SELECT request_hash FROM operation_receipts WHERE scope = ?1",
                    &[SqlParam::Str(&receipt_key)],
                )? {
                    if ex.str_at(0) != request_hash {
                        return Err(DbApiErr::conflict());
                    }
                    return Ok(None);
                }

                let mut valid_revs: HashSet<String> = HashSet::new();
                for ev in &events_json {
                    if let Some(pid) = ev.get("policy_id").and_then(|v| v.as_str()) {
                        if !valid_revs.contains(pid) {
                            if tx
                                .query_one(
                                    "SELECT id FROM policy_versions WHERE child_id = ?1 AND id = ?2",
                                    &[SqlParam::Str(&device.child_id), SqlParam::Str(pid)],
                                )?
                                .is_some()
                            {
                                valid_revs.insert(pid.to_string());
                            }
                        }
                    }
                }

                let mut max_ts = i64::MIN;
                let mut has_block = false;
                let mut parsed_rows: Vec<(i64, &str, &str, &str, &str, i64, &str)> =
                    Vec::with_capacity(events_json.len());
                for ev in &events_json {
                    let edev = ev.get("device_id").and_then(|v| v.as_str()).unwrap_or("");
                    let ecid = ev.get("child_id").and_then(|v| v.as_str()).unwrap_or("");
                    let epid = ev.get("policy_id").and_then(|v| v.as_str()).unwrap_or("");
                    let ets = ev.get("ts").and_then(|v| v.as_i64()).unwrap_or(0);
                    let etype = ev.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    let raw_subj = ev.get("subject").and_then(|v| v.as_str()).unwrap_or("");
                    let dur = ev.get("duration_sec").and_then(|v| v.as_i64()).unwrap_or(0);

                    if edev != device.id
                        || ecid != device.child_id
                        || !valid_revs.contains(epid)
                        || ets > ctx.now + 30
                        || ets <= ctx.now - 90 * 86400
                    {
                        return Err(DbApiErr::api(
                            422,
                            "event_scope",
                            "Sự kiện ngoài phạm vi hoặc thời hạn.",
                        ));
                    }
                    if ets > max_ts {
                        max_ts = ets;
                    }
                    let subj = if is_legacy_agent_subject(raw_subj) {
                        AGENT_APP_NAME
                    } else {
                        raw_subj
                    };
                    if etype == "blocked_app" || etype == "blocked_domain" {
                        has_block = true;
                    }
                    parsed_rows.push((ets, edev, ecid, etype, subj, dur, epid));
                }

                for (ets, edev, ecid, etype, subj, dur, epid) in parsed_rows {
                    tx.execute(
                        "INSERT INTO events (ts, device_id, child_id, type, subject, duration_sec, policy_id) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        &[
                            SqlParam::Int(ets),
                            SqlParam::Str(edev),
                            SqlParam::Str(ecid),
                            SqlParam::Str(etype),
                            SqlParam::Str(subj),
                            SqlParam::Int(dur),
                            SqlParam::Str(epid),
                        ],
                    )?;
                }

                let cnt_str = count.to_string();
                tx.execute(
                    "INSERT INTO operation_receipts (scope, request_hash, result_ref, expires_at) \
                     VALUES (?1, ?2, ?3, ?4)",
                    &[
                        SqlParam::Str(&receipt_key),
                        SqlParam::Str(&request_hash),
                        SqlParam::Str(&cnt_str),
                        SqlParam::Int(max_ts + 90 * 86400),
                    ],
                )?;
                tx.execute(
                    "INSERT INTO event_deliveries (scope, device_id) VALUES (?1, ?2)",
                    &[SqlParam::Str(&receipt_key), SqlParam::Str(&device.id)],
                )?;
                Ok(if has_block { Some(device.child_id) } else { None })
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;

    if let Some(cid) = notify {
        crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    }
    let out = PyDict::new(py);
    out.set_item("batch_id", batch_id_py)?;
    out.set_item("accepted", count)?;
    Ok(out.unbind())
}

pub fn native_ac_agent_status(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let did = device_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let device = owned_device_conn(tx, &actor, &did)?;
                if device.status != "active" {
                    return Err(DbApiErr::missing());
                }
                let row = tx.query_one(
                    "SELECT last_heartbeat, previous_heartbeat, boot_id, sequence, \
                            policy_version, agent_state, tray_present, queued_events, quota_used_sec \
                     FROM agent_presence WHERE device_id = ?1",
                    &[SqlParam::Str(&device.id)],
                )?;
                let Some(r) = row else {
                    return Err(DbApiErr::missing());
                };
                Ok(j_obj([
                    ("last_heartbeat", JsonVal::Int(r.i64_at(0))),
                    ("previous_heartbeat", j_opt_i64(r.opt_i64(1))),
                    ("boot_id", JsonVal::Str(r.str_at(2).to_string())),
                    ("sequence", JsonVal::Int(r.i64_at(3))),
                    ("policy_version", JsonVal::Int(r.i64_at(4))),
                    ("agent_state", JsonVal::Str(r.str_at(5).to_string())),
                    ("tray_present", JsonVal::Bool(r.i64_at(6) != 0)),
                    ("queued_events", JsonVal::Int(r.i64_at(7))),
                    ("quota_used_sec", j_opt_i64(r.opt_i64(8))),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_ac_issue_command(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let op_id = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let body_did = body.getattr("device_id")?.str()?.extract::<String>()?;
    let kind: String = body.getattr("kind")?.extract()?;
    let ttl: i64 = body.getattr("ttl_seconds")?.extract()?;
    let is_credit = kind == "add_15_minutes";

    let (cid, val) = py
        .detach(move || -> Result<(String, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let device = owned_device_conn(tx, &actor, &body_did)?;
                if device.status != "active" {
                    return Err(DbApiErr::missing());
                }
                if let Some(ex) = tx.query_one(
                    "SELECT id, device_id, child_id, kind, created_at, expires_at, status, result, applied_at, actor, ttl_seconds \
                     FROM agent_commands WHERE id = ?1",
                    &[SqlParam::Str(&op_id)],
                )? {
                    if ex.str_at(9) != actor.user_id
                        || ex.str_at(1) != device.id
                        || ex.str_at(3) != kind
                        || ex.i64_at(10) != ttl
                    {
                        return Err(DbApiErr::conflict());
                    }
                    return Ok((device.child_id, command_row_json(&ex, None)));
                }
                if !is_credit {
                    tx.execute(
                        "UPDATE agent_commands SET status = 'expired', result = 'superseded' \
                         WHERE device_id = ?1 AND kind IN ('lock_now', 'unlock') \
                           AND status IN ('pending', 'delivered')",
                        &[SqlParam::Str(&device.id)],
                    )?;
                }
                let exp = ctx.now + ttl;
                tx.execute(
                    "INSERT INTO agent_commands \
                     (id, actor, device_id, child_id, kind, ttl_seconds, created_at, expires_at, status) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending')",
                    &[
                        SqlParam::Str(&op_id),
                        SqlParam::Str(&actor.user_id),
                        SqlParam::Str(&device.id),
                        SqlParam::Str(&device.child_id),
                        SqlParam::Str(&kind),
                        SqlParam::Int(ttl),
                        SqlParam::Int(ctx.now),
                        SqlParam::Int(exp),
                    ],
                )?;
                if is_credit {
                    quota_reward_conn(
                        tx,
                        &device.child_id,
                        900,
                        &format!("command/{op_id}"),
                        ctx.now,
                    )?;
                    notify_child_conn(tx, &device.child_id, ctx.now)?;
                } else {
                    let oid = new_uuid_sync()?;
                    tx.execute(
                        "INSERT INTO outbox (id, topic, target, payload, created_at) \
                         VALUES (?1, 'agent.command', ?2, '{}', ?3)",
                        &[
                            SqlParam::Str(&oid),
                            SqlParam::Str(&device.id),
                            SqlParam::Int(ctx.now),
                        ],
                    )?;
                }
                let anew = j_obj([
                    ("kind", JsonVal::Str(kind.clone())),
                    ("expires_at", JsonVal::Int(exp)),
                    ("device_id", JsonVal::Str(device.id.clone())),
                ]);
                audit_conn(
                    tx,
                    &ctx,
                    &actor.user_id,
                    "agent.command_created",
                    &op_id,
                    Some(&device.child_id),
                    None,
                    Some(&anew),
                )?;
                let view = j_obj([
                    ("id", JsonVal::Str(op_id)),
                    ("device_id", JsonVal::Str(device.id)),
                    ("child_id", JsonVal::Str(device.child_id.clone())),
                    ("kind", JsonVal::Str(kind)),
                    ("created_at", JsonVal::Int(ctx.now)),
                    ("expires_at", JsonVal::Int(exp)),
                    ("status", JsonVal::Str("pending".to_string())),
                    ("result", JsonVal::Null),
                    ("applied_at", JsonVal::Null),
                ]);
                Ok((device.child_id, view))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    if is_credit {
        crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    }
    json_to_py_dict(py, val)
}

pub fn native_ac_get_command(
    py: Python<'_>,
    command_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cmd_str = command_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), false, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let row = tx.query_one(
                    "SELECT ac.id, ac.device_id, ac.child_id, ac.kind, ac.created_at, ac.expires_at, \
                            ac.status, ac.result, ac.applied_at \
                     FROM agent_commands ac \
                     JOIN children c ON c.id = ac.child_id \
                     WHERE ac.id = ?1 AND c.lifecycle = 'active' AND c.parent_id = ?2",
                    &[SqlParam::Str(&cmd_str), SqlParam::Str(&actor.user_id)],
                )?;
                let Some(r) = row else {
                    return Err(DbApiErr::missing());
                };
                let st = r.str_at(6);
                let exp = r.i64_at(5);
                if (st == "pending" || st == "delivered") && exp <= ctx.now {
                    tx.execute(
                        "UPDATE agent_commands SET status = 'expired', result = 'expired' WHERE id = ?1",
                        &[SqlParam::Str(&cmd_str)],
                    )?;
                    return Ok(j_obj([
                        ("id", JsonVal::Str(r.str_at(0).to_string())),
                        ("device_id", JsonVal::Str(r.str_at(1).to_string())),
                        ("child_id", JsonVal::Str(r.str_at(2).to_string())),
                        ("kind", JsonVal::Str(r.str_at(3).to_string())),
                        ("created_at", JsonVal::Int(r.i64_at(4))),
                        ("expires_at", JsonVal::Int(exp)),
                        ("status", JsonVal::Str("expired".to_string())),
                        ("result", JsonVal::Str("expired".to_string())),
                        ("applied_at", j_opt_i64(r.opt_i64(8))),
                    ]));
                }
                Ok(command_row_json(&r, None))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_ac_acknowledge_command(
    py: Python<'_>,
    command_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cmd_str = command_id.str()?.extract::<String>()?;
    let b_res: String = body.getattr("result")?.extract()?;

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                "command-ack",
                &dev_auth.id,
                60,
                60,
                ctx.now,
            )?;
            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let row = tx.query_one(
                    "SELECT id, device_id, child_id, kind, created_at, expires_at, status, result, applied_at \
                     FROM agent_commands WHERE id = ?1",
                    &[SqlParam::Str(&cmd_str)],
                )?;
                let Some(r) = row else {
                    return Err(DbApiErr::missing());
                };
                if r.str_at(1) != device.id {
                    return Err(DbApiErr::missing());
                }
                let mut status = r.str_at(6).to_string();
                let mut result = r.opt_str(7).map(|s| s.to_string());
                let mut applied_at = r.opt_i64(8);
                if status == "delivered" {
                    if r.i64_at(5) <= ctx.now {
                        status = "expired".to_string();
                        result = Some("expired".to_string());
                        tx.execute(
                            "UPDATE agent_commands SET status = 'expired', result = 'expired' WHERE id = ?1",
                            &[SqlParam::Str(&cmd_str)],
                        )?;
                    } else {
                        status = b_res.clone();
                        result = Some(b_res.clone());
                        applied_at = if b_res == "applied" { Some(ctx.now) } else { None };
                        tx.execute(
                            "UPDATE agent_commands SET status = ?1, result = ?2, applied_at = ?3 WHERE id = ?4",
                            &[
                                SqlParam::Str(&status),
                                SqlParam::Str(&b_res),
                                SqlParam::from(applied_at),
                                SqlParam::Str(&cmd_str),
                            ],
                        )?;
                        let anew = j_obj([("result", JsonVal::Str(b_res))]);
                        audit_conn(
                            tx,
                            &ctx,
                            &device.id,
                            "agent.command_result",
                            &cmd_str,
                            Some(&device.child_id),
                            None,
                            Some(&anew),
                        )?;
                    }
                }
                Ok(j_obj([
                    ("id", JsonVal::Str(r.str_at(0).to_string())),
                    ("device_id", JsonVal::Str(r.str_at(1).to_string())),
                    ("child_id", JsonVal::Str(r.str_at(2).to_string())),
                    ("kind", JsonVal::Str(r.str_at(3).to_string())),
                    ("created_at", JsonVal::Int(r.i64_at(4))),
                    ("expires_at", JsonVal::Int(r.i64_at(5))),
                    ("status", JsonVal::Str(status)),
                    ("result", j_opt_str(result)),
                    ("applied_at", j_opt_i64(applied_at)),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_ac_transparency(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            if ctx.has_auth_header() {
                let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
                rate_check_conn(
                    &mut conn,
                    &ctx.master_key,
                    "agent-transparency",
                    &dev_auth.id,
                    20,
                    60,
                    ctx.now,
                )?;
            }
            conn.read_tx(|tx| {
                let child = child_context_conn(tx, &ctx, &cid)?;
                let rev_rows = tx.query_all(
                    "SELECT version, created_at FROM policy_versions \
                     WHERE child_id = ?1 AND created_at > ?2 \
                     ORDER BY version DESC LIMIT 50",
                    &[
                        SqlParam::Str(&child.id),
                        SqlParam::Int(ctx.now - 90 * 86400),
                    ],
                )?;
                let mut revs = Vec::with_capacity(rev_rows.len());
                for r in rev_rows {
                    revs.push(JsonVal::Array(vec![
                        JsonVal::Int(r.i64_at(0)),
                        JsonVal::Int(r.i64_at(1)),
                    ]));
                }
                let data = full_report_conn(tx, &child, ctx.now, None, false)?;
                let mut app_usage = Vec::new();
                if let Some(days) = data.get("days").and_then(|v| v.as_array()) {
                    for dr in days {
                        app_usage.push(j_obj([
                            ("day", dr.get("day").cloned().unwrap_or(JsonVal::Null)),
                            (
                                "app_seconds",
                                dr.get("used_sec").cloned().unwrap_or(JsonVal::Int(0)),
                            ),
                        ]));
                    }
                }
                let mut rep_sub = BTreeMap::new();
                for k in [
                    "today",
                    "today_apps",
                    "today_categories",
                    "recent_blocks",
                    "timezone",
                    "policy_version",
                ] {
                    rep_sub.insert(k.to_string(), data.get(k).cloned().unwrap_or(JsonVal::Null));
                }
                let bonus = bonus_seconds_conn(tx, &child.id, &child.timezone, ctx.now)?;
                Ok(j_obj([
                    ("revisions", JsonVal::Array(revs)),
                    ("app_usage", JsonVal::Array(app_usage)),
                    ("bonus_seconds_today", JsonVal::Int(bonus)),
                    ("report", JsonVal::Object(rep_sub)),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

fn save_request_conn(
    tx: &mut SqlConn,
    ctx: &ReqCtx,
    child_id: &str,
    device_id: Option<&str>,
    op_str: &str,
    kind: &str,
    domain: Option<&str>,
    actor_id: &str,
) -> Result<JsonVal, DbApiErr> {
    if let Some(r) = tx.query_one(
        "SELECT id, kind, domain, status, feedback, created_at, child_id, device_id \
         FROM agent_child_requests WHERE id = ?1",
        &[SqlParam::Str(op_str)],
    )? {
        if r.str_at(6) != child_id
            || r.opt_str(7) != device_id
            || r.str_at(1) != kind
            || r.opt_str(2) != domain
        {
            return Err(DbApiErr::conflict());
        }
        return Ok(request_row_json(&r));
    }
    tx.execute(
        "INSERT INTO agent_child_requests (id, device_id, child_id, kind, domain, status, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)",
        &[
            SqlParam::Str(op_str),
            SqlParam::from(device_id),
            SqlParam::Str(child_id),
            SqlParam::Str(kind),
            SqlParam::from(domain),
            SqlParam::Int(ctx.now),
        ],
    )?;
    let anew = j_obj([("kind", JsonVal::Str(kind.to_string()))]);
    audit_conn(
        tx,
        ctx,
        actor_id,
        "agent.request_created",
        op_str,
        Some(child_id),
        None,
        Some(&anew),
    )?;
    Ok(j_obj([
        ("id", JsonVal::Str(op_str.to_string())),
        ("kind", JsonVal::Str(kind.to_string())),
        ("domain", j_opt_str(domain.map(|s| s.to_string()))),
        ("status", JsonVal::Str("pending".to_string())),
        ("feedback", JsonVal::Null),
        ("created_at", JsonVal::Int(ctx.now)),
    ]))
}

pub fn native_ac_submit_child_view(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let kind: String = body.getattr("kind")?.extract()?;
    let domain: Option<String> = body.getattr("domain")?.extract()?;

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            let scope = conn.read_tx::<_, DbApiErr, _>(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["child-view"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                Ok(owned_child_conn(tx, &actor, &cid)?.id)
            })?;
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                "browser-child-request",
                &scope,
                10,
                60,
                ctx.now,
            )?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["child-view"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                save_request_conn(
                    tx,
                    &ctx,
                    &child.id,
                    None,
                    &op_str,
                    &kind,
                    domain.as_deref(),
                    &actor.user_id,
                )
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(child_id))?;
    json_to_py_dict(py, val)
}

pub fn native_ac_submit_request(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let kind: String = body.getattr("kind")?.extract()?;
    let domain: Option<String> = body.getattr("domain")?.extract()?;

    let (cid, val) = py
        .detach(move || -> Result<(String, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
            rate_check_conn(
                &mut conn,
                &ctx.master_key,
                "agent-request",
                &dev_auth.id,
                10,
                60,
                ctx.now,
            )?;
            conn.immediate_tx(|tx| {
                let device = auth_device_conn(tx, &ctx)?;
                let view = save_request_conn(
                    tx,
                    &ctx,
                    &device.child_id,
                    Some(&device.id),
                    &op_str,
                    &kind,
                    domain.as_deref(),
                    &device.id,
                )?;
                Ok((device.child_id, view))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    json_to_py_dict(py, val)
}

pub fn native_ac_request_history(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    limit: i64,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            if ctx.has_auth_header() {
                let dev_auth = conn.read_tx(|tx| auth_device_conn(tx, &ctx))?;
                rate_check_conn(
                    &mut conn,
                    &ctx.master_key,
                    "agent-request-history",
                    &dev_auth.id,
                    20,
                    60,
                    ctx.now,
                )?;
            }
            conn.read_tx(|tx| {
                let child = child_context_conn(tx, &ctx, &cid)?;
                let rows = tx.query_all(
                    "SELECT id, kind, domain, status, feedback, created_at \
                     FROM agent_child_requests \
                     WHERE child_id = ?1 ORDER BY created_at DESC, id DESC LIMIT ?2",
                    &[SqlParam::Str(&child.id), SqlParam::Int(limit)],
                )?;
                let items = rows.iter().map(request_row_json).collect();
                Ok(j_obj([("items", JsonVal::Array(items))]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_ac_review_request(
    py: Python<'_>,
    request_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let req_str = request_id.str()?.extract::<String>()?;
    let b_status: String = body.getattr("status")?.extract()?;
    let b_feedback: Option<String> = body.getattr("feedback")?.extract()?;

    let (cid, val) = py
        .detach(move || -> Result<(String, JsonVal), DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            conn.immediate_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, Some(&["parent"]), true, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                let row = tx.query_one(
                    "SELECT r.id, r.kind, r.domain, r.status, r.feedback, r.created_at, r.child_id \
                     FROM agent_child_requests r \
                     JOIN children c ON c.id = r.child_id \
                     WHERE r.id = ?1 AND c.lifecycle = 'active' AND c.parent_id = ?2",
                    &[SqlParam::Str(&req_str), SqlParam::Str(&actor.user_id)],
                )?;
                let Some(r) = row else {
                    return Err(DbApiErr::missing());
                };
                let cid = r.str_at(6).to_string();
                let r_status = r.str_at(3);
                if r_status == "pending" {
                    tx.execute(
                        "UPDATE agent_child_requests SET status = ?1, feedback = ?2 WHERE id = ?3",
                        &[
                            SqlParam::Str(&b_status),
                            SqlParam::from(b_feedback.as_deref()),
                            SqlParam::Str(&req_str),
                        ],
                    )?;
                    if r.str_at(1) == "more_time" && b_status == "approved" {
                        quota_reward_conn(tx, &cid, 900, &format!("request/{req_str}"), ctx.now)?;
                        notify_child_conn(tx, &cid, ctx.now)?;
                    }
                    let old_d = j_obj([("status", JsonVal::Str("pending".to_string()))]);
                    let new_d = j_obj([("status", JsonVal::Str(b_status.clone()))]);
                    audit_conn(
                        tx,
                        &ctx,
                        &actor.user_id,
                        "agent.request_reviewed",
                        &req_str,
                        Some(&cid),
                        Some(&old_d),
                        Some(&new_d),
                    )?;
                    let view = j_obj([
                        ("id", JsonVal::Str(r.str_at(0).to_string())),
                        ("kind", JsonVal::Str(r.str_at(1).to_string())),
                        ("domain", j_opt_str(r.opt_str(2).map(|s| s.to_string()))),
                        ("status", JsonVal::Str(b_status)),
                        ("feedback", j_opt_str(b_feedback)),
                        ("created_at", JsonVal::Int(r.i64_at(5))),
                    ]);
                    Ok((cid, view))
                } else {
                    let r_fb = r.opt_str(4).map(|s| s.to_string());
                    if r_status != b_status || r_fb != b_feedback {
                        return Err(DbApiErr::conflict());
                    }
                    Ok((cid, request_row_json(&r)))
                }
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    json_to_py_dict(py, val)
}

// ---------------------------------------------------------------------------
// 4. Resources, Devices & Auth Hot Read Routes (0 GIL)
// ---------------------------------------------------------------------------

pub fn native_auth_me(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor = auth_browser_conn(tx, &ctx, None, false, true)?
                    .ok_or_else(DbApiErr::unauthorized)?;
                Ok(j_obj([
                    ("user_id", JsonVal::Str(actor.user_id)),
                    ("role", JsonVal::Str(actor.session_role)),
                    ("child_scope_id", j_opt_str(actor.child_scope_id)),
                    ("expires_at", JsonVal::Str(utc_text_from_ts(actor.expires_at))),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_res_children(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    cursor: Option<&Bound<'_, PyAny>>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cur_opt = match cursor {
        Some(c) if !c.is_none() => Some(c.str()?.extract::<String>()?),
        _ => None,
    };
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let lim1 = (limit + 1) as i64;
                let rows = if actor.session_role == "parent" {
                    if let Some(ref cur) = cur_opt {
                        tx.query_all(
                            "SELECT id, nickname, age_band, timezone, lifecycle FROM children \
                             WHERE lifecycle = 'active' AND parent_id = ?1 AND id > ?2 \
                             ORDER BY id LIMIT ?3",
                            &[
                                SqlParam::Str(&actor.user_id),
                                SqlParam::Str(cur),
                                SqlParam::Int(lim1),
                            ],
                        )?
                    } else {
                        tx.query_all(
                            "SELECT id, nickname, age_band, timezone, lifecycle FROM children \
                             WHERE lifecycle = 'active' AND parent_id = ?1 \
                             ORDER BY id LIMIT ?2",
                            &[SqlParam::Str(&actor.user_id), SqlParam::Int(lim1)],
                        )?
                    }
                } else {
                    let scope = actor.child_scope_id.as_deref().unwrap_or("");
                    if let Some(ref cur) = cur_opt {
                        tx.query_all(
                            "SELECT id, nickname, age_band, timezone, lifecycle FROM children \
                             WHERE lifecycle = 'active' AND id = ?1 AND id > ?2 \
                             ORDER BY id LIMIT ?3",
                            &[SqlParam::Str(scope), SqlParam::Str(cur), SqlParam::Int(lim1)],
                        )?
                    } else {
                        tx.query_all(
                            "SELECT id, nickname, age_band, timezone, lifecycle FROM children \
                             WHERE lifecycle = 'active' AND id = ?1 \
                             ORDER BY id LIMIT ?2",
                            &[SqlParam::Str(scope), SqlParam::Int(lim1)],
                        )?
                    }
                };
                let take_n = rows.len().min(limit);
                let mut items = Vec::with_capacity(take_n);
                for r in &rows[..take_n] {
                    items.push(serialize_child_json(&NativeChild {
                        id: r.str_at(0).to_string(),
                        nickname: r.str_at(1).to_string(),
                        age_band: r.str_at(2).to_string(),
                        timezone: r.str_at(3).to_string(),
                        lifecycle: r.str_at(4).to_string(),
                    }));
                }
                let next_cursor = if rows.len() > limit {
                    JsonVal::Str(rows[limit - 1].str_at(0).to_string())
                } else {
                    JsonVal::Null
                };
                Ok(j_obj([
                    ("items", JsonVal::Array(items)),
                    ("next_cursor", next_cursor),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_res_get_child(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                Ok(serialize_child_json(&child))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_res_read_policy(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
    version: Option<i64>,
) -> PyResult<Py<PyAny>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;

    if ctx.has_auth_header() {
        if version.is_some() {
            return Err(make_api_error(
                py,
                400,
                "current_policy_only",
                "Thiết bị chỉ được tải phiên bản hiện hành.",
                None,
            ));
        }
        enum DevPolOutcome {
            NotModified(String),
            Body(String, JsonVal),
        }
        let outcome = py
            .detach(move || -> Result<DevPolOutcome, DbApiErr> {
                let mut conn = ctx.pool.checkout()?;
                conn.immediate_tx(|tx| {
                    let device = auth_device_conn(tx, &ctx)?;
                    if device.child_id != cid {
                        return Err(DbApiErr::missing());
                    }
                    let rev =
                        current_revision_conn(tx, &device.child_id)?.ok_or_else(DbApiErr::missing)?;
                    let (key_id, key_bytes) =
                        current_device_key_conn(tx, &ctx.master_key, &device.id, ctx.now)?
                            .ok_or_else(DbApiErr::missing)?;
                    tx.execute(
                        "UPDATE devices SET last_seen = ?1 WHERE id = ?2",
                        &[SqlParam::Int(ctx.now), SqlParam::Str(&device.id)],
                    )?;
                    let etag = format!("\"{}.{}.{}\"", rev.version, device.credential_epoch, key_id);
                    if ctx.if_none_match.as_deref() == Some(etag.as_str()) {
                        return Ok(DevPolOutcome::NotModified(etag));
                    }
                    let unsigned = j_obj([
                        ("schema_version", JsonVal::Int(1)),
                        ("device_id", JsonVal::Str(device.id)),
                        ("credential_epoch", JsonVal::Int(device.credential_epoch)),
                        ("key_id", JsonVal::Str(key_id)),
                        ("payload", rev.payload),
                    ]);
                    let sig = policy_sig_json(&key_bytes, &unsigned)?;
                    let mut env_map = match unsigned {
                        JsonVal::Object(m) => m,
                        _ => unreachable!(),
                    };
                    env_map.insert("mac".to_string(), JsonVal::Str(sig));
                    Ok(DevPolOutcome::Body(etag, JsonVal::Object(env_map)))
                })
            })
            .map_err(|e: DbApiErr| e.into_pyerr(py))?;

        return match outcome {
            DevPolOutcome::NotModified(etag) => {
                let hdrs = PyDict::new(py);
                hdrs.set_item("ETag", etag)?;
                let rkw = PyDict::new(py);
                rkw.set_item("status_code", 304i64)?;
                rkw.set_item("headers", hdrs)?;
                Ok(cached_response_cls(py)?.call((), Some(&rkw))?.unbind())
            }
            DevPolOutcome::Body(etag, env) => {
                response.getattr("headers")?.set_item("ETag", &etag)?;
                env.to_py(py)
            }
        };
    }

    enum BrowserPolOutcome {
        NotModified(String),
        Body(String, JsonVal),
    }
    let outcome = py
        .detach(move || -> Result<BrowserPolOutcome, DbApiErr> {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                let rev = match version {
                    None => current_revision_conn(tx, &child.id)?,
                    Some(v) => {
                        let row = tx.query_one(
                            "SELECT id, version, payload, digest, created_at, effective_at \
                             FROM policy_versions WHERE child_id = ?1 AND version = ?2",
                            &[SqlParam::Str(&child.id), SqlParam::Int(v)],
                        )?;
                        match row {
                            Some(r) => {
                                let payload =
                                    parse_json_val_relaxed(r.str_at(2).as_bytes())
                                        .map_err(|e| DbApiErr::Value(e.to_string()))?;
                                Some(NativeRevision {
                                    version: r.i64_at(1),
                                    payload,
                                    digest: r.str_at(3).to_string(),
                                })
                            }
                            None => None,
                        }
                    }
                };
                let rev = rev.ok_or_else(DbApiErr::missing)?;
                let etag = format!("\"{}\"", rev.version);
                if ctx.if_none_match.as_deref() == Some(etag.as_str()) {
                    return Ok(BrowserPolOutcome::NotModified(etag));
                }
                let body = j_obj([
                    ("digest", JsonVal::Str(rev.digest)),
                    ("payload", rev.payload),
                ]);
                Ok(BrowserPolOutcome::Body(etag, body))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;

    match outcome {
        BrowserPolOutcome::NotModified(etag) => {
            let hdrs = PyDict::new(py);
            hdrs.set_item("ETag", etag)?;
            let rkw = PyDict::new(py);
            rkw.set_item("status_code", 304i64)?;
            rkw.set_item("headers", hdrs)?;
            Ok(cached_response_cls(py)?.call((), Some(&rkw))?.unbind())
        }
        BrowserPolOutcome::Body(etag, body) => {
            response.getattr("headers")?.set_item("ETag", &etag)?;
            body.to_py(py)
        }
    }
}

pub fn native_res_policy_history(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    cursor: Option<i64>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                let lim1 = (limit + 1) as i64;
                let rows = if let Some(cur) = cursor {
                    tx.query_all(
                        "SELECT id, version, digest, created_at, effective_at \
                         FROM policy_versions WHERE child_id = ?1 AND version < ?2 \
                         ORDER BY version DESC LIMIT ?3",
                        &[
                            SqlParam::Str(&child.id),
                            SqlParam::Int(cur),
                            SqlParam::Int(lim1),
                        ],
                    )?
                } else {
                    tx.query_all(
                        "SELECT id, version, digest, created_at, effective_at \
                         FROM policy_versions WHERE child_id = ?1 \
                         ORDER BY version DESC LIMIT ?2",
                        &[SqlParam::Str(&child.id), SqlParam::Int(lim1)],
                    )?
                };
                let take_n = rows.len().min(limit);
                let mut items = Vec::with_capacity(take_n);
                for r in &rows[..take_n] {
                    items.push(j_obj([
                        ("policy_id", JsonVal::Str(r.str_at(0).to_string())),
                        ("version", JsonVal::Int(r.i64_at(1))),
                        ("digest", JsonVal::Str(r.str_at(2).to_string())),
                        ("created_at", JsonVal::Str(utc_text_from_ts(r.i64_at(3)))),
                        ("effective_at", JsonVal::Str(utc_text_from_ts(r.i64_at(4)))),
                    ]));
                }
                let next_cursor = if rows.len() > limit {
                    JsonVal::Int(rows[limit - 1].i64_at(1))
                } else {
                    JsonVal::Null
                };
                Ok(j_obj([
                    ("items", JsonVal::Array(items)),
                    ("next_cursor", next_cursor),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_res_acknowledge_policy(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid_str = child_id.str()?.extract::<String>()?;
    let body_ver: i64 = body.getattr("version")?.extract()?;
    let body_dig: String = body.getattr("digest")?.extract()?;
    let body_res: String = body.getattr("result")?.extract()?;

    py.detach(move || {
        let mut conn = ctx.pool.checkout()?;
        conn.immediate_tx(|tx| {
            let device = auth_device_conn(tx, &ctx)?;
            if device.child_id != cid_str {
                return Err(DbApiErr::missing());
            }
            let rev = tx.query_one(
                "SELECT id, version, digest FROM policy_versions WHERE child_id = ?1 AND version = ?2",
                &[SqlParam::Str(&device.child_id), SqlParam::Int(body_ver)],
            )?;
            let Some(r) = rev else {
                return Err(DbApiErr::api(
                    409,
                    "policy_ack_mismatch",
                    "Phiên bản hoặc digest xác nhận không khớp.",
                ));
            };
            if r.str_at(2) != body_dig {
                return Err(DbApiErr::api(
                    409,
                    "policy_ack_mismatch",
                    "Phiên bản hoặc digest xác nhận không khớp.",
                ));
            }
            let rev_id = r.str_at(0).to_string();
            let rev_ver = r.i64_at(1);
            if body_res == "applied" && device.current_policy_version < rev_ver {
                tx.execute(
                    "UPDATE devices SET last_seen = ?1, current_policy_version = ?2 WHERE id = ?3",
                    &[
                        SqlParam::Int(ctx.now),
                        SqlParam::Int(rev_ver),
                        SqlParam::Str(&device.id),
                    ],
                )?;
                let new_d = j_obj([("version", JsonVal::Int(rev_ver))]);
                audit_conn(
                    tx,
                    &ctx,
                    &device.id,
                    "policy.applied",
                    &rev_id,
                    Some(&device.child_id),
                    None,
                    Some(&new_d),
                )?;
            } else {
                tx.execute(
                    "UPDATE devices SET last_seen = ?1 WHERE id = ?2",
                    &[SqlParam::Int(ctx.now), SqlParam::Str(&device.id)],
                )?;
            }
            Ok(())
        })
    })
    .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    crate::server_http_auth::live_publish(request, Some(child_id))?;
    Ok(())
}

pub fn native_res_audit_history(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    cursor: Option<&Bound<'_, PyAny>>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid = child_id.str()?.extract::<String>()?;
    let cur_opt = match cursor {
        Some(c) if !c.is_none() => Some(c.str()?.extract::<String>()?),
        _ => None,
    };

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let child = owned_child_conn(tx, &actor, &cid)?;
                let is_child_view = actor.session_role == "child-view";
                let filter_sql = if is_child_view {
                    format!(" AND action IN {CHILD_AUDIT_ACTIONS_SQL}")
                } else {
                    String::new()
                };

                let anchor = if let Some(ref cur_id) = cur_opt {
                    let q = format!(
                        "SELECT timestamp, id FROM audit_logs WHERE child_id = ?1{filter_sql} AND id = ?2"
                    );
                    let r = tx
                        .query_dynamic(&q, &[SqlParam::Str(&child.id), SqlParam::Str(cur_id)])?
                        .into_iter()
                        .next();
                    let Some(ar) = r else {
                        return Err(DbApiErr::missing());
                    };
                    Some((ar.i64_at(0), ar.str_at(1).to_string()))
                } else {
                    None
                };

                let lim1 = (limit + 1) as i64;
                let rows = if let Some((ats, ref aid)) = anchor {
                    let q = format!(
                        "SELECT id, actor, action, target, timestamp, old_redacted, new_redacted, source_ip_cipher \
                         FROM audit_logs \
                         WHERE child_id = ?1{filter_sql} \
                           AND (timestamp < ?2 OR (timestamp = ?2 AND id < ?3)) \
                         ORDER BY timestamp DESC, id DESC LIMIT ?4"
                    );
                    tx.query_dynamic(
                        &q,
                        &[
                            SqlParam::Str(&child.id),
                            SqlParam::Int(ats),
                            SqlParam::Str(aid),
                            SqlParam::Int(lim1),
                        ],
                    )?
                } else {
                    let q = format!(
                        "SELECT id, actor, action, target, timestamp, old_redacted, new_redacted, source_ip_cipher \
                         FROM audit_logs \
                         WHERE child_id = ?1{filter_sql} \
                         ORDER BY timestamp DESC, id DESC LIMIT ?2"
                    );
                    tx.query_dynamic(&q, &[SqlParam::Str(&child.id), SqlParam::Int(lim1)])?
                };

                let take_n = rows.len().min(limit);
                let mut items = Vec::with_capacity(take_n);
                for r in &rows[..take_n] {
                    let rid = r.str_at(0).to_string();
                    let old_val = match r.opt_str(5) {
                        Some(s) => parse_json_val_relaxed(s.as_bytes())
                            .unwrap_or(JsonVal::Null),
                        None => JsonVal::Null,
                    };
                    let new_val = match r.opt_str(6) {
                        Some(s) => parse_json_val_relaxed(s.as_bytes())
                            .unwrap_or(JsonVal::Null),
                        None => JsonVal::Null,
                    };
                    let mut m = BTreeMap::new();
                    m.insert("id".to_string(), JsonVal::Str(rid.clone()));
                    m.insert("actor".to_string(), JsonVal::Str(r.str_at(1).to_string()));
                    m.insert("action".to_string(), JsonVal::Str(r.str_at(2).to_string()));
                    m.insert("target".to_string(), JsonVal::Str(r.str_at(3).to_string()));
                    m.insert(
                        "timestamp".to_string(),
                        JsonVal::Str(utc_text_from_ts(r.i64_at(4))),
                    );
                    m.insert("old".to_string(), old_val);
                    m.insert("new".to_string(), new_val);
                    if !is_child_view {
                        if let Some(cipher) = r.opt_blob(7).filter(|b| !b.is_empty()) {
                            let aad = format!("audit/{rid}/ip");
                            let plain = decrypt_aead_sync(&ctx.master_key, aad.as_bytes(), cipher)?;
                            let ip = String::from_utf8(plain)
                                .map_err(|_| DbApiErr::Value("Invalid UTF-8 IP".to_string()))?;
                            m.insert("source_ip".to_string(), JsonVal::Str(ip));
                        }
                    }
                    items.push(JsonVal::Object(m));
                }
                let next_cursor = if rows.len() > limit {
                    JsonVal::Str(rows[limit - 1].str_at(0).to_string())
                } else {
                    JsonVal::Null
                };
                Ok(j_obj([
                    ("items", JsonVal::Array(items)),
                    ("next_cursor", next_cursor),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_dev_list_devices(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    child_id: Option<&Bound<'_, PyAny>>,
    cursor: Option<&Bound<'_, PyAny>>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let cid_opt = match child_id {
        Some(c) if !c.is_none() => Some(c.str()?.extract::<String>()?),
        _ => None,
    };
    let cur_opt = match cursor {
        Some(c) if !c.is_none() => Some(c.str()?.extract::<String>()?),
        _ => None,
    };

    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let filter_cid = match cid_opt {
                    Some(ref cid) => Some(owned_child_conn(tx, &actor, cid)?.id),
                    None => None,
                };
                let lim1 = (limit + 1) as i64;
                let mut sql = String::from(
                    "SELECT d.id, d.child_id, d.status, d.enrolled_at, d.last_seen, \
                            d.current_policy_version, d.credential_epoch \
                     FROM devices d JOIN children c ON d.child_id = c.id \
                     WHERE c.lifecycle = 'active'",
                );
                let mut params_owned: Vec<String> = Vec::new();
                if actor.session_role == "parent" {
                    sql.push_str(" AND c.parent_id = ?");
                    params_owned.push(actor.user_id.clone());
                } else {
                    sql.push_str(" AND c.id = ?");
                    params_owned.push(actor.child_scope_id.clone().unwrap_or_default());
                }
                if let Some(ref fcid) = filter_cid {
                    sql.push_str(" AND d.child_id = ?");
                    params_owned.push(fcid.clone());
                }
                if let Some(ref cur) = cur_opt {
                    sql.push_str(" AND d.id > ?");
                    params_owned.push(cur.clone());
                }
                sql.push_str(" ORDER BY d.id LIMIT ?");
                let mut sparams: Vec<SqlParam<'_>> =
                    params_owned.iter().map(|s| SqlParam::Str(s.as_str())).collect();
                sparams.push(SqlParam::Int(lim1));
                let rows = tx.query_dynamic(&sql, &sparams)?;

                let take_n = rows.len().min(limit);
                let mut items = Vec::with_capacity(take_n);
                for r in &rows[..take_n] {
                    items.push(serialize_device_json(&NativeDevice {
                        id: r.str_at(0).to_string(),
                        child_id: r.str_at(1).to_string(),
                        status: r.str_at(2).to_string(),
                        enrolled_at: r.i64_at(3),
                        last_seen: r.opt_i64(4),
                        current_policy_version: r.i64_at(5),
                        credential_epoch: r.i64_at(6),
                    }));
                }
                let next_cursor = if rows.len() > limit {
                    JsonVal::Str(rows[limit - 1].str_at(0).to_string())
                } else {
                    JsonVal::Null
                };
                Ok(j_obj([
                    ("items", JsonVal::Array(items)),
                    ("next_cursor", next_cursor),
                ]))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

pub fn native_dev_get_device(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ctx = ReqCtx::extract(py, request)?;
    let did = device_id.str()?.extract::<String>()?;
    let val = py
        .detach(move || {
            let mut conn = ctx.pool.checkout()?;
            conn.read_tx(|tx| {
                let actor =
                    auth_browser_conn(tx, &ctx, Some(&["parent", "child-view"]), false, true)?
                        .ok_or_else(DbApiErr::unauthorized)?;
                let dev = owned_device_conn(tx, &actor, &did)?;
                Ok(serialize_device_json(&dev))
            })
        })
        .map_err(|e: DbApiErr| e.into_pyerr(py))?;
    json_to_py_dict(py, val)
}

// ===========================================================================
// Cached SQLAlchemy 2.0 `text()` / `select().from_statement()` helpers
// Replaces the legacy `crate::sa` PyO3 operator-dunder bridge cleanly.
// ===========================================================================

static PY_SA_TEXT: OnceLock<Py<PyAny>> = OnceLock::new();
static PY_SA_SELECT: OnceLock<Py<PyAny>> = OnceLock::new();

pub fn sa_text<'py>(py: Python<'py>, sql: &str) -> PyResult<Bound<'py, PyAny>> {
    let f = if let Some(cached) = PY_SA_TEXT.get() {
        cached.bind(py).clone()
    } else {
        let obj = py.import("sqlalchemy")?.getattr("text")?;
        let _ = PY_SA_TEXT.set(obj.clone().unbind());
        obj
    };
    f.call1((sql,))
}

pub fn sa_select_fn<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(cached) = PY_SA_SELECT.get() {
        return Ok(cached.bind(py).clone());
    }
    let obj = py.import("sqlalchemy")?.getattr("select")?;
    let _ = PY_SA_SELECT.set(obj.clone().unbind());
    Ok(obj)
}

pub fn sa_exec<'py>(
    py: Python<'py>,
    db: &Bound<'py, PyAny>,
    sql: &str,
    params: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyAny>> {
    let stmt = sa_text(py, sql)?;
    db.call_method1("execute", (stmt, params))
}

pub fn sa_scalar<'py>(
    py: Python<'py>,
    db: &Bound<'py, PyAny>,
    sql: &str,
    params: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyAny>> {
    let stmt = sa_text(py, sql)?;
    db.call_method1("scalar", (stmt, params))
}

pub fn sa_scalar_model<'py>(
    py: Python<'py>,
    db: &Bound<'py, PyAny>,
    model_cls: &Bound<'py, PyAny>,
    sql: &str,
    params: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyAny>> {
    let stmt = sa_select_fn(py)?
        .call1((model_cls,))?
        .call_method1("from_statement", (sa_text(py, sql)?,))?;
    db.call_method1("scalar", (stmt, params))
}

pub fn sa_scalars_model<'py>(
    py: Python<'py>,
    db: &Bound<'py, PyAny>,
    model_cls: &Bound<'py, PyAny>,
    sql: &str,
    params: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyAny>> {
    let stmt = sa_select_fn(py)?
        .call1((model_cls,))?
        .call_method1("from_statement", (sa_text(py, sql)?,))?;
    db.call_method1("scalars", (stmt, params))
}
