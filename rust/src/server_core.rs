use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use pyo3::exceptions::{PyKeyError, PyRecursionError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyDict, PyInt, PyList, PySet, PyString};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::domain::normalize_domain;
use crate::json_jcs::{canonical_vec, extract_bytes_like, parse_json_bytes};
use crate::sa;
use crate::security::{ct_eq_bytes, hmac_sha256_bytes, new_uuid_v4, sha256_hex};
use crate::time_tz::{days_in_month, unix_secs_from_utc_parts, utc_parts_from_unix_secs, utc_text_from_ts};

const MAX_ENVELOPE_BYTES: usize = 512 * 1024;
const ACTIVITY_AGE: i64 = 90 * 86400;
static JOURNAL_MUTEX: Mutex<()> = Mutex::new(());

fn py_strict_int(obj: &Bound<'_, PyAny>) -> Option<i128> {
    if obj.is_instance_of::<PyBool>() || !obj.is_instance_of::<PyInt>() {
        return None;
    }
    obj.extract::<i128>().ok()
}

fn api_error(py: Python<'_>, status: u16, code: &str, message: &str, retry: Option<u64>) -> PyErr {
    match py.import("server.app.http") {
        Ok(http_mod) => {
            if let Ok(cls) = http_mod.getattr("ApiError") {
                let kwargs = PyDict::new(py);
                if let Some(r) = retry {
                    let _ = kwargs.set_item("retry", r);
                }
                if let Ok(inst) = cls.call((status, code, message), Some(&kwargs)) {
                    return PyErr::from_value(inst);
                }
            }
            PyRuntimeError::new_err(message.to_string())
        }
        Err(e) => e,
    }
}

fn missing_error(py: Python<'_>) -> PyErr {
    if let Ok(http_mod) = py.import("server.app.http") {
        if let Ok(fn_missing) = http_mod.getattr("missing") {
            if let Ok(inst) = fn_missing.call0() {
                return PyErr::from_value(inst);
            }
        }
    }
    PyRuntimeError::new_err("Not found")
}

// ---------------------------------------------------------------------------
// config.py helpers
// ---------------------------------------------------------------------------

#[pyfunction]
#[pyo3(signature = (deletion_journal, database_url))]
pub fn settings_journal_path(py: Python<'_>, deletion_journal: Option<&str>, database_url: &str) -> PyResult<Py<PyAny>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    if let Some(dj) = deletion_journal {
        if !dj.is_empty() {
            return Ok(path_cls.call1((dj,))?.unbind());
        }
    }
    let prefix_stripped = database_url.strip_prefix("sqlite:///").unwrap_or(database_url);
    let out = format!("{prefix_stripped}.deletions.jsonl");
    Ok(path_cls.call1((out,))?.unbind())
}

#[pyfunction]
pub fn validate_settings(
    origin: &str,
    master_key: &Bound<'_, PyAny>,
    database_url: &str,
) -> PyResult<()> {
    // Match urllib.parse.urlsplit origin checks exactly in pure Rust.
    if !origin.starts_with("https://") {
        return Err(PyValueError::new_err("OGK_ORIGIN must be a bare HTTPS origin"));
    }
    let rest = &origin[8..];
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.chars().any(char::is_whitespace)
    {
        return Err(PyValueError::new_err("OGK_ORIGIN must be a bare HTTPS origin"));
    }
    let valid_host = if let Some(after_open) = rest.strip_prefix('[') {
        if let Some(close_idx) = after_open.find(']') {
            let host = &after_open[..close_idx];
            let rem = &after_open[close_idx + 1..];
            !host.is_empty()
                && (rem.is_empty()
                    || (rem.starts_with(':')
                        && !rem[1..].is_empty()
                        && rem[1..].parse::<u16>().is_ok()))
        } else {
            false
        }
    } else if let Some((host, port)) = rest.split_once(':') {
        !host.is_empty() && !port.is_empty() && port.parse::<u16>().is_ok()
    } else {
        !rest.is_empty()
    };
    if !valid_host {
        return Err(PyValueError::new_err("OGK_ORIGIN must be a bare HTTPS origin"));
    }

    let key_bytes = extract_bytes_like(master_key)?;
    if key_bytes.len() != 32 || !database_url.starts_with("sqlite:///") {
        return Err(PyValueError::new_err(
            "A 32-byte master key and file-backed SQLite URL are required",
        ));
    }
    if database_url == "sqlite:///"
        || database_url == "sqlite:///:memory:"
        || database_url.contains("mode=memory")
    {
        return Err(PyValueError::new_err("Use file-backed SQLite"));
    }
    Ok(())
}

#[pyfunction]
pub fn settings_from_env(py: Python<'_>, cls: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    // Use os.environ from Python so os.environ edits / monkeypatch work cleanly.
    let os_mod = py.import("os")?;
    let environ = os_mod.getattr("environ")?;

    let db_url: String = os_mod
        .call_method1("getenv", ("OGK_DATABASE_URL", "sqlite:///openguard.sqlite3"))?
        .extract()?;

    let master_b64: String = match environ.get_item("OGK_MASTER_KEY") {
        Ok(v) => v.extract()?,
        Err(_) => return Err(PyKeyError::new_err("OGK_MASTER_KEY")),
    };
    let normalized_b64 = master_b64.replace('-', "+").replace('_', "/");
    // Validate base64 cleanly (accept urlsafe with '=' padding as python base64.b64decode(..., altchars=b"-_", validate=True) does)
    let decoded = if master_b64.contains('=') {
        URL_SAFE.decode(master_b64.as_bytes())
    } else {
        URL_SAFE_NO_PAD.decode(master_b64.as_bytes()).or_else(|_| {
            base64::engine::general_purpose::STANDARD.decode(normalized_b64.as_bytes())
        })
    }
    .map_err(|_| PyValueError::new_err("Invalid base64 OGK_MASTER_KEY"))?;

    let origin: String = os_mod
        .call_method1("getenv", ("OGK_ORIGIN", "https://localhost:8443"))?
        .extract()?;
    let allow_reg = os_mod
        .call_method1("getenv", ("OGK_ALLOW_REGISTRATION",))?
        .extract::<Option<String>>()?
        .as_deref()
        == Some("1");
    let demo = os_mod
        .call_method1("getenv", ("OGK_DEMO",))?
        .extract::<Option<String>>()?
        .as_deref()
        == Some("1");
    let del_journal = os_mod
        .call_method1("getenv", ("OGK_DELETION_JOURNAL",))?
        .extract::<Option<String>>()?
        .filter(|s| !s.is_empty());

    let py_key = pyo3::types::PyBytes::new(py, &decoded);
    Ok(cls
        .call1((db_url, py_key, origin, allow_reg, demo, del_journal))?
        .unbind())
}

// ---------------------------------------------------------------------------
// db.py helpers & TransactionCtx
// ---------------------------------------------------------------------------

#[pyfunction]
#[pyo3(signature = (connection, _unused=None))]
pub fn db_configure(connection: &Bound<'_, PyAny>, _unused: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
    let cursor = connection.call_method0("cursor")?;
    let res = (|| -> PyResult<()> {
        cursor.call_method1("execute", ("PRAGMA busy_timeout=1500",))?;
        cursor.call_method1("execute", ("PRAGMA foreign_keys=ON",))?;
        cursor.call_method1("execute", ("PRAGMA journal_mode=WAL",))?;
        cursor.call_method0("fetchone")?;
        cursor.call_method1("execute", ("PRAGMA secure_delete=ON",))?;
        Ok(())
    })();
    let _ = cursor.call_method0("close");
    res
}

#[pyclass]
pub struct TransactionCtx {
    engine: Py<PyAny>,
    session: Option<Py<PyAny>>,
}

#[pymethods]
impl TransactionCtx {
    #[new]
    pub fn new(engine: Py<PyAny>) -> Self {
        Self { engine, session: None }
    }

    pub fn __enter__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let sa = py.import("sqlalchemy")?;
        let text_fn = sa.getattr("text")?;
        let orm = py.import("sqlalchemy.orm")?;
        let session_cls = orm.getattr("Session")?;
        let op_err = py.import("sqlalchemy.exc")?.getattr("OperationalError")?;

        let kwargs = PyDict::new(py);
        kwargs.set_item("expire_on_commit", false)?;
        let session = session_cls.call((self.engine.bind(py),), Some(&kwargs))?;
        let db = session.call_method0("__enter__")?;

        for attempt in 0..3 {
            let begin_stmt = text_fn.call1(("BEGIN IMMEDIATE",))?;
            match db.call_method1("execute", (begin_stmt,)) {
                Ok(_) => {
                    self.session = Some(session.unbind());
                    return Ok(db.unbind());
                }
                Err(err) => {
                    let _ = db.call_method0("rollback");
                    let is_op = err.is_instance(py, &op_err);
                    let mut code: u32 = 0;
                    if is_op {
                        let val = err.value(py);
                        if let Ok(orig) = val.getattr("orig") {
                            if let Ok(sc) = orig.getattr("sqlite_errorcode") {
                                if let Ok(v) = sc.extract::<Option<i64>>() {
                                    code = (v.unwrap_or(0) & 0xff) as u32;
                                }
                            }
                        }
                    }
                    if !is_op || attempt == 2 || (code != 5 && code != 6) {
                        let _ = session.call_method1("__exit__", (py.None(), py.None(), py.None()));
                        return Err(err);
                    }
                    std::thread::sleep(Duration::from_millis(25 * (attempt + 1) as u64));
                }
            }
        }
        let _ = session.call_method1("__exit__", (py.None(), py.None(), py.None()));
        Err(PyRuntimeError::new_err("Failed to acquire SQLite write transaction"))
    }

    pub fn __exit__(
        &mut self,
        py: Python<'_>,
        exc_type: &Bound<'_, PyAny>,
        exc_val: &Bound<'_, PyAny>,
        exc_tb: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        let Some(session_obj) = self.session.take() else {
            return Ok(false);
        };
        let session = session_obj.bind(py);
        if exc_type.is_none() {
            match session.call_method0("commit") {
                Ok(_) => {
                    session.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
                    Ok(false)
                }
                Err(commit_err) => {
                    let _ = session.call_method0("rollback");
                    let _ = session.call_method1("__exit__", (py.None(), py.None(), py.None()));
                    Err(commit_err)
                }
            }
        } else {
            let _ = session.call_method0("rollback");
            let _ = session.call_method1("__exit__", (exc_type, exc_val, exc_tb));
            Ok(false)
        }
    }
}

// ---------------------------------------------------------------------------
// schemas.py validators & helpers
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn validate_executable_basename(py: Python<'_>, value: &str) -> PyResult<String> {
    if value.len() < 5 {
        return Err(PyValueError::new_err("Expected executable basename"));
    }
    let bytes = value.as_bytes();
    let suffix = &bytes[bytes.len() - 4..];
    if !suffix.eq_ignore_ascii_case(b".exe") {
        return Err(PyValueError::new_err("Expected executable basename"));
    }
    let stem = &value[..value.len() - 4];
    if stem.is_empty() {
        return Err(PyValueError::new_err("Expected executable basename"));
    }
    for ch in value.chars() {
        if (ch as u32) < 0x20 || matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            return Err(PyValueError::new_err("Expected executable basename"));
        }
    }
    let normalized = if value.is_ascii() {
        value.to_ascii_lowercase()
    } else {
        PyString::new(py, value).call_method0("casefold")?.extract::<String>()?
    };
    if normalized.chars().count() > 64 {
        return Err(PyValueError::new_err(
            "Executable basename exceeds 64 characters after normalization",
        ));
    }
    Ok(normalized)
}

#[pyfunction]
pub fn reject_explicit_nulls(model_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let fields_set = model_obj.getattr("model_fields_set")?;
    for name in fields_set.try_iter()? {
        let name_str: String = name?.extract()?;
        if model_obj.getattr(name_str.as_str())?.is_none() {
            return Err(PyValueError::new_err("Omit unchanged fields instead of sending null"));
        }
    }
    Ok(model_obj.clone().unbind())
}

#[pyfunction]
pub fn normalize_domain_uts46(py: Python<'_>, value: &str) -> PyResult<String> {
    let stripped = value.strip_suffix('.').unwrap_or(value);
    if !stripped.is_ascii() {
        if let Ok(idna_mod) = py.import("idna") {
            let kwargs = PyDict::new(py);
            kwargs.set_item("uts46", true)?;
            kwargs.set_item("std3_rules", true)?;
            let encoded = idna_mod
                .getattr("encode")?
                .call((stripped,), Some(&kwargs))
                .map_err(|_| PyValueError::new_err("Expected DNS domain, without URL or IP"))?;
            let ascii_bytes: Vec<u8> = encoded.extract()?;
            let ascii = String::from_utf8(ascii_bytes)
                .map_err(|_| PyValueError::new_err("Expected DNS domain, without URL or IP"))?;
            return validate_strict_domain(&ascii)
                .map_err(|_| PyValueError::new_err("Expected DNS domain, without URL or IP"));
        }
    }
    // Check ASCII STD3 + domain rules (note idna.encode(..., uts46=True, std3_rules=True) lowercases ASCII cleanly)
    let ascii = normalize_domain(py, value)
        .map_err(|_| PyValueError::new_err("Expected DNS domain, without URL or IP"))?;
    validate_strict_domain(&ascii)
        .map_err(|_| PyValueError::new_err("Expected DNS domain, without URL or IP"))
}

fn validate_strict_domain(ascii: &str) -> Result<String, ()> {
    if ascii.is_empty() || ascii.len() > 253 {
        return Err(());
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err(());
    }
    if labels.last().map(|l| l.bytes().all(|b| b.is_ascii_digit())).unwrap_or(false) {
        return Err(());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(());
        }
        let b = label.as_bytes();
        if b[0] == b'-' || b[b.len() - 1] == b'-' {
            return Err(());
        }
        if !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') {
            return Err(());
        }
    }
    Ok(ascii.to_string())
}

#[pyfunction]
pub fn normalized_domain_list(py: Python<'_>, values: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let mut set = BTreeSet::new();
    for item in values.try_iter()? {
        let s: String = item?.extract()?;
        set.insert(normalize_domain_uts46(py, &s)?);
    }
    Ok(set.into_iter().collect())
}

#[pyfunction]
pub fn check_category_window(model_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let start_slot: i64 = model_obj.getattr("start_slot")?.extract()?;
    let end_slot: i64 = model_obj.getattr("end_slot")?.extract()?;
    if start_slot >= end_slot {
        return Err(PyValueError::new_err(
            "The category window must end after it starts",
        ));
    }
    Ok(model_obj.clone().unbind())
}

#[pyfunction]
pub fn check_study_has_limit(model_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let access = model_obj.getattr("access")?;
    if !access.is_none() && !access.getattr("study")?.is_none() {
        let groups = model_obj.getattr("group_budgets")?;
        let mut found = false;
        for g in groups.try_iter()? {
            let grp = g?;
            let gid: String = grp.getattr("group_id")?.extract()?;
            if gid == "education" && !grp.getattr("daily_limit_sec")?.is_none() {
                found = true;
                break;
            }
        }
        if !found {
            return Err(PyValueError::new_err(
                "Set a daily education limit before enabling separate study",
            ));
        }
    }
    Ok(model_obj.clone().unbind())
}

#[pyfunction]
pub fn valid_utc_timestamp(value: &str) -> PyResult<String> {
    let b = value.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(PyValueError::new_err("Expected a canonical UTC timestamp"));
    }
    let y: i64 = value[0..4]
        .parse()
        .map_err(|_| PyValueError::new_err("Expected a canonical UTC timestamp"))?;
    let m: u32 = value[5..7]
        .parse()
        .map_err(|_| PyValueError::new_err("Expected a canonical UTC timestamp"))?;
    let d: u32 = value[8..10]
        .parse()
        .map_err(|_| PyValueError::new_err("Expected a canonical UTC timestamp"))?;
    let hh: u32 = value[11..13]
        .parse()
        .map_err(|_| PyValueError::new_err("Expected a canonical UTC timestamp"))?;
    let mm: u32 = value[14..16]
        .parse()
        .map_err(|_| PyValueError::new_err("Expected a canonical UTC timestamp"))?;
    let ss: u32 = value[17..19]
        .parse()
        .map_err(|_| PyValueError::new_err("Expected a canonical UTC timestamp"))?;
    if !(1..=12).contains(&m)
        || d < 1
        || d > days_in_month(y, m)
        || hh > 23
        || mm > 59
        || ss > 59
    {
        return Err(PyValueError::new_err("Expected a canonical UTC timestamp"));
    }
    let ts = unix_secs_from_utc_parts(y, m, d, hh, mm, ss);
    if utc_text_from_ts(ts) != value {
        return Err(PyValueError::new_err("Expected a canonical UTC timestamp"));
    }
    Ok(value.to_string())
}

#[pyfunction]
pub fn check_policy_time_order(model_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let issued_at: String = model_obj.getattr("issued_at")?.extract()?;
    let effective_at: String = model_obj.getattr("effective_at")?.extract()?;
    if effective_at < issued_at {
        return Err(PyValueError::new_err("Policy cannot take effect before issue"));
    }
    Ok(model_obj.clone().unbind())
}

// ---------------------------------------------------------------------------
// policy.py functions
// ---------------------------------------------------------------------------

pub fn compute_policy_signature(key: &[u8], envelope: &Bound<'_, PyAny>) -> PyResult<String> {
    let canon = canonical_vec(envelope)?;
    let mut msg = Vec::with_capacity(14 + canon.len());
    msg.extend_from_slice(b"OGK:policy:v1\0");
    msg.extend_from_slice(&canon);
    let mac = hmac_sha256_bytes(key, &msg);
    Ok(URL_SAFE_NO_PAD.encode(mac))
}

#[pyfunction]
pub fn policy_digest(payload: &Bound<'_, PyAny>) -> PyResult<String> {
    let canon = canonical_vec(payload)?;
    Ok(sha256_hex(&canon))
}

#[pyfunction]
pub fn policy_signature(key: &Bound<'_, PyAny>, envelope: &Bound<'_, PyAny>) -> PyResult<String> {
    let key_bytes = extract_bytes_like(key)?;
    compute_policy_signature(&key_bytes, envelope)
}

#[pyfunction]
pub fn signed_envelope(
    py: Python<'_>,
    revision: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
    key_id: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let key_bytes = extract_bytes_like(key)?;
    let env = PyDict::new(py);
    env.set_item("schema_version", 1i64)?;
    env.set_item("device_id", device.getattr("id")?)?;
    env.set_item("credential_epoch", device.getattr("credential_epoch")?)?;
    env.set_item("key_id", key_id)?;
    env.set_item("payload", revision.getattr("payload")?)?;
    let sig = compute_policy_signature(&key_bytes, env.as_any())?;
    env.set_item("mac", sig)?;
    Ok(env.unbind())
}

#[pyfunction]
#[pyo3(signature = (envelope_cls, envelope, key, *, device_id, child_id, credential_epoch, key_id, previous_version=0, previous_digest=None, trusted_now=None))]
pub fn verify_envelope(
    py: Python<'_>,
    envelope_cls: &Bound<'_, PyAny>,
    envelope: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    device_id: &str,
    child_id: &str,
    credential_epoch: i64,
    key_id: &str,
    previous_version: i64,
    previous_digest: Option<&str>,
    trusted_now: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let Ok(env_dict) = envelope.cast::<PyDict>() else {
        return Ok(false);
    };
    const EXPECTED: &[&str] = &[
        "schema_version",
        "device_id",
        "credential_epoch",
        "key_id",
        "payload",
        "mac",
    ];
    if env_dict.len() != EXPECTED.len() {
        return Ok(false);
    }
    for name in EXPECTED {
        if !env_dict.contains(name)? {
            return Ok(false);
        }
    }

    let schema_ver_obj = env_dict.get_item("schema_version")?.unwrap();
    let Some(schema_ver) = py_strict_int(&schema_ver_obj) else {
        return Ok(false);
    };
    if schema_ver != 1 {
        return Ok(false);
    }

    let Ok(env_dev_id) = env_dict.get_item("device_id")?.unwrap().extract::<String>() else {
        return Ok(false);
    };
    let Ok(env_key_id) = env_dict.get_item("key_id")?.unwrap().extract::<String>() else {
        return Ok(false);
    };
    let cred_epoch_obj = env_dict.get_item("credential_epoch")?.unwrap();
    let Some(env_cred_epoch) = py_strict_int(&cred_epoch_obj) else {
        return Ok(false);
    };
    if env_dev_id != device_id
        || env_key_id != key_id
        || env_cred_epoch != credential_epoch as i128
    {
        return Ok(false);
    }

    let payload_any = env_dict.get_item("payload")?.unwrap();
    let Ok(payload_dict) = payload_any.cast::<PyDict>() else {
        return Ok(false);
    };
    let mac_any = env_dict.get_item("mac")?.unwrap();
    let Ok(mac_str) = mac_any.extract::<String>() else {
        return Ok(false);
    };
    if !mac_str.is_ascii() {
        return Ok(false);
    }

    let Some(p_child_id_any) = payload_dict.get_item("child_id")? else {
        return Ok(false);
    };
    let Ok(p_child_id) = p_child_id_any.extract::<String>() else {
        return Ok(false);
    };
    if p_child_id != child_id {
        return Ok(false);
    }

    let Some(ver_any) = payload_dict.get_item("version")? else {
        return Ok(false);
    };
    let Some(version) = py_strict_int(&ver_any) else {
        return Ok(false);
    };
    let max_ver: i128 = (1i128 << 53) - 1;
    if !(1..=max_ver).contains(&version) || version < (previous_version as i128) {
        return Ok(false);
    }

    let unsigned = PyDict::new(py);
    for (k, v) in env_dict.iter() {
        if let Ok(ks) = k.extract::<String>() {
            if ks != "mac" {
                unsigned.set_item(k, v)?;
            }
        } else {
            return Ok(false);
        }
    }

    let key_bytes = match extract_bytes_like(key) {
        Ok(b) => b,
        Err(_) => return Ok(false),
    };

    let run = (|| -> PyResult<bool> {
        if version == (previous_version as i128) {
            let actual_digest = policy_digest(&payload_any)?;
            if previous_digest != Some(actual_digest.as_str()) {
                return Ok(false);
            }
        }
        let expected_sig = compute_policy_signature(&key_bytes, unsigned.as_any())?;
        if !ct_eq_bytes(mac_str.as_bytes(), expected_sig.as_bytes()) {
            return Ok(false);
        }
        let validated = envelope_cls.call_method1("model_validate", (envelope,))?;
        let kwargs = PyDict::new(py);
        kwargs.set_item("mode", "json")?;
        let normalized = validated.call_method("model_dump", (), Some(&kwargs))?;
        let norm_payload = normalized.get_item("payload")?;
        for field in ["f2", "access"] {
            if !payload_dict.contains(field)? {
                let _ = norm_payload.call_method1("pop", (field, py.None()));
            }
        }
        if !normalized.eq(envelope)? {
            return Ok(false);
        }
        if let Some(tn) = trusted_now {
            if !tn.is_none() {
                let eff: String = validated.getattr("payload")?.getattr("effective_at")?.extract()?;
                let tn_ts = crate::time_tz::extract_unix_secs(tn)?;
                return Ok(eff <= utc_text_from_ts(tn_ts));
            }
        }
        Ok(true)
    })();

    match run {
        Ok(ok) => Ok(ok),
        Err(err) => {
            if err.is_instance_of::<PyValueError>(py)
                || err.is_instance_of::<PyTypeError>(py)
                || err.is_instance_of::<PyRecursionError>(py)
            {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
}

#[pyfunction]
#[pyo3(signature = (envelope_cls, raw, key, *, device_id, child_id, credential_epoch, key_id, previous_version=0, previous_digest=None, trusted_now=None))]
pub fn verify_policy_json(
    py: Python<'_>,
    envelope_cls: &Bound<'_, PyAny>,
    raw: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    device_id: &str,
    child_id: &str,
    credential_epoch: i64,
    key_id: &str,
    previous_version: i64,
    previous_digest: Option<&str>,
    trusted_now: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let raw_bytes = match extract_bytes_like(raw) {
        Ok(b) => b,
        Err(_) => return Ok(false),
    };
    let parsed = match parse_json_bytes(py, &raw_bytes, MAX_ENVELOPE_BYTES) {
        Ok(v) => v,
        Err(err) => {
            if err.is_instance_of::<PyValueError>(py) || err.is_instance_of::<PyRecursionError>(py)
            {
                return Ok(false);
            }
            return Err(err);
        }
    };
    verify_envelope(
        py,
        envelope_cls,
        parsed.bind(py),
        key,
        device_id,
        child_id,
        credential_epoch,
        key_id,
        previous_version,
        previous_digest,
        trusted_now,
    )
}

#[pyfunction]
pub fn current_revision(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    policy_cls: &Bound<'_, PyAny>,
    version_cls: &Bound<'_, PyAny>,
    child_id: &str,
) -> PyResult<Py<PyAny>> {
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let cond = sa::and_(
        &sa::eq(&policy_cls.getattr("child_id")?, version_cls.getattr("child_id")?)?,
        sa::eq(
            &policy_cls.getattr("current_version")?,
            version_cls.getattr("version")?,
        )?,
    )?;
    let stmt = select_fn
        .call1((version_cls,))?
        .call_method1("join", (policy_cls, cond))?
        .call_method1(
            "where",
            (sa::eq(&policy_cls.getattr("child_id")?, child_id)?,),
        )?;
    Ok(db.call_method1("scalar", (stmt,))?.unbind())
}

#[pyfunction]
pub fn default_draft(
    py: Python<'_>,
    draft_cls: &Bound<'_, PyAny>,
    quota_cls: &Bound<'_, PyAny>,
    matrix_cls: &Bound<'_, PyAny>,
    child: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let tz = child.getattr("timezone")?;
    let quota = quota_cls.call0()?;
    let week = PyList::empty(py);
    for _ in 0..7 {
        let day = PyList::empty(py);
        for _ in 0..48 {
            day.append(true)?;
        }
        week.append(day)?;
    }
    let mat_kwargs = PyDict::new(py);
    mat_kwargs.set_item("days", week)?;
    let schedule = matrix_cls.call((), Some(&mat_kwargs))?;

    let kwargs = PyDict::new(py);
    kwargs.set_item("timezone", tz)?;
    kwargs.set_item("quota", quota)?;
    kwargs.set_item("schedule", schedule)?;
    Ok(draft_cls.call((), Some(&kwargs))?.unbind())
}

#[pyfunction]
pub fn study_setting(py: Python<'_>, policy: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let access = match policy.get_item("access") {
        Ok(a) if !a.is_none() => a,
        _ => return Ok(py.None()),
    };
    match access.get_item("study") {
        Ok(v) => Ok(v.unbind()),
        Err(_) => Ok(py.None()),
    }
}

#[pyfunction]
pub fn apply_preset(
    py: Python<'_>,
    draft_cls: &Bound<'_, PyAny>,
    draft: &Bound<'_, PyDict>,
    preset: &str,
) -> PyResult<Py<PyAny>> {
    let (weekday, weekend, cat_action, default_app, unknown_dom) = match preset {
        "strict" => (Some(60i64), Some(90i64), "block", "block", "block_with_review"),
        "balanced" => (Some(120i64), Some(120i64), "timed", "allow", "block_with_review"),
        "relaxed" => (None, None, "allow", "allow", "allow"),
        _ => return Err(PyKeyError::new_err(preset.to_string())),
    };

    let quota = PyDict::new(py);
    quota.set_item("weekday_sec", weekday.map(|m| m * 60))?;
    quota.set_item("weekend_sec", weekend.map(|m| m * 60))?;
    draft.set_item("quota", quota)?;

    let old_access = draft
        .get_item("access")?
        .filter(|v| !v.is_none())
        .and_then(|v| v.cast::<PyDict>().ok().cloned());
    let category_windows = match &old_access {
        Some(oa) => match oa.get_item("category_windows")? {
            Some(cw) => cw.unbind(),
            None => PyDict::new(py).into_any().unbind(),
        },
        None => PyDict::new(py).into_any().unbind(),
    };
    let study = match &old_access {
        Some(oa) => oa.get_item("study")?.map(|s| s.unbind()).unwrap_or_else(|| py.None()),
        None => py.None(),
    };

    let cat_actions = PyDict::new(py);
    cat_actions.set_item("education", "allow")?;
    cat_actions.set_item("entertainment", cat_action)?;
    cat_actions.set_item("games", cat_action)?;
    cat_actions.set_item("social", cat_action)?;

    let new_access = PyDict::new(py);
    new_access.set_item("preset", preset)?;
    new_access.set_item("category_windows", category_windows)?;
    new_access.set_item("study", study.bind(py))?;
    new_access.set_item("category_filter_enabled", true)?;
    new_access.set_item("category_actions", cat_actions)?;
    draft.set_item("access", new_access)?;

    let new_f2 = match draft.get_item("f2")? {
        Some(f2_any) if !f2_any.is_none() => {
            if let Ok(d) = f2_any.cast::<PyDict>() {
                d.copy()?
            } else {
                PyDict::new(py)
            }
        }
        _ => PyDict::new(py),
    };
    new_f2.set_item("default_app_action", default_app)?;
    draft.set_item("f2", new_f2)?;
    draft.set_item("default_unknown_domain_action", unknown_dom)?;

    if preset == "relaxed" {
        let week = PyList::empty(py);
        for _ in 0..7 {
            let day = PyList::empty(py);
            for _ in 0..48 {
                day.append(true)?;
            }
            week.append(day)?;
        }
        let sched = PyDict::new(py);
        sched.set_item("days", week)?;
        draft.set_item("schedule", sched)?;

        let has_study = !study.is_none(py);
        let old_gb = draft.get_item("group_budgets")?.ok_or_else(|| PyKeyError::new_err("group_budgets"))?;
        let kept = PyList::empty(py);
        for row in old_gb.try_iter()? {
            let r = row?;
            let gid: String = r.get_item("group_id")?.extract()?;
            if gid == "education" && has_study {
                kept.append(r)?;
            }
        }
        draft.set_item("group_budgets", kept)?;
    }

    Ok(draft_cls.call_method1("model_validate", (draft,))?.unbind())
}

#[pyfunction]
pub fn draft_from_payload(
    py: Python<'_>,
    model_fields: &Bound<'_, PyAny>,
    payload: &Bound<'_, PyDict>,
) -> PyResult<Py<PyDict>> {
    let draft = PyDict::new(py);
    for f in model_fields.try_iter()? {
        let fname: String = f?.extract()?;
        if let Some(val) = payload.get_item(fname.as_str())? {
            draft.set_item(fname, val)?;
        }
    }
    for field in ["application_rules", "domain_rules"] {
        if let Some(rules) = draft.get_item(field)? {
            let cleaned = PyList::empty(py);
            for rule in rules.try_iter()? {
                let r = rule?;
                let rd = r.cast::<PyDict>()?;
                let item = PyDict::new(py);
                for (k, v) in rd.iter() {
                    if k.extract::<String>().ok().as_deref() != Some("actor") {
                        item.set_item(k, v)?;
                    }
                }
                cleaned.append(item)?;
            }
            draft.set_item(field, cleaned)?;
        }
    }
    Ok(draft.unbind())
}

#[pyfunction]
pub fn policy_document(py: Python<'_>, draft: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let kwargs = PyDict::new(py);
    kwargs.set_item("mode", "json")?;
    let payload_any = draft.call_method("model_dump", (), Some(&kwargs))?;
    let payload = payload_any.cast::<PyDict>()?;
    for field in ["f2", "access"] {
        if let Some(val) = payload.get_item(field)? {
            if val.is_none() {
                payload.del_item(field)?;
            }
        }
    }
    Ok(payload.clone().unbind())
}

#[pyfunction]
#[pyo3(signature = (draft, child_id, policy_id, version, now, actor, previous=None))]
pub fn build_payload(
    py: Python<'_>,
    draft: &Bound<'_, PyAny>,
    child_id: &str,
    policy_id: &str,
    version: i64,
    now: &Bound<'_, PyAny>,
    actor: &str,
    previous: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let payload_obj = policy_document(py, draft)?;
    let payload = payload_obj.bind(py);
    let prev_dict = previous
        .filter(|v| !v.is_none())
        .and_then(|v| v.cast::<PyDict>().ok().cloned());

    let specs: &[(&str, &[&str])] = &[
        ("application_rules", &["id"]),
        ("domain_rules", &["id", "domain"]),
        ("group_budgets", &["group_id"]),
    ];

    for &(field, keys) in specs {
        let rules_any = payload.get_item(field)?.unwrap();
        let rules_list = rules_any.cast::<PyList>()?;
        let count = rules_list.len();

        for &key in keys {
            let mut seen = HashSet::with_capacity(count);
            for item in rules_list.iter() {
                let kv: String = item.get_item(key)?.extract()?;
                seen.insert(kv);
            }
            if seen.len() != count {
                return Err(PyValueError::new_err(format!("Duplicate {field}.{key}")));
            }
        }

        let mut old_by_id: HashMap<String, Bound<'_, PyDict>> = HashMap::new();
        if let Some(pd) = &prev_dict {
            if let Some(prev_rules) = pd.get_item(field)? {
                for item in prev_rules.try_iter()? {
                    let item = item?;
                    if let Ok(d) = item.cast::<PyDict>() {
                        if let Some(id_val) = d.get_item("id")? {
                            if let Ok(id_s) = id_val.extract::<String>() {
                                old_by_id.insert(id_s, d.clone());
                            }
                        }
                    }
                }
            }
        }

        let mut sortable: Vec<(String, Bound<'_, PyDict>)> = Vec::with_capacity(count);
        let sort_key = keys[keys.len() - 1];
        for item in rules_list.iter() {
            let rule = item.cast::<PyDict>()?;
            if let Some(id_val) = rule.get_item("id")? {
                let id_s: String = id_val.extract()?;
                let mut reuse_actor: Option<Py<PyAny>> = None;
                if let Some(old) = old_by_id.get(&id_s) {
                    let mut all_match = true;
                    for (k, v) in rule.iter() {
                        match old.get_item(&k)? {
                            Some(ov) => {
                                if !ov.eq(v)? {
                                    all_match = false;
                                    break;
                                }
                            }
                            None => {
                                all_match = false;
                                break;
                            }
                        }
                    }
                    if all_match {
                        reuse_actor = old.get_item("actor")?.map(|a| a.unbind());
                    }
                }
                if let Some(oa) = reuse_actor {
                    rule.set_item("actor", oa)?;
                } else {
                    rule.set_item("actor", actor)?;
                }
            }
            let sk: String = rule.get_item(sort_key)?.unwrap().extract()?;
            sortable.push((sk, rule.clone()));
        }
        sortable.sort_by(|a, b| a.0.cmp(&b.0));
        let sorted_list = PyList::new(py, sortable.into_iter().map(|(_, d)| d))?;
        payload.set_item(field, sorted_list)?;
    }

    // safesearch.providers sorted unique
    let safesearch = payload.get_item("safesearch")?.unwrap();
    let ss_dict = safesearch.cast::<PyDict>()?;
    let mut providers = BTreeSet::new();
    for p in ss_dict.get_item("providers")?.unwrap().try_iter()? {
        providers.insert(p?.extract::<String>()?);
    }
    ss_dict.set_item("providers", providers.into_iter().collect::<Vec<_>>())?;

    // warnings.thresholds_sec sorted reverse unique
    let warnings = payload.get_item("warnings")?.unwrap();
    let w_dict = warnings.cast::<PyDict>()?;
    let mut thresholds = BTreeSet::new();
    for t in w_dict.get_item("thresholds_sec")?.unwrap().try_iter()? {
        thresholds.insert(t?.extract::<i64>()?);
    }
    let desc_thresholds: Vec<i64> = thresholds.into_iter().rev().collect();
    w_dict.set_item("thresholds_sec", desc_thresholds)?;

    let now_ts = crate::time_tz::extract_unix_secs(now)?;
    let ts_str = utc_text_from_ts(now_ts);

    payload.set_item("policy_id", policy_id)?;
    payload.set_item("child_id", child_id)?;
    payload.set_item("version", version)?;
    payload.set_item("issued_at", &ts_str)?;
    payload.set_item("effective_at", &ts_str)?;

    let freshness = PyDict::new(py);
    freshness.set_item("max_offline_sec", 259200i64)?;
    freshness.set_item("behavior", "fail_open")?;
    payload.set_item("freshness", freshness)?;
    payload.set_item("offline_grant_refs", PyList::empty(py))?;
    payload.set_item("permanent_exceptions", PyList::empty(py))?;

    Ok(payload_obj)
}

#[pyfunction]
#[pyo3(signature = (db, policy_cls, version_cls, outbox_cls, child, draft, actor, now, previous=None))]
pub fn save_revision(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    policy_cls: &Bound<'_, PyAny>,
    version_cls: &Bound<'_, PyAny>,
    outbox_cls: &Bound<'_, PyAny>,
    child: &Bound<'_, PyAny>,
    draft: &Bound<'_, PyAny>,
    actor: &str,
    now: &Bound<'_, PyAny>,
    previous: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let prev = previous.filter(|v| !v.is_none());
    let version: i64 = match prev {
        None => 1,
        Some(p) => p.getattr("version")?.extract::<i64>()? + 1,
    };
    let revision_id = new_uuid_v4()?;
    let child_id: String = child.getattr("id")?.extract()?;
    let prev_payload = match prev {
        None => None,
        Some(p) => Some(p.getattr("payload")?),
    };
    let payload_obj = build_payload(
        py,
        draft,
        &child_id,
        &revision_id,
        version,
        now,
        actor,
        prev_payload.as_ref(),
    )?;
    let payload_bound = payload_obj.bind(py);
    let dig = policy_digest(payload_bound.as_any())?;

    if prev.is_none() {
        let p_kw = PyDict::new(py);
        p_kw.set_item("child_id", &child_id)?;
        p_kw.set_item("current_version", version)?;
        let p_inst = policy_cls.call((), Some(&p_kw))?;
        db.call_method1("add", (p_inst,))?;
        db.call_method0("flush")?;
    } else {
        let existing = db.call_method1("get", (policy_cls, &child_id))?;
        existing.setattr("current_version", version)?;
    }

    let rev_kw = PyDict::new(py);
    rev_kw.set_item("id", &revision_id)?;
    rev_kw.set_item("child_id", &child_id)?;
    rev_kw.set_item("version", version)?;
    rev_kw.set_item("payload", payload_bound)?;
    rev_kw.set_item("digest", dig)?;
    rev_kw.set_item("created_at", now)?;
    rev_kw.set_item("effective_at", now)?;
    let revision = version_cls.call((), Some(&rev_kw))?;
    db.call_method1("add", (&revision,))?;

    let outbox_payload = PyDict::new(py);
    outbox_payload.set_item("version", version)?;
    let ob_kw = PyDict::new(py);
    ob_kw.set_item("id", new_uuid_v4()?)?;
    ob_kw.set_item("topic", "policy.updated")?;
    ob_kw.set_item("target", &child_id)?;
    ob_kw.set_item("payload", outbox_payload)?;
    ob_kw.set_item("created_at", now)?;
    let ob_inst = outbox_cls.call((), Some(&ob_kw))?;
    db.call_method1("add", (ob_inst,))?;

    Ok(revision.unbind())
}

// ---------------------------------------------------------------------------
// privacy.py functions
// ---------------------------------------------------------------------------

fn path_to_buf(path: &Bound<'_, PyAny>) -> PyResult<PathBuf> {
    if let Ok(s) = path.extract::<String>() {
        return Ok(PathBuf::from(s));
    }
    Ok(PathBuf::from(path.str()?.extract::<String>()?))
}

fn serialize_journal_line(py: Python<'_>, record: &Bound<'_, PyDict>, with_v1: bool) -> PyResult<Vec<u8>> {
    let entry = if with_v1 {
        let d = PyDict::new(py);
        d.set_item("v", 1i64)?;
        for (k, v) in record.iter() {
            d.set_item(k, v)?;
        }
        d
    } else {
        record.clone()
    };
    let mut line = canonical_vec(entry.as_any())?;
    line.push(b'\n');
    Ok(line)
}

fn read_journal_unlocked(py: Python<'_>, path: &Path) -> PyResult<Vec<Py<PyDict>>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| PyRuntimeError::new_err(format!("Failed to read deletion journal: {e}")))?;
    let lines: Vec<&str> = raw.lines().collect();
    let total = lines.len();
    let mut records = Vec::new();
    for (idx, line) in lines.into_iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed = match parse_json_bytes(py, line.as_bytes(), 1024 * 1024) {
            Ok(obj) => obj,
            Err(err) => {
                if idx + 1 == total && err.is_instance_of::<PyValueError>(py) {
                    break;
                }
                return Err(PyRuntimeError::new_err(
                    "Deletion journal is corrupt; refusing to start without erasure history",
                ));
            }
        };
        let bound = parsed.bind(py);
        let Ok(d) = bound.cast::<PyDict>() else {
            return Err(PyRuntimeError::new_err("Unsupported deletion journal record"));
        };
        let v_ok = d
            .get_item("v")?
            .and_then(|v| py_strict_int(&v))
            == Some(1);
        let t_ok = matches!(
            d.get_item("type")?.and_then(|v| v.extract::<String>().ok()).as_deref(),
            Some("deletion" | "ack")
        );
        if !v_ok || !t_ok {
            return Err(PyRuntimeError::new_err("Unsupported deletion journal record"));
        }
        records.push(d.clone().unbind());
    }
    Ok(records)
}

#[pyfunction]
pub fn append_journal(py: Python<'_>, path: &Bound<'_, PyAny>, record: &Bound<'_, PyDict>) -> PyResult<()> {
    let pb = path_to_buf(path)?;
    let line = serialize_journal_line(py, record, true)?;
    let _guard = JOURNAL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let write_res = (|| -> std::io::Result<()> {
        if let Some(parent) = pb.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&pb)?;
        f.write_all(&line)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if write_res.is_err() {
        return Err(api_error(
            py,
            503,
            "deletion_journal",
            "Chưa ghi được nhật ký xóa. Hãy thử lại.",
            Some(5),
        ));
    }
    Ok(())
}

#[pyfunction]
pub fn read_journal(py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<Py<PyList>> {
    let pb = path_to_buf(path)?;
    let _guard = JOURNAL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let recs = read_journal_unlocked(py, &pb)?;
    Ok(PyList::new(py, recs.into_iter().map(|r| r.into_bound(py)))?.unbind())
}

#[pyfunction]
pub fn prune_journal(py: Python<'_>, path: &Bound<'_, PyAny>, stamp: i64) -> PyResult<()> {
    let pb = path_to_buf(path)?;
    let _guard = JOURNAL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    if !pb.is_file() {
        return Ok(());
    }
    let rows = read_journal_unlocked(py, &pb)?;
    let cutoff = stamp - ACTIVITY_AGE;
    let mut buf = Vec::new();
    for row_obj in rows {
        let row = row_obj.bind(py);
        let ts = if let Some(v) = row.get_item("requested_at")? {
            v.extract::<i64>()?
        } else if let Some(v) = row.get_item("acked_at")? {
            v.extract::<i64>()?
        } else {
            stamp
        };
        if ts > cutoff {
            let line = serialize_journal_line(py, row, false)?;
            buf.extend_from_slice(&line);
        }
    }
    let fname = pb
        .file_name()
        .map(|n| format!("{}.pending", n.to_string_lossy()))
        .unwrap_or_else(|| "journal.pending".to_string());
    let pending = pb.with_file_name(fname);
    {
        let mut f = File::create(&pending)?;
        f.write_all(&buf)?;
        f.flush()?;
        f.sync_all()?;
    }
    std::fs::rename(&pending, &pb)?;
    Ok(())
}

#[pyfunction]
pub fn privacy_proof_hash(_py: Python<'_>, key: &Bound<'_, PyAny>, fingerprint: &str) -> PyResult<String> {
    crate::security::keyed_hash(key, "deleted-installation", fingerprint)
        .map_err(|e| PyValueError::new_err(format!("{e}")))
}

#[pyfunction]
pub fn privacy_job_view(py: Python<'_>, db: &Bound<'_, PyAny>, job: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let sa = py.import("sqlalchemy")?;
    let select_fn = sa.getattr("select")?;
    let pmodels = py.import("server.app.privacy_models")?;
    let dt_cls = pmodels.getattr("DeletionTarget")?;

    let job_id = job.getattr("id")?;
    let stmt = select_fn
        .call1((&dt_cls,))?
        .call_method1("where", (sa::eq(&dt_cls.getattr("job_id")?, &job_id)?,))?
        .call_method1("order_by", (dt_cls.getattr("label")?,))?;
    let targets = db.call_method1("scalars", (stmt,))?.call_method0("all")?;

    let devices = PyList::empty(py);
    for row in targets.try_iter()? {
        let r = row?;
        let d = PyDict::new(py);
        d.set_item("number", r.getattr("label")?)?;
        d.set_item("acked_at", r.getattr("acked_at")?)?;
        devices.append(d)?;
    }

    let out = PyDict::new(py);
    out.set_item("id", job_id)?;
    out.set_item("requested_at", job.getattr("requested_at")?)?;
    out.set_item("completed_at", job.getattr("completed_at")?)?;
    out.set_item("server_deleted", true)?;
    out.set_item("devices", devices)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn privacy_purge_child(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    devices: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let sa = py.import("sqlalchemy")?;
    let delete_fn = sa.getattr("delete")?;
    let select_fn = sa.getattr("select")?;
    let models = py.import("server.app.models")?;
    let amodels = py.import("server.app.agent_models")?;
    let qmodels = py.import("server.app.quota_models")?;
    let pmodels = py.import("server.app.privacy_models")?;

    let mut device_ids: Vec<String> = Vec::new();
    for dev in devices.try_iter()? {
        device_ids.push(dev?.getattr("id")?.extract::<String>()?);
    }
    let py_dev_ids = PyList::new(py, &device_ids)?;

    let auth_sess = models.getattr("AuthSession")?;
    let reauth = models.getattr("Reauth")?;
    let q_lease = qmodels.getattr("QuotaLease")?;
    let lease_rec = qmodels.getattr("LeaseReceipt")?;
    let lease_alloc = qmodels.getattr("LeaseAllocation")?;
    let pv_cls = models.getattr("PolicyVersion")?;
    let events_tbl = models.getattr("events")?;
    let receipt_cls = models.getattr("Receipt")?;
    let ev_deliv = pmodels.getattr("EventDelivery")?;

    let child_sessions = select_fn
        .call1((auth_sess.getattr("token_hash")?,))?
        .call_method1("where", (sa::eq(&auth_sess.getattr("child_scope_id")?, child_id)?,))?;
    let leases = select_fn
        .call1((q_lease.getattr("id")?,))?
        .call_method1("where", (sa::eq(&q_lease.getattr("child_id")?, child_id)?,))?;
    let revisions = select_fn
        .call1((pv_cls.getattr("id")?,))?
        .call_method1("where", (sa::eq(&pv_cls.getattr("child_id")?, child_id)?,))?;

    db.call_method1(
        "execute",
        (delete_fn
            .call1((&reauth,))?
            .call_method1("where", (reauth.getattr("session_hash")?.call_method1("in_", (&child_sessions,))?,))?,),
    )?;
    db.call_method1(
        "execute",
        (delete_fn
            .call1((&auth_sess,))?
            .call_method1("where", (sa::eq(&auth_sess.getattr("child_scope_id")?, child_id)?,))?,),
    )?;
    db.call_method1(
        "execute",
        (delete_fn
            .call1((&lease_rec,))?
            .call_method1("where", (lease_rec.getattr("lease_id")?.call_method1("in_", (&leases,))?,))?,),
    )?;
    db.call_method1(
        "execute",
        (delete_fn
            .call1((&lease_alloc,))?
            .call_method1("where", (lease_alloc.getattr("lease_id")?.call_method1("in_", (&leases,))?,))?,),
    )?;
    db.call_method1(
        "execute",
        (delete_fn
            .call1((&events_tbl,))?
            .call_method1("where", (sa::eq(&events_tbl.getattr("c")?.getattr("child_id")?, child_id)?,))?,),
    )?;

    let scope_subq = select_fn
        .call1((ev_deliv.getattr("scope")?,))?
        .call_method1("where", (ev_deliv.getattr("device_id")?.call_method1("in_", (&py_dev_ids,))?,))?;
    let c1 = receipt_cls.getattr("scope")?.call_method1("in_", (&scope_subq,))?;
    let c2 = receipt_cls.getattr("result_ref")?.call_method1("in_", (&revisions,))?;
    let c3 = sa::eq(&receipt_cls.getattr("result_ref")?, child_id)?;
    let receipt_cond = sa::or_(&sa::or_(&c1, &c2)?, &c3)?;
    db.call_method1(
        "execute",
        (delete_fn.call1((&receipt_cls,))?.call_method1("where", (receipt_cond,))?,),
    )?;

    let by_child = [
        models.getattr("Audit")?,
        amodels.getattr("AgentChildRequest")?,
        amodels.getattr("AgentCommand")?,
        models.getattr("Enrollment")?,
        qmodels.getattr("QuotaWarning")?,
        q_lease,
        qmodels.getattr("QuotaLedger")?,
        qmodels.getattr("QuotaAccount")?,
        qmodels.getattr("ParentTask")?,
        qmodels.getattr("ParentPause")?,
    ];
    for model in by_child {
        db.call_method1(
            "execute",
            (delete_fn.call1((&model,))?.call_method1("where", (sa::eq(&model.getattr("child_id")?, child_id)?,))?,),
        )?;
    }

    let by_dev = [
        amodels.getattr("AgentPresence")?,
        models.getattr("DeviceCredential")?,
        models.getattr("DevicePolicyKey")?,
    ];
    for model in by_dev {
        db.call_method1(
            "execute",
            (delete_fn.call1((&model,))?.call_method1("where", (model.getattr("device_id")?.call_method1("in_", (&py_dev_ids,))?,))?,),
        )?;
    }

    let outbox_cls = models.getattr("Outbox")?;
    let mut targets = Vec::with_capacity(1 + device_ids.len());
    targets.push(child_id.to_string());
    targets.extend(device_ids);
    let py_targets = PyList::new(py, targets)?;
    db.call_method1(
        "execute",
        (delete_fn.call1((&outbox_cls,))?.call_method1("where", (outbox_cls.getattr("target")?.call_method1("in_", (&py_targets,))?,))?,),
    )?;

    for model in [
        models.getattr("Device")?,
        pv_cls,
        models.getattr("Policy")?,
    ] {
        db.call_method1(
            "execute",
            (delete_fn.call1((&model,))?.call_method1("where", (sa::eq(&model.getattr("child_id")?, child_id)?,))?,),
        )?;
    }
    let child_cls = models.getattr("Child")?;
    db.call_method1(
        "execute",
        (delete_fn.call1((&child_cls,))?.call_method1("where", (sa::eq(&child_cls.getattr("id")?, child_id)?,))?,),
    )?;
    Ok(())
}

#[pyfunction]
pub fn privacy_reapply_deletions(
    py: Python<'_>,
    database: &Bound<'_, PyAny>,
    path: &Bound<'_, PyAny>,
) -> PyResult<i64> {
    let records_list = read_journal(py, path)?;
    let records = records_list.bind(py);
    if records.is_empty() {
        return Ok(0);
    }
    let mut acks: HashMap<String, i64> = HashMap::new();
    let mut deletions: Vec<Bound<'_, PyDict>> = Vec::new();
    for item in records.iter() {
        let d = item.cast::<PyDict>()?;
        let t: String = d.get_item("type")?.unwrap().extract()?;
        if t == "ack" {
            let ph: String = d.get_item("proof_hash")?.unwrap().extract()?;
            let aa: i64 = d.get_item("acked_at")?.unwrap().extract()?;
            acks.insert(ph, aa);
        } else if t == "deletion" {
            deletions.push(d.clone());
        }
    }

    let sa = py.import("sqlalchemy")?;
    let select_fn = sa.getattr("select")?;
    let models = py.import("server.app.models")?;
    let pmodels = py.import("server.app.privacy_models")?;
    let child_cls = models.getattr("Child")?;
    let dev_cls = models.getattr("Device")?;
    let pp_cls = models.getattr("ParentProfile")?;
    let job_cls = pmodels.getattr("DeletionJob")?;
    let target_cls = pmodels.getattr("DeletionTarget")?;

    let mut tx = TransactionCtx::new(database.clone().unbind());
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<i64> {
        let db = db_obj.bind(py);
        let mut purged = 0i64;
        for row in deletions {
            let cid: String = row.get_item("child_id")?.unwrap().extract()?;
            let jid: String = row.get_item("job_id")?.unwrap().extract()?;
            let oid: String = row.get_item("owner_id")?.unwrap().extract()?;
            let req_at: i64 = row.get_item("requested_at")?.unwrap().extract()?;

            if !db.call_method1("get", (&child_cls, &cid))?.is_none() {
                let d_stmt = select_fn
                    .call1((&dev_cls,))?
                    .call_method1("where", (sa::eq(&dev_cls.getattr("child_id")?, &cid)?,))?;
                let devices = db.call_method1("scalars", (d_stmt,))?.call_method0("all")?;
                privacy_purge_child(py, db, &cid, &devices)?;
                purged += 1;
            }
            let mut job = db.call_method1("get", (&job_cls, &jid))?;
            if job.is_none() {
                if db.call_method1("get", (&pp_cls, &oid))?.is_none() {
                    continue;
                }
                let kw = PyDict::new(py);
                kw.set_item("id", &jid)?;
                kw.set_item("owner_id", &oid)?;
                kw.set_item("requested_at", req_at)?;
                kw.set_item("completed_at", py.None())?;
                job = job_cls.call((), Some(&kw))?;
                db.call_method1("add", (&job,))?;
                db.call_method0("flush")?;
            }
            let mut stamps: Vec<Option<i64>> = Vec::new();
            for pair in row.get_item("targets")?.unwrap().try_iter()? {
                let p_obj = pair?;
                let proof: String = p_obj.get_item(0)?.extract()?;
                let label: i64 = p_obj.get_item(1)?.extract()?;
                let mut target = db.call_method1("get", (&target_cls, &proof))?;
                if target.is_none() {
                    let kw = PyDict::new(py);
                    kw.set_item("proof_hash", &proof)?;
                    kw.set_item("job_id", job.getattr("id")?)?;
                    kw.set_item("label", label)?;
                    target = target_cls.call((), Some(&kw))?;
                    db.call_method1("add", (&target,))?;
                }
                if target.getattr("acked_at")?.is_none() {
                    if let Some(&aa) = acks.get(&proof) {
                        target.setattr("acked_at", aa)?;
                    }
                }
                let aa_opt: Option<i64> = target.getattr("acked_at")?.extract()?;
                stamps.push(aa_opt);
            }
            if job.getattr("completed_at")?.is_none() && stamps.iter().all(|s| s.is_some()) {
                let comp = stamps.iter().flatten().copied().max().unwrap_or(req_at);
                job.setattr("completed_at", comp)?;
            }
        }
        Ok(purged)
    })();

    let none = py.None().into_bound(py);
    match res {
        Ok(count) => {
            tx.__exit__(py, &none, &none, &none)?;
            Ok(count)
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
pub fn privacy_start_deletion(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let sa = py.import("sqlalchemy")?;
    let select_fn = sa.getattr("select")?;
    let orm = py.import("sqlalchemy.orm")?;
    let session_cls = orm.getattr("Session")?;
    let http_mod = py.import("server.app.http")?;
    let auth_mod = py.import("server.app.auth")?;
    let live_mod = py.import("server.app.live")?;
    let models = py.import("server.app.models")?;
    let pmodels = py.import("server.app.privacy_models")?;

    let eng = http_mod.getattr("engine")?.call1((request,))?;
    let parent_roles = PySet::new(py, ["parent"])?;

    let owner: String = {
        let sess = session_cls.call1((&eng,))?;
        let db = sess.call_method0("__enter__")?;
        let res = (|| -> PyResult<String> {
            let kw = PyDict::new(py);
            kw.set_item("roles", &parent_roles)?;
            kw.set_item("write", true)?;
            let actor = http_mod.getattr("browser")?.call((&db, request), Some(&kw))?;
            actor.getattr("user")?.getattr("id")?.extract()
        })();
        let none = py.None().into_bound(py);
        let _ = sess.call_method1("__exit__", (&none, &none, &none));
        res?
    };

    http_mod
        .getattr("rate")?
        .call1((request, "deletion", &owner, 3i64, 3600i64))?;

    let dev_cls = models.getattr("Device")?;
    let job_cls = pmodels.getattr("DeletionJob")?;
    let target_cls = pmodels.getattr("DeletionTarget")?;

    let mut tx = TransactionCtx::new(eng.unbind());
    let db_obj = tx.__enter__(py)?;
    let (child_id, result) = {
        let db = db_obj.bind(py);
        let run = (|| -> PyResult<(String, Py<PyDict>)> {
            let kw = PyDict::new(py);
            kw.set_item("roles", &parent_roles)?;
            kw.set_item("write", true)?;
            let actor = http_mod.getattr("browser")?.call((db, request), Some(&kw))?;
            let cid_obj = body.getattr("child_id")?;
            let child = http_mod.getattr("owned_child")?.call1((db, &actor, &cid_obj))?;
            let stamp: i64 = http_mod.getattr("now")?.call1((request,))?.extract()?;
            let reauth_tok = body.getattr("reauth_token")?;
            auth_mod
                .getattr("use_capability")?
                .call1((db, &actor, &reauth_tok, "data-delete", stamp))?;

            let child_id: String = child.getattr("id")?.extract()?;
            let dev_stmt = select_fn
                .call1((&dev_cls,))?
                .call_method1("where", (sa::eq(&dev_cls.getattr("child_id")?, &child_id)?,))?
                .call_method1(
                    "order_by",
                    (dev_cls.getattr("enrolled_at")?, dev_cls.getattr("id")?),
                )?;
            let devices = db.call_method1("scalars", (dev_stmt,))?.call_method0("all")?;
            let dev_list: Vec<Bound<'_, PyAny>> = devices.try_iter()?.collect::<PyResult<_>>()?;

            let job_id = new_uuid_v4()?;
            let owner_id: String = actor.getattr("user")?.getattr("id")?.extract()?;
            let completed_at = if dev_list.is_empty() {
                stamp.into_pyobject(py)?.into_any().unbind()
            } else {
                py.None()
            };
            let j_kw = PyDict::new(py);
            j_kw.set_item("id", &job_id)?;
            j_kw.set_item("owner_id", &owner_id)?;
            j_kw.set_item("requested_at", stamp)?;
            j_kw.set_item("completed_at", completed_at)?;
            let job = job_cls.call((), Some(&j_kw))?;
            db.call_method1("add", (&job,))?;
            db.call_method0("flush")?;

            let cfg = http_mod.getattr("settings")?.call1((request,))?;
            let mkey = cfg.getattr("master_key")?;
            let jpath = cfg.getattr("journal_path")?;

            let targets_py = PyList::empty(py);
            for (idx0, device) in dev_list.iter().enumerate() {
                let label = (idx0 + 1) as i64;
                let fp: String = device.getattr("installation_fingerprint_hash")?.extract()?;
                let proof = privacy_proof_hash(py, &mkey, &fp)?;
                let pair = PyList::empty(py);
                pair.append(&proof)?;
                pair.append(label)?;
                targets_py.append(pair)?;

                let t_kw = PyDict::new(py);
                t_kw.set_item("proof_hash", &proof)?;
                t_kw.set_item("job_id", &job_id)?;
                t_kw.set_item("label", label)?;
                let t_inst = target_cls.call((), Some(&t_kw))?;
                db.call_method1("add", (t_inst,))?;
            }

            let py_devs = PyList::new(py, dev_list)?;
            privacy_purge_child(py, db, &child_id, py_devs.as_any())?;
            db.call_method0("flush")?;

            let rec = PyDict::new(py);
            rec.set_item("type", "deletion")?;
            rec.set_item("job_id", &job_id)?;
            rec.set_item("owner_id", &owner_id)?;
            rec.set_item("child_id", &child_id)?;
            rec.set_item("requested_at", stamp)?;
            rec.set_item("targets", targets_py)?;
            append_journal(py, &jpath, &rec)?;

            let view = privacy_job_view(py, db, &job)?;
            Ok((child_id, view))
        })();
        let none = py.None().into_bound(py);
        match run {
            Ok(pair) => {
                tx.__exit__(py, &none, &none, &none)?;
                pair
            }
            Err(err) => {
                let ty = err.get_type(py).into_any();
                let val = err.value(py).clone().into_any();
                let _ = tx.__exit__(py, &ty, &val, &none);
                return Err(err);
            }
        }
    };
    live_mod.getattr("publish_live")?.call1((request, child_id))?;
    Ok(result)
}

#[pyfunction]
pub fn privacy_list_deletions(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let sa = py.import("sqlalchemy")?;
    let select_fn = sa.getattr("select")?;
    let session_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;
    let http_mod = py.import("server.app.http")?;
    let pmodels = py.import("server.app.privacy_models")?;
    let job_cls = pmodels.getattr("DeletionJob")?;
    let eng = http_mod.getattr("engine")?.call1((request,))?;
    let parent_roles = PySet::new(py, ["parent"])?;

    let sess = session_cls.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let kw = PyDict::new(py);
        kw.set_item("roles", &parent_roles)?;
        let actor = http_mod.getattr("browser")?.call((&db, request), Some(&kw))?;
        let uid = actor.getattr("user")?.getattr("id")?;
        let stmt = select_fn
            .call1((&job_cls,))?
            .call_method1("where", (sa::eq(&job_cls.getattr("owner_id")?, &uid)?,))?
            .call_method1("order_by", (job_cls.getattr("requested_at")?.call_method0("desc")?,))?
            .call_method1("limit", (100i64,))?;
        let jobs = db.call_method1("scalars", (stmt,))?.call_method0("all")?;
        let items = PyList::empty(py);
        for job in jobs.try_iter()? {
            items.append(privacy_job_view(py, &db, &job?)?)?;
        }
        let out = PyDict::new(py);
        out.set_item("items", items)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn privacy_read_deletion(
    py: Python<'_>,
    job_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let sa = py.import("sqlalchemy")?;
    let select_fn = sa.getattr("select")?;
    let session_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;
    let http_mod = py.import("server.app.http")?;
    let pmodels = py.import("server.app.privacy_models")?;
    let job_cls = pmodels.getattr("DeletionJob")?;
    let eng = http_mod.getattr("engine")?.call1((request,))?;
    let parent_roles = PySet::new(py, ["parent"])?;

    let sess = session_cls.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let kw = PyDict::new(py);
        kw.set_item("roles", &parent_roles)?;
        let actor = http_mod.getattr("browser")?.call((&db, request), Some(&kw))?;
        let uid = actor.getattr("user")?.getattr("id")?;
        let jid_str = job_id.str()?.extract::<String>()?;
        let stmt = select_fn
            .call1((&job_cls,))?
            .call_method1(
                "where",
                (
                    sa::eq(&job_cls.getattr("id")?, &jid_str)?,
                    sa::eq(&job_cls.getattr("owner_id")?, &uid)?,
                ),
            )?;
        let job = db.call_method1("scalar", (stmt,))?;
        if job.is_none() {
            return Err(missing_error(py));
        }
        privacy_job_view(py, &db, &job)
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

fn hex_decode_strict(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or(())?;
        let lo = (pair[1] as char).to_digit(16).ok_or(())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[pyfunction]
pub fn privacy_target_for(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    proof: &str,
) -> PyResult<Py<PyAny>> {
    let raw = hex_decode_strict(proof).map_err(|_| PyValueError::new_err("Invalid proof hex"))?;
    let fingerprint = sha256_hex(&raw);
    let http_mod = py.import("server.app.http")?;
    let mkey = http_mod.getattr("settings")?.call1((request,))?.getattr("master_key")?;
    let ph = privacy_proof_hash(py, &mkey, &fingerprint)?;
    let target_cls = py.import("server.app.privacy_models")?.getattr("DeletionTarget")?;
    let target = db.call_method1("get", (&target_cls, &ph))?;
    if target.is_none() {
        return Err(missing_error(py));
    }
    Ok(target.unbind())
}

#[pyfunction]
pub fn privacy_check(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let http_mod = py.import("server.app.http")?;
    let peer = http_mod.getattr("peer")?.call1((request,))?;
    http_mod
        .getattr("rate")?
        .call1((request, "deletion-check", &peer, 60i64, 60i64))?;
    let eng = http_mod.getattr("engine")?.call1((request,))?;
    let session_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;
    let sess = session_cls.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let proof: String = body.getattr("proof")?.extract()?;
        let target = privacy_target_for(py, &db, request, &proof)?;
        let out = PyDict::new(py);
        out.set_item("job_id", target.bind(py).getattr("job_id")?)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn privacy_ack(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let http_mod = py.import("server.app.http")?;
    let peer = http_mod.getattr("peer")?.call1((request,))?;
    http_mod
        .getattr("rate")?
        .call1((request, "deletion-ack", &peer, 60i64, 60i64))?;
    let eng = http_mod.getattr("engine")?.call1((request,))?;
    let sa = py.import("sqlalchemy")?;
    let select_fn = sa.getattr("select")?;
    let func_mod = sa.getattr("func")?;
    let pmodels = py.import("server.app.privacy_models")?;
    let dt_cls = pmodels.getattr("DeletionTarget")?;
    let job_cls = pmodels.getattr("DeletionJob")?;

    let mut tx = TransactionCtx::new(eng.unbind());
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        let proof: String = body.getattr("proof")?.extract()?;
        let target_obj = privacy_target_for(py, db, request, &proof)?;
        let target = target_obj.bind(py);
        let body_jid = body.getattr("job_id")?.str()?.extract::<String>()?;
        let t_jid: String = target.getattr("job_id")?.extract()?;
        if t_jid != body_jid {
            return Err(missing_error(py));
        }
        if target.getattr("acked_at")?.is_none() {
            let stamp: i64 = http_mod.getattr("now")?.call1((request,))?.extract()?;
            target.setattr("acked_at", stamp)?;
            db.call_method0("flush")?;
            let jpath = http_mod
                .getattr("settings")?
                .call1((request,))?
                .getattr("journal_path")?;
            let rec = PyDict::new(py);
            rec.set_item("type", "ack")?;
            rec.set_item("job_id", &t_jid)?;
            rec.set_item("proof_hash", target.getattr("proof_hash")?)?;
            rec.set_item("acked_at", stamp)?;
            append_journal(py, &jpath, &rec)?;

            let pending_stmt = select_fn
                .call1((func_mod.call_method0("count")?,))?
                .call_method1("select_from", (&dt_cls,))?
                .call_method1(
                    "where",
                    (
                        sa::eq(&dt_cls.getattr("job_id")?, &t_jid)?,
                        dt_cls.getattr("acked_at")?.call_method1("is_", (py.None(),))?,
                    ),
                )?;
            let pending: i64 = db.call_method1("scalar", (pending_stmt,))?.extract()?;
            if pending == 0 {
                db.call_method1("get", (&job_cls, &t_jid))?
                    .setattr("completed_at", stamp)?;
            }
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
#[pyo3(signature = (database, stamp, journal=None))]
pub fn privacy_clean_expired(
    py: Python<'_>,
    database: &Bound<'_, PyAny>,
    stamp: i64,
    journal: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let cutoff = stamp - ACTIVITY_AGE;
    if let Some(j) = journal {
        if !j.is_none() {
            prune_journal(py, j, stamp)?;
        }
    }
    let (oy, om, od, _, _, _) = utc_parts_from_unix_secs(cutoff - 86400);
    let old_day = crate::time_tz::format_ymd(oy, om, od);

    let sa = py.import("sqlalchemy")?;
    let delete_fn = sa.getattr("delete")?;
    let select_fn = sa.getattr("select")?;
    let text_fn = sa.getattr("text")?;
    let models = py.import("server.app.models")?;
    let amodels = py.import("server.app.agent_models")?;
    let qmodels = py.import("server.app.quota_models")?;

    let events_tbl = models.getattr("events")?;
    let q_lease = qmodels.getattr("QuotaLease")?;
    let lease_rec = qmodels.getattr("LeaseReceipt")?;
    let lease_alloc = qmodels.getattr("LeaseAllocation")?;
    let enroll = models.getattr("Enrollment")?;
    let totp = models.getattr("Totp")?;
    let auth_sess = models.getattr("AuthSession")?;
    let reauth = models.getattr("Reauth")?;

    let mut tx = TransactionCtx::new(database.clone().unbind());
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        db.call_method1(
            "execute",
            (delete_fn.call1((&events_tbl,))?.call_method1(
                "where",
                (sa::le(&events_tbl.getattr("c")?.getattr("ts")?, cutoff)?,),
            )?,),
        )?;

        let old_leases = select_fn
            .call1((q_lease.getattr("id")?,))?
            .call_method1("where", (sa::lt(&q_lease.getattr("day")?, &old_day)?,))?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&lease_rec,))?
                .call_method1("where", (lease_rec.getattr("lease_id")?.call_method1("in_", (&old_leases,))?,))?,),
        )?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&lease_alloc,))?
                .call_method1("where", (lease_alloc.getattr("lease_id")?.call_method1("in_", (&old_leases,))?,))?,),
        )?;
        for model in [
            q_lease,
            qmodels.getattr("QuotaLedger")?,
            qmodels.getattr("QuotaAccount")?,
            qmodels.getattr("QuotaWarning")?,
        ] {
            db.call_method1(
                "execute",
                (delete_fn
                    .call1((&model,))?
                    .call_method1("where", (sa::lt(&model.getattr("day")?, &old_day)?,))?,),
            )?;
        }

        let cmd_cls = amodels.getattr("AgentCommand")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&cmd_cls,))?
                .call_method1("where", (sa::le(&cmd_cls.getattr("created_at")?, cutoff)?,))?,),
        )?;
        let pause_cls = qmodels.getattr("ParentPause")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&pause_cls,))?
                .call_method1("where", (sa::le(&pause_cls.getattr("ends_at")?, cutoff)?,))?,),
        )?;
        let task_cls = qmodels.getattr("ParentTask")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&task_cls,))?
                .call_method1("where", (sa::le(&task_cls.getattr("deadline")?, cutoff)?,))?,),
        )?;
        db.call_method1(
            "execute",
            (delete_fn.call1((&enroll,))?.call_method1(
                "where",
                (
                    enroll.getattr("used_at")?.call_method1("is_", (py.None(),))?,
                    sa::le(&enroll.getattr("expires_at")?, stamp)?,
                ),
            )?,),
        )?;
        let dev_cred = models.getattr("DeviceCredential")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&dev_cred,))?
                .call_method1("where", (sa::le(&dev_cred.getattr("refresh_expires")?, stamp)?,))?,),
        )?;
        let rb_cls = models.getattr("RateBucket")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&rb_cls,))?
                .call_method1("where", (sa::le(&rb_cls.getattr("expires_at")?, stamp)?,))?,),
        )?;
        db.call_method1(
            "execute",
            (delete_fn.call1((&totp,))?.call_method1(
                "where",
                (
                    totp.getattr("enabled")?.call_method1("is_", (false,))?,
                    sa::le(&totp.getattr("pending_until")?, stamp)?,
                ),
            )?,),
        )?;

        let exp_cond = sa::or_(
            &sa::le(&auth_sess.getattr("expires_at")?, stamp)?,
            auth_sess.getattr("revoked_at")?.call_method1("is_not", (py.None(),))?,
        )?;
        let expired_sessions = select_fn
            .call1((auth_sess.getattr("token_hash")?,))?
            .call_method1("where", (exp_cond,))?;
        let reauth_cond = sa::or_(
            &sa::le(&reauth.getattr("expires_at")?, stamp)?,
            reauth.getattr("session_hash")?.call_method1("in_", (&expired_sessions,))?,
        )?;
        db.call_method1(
            "execute",
            (delete_fn.call1((&reauth,))?.call_method1("where", (reauth_cond,))?,),
        )?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&auth_sess,))?
                .call_method1("where", (auth_sess.getattr("token_hash")?.call_method1("in_", (&expired_sessions,))?,))?,),
        )?;

        let rec_cls = models.getattr("Receipt")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&rec_cls,))?
                .call_method1("where", (sa::le(&rec_cls.getattr("expires_at")?, stamp)?,))?,),
        )?;
        let acr_cls = amodels.getattr("AgentChildRequest")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&acr_cls,))?
                .call_method1("where", (sa::le(&acr_cls.getattr("created_at")?, cutoff)?,))?,),
        )?;
        let audit_cls = models.getattr("Audit")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&audit_cls,))?
                .call_method1("where", (sa::le(&audit_cls.getattr("timestamp")?, cutoff)?,))?,),
        )?;
        let ob_cls = models.getattr("Outbox")?;
        db.call_method1(
            "execute",
            (delete_fn
                .call1((&ob_cls,))?
                .call_method1("where", (sa::le(&ob_cls.getattr("created_at")?, cutoff)?,))?,),
        )?;
        Ok(())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(()) => {
            tx.__exit__(py, &none, &none, &none)?;
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    }

    let conn_ctx = database.call_method0("connect")?;
    let conn = conn_ctx.call_method0("__enter__")?;
    let ckpt = conn.call_method1("execute", (text_fn.call1(("PRAGMA wal_checkpoint(PASSIVE)",))?,));
    let _ = conn_ctx.call_method1("__exit__", (&none, &none, &none));
    ckpt?;
    Ok(())
}

#[pyfunction]
pub fn privacy_main(py: Python<'_>) -> PyResult<()> {
    let cfg_mod = py.import("server.app.config")?;
    let db_mod = py.import("server.app.db")?;
    let cfg = cfg_mod.getattr("Settings")?.call_method0("from_env")?;
    let database = db_mod.getattr("make_engine")?.call1((cfg.getattr("database_url")?,))?;
    let jpath = cfg.getattr("journal_path")?;
    let res = privacy_reapply_deletions(py, &database, &jpath);
    let _ = database.call_method0("dispose");
    let count = res?;
    crate::cli_launchers::py_print(py, format!("Reapplied erasures: {count}"))?;
    Ok(())
}
