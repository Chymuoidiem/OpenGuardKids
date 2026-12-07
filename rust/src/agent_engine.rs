use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use pyo3::exceptions::{PyKeyError, PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict, PyList, PySet, PyTuple};
use std::collections::HashSet;
use std::sync::OnceLock;

use crate::agent_core::{
    fp_app_group, fp_approved_study_app, fp_approved_study_rule, fp_decide_app, fp_study_access_open,
    fp_study_slot_open,
};
use crate::domain::psl_privatesuffix;
use crate::json_jcs::{parse_json_bytes, JsonVal};

static AE_WS_EXC: OnceLock<Py<PyAny>> = OnceLock::new();
static AE_MONO_FN: OnceLock<Py<PyAny>> = OnceLock::new();
static AE_DECISION_CLS: OnceLock<Py<PyAny>> = OnceLock::new();

fn ae_mono_fn<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(f) = AE_MONO_FN.get() {
        return Ok(f.bind(py).clone());
    }
    let f = py.import("time")?.getattr("monotonic")?;
    let _ = AE_MONO_FN.set(f.clone().unbind());
    Ok(f)
}

fn ae_decision_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AE_DECISION_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("agent.filter_policy")?.getattr("Decision")?;
    let _ = AE_DECISION_CLS.set(c.clone().unbind());
    Ok(c)
}
use crate::security::{bytes_to_hex, ct_eq_bytes, new_uuid_v4, random_bytes, sha256_hex};
use crate::server_core::{normalize_domain_uts46, policy_digest, study_setting, verify_envelope};
use crate::server_quota_reports::{quota_grant_mac, quota_lease_pools};
use crate::time_tz::local_parts_for_ts;

const AGENT_APP_NAME: &str = "OpenGuard Kids";
const STUDY_POOL: &str = "study";
const EXHAUSTED_RETRY_SECONDS: i64 = 5;
const STUDY_SIGNAL_TTL: f64 = 1.6;
const STUDY_ORIGIN: &str = "chrome-extension://piifeldikphgnlcmijpimcbbjfchhapj";
const FRESH_SECONDS: i64 = 259200;
const HEARTBEAT_SECONDS: f64 = 60.0;
const POLL_SECONDS: f64 = 2.0;
const TRAY_LEASE_SECONDS: f64 = 3.0;
pub(crate) const LOCK_NOTICE: &str = "Phiên Windows sẽ khóa. Phụ huynh đã chọn Khóa ngay. Em có thể đăng nhập bằng mật khẩu hoặc mã PIN Windows và gửi yêu cầu thêm giờ.";
pub(crate) const UNLOCK_NOTICE: &str = "Phụ huynh đã gỡ lệnh Khóa ngay của OpenGuard Kids. Em vẫn đăng nhập Windows như bình thường.";

fn with_guard<F, R>(py: Python<'_>, guard: &Bound<'_, PyAny>, f: F) -> PyResult<R>
where
    F: FnOnce() -> PyResult<R>,
{
    guard.call_method0("__enter__")?;
    let res = f();
    let none = py.None().into_bound(py);
    match &res {
        Ok(_) => {
            guard.call_method1("__exit__", (&none, &none, &none))?;
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = guard.call_method1("__exit__", (&ty, &val, &none));
        }
    }
    res
}

fn b64url_decode(encoded: &str) -> PyResult<Vec<u8>> {
    let trimmed = encoded.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(encoded))
        .map_err(|_| PyValueError::new_err("Invalid base64url key"))
}

fn is_study_browser(name: &str) -> bool {
    matches!(name, "chrome.exe" | "msedge.exe")
}

fn iso_day_from_parts(y: i64, m: u32, d: u32) -> String {
    format!("{y:04}-{m:02}-{d:02}")
}

#[inline]
fn py_dict_get_bool(d: &Bound<'_, PyAny>, key: &str, default: bool) -> PyResult<bool> {
    if let Ok(dict) = d.cast::<PyDict>() {
        return match dict.get_item(key)? {
            Some(v) => v.is_truthy(),
            None => Ok(default),
        };
    }
    let v = d.call_method1("get", (key, default))?;
    v.is_truthy()
}

#[inline]
pub(crate) fn py_dict_get_i64(d: &Bound<'_, PyAny>, key: &str, default: i64) -> PyResult<i64> {
    if let Ok(dict) = d.cast::<PyDict>() {
        return match dict.get_item(key)? {
            Some(v) if !v.is_none() => v.extract(),
            _ => Ok(default),
        };
    }
    let v = d.call_method1("get", (key, default))?;
    if v.is_none() {
        Ok(default)
    } else {
        v.extract()
    }
}

fn extract_ctx(ctx_any: &Bound<'_, PyAny>) -> PyResult<Option<(String, Option<String>, i64)>> {
    if ctx_any.is_none() {
        return Ok(None);
    }
    let day: String = ctx_any.get_item(0)?.extract()?;
    let grp: Option<String> = ctx_any.get_item(1)?.extract()?;
    let ver: i64 = ctx_any.get_item(2)?.extract()?;
    Ok(Some((day, grp, ver)))
}

fn make_ctx<'py>(
    py: Python<'py>,
    day: &str,
    group: Option<&str>,
    version: i64,
) -> PyResult<Bound<'py, PyTuple>> {
    let grp_obj = match group {
        Some(g) => g.into_pyobject(py)?.into_any().unbind(),
        None => py.None(),
    };
    PyTuple::new(
        py,
        [
            day.into_pyobject(py)?.into_any().unbind(),
            grp_obj,
            version.into_pyobject(py)?.into_any().unbind(),
        ],
    )
}

fn is_work_error(py: Python<'_>, err: &PyErr) -> PyResult<bool> {
    if err.is_instance_of::<PyOSError>(py)
        || err.is_instance_of::<PyValueError>(py)
        || err.is_instance_of::<PyKeyError>(py)
        || err.is_instance_of::<PyTypeError>(py)
    {
        return Ok(true);
    }
    let ws_exc = match AE_WS_EXC.get() {
        Some(c) => c.bind(py).clone(),
        None => {
            let c = py.import("websockets.exceptions")?.getattr("WebSocketException")?;
            let _ = AE_WS_EXC.set(c.clone().unbind());
            c
        }
    };
    Ok(err.is_instance(py, &ws_exc))
}

// ---------------------------------------------------------------------------
// agent/quota.py (Counter)
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn cnt_init(py: Python<'_>, slf: &Bound<'_, PyAny>, store: &Bound<'_, PyAny>) -> PyResult<()> {
    slf.setattr("store", store)?;
    let rlock = py.import("threading")?.getattr("RLock")?.call0()?;
    slf.setattr("guard", rlock)?;
    let read = store.call_method0("read_quota")?;
    let data = if !read.is_none() && read.is_truthy()? {
        read
    } else {
        let d = PyDict::new(py);
        d.set_item("leases", PyDict::new(py))?;
        d.set_item("warnings", PyList::empty(py))?;
        d.set_item("eye_seconds", 0i64)?;
        d.set_item("alerts", PyList::empty(py))?;
        d.into_any()
    };
    data.call_method1("setdefault", ("warning_outbox", PyList::empty(py)))?;
    data.call_method1("setdefault", ("closed", PyDict::new(py)))?;
    data.call_method1("setdefault", ("daily_consumed", PyDict::new(py)))?;
    slf.setattr("data", data)?;
    slf.setattr("last", py.None())?;
    slf.setattr("awake_last", py.None())?;
    slf.setattr("credit", 0.0f64)?;
    slf.setattr("credit_key", py.None())?;
    slf.setattr("group_credit", PyDict::new(py))?;
    slf.setattr("group_keys", PyDict::new(py))?;
    slf.setattr("active", false)?;
    slf.setattr("segment", py.None())?;
    slf.setattr("fraction", 0.0f64)?;
    slf.setattr("context", py.None())?;
    slf.setattr("studying", false)?;
    slf.setattr("study_wait", (py.None(), 0i64))?;
    slf.setattr("remaining", py.None())?;
    slf.setattr("reason", py.None())?;
    slf.setattr("ready", false)?;
    slf.setattr("funding_checked", PySet::empty(py)?)?;
    slf.setattr("server_exhausted", PyDict::new(py))?;
    slf.setattr("exhausted_retry_at", 0i64)?;
    slf.setattr("eligible", true)?;
    slf.setattr("prefetch_capped", py.None())?;
    slf.setattr("credentials", py.None())?;
    cnt_recover_segment(py, slf)?;
    cnt_save(py, slf)
}

#[pyfunction]
pub fn cnt_recover_segment(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let data = slf.getattr("data")?;
    let row = data.call_method1("pop", ("open_segment", py.None()))?;
    if row.is_none() || !row.is_truthy()? {
        return Ok(());
    }
    let res = (|| -> PyResult<()> {
        let secs = row.get_item("seconds")?.extract::<f64>()? as i64;
        if secs < 1 {
            return Ok(());
        }
        let ev = PyDict::new(py);
        ev.set_item("ts", row.get_item("ts")?)?;
        ev.set_item("device_id", row.get_item("device_id")?)?;
        ev.set_item("child_id", row.get_item("child_id")?)?;
        ev.set_item("policy_id", row.get_item("policy_id")?)?;
        ev.set_item("type", "app_stop")?;
        ev.set_item("subject", row.get_item("app")?)?;
        ev.set_item("duration_sec", secs)?;
        slf.getattr("store")?.call_method1("add_event", (ev,))?;
        Ok(())
    })();
    match res {
        Ok(()) => Ok(()),
        Err(err)
            if err.is_instance_of::<PyOSError>(py)
                || err.is_instance_of::<PyValueError>(py)
                || err.is_instance_of::<PyKeyError>(py)
                || err.is_instance_of::<PyTypeError>(py) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn cnt_save(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let seg = slf.getattr("segment")?;
    let creds = slf.getattr("credentials")?;
    let data = slf.getattr("data")?;
    if !seg.is_none() && seg.is_truthy()? && !creds.is_none() && creds.is_truthy()? {
        let policy = seg.get_item(0)?;
        let stamp: f64 = seg.get_item(1)?.extract()?;
        let app = seg.get_item(2)?;
        let seconds = seg.get_item(3)?;
        let open_seg = PyDict::new(py);
        open_seg.set_item("ts", stamp as i64)?;
        open_seg.set_item("app", app)?;
        open_seg.set_item("seconds", seconds)?;
        open_seg.set_item("policy_id", policy.get_item("policy_id")?)?;
        open_seg.set_item("device_id", creds.get_item("device_id")?)?;
        open_seg.set_item("child_id", creds.get_item("child_id")?)?;
        data.set_item("open_segment", open_seg)?;
    } else {
        data.call_method1("pop", ("open_segment", py.None()))?;
    }
    slf.getattr("store")?.call_method1("write_quota", (data,))?;
    Ok(())
}

#[pyfunction]
pub fn cnt_alert(py: Python<'_>, slf: &Bound<'_, PyAny>, code: &str, stamp: i64) -> PyResult<()> {
    let data = slf.getattr("data")?;
    let alerts = data.get_item("alerts")?;
    let should_add = if alerts.len()? == 0 {
        true
    } else {
        let last = alerts.get_item(-1)?;
        last.get_item("code")?.extract::<String>()? != code
    };
    if should_add {
        let new_list = PyList::empty(py);
        let items: Vec<Bound<'_, PyAny>> = alerts.try_iter()?.collect::<PyResult<_>>()?;
        let start = items.len().saturating_sub(31);
        for item in &items[start..] {
            new_list.append(item)?;
        }
        let entry = PyDict::new(py);
        entry.set_item("code", code)?;
        entry.set_item("ts", stamp)?;
        entry.set_item("operation_id", new_uuid_v4()?)?;
        entry.set_item("synced", false)?;
        new_list.append(entry)?;
        data.set_item("alerts", new_list)?;
        cnt_save(py, slf)?;
    }
    Ok(())
}

#[pyfunction]
pub fn cnt_accept(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    envelope: &Bound<'_, PyAny>,
    credentials: &Bound<'_, PyAny>,
    keys: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let p = envelope.get_item("payload")?;
    let key_id = p.get_item("key_id")?;
    let encoded_any = keys.call_method1("get", (&key_id,))?;
    let encoded: Option<String> = encoded_any.extract()?;
    let Some(enc_str) = encoded else {
        return Err(PyValueError::new_err("Invalid quota grant signature or scope"));
    };
    if p.get_item("device_id")?.extract::<String>()? != credentials.get_item("device_id")?.extract::<String>()?
        || p.get_item("child_id")?.extract::<String>()? != credentials.get_item("child_id")?.extract::<String>()?
        || p.get_item("credential_epoch")?.extract::<i64>()? != credentials.get_item("credential_epoch")?.extract::<i64>()?
    {
        return Err(PyValueError::new_err("Invalid quota grant signature or scope"));
    }
    let raw_key = b64url_decode(&enc_str)?;
    let expected_mac = quota_grant_mac(PyBytes::new(py, &raw_key).as_any(), &p)?;
    let actual_mac: String = envelope.get_item("mac")?.extract()?;
    if !ct_eq_bytes(actual_mac.as_bytes(), expected_mac.as_bytes()) {
        return Err(PyValueError::new_err("Invalid quota grant signature or scope"));
    }
    let pid = p.get_item("id")?;
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let data = slf.getattr("data")?;
        let leases = data.get_item("leases")?;
        let closed = data.get_item("closed")?;
        if !leases.contains(&pid)? && !closed.contains(&pid)? {
            let row = PyDict::new(py);
            row.set_item("grant", &p)?;
            row.set_item("consumed", 0i64)?;
            row.set_item("sequence", 0i64)?;
            row.set_item("group_consumed", 0i64)?;
            row.set_item("sealed", false)?;
            row.set_item("acked", false)?;
            row.set_item("pending", py.None())?;
            leases.set_item(&pid, row)?;
            cnt_save(py, slf)?;
        }
        Ok(())
    })
}

#[pyfunction]
pub fn cnt_seal(py: Python<'_>, slf: &Bound<'_, PyAny>, row: &Bound<'_, PyAny>) -> PyResult<()> {
    if !row.get_item("sealed")?.is_truthy()? {
        row.set_item("sealed", true)?;
        cnt_save(py, slf)?;
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, policy, stamp, kind, subject=AGENT_APP_NAME, duration=0))]
pub fn cnt_event(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    policy: &Bound<'_, PyAny>,
    stamp: f64,
    kind: &str,
    subject: &str,
    duration: i64,
) -> PyResult<()> {
    let creds = slf.getattr("credentials")?;
    let ev = PyDict::new(py);
    ev.set_item("ts", stamp as i64)?;
    ev.set_item("device_id", creds.get_item("device_id")?)?;
    ev.set_item("child_id", creds.get_item("child_id")?)?;
    ev.set_item("policy_id", policy.get_item("policy_id")?)?;
    ev.set_item("type", kind)?;
    ev.set_item("subject", subject)?;
    ev.set_item("duration_sec", duration)?;
    let added = slf.getattr("store")?.call_method1("add_event", (ev,))?.is_truthy()?;
    if !added {
        return Err(PyOSError::new_err("Activity queue is full; stop transparently"));
    }
    Ok(())
}

#[pyfunction]
pub fn cnt_common_used(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    stamp: i64,
    timezone: &str,
) -> PyResult<i64> {
    let (y, m, d, _, _, _, _) = local_parts_for_ts(py, stamp, timezone)?;
    let day = iso_day_from_parts(y, m, d);
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let val = slf
            .getattr("data")?
            .get_item("daily_consumed")?
            .call_method1("get", (&day, 0i64))?;
        val.extract()
    })
}

#[pyfunction]
pub fn cnt_end_segment(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let seg = slf.getattr("segment")?;
    if !seg.is_none() && seg.is_truthy()? {
        let policy = seg.get_item(0)?;
        let stamp: f64 = seg.get_item(1)?.extract()?;
        let app: String = seg.get_item(2)?.extract()?;
        let seconds: f64 = seg.get_item(3)?.extract()?;
        let frac: f64 = slf.getattr("fraction")?.extract()?;
        let total = seconds + frac;
        let whole = (total + 1e-7).floor() as i64;
        slf.setattr("fraction", total - (whole as f64))?;
        cnt_event(py, slf, &policy, stamp, "app_stop", &app, whole)?;
        slf.setattr("segment", py.None())?;
        if slf.getattr("data")?.contains("open_segment")? {
            cnt_save(py, slf)?;
        }
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, *, seal_common_online=false, day=None, keep_credit=false))]
pub fn cnt_reset_funding_wait(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    seal_common_online: bool,
    day: Option<&str>,
    keep_credit: bool,
) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let data = slf.getattr("data")?;
        if let Some(d) = day {
            let new_fc = PySet::empty(py)?;
            for item in slf.getattr("funding_checked")?.try_iter()? {
                let it = item?;
                if it.get_item(0)?.extract::<String>()? != d {
                    new_fc.add(it)?;
                }
            }
            slf.setattr("funding_checked", new_fc)?;
            let new_se = PyDict::new(py);
            for pair in slf.getattr("server_exhausted")?.call_method0("items")?.try_iter()? {
                let kv = pair?;
                let k = kv.get_item(0)?;
                if k.get_item(0)?.extract::<String>()? != d {
                    new_se.set_item(k, kv.get_item(1)?)?;
                }
            }
            slf.setattr("server_exhausted", new_se)?;
        } else {
            slf.getattr("funding_checked")?.call_method0("clear")?;
            slf.getattr("server_exhausted")?.call_method0("clear")?;
        }
        slf.setattr("study_wait", (py.None(), 0i64))?;
        slf.setattr("exhausted_retry_at", 0i64)?;
        slf.setattr("prefetch_capped", py.None())?;
        data.set_item("exhausted_group", py.None())?;
        if seal_common_online {
            for val in data.get_item("leases")?.call_method0("values")?.try_iter()? {
                let row = val?;
                let p = row.get_item("grant")?;
                if p.get_item("mode")?.extract::<String>()? == "online"
                    && p.get_item("pools")?.contains("common")?
                    && !row.get_item("sealed")?.is_truthy()?
                {
                    cnt_seal(py, slf, &row)?;
                }
            }
            if !keep_credit {
                slf.setattr("credit", 0.0f64)?;
                slf.setattr("credit_key", py.None())?;
            }
        }
        cnt_save(py, slf)
    })
}

fn has_usable_common_inner(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    stamp: f64,
    day: &str,
    version: i64,
) -> PyResult<bool> {
    let leases = slf.getattr("data")?.get_item("leases")?;
    for val in leases.call_method0("values")?.try_iter()? {
        let r = val?;
        let pools = r.get_item("grant")?.get_item("pools")?;
        if pools.contains("common")? && cnt_usable(py, &r, stamp, day, &pools, version)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
pub fn cnt_has_usable_common(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    stamp: f64,
    day: &str,
    version: i64,
) -> PyResult<bool> {
    has_usable_common_inner(py, slf, stamp, day, version)
}

fn compute_remaining_from_row(
    slf: &Bound<'_, PyAny>,
    row: &Bound<'_, PyAny>,
    day: &str,
) -> PyResult<()> {
    let p = row.get_item("grant")?;
    let total_any = p.get_item("remaining")?.get_item("common")?;
    if total_any.is_none() {
        slf.setattr("remaining", row.py().None())?;
    } else {
        let total: f64 = total_any.extract()?;
        let daily: i64 = slf
            .getattr("data")?
            .get_item("daily_consumed")?
            .call_method1("get", (day, 0i64))?
            .extract()?;
        let dev_cons = py_dict_get_i64(&p, "device_consumed", 0)?;
        let unreported = (daily - dev_cons).max(0) as f64;
        let credit: f64 = slf.getattr("credit")?.extract()?;
        slf.setattr("remaining", (total - unreported + credit).max(0.0))?;
    }
    Ok(())
}

#[pyfunction]
pub fn cnt_refresh_remaining(
    _py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    day: &str,
    version: i64,
) -> PyResult<()> {
    let leases = slf.getattr("data")?.get_item("leases")?;
    let ckey = slf.getattr("credit_key")?;
    let row = leases.call_method1("get", (&ckey,))?;
    if !row.is_none() {
        let p = row.get_item("grant")?;
        if p.get_item("day")?.extract::<String>()? == day
            && p.get_item("version")?.extract::<i64>()? == version
            && p.get_item("pools")?.contains("common")?
            && !row.get_item("sealed")?.is_truthy()?
        {
            return compute_remaining_from_row(slf, &row, day);
        }
    }
    let mut best: Option<((bool, i64, String), Bound<'_, PyAny>)> = None;
    for val in leases.call_method0("values")?.try_iter()? {
        let r = val?;
        let p = r.get_item("grant")?;
        if p.get_item("day")?.extract::<String>()? == day
            && p.get_item("version")?.extract::<i64>()? == version
            && p.get_item("pools")?.contains("common")?
        {
            let key = (
                !r.get_item("sealed")?.is_truthy()?,
                py_dict_get_i64(&p, "valid_from", 0)?,
                p.get_item("id")?.extract::<String>()?,
            );
            let replace = match &best {
                None => true,
                Some((prev_k, _)) => &key > prev_k,
            };
            if replace {
                best = Some((key, r));
            }
        }
    }
    if let Some((_, b)) = best {
        compute_remaining_from_row(slf, &b, day)?;
    }
    Ok(())
}

fn clear_available_pools_inner(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    day: &str,
    version: i64,
    pools: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let mut recovered = false;
    let se = slf.getattr("server_exhausted")?;
    let fc = slf.getattr("funding_checked")?;
    let items: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> = se
        .call_method0("items")?
        .try_iter()?
        .map(|it| {
            let b = it?;
            Ok((b.get_item(0)?, b.get_item(1)?))
        })
        .collect::<PyResult<_>>()?;
    let pool_vec: Vec<Bound<'_, PyAny>> = pools.try_iter()?.collect::<PyResult<_>>()?;
    let pool_set = PySet::new(py, &pool_vec)?;
    for (context, exhausted) in items {
        if context.get_item(0)?.extract::<String>()? != day
            || context.get_item(2)?.extract::<i64>()? != version
        {
            continue;
        }
        let inter = exhausted.call_method1("intersection", (&pool_set,))?;
        if !inter.is_truthy()? {
            continue;
        }
        recovered = true;
        let pending = exhausted.call_method1("difference", (&pool_set,))?;
        if pending.is_truthy()? {
            se.set_item(&context, pending)?;
        } else {
            se.del_item(&context)?;
            fc.call_method1("discard", (&context,))?;
        }
    }
    Ok(recovered)
}

#[pyfunction]
pub fn cnt_clear_available_pools(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    day: &str,
    version: i64,
    pools: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    clear_available_pools_inner(py, slf, day, version, pools)
}

#[pyfunction]
#[pyo3(signature = (slf, day, version, server_remaining, local_at_fetch=0, *, available_sec=Some(0)))]
pub fn cnt_sync_server_remaining(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    day: Option<&str>,
    version: Option<i64>,
    server_remaining: Option<i64>,
    local_at_fetch: Option<i64>,
    available_sec: Option<i64>,
) -> PyResult<bool> {
    let (Some(d), Some(ver)) = (day, version) else {
        return Ok(false);
    };
    if d.is_empty() {
        return Ok(false);
    }
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        if let Some((cd, _, cv)) = extract_ctx(&slf.getattr("context")?)? {
            if cd != d || cv != ver {
                return Ok(false);
            }
        }
        let common_list = PyList::new(py, ["common"])?;
        let recovered = match available_sec {
            None => clear_available_pools_inner(py, slf, d, ver, common_list.as_any())?,
            Some(sec) if sec > 0 => clear_available_pools_inner(py, slf, d, ver, common_list.as_any())?,
            _ => false,
        };
        let leases = slf.getattr("data")?.get_item("leases")?;
        for val in leases.call_method0("values")?.try_iter()? {
            let r = val?;
            let p = r.get_item("grant")?;
            if p.get_item("pools")?.contains("common")?
                && p.get_item("day")?.extract::<String>()? == d
                && p.get_item("version")?.extract::<i64>()? == ver
                && (!r.get_item("sealed")?.is_truthy()? || !r.get_item("acked")?.is_truthy()?)
            {
                return Ok(recovered);
            }
        }
        let se = slf.getattr("server_exhausted")?;
        for pair in se.call_method0("items")?.try_iter()? {
            let kv = pair?;
            let key = kv.get_item(0)?;
            let exh = kv.get_item(1)?;
            if key.get_item(0)?.extract::<String>()? == d
                && key.get_item(2)?.extract::<i64>()? == ver
                && exh.contains("common")?
            {
                return Ok(recovered);
            }
        }
        let rem_opt: Option<f64> = match server_remaining {
            None => {
                slf.setattr("remaining", py.None())?;
                None
            }
            Some(srv) => {
                let daily: i64 = slf
                    .getattr("data")?
                    .get_item("daily_consumed")?
                    .call_method1("get", (d, 0i64))?
                    .extract()?;
                let local_fetch = local_at_fetch.unwrap_or(0).max(0);
                let unreported = (daily - local_fetch).max(0) as f64;
                let credit: f64 = slf.getattr("credit")?.extract()?;
                let val = ((srv as f64) - unreported + credit).max(0.0);
                slf.setattr("remaining", val)?;
                Some(val)
            }
        };
        if rem_opt.is_none() || rem_opt.unwrap_or(0.0) > 0.0 {
            let new_fc = PySet::empty(py)?;
            for item in slf.getattr("funding_checked")?.try_iter()? {
                let ctx = item?;
                let matches = ctx.get_item(0)?.extract::<String>()? == d
                    && ctx.get_item(2)?.extract::<i64>()? == ver
                    && !se.contains(&ctx)?;
                if !matches {
                    new_fc.add(ctx)?;
                }
            }
            slf.setattr("funding_checked", new_fc)?;
        }
        Ok(recovered)
    })
}

#[pyfunction]
pub fn cnt_seal_active_online(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        cnt_end_segment(py, slf)?;
        let leases = slf.getattr("data")?.get_item("leases")?;
        let paid = leases.call_method1("get", (slf.getattr("credit_key")?,))?;
        for val in leases.call_method0("values")?.try_iter()? {
            let row = val?;
            if row.get_item("grant")?.get_item("mode")?.extract::<String>()? == "online"
                && !row.get_item("sealed")?.is_truthy()?
            {
                cnt_seal(py, slf, &row)?;
            }
        }
        if !paid.is_none()
            && paid.get_item("sealed")?.is_truthy()?
            && !slf.getattr("studying")?.is_truthy()?
        {
            slf.setattr("credit", 0.0f64)?;
        }
        if let Some((day, _, ver)) = extract_ctx(&slf.getattr("context")?)? {
            cnt_refresh_remaining(py, slf, &day, ver)?;
        }
        slf.setattr("active", false)?;
        cnt_save(py, slf)
    })
}

#[pyfunction]
pub fn cnt_usable(
    _py: Python<'_>,
    row: &Bound<'_, PyAny>,
    stamp: f64,
    day: &str,
    pools: &Bound<'_, PyAny>,
    version: i64,
) -> PyResult<bool> {
    if row.get_item("sealed")?.is_truthy()? {
        return Ok(false);
    }
    let p = row.get_item("grant")?;
    let vf: f64 = p.get_item("valid_from")?.extract()?;
    let ea: f64 = p.get_item("expires_at")?.extract()?;
    let cons: i64 = row.get_item("consumed")?.extract()?;
    let secs: i64 = p.get_item("seconds")?.extract()?;
    Ok(p.get_item("day")?.extract::<String>()? == day
        && p.get_item("version")?.extract::<i64>()? == version
        && vf <= stamp
        && stamp < ea
        && p.get_item("pools")?.eq(pools)?
        && cons < secs)
}

#[pyfunction]
#[pyo3(signature = (slf, *, mono, stamp, policy, credentials, sample, locked=false, pause_until=0.0, override_until=0.0, wall=None, online=true))]
pub fn cnt_step(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    mono: f64,
    stamp: Option<f64>,
    policy: Option<&Bound<'_, PyAny>>,
    credentials: Option<&Bound<'_, PyAny>>,
    sample: Option<&Bound<'_, PyAny>>,
    locked: bool,
    pause_until: f64,
    override_until: f64,
    wall: Option<f64>,
    online: bool,
) -> PyResult<Py<PyAny>> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        match credentials {
            Some(c) => slf.setattr("credentials", c)?,
            None => slf.setattr("credentials", py.None())?,
        };
        let last_any = slf.getattr("last")?;
        let delta: f64 = if last_any.is_none() {
            0.0
        } else {
            mono - last_any.extract::<f64>()?
        };
        slf.setattr("last", mono)?;
        let mut awake_elapsed = delta;
        let sample_opt = sample.filter(|s| !s.is_none() && s.is_truthy().unwrap_or(true));
        if let Some(s) = sample_opt {
            if s.contains("awake_mono")? {
                let awake_val: f64 = s.get_item("awake_mono")?.extract()?;
                let awake_last = slf.getattr("awake_last")?;
                if !awake_last.is_none() {
                    awake_elapsed = (awake_val - awake_last.extract::<f64>()?).max(0.0);
                }
                slf.setattr("awake_last", awake_val)?;
            }
        }
        let notices = PyList::empty(py);
        let has_gap = delta < 0.0 || delta > 2.0;
        if has_gap {
            slf.setattr("ready", false)?;
            cnt_alert(py, slf, "elapsed_gap", stamp.map(|s| s as i64).unwrap_or(0))?;
        }
        let ready = slf.getattr("ready")?.is_truthy()?;
        let policy_opt = policy.filter(|p| !p.is_none());
        let creds_opt = credentials.filter(|c| !c.is_none());
        let invalid = stamp.is_none() || policy_opt.is_none() || creds_opt.is_none() || !ready;
        if !invalid {
            if let (Some(st), Some(_s), Some(w)) = (stamp, sample_opt, wall) {
                if (w - st).abs() > 120.0 {
                    cnt_alert(py, slf, "clock_tamper", st as i64)?;
                }
            }
        }
        let data = slf.getattr("data")?;
        if invalid {
            cnt_end_segment(py, slf)?;
            for val in data.get_item("leases")?.call_method0("values")?.try_iter()? {
                let row = val?;
                if row.get_item("grant")?.get_item("mode")?.extract::<String>()? == "online" {
                    cnt_seal(py, slf, &row)?;
                }
            }
            slf.setattr("active", false)?;
            slf.setattr("reason", py.None())?;
            slf.setattr("context", py.None())?;
            slf.setattr("studying", false)?;
            let ret = PyDict::new(py);
            ret.set_item("reason", py.None())?;
            ret.set_item("notices", PyList::empty(py))?;
            ret.set_item("time_uncertain", !ready)?;
            ret.set_item("elapsed_gap", has_gap)?;
            ret.set_item("local_consumed", PyDict::new(py))?;
            let dc = data.call_method1("get", ("daily_consumed", PyDict::new(py)))?;
            ret.as_any().get_item("local_consumed")?.call_method1("update", (dc,))?;
            return Ok(ret.into_any().unbind());
        }

        let stamp_v = stamp.unwrap();
        let pol = policy_opt.unwrap();
        let tz: String = pol.get_item("timezone")?.extract()?;
        let (y, m, d, hh, mm, _, wd) = local_parts_for_ts(py, stamp_v as i64, &tz)?;
        let day = iso_day_from_parts(y, m, d);
        let slot = (hh * 2 + mm / 30) as usize;
        let pol_ver: i64 = pol.get_item("version")?.extract()?;
        let paused = stamp_v < pause_until.max(override_until);
        let scheduled = pol
            .get_item("schedule")?
            .get_item("days")?
            .get_item(wd as usize)?
            .get_item(slot)?
            .is_truthy()?;

        if let Some((cd, _, cv)) = extract_ctx(&slf.getattr("context")?)? {
            if cd != day || cv != pol_ver {
                slf.setattr("credit", 0.0f64)?;
                slf.setattr("credit_key", py.None())?;
                slf.setattr("remaining", py.None())?;
                slf.getattr("group_credit")?.call_method0("clear")?;
                slf.getattr("group_keys")?.call_method0("clear")?;
            }
        }
        let leases = data.get_item("leases")?;
        for val in leases.call_method0("values")?.try_iter()? {
            let row = val?;
            let p = row.get_item("grant")?;
            if !row.get_item("sealed")?.is_truthy()?
                && (p.get_item("expires_at")?.extract::<f64>()? <= stamp_v
                    || p.get_item("version")?.extract::<i64>()? != pol_ver)
            {
                cnt_seal(py, slf, &row)?;
            }
        }
        let paid = leases.call_method1("get", (slf.getattr("credit_key")?,))?;
        if !paid.is_none() {
            let p = paid.get_item("grant")?;
            if p.get_item("expires_at")?.extract::<f64>()? <= stamp_v
                || p.get_item("version")?.extract::<i64>()? != pol_ver
            {
                slf.setattr("credit", 0.0f64)?;
            }
        }

        if sample_opt.is_none() {
            cnt_end_segment(py, slf)?;
            let prev_ctx = extract_ctx(&slf.getattr("context")?)?;
            let prior_group: Option<String> = match &prev_ctx {
                Some((cd, grp, cv)) if cd == &day && *cv == pol_ver => grp.clone(),
                _ => None,
            };
            let pools_vec = quota_lease_pools(pol, prior_group.as_deref())?;
            let studying = pools_vec.iter().any(|p| p == STUDY_POOL);
            let ctx = make_ctx(py, &day, prior_group.as_deref(), pol_ver)?;
            slf.setattr("context", &ctx)?;
            slf.setattr("studying", studying)?;
            slf.setattr("eligible", false)?;
            if locked || paused {
                for val in leases.call_method0("values")?.try_iter()? {
                    let row = val?;
                    let p = row.get_item("grant")?;
                    if p.get_item("mode")?.extract::<String>()? == "online"
                        && !row.get_item("sealed")?.is_truthy()?
                        && !p.get_item("pools")?.contains(STUDY_POOL)?
                    {
                        cnt_seal(py, slf, &row)?;
                    }
                }
                if !paid.is_none() && paid.get_item("sealed")?.is_truthy()? {
                    slf.setattr("credit", 0.0f64)?;
                }
            }
            cnt_refresh_remaining(py, slf, &day, pol_ver)?;
            let mut reason: Option<&str> = if paused {
                None
            } else if !scheduled {
                Some("schedule")
            } else {
                None
            };
            if reason.is_none() && locked && !paused && scheduled && !studying {
                let rem_any = slf.getattr("remaining")?;
                let rem_zero = !rem_any.is_none() && rem_any.extract::<f64>()? == 0.0;
                let fc = slf.getattr("funding_checked")?;
                let credit_val: f64 = slf.getattr("credit")?.extract()?;
                if rem_zero
                    || (fc.contains(&ctx)?
                        && credit_val <= 1e-7
                        && !has_usable_common_inner(py, slf, stamp_v, &day, pol_ver)?)
                {
                    reason = Some("quota");
                }
            }
            slf.setattr("active", false)?;
            slf.setattr("reason", reason)?;
            let ret = PyDict::new(py);
            ret.set_item("reason", reason)?;
            ret.set_item("notices", PyList::empty(py))?;
            ret.set_item("remaining", slf.getattr("remaining")?)?;
            ret.set_item("group", prior_group)?;
            ret.set_item("time_uncertain", false)?;
            ret.set_item("elapsed_gap", false)?;
            ret.set_item("waiting_budget", false)?;
            let lc = PyDict::new(py);
            lc.call_method1("update", (data.call_method1("get", ("daily_consumed", PyDict::new(py)))?,))?;
            ret.set_item("local_consumed", lc)?;
            ret.set_item("next_check", 0.1f64)?;
            return Ok(ret.into_any().unbind());
        }

        let s = sample_opt.unwrap();
        let app_name: String = s.get_item("app")?.extract()?;
        let sha_opt: Option<String> = s.call_method1("get", ("sha256",))?.extract()?;
        let mut allowed_groups = HashSet::new();
        for g in pol.get_item("group_budgets")?.try_iter()? {
            allowed_groups.insert(g?.get_item("group_id")?.extract::<String>()?);
        }
        let mut group = fp_app_group(py, &pol.get_item("application_rules")?, &app_name, sha_opt.as_deref())?;
        if !group.as_ref().is_some_and(|g| allowed_groups.contains(g)) {
            group = None;
        }
        if !study_setting(py, pol)?.is_none(py) {
            let sw = s.call_method1("get", ("study_website",))?.eq(true)?;
            if is_study_browser(&app_name) && sw {
                group = Some("education".to_string());
            } else if group.as_deref() == Some("education")
                && !fp_approved_study_app(py, pol, &app_name, sha_opt.as_deref())?
            {
                group = None;
            }
        }
        let pools_vec = quota_lease_pools(pol, group.as_deref())?;
        let pools_py = PyList::new(py, &pools_vec)?;
        let studying = pools_vec.iter().any(|p| p == STUDY_POOL);
        let group_pool: Option<String> = if group.is_some() {
            pools_vec.last().cloned()
        } else {
            None
        };
        let ctx = make_ctx(py, &day, group.as_deref(), pol_ver)?;
        let study_closed = scheduled && studying && !fp_study_slot_open(py, pol, wd as usize, slot)?;
        let idle_sec: f64 = s.get_item("idle_sec")?.extract()?;
        let current_active = !locked && !paused && scheduled && !study_closed && idle_sec < 300.0;
        slf.setattr("eligible", current_active)?;

        let prev_active = slf.getattr("active")?.is_truthy()?;
        let mut observed = if prev_active {
            delta.max(0.0).min(awake_elapsed)
        } else {
            0.0
        };
        if idle_sec >= 300.0 {
            observed = observed.min((300.0 - (idle_sec - delta)).max(0.0));
        }
        if locked || paused {
            observed = 0.0;
        }
        let prev_studying = slf.getattr("studying")?.is_truthy()?;
        let mut credit: f64 = slf.getattr("credit")?.extract()?;
        let prev_ctx_any = slf.getattr("context")?;
        let prev_ctx = extract_ctx(&prev_ctx_any)?;
        let mut elapsed = if prev_studying {
            observed
        } else {
            observed.min(credit)
        };
        let gc = slf.getattr("group_credit")?;
        if prev_active {
            if let Some((_, Some(ref pg), _)) = prev_ctx {
                let p_gc: f64 = gc.call_method1("get", (pg, 0.0f64))?.extract()?;
                elapsed = elapsed.min(p_gc);
            }
        }
        let overrun = match &prev_ctx {
            Some((cd, _, cv)) if current_active && prev_studying == studying && cd == &day && *cv == pol_ver => {
                (observed - elapsed).max(0.0)
            }
            _ => 0.0,
        };
        if !prev_studying {
            credit -= elapsed;
            slf.setattr("credit", credit)?;
        }
        if let Some((_, Some(ref pg), _)) = prev_ctx {
            let p_gc: f64 = gc.call_method1("get", (pg, 0.0f64))?.extract()?;
            gc.set_item(pg, (p_gc - elapsed).max(0.0))?;
        }
        let seg = slf.getattr("segment")?;
        if !seg.is_none() && seg.is_truthy()? && elapsed != 0.0 {
            let old_s3: f64 = seg.get_item(3)?.extract()?;
            seg.set_item(3, old_s3 + elapsed)?;
            let old_eye: f64 = data.get_item("eye_seconds")?.extract()?;
            data.set_item("eye_seconds", old_eye + elapsed)?;
        }
        if !seg.is_none() && seg.is_truthy()? {
            let seg_app: String = seg.get_item(2)?.extract()?;
            if !current_active || !prev_ctx_any.eq(&ctx)? || seg_app != app_name {
                cnt_end_segment(py, slf)?;
            }
        }
        slf.setattr("context", &ctx)?;
        slf.setattr("studying", studying)?;

        for val in leases.call_method0("values")?.try_iter()? {
            let row = val?;
            let p = row.get_item("grant")?;
            if !row.get_item("sealed")?.is_truthy()?
                && p.get_item("mode")?.extract::<String>()? == "online"
                && !studying
                && !p.get_item("pools")?.eq(&pools_py)?
                && !p.get_item("pools")?.contains(STUDY_POOL)?
            {
                cnt_seal(py, slf, &row)?;
            }
        }
        let mut reason: Option<&str> = if paused {
            None
        } else if !scheduled {
            Some("schedule")
        } else {
            None
        };
        if !paused && study_closed {
            reason = Some("study_schedule");
        }
        let group_keys = slf.getattr("group_keys")?;
        let fc = slf.getattr("funding_checked")?;
        let se = slf.getattr("server_exhausted")?;
        if current_active {
            let mut candidates: Vec<(bool, f64, Bound<'_, PyAny>)> = Vec::new();
            let mut group_rows: Vec<Bound<'_, PyAny>> = Vec::new();
            for val in leases.call_method0("values")?.try_iter()? {
                let r = val?;
                let p = r.get_item("grant")?;
                let r_pools = p.get_item("pools")?;
                if r_pools.contains("common")? && cnt_usable(py, &r, stamp_v, &day, &r_pools, pol_ver)? {
                    let mode_not_online = p.get_item("mode")?.extract::<String>()? != "online";
                    let ea: f64 = p.get_item("expires_at")?.extract()?;
                    candidates.push((mode_not_online, ea, r.clone()));
                }
                if let Some(ref gp) = group_pool {
                    if !r.get_item("sealed")?.is_truthy()?
                        && p.get_item("day")?.extract::<String>()? == day
                        && p.get_item("version")?.extract::<i64>()? == pol_ver
                        && p.get_item("valid_from")?.extract::<f64>()? <= stamp_v
                        && stamp_v < p.get_item("expires_at")?.extract::<f64>()?
                        && r_pools.contains(gp.as_str())?
                    {
                        let r_cons: i64 = if studying {
                            r.get_item("consumed")?.extract()?
                        } else {
                            let c_def = r.get_item("consumed")?.extract::<i64>()?;
                            py_dict_get_i64(&r, "group_consumed", c_def)?
                        };
                        if r_cons < p.get_item("seconds")?.extract::<i64>()? {
                            group_rows.push(r);
                        }
                    }
                }
            }
            candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            });
            if let Some(ref g) = group {
                let gk = group_keys.call_method1("get", (g,))?;
                let group_paid = leases.call_method1("get", (gk,))?;
                if !group_paid.is_none()
                    && group_paid.get_item("grant")?.get_item("expires_at")?.extract::<f64>()? <= stamp_v
                {
                    gc.set_item(g, 0.0f64)?;
                }
            }
            let need_common = !studying && credit <= 1e-7;
            let cur_gc_val: f64 = match &group {
                Some(g) => gc.call_method1("get", (g, 0.0f64))?.extract()?,
                None => 0.0,
            };
            let need_group = group.is_some() && cur_gc_val <= 1e-7;
            let exh_grp: Option<String> = data.call_method1("get", ("exhausted_group",))?.extract()?;
            if need_group
                && group_rows.is_empty()
                && (!candidates.is_empty() || !need_common || exh_grp == group)
            {
                reason = Some("group");
            } else if need_common && candidates.is_empty() {
                reason = Some("quota");
            }
            if reason.is_none() {
                if need_common {
                    let row = &candidates[0].2;
                    let c: i64 = row.get_item("consumed")?.extract()?;
                    row.set_item("consumed", c + 1)?;
                    let dc = data.get_item("daily_consumed")?;
                    let old_d: i64 = dc.call_method1("get", (&day, 0i64))?.extract()?;
                    dc.set_item(&day, old_d + 1)?;
                    slf.setattr("credit_key", row.get_item("grant")?.get_item("id")?)?;
                    credit = 1.0;
                    slf.setattr("credit", credit)?;
                }
                if need_group {
                    let g = group.as_ref().unwrap();
                    let row = &group_rows[0];
                    if studying {
                        let c: i64 = row.get_item("consumed")?.extract()?;
                        row.set_item("consumed", c + 1)?;
                        fc.call_method1("add", (&ctx,))?;
                    } else {
                        let c_def: i64 = row.get_item("consumed")?.extract()?;
                        let gc_old = py_dict_get_i64(row, "group_consumed", c_def)?;
                        row.set_item("group_consumed", gc_old + 1)?;
                    }
                    group_keys.set_item(g, row.get_item("grant")?.get_item("id")?)?;
                    gc.set_item(g, 1.0f64)?;
                }
                if need_common || need_group {
                    cnt_save(py, slf)?;
                }
            }
            let seg_after = slf.getattr("segment")?;
            if reason.is_none() && seg_after.is_none() {
                cnt_event(py, slf, pol, stamp_v, "app_start", &app_name, 0)?;
                let pol_snap = PyDict::new(py);
                pol_snap.set_item("policy_id", pol.get_item("policy_id")?)?;
                let new_seg = PyList::new(
                    py,
                    [
                        pol_snap.into_any().unbind(),
                        stamp_v.into_pyobject(py)?.into_any().unbind(),
                        app_name.clone().into_pyobject(py)?.into_any().unbind(),
                        0.0f64.into_pyobject(py)?.into_any().unbind(),
                    ],
                )?;
                slf.setattr("segment", new_seg)?;
            }
            if reason.is_none() && overrun != 0.0 {
                let mut paid_tail = if studying {
                    let g = group.as_ref().unwrap();
                    overrun.min(gc.get_item(g)?.extract::<f64>()?)
                } else {
                    overrun.min(credit)
                };
                if !studying {
                    if let Some(ref g) = group {
                        paid_tail = paid_tail.min(gc.get_item(g)?.extract::<f64>()?);
                    }
                    credit -= paid_tail;
                    slf.setattr("credit", credit)?;
                }
                if let Some(ref g) = group {
                    let old_g: f64 = gc.get_item(g)?.extract()?;
                    gc.set_item(g, old_g - paid_tail)?;
                }
                let seg_cur = slf.getattr("segment")?;
                let old_s3: f64 = seg_cur.get_item(3)?.extract()?;
                seg_cur.set_item(3, old_s3 + paid_tail)?;
                let old_eye: f64 = data.get_item("eye_seconds")?.extract()?;
                data.set_item("eye_seconds", old_eye + paid_tail)?;
            }

            let mut row = leases.call_method1("get", (slf.getattr("credit_key")?,))?;
            if !row.is_none() && !row.get_item("sealed")?.is_truthy()? {
                compute_remaining_from_row(slf, &row, &day)?;
            } else {
                cnt_refresh_remaining(py, slf, &day, pol_ver)?;
                if row.is_none() {
                    row = leases.call_method1("get", (slf.getattr("credit_key")?,))?;
                }
            }
            if !row.is_none() && row.is_truthy()? && !studying {
                let warnings = pol.get_item("warnings")?;
                let grace: f64 = if warnings.get_item("grace_mode")?.extract::<String>()? == "after_quota" {
                    warnings.get_item("grace_duration_sec")?.extract()?
                } else {
                    0.0
                };
                let rem_any = slf.getattr("remaining")?;
                let nominal: Option<f64> = if rem_any.is_none() {
                    None
                } else {
                    Some((rem_any.extract::<f64>()? - grace).max(0.0))
                };
                let quota_dict = pol.get_item("quota")?;
                let init_key = if wd >= 5 { "weekend_sec" } else { "weekday_sec" };
                let initial: Option<i64> = quota_dict.get_item(init_key)?.extract()?;
                let sent_warn = data.get_item("warnings")?;
                let outbox = data.get_item("warning_outbox")?;
                for t_any in warnings.get_item("thresholds_sec")?.try_iter()? {
                    let threshold: i64 = t_any?.extract()?;
                    let key = format!("{day}/{pol_ver}/{threshold}");
                    if matches!(threshold, 600 | 300 | 60)
                        && nominal.is_some()
                        && initial.is_some()
                        && initial.unwrap() > threshold
                        && nominal.unwrap() <= (threshold as f64) + 1e-7
                        && !sent_warn.contains(&key)?
                    {
                        sent_warn.call_method1("append", (&key,))?;
                        let ob = PyDict::new(py);
                        ob.set_item("key", &key)?;
                        ob.set_item("day", &day)?;
                        ob.set_item("version", pol_ver)?;
                        ob.set_item("threshold", threshold)?;
                        ob.set_item("delivered", false)?;
                        ob.set_item("synced", false)?;
                        outbox.call_method1("append", (ob,))?;
                        cnt_save(py, slf)?;
                        notices.append(("warning", threshold))?;
                        cnt_event(py, slf, pol, stamp_v, "quota_warning", AGENT_APP_NAME, 0)?;
                    }
                }
            }
            let eye_s: f64 = data.get_item("eye_seconds")?.extract()?;
            if eye_s >= 1200.0 - 1e-7 {
                data.set_item("eye_seconds", (eye_s - 1200.0).max(0.0))?;
                cnt_save(py, slf)?;
                notices.append(("eye", 20i64))?;
            }
        }

        let mut waiting_budget = false;
        let mut any_common_exhausted = false;
        if !studying {
            for pair in se.call_method0("items")?.try_iter()? {
                let kv = pair?;
                let k = kv.get_item(0)?;
                let exh = kv.get_item(1)?;
                if k.get_item(0)?.extract::<String>()? == day
                    && k.get_item(2)?.extract::<i64>()? == pol_ver
                    && exh.contains("common")?
                {
                    any_common_exhausted = true;
                    break;
                }
            }
        }
        if matches!(reason, Some("quota" | "group")) && !fc.contains(&ctx)? {
            let mut has_offline = false;
            let mut upcoming_online = false;
            for val in leases.call_method0("values")?.try_iter()? {
                let r = val?;
                let p = r.get_item("grant")?;
                let r_mode: String = p.get_item("mode")?.extract()?;
                let r_day: String = p.get_item("day")?.extract()?;
                let r_ver: i64 = p.get_item("version")?.extract()?;
                let r_pools = p.get_item("pools")?;
                if r_mode == "offline"
                    && r_day == day
                    && r_ver == pol_ver
                    && r_pools.contains(STUDY_POOL)? == studying
                {
                    has_offline = true;
                }
                if !r.get_item("sealed")?.is_truthy()?
                    && r_mode == "online"
                    && r_day == day
                    && r_ver == pol_ver
                    && r_pools.eq(&pools_py)?
                    && r.get_item("consumed")?.extract::<i64>()? < p.get_item("seconds")?.extract::<i64>()?
                {
                    let vf: f64 = p.get_item("valid_from")?.extract()?;
                    if stamp_v < vf && vf <= stamp_v + 3.0 {
                        upcoming_online = true;
                    }
                }
            }
            let rem_any = slf.getattr("remaining")?;
            let pool_has_budget = if studying {
                true
            } else {
                rem_any.is_none() || rem_any.extract::<f64>()? > 0.0
            };
            let online_budget_possible = online
                && !has_offline
                && pool_has_budget
                && !any_common_exhausted
                && (!se.contains(&ctx)? || upcoming_online);
            waiting_budget = upcoming_online || online_budget_possible;
            if waiting_budget {
                let sw = slf.getattr("study_wait")?;
                let sw_ctx = sw.get_item(0)?;
                let sw_until: f64 = sw.get_item(1)?.extract()?;
                let next_until = if upcoming_online {
                    let prev = if sw_ctx.eq(&ctx)? { sw_until } else { 0.0 };
                    prev.max(mono + 1.0)
                } else if !sw_ctx.eq(&ctx)? {
                    mono + 3.0
                } else {
                    sw_until
                };
                if upcoming_online || !sw_ctx.eq(&ctx)? {
                    slf.setattr("study_wait", (&ctx, next_until))?;
                }
                let final_until: f64 = slf.getattr("study_wait")?.get_item(1)?.extract()?;
                waiting_budget = mono < final_until;
                if !waiting_budget {
                    fc.call_method1("add", (&ctx,))?;
                }
            }
        }
        if waiting_budget {
            reason = None;
        } else if reason.is_none() && slf.getattr("study_wait")?.get_item(0)?.eq(&ctx)? {
            slf.setattr("study_wait", (py.None(), 0i64))?;
        }
        if reason == Some("quota") && !waiting_budget && any_common_exhausted {
            slf.setattr("remaining", 0.0f64)?;
        }
        let is_active = current_active && reason.is_none() && !waiting_budget;
        slf.setattr("active", is_active)?;
        slf.setattr("reason", reason)?;
        if !is_active {
            cnt_end_segment(py, slf)?;
            if !current_active {
                for val in leases.call_method0("values")?.try_iter()? {
                    let row = val?;
                    let p = row.get_item("grant")?;
                    if p.get_item("mode")?.extract::<String>()? == "online"
                        && !p.get_item("pools")?.contains(STUDY_POOL)?
                    {
                        cnt_seal(py, slf, &row)?;
                    }
                }
                if !paid.is_none() && paid.get_item("sealed")?.is_truthy()? && !studying {
                    slf.setattr("credit", 0.0f64)?;
                }
                cnt_refresh_remaining(py, slf, &day, pol_ver)?;
            }
        }
        let final_credit: f64 = slf.getattr("credit")?.extract()?;
        let mut next_check: f64 = 0.1;
        if !studying && final_credit > 1e-7 {
            next_check = next_check.min(final_credit);
        }
        if let Some(ref g) = group {
            let gv: f64 = gc.call_method1("get", (g, 0.0f64))?.extract()?;
            if gv > 1e-7 {
                next_check = next_check.min(gv);
            }
        }
        let ret = PyDict::new(py);
        ret.set_item("reason", reason)?;
        ret.set_item("notices", notices)?;
        ret.set_item("remaining", slf.getattr("remaining")?)?;
        ret.set_item("group", group)?;
        ret.set_item("time_uncertain", false)?;
        ret.set_item("elapsed_gap", false)?;
        ret.set_item("waiting_budget", waiting_budget)?;
        let lc = PyDict::new(py);
        lc.call_method1("update", (data.call_method1("get", ("daily_consumed", PyDict::new(py)))?,))?;
        ret.set_item("local_consumed", lc)?;
        ret.set_item("next_check", next_check)?;
        Ok(ret.into_any().unbind())
    })
}

#[pyfunction]
pub fn cnt_reconcile(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    api: &Bound<'_, PyAny>,
    credentials: &Bound<'_, PyAny>,
    keys: &Bound<'_, PyAny>,
    stamp: f64,
    policy: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let http_err_cls = py.import("agent.transport")?.getattr("HTTPError")?;
    let guard = slf.getattr("guard")?;
    let response = api.call1(("GET", "/quota/leases"))?;
    for it in response.get_item("items")?.try_iter()? {
        let item = it?;
        let env = item.get_item("envelope")?;
        let pid = env.get_item("payload")?.get_item("id")?;
        let known = with_guard(py, &guard, || {
            slf.getattr("data")?.get_item("leases")?.contains(&pid)
        })?;
        cnt_accept(py, slf, &env, credentials, keys)?;
        with_guard(py, &guard, || {
            let data = slf.getattr("data")?;
            if data.get_item("closed")?.contains(&pid)? {
                return Ok(());
            }
            let row = data.get_item("leases")?.get_item(&pid)?;
            let req = data.call_method1("get", ("request",))?;
            if !req.is_none() && req.call_method1("get", ("operation_id",))?.eq(&pid)? {
                data.set_item("request", py.None())?;
                cnt_save(py, slf)?;
            }
            let item_cons: i64 = item.get_item("consumed")?.extract()?;
            let item_seq: i64 = item.get_item("sequence")?.extract()?;
            if !known && (item_cons != 0 || item_seq != 0) {
                let p = row.get_item("grant")?;
                let secs: i64 = p.get_item("seconds")?.extract()?;
                row.set_item("consumed", secs)?;
                let day: String = p.get_item("day")?.extract()?;
                if p.get_item("pools")?.contains("common")? {
                    let dc = data.get_item("daily_consumed")?;
                    let old: i64 = dc.call_method1("get", (&day, 0i64))?.extract()?;
                    dc.set_item(&day, old + secs)?;
                }
                row.set_item("group_consumed", secs)?;
                row.set_item("sealed", true)?;
                row.set_item("sequence", item_seq)?;
                cnt_save(py, slf)?;
            }
            Ok(())
        })?;
    }

    let ids: Vec<String> = with_guard(py, &guard, || {
        let leases = slf.getattr("data")?.get_item("leases")?;
        let mut out = Vec::new();
        for k in leases.try_iter()? {
            out.push(k?.extract()?);
        }
        Ok(out)
    })?;
    let pol_ver: i64 = policy.get_item("version")?.extract()?;
    for identity in ids {
        let (row, body_opt) = with_guard(py, &guard, || -> PyResult<(Bound<'_, PyAny>, Option<Py<PyAny>>)> {
            let row = slf.getattr("data")?.get_item("leases")?.get_item(&identity)?;
            if row.get_item("acked")?.is_truthy()? {
                return Ok((row, None));
            }
            let p = row.get_item("grant")?;
            let ea: f64 = p.get_item("expires_at")?.extract()?;
            let ver: i64 = p.get_item("version")?.extract()?;
            let cons: i64 = row.get_item("consumed")?.extract()?;
            let secs: i64 = p.get_item("seconds")?.extract()?;
            if ea <= stamp || ver != pol_ver || cons == secs {
                cnt_seal(py, slf, &row)?;
            }
            let gc_val = py_dict_get_i64(&row, "group_consumed", cons)?;
            let sealed = row.get_item("sealed")?.is_truthy()?;
            let totals = PyList::new(
                py,
                [
                    cons.into_pyobject(py)?.into_any().unbind(),
                    gc_val.into_pyobject(py)?.into_any().unbind(),
                    sealed.into_pyobject(py)?.to_owned().into_any().unbind(),
                ],
            )?;
            let reported = row.call_method1("get", ("reported", [0i64, 0i64, 0i64]))?;
            let mut is_same = false;
            if row.get_item("pending")?.is_none() {
                if let Ok(rep_list) = row.call_method1("get", ("reported",)) {
                    if !rep_list.is_none() {
                        is_same = totals.eq(&rep_list)?;
                    } else {
                        is_same = cons == 0 && gc_val == 0 && !sealed;
                    }
                }
                let _ = reported;
            }
            if is_same {
                return Ok((row, None));
            }
            if row.get_item("pending")?.is_none() {
                let seq = row.get_item("sequence")?.extract::<i64>()? + 1;
                row.set_item("sequence", seq)?;
                let pend = PyDict::new(py);
                pend.set_item("sequence", seq)?;
                pend.set_item("cumulative", cons)?;
                pend.set_item("group_cumulative", gc_val)?;
                pend.set_item("sealed", sealed)?;
                row.set_item("pending", &pend)?;
                cnt_save(py, slf)?;
            }
            let copy_dict = PyDict::new(py);
            copy_dict.call_method1("update", (row.get_item("pending")?,))?;
            Ok((row, Some(copy_dict.into_any().unbind())))
        })?;
        let Some(body_obj) = body_opt else {
            continue;
        };
        let body = body_obj.bind(py);
        let b_sealed = body.get_item("sealed")?.is_truthy()?;
        let suffix = if b_sealed { "close" } else { "usage" };
        let path = format!("/quota/leases/{identity}/{suffix}");
        match api.call1(("POST", &path, body)) {
            Ok(_) => {}
            Err(err) => {
                if !err.is_instance(py, &http_err_cls) {
                    return Err(err);
                }
                let status: u16 = err.value(py).getattr("status")?.extract()?;
                let ea: f64 = row.get_item("grant")?.get_item("expires_at")?.extract()?;
                if status != 404 || ea >= stamp - (90.0 * 86400.0) {
                    return Err(err);
                }
                with_guard(py, &guard, || {
                    slf.getattr("data")?.get_item("leases")?.call_method1("pop", (&identity, py.None()))?;
                    cnt_save(py, slf)
                })?;
                continue;
            }
        }
        with_guard(py, &guard, || {
            row.set_item("pending", py.None())?;
            row.set_item("acked", b_sealed)?;
            let cum: i64 = body.get_item("cumulative")?.extract()?;
            let gcum = py_dict_get_i64(body, "group_cumulative", cum)?;
            let rep = PyList::new(
                py,
                [
                    cum.into_pyobject(py)?.into_any().unbind(),
                    gcum.into_pyobject(py)?.into_any().unbind(),
                    b_sealed.into_pyobject(py)?.to_owned().into_any().unbind(),
                ],
            )?;
            row.set_item("reported", rep)?;
            cnt_save(py, slf)
        })?;
    }

    with_guard(py, &guard, || {
        let data = slf.getattr("data")?;
        let leases = data.get_item("leases")?;
        let closed = data.get_item("closed")?;
        let ckey = slf.getattr("credit_key")?;
        let credit_val: f64 = slf.getattr("credit")?.extract()?;
        let gkeys_vals: Vec<Bound<'_, PyAny>> = slf
            .getattr("group_keys")?
            .call_method0("values")?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let gk_set = PySet::new(py, &gkeys_vals)?;
        let items: Vec<(String, Bound<'_, PyAny>)> = leases
            .call_method0("items")?
            .try_iter()?
            .map(|p| {
                let b = p?;
                Ok((b.get_item(0)?.extract::<String>()?, b.get_item(1)?))
            })
            .collect::<PyResult<_>>()?;
        for (identity, row) in items {
            if row.get_item("acked")?.is_truthy()?
                && (!ckey.eq(&identity)? || credit_val <= 1e-7)
                && !gk_set.contains(&identity)?
            {
                closed.set_item(&identity, row.get_item("grant")?.get_item("expires_at")?)?;
                leases.del_item(&identity)?;
            }
        }
        let new_closed = PyDict::new(py);
        for p in closed.call_method0("items")?.try_iter()? {
            let b = p?;
            let k = b.get_item(0)?;
            let v: f64 = b.get_item(1)?.extract()?;
            if v + 259200.0 > stamp {
                new_closed.set_item(k, v)?;
            }
        }
        data.set_item("closed", new_closed)?;
        cnt_save(py, slf)?;
        slf.setattr("ready", true)?;
        Ok(())
    })
}

#[pyfunction]
#[pyo3(signature = (slf, stamp, policy, group, *, study=false))]
pub fn cnt_website_budget(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    stamp: f64,
    policy: &Bound<'_, PyAny>,
    group: Option<&str>,
    study: bool,
) -> PyResult<bool> {
    let tz: String = policy.get_item("timezone")?.extract()?;
    let (y, m, d, hh, mm, _, wd) = local_parts_for_ts(py, stamp as i64, &tz)?;
    let day = iso_day_from_parts(y, m, d);
    let version: i64 = policy.get_item("version")?.extract()?;
    let slot = (hh * 2 + mm / 30) as usize;
    let guard = slf.getattr("guard")?;
    if study {
        if !fp_study_slot_open(py, policy, wd as usize, slot)? {
            return Ok(false);
        }
        return with_guard(py, &guard, || {
            let leases = slf.getattr("data")?.get_item("leases")?;
            let ed_key = slf.getattr("group_keys")?.call_method1("get", ("education",))?;
            let paid = leases.call_method1("get", (ed_key,))?;
            let edu_ctx = make_ctx(py, &day, Some("education"), version)?;
            let ed_credit: f64 = slf.getattr("group_credit")?.call_method1("get", ("education", 0.0f64))?.extract()?;
            let prepaid = !paid.is_none()
                && slf.getattr("context")?.eq(&edu_ctx)?
                && paid.get_item("grant")?.get_item("expires_at")?.extract::<f64>()? > stamp
                && ed_credit > 0.0;
            if prepaid {
                return Ok(true);
            }
            let study_pools = PyList::new(py, [STUDY_POOL])?;
            for val in leases.call_method0("values")?.try_iter()? {
                if cnt_usable(py, &val?, stamp, &day, study_pools.as_any(), version)? {
                    return Ok(true);
                }
            }
            Ok(false)
        });
    }

    let qk = if wd < 5 { "weekday_sec" } else { "weekend_sec" };
    let limit: Option<i64> = policy.get_item("quota")?.get_item(qk)?.extract()?;
    let mut eff_group = group;
    if quota_lease_pools(policy, group)?.iter().any(|p| p == STUDY_POOL) {
        eff_group = None;
    }
    let mut group_limit: Option<i64> = None;
    if let Some(eg) = eff_group {
        for r in policy.get_item("group_budgets")?.try_iter()? {
            let rb = r?;
            if rb.get_item("group_id")?.extract::<String>()? == eg {
                group_limit = rb.get_item("daily_limit_sec")?.extract()?;
                break;
            }
        }
    }
    with_guard(py, &guard, || {
        let leases = slf.getattr("data")?.get_item("leases")?;
        let mut grants = Vec::new();
        for val in leases.call_method0("values")?.try_iter()? {
            let r = val?;
            let pools = r.get_item("grant")?.get_item("pools")?;
            if pools.contains("common")? && cnt_usable(py, &r, stamp, &day, &pools, version)? {
                grants.push(r);
            }
        }
        let ctx_matches = match extract_ctx(&slf.getattr("context")?)? {
            Some((cd, _, cv)) => cd == day && cv == version,
            None => false,
        };
        let credit_val: f64 = slf.getattr("credit")?.extract()?;
        let common = limit.is_none() || !grants.is_empty() || (ctx_matches && credit_val > 0.0);
        let g_key_obj = match eff_group {
            Some(eg) => eg.into_pyobject(py)?.into_any().unbind(),
            None => py.None(),
        };
        let gc_val: f64 = slf.getattr("group_credit")?.call_method1("get", (&g_key_obj, 0.0f64))?.extract()?;
        let mut group_ok = group_limit.is_none() || (ctx_matches && gc_val > 0.0);
        if !group_ok {
            if let Some(eg) = eff_group {
                let target_pool = format!("group:{eg}");
                for r in &grants {
                    let p = r.get_item("grant")?;
                    let c_def: i64 = r.get_item("consumed")?.extract()?;
                    let g_cons = py_dict_get_i64(r, "group_consumed", c_def)?;
                    if p.get_item("pools")?.contains(&target_pool)?
                        && g_cons < p.get_item("seconds")?.extract::<i64>()?
                    {
                        group_ok = true;
                        break;
                    }
                }
            }
        }
        Ok(common && group_ok)
    })
}

#[pyfunction]
pub fn cnt_renew(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    api: &Bound<'_, PyAny>,
    credentials: &Bound<'_, PyAny>,
    keys: &Bound<'_, PyAny>,
    stamp: f64,
    policy: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let http_err_cls = py.import("agent.transport")?.getattr("HTTPError")?;
    let guard = slf.getattr("guard")?;
    let prep: Option<(
        String,
        Option<String>,
        i64,
        Vec<String>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
    )> = with_guard(py, &guard, || {
        if !slf.getattr("ready")?.is_truthy()? || !slf.getattr("eligible")?.is_truthy()? {
            return Ok(None);
        }
        let Some((day, mut group, mut version)) = extract_ctx(&slf.getattr("context")?)? else {
            return Ok(None);
        };
        let tz: String = policy.get_item("timezone")?.extract()?;
        let (y, m, d, _, _, _, _) = local_parts_for_ts(py, stamp as i64, &tz)?;
        let current_day = iso_day_from_parts(y, m, d);
        if day != current_day {
            return Ok(None);
        }
        let pol_ver: i64 = policy.get_item("version")?.extract()?;
        if version != pol_ver {
            version = pol_ver;
            let mut valid_groups = HashSet::new();
            for r in policy.get_item("group_budgets")?.try_iter()? {
                valid_groups.insert(r?.get_item("group_id")?.extract::<String>()?);
            }
            if let Some(ref g) = group {
                if !valid_groups.contains(g) {
                    group = None;
                }
            }
            slf.setattr("context", make_ctx(py, &day, group.as_deref(), version)?)?;
        }
        let pools_vec = quota_lease_pools(policy, group.as_deref())?;
        let pools_py = PyList::new(py, &pools_vec)?;
        let studying = pools_vec.iter().any(|p| p == STUDY_POOL);
        let data = slf.getattr("data")?;
        let leases = data.get_item("leases")?;
        let mut usable_online = Vec::new();
        for val in leases.call_method0("values")?.try_iter()? {
            let r = val?;
            if cnt_usable(py, &r, stamp, &day, pools_py.as_any(), version)? {
                let mode: String = r.get_item("grant")?.get_item("mode")?.extract()?;
                if mode == "offline" {
                    return Ok(None);
                }
                if mode == "online" {
                    usable_online.push(r);
                }
            }
        }
        let se = slf.getattr("server_exhausted")?;
        let ctx = make_ctx(py, &day, group.as_deref(), version)?;
        let mut blocked = se.contains(&ctx)?;
        if !blocked && !studying {
            for pair in se.call_method0("items")?.try_iter()? {
                let kv = pair?;
                let k = kv.get_item(0)?;
                let exh = kv.get_item(1)?;
                if k.get_item(0)?.extract::<String>()? == day
                    && k.get_item(2)?.extract::<i64>()? == version
                    && exh.contains("common")?
                {
                    blocked = true;
                    break;
                }
            }
        }
        if blocked && stamp < slf.getattr("exhausted_retry_at")?.extract::<f64>()? {
            return Ok(None);
        }
        let mut balance: i64 = 0;
        let id_list = PyList::empty(py);
        for r in &usable_online {
            let secs: i64 = r.get_item("grant")?.get_item("seconds")?.extract()?;
            let cons: i64 = r.get_item("consumed")?.extract()?;
            balance += secs - cons;
            id_list.append(r.get_item("grant")?.get_item("id")?)?;
        }
        if balance > 5 {
            return Ok(None);
        }
        let id_vec: Vec<Bound<'_, PyAny>> = id_list.try_iter()?.collect::<PyResult<_>>()?;
        let usable_ids = PySet::new(py, &id_vec)?;
        let frozen_fn = py.import("builtins")?.getattr("frozenset")?;
        let usable_fset = frozen_fn.call1((&usable_ids,))?;
        let cap_sig = PyTuple::new(
            py,
            [
                day.clone().into_pyobject(py)?.into_any().unbind(),
                version.into_pyobject(py)?.into_any().unbind(),
                PyTuple::new(py, &pools_vec)?.into_any().unbind(),
                usable_fset.clone().unbind(),
            ],
        )?;
        if !usable_ids.is_empty() && slf.getattr("prefetch_capped")?.eq(&cap_sig)? {
            return Ok(None);
        }
        if usable_ids.is_empty() {
            slf.setattr("prefetch_capped", py.None())?;
        }
        let mut body = data.call_method1("get", ("request",))?;
        if body.is_none() {
            let req = PyDict::new(py);
            req.set_item("operation_id", new_uuid_v4()?)?;
            req.set_item("day", &day)?;
            req.set_item("version", version)?;
            req.set_item("group_id", group.as_deref())?;
            req.set_item("requested_sec", 10i64)?;
            data.set_item("request", &req)?;
            cnt_save(py, slf)?;
            body = req.into_any();
        }
        let req_ctx = make_ctx(
            py,
            &body.get_item("day")?.extract::<String>()?,
            body.get_item("group_id")?.extract::<Option<String>>()?.as_deref(),
            body.get_item("version")?.extract::<i64>()?,
        )?;
        Ok(Some((
            day,
            group,
            version,
            pools_vec,
            usable_fset.into_any(),
            cap_sig.into_any(),
            PyTuple::new(py, [body.unbind(), req_ctx.into_any().unbind()])?.into_any(),
        )))
    })?;

    let Some((day, _group, version, pools_vec, usable_ids, cap_sig, body_pair)) = prep else {
        return Ok(());
    };
    let body = body_pair.get_item(0)?;
    let req_ctx = body_pair.get_item(1)?;
    let env = match api.call1(("POST", "/quota/leases", &body)) {
        Ok(e) => e,
        Err(err) => {
            if err.is_instance(py, &http_err_cls) {
                let status: u16 = err.value(py).getattr("status")?.extract()?;
                if status == 409 {
                    let detail = err.value(py).getattr("detail")?;
                    let code: Option<String> = detail.call_method1("get", ("code",))?.extract()?;
                    let msg_vi: String = detail.call_method1("get", ("message_vi", ""))?.extract()?;
                    with_guard(py, &guard, || {
                        let data = slf.getattr("data")?;
                        data.set_item("request", py.None())?;
                        if usable_ids.is_truthy()?
                            && matches!(code.as_deref(), Some("quota_exhausted" | "reconcile_first"))
                        {
                            slf.setattr("prefetch_capped", &cap_sig)?;
                            return cnt_save(py, slf);
                        }
                        slf.getattr("funding_checked")?.call_method1("add", (&req_ctx,))?;
                        if code.as_deref() == Some("quota_exhausted") {
                            let mut names: HashSet<String> = msg_vi.split(',').map(|s| s.to_string()).collect();
                            if msg_vi.split_whitespace().any(|w| w == "common") {
                                names.insert("common".to_string());
                            }
                            let req_grp: Option<String> = req_ctx.get_item(1)?.extract()?;
                            let r_pools = quota_lease_pools(policy, req_grp.as_deref())?;
                            let exhausted: Vec<String> = r_pools.into_iter().filter(|p| names.contains(p)).collect();
                            if !exhausted.is_empty() {
                                let frozen_fn = py.import("builtins")?.getattr("frozenset")?;
                                let exh_py = frozen_fn.call1((&exhausted,))?;
                                slf.getattr("server_exhausted")?.set_item(&req_ctx, exh_py)?;
                                slf.setattr("exhausted_retry_at", (stamp as i64) + EXHAUSTED_RETRY_SECONDS)?;
                            }
                            let rd: String = req_ctx.get_item(0)?.extract()?;
                            let rv: i64 = req_ctx.get_item(2)?.extract()?;
                            let cur_ctx = extract_ctx(&slf.getattr("context")?)?;
                            if exhausted.iter().any(|x| x == "common")
                                && cur_ctx.as_ref().is_some_and(|(cd, _, cv)| cd == &rd && *cv == rv)
                            {
                                slf.setattr("remaining", 0.0f64)?;
                            } else if !exhausted.is_empty() && slf.getattr("context")?.eq(&req_ctx)? {
                                data.set_item("exhausted_group", req_grp)?;
                            }
                        }
                        cnt_save(py, slf)
                    })?;
                    return Ok(());
                }
            }
            with_guard(py, &guard, || {
                slf.getattr("funding_checked")?.call_method1("add", (&req_ctx,))
            })?;
            return Err(err);
        }
    };

    cnt_accept(py, slf, &env, credentials, keys)?;
    with_guard(py, &guard, || {
        let grant = env.get_item("payload")?;
        let g_day: String = grant.get_item("day")?.extract()?;
        let g_ver: i64 = grant.get_item("version")?.extract()?;
        let g_pools = grant.get_item("pools")?;
        clear_available_pools_inner(py, slf, &g_day, g_ver, &g_pools)?;
        slf.getattr("funding_checked")?.call_method1("discard", (&req_ctx,))?;
        slf.setattr("prefetch_capped", py.None())?;
        let data = slf.getattr("data")?;
        data.set_item("request", py.None())?;
        data.set_item("exhausted_group", py.None())?;
        if let Some((cd, _, cv)) = extract_ctx(&slf.getattr("context")?)? {
            if cd == day && cv == version {
                cnt_refresh_remaining(py, slf, &day, version)?;
            }
        }
        let _ = pools_vec;
        cnt_save(py, slf)
    })
}

// ---------------------------------------------------------------------------
// agent/browser_study.py
// ---------------------------------------------------------------------------

#[pyfunction]
#[pyo3(signature = (slf, clock=None))]
pub fn bs_init(py: Python<'_>, slf: &Bound<'_, PyAny>, clock: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
    let clk = match clock {
        Some(c) if !c.is_none() => c.clone().unbind(),
        _ => py.import("time")?.getattr("monotonic")?.unbind(),
    };
    slf.setattr("clock", clk)?;
    slf.setattr("guard", py.import("threading")?.getattr("Lock")?.call0()?)?;
    slf.setattr("identity", py.None())?;
    slf.setattr("host", py.None())?;
    slf.setattr("received", 0.0f64)?;
    slf.setattr("blocked", py.None())?;
    Ok(())
}

#[pyfunction]
pub fn bs_update(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    identity: &Bound<'_, PyAny>,
    host: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let cur_pair = PyTuple::new(py, [slf.getattr("identity")?, slf.getattr("host")?])?;
        let new_pair = PyTuple::new(py, [identity.clone(), host.clone()])?;
        if !cur_pair.eq(&new_pair)? {
            slf.setattr("blocked", py.None())?;
        }
        slf.setattr("identity", identity)?;
        slf.setattr("host", host)?;
        slf.setattr("received", slf.getattr("clock")?.call0()?)?;
        slf.getattr("blocked")?.eq(&new_pair)
    })
}

#[pyfunction]
pub fn bs_current(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    identity: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let now: f64 = slf.getattr("clock")?.call0()?.extract()?;
        let rec: f64 = slf.getattr("received")?.extract()?;
        if now - rec >= STUDY_SIGNAL_TTL {
            slf.setattr("host", py.None())?;
            slf.setattr("blocked", py.None())?;
            return Ok(py.None());
        }
        if !identity.is_none() && identity.is_truthy()? && identity.eq(&slf.getattr("identity")?)? {
            let pair = PyTuple::new(py, [identity.clone(), slf.getattr("host")?])?;
            return Ok(pair.into_any().unbind());
        }
        Ok(py.None())
    })
}

#[pyfunction]
pub fn bs_connected(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    pid: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let id = slf.getattr("identity")?;
        if id.is_none() {
            return Ok(false);
        }
        let slice = id.call_method1("__getitem__", (py.import("builtins")?.getattr("slice")?.call1((0i64, 2i64))?,))?;
        let target = PyTuple::new(py, [session.clone(), pid.clone()])?;
        if !slice.eq(&target)? {
            return Ok(false);
        }
        let now: f64 = slf.getattr("clock")?.call0()?.extract()?;
        let rec: f64 = slf.getattr("received")?.extract()?;
        Ok(now - rec < STUDY_SIGNAL_TTL)
    })
}

#[pyfunction]
pub fn bs_restrict(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    signal: &Bound<'_, PyAny>,
    blocked: bool,
) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let cur = PyTuple::new(py, [slf.getattr("identity")?, slf.getattr("host")?])?;
        if signal.eq(&cur)? {
            if blocked {
                slf.setattr("blocked", signal)?;
            } else {
                slf.setattr("blocked", py.None())?;
            }
        }
        Ok(())
    })
}

#[pyfunction]
pub fn bs_clear(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        slf.setattr("identity", py.None())?;
        slf.setattr("host", py.None())?;
        slf.setattr("blocked", py.None())?;
        Ok(())
    })
}

#[pyfunction]
pub fn bs_browser_roots(py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<Py<PyTuple>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let environ = py.import("os")?.getattr("environ")?;
    let mut roots = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        let v_any = environ.call_method1("get", (var,))?;
        if !v_any.is_none() && v_any.is_truthy()? {
            roots.push(path_cls.call1((v_any,))?);
        }
    }
    let name: String = path.getattr("name")?.extract()?;
    let rel = match name.to_ascii_lowercase().as_str() {
        "chrome.exe" => Some("Google/Chrome/Application/chrome.exe"),
        "msedge.exe" => Some("Microsoft/Edge/Application/msedge.exe"),
        _ => None,
    };
    let mut out = Vec::new();
    if let Some(rel_str) = rel {
        let browser = path_cls.call1((rel_str,))?;
        for r in roots {
            let joined = r.call_method1("__truediv__", (&browser,))?;
            if path.eq(&joined)? {
                out.push(r.unbind());
            }
        }
    }
    Ok(PyTuple::new(py, out)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (remote, local, foreground_pid, *, session=None, sid=None))]
pub fn bs_browser_peer(
    py: Python<'_>,
    remote: &Bound<'_, PyAny>,
    local: &Bound<'_, PyAny>,
    foreground_pid: i64,
    session: Option<i64>,
    sid: Option<&str>,
) -> PyResult<Py<PyAny>> {
    if foreground_pid == 0 {
        return Ok(py.None());
    }
    let aw = py.import("agent.activity_windows")?;
    let identity_cls = aw.getattr("Identity")?;
    let protected_fn = aw.getattr("protected_image")?;
    let managed_handle = py.import("agent.ipc")?.getattr("managed_handle")?;
    let psutil = py.import("psutil")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;

    let process = psutil.call_method1("Process", (foreground_pid,))?;
    let created = process.call_method0("create_time")?;
    let path = path_cls.call1((process.call_method0("exe")?,))?;
    let roots = bs_browser_roots(py, &path)?;
    if roots.bind(py).len() == 0 || !protected_fn.call1((&path, &roots))?.is_truthy()? {
        return Ok(py.None());
    }
    if let Some(sess) = session {
        let win32ts = py.import("win32ts")?;
        let win32api = py.import("win32api")?;
        let win32con = py.import("win32con")?;
        let pywintypes = py.import("pywintypes")?;
        let err_cls = pywintypes.getattr("error")?;
        let res = (|| -> PyResult<bool> {
            let psess: i64 = win32ts.call_method1("ProcessIdToSessionId", (foreground_pid,))?.extract()?;
            if psess != sess {
                return Ok(false);
            }
            let h_ctx = managed_handle.call1((win32api.call_method1(
                "OpenProcess",
                (win32con.getattr("PROCESS_QUERY_LIMITED_INFORMATION")?, false, foreground_pid),
            )?,))?;
            let h = h_ctx.call_method0("__enter__")?;
            let ok = (|| -> PyResult<bool> {
                let u_sid: String = identity_cls.call_method1("user_sid", (&h,))?.extract()?;
                Ok(Some(u_sid.as_str()) == sid)
            })();
            let none = py.None().into_bound(py);
            let _ = h_ctx.call_method1("__exit__", (&none, &none, &none));
            ok
        })();
        match res {
            Ok(true) => {}
            Ok(false) => return Ok(py.None()),
            Err(err) if err.is_instance(py, &err_cls) => return Ok(py.None()),
            Err(err) => return Err(err),
        }
    }
    let nkw = PyDict::new(py);
    nkw.set_item("kind", "tcp4")?;
    let mut owner: Option<i64> = None;
    for row_any in psutil.call_method("net_connections", (), Some(&nkw))?.try_iter()? {
        let row = row_any?;
        if row.getattr("laddr")?.eq(remote)? && row.getattr("raddr")?.eq(local)? {
            owner = Some(row.getattr("pid")?.extract()?);
            break;
        }
    }
    let Some(owner_pid) = owner else {
        return Ok(py.None());
    };
    if owner_pid == 0 {
        return Ok(py.None());
    }
    let sender = psutil.call_method1("Process", (owner_pid,))?;
    let parent = sender.call_method0("parent")?;
    for cand in [Some(sender.clone()), if parent.is_none() { None } else { Some(parent) }]
        .into_iter()
        .flatten()
    {
        if cand.getattr("pid")?.extract::<i64>()? == foreground_pid
            && cand.call_method0("create_time")?.eq(&created)?
        {
            let sender_path = path_cls.call1((sender.call_method0("exe")?,))?;
            if sender_path.eq(&path)? {
                return Ok(PyTuple::new(py, [foreground_pid.into_pyobject(py)?.into_any().unbind(), created.unbind()])?.into_any().unbind());
            }
        }
    }
    Ok(py.None())
}

#[pyfunction]
pub fn bs_handler_setup(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    slf.getattr("request")?.call_method1("settimeout", (0.6f64,))?;
    let cls = py.import("agent.browser_study")?.getattr("StudySignalHandler")?;
    py.import("builtins")?
        .getattr("super")?
        .call1((cls, slf))?
        .call_method0("setup")?;
    Ok(())
}

#[pyfunction]
pub fn bs_handler_allowed_request(slf: &Bound<'_, PyAny>) -> PyResult<bool> {
    let path: String = slf.getattr("path")?.extract()?;
    if path != "/study" {
        return Ok(false);
    }
    let hdrs = slf.getattr("headers")?;
    let origins: Vec<String> = hdrs.call_method1("get_all", ("Origin",))?.extract()?;
    if origins != [STUDY_ORIGIN] {
        return Ok(false);
    }
    let hosts: Vec<String> = hdrs.call_method1("get_all", ("Host",))?.extract()?;
    let port: u16 = slf.getattr("server")?.getattr("server_port")?.extract()?;
    Ok(hosts == [format!("127.0.0.1:{port}")])
}

fn bs_handler_reply_bytes(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    status: i64,
    payload: &[u8],
) -> PyResult<()> {
    slf.call_method1("send_response", (status,))?;
    slf.call_method1("send_header", ("Access-Control-Allow-Origin", STUDY_ORIGIN))?;
    slf.call_method1("send_header", ("Cache-Control", "no-store"))?;
    slf.call_method1("send_header", ("Content-Type", "application/json"))?;
    slf.call_method1("send_header", ("Content-Length", payload.len().to_string()))?;
    slf.call_method0("end_headers")?;
    if !payload.is_empty() {
        slf.getattr("wfile")?
            .call_method1("write", (PyBytes::new(py, payload),))?;
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, status, payload=None))]
pub fn bs_handler_reply(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    status: i64,
    payload: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let bytes = match payload {
        Some(p) if !p.is_none() => crate::json_jcs::extract_bytes_like(p)?,
        _ => Vec::new(),
    };
    bs_handler_reply_bytes(py, slf, status, &bytes)
}

#[pyfunction]
pub fn bs_handler_do_options(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let req_method: Option<String> = slf
        .getattr("headers")?
        .call_method1("get", ("Access-Control-Request-Method",))?
        .extract()?;
    if !bs_handler_allowed_request(slf)? || req_method.as_deref() != Some("POST") {
        return bs_handler_reply_bytes(py, slf, 403, b"");
    }
    slf.call_method1("send_response", (204i64,))?;
    slf.call_method1("send_header", ("Access-Control-Allow-Origin", STUDY_ORIGIN))?;
    slf.call_method1("send_header", ("Access-Control-Allow-Methods", "POST"))?;
    slf.call_method1("send_header", ("Access-Control-Allow-Headers", "Content-Type"))?;
    slf.call_method1("send_header", ("Access-Control-Max-Age", "600"))?;
    slf.call_method0("end_headers")?;
    Ok(())
}

#[pyfunction]
pub fn bs_handler_do_post(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let hdrs = slf.getattr("headers")?;
    let ctype: Option<String> = hdrs.call_method1("get", ("Content-Type",))?.extract()?;
    if !bs_handler_allowed_request(slf)? || ctype.as_deref() != Some("application/json") {
        let drain = (|| -> PyResult<()> {
            let len: i64 = hdrs.call_method1("get", ("Content-Length", "0"))?.extract::<String>()?.parse().unwrap_or(0);
            let te = hdrs.call_method1("get", ("Transfer-Encoding",))?;
            if len > 0 && len <= 512 && (te.is_none() || !te.is_truthy()?) {
                slf.getattr("rfile")?.call_method1("read", (len,))?;
            }
            Ok(())
        })();
        let _ = drain;
        return bs_handler_reply_bytes(py, slf, 403, b"");
    }
    let parsed_host: Result<Option<String>, PyErr> = (|| {
        let len_str: String = hdrs.call_method1("get", ("Content-Length", "0"))?.extract()?;
        let length: i64 = len_str.parse().map_err(|_| PyValueError::new_err("Invalid length"))?;
        let te = hdrs.call_method1("get", ("Transfer-Encoding",))?;
        if length <= 0 || length > 512 || (!te.is_none() && te.is_truthy()?) {
            return Err(PyValueError::new_err("Invalid message length"));
        }
        let raw: Vec<u8> = slf.getattr("rfile")?.call_method1("read", (length,))?.extract()?;
        let obj = parse_json_bytes(py, &raw, 512)?;
        let bound = obj.bind(py);
        let Ok(d) = bound.cast::<PyDict>() else {
            return Err(PyValueError::new_err("Invalid browser signal"));
        };
        if d.len() != 1 || !d.contains("host")? {
            return Err(PyValueError::new_err("Invalid browser signal"));
        }
        let val = d.get_item("host")?.unwrap();
        if val.is_none() {
            Ok(None)
        } else {
            let s: String = val.extract().map_err(|_| PyValueError::new_err("Invalid domain"))?;
            if s.chars().count() > 253 {
                return Err(PyValueError::new_err("Invalid domain"));
            }
            Ok(Some(normalize_domain_uts46(py, &s)?))
        }
    })();
    let host = match parsed_host {
        Ok(h) => h,
        Err(err) if err.is_instance_of::<PyValueError>(py) || err.is_instance_of::<PyOSError>(py) => {
            return bs_handler_reply_bytes(py, slf, 400, b"");
        }
        Err(err) => return Err(err),
    };
    let sockname = slf.getattr("connection")?.call_method0("getsockname")?;
    let state = slf
        .getattr("server")?
        .getattr("update")?
        .call1((slf.getattr("client_address")?, sockname, host))?;
    let dumped = JsonVal::from_py(&state)?.to_json_bytes();
    bs_handler_reply_bytes(py, slf, 200, &dumped)
}

#[pyfunction]
#[pyo3(signature = (slf, update, port=47871))]
pub fn bs_server_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    update: &Bound<'_, PyAny>,
    port: u16,
) -> PyResult<()> {
    slf.setattr("update", update)?;
    let bs_mod = py.import("agent.browser_study")?;
    let srv_cls = bs_mod.getattr("StudySignalServer")?;
    let h_cls = bs_mod.getattr("StudySignalHandler")?;
    py.import("builtins")?
        .getattr("super")?
        .call1((srv_cls, slf))?
        .call_method1("__init__", (("127.0.0.1", port), h_cls))?;
    let kw = PyDict::new(py);
    kw.set_item("target", slf.getattr("serve_forever")?)?;
    kw.set_item("name", "ogk-study-browser")?;
    kw.set_item("daemon", true)?;
    let t = py.import("threading")?.getattr("Thread")?.call((), Some(&kw))?;
    t.call_method0("start")?;
    slf.setattr("thread", t)?;
    Ok(())
}

#[pyfunction]
pub fn bs_server_bind(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let sock_mod = py.import("socket")?;
    if sock_mod.hasattr("SO_EXCLUSIVEADDRUSE")? {
        slf.getattr("socket")?.call_method1(
            "setsockopt",
            (
                sock_mod.getattr("SOL_SOCKET")?,
                sock_mod.getattr("SO_EXCLUSIVEADDRUSE")?,
                1i64,
            ),
        )?;
    }
    let srv_cls = py.import("agent.browser_study")?.getattr("StudySignalServer")?;
    py.import("builtins")?
        .getattr("super")?
        .call1((srv_cls, slf))?
        .call_method0("server_bind")?;
    Ok(())
}

#[pyfunction]
pub fn bs_server_close(slf: &Bound<'_, PyAny>) -> PyResult<()> {
    slf.call_method0("shutdown")?;
    slf.call_method0("server_close")?;
    slf.getattr("thread")?.call_method0("join")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// agent/runtime.py (TrayBridge)
// ---------------------------------------------------------------------------

#[pyfunction]
#[pyo3(signature = (slf, clock=None))]
pub fn tb_init(py: Python<'_>, slf: &Bound<'_, PyAny>, clock: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
    let clk = match clock {
        Some(c) if !c.is_none() => c.clone().unbind(),
        _ => py.import("time")?.getattr("monotonic")?.unbind(),
    };
    slf.setattr("clock", clk)?;
    slf.setattr("guard", py.import("threading")?.getattr("Lock")?.call0()?)?;
    slf.setattr("last_pulse", py.None())?;
    slf.setattr("session", py.None())?;
    slf.setattr("locked", false)?;
    let dkw = PyDict::new(py);
    dkw.set_item("maxlen", 32i64)?;
    slf.setattr("transitions", py.import("collections")?.getattr("deque")?.call((), Some(&dkw))?)?;
    slf.setattr("view", PyDict::new(py))?;
    slf.setattr("jobs", py.import("queue")?.getattr("Queue")?.call1((8i64,))?)?;
    slf.setattr("results", PyDict::new(py))?;
    slf.setattr("action", py.None())?;
    slf.setattr("quota_action", py.None())?;
    slf.setattr("activity", py.None())?;
    slf.setattr("block_notice", py.None())?;
    slf.setattr("f1", py.None())?;
    Ok(())
}

fn drain_queue(py: Python<'_>, q: &Bound<'_, PyAny>) -> PyResult<()> {
    let empty_cls = py.import("queue")?.getattr("Empty")?;
    while !q.call_method0("empty")?.is_truthy()? {
        match q.call_method0("get_nowait") {
            Ok(_) => {}
            Err(err) if err.is_instance(py, &empty_cls) => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[pyfunction]
pub fn tb_attach(py: Python<'_>, slf: &Bound<'_, PyAny>, session: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        slf.setattr("session", session)?;
        slf.setattr("last_pulse", py.None())?;
        slf.setattr("locked", false)?;
        slf.setattr("action", py.None())?;
        slf.setattr("quota_action", py.None())?;
        slf.setattr("activity", py.None())?;
        slf.setattr("block_notice", py.None())?;
        slf.setattr("f1", py.None())?;
        slf.getattr("transitions")?.call_method0("clear")?;
        slf.getattr("results")?.call_method0("clear")?;
        drain_queue(py, &slf.getattr("jobs")?)
    })
}

#[pyfunction]
pub fn tb_forget_child(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        slf.setattr("view", PyDict::new(py))?;
        slf.setattr("action", py.None())?;
        slf.setattr("quota_action", py.None())?;
        slf.setattr("block_notice", py.None())?;
        slf.setattr("f1", py.None())?;
        slf.setattr("activity", py.None())?;
        slf.getattr("results")?.call_method0("clear")?;
        slf.getattr("transitions")?.call_method0("clear")?;
        drain_queue(py, &slf.getattr("jobs")?)
    })
}

#[pyfunction]
pub fn tb_present(slf: &Bound<'_, PyAny>) -> PyResult<bool> {
    let lp = slf.getattr("last_pulse")?;
    if lp.is_none() {
        return Ok(false);
    }
    let now: f64 = slf.getattr("clock")?.call0()?.extract()?;
    let lpf: f64 = lp.extract()?;
    Ok(now - lpf < TRAY_LEASE_SECONDS)
}

fn tb_record_inner(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    job_id: &str,
    message: &str,
    retryable: bool,
) -> PyResult<()> {
    let results = slf.getattr("results")?;
    let entry = PyDict::new(py);
    entry.set_item("id", job_id)?;
    entry.set_item("message", message)?;
    entry.set_item("retryable", retryable)?;
    results.set_item(job_id, entry)?;
    if results.len()? > 24 {
        let first = results.call_method0("__iter__")?.call_method0("__next__")?;
        results.call_method1("pop", (first,))?;
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, job_id, message, retryable=false))]
pub fn tb_record(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    job_id: &str,
    message: &str,
    retryable: bool,
) -> PyResult<()> {
    tb_record_inner(py, slf, job_id, message, retryable)
}

#[pyfunction]
pub fn tb_receive(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let guard = slf.getattr("guard")?;
    let full_cls = py.import("queue")?.getattr("Full")?;
    with_guard(py, &guard, || {
        if !session.eq(&slf.getattr("session")?)? {
            let err = PyDict::new(py);
            err.set_item("error", "Phiên người dùng đã thay đổi.")?;
            return Ok(err.into_any().unbind());
        }
        let op: String = body.get_item("op")?.extract()?;
        if op == "pulse" {
            if !tb_present(slf)? {
                slf.setattr("action", py.None())?;
            }
            slf.setattr("last_pulse", slf.getattr("clock")?.call0()?)?;
            slf.setattr("activity", body.call_method1("get", ("activity",))?)?;
            let out = PyDict::new(py);
            out.call_method1("update", (slf.getattr("view")?,))?;
            let f1 = slf.getattr("f1")?;
            if !f1.is_none() {
                out.set_item("f1", f1)?;
            }
            let act = slf.getattr("action")?;
            let qa = slf.getattr("quota_action")?;
            let eff_act = if !act.is_none() && act.is_truthy()? { act } else { qa };
            out.set_item("action", eff_act)?;
            let vals: Vec<Bound<'_, PyAny>> = slf.getattr("results")?.call_method0("values")?.try_iter()?.collect::<PyResult<_>>()?;
            let res_vals = PyList::new(py, &vals)?;
            out.set_item("results", res_vals)?;
            out.set_item("block", slf.getattr("block_notice")?)?;
            return Ok(out.into_any().unbind());
        }
        if !tb_present(slf)? {
            let err = PyDict::new(py);
            err.set_item("error", "Hãy mở lại ứng dụng trong khay hệ thống.")?;
            return Ok(err.into_any().unbind());
        }
        let job_id: String = body.get_item("id")?.extract()?;
        let results = slf.getattr("results")?;
        let should_queue = if !results.contains(&job_id)? {
            true
        } else {
            results.get_item(&job_id)?.call_method1("get", ("retryable",))?.is_truthy()?
        };
        if should_queue {
            let pair = PyTuple::new(py, [session.clone(), body.clone()])?;
            if let Err(err) = slf.getattr("jobs")?.call_method1("put_nowait", (pair,)) {
                if err.is_instance(py, &full_cls) {
                    let err_d = PyDict::new(py);
                    err_d.set_item("error", "Ứng dụng đang bận. Em hãy thử lại.")?;
                    return Ok(err_d.into_any().unbind());
                }
                return Err(err);
            }
            tb_record_inner(py, slf, &job_id, "Đang gửi yêu cầu…", false)?;
        }
        let ok = PyDict::new(py);
        ok.set_item("queued", &job_id)?;
        Ok(ok.into_any().unbind())
    })
}

#[pyfunction]
pub fn tb_presence(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyTuple>> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        Ok(PyTuple::new(
            py,
            [
                tb_present(slf)?.into_pyobject(py)?.to_owned().into_any().unbind(),
                slf.getattr("locked")?.unbind(),
                slf.getattr("session")?.unbind(),
            ],
        )?
        .unbind())
    })
}

#[pyfunction]
pub fn tb_session_change(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    locked: bool,
) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        if session.eq(&slf.getattr("session")?)? {
            slf.setattr("locked", locked)?;
            let pair = PyTuple::new(
                py,
                [
                    session.clone().unbind(),
                    locked.into_pyobject(py)?.to_owned().into_any().unbind(),
                ],
            )?;
            slf.getattr("transitions")?.call_method1("append", (pair,))?;
        }
        Ok(())
    })
}

#[pyfunction]
pub fn tb_changes(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyList>> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let tr = slf.getattr("transitions")?;
        let tr_vec: Vec<Bound<'_, PyAny>> = tr.try_iter()?.collect::<PyResult<_>>()?;
        let out = PyList::new(py, &tr_vec)?;
        tr.call_method0("clear")?;
        Ok(out.unbind())
    })
}

#[pyfunction]
pub fn tb_publish(py: Python<'_>, slf: &Bound<'_, PyAny>, view: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        slf.setattr("view", view)?;
        if view.contains("f1")? {
            slf.setattr("f1", view.get_item("f1")?)?;
        }
        Ok(())
    })
}

#[pyfunction]
pub fn tb_set_quota_view(py: Python<'_>, slf: &Bound<'_, PyAny>, view: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || slf.setattr("f1", view))
}

#[pyfunction]
pub fn tb_set_action(py: Python<'_>, slf: &Bound<'_, PyAny>, action: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || slf.setattr("action", action))
}

#[pyfunction]
pub fn tb_set_quota_action(py: Python<'_>, slf: &Bound<'_, PyAny>, action: &Bound<'_, PyAny>) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || slf.setattr("quota_action", action))
}

#[pyfunction]
pub fn tb_notify_block(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    notice: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        if session.eq(&slf.getattr("session")?)? && tb_present(slf)? {
            slf.setattr("block_notice", notice)?;
        }
        Ok(())
    })
}

#[pyfunction]
pub fn tb_activity_sample(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        let act = slf.getattr("activity")?;
        if tb_present(slf)? && !act.is_none() && act.is_truthy()? {
            let d = PyDict::new(py);
            d.call_method1("update", (act,))?;
            Ok(d.into_any().unbind())
        } else {
            Ok(py.None())
        }
    })
}

#[pyfunction]
#[pyo3(signature = (slf, session, job_id, message, retryable=false))]
pub fn tb_result(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    job_id: &str,
    message: &str,
    retryable: bool,
) -> PyResult<()> {
    let guard = slf.getattr("guard")?;
    with_guard(py, &guard, || {
        if session.eq(&slf.getattr("session")?)? {
            tb_record_inner(py, slf, job_id, message, retryable)?;
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// agent/runtime.py (Agent)
// ---------------------------------------------------------------------------

#[pyclass]
struct BudgetCb {
    agent: Py<PyAny>,
    stamp: f64,
    policy: Py<PyAny>,
    study: bool,
}

#[pymethods]
impl BudgetCb {
    fn __call__(&self, py: Python<'_>, group: Option<&str>) -> PyResult<bool> {
        ag_website_budget(py, self.agent.bind(py), self.stamp, self.policy.bind(py), group, self.study)
    }
}

#[pyfunction]
#[pyo3(signature = (slf, store, transport, bridge, stop, *, clock=None, activity=None, sid=None, windows_lock_available=true))]
pub fn ag_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    store: &Bound<'_, PyAny>,
    transport: &Bound<'_, PyAny>,
    bridge: &Bound<'_, PyAny>,
    stop: &Bound<'_, PyAny>,
    clock: Option<&Bound<'_, PyAny>>,
    activity: Option<&Bound<'_, PyAny>>,
    sid: Option<&Bound<'_, PyAny>>,
    windows_lock_available: bool,
) -> PyResult<()> {
    let threading = py.import("threading")?;
    let event_cls = threading.getattr("Event")?;
    let lock_cls = threading.getattr("Lock")?;
    let clk = match clock {
        Some(c) if !c.is_none() => c.clone().unbind(),
        _ => py.import("time")?.getattr("monotonic")?.unbind(),
    };
    slf.setattr("store", store)?;
    slf.setattr("transport", transport)?;
    slf.setattr("bridge", bridge)?;
    slf.setattr("stop", stop)?;
    slf.setattr("clock", clk)?;
    slf.setattr("windows_lock_available", windows_lock_available)?;
    slf.setattr("state", store.call_method0("read")?)?;
    slf.setattr("boot", new_uuid_v4()?)?;
    slf.setattr("sequence", 0i64)?;
    slf.setattr("last_heartbeat_state", py.None())?;
    slf.setattr("anchor", py.None())?;
    slf.setattr("server_floor", 0i64)?;
    slf.setattr("access_deadline", 0.0f64)?;
    slf.setattr("policy", py.None())?;
    slf.setattr("notice", "")?;
    slf.setattr("snapshot", py.None())?;
    slf.setattr("snapshot_local_consumed", PyDict::new(py))?;
    slf.setattr("history", py.None())?;
    slf.setattr("last_credit", py.None())?;
    slf.setattr("lock_attempt", py.None())?;
    slf.setattr("changed", event_cls.call0()?)?;
    slf.setattr("quota_needed", event_cls.call0()?)?;
    slf.setattr("_view_dirty", false)?;
    slf.setattr("ws_ready", event_cls.call0()?)?;
    slf.setattr("ws_guard", lock_cls.call0()?)?;
    slf.setattr("ws_identity", py.None())?;
    let counter_cls = py.import("agent.quota")?.getattr("Counter")?;
    slf.setattr("counter", counter_cls.call1((store,))?)?;
    slf.setattr("activity_adapter", activity.map_or_else(|| py.None(), |a| a.clone().unbind()))?;
    slf.setattr("sid", sid.map_or_else(|| py.None(), |s| s.clone().unbind()))?;
    slf.setattr("quota_view", PyDict::new(py))?;
    slf.setattr("quota_notice", "")?;
    slf.setattr("quota_notice_id", py.None())?;
    slf.setattr("quota_lock_sent", false)?;
    slf.setattr("study_verification", (py.None(), 0i64))?;
    slf.setattr("browser_verification", (py.None(), 0i64, 0i64))?;
    slf.setattr("browser_study", py.None())?;
    slf.setattr("tasks", PyList::empty(py))?;
    slf.setattr("domain_filter", py.None())?;
    slf.setattr("website_balances", py.None())?;
    slf.setattr("block_guard", lock_cls.call0()?)?;
    slf.setattr("recent_blocks", PyDict::new(py))?;
    slf.setattr("offline_since", py.None())?;
    Ok(())
}

#[pyfunction]
pub fn ag_credentials(slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    Ok(slf.getattr("state")?.call_method1("get", ("credentials",))?.unbind())
}

#[pyfunction]
pub fn ag_now(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let anchor = slf.getattr("anchor")?;
    if !anchor.is_none() {
        let ts: f64 = anchor.get_item(0)?.extract()?;
        let started: f64 = anchor.get_item(1)?.extract()?;
        let now: f64 = slf.getattr("clock")?.call0()?.extract()?;
        let delta = now - started;
        if delta >= 0.0 && delta < (FRESH_SECONDS as f64) {
            let floor: i64 = slf.getattr("server_floor")?.extract()?;
            let calc = floor.max((ts + delta) as i64);
            return Ok(calc.into_pyobject(py)?.into_any().unbind());
        }
    }
    Ok(py.None())
}

#[pyfunction]
#[pyo3(signature = (slf, updates))]
pub fn ag_save(slf: &Bound<'_, PyAny>, updates: &Bound<'_, PyDict>) -> PyResult<()> {
    let py = slf.py();
    let val = PyDict::new(py);
    val.call_method1("update", (slf.getattr("state")?,))?;
    val.call_method1("update", (updates,))?;
    slf.getattr("store")?.call_method1("write", (&val,))?;
    slf.setattr("state", val)?;
    Ok(())
}

fn ag_save_kw(py: Python<'_>, slf: &Bound<'_, PyAny>, pairs: &[(&str, Py<PyAny>)]) -> PyResult<()> {
    let up = PyDict::new(py);
    for (k, v) in pairs {
        up.set_item(*k, v.bind(py))?;
    }
    ag_save(slf, &up)
}

#[pyfunction]
pub fn ag_set_identity(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let ws_guard = slf.getattr("ws_guard")?;
    with_guard(py, &ws_guard, || {
        let cred = ag_credentials(slf)?;
        let cred_b = cred.bind(py);
        if !cred_b.is_none() && cred_b.is_truthy()? {
            let tup = PyTuple::new(py, [cred_b.get_item("device_id")?, cred_b.get_item("access_token")?])?;
            slf.setattr("ws_identity", tup)?;
        } else {
            slf.setattr("ws_identity", py.None())?;
        }
        Ok(())
    })
}

#[pyfunction]
pub fn ag_enroll(py: Python<'_>, slf: &Bound<'_, PyAny>, code: &str) -> PyResult<String> {
    if ag_credentials(slf)?.bind(py).is_truthy()? {
        return Ok("Máy đã được ghép đôi.".to_string());
    }
    let state = slf.getattr("state")?;
    if state.call_method1("get", ("deletion",))?.is_truthy()? {
        return Ok("Máy đang xác nhận việc xóa dữ liệu. Hãy thử lại sau.".to_string());
    }
    let proof_hex: String = if state.contains("proof")? {
        state.get_item("proof")?.extract()?
    } else {
        bytes_to_hex(&random_bytes(32)?)
    };
    let proof_bytes = hex_decode(&proof_hex)?;
    ag_save_kw(py, slf, &[("proof", proof_hex.clone().into_pyobject(py)?.into_any().unbind())])?;
    let body = PyDict::new(py);
    body.set_item("code", code)?;
    body.set_item("device_proof", &proof_hex)?;
    body.set_item("installation_id_hash", sha256_hex(&proof_bytes))?;
    let kw = PyDict::new(py);
    kw.set_item("body", body)?;
    let resp = slf
        .getattr("transport")?
        .getattr("http")?
        .call(("POST", "/enroll/complete"), Some(&kw))?;
    let er_cls = py.import("server.app.schemas")?.getattr("EnrollmentResult")?;
    let result = er_cls.call_method1("model_validate", (resp,))?;
    let dkw = PyDict::new(py);
    dkw.set_item("mode", "json")?;
    let data = result.call_method("model_dump", (), Some(&dkw))?;
    let key = data.call_method1("pop", ("policy_key",))?;
    let kid = key.get_item("key_id")?;
    let keys_d = PyDict::new(py);
    keys_d.set_item(&kid, key.get_item("key")?)?;
    ag_save_kw(
        py,
        slf,
        &[
            ("credentials", data.unbind()),
            ("active_key", kid.unbind()),
            ("keys", keys_d.into_any().unbind()),
        ],
    )?;
    let now: f64 = slf.getattr("clock")?.call0()?.extract()?;
    slf.setattr("access_deadline", now + 840.0)?;
    ag_set_identity(py, slf)?;
    slf.getattr("changed")?.call_method0("set")?;
    let msg = "Máy đã ghép đôi. Đang tải quy tắc của em.".to_string();
    slf.setattr("notice", &msg)?;
    Ok(msg)
}

fn hex_decode(s: &str) -> PyResult<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(PyValueError::new_err("Invalid hex string"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| PyValueError::new_err("Invalid hex"))?;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| PyValueError::new_err("Invalid hex"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (slf, pending=None))]
pub fn ag_revoke_local(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    pending: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let counter = slf.getattr("counter")?;
    let c_guard = counter.getattr("guard")?;
    let b_guard = slf.getattr("block_guard")?;
    with_guard(py, &c_guard, || {
        with_guard(py, &b_guard, || {
            let new_state = match pending {
                Some(p) if !p.is_none() && p.is_truthy()? => p.clone().into_any(),
                _ => PyDict::new(py).into_any(),
            };
            slf.setattr("state", &new_state)?;
            slf.setattr("policy", py.None())?;
            counter.setattr("ready", false)?;
            let blank = PyDict::new(py);
            blank.set_item("leases", PyDict::new(py))?;
            blank.set_item("warnings", PyList::empty(py))?;
            blank.set_item("eye_seconds", 0i64)?;
            blank.set_item("alerts", PyList::empty(py))?;
            blank.set_item("closed", PyDict::new(py))?;
            blank.set_item("warning_outbox", PyList::empty(py))?;
            blank.set_item("daily_consumed", PyDict::new(py))?;
            counter.setattr("data", blank)?;
            counter.setattr("segment", py.None())?;
            counter.setattr("credit", 0.0f64)?;
            slf.getattr("store")?.call_method1("clear", (pending,))?;
            Ok(())
        })
    })?;
    slf.getattr("recent_blocks")?.call_method0("clear")?;
    slf.setattr("website_balances", py.None())?;
    slf.setattr("quota_view", PyDict::new(py))?;
    slf.setattr("quota_notice", "")?;
    slf.setattr("tasks", PyList::empty(py))?;
    slf.setattr("anchor", py.None())?;
    slf.setattr("policy", py.None())?;
    slf.setattr("snapshot", py.None())?;
    slf.setattr("history", py.None())?;
    slf.setattr("lock_attempt", py.None())?;
    slf.setattr("snapshot_local_consumed", PyDict::new(py))?;
    slf.setattr("server_floor", 0i64)?;
    slf.setattr("access_deadline", 0.0f64)?;
    slf.setattr("last_credit", py.None())?;
    slf.getattr("bridge")?.call_method0("forget_child")?;
    let bs = slf.getattr("browser_study")?;
    if !bs.is_none() && bs.is_truthy()? {
        bs.call_method0("clear")?;
    }
    ag_set_identity(py, slf)?;
    slf.setattr("notice", "Quyền kết nối đã hết hoặc đã bị thu hồi. Hãy nhờ phụ huynh ghép đôi lại.")?;
    Ok(())
}

#[pyfunction]
pub fn ag_deletion_control(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<bool> {
    let http_err_cls = py.import("agent.transport")?.getattr("HTTPError")?;
    let state = slf.getattr("state")?;
    let http_fn = slf.getattr("transport")?.getattr("http")?;
    let mut pending = state.call_method1("get", ("deletion",))?;
    if pending.is_none() {
        let proof_a = state.call_method1("get", ("proof",))?;
        let proof = if !proof_a.is_none() && proof_a.is_truthy()? {
            proof_a
        } else {
            state.call_method1("get", ("retired_proof",))?
        };
        if proof.is_none() || !proof.is_truthy()? {
            return Ok(false);
        }
        let kw = PyDict::new(py);
        let b = PyDict::new(py);
        b.set_item("proof", &proof)?;
        kw.set_item("body", b)?;
        let instr = match http_fn.call(("POST", "/device-control/check"), Some(&kw)) {
            Ok(v) => v,
            Err(err) if err.is_instance(py, &http_err_cls) => {
                if err.value(py).getattr("status")?.extract::<u16>()? == 404 {
                    return Ok(false);
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let uuid_cls = py.import("uuid")?.getattr("UUID")?;
        let jid: String = uuid_cls.call1((instr.get_item("job_id")?,))?.str()?.extract()?;
        let pdict = PyDict::new(py);
        pdict.set_item("proof", proof)?;
        pdict.set_item("job_id", jid)?;
        let rev_arg = PyDict::new(py);
        rev_arg.set_item("deletion", &pdict)?;
        ag_revoke_local(py, slf, Some(rev_arg.as_any()))?;
        pending = pdict.into_any();
    }
    let akw = PyDict::new(py);
    akw.set_item("body", &pending)?;
    http_fn.call(("POST", "/device-control/deletion-ack"), Some(&akw))?;
    slf.getattr("store")?.call_method0("clear")?;
    slf.setattr("state", PyDict::new(py))?;
    slf.setattr("notice", "Dữ liệu trên máy đã được xóa. Hãy nhờ phụ huynh ghép đôi lại nếu cần.")?;
    Ok(true)
}

#[pyfunction]
pub fn ag_refresh(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let http_err_cls = py.import("agent.transport")?.getattr("HTTPError")?;
    let creds = ag_credentials(slf)?;
    let creds_b = creds.bind(py);
    let kw = PyDict::new(py);
    let b = PyDict::new(py);
    b.set_item("refresh_token", creds_b.get_item("refresh_token")?)?;
    kw.set_item("body", b)?;
    let resp = match slf.getattr("transport")?.getattr("http")?.call(("POST", "/auth/device/refresh"), Some(&kw)) {
        Ok(r) => r,
        Err(err) => {
            if err.is_instance(py, &http_err_cls)
                && err.value(py).getattr("status")?.extract::<u16>()? == 401
                && !ag_deletion_control(py, slf)?
            {
                let proof = slf.getattr("state")?.call_method1("get", ("proof",))?;
                if !proof.is_none() && proof.is_truthy()? {
                    let arg = PyDict::new(py);
                    arg.set_item("retired_proof", proof)?;
                    ag_revoke_local(py, slf, Some(arg.as_any()))?;
                } else {
                    ag_revoke_local(py, slf, None)?;
                }
            }
            return Err(err);
        }
    };
    let dt_cls = py.import("server.app.schemas")?.getattr("DeviceTokens")?;
    let pair = dt_cls.call_method1("model_validate", (resp,))?;
    let dev_id: String = pair.getattr("device_id")?.str()?.extract()?;
    if dev_id != creds_b.get_item("device_id")?.extract::<String>()? {
        return Err(PyValueError::new_err("Refresh scope mismatch"));
    }
    let dkw = PyDict::new(py);
    dkw.set_item("mode", "json")?;
    let merged = PyDict::new(py);
    merged.call_method1("update", (creds_b,))?;
    merged.call_method1("update", (pair.call_method("model_dump", (), Some(&dkw))?,))?;
    ag_save_kw(py, slf, &[("credentials", merged.into_any().unbind())])?;
    let now: f64 = slf.getattr("clock")?.call0()?.extract()?;
    slf.setattr("access_deadline", now + 840.0)?;
    ag_set_identity(py, slf)
}

fn call_self_api(
    _py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    method: &str,
    path: &str,
    body: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    match body {
        Some(b) => slf.call_method1("_api", (method, path, b)).map(|v| v.unbind()),
        None => slf.call_method1("_api", (method, path)).map(|v| v.unbind()),
    }
}

#[pyfunction]
#[pyo3(signature = (slf, method, path, body=None))]
pub fn ag_api(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    method: &str,
    path: &str,
    body: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let http_err_cls = py.import("agent.transport")?.getattr("HTTPError")?;
    let now: f64 = slf.getattr("clock")?.call0()?.extract()?;
    let dl: f64 = slf.getattr("access_deadline")?.extract()?;
    if now >= dl {
        ag_refresh(py, slf)?;
    }
    let http_fn = slf.getattr("transport")?.getattr("http")?;
    let build_kw = || -> PyResult<Bound<'_, PyDict>> {
        let kw = PyDict::new(py);
        match body {
            Some(b) => kw.set_item("body", b)?,
            None => kw.set_item("body", py.None())?,
        }
        let creds = ag_credentials(slf)?;
        kw.set_item("token", creds.bind(py).get_item("access_token")?)?;
        Ok(kw)
    };
    let kw1 = build_kw()?;
    match http_fn.call((method, path), Some(&kw1)) {
        Ok(v) => Ok(v.unbind()),
        Err(err) => {
            if !err.is_instance(py, &http_err_cls)
                || err.value(py).getattr("status")?.extract::<u16>()? != 401
            {
                return Err(err);
            }
            ag_refresh(py, slf)?;
            let kw2 = build_kw()?;
            Ok(http_fn.call((method, path), Some(&kw2))?.unbind())
        }
    }
}

#[pyfunction]
pub fn ag_binding(py: Python<'_>, slf: &Bound<'_, PyAny>, key_id: &str) -> PyResult<Py<PyDict>> {
    let creds = ag_credentials(slf)?;
    let cb = creds.bind(py);
    let out = PyDict::new(py);
    for name in ["device_id", "child_id", "credential_epoch"] {
        out.set_item(name, cb.get_item(name)?)?;
    }
    out.set_item("key_id", key_id)?;
    out.set_item("trusted_now", ag_now(py, slf)?)?;
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (slf, envelope, *, network=false))]
pub fn ag_verify(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    envelope: &Bound<'_, PyAny>,
    network: bool,
) -> PyResult<Py<PyAny>> {
    if !envelope.is_instance_of::<PyDict>() {
        return Err(PyValueError::new_err("Invalid policy envelope"));
    }
    let key_id: Option<String> = envelope.call_method1("get", ("key_id",))?.extract()?;
    let state = slf.getattr("state")?;
    let mut accepted = HashSet::new();
    if let Ok(Some(ak)) = state.call_method1("get", ("active_key",))?.extract::<Option<String>>() {
        accepted.insert(ak);
    }
    if let Ok(Some(pk)) = state.call_method1("get", ("pending_key",))?.extract::<Option<String>>() {
        accepted.insert(pk);
    }
    if !network {
        let now_v: i64 = ag_now(py, slf)?.bind(py).extract::<Option<i64>>()?.unwrap_or(0);
        let ret_at: i64 = state.call_method1("get", ("retire_at", 0i64))?.extract()?;
        if now_v < ret_at {
            if let Ok(Some(rk)) = state.call_method1("get", ("retiring_key",))?.extract::<Option<String>>() {
                accepted.insert(rk);
            }
        }
    }
    let encoded: Option<String> = match key_id.as_ref() {
        Some(kid) if accepted.contains(kid) => state.get_item("keys")?.call_method1("get", (kid,))?.extract()?,
        _ => None,
    };
    let Some(enc_str) = encoded else {
        return Err(PyValueError::new_err("Policy signature, binding, or revision rejected"));
    };
    let kid = key_id.unwrap();
    let raw_key = b64url_decode(&enc_str)?;
    let env_cls = py.import("server.app.schemas")?.getattr("PolicyEnvelope")?;
    let creds = ag_credentials(slf)?;
    let cb = creds.bind(py);
    let dev_id: String = cb.get_item("device_id")?.extract()?;
    let child_id: String = cb.get_item("child_id")?.extract()?;
    let epoch: i64 = cb.get_item("credential_epoch")?.extract()?;
    let prev_ver: i64 = state.call_method1("get", ("highest_version", 0i64))?.extract()?;
    let prev_dig: Option<String> = state.call_method1("get", ("highest_digest",))?.extract()?;
    let t_now = ag_now(py, slf)?;
    let ok = verify_envelope(
        py,
        &env_cls,
        envelope,
        PyBytes::new(py, &raw_key).as_any(),
        &dev_id,
        &child_id,
        epoch,
        &kid,
        prev_ver,
        prev_dig.as_deref(),
        Some(t_now.bind(py)),
    )?;
    if !ok {
        return Err(PyValueError::new_err("Policy signature, binding, or revision rejected"));
    }
    Ok(envelope.get_item("payload")?.unbind())
}

#[pyfunction]
pub fn ag_fetch_policy(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let cid: String = ag_credentials(slf)?.bind(py).get_item("child_id")?.extract()?;
    let path = format!("/policy/{cid}");
    let env = call_self_api(py, slf, "GET", &path, None)?;
    let payload_obj = ag_verify(py, slf, env.bind(py), true)?;
    let payload = payload_obj.bind(py);
    let version = payload.get_item("version")?;
    let digest = policy_digest(payload)?;
    ag_save_kw(
        py,
        slf,
        &[
            ("envelope", env),
            ("highest_version", version.unbind()),
            ("highest_digest", digest.into_pyobject(py)?.into_any().unbind()),
            ("policy_ack_pending", true.into_pyobject(py)?.to_owned().into_any().unbind()),
        ],
    )?;
    slf.setattr("policy", payload)?;
    if slf.getattr("notice")?.extract::<String>()? == "Máy đã ghép đôi. Đang tải quy tắc của em." {
        slf.setattr("notice", "")?;
    }
    Ok(())
}

#[pyfunction]
pub fn ag_ack_policy(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let pol = slf.getattr("policy")?;
    let state = slf.getattr("state")?;
    if !pol.is_none()
        && pol.is_truthy()?
        && state.call_method1("get", ("policy_ack_pending",))?.is_truthy()?
        && slf.getattr("bridge")?.call_method0("presence")?.get_item(0)?.is_truthy()?
    {
        let cid: String = ag_credentials(slf)?.bind(py).get_item("child_id")?.extract()?;
        let path = format!("/policy/{cid}/ack");
        let body = PyDict::new(py);
        body.set_item("version", pol.get_item("version")?)?;
        body.set_item("digest", state.get_item("highest_digest")?)?;
        body.set_item("result", "applied")?;
        call_self_api(py, slf, "POST", &path, Some(body.as_any()))?;
        ag_save_kw(py, slf, &[("policy_ack_pending", false.into_pyobject(py)?.to_owned().into_any().unbind())])?;
    }
    Ok(())
}

#[pyfunction]
pub fn ag_rotate_policy_key(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let stamp_any = ag_now(py, slf)?;
    let Some(stamp) = stamp_any.bind(py).extract::<Option<i64>>()? else {
        return Ok(());
    };
    let state = slf.getattr("state")?;
    let retiring: Option<String> = state.call_method1("get", ("retiring_key",))?.extract()?;
    if let Some(ref rk) = retiring {
        if stamp >= state.get_item("retire_at")?.extract::<i64>()? {
            let new_keys = PyDict::new(py);
            for p in state.get_item("keys")?.call_method0("items")?.try_iter()? {
                let kv = p?;
                let k: String = kv.get_item(0)?.extract()?;
                if &k != rk {
                    new_keys.set_item(k, kv.get_item(1)?)?;
                }
            }
            ag_save_kw(
                py,
                slf,
                &[
                    ("keys", new_keys.into_any().unbind()),
                    ("retiring_key", py.None()),
                ],
            )?;
        }
    }
    let st2 = slf.getattr("state")?;
    let mut pending: Option<String> = st2.call_method1("get", ("pending_key",))?.extract()?;
    let rot_due: i64 = py_dict_get_i64(&st2, "rotation_due", 0)?;
    if pending.is_none() && rot_due == 0 {
        ag_save_kw(py, slf, &[("rotation_due", (stamp + 30 * 86400).into_pyobject(py)?.into_any().unbind())])?;
    } else if pending.is_some() || stamp >= rot_due {
        let dev_id: String = ag_credentials(slf)?.bind(py).get_item("device_id")?.extract()?;
        let base = format!("/devices/{dev_id}/policy-key/");
        if pending.is_none() {
            let pk_cls = py.import("server.app.schemas")?.getattr("PolicyKey")?;
            let prep = call_self_api(py, slf, "POST", &(base.clone() + "prepare"), None)?;
            let key = pk_cls.call_method1("model_validate", (prep,))?;
            let pid: String = key.getattr("key_id")?.str()?.extract()?;
            let new_keys = PyDict::new(py);
            new_keys.call_method1("update", (slf.getattr("state")?.get_item("keys")?,))?;
            new_keys.set_item(&pid, key.getattr("key")?)?;
            ag_save_kw(
                py,
                slf,
                &[
                    ("pending_key", pid.clone().into_pyobject(py)?.into_any().unbind()),
                    ("keys", new_keys.into_any().unbind()),
                    ("rotation_started_at", stamp.into_pyobject(py)?.into_any().unbind()),
                ],
            )?;
            pending = Some(pid);
        }
        let pid = pending.unwrap();
        call_self_api(py, slf, "POST", &format!("{base}{pid}/activate"), None)?;
        let st3 = slf.getattr("state")?;
        let ret_start: i64 = st3.get_item("rotation_started_at")?.extract()?;
        ag_save_kw(
            py,
            slf,
            &[
                ("active_key", pid.into_pyobject(py)?.into_any().unbind()),
                ("pending_key", py.None()),
                ("retiring_key", st3.get_item("active_key")?.unbind()),
                ("retire_at", (ret_start + FRESH_SECONDS).into_pyobject(py)?.into_any().unbind()),
                ("rotation_due", (stamp + 30 * 86400).into_pyobject(py)?.into_any().unbind()),
            ],
        )?;
        ag_fetch_policy(py, slf)?;
    }
    Ok(())
}

#[pyfunction]
pub fn ag_publish(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<String> {
    let pres = slf.getattr("bridge")?.call_method0("presence")?;
    let present = pres.get_item(0)?.is_truthy()?;
    let locked = pres.get_item(1)?.is_truthy()?;
    let stamp_any = ag_now(py, slf)?;
    let stamp_opt: Option<i64> = stamp_any.bind(py).extract()?;
    let fresh = stamp_opt.is_some();
    let pol = slf.getattr("policy")?;
    let has_pol = !pol.is_none() && pol.is_truthy()?;
    let agent_state = if !present {
        "waiting_tray"
    } else if !fresh {
        "fail_open"
    } else if !has_pol {
        "waiting_policy"
    } else if locked {
        "locked"
    } else {
        "active"
    };
    let pub_pol = if fresh && present && has_pol {
        Some(&pol)
    } else {
        None
    };
    let d = PyDict::new(py);
    d.set_item("enrolled", ag_credentials(slf)?.bind(py).is_truthy()?)?;
    d.set_item("state", agent_state)?;
    let qn: String = slf.getattr("quota_notice")?.extract()?;
    let n_str: String = slf.getattr("notice")?.extract()?;
    d.set_item("notice", if !qn.is_empty() { &qn } else { &n_str })?;
    d.set_item("notice_id", if !qn.is_empty() { slf.getattr("quota_notice_id")? } else { py.None().into_bound(py) })?;
    if let Some(p) = pub_pol {
        d.set_item("version", p.get_item("version")?)?;
        let pq = p.get_item("quota")?;
        d.set_item("quota", PyList::new(py, [pq.get_item("weekday_sec")?, pq.get_item("weekend_sec")?])?)?;
        d.set_item("exceptions", p.get_item("permanent_exceptions")?)?;
    } else {
        d.set_item("version", 0i64)?;
        d.set_item("quota", PyList::new(py, [py.None(), py.None()])?)?;
        d.set_item("exceptions", PyList::empty(py))?;
    }
    d.set_item("transparency", slf.getattr("snapshot")?)?;
    d.set_item("history", slf.getattr("history")?)?;
    d.set_item("f1", slf.getattr("quota_view")?)?;
    d.set_item("tasks", slf.getattr("tasks")?)?;
    d.set_item("server_offline", !slf.getattr("offline_since")?.is_none())?;
    let state = slf.getattr("state")?;
    d.set_item("emergency_lock", !state.call_method1("get", ("active_lock",))?.is_none() && fresh)?;
    let ov_any = state.call_method1("get", ("override_until",))?;
    let ov_opt: Option<i64> = ov_any.extract()?;
    let ov_out = match (fresh, stamp_opt, ov_opt) {
        (true, Some(st), Some(ov)) if ov > st => ov.into_pyobject(py)?.into_any().unbind(),
        _ => py.None(),
    };
    d.set_item("override_until", ov_out)?;
    slf.getattr("bridge")?.call_method1("publish", (d,))?;
    Ok(agent_state.to_string())
}

#[pyfunction]
#[pyo3(signature = (slf, *, heartbeat))]
pub fn ag_controls(py: Python<'_>, slf: &Bound<'_, PyAny>, heartbeat: bool) -> PyResult<()> {
    if heartbeat && ag_deletion_control(py, slf)? {
        return Ok(());
    }
    let nonce = bytes_to_hex(&random_bytes(16)?);
    let creds = ag_credentials(slf)?;
    let cb = creds.bind(py);
    let data = PyDict::new(py);
    let dev_id: String = cb.get_item("device_id")?.extract()?;
    let child_id: String = cb.get_item("child_id")?.extract()?;
    let epoch: i64 = cb.get_item("credential_epoch")?.extract()?;
    data.set_item("device_id", &dev_id)?;
    data.set_item("nonce", &nonce)?;
    let mut sent_state: Option<String> = None;
    let state = slf.getattr("state")?;
    if heartbeat {
        let next_seq = slf.getattr("sequence")?.extract::<i64>()? + 1;
        slf.setattr("sequence", next_seq)?;
        let st_s = ag_publish(py, slf)?;
        let stamp_any = ag_now(py, slf)?;
        let pol = slf.getattr("policy")?;
        let used = if !stamp_any.is_none(py) && !pol.is_none() && pol.is_truthy()? {
            let s_val: i64 = stamp_any.bind(py).extract()?;
            let tz: String = pol.get_item("timezone")?.extract()?;
            cnt_common_used(py, &slf.getattr("counter")?, s_val, &tz)?
                .into_pyobject(py)?
                .into_any()
                .unbind()
        } else {
            py.None()
        };
        data.set_item("boot_id", slf.getattr("boot")?)?;
        data.set_item("sequence", next_seq)?;
        data.set_item("policy_version", state.call_method1("get", ("highest_version", 0i64))?)?;
        data.set_item("agent_state", &st_s)?;
        data.set_item("tray_present", slf.getattr("bridge")?.call_method0("presence")?.get_item(0)?)?;
        data.set_item("queued_events", slf.getattr("store")?.call_method0("count")?)?;
        data.set_item("quota_used_sec", used)?;
        sent_state = Some(st_s);
    }
    let started: f64 = slf.getattr("clock")?.call0()?.extract()?;
    let ctrl_cls = py.import("agent.protocol")?.getattr("Control")?;
    let endpoint = if heartbeat { "/heartbeat" } else { "/agent/control" };
    let raw_resp = call_self_api(py, slf, "POST", endpoint, Some(data.as_any()))?;
    let response = ctrl_cls.call_method1("model_validate", (raw_resp,))?;
    let clock_now: f64 = slf.getattr("clock")?.call0()?.extract()?;
    if response.getattr("nonce")?.extract::<String>()? != nonce
        || response.getattr("device_id")?.str()?.extract::<String>()? != dev_id
        || response.getattr("credential_epoch")?.extract::<i64>()? != epoch
        || clock_now - started > 12.0
    {
        return Err(PyValueError::new_err("Stale or mismatched control response"));
    }
    let srv_time: i64 = response.getattr("server_time")?.extract()?;
    if let Some(cur_now) = ag_now(py, slf)?.bind(py).extract::<Option<i64>>()? {
        if srv_time + 5 < cur_now {
            slf.setattr("anchor", py.None())?;
            slf.setattr("server_floor", 0i64)?;
            slf.getattr("bridge")?.call_method1("set_action", (py.None(),))?;
            return Err(PyValueError::new_err("Server time moved backwards"));
        }
    }
    if heartbeat {
        slf.setattr("anchor", (srv_time, started))?;
    }
    let was_offline = !slf.getattr("offline_since")?.is_none();
    let old_floor: i64 = slf.getattr("server_floor")?.extract()?;
    slf.setattr("server_floor", old_floor.max(srv_time))?;
    slf.setattr("offline_since", py.None())?;
    let counter = slf.getattr("counter")?;
    let c_guard = counter.getattr("guard")?;
    if was_offline {
        with_guard(py, &c_guard, || {
            let fc = counter.getattr("funding_checked")?;
            let se = counter.getattr("server_exhausted")?;
            let new_fc = PySet::empty(py)?;
            for item in fc.try_iter()? {
                let ctx = item?;
                if se.contains(&ctx)? {
                    new_fc.add(ctx)?;
                }
            }
            counter.setattr("funding_checked", new_fc)?;
            counter.setattr("prefetch_capped", py.None())
        })?;
        slf.getattr("quota_needed")?.call_method0("set")?;
    }
    let st_cur = slf.getattr("state")?;
    let old_pause: i64 = py_dict_get_i64(&st_cur, "pause_until", 0)?;
    let old_override: i64 = py_dict_get_i64(&st_cur, "override_until", 0)?;
    let old_credit: Option<i64> = slf.getattr("last_credit")?.extract()?;
    let resp_pause: i64 = response.getattr("pause_until")?.extract()?;
    if resp_pause != old_pause {
        ag_save_kw(py, slf, &[("pause_until", resp_pause.into_pyobject(py)?.into_any().unbind())])?;
        slf.setattr("_view_dirty", true)?;
        if resp_pause < old_pause || (resp_pause <= srv_time && srv_time < old_pause) {
            cnt_reset_funding_wait(py, &counter, true, None, true)?;
            slf.getattr("quota_needed")?.call_method0("set")?;
        }
    }
    let bonus_today: i64 = response.getattr("bonus_seconds_today")?.extract()?;
    let c_rem: Option<f64> = counter.getattr("remaining")?.extract()?;
    if old_credit.is_some_and(|oc| bonus_today > oc)
        || (old_credit.is_none() && bonus_today > 0 && c_rem == Some(0.0))
    {
        if old_credit.is_some_and(|oc| bonus_today > oc) {
            slf.setattr("notice", "Phụ huynh đã cộng thêm thời gian cho hồ sơ của em.")?;
        }
        cnt_reset_funding_wait(py, &counter, true, None, true)?;
        slf.getattr("quota_needed")?.call_method0("set")?;
        slf.setattr("_view_dirty", true)?;
    } else if old_credit.is_some_and(|oc| bonus_today != oc) {
        slf.setattr("_view_dirty", true)?;
    }
    slf.setattr("last_credit", bonus_today)?;

    for cmd_any in response.getattr("commands")?.try_iter()? {
        let cmd = cmd_any?;
        let c_dev: String = cmd.getattr("device_id")?.str()?.extract()?;
        let c_child: String = cmd.getattr("child_id")?.str()?.extract()?;
        let c_stat: String = cmd.getattr("status")?.extract()?;
        let c_created: i64 = cmd.getattr("created_at")?.extract()?;
        let c_exp: i64 = cmd.getattr("expires_at")?.extract()?;
        if c_dev != dev_id || c_child != child_id || c_stat != "delivered" || c_created > srv_time || c_exp <= srv_time {
            continue;
        }
        let cid: String = cmd.getattr("id")?.str()?.extract()?;
        let results_map = slf.getattr("state")?.call_method1("get", ("results", PyDict::new(py)))?;
        let was_seen = results_map.contains(&cid)?;
        ag_command(py, slf, &cmd)?;
        if !was_seen {
            slf.setattr("_view_dirty", true)?;
            let kind: String = cmd.getattr("kind")?.extract()?;
            if kind == "add_15_minutes" || kind == "unlock" {
                cnt_reset_funding_wait(py, &counter, true, None, true)?;
                slf.getattr("quota_needed")?.call_method0("set")?;
            }
        }
    }
    let st_after = slf.getattr("state")?;
    let new_override: i64 = py_dict_get_i64(&st_after, "override_until", 0)?;
    if new_override > old_override {
        cnt_reset_funding_wait(py, &counter, true, None, true)?;
        slf.getattr("quota_needed")?.call_method0("set")?;
    }
    if slf.getattr("bridge")?.call_method0("presence")?.get_item(0)?.is_truthy()?
        && !ag_now(py, slf)?.is_none(py)
    {
        if slf.getattr("policy")?.is_none() && slf.getattr("state")?.contains("envelope")? {
            let env = slf.getattr("state")?.get_item("envelope")?;
            match ag_verify(py, slf, &env, false) {
                Ok(p) => {
                    slf.setattr("policy", p)?;
                }
                Err(err) if err.is_instance_of::<PyValueError>(py) => {}
                Err(err) => return Err(err),
            }
        }
        let cur_pol = slf.getattr("policy")?;
        let st_pol = slf.getattr("state")?;
        let latest_ver: i64 = response.getattr("latest_version")?.extract()?;
        let need_fetch = if cur_pol.is_none() {
            true
        } else {
            let c_ver: i64 = cur_pol.get_item("version")?.extract()?;
            let env_kid = st_pol.get_item("envelope")?.get_item("key_id")?;
            let act_kid = st_pol.call_method1("get", ("active_key",))?;
            latest_ver > c_ver || !env_kid.eq(&act_kid)?
        };
        if need_fetch {
            let old_ver: Option<i64> = if cur_pol.is_none() {
                None
            } else {
                Some(cur_pol.get_item("version")?.extract()?)
            };
            ag_fetch_policy(py, slf)?;
            let new_pol = slf.getattr("policy")?;
            if !new_pol.is_none() {
                let nv: i64 = new_pol.get_item("version")?.extract()?;
                if Some(nv) != old_ver {
                    cnt_reset_funding_wait(py, &counter, true, None, true)?;
                    slf.getattr("quota_needed")?.call_method0("set")?;
                    slf.setattr("_view_dirty", true)?;
                }
            }
        }
        ag_tick_lock(py, slf)?;
        ag_ack_policy(py, slf)?;
    }
    if heartbeat {
        slf.setattr("last_heartbeat_state", sent_state)?;
    }
    Ok(())
}

#[pyfunction]
pub fn ag_command(py: Python<'_>, slf: &Bound<'_, PyAny>, command: &Bound<'_, PyAny>) -> PyResult<()> {
    let cid: String = command.getattr("id")?.str()?.extract()?;
    let state = slf.getattr("state")?;
    if state.call_method1("get", ("results", PyDict::new(py)))?.contains(&cid)? {
        return Ok(());
    }
    let kind: String = command.getattr("kind")?.extract()?;
    if kind == "add_15_minutes" {
        ag_record_command(py, slf, &cid, "applied", None)?;
    } else if kind == "unlock" {
        slf.setattr("lock_attempt", py.None())?;
        slf.getattr("bridge")?.call_method1("set_action", (py.None(),))?;
        let base_t = ag_now(py, slf)?
            .bind(py)
            .extract::<Option<i64>>()?
            .unwrap_or(command.getattr("created_at")?.extract::<i64>()?);
        let up = PyDict::new(py);
        up.set_item("active_lock", py.None())?;
        up.set_item("override_until", base_t + 900)?;
        ag_record_command(py, slf, &cid, "applied", Some(&up))?;
        slf.setattr("notice", UNLOCK_NOTICE)?;
    } else if kind == "lock_now" {
        if !slf.getattr("windows_lock_available")?.is_truthy()? {
            let up = PyDict::new(py);
            up.set_item("active_lock", py.None())?;
            ag_record_command(py, slf, &cid, "failed", Some(&up))?;
            slf.setattr("notice", "Chế độ mô phỏng không thể khóa phiên Windows.")?;
            return Ok(());
        }
        let active = state.call_method1("get", ("active_lock",))?;
        let diff = active.is_none() || active.get_item("id")?.extract::<String>()? != cid;
        if diff {
            slf.setattr("lock_attempt", py.None())?;
            slf.getattr("bridge")?.call_method1("set_action", (py.None(),))?;
            let al = PyDict::new(py);
            al.set_item("id", &cid)?;
            al.set_item("expires_at", command.getattr("expires_at")?)?;
            ag_save_kw(
                py,
                slf,
                &[
                    ("active_lock", al.into_any().unbind()),
                    ("override_until", py.None()),
                ],
            )?;
            slf.setattr("notice", LOCK_NOTICE)?;
        }
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, command_id, result, updates=None))]
pub fn ag_record_command(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    command_id: &str,
    result: &str,
    updates: Option<&Bound<'_, PyDict>>,
) -> PyResult<()> {
    let results = slf.getattr("state")?.call_method1("get", ("results", PyDict::new(py)))?;
    let items: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> = results
        .call_method0("items")?
        .try_iter()?
        .map(|p| {
            let b = p?;
            Ok((b.get_item(0)?, b.get_item(1)?))
        })
        .collect::<PyResult<_>>()?;
    let new_results = PyDict::new(py);
    let start = items.len().saturating_sub(255);
    for (k, v) in &items[start..] {
        new_results.set_item(k, v)?;
    }
    let rec = PyDict::new(py);
    rec.set_item("result", result)?;
    rec.set_item("acked", false)?;
    new_results.set_item(command_id, rec)?;
    let up = PyDict::new(py);
    up.set_item("results", new_results)?;
    if let Some(u) = updates {
        up.call_method1("update", (u,))?;
    }
    ag_save(slf, &up)
}

#[pyfunction]
pub fn ag_lock_confirmed(py: Python<'_>, slf: &Bound<'_, PyAny>, command_id: &str) -> PyResult<()> {
    let results = slf.getattr("state")?.call_method1("get", ("results", PyDict::new(py)))?;
    if !results.contains(command_id)? {
        ag_record_command(py, slf, command_id, "applied", None)?;
        let pol = slf.getattr("policy")?;
        let now_obj = ag_now(py, slf)?;
        if !pol.is_none()
            && pol.is_truthy()?
            && slf.getattr("bridge")?.call_method0("presence")?.get_item(0)?.is_truthy()?
            && !now_obj.is_none(py)
        {
            let creds = ag_credentials(slf)?;
            let cb = creds.bind(py);
            let ev = PyDict::new(py);
            ev.set_item("ts", now_obj.bind(py))?;
            ev.set_item("device_id", cb.get_item("device_id")?)?;
            ev.set_item("child_id", cb.get_item("child_id")?)?;
            ev.set_item("policy_id", pol.get_item("policy_id")?)?;
            ev.set_item("type", "locked")?;
            ev.set_item("subject", AGENT_APP_NAME)?;
            ev.set_item("duration_sec", 0i64)?;
            let added = slf.getattr("store")?.call_method1("add_event", (ev,))?.is_truthy()?;
            if !added {
                slf.setattr("notice", "Hàng đợi đã đầy. Ứng dụng tạm dừng khóa cho đến khi đồng bộ.")?;
                ag_save_kw(py, slf, &[("active_lock", py.None())])?;
                let log = py.import("agent.runtime")?.getattr("LOG")?;
                log.call_method1("warning", ("Local event queue reached its capacity.",))?;
            }
        }
    }
    Ok(())
}

#[pyfunction]
pub fn ag_tick_lock(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let bridge = slf.getattr("bridge")?;
    let pres = bridge.call_method0("presence")?;
    let present = pres.get_item(0)?.is_truthy()?;
    let locked = pres.get_item(1)?.is_truthy()?;
    let session = pres.get_item(2)?;
    let stamp_any = ag_now(py, slf)?;
    let stamp_opt: Option<i64> = stamp_any.bind(py).extract()?;
    let active = slf.getattr("state")?.call_method1("get", ("active_lock",))?;
    let transitions = bridge.call_method0("changes")?;
    if !slf.getattr("windows_lock_available")?.is_truthy()? {
        if !active.is_none() && active.is_truthy()? {
            let aid: String = active.get_item("id")?.extract()?;
            if slf.getattr("state")?.call_method1("get", ("results", PyDict::new(py)))?.contains(&aid)? {
                ag_save_kw(py, slf, &[("active_lock", py.None())])?;
            } else {
                let up = PyDict::new(py);
                up.set_item("active_lock", py.None())?;
                ag_record_command(py, slf, &aid, "failed", Some(&up))?;
            }
        }
        return Ok(());
    }
    let pol = slf.getattr("policy")?;
    let expired = if !active.is_none() {
        let ea: i64 = active.get_item("expires_at")?.extract()?;
        stamp_opt.is_some_and(|st| st >= ea)
    } else {
        false
    };
    if active.is_none() || stamp_opt.is_none() || !present || pol.is_none() || expired {
        slf.setattr("lock_attempt", py.None())?;
        bridge.call_method1("set_action", (py.None(),))?;
        if !active.is_none() && expired {
            ag_save_kw(py, slf, &[("active_lock", py.None())])?;
            slf.setattr("notice", "Lệnh Khóa ngay đã hết hạn.")?;
        }
        return Ok(());
    }
    let aid: String = active.get_item("id")?.extract()?;
    let attempt = slf.getattr("lock_attempt")?;
    if !attempt.is_none() && attempt.is_truthy()? {
        let a_sess = attempt.get_item(0)?;
        let deadline: f64 = attempt.get_item(1)?.extract()?;
        let mut saw_lock = false;
        for tr in transitions.try_iter()? {
            let b = tr?;
            if b.get_item(0)?.eq(&session)? && b.get_item(1)?.is_truthy()? {
                saw_lock = true;
                break;
            }
        }
        if a_sess.eq(&session)? && locked && saw_lock {
            ag_lock_confirmed(py, slf, &aid)?;
            slf.setattr("lock_attempt", py.None())?;
            bridge.call_method1("set_action", (py.None(),))?;
            return Ok(());
        }
        let now_f: f64 = slf.getattr("clock")?.call0()?.extract()?;
        if now_f < deadline && session.eq(&a_sess)? {
            return Ok(());
        }
        slf.setattr("lock_attempt", py.None())?;
        bridge.call_method1("set_action", (py.None(),))?;
        if slf.getattr("state")?.call_method1("get", ("results", PyDict::new(py)))?.contains(&aid)? {
            ag_save_kw(py, slf, &[("active_lock", py.None())])?;
        } else {
            let up = PyDict::new(py);
            up.set_item("active_lock", py.None())?;
            ag_record_command(py, slf, &aid, "failed", Some(&up))?;
        }
        slf.setattr("notice", "Windows chưa xác nhận khóa phiên. Em có thể tiếp tục dùng máy.")?;
        return Ok(());
    }
    if locked {
        return ag_lock_confirmed(py, slf, &aid);
    }
    let now_f: f64 = slf.getattr("clock")?.call0()?.extract()?;
    slf.setattr("lock_attempt", (&session, now_f + 4.0))?;
    let mono_now: f64 = py.import("time")?.getattr("monotonic")?.call0()?.extract()?;
    let act = PyDict::new(py);
    act.set_item("type", "lock")?;
    act.set_item("id", new_uuid_v4()?)?;
    act.set_item("notice", LOCK_NOTICE)?;
    act.set_item("deadline", mono_now + 3.0)?;
    bridge.call_method1("set_action", (act,))?;
    Ok(())
}

#[pyfunction]
pub fn ag_send_pending(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let results = slf.getattr("state")?.call_method1("get", ("results", PyDict::new(py)))?;
    let pairs: Vec<(String, Bound<'_, PyAny>)> = results
        .call_method0("items")?
        .try_iter()?
        .map(|p| {
            let b = p?;
            Ok((b.get_item(0)?.extract::<String>()?, b.get_item(1)?))
        })
        .collect::<PyResult<_>>()?;
    for (cid, info) in pairs {
        if !info.get_item("acked")?.is_truthy()? {
            let b = PyDict::new(py);
            b.set_item("result", info.get_item("result")?)?;
            call_self_api(py, slf, "POST", &format!("/commands/{cid}/ack"), Some(b.as_any()))?;
            let cur_res = PyDict::new(py);
            cur_res.call_method1("update", (slf.getattr("state")?.get_item("results")?,))?;
            let new_info = PyDict::new(py);
            new_info.call_method1("update", (&info,))?;
            new_info.set_item("acked", true)?;
            cur_res.set_item(&cid, new_info)?;
            ag_save_kw(py, slf, &[("results", cur_res.into_any().unbind())])?;
        }
    }
    let stamp = ag_now(py, slf)?;
    if !stamp.is_none(py) && ag_credentials(slf)?.bind(py).is_truthy()? {
        let store = slf.getattr("store")?;
        let batch = store.call_method1("batch", (stamp.bind(py),))?;
        if !batch.is_none() && batch.is_truthy()? {
            let er_cls = py.import("agent.protocol")?.getattr("EventReceipt")?;
            let resp = call_self_api(py, slf, "POST", "/events/batch", Some(&batch))?;
            let receipt = er_cls.call_method1("model_validate", (resp,))?;
            let r_bid: String = receipt.getattr("batch_id")?.str()?.extract()?;
            let r_acc: usize = receipt.getattr("accepted")?.extract()?;
            let b_bid: String = batch.get_item("batch_id")?.extract()?;
            if r_bid == b_bid && r_acc == batch.get_item("events")?.len()? {
                store.call_method1("ack", (&b_bid,))?;
            }
        }
    }
    Ok(())
}

#[pyfunction]
pub fn ag_refresh_view(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let cid: String = ag_credentials(slf)?.bind(py).get_item("child_id")?.extract()?;
    let base = format!("/children/{cid}");
    let counter = slf.getattr("counter")?;
    let c_guard = counter.getattr("guard")?;
    let local_before = with_guard(py, &c_guard, || {
        let d = PyDict::new(py);
        d.call_method1(
            "update",
            (counter.getattr("data")?.call_method1("get", ("daily_consumed", PyDict::new(py)))?,),
        )?;
        Ok(d)
    })?;
    let proto = py.import("agent.protocol")?;
    let dkw = PyDict::new(py);
    dkw.set_item("mode", "json")?;
    let fresh = proto
        .getattr("Transparency")?
        .call_method1("model_validate", (call_self_api(py, slf, "GET", &(base.clone() + "/transparency"), None)?,))?
        .call_method("model_dump", (), Some(&dkw))?;
    slf.setattr("snapshot", &fresh)?;
    slf.setattr("snapshot_local_consumed", &local_before)?;

    let report = fresh.call_method1("get", ("report",))?;
    let rep_b = if report.is_none() { PyDict::new(py).into_any() } else { report };
    let today = rep_b.call_method1("get", ("today",))?;
    let tod_b = if today.is_none() { PyDict::new(py).into_any() } else { today };
    let fresh_version: Option<i64> = rep_b.call_method1("get", ("policy_version",))?.extract()?;
    let today_day: Option<String> = tod_b.call_method1("get", ("day",))?.extract()?;
    let pol = slf.getattr("policy")?;
    if !pol.is_none()
        && fresh_version == Some(pol.get_item("version")?.extract::<i64>()?)
        && today_day.as_ref().is_some_and(|s| !s.is_empty())
        && tod_b.contains("remaining_sec")?
    {
        let td = today_day.unwrap();
        let rem_sec: Option<i64> = tod_b.get_item("remaining_sec")?.extract()?;
        let loc_f: i64 = py_dict_get_i64(&local_before, &td, 0)?;
        let avail: Option<i64> = tod_b.call_method1("get", ("available_sec", 0i64))?.extract()?;
        let recovered = cnt_sync_server_remaining(py, &counter, Some(&td), fresh_version, rem_sec, Some(loc_f), avail)?;
        if recovered {
            slf.getattr("quota_needed")?.call_method0("set")?;
        }
    }

    let hist_obj = proto
        .getattr("RequestHistory")?
        .call_method1("model_validate", (call_self_api(py, slf, "GET", &(base.clone() + "/agent-requests"), None)?,))?
        .call_method("model_dump", (), Some(&dkw))?
        .get_item("items")?;
    let prev_hist = slf.getattr("history")?;
    if !prev_hist.is_none() && prev_hist.is_truthy()? {
        let mut pending = HashSet::new();
        for row_any in prev_hist.try_iter()? {
            let row = row_any?;
            if row.get_item("status")?.extract::<String>()? == "pending" {
                pending.insert(row.get_item("id")?.extract::<String>()?);
            }
        }
        for row_any in hist_obj.try_iter()? {
            let row = row_any?;
            let id: String = row.get_item("id")?.extract()?;
            let status: String = row.get_item("status")?.extract()?;
            if pending.contains(&id) && status != "pending" {
                slf.setattr("notice", "Em có câu trả lời mới từ phụ huynh.")?;
                break;
            }
        }
    }
    slf.setattr("history", hist_obj)?;
    let df = slf.getattr("domain_filter")?;
    let pol2 = slf.getattr("policy")?;
    if !df.is_none() && df.is_truthy()? && !pol2.is_none() && pol2.is_truthy()? {
        let balances = call_self_api(py, slf, "GET", &format!("/quota/{cid}"), None)?;
        let clk: f64 = slf.getattr("clock")?.call0()?.extract()?;
        slf.setattr("website_balances", (pol2.get_item("policy_id")?, clk, balances))?;
    }
    let tasks = call_self_api(py, slf, "GET", &(base + "/tasks"), None)?.bind(py).get_item("items")?.unbind();
    slf.setattr("tasks", tasks)?;
    Ok(())
}

#[pyfunction]
pub fn ag_process_job(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<bool> {
    let empty_cls = py.import("queue")?.getattr("Empty")?;
    let bridge = slf.getattr("bridge")?;
    let pair = match bridge.getattr("jobs")?.call_method0("get_nowait") {
        Ok(p) => p,
        Err(err) if err.is_instance(py, &empty_cls) => return Ok(false),
        Err(err) => return Err(err),
    };
    let session = pair.get_item(0)?;
    let body = pair.get_item(1)?;
    let pres = bridge.call_method0("presence")?;
    if !pres.get_item(0)?.is_truthy()? || !pres.get_item(2)?.eq(&session)? {
        return Ok(false);
    }
    let job_id: String = body.get_item("id")?.extract()?;
    let op: String = body.get_item("op")?.extract()?;
    let http_err_cls = py.import("agent.transport")?.getattr("HTTPError")?;
    let val_err_cls = py.import("pydantic")?.getattr("ValidationError")?;

    let mut retryable = false;
    let exec_res = (|| -> PyResult<String> {
        if op == "enroll" {
            let code: String = body.get_item("code")?.extract()?;
            return ag_enroll(py, slf, &code);
        }
        if !ag_credentials(slf)?.bind(py).is_truthy()? {
            retryable = true;
            return Ok("Hãy nhờ phụ huynh ghép đôi máy trước.".to_string());
        }
        if op == "refresh_view" {
            ag_send_pending(py, slf)?;
            ag_sync_quota(py, slf)?;
            ag_refresh_view(py, slf)?;
            slf.setattr("_view_dirty", false)?;
            return Ok("Đã tải dữ liệu mới nhất.".to_string());
        }
        if op == "task_submit" {
            let tid: String = body.get_item("task_id")?.extract()?;
            call_self_api(py, slf, "POST", &format!("/tasks/{tid}/submit"), None)?;
            slf.setattr("_view_dirty", true)?;
            match ag_refresh_view(py, slf) {
                Ok(()) => {
                    slf.setattr("_view_dirty", false)?;
                }
                Err(err) if is_work_error(py, &err)? => {}
                Err(err) => return Err(err),
            }
            return Ok("Đã gửi nhiệm vụ để phụ huynh duyệt.".to_string());
        }
        let uuid_cls = py.import("uuid")?.getattr("UUID")?;
        let req_cls = py.import("agent.protocol")?.getattr("ChildRequestCreate")?;
        let rkw = PyDict::new(py);
        rkw.set_item("operation_id", uuid_cls.call1((&job_id,))?)?;
        rkw.set_item("kind", body.get_item("kind")?)?;
        rkw.set_item("domain", body.call_method1("get", ("domain",))?)?;
        let draft = req_cls.call((), Some(&rkw))?;
        let dkw = PyDict::new(py);
        dkw.set_item("mode", "json")?;
        let payload = draft.call_method("model_dump", (), Some(&dkw))?;
        call_self_api(py, slf, "POST", "/agent/requests", Some(&payload))?;
        slf.setattr("_view_dirty", true)?;
        match ag_refresh_view(py, slf) {
            Ok(()) => {
                slf.setattr("_view_dirty", false)?;
            }
            Err(err) if is_work_error(py, &err)? => {}
            Err(err) => return Err(err),
        }
        Ok("Đã gửi. Em có thể xem yêu cầu và câu trả lời trong khay hệ thống.".to_string())
    })();

    let message = match exec_res {
        Ok(m) => m,
        Err(err) => {
            if err.is_instance(py, &http_err_cls) || err.is_instance(py, &val_err_cls) {
                retryable = true;
                if err.is_instance(py, &http_err_cls) {
                    let ev = err.value(py);
                    let srv_msg: Option<String> = ev.getattr("detail")?.call_method1("get", ("message_vi",))?.extract()?;
                    if let Some(sm) = srv_msg {
                        sm
                    } else {
                        let st: u16 = ev.getattr("status")?.extract()?;
                        if st == 400 || st == 422 {
                            "Hãy kiểm tra lại mã hoặc tên miền và thử lại.".to_string()
                        } else {
                            "Chưa gửi được. Em có thể thử lại.".to_string()
                        }
                    }
                } else {
                    "Hãy kiểm tra lại mã hoặc tên miền và thử lại.".to_string()
                }
            } else if is_work_error(py, &err)? {
                retryable = true;
                "Chưa kết nối được máy chủ an toàn. Em có thể thử lại.".to_string()
            } else {
                return Err(err);
            }
        }
    };
    bridge.call_method1("result", (session, job_id, message, retryable))?;
    Ok(op == "enroll" && ag_credentials(slf)?.bind(py).is_truthy()?)
}

#[pyfunction]
pub fn ag_socket_loop(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let mut delay: i64 = 1;
    let stop = slf.getattr("stop")?;
    let ws_guard = slf.getattr("ws_guard")?;
    let ws_ready = slf.getattr("ws_ready")?;
    let changed = slf.getattr("changed")?;
    let transport = slf.getattr("transport")?;
    while !stop.call_method0("is_set")?.is_truthy()? {
        let identity = with_guard(py, &ws_guard, || Ok(slf.getattr("ws_identity")?.unbind()))?;
        if identity.is_none(py) {
            stop.call_method1("wait", (0.25f64,))?;
            continue;
        }
        let id_b = identity.bind(py);
        let ctx_res = transport.getattr("socket")?.call1((id_b.get_item(0)?, id_b.get_item(1)?));
        let loop_res: PyResult<()> = match ctx_res {
            Ok(ctx) => {
                let ws = ctx.call_method0("__enter__")?;
                delay = 1;
                ws_ready.call_method0("set")?;
                changed.call_method0("set")?;
                let inner = (|| -> PyResult<()> {
                    while !stop.call_method0("is_set")?.is_truthy()? {
                        let same = with_guard(py, &ws_guard, || id_b.eq(&slf.getattr("ws_identity")?))?;
                        if !same {
                            break;
                        }
                        let kw = PyDict::new(py);
                        kw.set_item("timeout", 0.5f64)?;
                        match ws.call_method("recv", (), Some(&kw)) {
                            Ok(msg) => {
                                if let Ok(s) = msg.extract::<String>() {
                                    if s.contains("control_changed") {
                                        changed.call_method0("set")?;
                                    }
                                }
                            }
                            Err(err) if err.is_instance_of::<pyo3::exceptions::PyTimeoutError>(py) => {
                                continue;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    Ok(())
                })();
                let none = py.None().into_bound(py);
                match &inner {
                    Ok(()) => {
                        let _ = ctx.call_method1("__exit__", (&none, &none, &none));
                    }
                    Err(err) => {
                        let ty = err.get_type(py).into_any();
                        let val = err.value(py).clone().into_any();
                        let _ = ctx.call_method1("__exit__", (&ty, &val, &none));
                    }
                }
                inner
            }
            Err(err) => Err(err),
        };
        if let Err(err) = loop_res {
            if is_work_error(py, &err)? {
                stop.call_method1("wait", (delay,))?;
                delay = 20.min(delay * 2);
            } else {
                ws_ready.call_method0("clear")?;
                changed.call_method0("set")?;
                return Err(err);
            }
        }
        ws_ready.call_method0("clear")?;
        changed.call_method0("set")?;
    }
    Ok(())
}

#[pyfunction]
pub fn ag_filter_context(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let pres = slf.getattr("bridge")?.call_method0("presence")?;
    let present = pres.get_item(0)?.is_truthy()?;
    let locked = pres.get_item(1)?.is_truthy()?;
    let session = pres.get_item(2)?;
    let stamp = ag_now(py, slf)?;
    let policy = slf.getattr("policy")?;
    let creds = ag_credentials(slf)?;
    if slf.getattr("stop")?.call_method0("is_set")?.is_truthy()?
        || !present
        || locked
        || stamp.is_none(py)
        || !policy.is_truthy()?
        || !creds.bind(py).is_truthy()?
    {
        return Ok(py.None());
    }
    let st_val: i64 = stamp.bind(py).extract()?;
    let pause_until: i64 = py_dict_get_i64(&slf.getattr("state")?, "pause_until", 0)?;
    if st_val < pause_until {
        return Ok(py.None());
    }
    Ok(PyTuple::new(py, [stamp, policy.unbind(), creds, session.unbind()])?.into_any().unbind())
}

#[pyfunction]
pub fn ag_browser_update(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    remote: &Bound<'_, PyAny>,
    local: &Bound<'_, PyAny>,
    host: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let unavailable = || -> PyResult<Py<PyDict>> {
        let d = PyDict::new(py);
        d.set_item("enabled", false)?;
        d.set_item("blocked", false)?;
        Ok(d.unbind())
    };
    let bs = slf.getattr("browser_study")?;
    let ctx_obj = ag_filter_context(py, slf)?;
    let ctx = ctx_obj.bind(py);
    let activity = slf.getattr("bridge")?.call_method0("activity_sample")?;
    if bs.is_none() || ctx.is_none() || activity.is_none() || !activity.is_truthy()? {
        return unavailable();
    }
    if activity.get_item("idle_sec")?.extract::<f64>()? >= 300.0 {
        return unavailable();
    }
    let stamp: i64 = ctx.get_item(0)?.extract()?;
    let policy = ctx.get_item(1)?;
    let session = ctx.get_item(3)?;
    let ov: i64 = py_dict_get_i64(&slf.getattr("state")?, "override_until", 0)?;
    if stamp < ov {
        return unavailable();
    }
    if study_setting(py, &policy)?.is_none(py) {
        bs.call_method0("clear")?;
        return unavailable();
    }
    let peer_fn = py.import("agent.runtime")?.getattr("browser_peer")?;
    let pkw = PyDict::new(py);
    pkw.set_item("session", &session)?;
    pkw.set_item("sid", slf.getattr("sid")?)?;
    let act_pid = activity.get_item("pid")?;
    let psutil_err = py.import("psutil")?.getattr("Error")?;
    let peer = match peer_fn.call((remote, local, &act_pid), Some(&pkw)) {
        Ok(p) => p,
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance(py, &psutil_err) => {
            return unavailable();
        }
        Err(err) => return Err(err),
    };
    let latest = slf.getattr("bridge")?.call_method0("activity_sample")?;
    let current_obj = ag_filter_context(py, slf)?;
    let current = current_obj.bind(py);
    if peer.is_none() || latest.is_none() || !latest.get_item("pid")?.eq(&act_pid)? || current.is_none() {
        return unavailable();
    }
    let slice_cls = py.import("builtins")?.getattr("slice")?;
    let sl = slice_cls.call1((1i64, py.None()))?;
    if !current.get_item(&sl)?.eq(&ctx.get_item(&sl)?)? {
        return unavailable();
    }
    let mut id_items = vec![session];
    for it in peer.try_iter()? {
        id_items.push(it?);
    }
    let id_tup = PyTuple::new(py, &id_items)?;
    let blocked = bs.call_method1("update", (id_tup, host))?.is_truthy()?;
    let out = PyDict::new(py);
    out.set_item("enabled", true)?;
    out.set_item("blocked", blocked)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn ag_domain_decision(py: Python<'_>, slf: &Bound<'_, PyAny>, domain: &str) -> PyResult<Py<PyAny>> {
    let ctx_obj = ag_filter_context(py, slf)?;
    let ctx = ctx_obj.bind(py);
    let df = slf.getattr("domain_filter")?;
    if !ctx.is_none() && !df.is_none() && df.is_truthy()? {
        let stamp: i64 = ctx.get_item(0)?.extract()?;
        let policy = ctx.get_item(1)?;
        let session = ctx.get_item(3)?;
        let activity = slf.getattr("bridge")?.call_method0("activity_sample")?;
        let bs = slf.getattr("browser_study")?;
        let studying = !bs.is_none()
            && !activity.is_none()
            && activity.is_truthy()?
            && !study_setting(py, &policy)?.is_none(py)
            && bs.call_method1("connected", (&session, activity.get_item("pid")?))?.is_truthy()?
            && df.call_method1("study_site", (&policy, domain, stamp))?.is_truthy()?;
        let cb = Py::new(
            py,
            BudgetCb {
                agent: slf.clone().unbind(),
                stamp: stamp as f64,
                policy: policy.clone().unbind(),
                study: studying,
            },
        )?;
        return Ok(df.call_method1("decide", (policy, domain, stamp, cb))?.unbind());
    }
    Ok(py.None())
}

#[pyfunction]
#[pyo3(signature = (slf, stamp, policy, group, *, study=false))]
pub fn ag_website_budget(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    stamp: f64,
    policy: &Bound<'_, PyAny>,
    group: Option<&str>,
    study: bool,
) -> PyResult<bool> {
    if cnt_website_budget(py, &slf.getattr("counter")?, stamp, policy, group, study)? {
        return Ok(true);
    }
    let cached = slf.getattr("website_balances")?;
    if cached.is_none()
        || !slf.getattr("ws_ready")?.call_method0("is_set")?.is_truthy()?
        || !cached.get_item(0)?.eq(&policy.get_item("policy_id")?)?
    {
        return Ok(false);
    }
    let clk: f64 = slf.getattr("clock")?.call0()?.extract()?;
    let c_ts: f64 = cached.get_item(1)?.extract()?;
    if clk - c_ts >= 25.0 {
        return Ok(false);
    }
    let data = cached.get_item(2)?;
    let tz: String = policy.get_item("timezone")?.extract()?;
    let (y, m, d, hh, mm, _, wd) = local_parts_for_ts(py, stamp as i64, &tz)?;
    if iso_day_from_parts(y, m, d) != data.get_item("day")?.extract::<String>()? {
        return Ok(false);
    }
    let pools = data.get_item("pools")?;
    if study {
        let slot = (hh * 2 + mm / 30) as usize;
        if !fp_study_slot_open(py, policy, wd as usize, slot)? {
            return Ok(false);
        }
        let st_pool = pools.call_method1("get", ("study", PyDict::new(py)))?;
        let avail = py_dict_get_i64(&st_pool, "available", 0)?;
        return Ok(avail > 0);
    }
    let mut amounts: Vec<Option<i64>> = vec![pools.get_item("common")?.get_item("available")?.extract()?];
    if let Some(g) = group {
        let gk = format!("group:{g}");
        if pools.contains(&gk)? {
            amounts.push(pools.get_item(&gk)?.get_item("available")?.extract()?);
        }
    }
    Ok(amounts.into_iter().all(|a| a.is_none() || a.unwrap() > 0))
}

#[pyfunction]
pub fn ag_domain_queried(py: Python<'_>, slf: &Bound<'_, PyAny>, domain: &str) -> PyResult<()> {
    let ctx_obj = ag_filter_context(py, slf)?;
    let ctx = ctx_obj.bind(py);
    let subject = psl_privatesuffix(domain);
    let df = slf.getattr("domain_filter")?;
    if ctx.is_none() || subject.is_none() || df.is_none() {
        return Ok(());
    }
    if df.getattr("service_domain")?.extract::<Option<String>>()?.as_deref() == Some(domain) {
        return Ok(());
    }
    let stamp = ctx.get_item(0)?;
    let policy = ctx.get_item(1)?;
    let creds = ctx.get_item(2)?;
    let res = with_guard(py, &slf.getattr("block_guard")?, || {
        if ag_credentials(slf)?.bind(py).is(&creds) && !ag_filter_context(py, slf)?.is_none(py) {
            let ev = PyDict::new(py);
            ev.set_item("ts", stamp)?;
            ev.set_item("device_id", creds.get_item("device_id")?)?;
            ev.set_item("child_id", creds.get_item("child_id")?)?;
            ev.set_item("type", "domain_query")?;
            ev.set_item("subject", subject.unwrap())?;
            ev.set_item("duration_sec", 0i64)?;
            ev.set_item("policy_id", policy.get_item("policy_id")?)?;
            if !slf.getattr("store")?.call_method1("add_event", (ev,))?.is_truthy()? {
                slf.setattr("notice", "Hàng đợi đã đầy. Một số truy vấn chưa thể ghi nhận.")?;
            }
        }
        Ok(())
    });
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance_of::<PyValueError>(py) => {
            py.import("agent.runtime")?
                .getattr("LOG")?
                .call_method1("warning", ("DNS query event could not be queued",))?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn ag_domain_blocked(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    domain: &str,
    decision: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let ctx_obj = ag_filter_context(py, slf)?;
    let subject = psl_privatesuffix(domain);
    if !ctx_obj.is_none(py) {
        if let Some(subj) = subject {
            ag_record_block(py, slf, ctx_obj.bind(py), "blocked_domain", &subj, decision)?;
        }
    }
    Ok(())
}

#[pyfunction]
pub fn ag_record_block(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    context: &Bound<'_, PyAny>,
    kind: &str,
    subject: &str,
    decision: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let stamp: i64 = context.get_item(0)?.extract()?;
    let policy = context.get_item(1)?;
    let creds = context.get_item(2)?;
    let session = context.get_item(3)?;
    let active_obj = ag_filter_context(py, slf)?;
    let active = active_obj.bind(py);
    if active.is_none() {
        return Ok(());
    }
    let slice_cls = py.import("builtins")?.getattr("slice")?;
    let sl = slice_cls.call1((1i64, py.None()))?;
    if !active.get_item(&sl)?.eq(&context.get_item(&sl)?)? {
        return Ok(());
    }
    let rule: String = decision.getattr("rule")?.extract()?;
    with_guard(py, &slf.getattr("block_guard")?, || {
        if !ag_credentials(slf)?.bind(py).is(&creds) {
            return Ok(());
        }
        let key = PyTuple::new(
            py,
            [
                policy.get_item("policy_id")?.unbind(),
                session.clone().unbind(),
                kind.into_pyobject(py)?.into_any().unbind(),
                subject.into_pyobject(py)?.into_any().unbind(),
                rule.clone().into_pyobject(py)?.into_any().unbind(),
            ],
        )?;
        let recent = slf.getattr("recent_blocks")?;
        let prev_t: i64 = recent.call_method1("get", (&key, -30i64))?.extract()?;
        if stamp - prev_t < 10 {
            return Ok(());
        }
        recent.set_item(&key, stamp)?;
        if recent.len()? > 256 {
            let first = recent.call_method0("__iter__")?.call_method0("__next__")?;
            recent.call_method1("pop", (first,))?;
        }
        let notice = PyDict::new(py);
        notice.set_item("id", new_uuid_v4()?)?;
        notice.set_item("subject", subject)?;
        notice.set_item("reason", decision.getattr("reason")?)?;
        notice.set_item("rule", &rule)?;
        notice.set_item("actor", decision.getattr("actor")?)?;
        notice.set_item("kind", if kind == "blocked_domain" { "domain" } else { "application" })?;
        notice.set_item("version", policy.get_item("version")?)?;
        slf.getattr("bridge")?.call_method1("notify_block", (&session, notice))?;
        let ev = PyDict::new(py);
        ev.set_item("ts", stamp)?;
        ev.set_item("device_id", creds.get_item("device_id")?)?;
        ev.set_item("child_id", creds.get_item("child_id")?)?;
        ev.set_item("type", kind)?;
        ev.set_item("subject", subject)?;
        ev.set_item("duration_sec", 0i64)?;
        ev.set_item("policy_id", policy.get_item("policy_id")?)?;
        let qres = slf.getattr("store")?.call_method1("add_event", (ev,));
        match qres {
            Ok(v) if !v.is_truthy()? => {
                py.import("agent.runtime")?
                    .getattr("LOG")?
                    .call_method1("warning", ("F2 activity queue is full",))?;
            }
            Ok(_) => {}
            Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance_of::<PyValueError>(py) => {
                py.import("agent.runtime")?
                    .getattr("LOG")?
                    .call_method1("warning", ("F2 block event could not be queued",))?;
            }
            Err(err) => return Err(err),
        }
        Ok(())
    })
}

#[pyfunction]
pub fn ag_enforce_application(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    sample: &Bound<'_, PyAny>,
    context: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let stamp: i64 = context.get_item(0)?.extract()?;
    let policy = context.get_item(1)?;
    let session = context.get_item(3)?;
    let name: String = sample.get_item("app")?.extract()?;
    if !name.ends_with(".exe")
        || name.chars().count() > 124
        || !sample.call_method1("get", ("sid",))?.eq(&slf.getattr("sid")?)?
    {
        return Ok(false);
    }
    let sha_opt: Option<String> = sample.call_method1("get", ("sha256",))?.extract()?;
    let protected = py_dict_get_bool(sample, "protected", true)?;
    let dec_obj = fp_decide_app(py, &policy, &name, sha_opt.as_deref(), protected, Some(stamp))?;
    let decision = dec_obj.bind(py);
    let hash_state: Option<String> = sample.call_method1("get", ("hash_state",))?.extract()?;
    if hash_state.as_deref() != Some("ready") && sha_opt.is_none() {
        for r in policy.get_item("application_rules")?.try_iter()? {
            if r?.call_method1("get", ("sha256",))?.is_truthy()? {
                return Ok(false);
            }
        }
    }
    let active_obj = ag_filter_context(py, slf)?;
    let active = active_obj.bind(py);
    let slice_cls = py.import("builtins")?.getattr("slice")?;
    let sl = slice_cls.call1((1i64, py.None()))?;
    if decision.getattr("action")?.extract::<String>()? == "block"
        && !active.is_none()
        && active.get_item(&sl)?.eq(&context.get_item(&sl)?)?
        && slf.getattr("activity_adapter")?.call_method1("block_group", (sample, &session))?.is_truthy()?
    {
        ag_record_block(py, slf, context, "blocked_app", &name, decision)?;
        return Ok(true);
    }
    Ok(false)
}

#[pyfunction]
#[pyo3(signature = (slf, sample, stamp, session, context, reason, *, web_available=false))]
pub fn ag_enforce_app_quota(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    sample: &Bound<'_, PyAny>,
    stamp: f64,
    session: &Bound<'_, PyAny>,
    context: &Bound<'_, PyAny>,
    reason: &str,
    web_available: bool,
) -> PyResult<()> {
    let message = match reason {
        "group" => "Nhóm ứng dụng này đã hết giờ.",
        "study_schedule" => "Chưa đến khung giờ học tập.",
        "quota" => "Đã hết hạn mức chung. Em có thể mở nội dung học tập đã được phép.",
        _ => return Err(PyKeyError::new_err(reason.to_string())),
    };
    let name: String = sample.get_item("app")?.extract()?;
    let mono_fn = ae_mono_fn(py)?;
    let mut checking_study_app = false;
    let hash_state: Option<String> = sample.call_method1("get", ("hash_state",))?.extract()?;
    let pol = slf.getattr("policy")?;
    if reason == "quota" && hash_state.as_deref() == Some("pending") {
        let mut any_study = false;
        for r in pol.get_item("application_rules")?.try_iter()? {
            let rule = r?;
            if rule.get_item("name")?.extract::<String>()? == name && fp_approved_study_rule(&rule)? {
                any_study = true;
                break;
            }
        }
        if any_study {
            let ident = PyTuple::new(py, [sample.get_item("pid")?, sample.get_item("created")?])?;
            let sv = slf.getattr("study_verification")?;
            if !ident.eq(&sv.get_item(0)?)? {
                let m: f64 = mono_fn.call0()?.extract()?;
                slf.setattr("study_verification", (&ident, m + 2.0))?;
            }
            let until: f64 = slf.getattr("study_verification")?.get_item(1)?.extract()?;
            checking_study_app = mono_fn.call0()?.extract::<f64>()? < until;
        }
    }
    let mut checking_browser = false;
    if reason == "quota" && web_available && sample.call_method1("get", ("study_browser",))?.is_truthy()? {
        let ident = PyTuple::new(py, [sample.get_item("pid")?, sample.get_item("created")?])?;
        let bv = slf.getattr("browser_verification")?;
        let mut cur = bv.get_item(0)?;
        let mut until: f64 = bv.get_item(1)?.extract()?;
        let retry_at: f64 = bv.get_item(2)?.extract()?;
        let m: f64 = mono_fn.call0()?.extract()?;
        if !cur.eq(&ident)? && m >= retry_at {
            slf.setattr("browser_verification", (&ident, m + 3.0, m + 12.0))?;
            let bv2 = slf.getattr("browser_verification")?;
            cur = bv2.get_item(0)?;
            until = bv2.get_item(1)?.extract()?;
        }
        checking_browser = cur.eq(&ident)? && m < until;
    }
    let mut exceptions = HashSet::new();
    for r in pol.call_method1("get", ("permanent_exceptions", PyList::empty(py)))?.try_iter()? {
        let row = r?;
        if row.get_item("kind")?.extract::<String>()? == "application" {
            exceptions.insert(row.get_item("subject")?.extract::<String>()?);
        }
    }
    if !checking_study_app
        && !checking_browser
        && !exceptions.contains(&name)
        && slf.getattr("activity_adapter")?.call_method1("block_group", (sample, session))?.is_truthy()?
    {
        if !context.is_none() && context.is_truthy()? {
            let dec = ae_decision_cls(py)?.call1((
                "block",
                message,
                "Lịch và hạn mức ứng dụng",
                "Phụ huynh",
            ))?;
            ag_record_block(py, slf, context, "blocked_app", &name, &dec)?;
        } else {
            cnt_event(py, &slf.getattr("counter")?, &pol, stamp, "blocked_app", &name, 0)?;
        }
    }
    slf.setattr("quota_notice", message)?;
    slf.getattr("bridge")?.call_method1("set_quota_action", (py.None(),))?;
    Ok(())
}

#[pyfunction]
pub fn ag_quota_loop(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let time_mod = py.import("time")?;
    let mono_fn = time_mod.getattr("monotonic")?;
    let wall_fn = time_mod.getattr("time")?;
    let builtins = py.import("builtins")?;
    let iter_fn = builtins.getattr("iter")?;
    let next_fn = builtins.getattr("next")?;
    let hasattr_fn = builtins.getattr("hasattr")?;
    let stop = slf.getattr("stop")?;
    let bridge = slf.getattr("bridge")?;
    let counter = slf.getattr("counter")?;
    let c_guard = counter.getattr("guard")?;
    let q_needed = slf.getattr("quota_needed")?;
    let log = py.import("agent.runtime")?.getattr("LOG")?;

    let mut scan_due: f64 = 0.0;
    let mut scan: Option<Py<PyAny>> = None;
    let mut scan_session: Option<i64> = None;
    let mut last_locked = false;
    let mut last_paused = false;
    let mut last_quota_day: Option<String> = None;

    while !stop.call_method0("is_set")?.is_truthy()? {
        let tick_started: f64 = mono_fn.call0()?.extract()?;
        let mut next_check: f64 = 0.1;

        let tick_res: PyResult<Option<bool>> = (|| {
            let pres = bridge.call_method0("presence")?;
            let present = pres.get_item(0)?.is_truthy()?;
            let locked = pres.get_item(1)?.is_truthy()?;
            let session_obj = pres.get_item(2)?;
            let session_opt: Option<i64> = session_obj.extract()?;
            let value = bridge.call_method0("activity_sample")?;
            let stamp_obj = ag_now(py, slf)?;
            let stamp_opt: Option<i64> = stamp_obj.bind(py).extract()?;
            let creds = ag_credentials(slf)?;
            if creds.is_none(py) {
                last_locked = false;
                last_paused = false;
                last_quota_day = None;
                return Ok(Some(true));
            }
            let st = slf.getattr("state")?;
            let p_u: i64 = py_dict_get_i64(&st, "pause_until", 0)?;
            let ov_u: i64 = py_dict_get_i64(&st, "override_until", 0)?;
            let paused = stamp_opt.is_some_and(|s| s < p_u.max(ov_u));
            if (last_locked && !locked) || (last_paused && !paused) {
                with_guard(py, &c_guard, || {
                    let ctx = counter.getattr("context")?;
                    if !ctx.is_none() && !counter.getattr("server_exhausted")?.contains(&ctx)? {
                        counter.getattr("funding_checked")?.call_method1("discard", (&ctx,))?;
                    }
                    counter.setattr("prefetch_capped", py.None())
                })?;
                q_needed.call_method0("set")?;
            }
            last_locked = locked;
            last_paused = paused;
            let adapter = slf.getattr("activity_adapter")?;
            let pol = slf.getattr("policy")?;
            let mut sample = if present
                && !adapter.is_none()
                && adapter.is_truthy()?
                && stamp_opt.is_some()
                && !pol.is_none()
                && pol.is_truthy()?
                && !paused
                && !locked
            {
                adapter.call_method1("sample", (value, &session_obj, slf.getattr("sid")?))?
            } else {
                py.None().into_bound(py)
            };
            let f2_obj = ag_filter_context(py, slf)?;
            let f2 = f2_obj.bind(py);
            let sid_any = slf.getattr("sid")?;
            if !f2.is_none()
                && !adapter.is_none()
                && adapter.is_truthy()?
                && !sid_any.is_none()
                && sid_any.is_truthy()?
                && f2.get_item(3)?.eq(&session_obj)?
            {
                if !sample.is_none() && sample.is_truthy()? && ag_enforce_application(py, slf, &sample, f2)? {
                    sample = py.None().into_bound(py);
                }
                if scan_session != session_opt {
                    scan = None;
                    scan_due = 0.0;
                    scan_session = session_opt;
                }
                if hasattr_fn.call1((&adapter, "candidates"))?.is_truthy()? && tick_started >= scan_due {
                    if scan.is_none() {
                        scan = Some(iter_fn.call1((adapter.call_method1("candidates", (&session_obj, &sid_any))?,))?.unbind());
                    }
                    for _ in 0..8 {
                        let s_iter = scan.as_ref().unwrap().bind(py);
                        let cand = next_fn.call1((s_iter, py.None()))?;
                        if cand.is_none() {
                            scan = None;
                            scan_due = tick_started + 1.0;
                            break;
                        }
                        if sample.is_none() || !cand.get_item("pid")?.eq(&sample.get_item("pid")?)? {
                            if ag_filter_context(py, slf)?.is_none(py) {
                                break;
                            }
                            ag_enforce_application(py, slf, &cand, f2)?;
                        }
                    }
                }
            } else {
                scan = None;
            }
            let bs = slf.getattr("browser_study")?;
            let signal = if !bs.is_none() && bs.is_truthy()? {
                let ident_obj = if !sample.is_none()
                    && sample.is_truthy()?
                    && sample.call_method1("get", ("study_browser",))?.is_truthy()?
                {
                    PyTuple::new(
                        py,
                        [
                            session_obj.clone().unbind(),
                            sample.get_item("pid")?.unbind(),
                            sample.get_item("created")?.unbind(),
                        ],
                    )?
                    .into_any()
                    .unbind()
                } else {
                    py.None()
                };
                bs.call_method1("current", (ident_obj,))?
            } else {
                py.None().into_bound(py)
            };
            let active_lock = st.call_method1("get", ("active_lock",))?;
            let df = slf.getattr("domain_filter")?;
            let step_res_opt: Option<Bound<'_, PyAny>> = with_guard(py, &c_guard, || {
                if !ag_credentials(slf)?.bind(py).is(creds.bind(py)) {
                    return Ok(None);
                }
                if !signal.is_none()
                    && signal.is_truthy()?
                    && !pol.is_none()
                    && !study_setting(py, &pol)?.is_none(py)
                    && !df.is_none()
                    && df.is_truthy()?
                {
                    let host_s = signal.get_item(1)?;
                    let site_ok = df.call_method1("study_site", (&pol, host_s, stamp_obj.bind(py)))?;
                    sample.set_item("study_website", site_ok)?;
                }
                let step_mono: f64 = mono_fn.call0()?.extract()?;
                let step_wall: f64 = wall_fn.call0()?.extract()?;
                let online = !slf.getattr("transport")?.is_none() && slf.getattr("offline_since")?.is_none();
                let res_obj = cnt_step(
                    py,
                    &counter,
                    step_mono,
                    stamp_opt.map(|s| s as f64),
                    if pol.is_none() { None } else { Some(&pol) },
                    Some(creds.bind(py)),
                    if sample.is_none() { None } else { Some(&sample) },
                    locked,
                    p_u as f64,
                    ov_u as f64,
                    Some(step_wall),
                    online,
                )?;
                Ok(Some(res_obj.into_bound(py)))
            })?;
            let Some(result) = step_res_opt else {
                return Ok(Some(false));
            };
            next_check = result.call_method1("get", ("next_check", 0.1f64))?.extract()?;
            let pol_cur = slf.getattr("policy")?;
            let c_ready = counter.getattr("ready")?.is_truthy()?;
            if !paused && !pol_cur.is_none() && stamp_opt.is_some() && c_ready {
                let st_v = stamp_opt.unwrap() as f64;
                if result.call_method1("get", ("waiting_budget",))?.is_truthy()? {
                    q_needed.call_method0("set")?;
                } else if !locked && !slf.getattr("transport")?.is_none() && slf.getattr("offline_since")?.is_none() {
                    with_guard(py, &c_guard, || {
                        let ctx = counter.getattr("context")?;
                        if !ctx.is_none()
                            && !counter.getattr("server_exhausted")?.contains(&ctx)?
                            && !counter.getattr("funding_checked")?.contains(&ctx)?
                            && ctx.get_item(2)?.eq(&pol_cur.get_item("version")?)?
                        {
                            let day: String = ctx.get_item(0)?.extract()?;
                            let grp: Option<String> = ctx.get_item(1)?.extract()?;
                            let ver: i64 = ctx.get_item(2)?.extract()?;
                            let pools_vec = quota_lease_pools(&pol_cur, grp.as_deref())?;
                            let pools_py = PyList::new(py, &pools_vec)?;
                            let mut has_offline = false;
                            let mut balance: i64 = 0;
                            for val in counter.getattr("data")?.get_item("leases")?.call_method0("values")?.try_iter()? {
                                let r = val?;
                                if cnt_usable(py, &r, st_v, &day, pools_py.as_any(), ver)? {
                                    let m: String = r.get_item("grant")?.get_item("mode")?.extract()?;
                                    if m == "offline" {
                                        has_offline = true;
                                        break;
                                    }
                                    if m == "online" {
                                        let secs: i64 = r.get_item("grant")?.get_item("seconds")?.extract()?;
                                        let cons: i64 = r.get_item("consumed")?.extract()?;
                                        balance += secs - cons;
                                    }
                                }
                            }
                            if !has_offline && balance <= 5 {
                                q_needed.call_method0("set")?;
                            }
                        }
                        Ok(())
                    })?;
                }
            }
            if result.call_method1("get", ("elapsed_gap",))?.is_truthy()? {
                slf.setattr("anchor", py.None())?;
                q_needed.call_method0("set")?;
                slf.getattr("changed")?.call_method0("set")?;
            }
            if !result.call_method1("get", ("time_uncertain",))?.is_truthy()? {
                let cur_day: Option<String> = with_guard(py, &c_guard, || {
                    let ctx = counter.getattr("context")?;
                    if ctx.is_none() {
                        Ok(None)
                    } else {
                        ctx.get_item(0)?.extract()
                    }
                })?;
                if let Some(ref cd) = cur_day {
                    if last_quota_day.as_ref().is_some_and(|lqd| lqd != cd) {
                        slf.setattr("_view_dirty", true)?;
                        q_needed.call_method0("set")?;
                    }
                    last_quota_day = Some(cd.clone());
                }
            }
            let qv = PyDict::new(py);
            qv.call_method1("update", (&result,))?;
            qv.set_item("pause_until", p_u)?;
            qv.set_item("override_until", ov_u)?;
            qv.set_item("offline", !slf.getattr("ws_ready")?.call_method0("is_set")?.is_truthy()?)?;
            slf.setattr("quota_view", &qv)?;
            bridge.call_method1("set_quota_view", (&qv,))?;

            for n_any in result.get_item("notices")?.try_iter()? {
                let nb = n_any?;
                let kind: String = nb.get_item(0)?.extract()?;
                let amount: i64 = nb.get_item(1)?.extract()?;
                slf.setattr("quota_notice_id", new_uuid_v4()?)?;
                if kind == "eye" {
                    slf.setattr("quota_notice", "Em hãy nhìn một vật ở xa khoảng 6 mét trong 20 giây nhé!")?;
                } else if !slf.getattr("ws_ready")?.call_method0("is_set")?.is_truthy()? {
                    with_guard(py, &c_guard, || {
                        for p_any in counter.getattr("data")?.get_item("warning_outbox")?.try_iter()? {
                            let pending = p_any?;
                            if pending.get_item("threshold")?.extract::<i64>()? == amount
                                && !pending.get_item("delivered")?.is_truthy()?
                            {
                                pending.set_item("delivered", true)?;
                            }
                        }
                        cnt_save(py, &counter)
                    })?;
                    slf.setattr(
                        "quota_notice",
                        format!("Còn {} phút. Em hãy lưu bài trước khi hết giờ.", amount / 60),
                    )?;
                }
            }
            let ql_sent = slf.getattr("quota_lock_sent")?.is_truthy()?;
            if locked && ql_sent && stamp_opt.is_some() && !pol_cur.is_none() && pol_cur.is_truthy()? {
                cnt_event(py, &counter, &pol_cur, stamp_opt.unwrap() as f64, "locked", AGENT_APP_NAME, 0)?;
                slf.setattr("quota_lock_sent", false)?;
            }
            let reason_opt: Option<String> = result.get_item("reason")?.extract()?;
            let web_available = !bs.is_none() && bs.is_truthy()?;
            let keep_study_open = reason_opt.as_deref() == Some("quota")
                && stamp_opt.is_some()
                && fp_study_access_open(py, &pol_cur, stamp_opt.unwrap(), web_available)?;
            let tab_blocked = matches!(reason_opt.as_deref(), Some("group" | "study_schedule")) || keep_study_open;
            if !signal.is_none() && signal.is_truthy()? {
                bs.call_method1("restrict", (&signal, tab_blocked))?;
            }
            if !signal.is_none() && signal.is_truthy()? && tab_blocked {
                slf.setattr("quota_notice", "Tab hiện tại đã hết giờ hoặc nằm ngoài khung giờ được phép.")?;
                bridge.call_method1("set_quota_action", (py.None(),))?;
            } else if !sample.is_none() && sample.is_truthy()? && tab_blocked {
                ag_enforce_app_quota(
                    py,
                    slf,
                    &sample,
                    stamp_opt.unwrap() as f64,
                    &session_obj,
                    f2,
                    reason_opt.as_deref().unwrap(),
                    web_available,
                )?;
            } else if reason_opt.is_some() && stamp_opt.is_some() && present && (active_lock.is_none() || !active_lock.is_truthy()?) {
                let message = if reason_opt.as_deref() == Some("schedule") {
                    "Đã hết khung giờ được phép sử dụng."
                } else {
                    "Đã hết ngân sách trên máy này. Em hãy lưu bài và kết nối để cập nhật thời gian."
                };
                slf.setattr("quota_notice", message)?;
                if locked {
                    if slf.getattr("quota_lock_sent")?.is_truthy()? {
                        cnt_event(py, &counter, &pol_cur, stamp_opt.unwrap() as f64, "locked", AGENT_APP_NAME, 0)?;
                        slf.setattr("quota_lock_sent", false)?;
                    }
                    bridge.call_method1("set_quota_action", (py.None(),))?;
                } else {
                    let act = bridge.getattr("quota_action")?;
                    let mono_now: f64 = mono_fn.call0()?.extract()?;
                    let expired_or_none = act.is_none() || act.get_item("deadline")?.extract::<f64>()? <= mono_now;
                    if expired_or_none {
                        let new_act = PyDict::new(py);
                        new_act.set_item("type", "lock")?;
                        new_act.set_item("id", new_uuid_v4()?)?;
                        new_act.set_item("notice", message)?;
                        new_act.set_item("deadline", mono_now + 2.0)?;
                        new_act.set_item("immediate", true)?;
                        bridge.call_method1("set_quota_action", (new_act,))?;
                        slf.setattr("quota_lock_sent", true)?;
                    }
                }
            } else {
                bridge.call_method1("set_quota_action", (py.None(),))?;
                slf.setattr("quota_lock_sent", false)?;
            }
            Ok(None)
        })();

        match tick_res {
            Ok(Some(sleep_only)) => {
                if sleep_only {
                    stop.call_method1("wait", (0.1f64,))?;
                }
                continue;
            }
            Ok(None) => {}
            Err(err)
                if err.is_instance_of::<PyOSError>(py)
                    || err.is_instance_of::<PyValueError>(py)
                    || err.is_instance_of::<PyKeyError>(py)
                    || err.is_instance_of::<PyTypeError>(py)
                    || err.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) =>
            {
                counter.setattr("ready", false)?;
                bridge.call_method1("set_quota_action", (py.None(),))?;
                slf.setattr("quota_notice", "Ứng dụng tạm dừng kiểm soát vì chưa xác minh được bộ đếm.")?;
                let exc_name: String = err.get_type(py).name()?.extract()?;
                log.call_method1("error", ("F1 counter safely stopped: %s", exc_name))?;
            }
            Err(err) => return Err(err),
        }
        let end_t: f64 = mono_fn.call0()?.extract()?;
        stop.call_method1("wait", ((next_check - (end_t - tick_started)).max(0.001),))?;
    }
    Ok(())
}

#[pyfunction]
pub fn ag_sync_quota(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let now_obj = ag_now(py, slf)?;
    let pol = slf.getattr("policy")?;
    if now_obj.is_none(py) || pol.is_none() || !pol.is_truthy()? {
        return Ok(());
    }
    let counter = slf.getattr("counter")?;
    let creds = ag_credentials(slf)?;
    let keys = slf.getattr("state")?.get_item("keys")?;
    let now_f: f64 = now_obj.bind(py).extract()?;
    let api_fn = slf.getattr("_api")?;
    cnt_reconcile(py, &counter, &api_fn, creds.bind(py), &keys, now_f, &pol)?;
    cnt_renew(py, &counter, &api_fn, creds.bind(py), &keys, now_f, &pol)?;

    let c_guard = counter.getattr("guard")?;
    with_guard(py, &c_guard, || {
        let now2 = ag_now(py, slf)?;
        if let Some(ns) = now2.bind(py).extract::<Option<i64>>()? {
            let mut max_start: Option<i64> = None;
            for val in counter.getattr("data")?.get_item("leases")?.call_method0("values")?.try_iter()? {
                let r = val?;
                let p = r.get_item("grant")?;
                if !r.get_item("sealed")?.is_truthy()?
                    && p.get_item("mode")?.extract::<String>()? == "online"
                    && r.get_item("consumed")?.extract::<i64>()? < p.get_item("seconds")?.extract::<i64>()?
                {
                    let vf: i64 = p.get_item("valid_from")?.extract()?;
                    let ea: i64 = p.get_item("expires_at")?.extract()?;
                    if ns < vf && vf <= ns + 2 && vf < ea {
                        max_start = Some(max_start.map_or(vf, |m| m.max(vf)));
                    }
                }
            }
            if let Some(ms) = max_start {
                let old_f: i64 = slf.getattr("server_floor")?.extract()?;
                slf.setattr("server_floor", old_f.max(ms))?;
            }
        }
        Ok(())
    })?;
    slf.setattr("offline_since", py.None())?;

    let (alerts, warnings): (Vec<Bound<'_, PyAny>>, Vec<Bound<'_, PyAny>>) = with_guard(py, &c_guard, || {
        let data = counter.getattr("data")?;
        let mut a = Vec::new();
        for r in data.get_item("alerts")?.try_iter()? {
            let row = r?;
            if !row.call_method1("get", ("synced",))?.is_truthy()? {
                let d = PyDict::new(py);
                d.call_method1("update", (&row,))?;
                a.push(d.into_any());
            }
        }
        let mut w = Vec::new();
        for r in data.get_item("warning_outbox")?.try_iter()? {
            let row = r?;
            if !row.get_item("synced")?.is_truthy()? {
                let d = PyDict::new(py);
                d.call_method1("update", (&row,))?;
                w.push(d.into_any());
            }
        }
        Ok((a, w))
    })?;

    for row in alerts {
        let b = PyDict::new(py);
        for k in ["operation_id", "ts", "code"] {
            b.set_item(k, row.get_item(k)?)?;
        }
        call_self_api(py, slf, "POST", "/agent/security", Some(b.as_any()))?;
        let oid = row.get_item("operation_id")?;
        with_guard(py, &c_guard, || {
            for st_any in counter.getattr("data")?.get_item("alerts")?.try_iter()? {
                let stored = st_any?;
                if stored.get_item("operation_id")?.eq(&oid)? {
                    stored.set_item("synced", true)?;
                }
            }
            cnt_save(py, &counter)
        })?;
    }

    let http_err_cls = py.import("agent.transport")?.getattr("HTTPError")?;
    for row in warnings {
        let b = PyDict::new(py);
        for k in ["day", "version", "threshold"] {
            b.set_item(k, row.get_item(k)?)?;
        }
        let response = match call_self_api(py, slf, "POST", "/quota/warnings/claim", Some(b.as_any())) {
            Ok(v) => v,
            Err(err) if err.is_instance(py, &http_err_cls) => {
                if err.value(py).getattr("status")?.extract::<u16>()? != 409 {
                    return Err(err);
                }
                let fallback = PyDict::new(py);
                fallback.set_item("claimed", false)?;
                fallback.into_any().unbind()
            }
            Err(err) => return Err(err),
        };
        let r_key: String = row.get_item("key")?.extract()?;
        let claimed = response.bind(py).get_item("claimed")?.is_truthy()?;
        let deliver = with_guard(py, &c_guard, || {
            let mut found = None;
            for w_any in counter.getattr("data")?.get_item("warning_outbox")?.try_iter()? {
                let w = w_any?;
                if w.get_item("key")?.extract::<String>()? == r_key {
                    found = Some(w);
                    break;
                }
            }
            let stored = found.ok_or_else(|| PyValueError::new_err("Missing warning outbox item"))?;
            let deliv = claimed && !stored.get_item("delivered")?.is_truthy()?;
            stored.set_item("synced", true)?;
            stored.set_item("delivered", true)?;
            cnt_save(py, &counter)?;
            Ok(deliv)
        })?;
        if deliver {
            let thr: i64 = row.get_item("threshold")?.extract()?;
            slf.setattr("quota_notice_id", new_uuid_v4()?)?;
            slf.setattr("quota_notice", format!("Còn {} phút. Em hãy lưu bài trước khi hết giờ.", thr / 60))?;
        }
    }
    Ok(())
}

#[pyfunction]
pub fn ag_run(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    ag_set_identity(py, slf)?;
    let thread_cls = py.import("threading")?.getattr("Thread")?;
    let skw = PyDict::new(py);
    skw.set_item("target", slf.getattr("socket_loop")?)?;
    skw.set_item("name", "ogk-wss")?;
    skw.set_item("daemon", true)?;
    let socket_worker = thread_cls.call((), Some(&skw))?;
    socket_worker.call_method0("start")?;

    let ckw = PyDict::new(py);
    ckw.set_item("target", slf.getattr("quota_loop")?)?;
    ckw.set_item("name", "ogk-counter")?;
    ckw.set_item("daemon", true)?;
    let counter_worker = thread_cls.call((), Some(&ckw))?;
    counter_worker.call_method0("start")?;

    let stop = slf.getattr("stop")?;
    let bridge = slf.getattr("bridge")?;
    let store = slf.getattr("store")?;
    let clk = slf.getattr("clock")?;
    let changed = slf.getattr("changed")?;
    let q_needed = slf.getattr("quota_needed")?;
    let wall_fn = py.import("time")?.getattr("time")?;
    let log = py.import("agent.runtime")?.getattr("LOG")?;

    let mut heartbeat_due: f64 = 0.0;
    let mut poll_due: f64 = 0.0;
    let mut flush_due: f64 = 0.0;
    let mut view_due: f64 = 0.0;
    let mut reanchor_due: f64 = 0.0;
    let mut quota_due: f64 = 0.0;
    let mut errors: u32 = 0;
    let mut retry_due: f64 = 0.0;
    let mut prune_due: f64 = 0.0;
    let mut deletion_due: f64 = 0.0;

    let run = (|| -> PyResult<()> {
        while !stop.call_method0("is_set")?.is_truthy()? {
            let current: f64 = clk.call0()?.extract()?;
            ag_tick_lock(py, slf)?;
            ag_publish(py, slf)?;
            if current >= prune_due {
                let prune_stamp = ag_now(py, slf)?
                    .bind(py)
                    .extract::<Option<i64>>()?
                    .unwrap_or_else(|| {
                        let sf: i64 = slf.getattr("server_floor").and_then(|v| v.extract()).unwrap_or(0);
                        let wt: f64 = wall_fn.call0().and_then(|v| v.extract()).unwrap_or(0.0);
                        sf.max(wt as i64)
                    });
                match store.call_method1("prune", (prune_stamp,)) {
                    Ok(_) => {}
                    Err(err) if err.is_instance_of::<PyOSError>(py) => {
                        log.call_method1("warning", ("Local activity retention could not run",))?;
                    }
                    Err(err) => return Err(err),
                }
                prune_due = current + 900.0;
            }
            let has_creds = ag_credentials(slf)?.bind(py).is_truthy()?;
            let st = slf.getattr("state")?;
            if current >= deletion_due
                && !has_creds
                && (st.call_method1("get", ("deletion",))?.is_truthy()?
                    || st.call_method1("get", ("retired_proof",))?.is_truthy()?)
            {
                match ag_deletion_control(py, slf) {
                    Ok(_) => deletion_due = current + 60.0,
                    Err(err) if is_work_error(py, &err)? => deletion_due = current + 5.0,
                    Err(err) => return Err(err),
                }
            }
            if current >= retry_due && ag_process_job(py, slf)? {
                heartbeat_due = 0.0;
                poll_due = 0.0;
                view_due = 0.0;
                retry_due = 0.0;
            }
            if !ag_credentials(slf)?.bind(py).is_truthy()? || current < retry_due {
                stop.call_method1("wait", (0.1f64,))?;
                continue;
            }
            let cycle = (|| -> PyResult<bool> {
                let was_changed = changed.call_method0("is_set")?.is_truthy()?;
                if was_changed {
                    changed.call_method0("clear")?;
                    slf.setattr("_view_dirty", true)?;
                }
                let ws_up = slf.getattr("ws_ready")?.call_method0("is_set")?.is_truthy()?;
                let anchor_none = slf.getattr("anchor")?.is_none();
                if current >= heartbeat_due || (anchor_none && current >= reanchor_due) {
                    ag_controls(py, slf, true)?;
                    let next_state = ag_publish(py, slf)?;
                    let last_hb: Option<String> = slf.getattr("last_heartbeat_state")?.extract()?;
                    if matches!(last_hb.as_deref(), Some("fail_open" | "waiting_policy"))
                        && matches!(next_state.as_str(), "active" | "locked")
                    {
                        heartbeat_due = 0.0;
                    } else {
                        heartbeat_due = current + HEARTBEAT_SECONDS;
                    }
                    reanchor_due = current + 3.0;
                    poll_due = current + if ws_up { 25.0 } else { POLL_SECONDS };
                } else if current >= poll_due || was_changed {
                    ag_controls(py, slf, false)?;
                    poll_due = current + if ws_up { 25.0 } else { POLL_SECONDS };
                }
                if !ag_credentials(slf)?.bind(py).is_truthy()? {
                    return Ok(true);
                }
                let results_d = slf.getattr("state")?.call_method1("get", ("results", PyDict::new(py)))?;
                let mut needs_ack = false;
                for v in results_d.call_method0("values")?.try_iter()? {
                    if !v?.get_item("acked")?.is_truthy()? {
                        needs_ack = true;
                        break;
                    }
                }
                if needs_ack || current >= flush_due || (q_needed.call_method0("is_set")?.is_truthy()? && current >= quota_due) {
                    q_needed.call_method0("clear")?;
                    ag_send_pending(py, slf)?;
                    ag_rotate_policy_key(py, slf)?;
                    flush_due = current + 1.0;
                    quota_due = current + 0.25;
                    if ag_credentials(slf)?.bind(py).is_truthy()? {
                        ag_sync_quota(py, slf)?;
                    }
                }
                if ag_credentials(slf)?.bind(py).is_truthy()?
                    && bridge.call_method0("presence")?.get_item(0)?.is_truthy()?
                    && (slf.getattr("_view_dirty")?.is_truthy()? || current >= view_due)
                {
                    ag_refresh_view(py, slf)?;
                    slf.setattr("_view_dirty", false)?;
                    view_due = current + 12.0;
                }
                errors = 0;
                Ok(false)
            })();
            match cycle {
                Ok(true) => continue,
                Ok(false) => {}
                Err(err) => {
                    if is_work_error(py, &err)? {
                        errors += 1;
                        if slf.getattr("offline_since")?.is_none() {
                            slf.setattr("offline_since", clk.call0()?)?;
                        }
                        let c_now: f64 = clk.call0()?.extract()?;
                        let backoff = 2u32.pow(errors.saturating_sub(1).min(5)).min(20) as f64;
                        retry_due = c_now + backoff;
                        if errors == 1 {
                            let ename: String = err.get_type(py).name()?.extract()?;
                            log.call_method1("info", ("Backend operation unavailable: %s", ename))?;
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
            stop.call_method1("wait", (0.1f64,))?;
        }
        Ok(())
    })();

    let _ = bridge.call_method1("set_action", (py.None(),));
    let _ = bridge.call_method1("set_quota_action", (py.None(),));
    let jkw1 = PyDict::new(py);
    jkw1.set_item("timeout", 3i64)?;
    let _ = counter_worker.call_method("join", (), Some(&jkw1));
    let jkw2 = PyDict::new(py);
    jkw2.set_item("timeout", 6i64)?;
    let _ = socket_worker.call_method("join", (), Some(&jkw2));
    run
}
