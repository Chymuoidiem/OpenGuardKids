use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList, PySet};
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::json_jcs::{canonical_vec, extract_bytes_like};
use crate::sa;
use crate::security::{decrypt_aead, encrypt_aead, hmac_sha256_bytes, new_uuid_v4, sha256_hex};
use crate::server_core::{current_revision, study_setting, TransactionCtx};
use crate::server_http_auth::{
    err_missing, http_active_device, http_audit, http_browser, http_engine, http_now,
    http_owned_child, http_owned_device, http_rate, http_settings, live_publish,
};
use crate::server_routes::{ac_authenticate, ac_child_context, dev_current_key, dev_key_bytes};
use crate::time_tz::{
    civil_from_days, days_from_civil, day_bounds, format_ymd, local_day, local_parts_for_ts,
    parse_ymd, weekday_from_days,
};

const ACTIVITY_AGE: i64 = 90 * 86400;
const STUDY_POOL: &str = "study";

fn api_error(py: Python<'_>, status: u16, code: &str, message: &str) -> PyErr {
    if let Ok(m) = py.import("server.app.http") {
        if let Ok(cls) = m.getattr("ApiError") {
            if let Ok(inst) = cls.call1((status, code, message)) {
                return PyErr::from_value(inst);
            }
        }
    }
    PyValueError::new_err(message.to_string())
}

fn conflict_err(py: Python<'_>) -> PyErr {
    api_error(
        py,
        409,
        "operation_conflict",
        "Mã thao tác đã được dùng với nội dung khác.",
    )
}

fn extract_ymd(day_obj: &Bound<'_, PyAny>) -> PyResult<(i64, u32, u32, String)> {
    if let Ok(s) = day_obj.extract::<String>() {
        let (y, m, d) = parse_ymd(&s).map_err(PyValueError::new_err)?;
        return Ok((y, m, d, format_ymd(y, m, d)));
    }
    let y: i64 = day_obj.getattr("year")?.extract()?;
    let m: u32 = day_obj.getattr("month")?.extract()?;
    let d: u32 = day_obj.getattr("day")?.extract()?;
    Ok((y, m, d, format_ymd(y, m, d)))
}

fn make_py_date(py: Python<'_>, y: i64, m: u32, d: u32) -> PyResult<Py<PyAny>> {
    Ok(py
        .import("datetime")?
        .getattr("date")?
        .call1((y, m, d))?
        .unbind())
}

// Callable wrapper for `lambda _: available != 0` passed to filter_policy.decide_category
#[pyclass]
struct BudgetAvailFn(bool);

#[pymethods]
impl BudgetAvailFn {
    fn __call__(&self, _pool: &Bound<'_, PyAny>) -> bool {
        self.0
    }
}

#[pyclass]
pub struct QuotaSigner {
    request: Py<PyAny>,
    key: Py<PyAny>,
}

#[pymethods]
impl QuotaSigner {
    fn __call__(&self, py: Python<'_>) -> PyResult<(String, Py<PyAny>)> {
        let k = self.key.bind(py);
        let kid: String = k.getattr("key_id")?.extract()?;
        let kb = dev_key_bytes(py, self.request.bind(py), k)?;
        Ok((kid, kb.into_any().unbind()))
    }
}

#[pyfunction]
pub fn quota_signer(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
) -> PyResult<Py<QuotaSigner>> {
    let key = dev_current_key(py, db, device, http_now(request)?)?;
    Py::new(
        py,
        QuotaSigner {
            request: request.clone().unbind(),
            key,
        },
    )
}

// ---------------------------------------------------------------------------
// quota.py functions
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn quota_security_signal(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let auth_id = ac_authenticate(py, request, None)?;
    http_rate(py, request, "agent-security", &auth_id, 20, 60)?;

    let rec_cls = py.import("server.app.models")?.getattr("Receipt")?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let code: String = body.getattr("code")?.extract()?;
    let ts: i64 = body.getattr("ts")?.extract()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let dumped = body.call_method("model_dump", (), Some(&dk))?;
    let hashed = sha256_hex(&canonical_vec(&dumped)?);

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_id: String = device.getattr("id")?.extract()?;
        let cid = device.getattr("child_id")?;
        let key = sha256_hex(format!("security/{dev_id}/{op_str}").as_bytes());
        let old = db.call_method1("get", (&rec_cls, &key))?;
        if !old.is_none() && old.getattr("request_hash")?.extract::<String>()? != hashed {
            return Err(conflict_err(py));
        }
        if old.is_none() {
            let act = format!("agent.{code}");
            let anew = PyDict::new(py);
            anew.set_item("ts", ts)?;
            http_audit(
                py,
                db,
                request,
                &device.getattr("id")?,
                &act,
                &device.getattr("id")?,
                Some(&cid),
                None,
                Some(anew.as_any()),
            )?;
            let rkw = PyDict::new(py);
            rkw.set_item("scope", &key)?;
            rkw.set_item("request_hash", &hashed)?;
            rkw.set_item("result_ref", &dev_id)?;
            rkw.set_item("expires_at", http_now(request)? + 90 * 86400)?;
            db.call_method1("add", (rec_cls.call((), Some(&rkw))?,))?;
        }
        let out = PyDict::new(py);
        out.set_item("accepted", true)?;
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
pub fn quota_lease_pools(policy: &Bound<'_, PyAny>, group: Option<&str>) -> PyResult<Vec<String>> {
    let py = policy.py();
    let st = study_setting(py, policy)?;
    if group == Some("education") && !st.is_none(py) {
        return Ok(vec![STUDY_POOL.to_string()]);
    }
    match group {
        Some(g) if !g.is_empty() => Ok(vec!["common".to_string(), format!("group:{g}")]),
        _ => Ok(vec!["common".to_string()]),
    }
}

#[pyfunction]
pub fn quota_limit(
    py: Python<'_>,
    policy: &Bound<'_, PyAny>,
    day: &Bound<'_, PyAny>,
    pool: &str,
) -> PyResult<Option<i64>> {
    let (y, m, d, _) = extract_ymd(day)?;
    if pool == "common" {
        let wd = weekday_from_days(days_from_civil(y, m, d));
        let q_key = if wd >= 5 { "weekend_sec" } else { "weekday_sec" };
        let amount: Option<i64> = policy.get_item("quota")?.get_item(q_key)?.extract()?;
        let warnings = policy.get_item("warnings")?;
        let gm: String = warnings.get_item("grace_mode")?.extract()?;
        let gd: i64 = warnings.get_item("grace_duration_sec")?.extract()?;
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
    let gbs = policy.get_item("group_budgets")?;
    for row in gbs.try_iter()? {
        let r = row?;
        let gid: String = r.get_item("group_id")?.extract()?;
        let key = format!("group:{gid}");
        if key == target_pool {
            return r.get_item("daily_limit_sec")?.extract::<Option<i64>>();
        }
    }
    Err(api_error(
        py,
        422,
        "group",
        "Nhóm ứng dụng chưa có trong chính sách.",
    ))
}

#[pyfunction]
#[pyo3(signature = (db, account, operation, kind, stamp, *, entitled=0, reserved=0, consumed=0))]
pub fn quota_entry(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    account: &Bound<'_, PyAny>,
    operation: &str,
    kind: &str,
    stamp: i64,
    entitled: Option<i64>,
    reserved: i64,
    consumed: i64,
) -> PyResult<()> {
    let ql_cls = py.import("server.app.quota_models")?.getattr("QuotaLedger")?;
    let kw = PyDict::new(py);
    kw.set_item("id", new_uuid_v4()?)?;
    kw.set_item("child_id", account.getattr("child_id")?)?;
    kw.set_item("day", account.getattr("day")?)?;
    kw.set_item("pool", account.getattr("pool")?)?;
    kw.set_item("operation", operation)?;
    kw.set_item("kind", kind)?;
    kw.set_item("entitled", entitled)?;
    kw.set_item("reserved", reserved)?;
    kw.set_item("consumed", consumed)?;
    kw.set_item("created_at", stamp)?;
    db.call_method1("add", (ql_cls.call((), Some(&kw))?,))?;
    Ok(())
}

#[pyfunction]
pub fn quota_account(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    day: &Bound<'_, PyAny>,
    pool: &str,
    revision: &Bound<'_, PyAny>,
    stamp: i64,
) -> PyResult<Py<PyAny>> {
    let (_, _, _, day_iso) = extract_ymd(day)?;
    let qa_cls = py.import("server.app.quota_models")?.getattr("QuotaAccount")?;
    let rev_payload = revision.getattr("payload")?;
    let rev_ver: i64 = revision.getattr("version")?.extract()?;
    let amount = quota_limit(py, &rev_payload, day, pool)?;

    let existing = db.call_method1("get", (&qa_cls, (child_id, day_iso.as_str(), pool)))?;
    let row = if existing.is_none() {
        let kw = PyDict::new(py);
        kw.set_item("child_id", child_id)?;
        kw.set_item("day", &day_iso)?;
        kw.set_item("pool", pool)?;
        kw.set_item("base_sec", amount)?;
        kw.set_item("reward_sec", 0i64)?;
        kw.set_item("consumed_sec", 0i64)?;
        kw.set_item("reserved_sec", 0i64)?;
        kw.set_item("version", rev_ver)?;
        let r = qa_cls.call((), Some(&kw))?;
        db.call_method1("add", (&r,))?;
        let base_op = format!("base/{child_id}/{day_iso}/{rev_ver}");
        quota_entry(py, db, &r, &base_op, "base", stamp, amount, 0, 0)?;

        if pool == "common" {
            let cmd_cls = py.import("server.app.agent_models")?.getattr("AgentCommand")?;
            let select_fn = py.import("sqlalchemy")?.getattr("select")?;
            let tz: String = rev_payload.get_item("timezone")?.extract()?;
            let (start, end) = day_bounds(py, day, &tz)?;
            let stmt = select_fn.call1((&cmd_cls,))?.call_method1(
                "where",
                (
                    sa::eq(&cmd_cls.getattr("child_id")?, child_id)?,
                    sa::eq(&cmd_cls.getattr("kind")?, "add_15_minutes")?,
                    sa::eq(&cmd_cls.getattr("status")?, "applied")?,
                    sa::ge(&cmd_cls.getattr("created_at")?, start)?,
                    sa::lt(&cmd_cls.getattr("created_at")?, end)?,
                ),
            )?;
            for cmd in db.call_method1("scalars", (stmt,))?.try_iter()? {
                let c = cmd?;
                let cur_rew: i64 = r.getattr("reward_sec")?.extract()?;
                r.setattr("reward_sec", cur_rew + 900)?;
                let cid_s: String = c.getattr("id")?.extract()?;
                quota_entry(
                    py,
                    db,
                    &r,
                    &format!("command/{cid_s}"),
                    "reward",
                    stamp,
                    Some(900),
                    0,
                    0,
                )?;
            }
        }
        r
    } else {
        let row_ver: i64 = existing.getattr("version")?.extract()?;
        if row_ver < rev_ver {
            let today_obj = local_day(
                py,
                stamp.into_pyobject(py)?.as_any(),
                &rev_payload,
            )?;
            let (_, _, _, today_iso) = extract_ymd(today_obj.bind(py))?;
            if day_iso >= today_iso {
                let base_op = format!("base/{child_id}/{day_iso}/{rev_ver}");
                quota_entry(py, db, &existing, &base_op, "base", stamp, amount, 0, 0)?;
                existing.setattr("base_sec", amount)?;
                existing.setattr("version", rev_ver)?;
            }
        }
        existing
    };
    db.call_method0("flush")?;
    Ok(row.unbind())
}

#[pyfunction]
pub fn quota_available(row: &Bound<'_, PyAny>) -> PyResult<Option<i64>> {
    let base: Option<i64> = row.getattr("base_sec")?.extract()?;
    let Some(b) = base else {
        return Ok(None);
    };
    let reward: i64 = row.getattr("reward_sec")?.extract()?;
    let consumed: i64 = row.getattr("consumed_sec")?.extract()?;
    let reserved: i64 = row.getattr("reserved_sec")?.extract()?;
    Ok(Some((b + reward - consumed - reserved).max(0)))
}

#[pyfunction]
pub fn quota_reward(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    seconds: i64,
    operation: &str,
    stamp: i64,
) -> PyResult<String> {
    let models = py.import("server.app.models")?;
    let rev_obj = current_revision(
        py,
        db,
        &models.getattr("Policy")?,
        &models.getattr("PolicyVersion")?,
        child_id,
    )?;
    let revision = rev_obj.bind(py);
    let rev_payload = revision.getattr("payload")?;
    let day_obj = local_day(py, stamp.into_pyobject(py)?.as_any(), &rev_payload)?;
    let row_obj = quota_account(py, db, child_id, day_obj.bind(py), "common", revision, stamp)?;
    let row = row_obj.bind(py);

    let ql_cls = py.import("server.app.quota_models")?.getattr("QuotaLedger")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let stmt = select_fn.call1((ql_cls.getattr("id")?,))?.call_method1(
        "where",
        (
            sa::eq(&ql_cls.getattr("operation")?, operation)?,
            sa::eq(&ql_cls.getattr("pool")?, "common")?,
        ),
    )?;
    if db.call_method1("scalar", (stmt,))?.is_none() {
        let cur: i64 = row.getattr("reward_sec")?.extract()?;
        row.setattr("reward_sec", cur + seconds)?;
        quota_entry(py, db, row, operation, "reward", stamp, Some(seconds), 0, 0)?;
    }
    let (_, _, _, day_iso) = extract_ymd(day_obj.bind(py))?;
    Ok(day_iso)
}

#[pyfunction]
pub fn quota_notify(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    stamp: i64,
) -> PyResult<()> {
    let models = py.import("server.app.models")?;
    let dev_cls = models.getattr("Device")?;
    let ob_cls = models.getattr("Outbox")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let stmt = select_fn.call1((dev_cls.getattr("id")?,))?.call_method1(
        "where",
        (
            sa::eq(&dev_cls.getattr("child_id")?, child_id)?,
            sa::eq(&dev_cls.getattr("status")?, "active")?,
        ),
    )?;
    for t in db.call_method1("scalars", (stmt,))?.try_iter()? {
        let okw = PyDict::new(py);
        okw.set_item("id", new_uuid_v4()?)?;
        okw.set_item("topic", "agent.command")?;
        okw.set_item("target", t?)?;
        okw.set_item("payload", PyDict::new(py))?;
        okw.set_item("created_at", stamp)?;
        db.call_method1("add", (ob_cls.call((), Some(&okw))?,))?;
    }
    Ok(())
}

#[pyfunction]
pub fn quota_grant_mac(key: &Bound<'_, PyAny>, payload: &Bound<'_, PyAny>) -> PyResult<String> {
    let key_bytes = extract_bytes_like(key)?;
    let canon = canonical_vec(payload)?;
    let mut msg = Vec::with_capacity(13 + canon.len());
    msg.extend_from_slice(b"OGK:quota:v1\0");
    msg.extend_from_slice(&canon);
    Ok(URL_SAFE_NO_PAD.encode(hmac_sha256_bytes(&key_bytes, &msg)))
}

#[pyfunction]
pub fn quota_reserve(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
    draft: &Bound<'_, PyAny>,
    mode: &str,
    stamp: i64,
    sign: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let operation = draft.getattr("operation_id")?.str()?.extract::<String>()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let draft_dump = draft.call_method("model_dump", (), Some(&dk))?;
    let hash_obj = PyDict::new(py);
    hash_obj.set_item("mode", mode)?;
    for (k, v) in draft_dump.cast::<PyDict>()?.iter() {
        hash_obj.set_item(k, v)?;
    }
    let request_hash = sha256_hex(&canonical_vec(hash_obj.as_any())?);

    let qmodels = py.import("server.app.quota_models")?;
    let lease_cls = qmodels.getattr("QuotaLease")?;
    let alloc_cls = qmodels.getattr("LeaseAllocation")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;

    let dev_id: String = device.getattr("id")?.extract()?;
    let dev_cid: String = device.getattr("child_id")?.extract()?;
    let dev_ep: i64 = device.getattr("credential_epoch")?.extract()?;

    let old = db.call_method1("get", (&lease_cls, &operation))?;
    if !old.is_none() {
        let od: String = old.getattr("device_id")?.extract()?;
        let oep: i64 = old.getattr("epoch")?.extract()?;
        let oh: String = old.getattr("request_hash")?.extract()?;
        if od != dev_id || oep != dev_ep || oh != request_hash {
            return Err(conflict_err(py));
        }
        return Ok(old.getattr("envelope")?.unbind());
    }

    let models = py.import("server.app.models")?;
    let rev_obj = current_revision(
        py,
        db,
        &models.getattr("Policy")?,
        &models.getattr("PolicyVersion")?,
        &dev_cid,
    )?;
    let revision = rev_obj.bind(py);
    let rev_payload = revision.getattr("payload")?;
    let rev_ver: i64 = revision.getattr("version")?.extract()?;
    let today_obj = local_day(py, stamp.into_pyobject(py)?.as_any(), &rev_payload)?;
    let (ty, tm, td, _) = extract_ymd(today_obj.bind(py))?;
    let today_days = days_from_civil(ty, tm, td);

    let draft_day = draft.getattr("day")?;
    let (dy, dm, dd, draft_day_iso) = extract_ymd(&draft_day)?;
    let draft_days = days_from_civil(dy, dm, dd);

    let bad_window = if mode == "online" {
        let d_ver: i64 = draft.getattr("version")?.extract()?;
        draft_days != today_days || d_ver != rev_ver
    } else {
        draft_days < today_days || draft_days > today_days + 2
    };
    if bad_window {
        return Err(api_error(
            py,
            409,
            "quota_day_version",
            "Cần đồng bộ ngày và chính sách hiện tại.",
        ));
    }

    let group_id: Option<String> = draft.getattr("group_id")?.extract()?;
    let pools = quota_lease_pools(&rev_payload, group_id.as_deref())?;
    if mode == "online" {
        let u_stmt = select_fn
            .call1((func_mod.call_method0("count")?,))?
            .call_method1("select_from", (&lease_cls,))?
            .call_method1(
                "join",
                (
                    &alloc_cls,
                    sa::eq(&alloc_cls.getattr("lease_id")?, lease_cls.getattr("id")?)?,
                ),
            )?
            .call_method1(
                "where",
                (
                    sa::eq(&lease_cls.getattr("device_id")?, &dev_id)?,
                    sa::eq(&lease_cls.getattr("mode")?, "online")?,
                    sa::eq(&lease_cls.getattr("state")?, "open")?,
                    sa::eq(&alloc_cls.getattr("pool")?, pools[0].as_str())?,
                ),
            )?;
        let unsettled: i64 = db.call_method1("scalar", (u_stmt,))?.extract()?;
        if unsettled >= 2 {
            return Err(api_error(
                py,
                409,
                "reconcile_first",
                "Đối soát các lease trước khi nhận thêm.",
            ));
        }
    }

    let mut rows: Vec<Bound<'_, PyAny>> = Vec::with_capacity(pools.len());
    for pool in &pools {
        let r_obj = quota_account(py, db, &dev_cid, &draft_day, pool, revision, stamp)?;
        rows.push(r_obj.into_bound(py));
    }

    let req_sec: i64 = draft.getattr("requested_sec")?.extract()?;
    let mut min_sec = req_sec;
    let mut exhausted = Vec::new();
    for r in &rows {
        if let Some(av) = quota_available(r)? {
            if av < min_sec {
                min_sec = av;
            }
            if av == 0 {
                exhausted.push(r.getattr("pool")?.extract::<String>()?);
            }
        }
    }
    if min_sec <= 0 {
        return Err(api_error(py, 409, "quota_exhausted", &exhausted.join(",")));
    }

    let tz: String = rev_payload.get_item("timezone")?.extract()?;
    let (start, end) = day_bounds(py, &draft_day, &tz)?;
    let expires = end.min(stamp + if mode == "online" { 30 } else { 259200 });
    let sign_pair = sign.call0()?;
    let key_id: String = sign_pair.get_item(0)?.extract()?;
    let key_any = sign_pair.get_item(1)?;

    let dc_stmt = select_fn
        .call1((func_mod.call_method1("sum", (alloc_cls.getattr("consumed")?,))?,))?
        .call_method1(
            "join",
            (
                &lease_cls,
                sa::eq(&lease_cls.getattr("id")?, alloc_cls.getattr("lease_id")?)?,
            ),
        )?
        .call_method1(
            "where",
            (
                sa::eq(&lease_cls.getattr("device_id")?, &dev_id)?,
                sa::eq(&lease_cls.getattr("day")?, &draft_day_iso)?,
                sa::eq(&alloc_cls.getattr("pool")?, "common")?,
            ),
        )?;
    let dc_opt: Option<i64> = db.call_method1("scalar", (dc_stmt,))?.extract()?;
    let device_consumed = dc_opt.unwrap_or(0);

    let remaining = PyDict::new(py);
    for r in &rows {
        let p: String = r.getattr("pool")?.extract()?;
        let base: Option<i64> = r.getattr("base_sec")?.extract()?;
        match base {
            None => remaining.set_item(p, py.None())?,
            Some(b) => {
                let rew: i64 = r.getattr("reward_sec")?.extract()?;
                let cons: i64 = r.getattr("consumed_sec")?.extract()?;
                remaining.set_item(p, (b + rew - cons).max(0))?;
            }
        }
    }

    let payload = PyDict::new(py);
    payload.set_item("id", &operation)?;
    payload.set_item("device_id", &dev_id)?;
    payload.set_item("child_id", &dev_cid)?;
    payload.set_item("credential_epoch", dev_ep)?;
    payload.set_item("version", rev_ver)?;
    payload.set_item("day", &draft_day_iso)?;
    payload.set_item("mode", mode)?;
    payload.set_item("pools", &pools)?;
    payload.set_item("seconds", min_sec)?;
    payload.set_item("valid_from", start.max(stamp))?;
    payload.set_item("expires_at", expires)?;
    payload.set_item("key_id", &key_id)?;
    payload.set_item("device_consumed", device_consumed)?;
    payload.set_item("remaining", remaining)?;

    let mac = quota_grant_mac(&key_any, payload.as_any())?;
    let envelope = PyDict::new(py);
    envelope.set_item("payload", &payload)?;
    envelope.set_item("mac", mac)?;

    let lkw = PyDict::new(py);
    lkw.set_item("id", &operation)?;
    lkw.set_item("device_id", &dev_id)?;
    lkw.set_item("child_id", &dev_cid)?;
    lkw.set_item("day", &draft_day_iso)?;
    lkw.set_item("mode", mode)?;
    lkw.set_item("epoch", dev_ep)?;
    lkw.set_item("version", rev_ver)?;
    lkw.set_item("expires_at", expires)?;
    lkw.set_item("state", "open")?;
    lkw.set_item("request_hash", request_hash)?;
    lkw.set_item("envelope", &envelope)?;
    db.call_method1("add", (lease_cls.call((), Some(&lkw))?,))?;
    db.call_method0("flush")?;

    let grant_op = format!("grant/{operation}");
    for r in &rows {
        let cur_res: i64 = r.getattr("reserved_sec")?.extract()?;
        r.setattr("reserved_sec", cur_res + min_sec)?;
        quota_entry(py, db, r, &grant_op, "reserve", stamp, Some(0), min_sec, 0)?;
        let akw = PyDict::new(py);
        akw.set_item("lease_id", &operation)?;
        akw.set_item("pool", r.getattr("pool")?)?;
        akw.set_item("granted", min_sec)?;
        akw.set_item("consumed", 0i64)?;
        db.call_method1("add", (alloc_cls.call((), Some(&akw))?,))?;
    }

    Ok(envelope.into_any().unbind())
}

#[pyfunction]
pub fn quota_settle(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
    lease_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    stamp: i64,
) -> PyResult<Py<PyDict>> {
    let qmodels = py.import("server.app.quota_models")?;
    let lease_cls = qmodels.getattr("QuotaLease")?;
    let lr_cls = qmodels.getattr("LeaseReceipt")?;
    let alloc_cls = qmodels.getattr("LeaseAllocation")?;
    let qa_cls = qmodels.getattr("QuotaAccount")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;

    let lid_str = lease_id.str()?.extract::<String>()?;
    let lease = db.call_method1("get", (&lease_cls, &lid_str))?;
    let dev_id: String = device.getattr("id")?.extract()?;
    let dev_ep: i64 = device.getattr("credential_epoch")?.extract()?;

    if lease.is_none()
        || lease.getattr("device_id")?.extract::<String>()? != dev_id
        || lease.getattr("epoch")?.extract::<i64>()? != dev_ep
    {
        return Err(err_missing(py));
    }

    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let dumped = body.call_method("model_dump", (), Some(&dk))?;
    let hashed = sha256_hex(&canonical_vec(&dumped)?);
    let seq: i64 = body.getattr("sequence")?.extract()?;
    let receipt = db.call_method1("get", (&lr_cls, (lid_str.as_str(), seq)))?;
    let l_state: String = lease.getattr("state")?.extract()?;
    if !receipt.is_none() {
        if receipt.getattr("digest")?.extract::<String>()? != hashed {
            return Err(conflict_err(py));
        }
        let out = PyDict::new(py);
        out.set_item("accepted", true)?;
        out.set_item("closed", l_state == "closed")?;
        return Ok(out.unbind());
    }

    let last_stmt = select_fn
        .call1((func_mod.call_method1("max", (lr_cls.getattr("sequence")?,))?,))?
        .call_method1("where", (sa::eq(&lr_cls.getattr("lease_id")?, &lid_str)?,))?;
    let last_opt: Option<i64> = db.call_method1("scalar", (last_stmt,))?.extract()?;
    let last = last_opt.unwrap_or(0);

    let a_stmt = select_fn
        .call1((&alloc_cls,))?
        .call_method1("where", (sa::eq(&alloc_cls.getattr("lease_id")?, &lid_str)?,))?;
    let allocations: Vec<Bound<'_, PyAny>> = db
        .call_method1("scalars", (a_stmt,))?
        .try_iter()?
        .collect::<PyResult<_>>()?;

    let cumulative: i64 = body.getattr("cumulative")?.extract()?;
    let group_cum: Option<i64> = body.getattr("group_cumulative")?.extract()?;
    let sealed: bool = body.getattr("sealed")?.extract()?;

    let total_for = |pool: &str| -> i64 {
        if pool == "common" || pool == STUDY_POOL || group_cum.is_none() {
            cumulative
        } else {
            group_cum.unwrap()
        }
    };

    let mut invalid = l_state == "closed" || seq <= last;
    if !invalid {
        for item in &allocations {
            let p: String = item.getattr("pool")?.extract()?;
            let cons: i64 = item.getattr("consumed")?.extract()?;
            let gr: i64 = item.getattr("granted")?.extract()?;
            let tot = total_for(&p);
            if tot < cons || tot > gr {
                invalid = true;
                break;
            }
        }
    }
    if invalid {
        return Err(api_error(
            py,
            409,
            "usage_conflict",
            "Số liệu đã chốt hoặc không tăng đơn điệu.",
        ));
    }

    let l_cid: String = lease.getattr("child_id")?.extract()?;
    let l_day: String = lease.getattr("day")?.extract()?;
    let op = format!("usage/{lid_str}/{seq}");
    let kind = if sealed { "close" } else { "consume" };

    for item in &allocations {
        let p: String = item.getattr("pool")?.extract()?;
        let prev_cons: i64 = item.getattr("consumed")?.extract()?;
        let gr: i64 = item.getattr("granted")?.extract()?;
        let tot = total_for(&p);
        let delta = tot - prev_cons;
        let released = if sealed { gr - tot } else { 0 };
        let row = db.call_method1("get", (&qa_cls, (l_cid.as_str(), l_day.as_str(), p.as_str())))?;
        let r_cons: i64 = row.getattr("consumed_sec")?.extract()?;
        let r_res: i64 = row.getattr("reserved_sec")?.extract()?;
        row.setattr("consumed_sec", r_cons + delta)?;
        row.setattr("reserved_sec", r_res - delta - released)?;
        item.setattr("consumed", tot)?;
        quota_entry(py, db, &row, &op, kind, stamp, Some(0), -delta - released, delta)?;
    }
    if sealed {
        lease.setattr("state", "closed")?;
    }
    let rkw = PyDict::new(py);
    rkw.set_item("lease_id", &lid_str)?;
    rkw.set_item("sequence", seq)?;
    rkw.set_item("digest", hashed)?;
    db.call_method1("add", (lr_cls.call((), Some(&rkw))?,))?;

    let out = PyDict::new(py);
    out.set_item("accepted", true)?;
    out.set_item("closed", sealed)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn quota_serialize_pool(
    py: Python<'_>,
    base: Option<i64>,
    reward: i64,
    consumed: i64,
    reserved: i64,
) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("base", base)?;
    d.set_item("reward", reward)?;
    d.set_item("consumed", consumed)?;
    d.set_item("reserved", reserved)?;
    d.set_item(
        "available",
        base.map(|b| (b + reward - consumed - reserved).max(0)),
    )?;
    Ok(d.unbind())
}

#[pyfunction]
pub fn quota_open_reservations(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    day_iso: &str,
    stamp: i64,
) -> PyResult<Py<PyList>> {
    let lease_cls = py.import("server.app.quota_models")?.getattr("QuotaLease")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let stmt = select_fn.call1((&lease_cls,))?.call_method1(
        "where",
        (
            sa::eq(&lease_cls.getattr("child_id")?, child_id)?,
            sa::eq(&lease_cls.getattr("day")?, day_iso)?,
            sa::eq(&lease_cls.getattr("state")?, "open")?,
        ),
    )?;
    let out = PyList::empty(py);
    for lease in db.call_method1("scalars", (stmt,))?.try_iter()? {
        let l = lease?;
        let d = PyDict::new(py);
        d.set_item("id", l.getattr("id")?)?;
        d.set_item("device_id", l.getattr("device_id")?)?;
        d.set_item("mode", l.getattr("mode")?)?;
        d.set_item(
            "expired_unsettled",
            l.getattr("expires_at")?.extract::<i64>()? <= stamp,
        )?;
        out.append(d)?;
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn quota_pause_until(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    stamp: i64,
) -> PyResult<i64> {
    let pause_cls = py.import("server.app.quota_models")?.getattr("ParentPause")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;
    let stmt = select_fn
        .call1((func_mod.call_method1("max", (pause_cls.getattr("ends_at")?,))?,))?
        .call_method1(
            "where",
            (
                sa::eq(&pause_cls.getattr("child_id")?, child_id)?,
                pause_cls.getattr("cancelled_at")?.call_method1("is_", (py.None(),))?,
                sa::le(&pause_cls.getattr("starts_at")?, stamp)?,
                sa::gt(&pause_cls.getattr("ends_at")?, stamp)?,
            ),
        )?;
    let v: Option<i64> = db.call_method1("scalar", (stmt,))?.extract()?;
    Ok(v.unwrap_or(0))
}

#[pyfunction]
pub fn quota_task_view(
    py: Python<'_>,
    row: &Bound<'_, PyAny>,
    stamp: i64,
    key: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let key_bytes = extract_bytes_like(key)?;
    let rid: String = row.getattr("id")?.extract()?;
    let aad = format!("task/{rid}");
    let cipher = extract_bytes_like(&row.getattr("description_cipher")?)?;
    let plain = decrypt_aead(py, &key_bytes, aad.as_bytes(), &cipher)?;
    let desc = String::from_utf8(plain).map_err(|_| PyValueError::new_err("Invalid task UTF-8"))?;

    let deadline: i64 = row.getattr("deadline")?.extract()?;
    let raw_state: String = row.getattr("state")?.extract()?;
    let state = if deadline <= stamp && (raw_state == "open" || raw_state == "submitted") {
        "expired".to_string()
    } else {
        raw_state
    };
    let d = PyDict::new(py);
    d.set_item("id", rid)?;
    d.set_item("title", row.getattr("title")?)?;
    d.set_item("description", desc)?;
    d.set_item("reward_sec", row.getattr("reward_sec")?)?;
    d.set_item("deadline", deadline)?;
    d.set_item("state", state)?;
    d.set_item("approved_day", row.getattr("approved_day")?)?;
    Ok(d.unbind())
}

#[pyfunction]
pub fn quota_online_lease(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let auth_id = ac_authenticate(py, request, None)?;
    http_rate(py, request, "quota-lease", &auth_id, 30, 60)?;
    let quota_mod = py.import("server.app.quota")?;
    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(Py<PyAny>, Py<PyAny>)> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let cid = device.getattr("child_id")?;
        let sign = quota_mod.getattr("signer")?.call1((db, request, &device))?;
        let env = quota_reserve(py, db, &device, body, "online", http_now(request)?, &sign)?;
        Ok((cid.unbind(), env))
    })();
    let none = py.None().into_bound(py);
    let (cid, result) = match res {
        Ok(p) => {
            tx.__exit__(py, &none, &none, &none)?;
            p
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    live_publish(request, Some(cid.bind(py)))?;
    Ok(result)
}

#[pyfunction]
pub fn quota_offline_grant(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let roles = PySet::new(py, ["parent"])?;
    let quota_mod = py.import("server.app.quota")?;
    let body_did = body.getattr("device_id")?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(String, Py<PyAny>)> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let dev_obj = http_owned_device(py, db, actor, &body_did)?;
        let device = dev_obj.bind(py);
        if device.getattr("status")?.extract::<String>()? != "active" {
            return Err(err_missing(py));
        }
        let cid: String = device.getattr("child_id")?.extract()?;
        let sign = quota_mod.getattr("signer")?.call1((db, request, device))?;
        let ts = http_now(request)?;
        let env = quota_reserve(py, db, device, body, "offline", ts, &sign)?;
        let uid = actor.getattr("user")?.getattr("id")?;
        http_audit(
            py,
            db,
            request,
            &uid,
            "quota.offline_reserved",
            &op_str.into_pyobject(py)?.as_any(),
            Some(&cid.clone().into_pyobject(py)?.as_any()),
            None,
            None,
        )?;
        quota_notify(py, db, &cid, http_now(request)?)?;
        Ok((cid, env))
    })();
    let none = py.None().into_bound(py);
    let (cid, result) = match res {
        Ok(p) => {
            tx.__exit__(py, &none, &none, &none)?;
            p
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    Ok(result)
}

#[pyfunction]
pub fn quota_outstanding(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let qmodels = py.import("server.app.quota_models")?;
    let lease_cls = qmodels.getattr("QuotaLease")?;
    let alloc_cls = qmodels.getattr("LeaseAllocation")?;
    let lr_cls = qmodels.getattr("LeaseReceipt")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let stmt = select_fn.call1((&lease_cls,))?.call_method1(
            "where",
            (
                sa::eq(&lease_cls.getattr("device_id")?, device.getattr("id")?)?,
                sa::eq(&lease_cls.getattr("epoch")?, device.getattr("credential_epoch")?)?,
                sa::eq(&lease_cls.getattr("state")?, "open")?,
            ),
        )?;
        let items = PyList::empty(py);
        for row_any in db.call_method1("scalars", (stmt,))?.try_iter()? {
            let row = row_any?;
            let rid = row.getattr("id")?;
            let c_stmt = select_fn
                .call1((func_mod.call_method1("max", (alloc_cls.getattr("consumed")?,))?,))?
                .call_method1("where", (sa::eq(&alloc_cls.getattr("lease_id")?, &rid)?,))?;
            let s_stmt = select_fn
                .call1((func_mod.call_method1("max", (lr_cls.getattr("sequence")?,))?,))?
                .call_method1("where", (sa::eq(&lr_cls.getattr("lease_id")?, &rid)?,))?;
            let cons = db.call_method1("scalar", (c_stmt,))?;
            let seq_opt: Option<i64> = db.call_method1("scalar", (s_stmt,))?.extract()?;
            let d = PyDict::new(py);
            d.set_item("envelope", row.getattr("envelope")?)?;
            d.set_item("consumed", cons)?;
            d.set_item("sequence", seq_opt.unwrap_or(0))?;
            items.append(d)?;
        }
        let out = PyDict::new(py);
        out.set_item("items", items)?;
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
pub fn quota_usage(
    py: Python<'_>,
    lease_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let auth_id = ac_authenticate(py, request, None)?;
    http_rate(py, request, "quota-usage", &auth_id, 90, 60)?;
    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(Py<PyAny>, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let cid = device.getattr("child_id")?;
        let r = quota_settle(py, db, &device, lease_id, body, http_now(request)?)?;
        Ok((cid.unbind(), r))
    })();
    let none = py.None().into_bound(py);
    let (cid, result) = match res {
        Ok(p) => {
            tx.__exit__(py, &none, &none, &none)?;
            p
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    live_publish(request, Some(cid.bind(py)))?;
    Ok(result)
}

#[pyfunction]
pub fn quota_close(
    py: Python<'_>,
    lease_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    if !body.getattr("sealed")?.is_truthy()? {
        return Err(api_error(
            py,
            422,
            "seal_required",
            "Phải niêm phong lease trước khi hoàn phần chưa dùng.",
        ));
    }
    quota_usage(py, lease_id, body, request)
}

#[pyfunction]
#[pyo3(signature = (child_id, request, day=None))]
pub fn quota_balances(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    day: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let models = py.import("server.app.models")?;
    let pol_cls = models.getattr("Policy")?;
    let pv_cls = models.getattr("PolicyVersion")?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let child_obj = ac_child_context(py, db, request, child_id)?;
        let cid: String = child_obj.bind(py).getattr("id")?.extract()?;
        let rev_obj = current_revision(py, db, &pol_cls, &pv_cls, &cid)?;
        let revision = rev_obj.bind(py);
        let rev_payload = revision.getattr("payload")?;
        let stamp = http_now(request)?;
        let today_obj = local_day(py, stamp.into_pyobject(py)?.as_any(), &rev_payload)?;
        let (ty, tm, td, _) = extract_ymd(today_obj.bind(py))?;
        let today_days = days_from_civil(ty, tm, td);

        let (chosen_obj, chosen_iso, chosen_days) = match day {
            Some(d) if !d.is_none() => {
                let (cy, cm, cd, c_iso) = extract_ymd(d)?;
                (d.clone().unbind(), c_iso, days_from_civil(cy, cm, cd))
            }
            _ => {
                let (_, _, _, t_iso) = extract_ymd(today_obj.bind(py))?;
                (today_obj, t_iso, today_days)
            }
        };
        if chosen_days < today_days - 7 || chosen_days > today_days + 2 {
            return Err(api_error(
                py,
                422,
                "quota_day",
                "Ngày nằm ngoài phạm vi ngân sách.",
            ));
        }

        let mut pools = vec!["common".to_string()];
        for gb in rev_payload.get_item("group_budgets")?.try_iter()? {
            let gid: String = gb?.get_item("group_id")?.extract()?;
            let lp = quota_lease_pools(&rev_payload, Some(gid.as_str()))?;
            if let Some(last) = lp.last() {
                pools.push(last.clone());
            }
        }
        let pools_dict = PyDict::new(py);
        for pool in pools {
            let row_obj = quota_account(py, db, &cid, chosen_obj.bind(py), &pool, revision, stamp)?;
            let row = row_obj.bind(py);
            let ser = quota_serialize_pool(
                py,
                row.getattr("base_sec")?.extract()?,
                row.getattr("reward_sec")?.extract()?,
                row.getattr("consumed_sec")?.extract()?,
                row.getattr("reserved_sec")?.extract()?,
            )?;
            pools_dict.set_item(pool, ser)?;
        }

        let out = PyDict::new(py);
        out.set_item("day", &chosen_iso)?;
        out.set_item("pause_until", quota_pause_until(py, db, &cid, stamp)?)?;
        out.set_item("pools", pools_dict)?;
        out.set_item(
            "reservations",
            quota_open_reservations(py, db, &cid, &chosen_iso, stamp)?,
        )?;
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
pub fn quota_pause(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let roles = PySet::new(py, ["parent"])?;
    let pause_cls = py.import("server.app.quota_models")?.getattr("ParentPause")?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, db, actor, child_id)?;
        let cid: String = child_obj.bind(py).getattr("id")?.extract()?;
        let mut row = db.call_method1("get", (&pause_cls, &op_str))?;
        if !row.is_none() && row.getattr("child_id")?.extract::<String>()? != cid {
            return Err(conflict_err(py));
        }
        if row.is_none() {
            let stamp = http_now(request)?;
            let pkw = PyDict::new(py);
            pkw.set_item("id", &op_str)?;
            pkw.set_item("child_id", &cid)?;
            pkw.set_item("starts_at", stamp)?;
            pkw.set_item("ends_at", stamp + 7200)?;
            row = pause_cls.call((), Some(&pkw))?;
            db.call_method1("add", (&row,))?;
            http_audit(
                py,
                db,
                request,
                &actor.getattr("user")?.getattr("id")?,
                "quota.pause",
                &row.getattr("id")?,
                Some(&cid.clone().into_pyobject(py)?.as_any()),
                None,
                None,
            )?;
            quota_notify(py, db, &cid, stamp)?;
        }
        let d = PyDict::new(py);
        d.set_item("id", row.getattr("id")?)?;
        d.set_item("ends_at", row.getattr("ends_at")?)?;
        d.set_item("cancelled", !row.getattr("cancelled_at")?.is_none())?;
        Ok(d.unbind())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(v) => {
            tx.__exit__(py, &none, &none, &none)?;
            live_publish(request, Some(child_id))?;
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
pub fn quota_cancel_pause(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let roles = PySet::new(py, ["parent"])?;
    let pause_cls = py.import("server.app.quota_models")?.getattr("ParentPause")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, db, actor, child_id)?;
        let cid: String = child_obj.bind(py).getattr("id")?.extract()?;
        let stmt = select_fn.call1((&pause_cls,))?.call_method1(
            "where",
            (
                sa::eq(&pause_cls.getattr("child_id")?, &cid)?,
                pause_cls.getattr("cancelled_at")?.call_method1("is_", (py.None(),))?,
            ),
        )?;
        let stamp = http_now(request)?;
        for r in db.call_method1("scalars", (stmt,))?.try_iter()? {
            r?.setattr("cancelled_at", stamp)?;
        }
        let cid_py = cid.clone().into_pyobject(py)?;
        http_audit(
            py,
            db,
            request,
            &actor.getattr("user")?.getattr("id")?,
            "quota.pause_cancelled",
            &cid_py.as_any(),
            Some(&cid_py.as_any()),
            None,
            None,
        )?;
        quota_notify(py, db, &cid, stamp)?;
        Ok(())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(()) => {
            tx.__exit__(py, &none, &none, &none)?;
            live_publish(request, Some(child_id))?;
            let out = PyDict::new(py);
            out.set_item("ends_at", 0i64)?;
            Ok(out.unbind())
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
pub fn quota_create_task(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let roles = PySet::new(py, ["parent"])?;
    let task_cls = py.import("server.app.quota_models")?.getattr("ParentTask")?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let hashed = sha256_hex(&canonical_vec(&body.call_method("model_dump", (), Some(&dk))?)?);

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, db, actor, child_id)?;
        let cid: String = child_obj.bind(py).getattr("id")?.extract()?;
        let mut row = db.call_method1("get", (&task_cls, &op_str))?;
        if !row.is_none()
            && (row.getattr("child_id")?.extract::<String>()? != cid
                || row.getattr("request_hash")?.extract::<String>()? != hashed)
        {
            return Err(conflict_err(py));
        }
        let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
        if row.is_none() {
            let ts = http_now(request)?;
            let deadline: i64 = body.getattr("deadline")?.extract()?;
            if deadline <= ts {
                return Err(api_error(
                    py,
                    422,
                    "deadline",
                    "Hạn nhiệm vụ phải ở tương lai.",
                ));
            }
            let desc: String = body.getattr("description")?.extract()?;
            let key_b = extract_bytes_like(&mkey)?;
            let aad = format!("task/{op_str}");
            let cipher = encrypt_aead(py, &key_b, aad.as_bytes(), desc.as_bytes())?;

            let ex_kw = PyDict::new(py);
            ex_kw.set_item("exclude", PySet::new(py, ["operation_id", "description"])?)?;
            let extra = body.call_method("model_dump", (), Some(&ex_kw))?;
            let tkw = extra.cast::<PyDict>()?.copy()?;
            tkw.set_item("id", &op_str)?;
            tkw.set_item("child_id", &cid)?;
            tkw.set_item("state", "open")?;
            tkw.set_item("request_hash", &hashed)?;
            tkw.set_item("description_cipher", pyo3::types::PyBytes::new(py, &cipher))?;
            row = task_cls.call((), Some(&tkw))?;
            db.call_method1("add", (&row,))?;
            http_audit(
                py,
                db,
                request,
                &actor.getattr("user")?.getattr("id")?,
                "quota.task_created",
                &row.getattr("id")?,
                Some(&cid.clone().into_pyobject(py)?.as_any()),
                None,
                None,
            )?;
        }
        quota_task_view(py, &row, http_now(request)?, &mkey)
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
pub fn quota_list_tasks(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let task_cls = py.import("server.app.quota_models")?.getattr("ParentTask")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let child_obj = ac_child_context(py, db, request, child_id)?;
        let cid = child_obj.bind(py).getattr("id")?;
        let stmt = select_fn
            .call1((&task_cls,))?
            .call_method1("where", (sa::eq(&task_cls.getattr("child_id")?, cid)?,))?
            .call_method1("order_by", (task_cls.getattr("deadline")?.call_method0("desc")?,))?
            .call_method1("limit", (100i64,))?;
        let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
        let stamp = http_now(request)?;
        let items = PyList::empty(py);
        for row in db.call_method1("scalars", (stmt,))?.try_iter()? {
            items.append(quota_task_view(py, &row?, stamp, &mkey)?)?;
        }
        let out = PyDict::new(py);
        out.set_item("items", items)?;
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
pub fn quota_submit_task(
    py: Python<'_>,
    task_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let task_cls = py.import("server.app.quota_models")?.getattr("ParentTask")?;
    let tid_str = task_id.str()?.extract::<String>()?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let row = db.call_method1("get", (&task_cls, &tid_str))?;
        let dev_cid: String = device.getattr("child_id")?.extract()?;
        if row.is_none() || row.getattr("child_id")?.extract::<String>()? != dev_cid {
            return Err(err_missing(py));
        }
        let stamp = http_now(request)?;
        let dl: i64 = row.getattr("deadline")?.extract()?;
        let st: String = row.getattr("state")?.extract()?;
        if dl <= stamp || (st != "open" && st != "submitted") {
            return Err(conflict_err(py));
        }
        row.setattr("state", "submitted")?;
        let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
        quota_task_view(py, &row, stamp, &mkey)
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
pub fn quota_decide_task(
    py: Python<'_>,
    task_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let roles = PySet::new(py, ["parent"])?;
    let task_cls = py.import("server.app.quota_models")?.getattr("ParentTask")?;
    let tid_str = task_id.str()?.extract::<String>()?;
    let approve: bool = body.getattr("approve")?.extract()?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(Option<Py<PyAny>>, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let row = db.call_method1("get", (&task_cls, &tid_str))?;
        if row.is_none() {
            return Err(err_missing(py));
        }
        let r_cid = row.getattr("child_id")?;
        http_owned_child(py, db, actor, &r_cid)?;
        let new_state = if approve { "approved" } else { "rejected" };
        let r_state: String = row.getattr("state")?.extract()?;
        let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
        let stamp = http_now(request)?;
        if r_state == new_state {
            return Ok((None, quota_task_view(py, &row, stamp, &mkey)?));
        }
        let dl: i64 = row.getattr("deadline")?.extract()?;
        if r_state != "submitted" || dl <= stamp {
            return Err(conflict_err(py));
        }
        row.setattr("state", new_state)?;
        let r_cid_str: String = r_cid.extract()?;
        let rid_str: String = row.getattr("id")?.extract()?;
        if approve {
            let rew: i64 = row.getattr("reward_sec")?.extract()?;
            let app_day = quota_reward(py, db, &r_cid_str, rew, &format!("task/{rid_str}"), stamp)?;
            row.setattr("approved_day", app_day)?;
        }
        http_audit(
            py,
            db,
            request,
            &actor.getattr("user")?.getattr("id")?,
            &format!("quota.task_{new_state}"),
            &row.getattr("id")?,
            Some(&r_cid),
            None,
            None,
        )?;
        quota_notify(py, db, &r_cid_str, stamp)?;
        Ok((Some(r_cid.unbind()), quota_task_view(py, &row, stamp, &mkey)?))
    })();
    let none = py.None().into_bound(py);
    let (pub_cid, result) = match res {
        Ok(p) => {
            tx.__exit__(py, &none, &none, &none)?;
            p
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    if let Some(cid) = pub_cid {
        live_publish(request, Some(cid.bind(py)))?;
    }
    Ok(result)
}

#[pyfunction]
pub fn quota_claim_warning(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let models = py.import("server.app.models")?;
    let pol_cls = models.getattr("Policy")?;
    let pv_cls = models.getattr("PolicyVersion")?;
    let qw_cls = py.import("server.app.quota_models")?.getattr("QuotaWarning")?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_id: String = device.getattr("id")?.extract()?;
        let dev_cid: String = device.getattr("child_id")?.extract()?;
        let rev_obj = current_revision(py, db, &pol_cls, &pv_cls, &dev_cid)?;
        let revision = rev_obj.bind(py);
        let rev_ver: i64 = revision.getattr("version")?.extract()?;
        let today_obj = local_day(
            py,
            http_now(request)?.into_pyobject(py)?.as_any(),
            &revision.getattr("payload")?,
        )?;
        let (_, _, _, today_iso) = extract_ymd(today_obj.bind(py))?;
        let (_, _, _, body_iso) = extract_ymd(&body.getattr("day")?)?;
        let body_ver: i64 = body.getattr("version")?.extract()?;
        if body_iso != today_iso || body_ver != rev_ver {
            return Err(conflict_err(py));
        }
        let thr: i64 = body.getattr("threshold")?.extract()?;
        let mut row = db.call_method1(
            "get",
            (&qw_cls, (dev_cid.as_str(), body_iso.as_str(), body_ver, thr)),
        )?;
        if row.is_none() {
            let kw = PyDict::new(py);
            kw.set_item("child_id", &dev_cid)?;
            kw.set_item("day", &body_iso)?;
            kw.set_item("version", body_ver)?;
            kw.set_item("threshold", thr)?;
            kw.set_item("device_id", &dev_id)?;
            row = qw_cls.call((), Some(&kw))?;
            db.call_method1("add", (&row,))?;
        }
        let claimed = row.getattr("device_id")?.extract::<String>()? == dev_id;
        let out = PyDict::new(py);
        out.set_item("claimed", claimed)?;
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

// ---------------------------------------------------------------------------
// reports.py helpers & routes
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn rep_rank(py: Python<'_>, counter: &Bound<'_, PyDict>, field: &str) -> PyResult<Py<PyList>> {
    let mut entries: Vec<(String, i64)> = Vec::with_capacity(counter.len());
    for (k, v) in counter.iter() {
        entries.push((k.extract()?, v.extract()?));
    }
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let out = PyList::empty(py);
    for (name, val) in entries.into_iter().take(10) {
        let d = PyDict::new(py);
        d.set_item("name", name)?;
        d.set_item(field, val)?;
        out.append(d)?;
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn rep_applied_policy(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    start: i64,
) -> PyResult<Py<PyAny>> {
    let pv_cls = py.import("server.app.models")?.getattr("PolicyVersion")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let stmt = select_fn
        .call1((&pv_cls,))?
        .call_method1(
            "where",
            (
                sa::eq(&pv_cls.getattr("child_id")?, child_id)?,
                sa::lt(&pv_cls.getattr("effective_at")?, start)?,
            ),
        )?
        .call_method1("order_by", (pv_cls.getattr("version")?.call_method0("desc")?,))?
        .call_method1("limit", (1i64,))?;
    Ok(db.call_method1("scalar", (stmt,))?.unbind())
}

fn next_slot_change_impl(
    py: Python<'_>,
    fp_mod: &Bound<'_, PyAny>,
    policy: &Bound<'_, PyAny>,
    category: &str,
    stamp: i64,
    reset_at: i64,
    tz_name: &str,
    is_open: bool,
    study: bool,
) -> PyResult<Option<i64>> {
    let (_, _, _, _, mm, ss, _) = local_parts_for_ts(py, stamp, tz_name)?;
    let timed = fp_mod
        .getattr("category_action")?
        .call1((policy, category))?
        .extract::<String>()?
        == "timed";
    let slot_seconds = 1800i64;
    let next_slot = stamp + slot_seconds - ((mm as i64 % 30) * 60 + ss as i64);
    let cat_slot_fn = fp_mod.getattr("category_slot_open")?;
    let study_slot_fn = fp_mod.getattr("study_slot_open")?;

    let mut point = next_slot;
    while point < reset_at {
        let (_, _, _, hh, m2, _, wd) = local_parts_for_ts(py, point, tz_name)?;
        let slot = (hh * 2 + m2 / 30) as usize;
        let open_web = if !timed {
            true
        } else {
            cat_slot_fn.call1((policy, category, wd, slot))?.is_truthy()?
        };
        let study_ok = if !study {
            true
        } else {
            study_slot_fn.call1((policy, wd, slot))?.is_truthy()?
        };
        if (open_web && study_ok) != is_open {
            return Ok(Some(point));
        }
        point += slot_seconds;
    }
    Ok(if is_open { Some(reset_at) } else { None })
}

#[pyfunction]
#[pyo3(signature = (policy, category, stamp, reset_at, local, is_open, *, study=false))]
pub fn rep_next_slot_change(
    py: Python<'_>,
    policy: &Bound<'_, PyAny>,
    category: &str,
    stamp: i64,
    reset_at: i64,
    local: &Bound<'_, PyAny>,
    is_open: bool,
    study: bool,
) -> PyResult<Option<i64>> {
    let _ = local;
    let tz_name: String = policy.get_item("timezone")?.extract()?;
    let fp_mod = py.import("agent.filter_policy")?;
    next_slot_change_impl(py, &fp_mod, policy, category, stamp, reset_at, &tz_name, is_open, study)
}

#[pyfunction]
pub fn rep_day_quota_summary(
    py: Python<'_>,
    day_iso: &str,
    base: Option<i64>,
    reward: i64,
    used: i64,
    reserved: i64,
    study_used: i64,
    blocked_apps: i64,
    blocked_domains: i64,
) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("day", day_iso)?;
    d.set_item("used_sec", used + study_used)?;
    d.set_item("common_used_sec", used)?;
    d.set_item("study_used_sec", study_used)?;
    d.set_item("quota_sec", base)?;
    d.set_item("reward_sec", reward)?;
    d.set_item("reserved_sec", reserved)?;
    d.set_item("remaining_sec", base.map(|b| (b + reward - used).max(0)))?;
    d.set_item(
        "available_sec",
        base.map(|b| (b + reward - used - reserved).max(0)),
    )?;
    d.set_item("blocked_apps", blocked_apps)?;
    d.set_item("blocked_domains", blocked_domains)?;
    Ok(d.unbind())
}

#[pyfunction]
pub fn rep_device_presences(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    stamp: i64,
) -> PyResult<Py<PyList>> {
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let dev_cls = py.import("server.app.models")?.getattr("Device")?;
    let ap_cls = py.import("server.app.agent_models")?.getattr("AgentPresence")?;

    let stmt = select_fn
        .call1((&dev_cls, &ap_cls))?
        .call_method1(
            "outerjoin",
            (
                &ap_cls,
                sa::eq(&ap_cls.getattr("device_id")?, dev_cls.getattr("id")?)?,
            ),
        )?
        .call_method1("where", (sa::eq(&dev_cls.getattr("child_id")?, child_id)?,))?
        .call_method1(
            "order_by",
            (dev_cls.getattr("enrolled_at")?, dev_cls.getattr("id")?),
        )?;

    let out = PyList::empty(py);
    for pair in db.call_method1("execute", (stmt,))?.try_iter()? {
        let row = pair?;
        let device = row.get_item(0)?;
        let presence = row.get_item(1)?;
        let status: String = device.getattr("status")?.extract()?;
        let has_p = !presence.is_none();
        let last_hb: Option<i64> = if has_p {
            Some(presence.getattr("last_heartbeat")?.extract()?)
        } else {
            None
        };
        let online = status == "active" && last_hb.is_some_and(|hb| hb > stamp - 125);
        let d = PyDict::new(py);
        d.set_item("id", device.getattr("id")?)?;
        d.set_item("status", status)?;
        d.set_item("online", online)?;
        d.set_item("last_heartbeat", last_hb)?;
        d.set_item(
            "agent_state",
            if has_p {
                presence.getattr("agent_state")?.unbind()
            } else {
                py.None()
            },
        )?;
        d.set_item(
            "queued_events",
            if has_p {
                presence.getattr("queued_events")?.extract::<i64>()?
            } else {
                0
            },
        )?;
        d.set_item("applied_version", device.getattr("current_policy_version")?)?;
        out.append(d)?;
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn rep_allowed_categories_today(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child_id: &str,
    policy: &Bound<'_, PyAny>,
    today: &Bound<'_, PyDict>,
    stamp: i64,
    reset_at: i64,
    paused: bool,
) -> PyResult<Py<PyList>> {
    let fp_mod = py.import("agent.filter_policy")?;
    let qa_cls = py.import("server.app.quota_models")?.getattr("QuotaAccount")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;

    let mut groups: HashMap<String, Option<i64>> = HashMap::new();
    let mut pools_to_fetch = vec![STUDY_POOL.to_string()];
    for row in policy.get_item("group_budgets")?.try_iter()? {
        let r = row?;
        let gid: String = r.get_item("group_id")?.extract()?;
        let lim: Option<i64> = r.get_item("daily_limit_sec")?.extract()?;
        let pk = format!("group:{gid}");
        pools_to_fetch.push(pk.clone());
        groups.insert(pk, lim);
    }

    let separate_study = !study_setting(py, policy)?.is_none(py);
    let today_day: String = today.get_item("day")?.unwrap().extract()?;
    let today_rem: Option<i64> = today.get_item("remaining_sec")?.unwrap().extract()?;

    let stmt = select_fn.call1((&qa_cls,))?.call_method1(
        "where",
        (
            sa::eq(&qa_cls.getattr("child_id")?, child_id)?,
            sa::eq(&qa_cls.getattr("day")?, &today_day)?,
            qa_cls.getattr("pool")?.call_method1("in_", (pools_to_fetch,))?,
        ),
    )?;
    let mut accounts: HashMap<String, Bound<'_, PyAny>> = HashMap::new();
    for r in db.call_method1("scalars", (stmt,))?.try_iter()? {
        let row = r?;
        let p: String = row.getattr("pool")?.extract()?;
        accounts.insert(p, row);
    }

    let group_remaining = |group: &str, is_study: bool| -> PyResult<Option<i64>> {
        let pk = format!("group:{group}");
        let base = groups.get(&pk).copied().flatten();
        let lookup = if is_study { STUDY_POOL } else { pk.as_str() };
        if let (Some(b), Some(acc)) = (base, accounts.get(lookup)) {
            let rew: i64 = acc.getattr("reward_sec")?.extract()?;
            let cons: i64 = acc.getattr("consumed_sec")?.extract()?;
            Ok(Some((b + rew - cons).max(0)))
        } else {
            Ok(base)
        }
    };

    let remaining_budget = |group_opt: Option<&str>| -> PyResult<(Option<i64>, Option<&'static str>)> {
        if group_opt == Some("education") && separate_study {
            return Ok((group_remaining("education", true)?, Some("study")));
        }
        let mut candidates: Vec<(i64, &'static str)> = Vec::new();
        if let Some(tr) = today_rem {
            candidates.push((tr, "common"));
        }
        if let Some(g) = group_opt {
            if let Some(gr) = group_remaining(g, false)? {
                candidates.push((gr, "group"));
            }
        }
        if candidates.is_empty() {
            return Ok((None, None));
        }
        let best = candidates.into_iter().min_by_key(|x| x.0).unwrap();
        Ok((Some(best.0), Some(best.1)))
    };

    let tz_name: String = policy.get_item("timezone")?.extract()?;
    let (_, _, _, hh, mm, _, weekday) = local_parts_for_ts(py, stamp, &tz_name)?;
    let slot = (hh * 2 + mm / 30) as usize;

    let cat_names_dict = fp_mod.getattr("CATEGORY_NAMES")?;
    let cat_action_fn = fp_mod.getattr("category_action")?;
    let cat_bg_fn = fp_mod.getattr("category_budget_group")?;
    let decide_cat_fn = fp_mod.getattr("decide_category")?;
    let study_slot_fn = fp_mod.getattr("study_slot_open")?;

    let rows = PyList::empty(py);
    for cat_any in cat_names_dict.try_iter()? {
        let category: String = cat_any?.extract()?;
        let study = separate_study && category == "education";
        let action: String = cat_action_fn.call1((policy, &category))?.extract()?;
        let bg_opt: Option<String> = cat_bg_fn.call1((&category,))?.extract()?;
        let (budget, budget_basis) = remaining_budget(bg_opt.as_deref())?;

        let fn_avail = Py::new(py, BudgetAvailFn(budget != Some(0)))?;
        let decision = decide_cat_fn.call1((policy, &category, stamp, fn_avail))?;
        let d_action: String = decision.getattr("action")?.extract()?;
        let d_reason: String = decision.getattr("reason")?.extract()?;
        let study_open = if !study {
            true
        } else {
            budget != Some(0) && study_slot_fn.call1((policy, weekday, slot))?.is_truthy()?
        };
        let allowed = paused || (d_action == "allow" && study_open);

        let rdict = PyDict::new(py);
        rdict.set_item("category", &category)?;
        rdict.set_item("allowed", allowed)?;
        rdict.set_item("state", if allowed { "allowed" } else { "blocked" })?;
        if allowed {
            rdict.set_item("remaining_sec", py.None())?;
        } else {
            rdict.set_item("remaining_sec", 0i64)?;
        }
        rdict.set_item("remaining_basis", py.None())?;
        rdict.set_item("reset_at", py.None())?;
        rdict.set_item("opens_at", py.None())?;
        rdict.set_item("closes_at", py.None())?;
        rdict.set_item("uses_study", study)?;
        rdict.set_item(
            "reason",
            if paused {
                "Đang tạm dừng giới hạn.".to_string()
            } else {
                d_reason
            },
        )?;

        if paused {
            rdict.set_item("state", "paused")?;
        } else if action == "timed" || (study && action == "allow") {
            rdict.set_item("reset_at", reset_at)?;
            if allowed {
                let closes_at = next_slot_change_impl(
                    py, &fp_mod, policy, &category, stamp, reset_at, &tz_name, true, study,
                )?
                .unwrap_or(reset_at);
                rdict.set_item("closes_at", closes_at)?;
                let sched_rem = closes_at - stamp;
                if budget.is_none() || sched_rem <= budget.unwrap() {
                    rdict.set_item("remaining_sec", sched_rem)?;
                    rdict.set_item("remaining_basis", "schedule")?;
                } else {
                    rdict.set_item("remaining_sec", budget)?;
                    rdict.set_item("remaining_basis", budget_basis)?;
                }
            } else if budget == Some(0) {
                rdict.set_item("state", "exhausted")?;
            } else {
                rdict.set_item("state", "outside_schedule")?;
                let opens_at = next_slot_change_impl(
                    py, &fp_mod, policy, &category, stamp, reset_at, &tz_name, false, study,
                )?;
                rdict.set_item("opens_at", opens_at)?;
                if study {
                    rdict.set_item(
                        "reason",
                        "Ngoài khung giờ học tập hoặc khung giờ website.",
                    )?;
                }
            }
        }
        rows.append(rdict)?;
    }
    Ok(rows.unbind())
}

#[pyfunction]
#[pyo3(signature = (db, child, stamp, week=None, *, include_devices=false))]
pub fn rep_report(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child: &Bound<'_, PyAny>,
    stamp: i64,
    week: Option<&Bound<'_, PyAny>>,
    include_devices: bool,
) -> PyResult<Py<PyDict>> {
    let models = py.import("server.app.models")?;
    let pol_cls = models.getattr("Policy")?;
    let pv_cls = models.getattr("PolicyVersion")?;
    let events_tbl = models.getattr("events")?;
    let qmodels = py.import("server.app.quota_models")?;
    let qa_cls = qmodels.getattr("QuotaAccount")?;
    let ql_cls = qmodels.getattr("QuotaLease")?;
    let alloc_cls = qmodels.getattr("LeaseAllocation")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;
    let rep_mod = py.import("server.app.reports")?;
    let fp_mod = py.import("agent.filter_policy")?;

    let cid: String = child.getattr("id")?.extract()?;
    let tz: String = child.getattr("timezone")?.extract()?;
    let rev_obj = current_revision(py, db, &pol_cls, &pv_cls, &cid)?;
    let revision = rev_obj.bind(py);
    let rev_payload = revision.getattr("payload")?;
    let rev_ver: i64 = revision.getattr("version")?.extract()?;

    let (ty, tm, td, _, _, _, _) = local_parts_for_ts(py, stamp, &tz)?;
    let today_days = days_from_civil(ty, tm, td);
    let today_iso = format_ymd(ty, tm, td);

    let w_days = match week {
        Some(w) if !w.is_none() => {
            let (wy, wm, wd, _) = extract_ymd(w)?;
            days_from_civil(wy, wm, wd)
        }
        _ => today_days,
    };
    let w_wd = weekday_from_days(w_days) as i64;
    let monday_days = w_days - w_wd;
    if monday_days > today_days || monday_days + 7 <= today_days - 90 {
        return Err(api_error(
            py,
            422,
            "report_week",
            "Tuần đã chọn nằm ngoài phạm vi báo cáo.",
        ));
    }

    let first_days = (monday_days - 21).min(today_days);
    let last_days = (monday_days + 6).max(today_days);
    let (_, _, _, first_iso) = {
        let (y, m, d) = civil_from_days(first_days);
        (y, m, d, format_ymd(y, m, d))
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
        let date_py = make_py_date(py, y, m, d)?;
        let (b_s, b_e) = day_bounds(py, date_py.bind(py), &tz)?;
        bounds_map.insert(dv, (b_s, b_e, iso.clone()));
        days_info.push((dv, iso, (b_s, b_e)));
    }

    let cutoff = stamp - ACTIVITY_AGE;
    let acc_stmt = select_fn.call1((&qa_cls,))?.call_method1(
        "where",
        (
            sa::eq(&qa_cls.getattr("child_id")?, &cid)?,
            qa_cls.getattr("pool")?.call_method1("in_", (["common", STUDY_POOL],))?,
            qa_cls
                .getattr("day")?
                .call_method1("between", (&first_iso, &last_iso))?,
        ),
    )?;
    let mut accounts: HashMap<(String, String), Bound<'_, PyAny>> = HashMap::new();
    for r in db.call_method1("scalars", (acc_stmt,))?.try_iter()? {
        let row = r?;
        let d_s: String = row.getattr("day")?.extract()?;
        let p_s: String = row.getattr("pool")?.extract()?;
        accounts.insert((d_s, p_s), row);
    }

    let allow_stmt = select_fn
        .call1((
            ql_cls.getattr("device_id")?,
            ql_cls.getattr("day")?,
            func_mod.call_method1("sum", (alloc_cls.getattr("consumed")?,))?,
        ))?
        .call_method1(
            "join",
            (
                &alloc_cls,
                sa::eq(&alloc_cls.getattr("lease_id")?, ql_cls.getattr("id")?)?,
            ),
        )?
        .call_method1(
            "where",
            (
                sa::eq(&ql_cls.getattr("child_id")?, &cid)?,
                alloc_cls
                    .getattr("pool")?
                    .call_method1("in_", (["common", STUDY_POOL],))?,
                ql_cls
                    .getattr("day")?
                    .call_method1("between", (&first_iso, &last_iso))?,
            ),
        )?
        .call_method1("group_by", (ql_cls.getattr("device_id")?, ql_cls.getattr("day")?))?;

    let mut allowance: HashMap<(String, String), i64> = HashMap::new();
    for r in db.call_method1("execute", (allow_stmt,))?.try_iter()? {
        let row = r?;
        let did: String = row.get_item(0)?.extract()?;
        let diso: String = row.get_item(1)?.extract()?;
        let secs: i64 = row.get_item(2)?.extract()?;
        allowance.insert((did, diso), secs);
    }

    let ev_c = events_tbl.getattr("c")?;
    let first_start = days_info[0].2 .0;
    let ev_stmt = select_fn
        .call1((&events_tbl,))?
        .call_method1(
            "where",
            (
                sa::eq(&ev_c.getattr("child_id")?, &cid)?,
                sa::gt(&ev_c.getattr("ts")?, cutoff)?,
                sa::ge(&ev_c.getattr("ts")?, first_start)?,
                sa::le(&ev_c.getattr("ts")?, stamp)?,
                ev_c.getattr("type")?.call_method1(
                    "in_",
                    (["app_stop", "domain_query", "blocked_app", "blocked_domain"],),
                )?,
            ),
        )?
        .call_method1(
            "order_by",
            (
                ev_c.getattr("ts")?,
                ev_c.getattr("device_id")?,
                ev_c.getattr("subject")?,
                ev_c.getattr("duration_sec")?.call_method0("desc")?,
            ),
        )?;

    let mut apps: HashMap<i64, HashMap<String, i64>> = HashMap::new();
    let mut domains: HashMap<i64, HashMap<String, i64>> = HashMap::new();
    let mut blocks: HashMap<i64, (i64, i64)> = HashMap::new();
    let mut ends: HashMap<(String, String), i64> = HashMap::new();
    let mut blocked_examples: Vec<(String, String, i64)> = Vec::new();

    for ev_any in db.call_method1("execute", (ev_stmt,))?.try_iter()? {
        let ev = ev_any?;
        let ts: i64 = ev.getattr("ts")?.extract()?;
        let etype: String = ev.getattr("type")?.extract()?;
        let subj: String = ev.getattr("subject")?.extract()?;
        let (ey, em, ed, _, _, _, _) = local_parts_for_ts(py, ts, &tz)?;
        let e_days = days_from_civil(ey, em, ed);
        if etype == "app_stop" {
            let did: String = ev.getattr("device_id")?.extract()?;
            let dur: i64 = ev.getattr("duration_sec")?.extract()?;
            let day_end_bound = bounds_map
                .get(&e_days)
                .map(|x| x.1)
                .unwrap_or(ts + dur);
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
                blocked_examples.push((etype, subj, ts));
                if blocked_examples.len() > 5 {
                    blocked_examples.remove(0);
                }
            }
        }
    }

    let mut daily: HashMap<i64, Py<PyDict>> = HashMap::with_capacity(day_count);
    let mut daily_used: HashMap<i64, i64> = HashMap::with_capacity(day_count);
    for (dv, iso, (_, end)) in days_info.iter().rev() {
        let (y, m, d) = civil_from_days(*dv);
        let date_py = make_py_date(py, y, m, d)?;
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
            quota_limit(py, &rev_payload, date_py.bind(py), "common")?
        } else if let Some(r) = row {
            r.getattr("base_sec")?.extract()?
        } else {
            let hist_obj = rep_applied_policy(py, db, &cid, *end)?;
            let hist = hist_obj.bind(py);
            if hist.is_none() {
                None
            } else {
                quota_limit(py, &hist.getattr("payload")?, date_py.bind(py), "common")?
            }
        };
        let (reward, used, reserved) = if let Some(r) = row {
            (
                r.getattr("reward_sec")?.extract()?,
                r.getattr("consumed_sec")?.extract()?,
                r.getattr("reserved_sec")?.extract()?,
            )
        } else {
            (0, 0, 0)
        };
        let study_used: i64 = if let Some(st_r) = study {
            st_r.getattr("consumed_sec")?.extract()?
        } else {
            0
        };
        let (ba, bd) = blocks.get(dv).copied().unwrap_or((0, 0));
        daily_used.insert(*dv, used + study_used);
        let summary = rep_day_quota_summary(py, iso, base, reward, used, reserved, study_used, ba, bd)?;
        daily.insert(*dv, summary);
    }

    let mut weekly_apps: HashMap<String, i64> = HashMap::new();
    let mut weekly_domains: HashMap<String, i64> = HashMap::new();
    let selected_list = PyList::empty(py);
    for i in 0..7i64 {
        let dv = monday_days + i;
        if let Some(m) = apps.get(&dv) {
            for (k, v) in m {
                *weekly_apps.entry(k.clone()).or_insert(0) += *v;
            }
        }
        if let Some(m) = domains.get(&dv) {
            for (k, v) in m {
                *weekly_domains.entry(k.clone()).or_insert(0) += *v;
            }
        }
        selected_list.append(daily.get(&dv).unwrap().bind(py))?;
    }

    let domain_rules = PyDict::new(py);
    for r in rev_payload.get_item("domain_rules")?.try_iter()? {
        let rule = r?;
        domain_rules.set_item(rule.get_item("domain")?, &rule)?;
    }
    let catalog = rep_mod.getattr("CATALOG")?;
    let suffixes_fn = fp_mod.getattr("suffixes")?;
    let match_rule_fn = fp_mod.getattr("match_domain_rule")?;
    let cat_cat_fn = fp_mod.getattr("catalog_category")?;
    let cat_names = fp_mod.getattr("CATEGORY_NAMES")?;
    let tuple_cls = py.import("builtins")?.getattr("tuple")?;

    let mut categories: BTreeMap<String, i64> = BTreeMap::new();
    if let Some(today_doms) = domains.get(&today_days) {
        for (dom, count) in today_doms {
            let parents = tuple_cls.call1((suffixes_fn.call1((dom,))?,))?;
            let rule = match_rule_fn.call1((&domain_rules, &parents))?;
            let cat: String = if !rule.is_none()
                && rule.get_item("action")?.extract::<String>()? == "category"
            {
                rule.get_item("category")?.extract()?
            } else {
                cat_cat_fn.call1((&catalog, &parents))?.extract()?
            };
            *categories.entry(cat).or_insert(0) += *count;
        }
    }

    let weekly_list = PyList::empty(py);
    for offset in -3..=0i64 {
        let ws = monday_days + offset * 7;
        let (wy, wm, wd) = civil_from_days(ws);
        let mut sum_u = 0i64;
        for i in 0..7i64 {
            sum_u += daily_used.get(&(ws + i)).copied().unwrap_or(0);
        }
        let wdict = PyDict::new(py);
        wdict.set_item("week", format_ymd(wy, wm, wd))?;
        wdict.set_item("used_sec", sum_u)?;
        weekly_list.append(wdict)?;
    }

    let top_apps_in = PyDict::new(py);
    for (k, v) in &weekly_apps {
        top_apps_in.set_item(k, *v)?;
    }
    let top_doms_in = PyDict::new(py);
    for (k, v) in &weekly_domains {
        top_doms_in.set_item(k, *v)?;
    }
    let today_apps_in = PyDict::new(py);
    if let Some(ta) = apps.get(&today_days) {
        for (k, v) in ta {
            today_apps_in.set_item(k, *v)?;
        }
    }

    let today_cats = PyList::empty(py);
    for (key, count) in categories {
        let d = PyDict::new(py);
        d.set_item("name", cat_names.get_item(key)?)?;
        d.set_item("queries", count)?;
        today_cats.append(d)?;
    }

    let recent_blocks = PyList::empty(py);
    let rb_start = blocked_examples.len().saturating_sub(5);
    for (kind, subj, ts) in blocked_examples[rb_start..].iter().rev() {
        let d = PyDict::new(py);
        d.set_item("type", kind)?;
        d.set_item("subject", subj)?;
        d.set_item("ts", *ts)?;
        recent_blocks.append(d)?;
    }

    let pause_u = quota_pause_until(py, db, &cid, stamp)?;
    let day_reset_at = bounds_map[&today_days].1;
    let today_dict = daily[&today_days].bind(py);
    let monday_iso = {
        let (y, m, d) = civil_from_days(monday_days);
        format_ymd(y, m, d)
    };
    let _ = today_iso;

    let result = PyDict::new(py);
    result.set_item("timezone", &tz)?;
    result.set_item("week", monday_iso)?;
    result.set_item("today", today_dict)?;
    result.set_item("days", selected_list)?;
    result.set_item("weeks", weekly_list)?;
    result.set_item("top_apps", rep_rank(py, &top_apps_in, "seconds")?)?;
    result.set_item("top_domains", rep_rank(py, &top_doms_in, "queries")?)?;
    result.set_item("today_apps", rep_rank(py, &today_apps_in, "seconds")?)?;
    result.set_item("today_categories", today_cats)?;
    result.set_item("recent_blocks", recent_blocks)?;
    result.set_item("pause_until", pause_u)?;
    result.set_item("policy_version", rev_ver)?;
    result.set_item("day_reset_at", day_reset_at)?;
    result.set_item("separate_study", !study_setting(py, &rev_payload)?.is_none(py))?;
    result.set_item(
        "allowed_categories_today",
        rep_allowed_categories_today(
            py,
            db,
            &cid,
            &rev_payload,
            today_dict,
            stamp,
            day_reset_at,
            pause_u != 0,
        )?,
    )?;
    if include_devices {
        result.set_item("devices", rep_device_presences(py, db, &cid, stamp)?)?;
    }
    Ok(result.unbind())
}

#[pyfunction]
#[pyo3(signature = (db, child, stamp, *, include_devices=false))]
pub fn rep_live_report(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child: &Bound<'_, PyAny>,
    stamp: i64,
    include_devices: bool,
) -> PyResult<Py<PyDict>> {
    let models = py.import("server.app.models")?;
    let pol_cls = models.getattr("Policy")?;
    let pv_cls = models.getattr("PolicyVersion")?;
    let events_tbl = models.getattr("events")?;
    let qa_cls = py.import("server.app.quota_models")?.getattr("QuotaAccount")?;
    let acr_cls = py.import("server.app.agent_models")?.getattr("AgentChildRequest")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;

    let cid: String = child.getattr("id")?.extract()?;
    let tz: String = child.getattr("timezone")?.extract()?;
    let rev_obj = current_revision(py, db, &pol_cls, &pv_cls, &cid)?;
    let revision = rev_obj.bind(py);
    let rev_payload = revision.getattr("payload")?;
    let rev_ver: i64 = revision.getattr("version")?.extract()?;

    let (ty, tm, td, _, _, _, _) = local_parts_for_ts(py, stamp, &tz)?;
    let today_iso = format_ymd(ty, tm, td);
    let today_date = make_py_date(py, ty, tm, td)?;
    let (start, end) = day_bounds(py, today_date.bind(py), &tz)?;

    let mut pools_order: Vec<String> = vec!["common".to_string()];
    let mut seen_pools: HashSet<String> = HashSet::new();
    seen_pools.insert("common".to_string());
    for row in rev_payload.get_item("group_budgets")?.try_iter()? {
        let gid: String = row?.get_item("group_id")?.extract()?;
        let lp = quota_lease_pools(&rev_payload, Some(gid.as_str()))?;
        if let Some(last) = lp.last() {
            if seen_pools.insert(last.clone()) {
                pools_order.push(last.clone());
            }
        }
    }
    let mut fetch_pools: Vec<String> = pools_order.clone();
    if !seen_pools.contains(STUDY_POOL) {
        fetch_pools.push(STUDY_POOL.to_string());
    }

    let a_stmt = select_fn.call1((&qa_cls,))?.call_method1(
        "where",
        (
            sa::eq(&qa_cls.getattr("child_id")?, &cid)?,
            sa::eq(&qa_cls.getattr("day")?, &today_iso)?,
            qa_cls.getattr("pool")?.call_method1("in_", (fetch_pools,))?,
        ),
    )?;
    let mut accounts: HashMap<String, (i64, i64, i64)> = HashMap::new();
    for r in db.call_method1("scalars", (a_stmt,))?.try_iter()? {
        let row = r?;
        accounts.insert(
            row.getattr("pool")?.extract()?,
            (
                row.getattr("reward_sec")?.extract()?,
                row.getattr("consumed_sec")?.extract()?,
                row.getattr("reserved_sec")?.extract()?,
            ),
        );
    }

    let pools_dict = PyDict::new(py);
    let mut common_vals: (Option<i64>, i64, i64, i64) = (None, 0, 0, 0);
    for pool in &pools_order {
        let base = quota_limit(py, &rev_payload, today_date.bind(py), pool)?;
        let (rew, cons, res) = accounts.get(pool).copied().unwrap_or((0, 0, 0));
        if pool == "common" {
            common_vals = (base, rew, cons, res);
        }
        pools_dict.set_item(pool, quota_serialize_pool(py, base, rew, cons, res)?)?;
    }
    let study_used = accounts.get(STUDY_POOL).map(|x| x.1).unwrap_or(0);

    let ev_c = events_tbl.getattr("c")?;
    let b_stmt = select_fn
        .call1((ev_c.getattr("type")?, func_mod.call_method0("count")?))?
        .call_method1(
            "where",
            (
                sa::eq(&ev_c.getattr("child_id")?, &cid)?,
                sa::ge(&ev_c.getattr("ts")?, start)?,
                sa::le(&ev_c.getattr("ts")?, stamp)?,
                ev_c.getattr("type")?
                    .call_method1("in_", (["blocked_app", "blocked_domain"],))?,
            ),
        )?
        .call_method1("group_by", (ev_c.getattr("type")?,))?;
    let mut block_counts: HashMap<String, i64> = HashMap::new();
    for row_any in db.call_method1("execute", (b_stmt,))?.call_method0("all")?.try_iter()? {
        let r = row_any?;
        block_counts.insert(r.get_item(0)?.extract()?, r.get_item(1)?.extract()?);
    }

    let today_summary_obj = rep_day_quota_summary(
        py,
        &today_iso,
        common_vals.0,
        common_vals.1,
        common_vals.2,
        common_vals.3,
        study_used,
        block_counts.get("blocked_app").copied().unwrap_or(0),
        block_counts.get("blocked_domain").copied().unwrap_or(0),
    )?;
    let today_summary = today_summary_obj.bind(py);
    let pause = quota_pause_until(py, db, &cid, stamp)?;

    let out = PyDict::new(py);
    out.set_item("timezone", &tz)?;
    out.set_item("day", &today_iso)?;
    out.set_item("today", today_summary)?;
    out.set_item("pause_until", pause)?;
    out.set_item("policy_version", rev_ver)?;
    out.set_item("day_reset_at", end)?;
    out.set_item("separate_study", !study_setting(py, &rev_payload)?.is_none(py))?;
    out.set_item(
        "allowed_categories_today",
        rep_allowed_categories_today(
            py,
            db,
            &cid,
            &rev_payload,
            today_summary,
            stamp,
            end,
            pause != 0,
        )?,
    )?;
    if include_devices {
        out.set_item("pools", pools_dict)?;
        out.set_item(
            "reservations",
            quota_open_reservations(py, db, &cid, &today_iso, stamp)?,
        )?;
        out.set_item("devices", rep_device_presences(py, db, &cid, stamp)?)?;
        let pr_stmt = select_fn
            .call1((func_mod.call_method0("count")?,))?
            .call_method1("select_from", (&acr_cls,))?
            .call_method1(
                "where",
                (
                    sa::eq(&acr_cls.getattr("child_id")?, &cid)?,
                    sa::eq(&acr_cls.getattr("status")?, "pending")?,
                ),
            )?;
        let pr_opt: Option<i64> = db.call_method1("scalar", (pr_stmt,))?.extract()?;
        out.set_item("pending_requests", pr_opt.unwrap_or(0))?;
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn rep_read_live_snapshot(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    child_id: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let text_fn = py.import("sqlalchemy")?.getattr("text")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let res = (|| -> PyResult<Py<PyDict>> {
        db.call_method1("execute", (text_fn.call1(("BEGIN",))?,))?;
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let actor = actor_obj.bind(py);
        let inc_dev = actor.getattr("session")?.getattr("role")?.extract::<String>()? == "parent";
        let child_obj = http_owned_child(py, &db, actor, child_id)?;
        rep_live_report(py, &db, child_obj.bind(py), http_now(request)?, inc_dev)
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
#[pyo3(signature = (child_id, request, week=None))]
pub fn rep_read_report(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    week: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let text_fn = py.import("sqlalchemy")?.getattr("text")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let res = (|| -> PyResult<Py<PyDict>> {
        db.call_method1("execute", (text_fn.call1(("BEGIN",))?,))?;
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let actor = actor_obj.bind(py);
        let inc_dev = actor.getattr("session")?.getattr("role")?.extract::<String>()? == "parent";
        let child_obj = http_owned_child(py, &db, actor, child_id)?;
        rep_report(
            py,
            &db,
            child_obj.bind(py),
            http_now(request)?,
            week,
            inc_dev,
        )
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

pub fn sanitize_csv_cell_str(value: &str) -> String {
    if value.starts_with(['\t', '\r', '\n']) {
        return format!("'{value}");
    }
    let trimmed = value.trim_start();
    if trimmed.starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠']) {
        return format!("'{value}");
    }
    value.to_string()
}

#[pyfunction]
pub fn rep_csv_cell(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    if let Ok(s) = value.extract::<String>() {
        return Ok(sanitize_csv_cell_str(&s)
            .into_pyobject(py)?
            .into_any()
            .unbind());
    }
    Ok(value.clone().unbind())
}

fn push_csv_field(out: &mut String, field: &str) {
    let needs_quotes = field.contains([',', '"', '\r', '\n']);
    if !needs_quotes {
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

#[pyfunction]
pub fn rep_weekly_csv(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    week: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let text_fn = py.import("sqlalchemy")?.getattr("text")?;
    let roles = PySet::new(py, ["parent"])?;
    let data_obj = (|| -> PyResult<Py<PyDict>> {
        db.call_method1("execute", (text_fn.call1(("BEGIN",))?,))?;
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let child_obj = http_owned_child(py, &db, actor_obj.bind(py), child_id)?;
        rep_report(
            py,
            &db,
            child_obj.bind(py),
            http_now(request)?,
            Some(week),
            false,
        )
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    let data = data_obj?.into_bound(py);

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
    let tz: String = data.get_item("timezone")?.unwrap().extract()?;
    let wk: String = data.get_item("week")?.unwrap().extract()?;

    let opt_i64_str = |d: &Bound<'_, PyAny>, k: &str| -> PyResult<String> {
        let val = d.get_item(k)?;
        if val.is_none() {
            Ok(String::new())
        } else {
            Ok(val.extract::<i64>()?.to_string())
        }
    };

    for row_any in data.get_item("days")?.unwrap().try_iter()? {
        let row = row_any?;
        let d_s: String = row.get_item("day")?.extract()?;
        let used_s: String = row.get_item("used_sec")?.extract::<i64>()?.to_string();
        let q_val = row.get_item("quota_sec")?;
        let quota_s = if q_val.is_none() {
            "unlimited".to_string()
        } else {
            q_val.extract::<i64>()?.to_string()
        };
        let rew_s = opt_i64_str(&row, "reward_sec")?;
        let res_s = opt_i64_str(&row, "reserved_sec")?;
        let rem_s = opt_i64_str(&row, "remaining_sec")?;
        let av_s = opt_i64_str(&row, "available_sec")?;
        let ba_s = opt_i64_str(&row, "blocked_apps")?;
        let bd_s = opt_i64_str(&row, "blocked_domains")?;
        push_csv_row(
            &mut csv_buf,
            &[
                "day", &tz, &wk, &d_s, "", &used_s, &quota_s, &rew_s, &res_s, &rem_s, &av_s, "",
                &ba_s, &bd_s,
            ],
        );
    }
    for row_any in data.get_item("top_apps")?.unwrap().try_iter()? {
        let row = row_any?;
        let name: String = row.get_item("name")?.extract()?;
        let safe_name = sanitize_csv_cell_str(&name);
        let secs: String = row.get_item("seconds")?.extract::<i64>()?.to_string();
        push_csv_row(
            &mut csv_buf,
            &["app", &tz, &wk, "", &safe_name, &secs, "", "", "", "", "", "", "", ""],
        );
    }
    for row_any in data.get_item("top_domains")?.unwrap().try_iter()? {
        let row = row_any?;
        let name: String = row.get_item("name")?.extract()?;
        let safe_name = sanitize_csv_cell_str(&name);
        let q: String = row.get_item("queries")?.extract::<i64>()?.to_string();
        push_csv_row(
            &mut csv_buf,
            &["domain", &tz, &wk, "", &safe_name, "", "", "", "", "", "", &q, "", ""],
        );
    }

    let resp_cls = py.import("fastapi")?.getattr("Response")?;
    let hdrs = PyDict::new(py);
    hdrs.set_item(
        "Content-Disposition",
        format!("attachment; filename=\"openguard-{wk}.csv\""),
    )?;
    let kw = PyDict::new(py);
    kw.set_item("media_type", "text/csv")?;
    kw.set_item("headers", hdrs)?;
    Ok(resp_cls
        .call((pyo3::types::PyBytes::new(py, csv_buf.as_bytes()),), Some(&kw))?
        .unbind())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_formula_guard() {
        assert_eq!(sanitize_csv_cell_str("=CMD()"), "'=CMD()");
        assert_eq!(sanitize_csv_cell_str(" +1"), "' +1");
        assert_eq!(sanitize_csv_cell_str("\t=1"), "'\t=1");
        assert_eq!(sanitize_csv_cell_str("＠SUM"), "'＠SUM");
        assert_eq!(sanitize_csv_cell_str("chrome.exe"), "chrome.exe");
    }
}
