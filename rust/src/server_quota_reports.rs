use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList};
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::json_jcs::{canonical_vec, extract_bytes_like, JsonVal};
use crate::security::{decrypt_aead, hmac_sha256_bytes, new_uuid_v4, sha256_hex};
use crate::server_core::{current_revision, study_setting};
use crate::server_db::{
    compute_allowed_categories_json, make_api_error, native_quota_balances,
    native_quota_cancel_pause, native_quota_claim_warning, native_quota_create_task,
    native_quota_decide_task, native_quota_list_tasks, native_quota_offline_grant,
    native_quota_online_lease, native_quota_outstanding, native_quota_pause,
    native_quota_security_signal, native_quota_submit_task, native_quota_usage,
    native_rep_live_snapshot, native_rep_read_report, native_rep_weekly_csv, sa_exec, sa_scalar,
    sa_scalar_model, sa_scalars_model,
};
use crate::server_http_auth::{err_missing, http_now};
use crate::server_routes::{dev_current_key, dev_key_bytes};
use crate::time_tz::{
    civil_from_days, days_from_civil, day_bounds, format_ymd, local_day, local_parts_for_ts,
    parse_ymd, weekday_from_days,
};

const ACTIVITY_AGE: i64 = 90 * 86400;
const STUDY_POOL: &str = "study";

fn api_error(py: Python<'_>, status: u16, code: &str, message: &str) -> PyErr {
    make_api_error(py, status, code, message, None)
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
    native_quota_security_signal(py, body, request)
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
            let tz: String = rev_payload.get_item("timezone")?.extract()?;
            let (start, end) = day_bounds(py, day, &tz)?;
            let cp = PyDict::new(py);
            cp.set_item("cid", child_id)?;
            cp.set_item("s", start)?;
            cp.set_item("e", end)?;
            for cmd in sa_exec(
                py,
                db,
                "SELECT id FROM agent_commands \
                 WHERE child_id = :cid AND kind = 'add_15_minutes' AND status = 'applied' \
                   AND created_at >= :s AND created_at < :e",
                &cp,
            )?
            .try_iter()?
            {
                let c = cmd?;
                let cur_rew: i64 = r.getattr("reward_sec")?.extract()?;
                r.setattr("reward_sec", cur_rew + 900)?;
                let cid_s: String = c.get_item(0)?.extract()?;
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

    let lp = PyDict::new(py);
    lp.set_item("op", operation)?;
    if sa_scalar(
        py,
        db,
        "SELECT id FROM quota_ledger WHERE operation = :op AND pool = 'common'",
        &lp,
    )?
    .is_none()
    {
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
    let ob_cls = py.import("server.app.models")?.getattr("Outbox")?;
    let dp = PyDict::new(py);
    dp.set_item("cid", child_id)?;
    for row in sa_exec(
        py,
        db,
        "SELECT id FROM devices WHERE child_id = :cid AND status = 'active'",
        &dp,
    )?
    .try_iter()?
    {
        let okw = PyDict::new(py);
        okw.set_item("id", new_uuid_v4()?)?;
        okw.set_item("topic", "agent.command")?;
        okw.set_item("target", row?.get_item(0)?)?;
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
        let up = PyDict::new(py);
        up.set_item("did", &dev_id)?;
        up.set_item("pool", pools[0].as_str())?;
        let unsettled: i64 = sa_scalar(
            py,
            db,
            "SELECT COUNT(*) FROM quota_leases l \
             JOIN lease_allocations a ON a.lease_id = l.id \
             WHERE l.device_id = :did AND l.mode = 'online' AND l.state = 'open' AND a.pool = :pool",
            &up,
        )?
        .extract()?;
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

    let dcp = PyDict::new(py);
    dcp.set_item("did", &dev_id)?;
    dcp.set_item("day", &draft_day_iso)?;
    let dc_opt: Option<i64> = sa_scalar(
        py,
        db,
        "SELECT SUM(a.consumed) FROM lease_allocations a \
         JOIN quota_leases l ON l.id = a.lease_id \
         WHERE l.device_id = :did AND l.day = :day AND a.pool = 'common'",
        &dcp,
    )?
    .extract()?;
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

    let lp = PyDict::new(py);
    lp.set_item("lid", &lid_str)?;
    let last_opt: Option<i64> = sa_scalar(
        py,
        db,
        "SELECT MAX(sequence) FROM lease_receipts WHERE lease_id = :lid",
        &lp,
    )?
    .extract()?;
    let last = last_opt.unwrap_or(0);

    let allocations: Vec<Bound<'_, PyAny>> = sa_scalars_model(
        py,
        db,
        &alloc_cls,
        "SELECT * FROM lease_allocations WHERE lease_id = :lid",
        &lp,
    )?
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
    let p = PyDict::new(py);
    p.set_item("cid", child_id)?;
    p.set_item("day", day_iso)?;
    let out = PyList::empty(py);
    for lease in sa_exec(
        py,
        db,
        "SELECT id, device_id, mode, expires_at FROM quota_leases \
         WHERE child_id = :cid AND day = :day AND state = 'open'",
        &p,
    )?
    .try_iter()?
    {
        let l = lease?;
        let d = PyDict::new(py);
        d.set_item("id", l.get_item(0)?)?;
        d.set_item("device_id", l.get_item(1)?)?;
        d.set_item("mode", l.get_item(2)?)?;
        d.set_item("expired_unsettled", l.get_item(3)?.extract::<i64>()? <= stamp)?;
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
    let p = PyDict::new(py);
    p.set_item("cid", child_id)?;
    p.set_item("ts", stamp)?;
    let v: Option<i64> = sa_scalar(
        py,
        db,
        "SELECT MAX(ends_at) FROM parental_pauses \
         WHERE child_id = :cid AND cancelled_at IS NULL AND starts_at <= :ts AND ends_at > :ts",
        &p,
    )?
    .extract()?;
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
    native_quota_online_lease(py, body, request)
}

#[pyfunction]
pub fn quota_offline_grant(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    native_quota_offline_grant(py, body, request)
}

#[pyfunction]
pub fn quota_outstanding(py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    native_quota_outstanding(py, request)
}

#[pyfunction]
pub fn quota_usage(
    py: Python<'_>,
    lease_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_usage(py, lease_id, body, request)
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
    native_quota_usage(py, lease_id, body, request)
}

#[pyfunction]
#[pyo3(signature = (child_id, request, day=None))]
pub fn quota_balances(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    day: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    native_quota_balances(py, child_id, request, day)
}

#[pyfunction]
pub fn quota_pause(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_pause(py, child_id, body, request)
}

#[pyfunction]
pub fn quota_cancel_pause(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_cancel_pause(py, child_id, request)
}

#[pyfunction]
pub fn quota_create_task(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_create_task(py, child_id, body, request)
}

#[pyfunction]
pub fn quota_list_tasks(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_list_tasks(py, child_id, request)
}

#[pyfunction]
pub fn quota_submit_task(
    py: Python<'_>,
    task_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_submit_task(py, task_id, request)
}

#[pyfunction]
pub fn quota_decide_task(
    py: Python<'_>,
    task_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_decide_task(py, task_id, body, request)
}

#[pyfunction]
pub fn quota_claim_warning(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_quota_claim_warning(py, body, request)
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
    let p = PyDict::new(py);
    p.set_item("cid", child_id)?;
    p.set_item("s", start)?;
    Ok(sa_scalar_model(
        py,
        db,
        &pv_cls,
        "SELECT * FROM policy_versions WHERE child_id = :cid AND effective_at < :s ORDER BY version DESC LIMIT 1",
        &p,
    )?
    .unbind())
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
    let p = PyDict::new(py);
    p.set_item("cid", child_id)?;
    let out = PyList::empty(py);
    for pair in sa_exec(
        py,
        db,
        "SELECT d.id, d.status, d.current_policy_version, p.last_heartbeat, p.agent_state, p.queued_events \
         FROM devices d LEFT JOIN agent_presence p ON p.device_id = d.id \
         WHERE d.child_id = :cid ORDER BY d.enrolled_at, d.id",
        &p,
    )?
    .try_iter()?
    {
        let row = pair?;
        let status: String = row.get_item(1)?.extract()?;
        let last_hb: Option<i64> = row.get_item(3)?.extract()?;
        let online = status == "active" && last_hb.is_some_and(|hb| hb > stamp - 125);
        let qe: Option<i64> = row.get_item(5)?.extract()?;
        let d = PyDict::new(py);
        d.set_item("id", row.get_item(0)?)?;
        d.set_item("status", status)?;
        d.set_item("online", online)?;
        d.set_item("last_heartbeat", last_hb)?;
        d.set_item("agent_state", row.get_item(4)?)?;
        d.set_item("queued_events", qe.unwrap_or(0))?;
        d.set_item("applied_version", row.get_item(2)?)?;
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
    let today_day: String = today.get_item("day")?.unwrap().extract()?;
    let today_rem: Option<i64> = today.get_item("remaining_sec")?.unwrap().extract()?;
    let policy_json = JsonVal::from_py(policy)?;

    let p = PyDict::new(py);
    p.set_item("cid", child_id)?;
    p.set_item("day", &today_day)?;
    let mut accounts: HashMap<String, (i64, i64)> = HashMap::new();
    for r in sa_exec(
        py,
        db,
        "SELECT pool, reward_sec, consumed_sec FROM quota_accounts WHERE child_id = :cid AND day = :day",
        &p,
    )?
    .try_iter()?
    {
        let row = r?;
        accounts.insert(
            row.get_item(0)?.extract()?,
            (row.get_item(1)?.extract()?, row.get_item(2)?.extract()?),
        );
    }

    let val = py
        .detach(move || {
            compute_allowed_categories_json(&policy_json, &accounts, today_rem, stamp, reset_at, paused)
        })
        .map_err(|e| e.into_pyerr(py))?;
    let py_obj = val.to_py(py)?;
    Ok(py_obj.cast_bound::<PyList>(py)?.clone().unbind())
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
    let qa_cls = py.import("server.app.quota_models")?.getattr("QuotaAccount")?;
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
    let rp = PyDict::new(py);
    rp.set_item("cid", &cid)?;
    rp.set_item("first_iso", &first_iso)?;
    rp.set_item("last_iso", &last_iso)?;
    rp.set_item("study", STUDY_POOL)?;
    let mut accounts: HashMap<(String, String), Bound<'_, PyAny>> = HashMap::new();
    for r in sa_scalars_model(
        py,
        db,
        &qa_cls,
        "SELECT * FROM quota_accounts \
         WHERE child_id = :cid AND pool IN ('common', :study) AND day BETWEEN :first_iso AND :last_iso",
        &rp,
    )?
    .try_iter()?
    {
        let row = r?;
        let d_s: String = row.getattr("day")?.extract()?;
        let p_s: String = row.getattr("pool")?.extract()?;
        accounts.insert((d_s, p_s), row);
    }

    let mut allowance: HashMap<(String, String), i64> = HashMap::new();
    for r in sa_exec(
        py,
        db,
        "SELECT l.device_id, l.day, SUM(a.consumed) FROM quota_leases l \
         JOIN lease_allocations a ON a.lease_id = l.id \
         WHERE l.child_id = :cid AND a.pool IN ('common', :study) AND l.day BETWEEN :first_iso AND :last_iso \
         GROUP BY l.device_id, l.day",
        &rp,
    )?
    .try_iter()?
    {
        let row = r?;
        let did: String = row.get_item(0)?.extract()?;
        let diso: String = row.get_item(1)?.extract()?;
        let secs: i64 = row.get_item(2)?.extract()?;
        allowance.insert((did, diso), secs);
    }

    let first_start = days_info[0].2 .0;
    let evp = PyDict::new(py);
    evp.set_item("cid", &cid)?;
    evp.set_item("cutoff", cutoff)?;
    evp.set_item("fs", first_start)?;
    evp.set_item("ts", stamp)?;

    let mut apps: HashMap<i64, HashMap<String, i64>> = HashMap::new();
    let mut domains: HashMap<i64, HashMap<String, i64>> = HashMap::new();
    let mut blocks: HashMap<i64, (i64, i64)> = HashMap::new();
    let mut ends: HashMap<(String, String), i64> = HashMap::new();
    let mut blocked_examples: Vec<(String, String, i64)> = Vec::new();

    for ev_any in sa_exec(
        py,
        db,
        "SELECT ts, type, subject, device_id, duration_sec FROM events \
         WHERE child_id = :cid AND ts > :cutoff AND ts >= :fs AND ts <= :ts \
           AND type IN ('app_stop', 'domain_query', 'blocked_app', 'blocked_domain') \
         ORDER BY ts, device_id, subject, duration_sec DESC",
        &evp,
    )?
    .try_iter()?
    {
        let ev = ev_any?;
        let ts: i64 = ev.get_item(0)?.extract()?;
        let etype: String = ev.get_item(1)?.extract()?;
        let subj: String = ev.get_item(2)?.extract()?;
        let (ey, em, ed, _, _, _, _) = local_parts_for_ts(py, ts, &tz)?;
        let e_days = days_from_civil(ey, em, ed);
        if etype == "app_stop" {
            let did: String = ev.get_item(3)?.extract()?;
            let dur: i64 = ev.get_item(4)?.extract()?;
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

    let ap = PyDict::new(py);
    ap.set_item("cid", &cid)?;
    ap.set_item("day", &today_iso)?;
    let mut phs = Vec::with_capacity(fetch_pools.len());
    for (i, pl) in fetch_pools.iter().enumerate() {
        let k = format!("p{i}");
        ap.set_item(&k, pl)?;
        phs.push(format!(":{k}"));
    }
    let mut accounts: HashMap<String, (i64, i64, i64)> = HashMap::new();
    for r in sa_exec(
        py,
        db,
        &format!(
            "SELECT pool, reward_sec, consumed_sec, reserved_sec FROM quota_accounts \
             WHERE child_id = :cid AND day = :day AND pool IN ({})",
            phs.join(",")
        ),
        &ap,
    )?
    .try_iter()?
    {
        let row = r?;
        accounts.insert(
            row.get_item(0)?.extract()?,
            (
                row.get_item(1)?.extract()?,
                row.get_item(2)?.extract()?,
                row.get_item(3)?.extract()?,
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

    let bp = PyDict::new(py);
    bp.set_item("cid", &cid)?;
    bp.set_item("s", start)?;
    bp.set_item("ts", stamp)?;
    let mut block_counts: HashMap<String, i64> = HashMap::new();
    for row_any in sa_exec(
        py,
        db,
        "SELECT type, COUNT(*) FROM events \
         WHERE child_id = :cid AND ts >= :s AND ts <= :ts AND type IN ('blocked_app', 'blocked_domain') \
         GROUP BY type",
        &bp,
    )?
    .call_method0("all")?
    .try_iter()?
    {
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
        let prp = PyDict::new(py);
        prp.set_item("cid", &cid)?;
        let pr_opt: Option<i64> = sa_scalar(
            py,
            db,
            "SELECT COUNT(*) FROM agent_child_requests WHERE child_id = :cid AND status = 'pending'",
            &prp,
        )?
        .extract()?;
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
    native_rep_live_snapshot(py, request, child_id)
}

#[pyfunction]
#[pyo3(signature = (child_id, request, week=None))]
pub fn rep_read_report(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    week: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    native_rep_read_report(py, child_id, request, week)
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

#[pyfunction]
pub fn rep_weekly_csv(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    week: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    native_rep_weekly_csv(py, child_id, request, week)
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
