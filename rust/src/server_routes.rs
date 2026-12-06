use base64::Engine;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList, PySet};
use std::collections::HashSet;

use crate::json_jcs::{canonical_vec, extract_bytes_like};
use crate::sa;
use crate::security::{ct_eq_bytes, decrypt_aead, encrypt_aead, new_uuid_v4, random_bytes, sha256_hex};
use crate::server_core::{apply_preset, current_revision, default_draft, draft_from_payload, policy_digest, policy_document, privacy_proof_hash, save_revision, signed_envelope, TransactionCtx};
use crate::server_http_auth::{
    auth_use_capability, auth_verify_login, err_missing, err_unauthorized, http_active_device,
    http_audit, http_browser, http_child_query, http_device_query, http_engine, http_now,
    http_owned_child, http_owned_device, http_page, http_peer, http_rate, http_settings,
    live_publish,
};
use crate::time_tz::{day_bounds, local_day, utc_text_from_ts};

const ACCESS_SECONDS: i64 = 900;
const REFRESH_SECONDS: i64 = 30 * 86400;
const ENROLL_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const CHILD_AUDIT_ACTIONS: &[&str] = &[
    "policy.updated",
    "policy.applied",
    "quota.pause",
    "quota.pause_cancelled",
    "quota.task_created",
    "quota.task_approved",
    "quota.task_rejected",
    "quota.offline_reserved",
    "agent.command_created",
    "agent.request_reviewed",
];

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

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("Invalid hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("Invalid hex digit")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("Invalid hex digit")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// devices.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn dev_serialize_device(py: Python<'_>, device: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("id", device.getattr("id")?)?;
    d.set_item("child_id", device.getattr("child_id")?)?;
    d.set_item("status", device.getattr("status")?)?;
    let enrolled_ts: i64 = device.getattr("enrolled_at")?.extract()?;
    d.set_item("enrolled_at", utc_text_from_ts(enrolled_ts))?;
    let last_seen_any = device.getattr("last_seen")?;
    if last_seen_any.is_none() {
        d.set_item("last_seen", py.None())?;
    } else {
        let ls: i64 = last_seen_any.extract()?;
        d.set_item("last_seen", utc_text_from_ts(ls))?;
    }
    d.set_item("current_policy_version", device.getattr("current_policy_version")?)?;
    Ok(d.unbind())
}

#[pyfunction]
#[pyo3(signature = (db, device, timestamp, *, family=None))]
pub fn dev_issue_tokens(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
    timestamp: i64,
    family: Option<&str>,
) -> PyResult<Py<PyDict>> {
    let access = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(32)?);
    let refresh = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(32)?);
    let tok_family = match family {
        Some(f) if !f.is_empty() => f.to_string(),
        _ => new_uuid_v4()?,
    };
    let did: String = device.getattr("id")?.extract()?;
    let cred_cls = py.import("server.app.models")?.getattr("DeviceCredential")?;
    let kw = PyDict::new(py);
    kw.set_item("id", new_uuid_v4()?)?;
    kw.set_item("device_id", &did)?;
    kw.set_item("access_hash", sha256_hex(access.as_bytes()))?;
    kw.set_item("refresh_hash", sha256_hex(refresh.as_bytes()))?;
    kw.set_item("access_expires", timestamp + ACCESS_SECONDS)?;
    kw.set_item("refresh_expires", timestamp + REFRESH_SECONDS)?;
    kw.set_item("token_family", tok_family)?;
    db.call_method1("add", (cred_cls.call((), Some(&kw))?,))?;

    let out = PyDict::new(py);
    out.set_item("device_id", did)?;
    out.set_item("token_type", "Bearer")?;
    out.set_item("access_token", access)?;
    out.set_item("refresh_token", refresh)?;
    out.set_item("access_expires_at", utc_text_from_ts(timestamp + ACCESS_SECONDS))?;
    out.set_item("refresh_expires_at", utc_text_from_ts(timestamp + REFRESH_SECONDS))?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn dev_create_policy_key(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
    timestamp: Option<i64>,
) -> PyResult<(Py<PyAny>, Py<pyo3::types::PyBytes>)> {
    let key_id = new_uuid_v4()?;
    let raw = random_bytes(32)?;
    let did: String = device.getattr("id")?.extract()?;
    let mkey = extract_bytes_like(&http_settings(request)?.bind(py).getattr("master_key")?)?;
    let aad = format!("policy/{did}/{key_id}");
    let enc = encrypt_aead(py, &mkey, aad.as_bytes(), &raw)?;
    let dpk_cls = py.import("server.app.models")?.getattr("DevicePolicyKey")?;
    let kw = PyDict::new(py);
    kw.set_item("device_id", &did)?;
    kw.set_item("key_id", &key_id)?;
    kw.set_item("activate_at", timestamp)?;
    kw.set_item("encrypted_hmac_key", pyo3::types::PyBytes::new(py, &enc))?;
    let record = dpk_cls.call((), Some(&kw))?;
    db.call_method1("add", (&record,))?;
    Ok((record.unbind(), pyo3::types::PyBytes::new(py, &raw).unbind()))
}

#[pyfunction]
pub fn dev_key_bytes<'py>(
    py: Python<'py>,
    request: &Bound<'py, PyAny>,
    record: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
    let mkey = extract_bytes_like(&http_settings(request)?.bind(py).getattr("master_key")?)?;
    let did: String = record.getattr("device_id")?.extract()?;
    let kid: String = record.getattr("key_id")?.extract()?;
    let enc = extract_bytes_like(&record.getattr("encrypted_hmac_key")?)?;
    let aad = format!("policy/{did}/{kid}");
    let plain = decrypt_aead(py, &mkey, aad.as_bytes(), &enc)?;
    Ok(pyo3::types::PyBytes::new(py, &plain))
}

#[pyfunction]
pub fn dev_current_key(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
    timestamp: i64,
) -> PyResult<Py<PyAny>> {
    let dpk_cls = py.import("server.app.models")?.getattr("DevicePolicyKey")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let did = device.getattr("id")?;
    let stmt = select_fn.call1((&dpk_cls,))?.call_method1(
        "where",
        (
            sa::eq(&dpk_cls.getattr("device_id")?, did)?,
            sa::le(&dpk_cls.getattr("activate_at")?, timestamp)?,
            dpk_cls.getattr("retire_at")?.call_method1("is_", (py.None(),))?,
        ),
    )?;
    Ok(db.call_method1("scalar", (stmt,))?.unbind())
}

#[pyfunction]
#[pyo3(signature = (request, child_id=None, cursor=None, limit=50))]
pub fn dev_list_devices(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    child_id: Option<&Bound<'_, PyAny>>,
    cursor: Option<&Bound<'_, PyAny>>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let dev_cls = py.import("server.app.models")?.getattr("Device")?;
    let dev_mod = py.import("server.app.devices")?;
    let serializer = dev_mod.getattr("serialize_device")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;

    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let actor = actor_obj.bind(py);
        let mut query = http_device_query(py, actor)?;
        if let Some(cid) = child_id {
            if !cid.is_none() {
                let child_obj = http_owned_child(py, &db, actor, cid)?;
                let q_bound = query.bind(py).call_method1(
                    "where",
                    (sa::eq(&dev_cls.getattr("child_id")?, child_obj.bind(py).getattr("id")?)?,),
                )?;
                query = q_bound.unbind();
            }
        }
        let cursor_str = match cursor {
            Some(c) if !c.is_none() => c.str()?.extract::<String>()?.into_pyobject(py)?.into_any().unbind(),
            _ => py.None(),
        };
        http_page(
            py,
            &db,
            query.bind(py),
            &dev_cls.getattr("id")?,
            cursor_str.bind(py),
            limit,
            &serializer,
            false,
        )
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn dev_get_device(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let dev_obj = http_owned_device(py, &db, actor_obj.bind(py), device_id)?;
        dev_serialize_device(py, dev_obj.bind(py))
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
#[pyo3(signature = (db, request, actor_id, device, timestamp, *, action="device.revoked"))]
pub fn dev_revoke_device(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    actor_id: &Bound<'_, PyAny>,
    device: &Bound<'_, PyAny>,
    timestamp: i64,
    action: &str,
) -> PyResult<()> {
    let previous: String = device.getattr("status")?.extract()?;
    let did: String = device.getattr("id")?.extract()?;
    let cid = device.getattr("child_id")?;
    if previous != "revoked" {
        device.setattr("status", "revoked")?;
        let ep: i64 = device.getattr("credential_epoch")?.extract()?;
        device.setattr("credential_epoch", ep + 1)?;
        let update_fn = py.import("sqlalchemy")?.getattr("update")?;
        let models = py.import("server.app.models")?;
        let dc_cls = models.getattr("DeviceCredential")?;
        let dpk_cls = models.getattr("DevicePolicyKey")?;
        let ob_cls = models.getattr("Outbox")?;

        let ukw = PyDict::new(py);
        ukw.set_item("revoked_at", timestamp)?;
        let q1 = update_fn
            .call1((&dc_cls,))?
            .call_method1(
                "where",
                (
                    sa::eq(&dc_cls.getattr("device_id")?, &did)?,
                    dc_cls.getattr("revoked_at")?.call_method1("is_", (py.None(),))?,
                ),
            )?
            .call_method("values", (), Some(&ukw))?;
        db.call_method1("execute", (q1,))?;

        let ukw2 = PyDict::new(py);
        ukw2.set_item("retire_at", timestamp)?;
        let ret_cond = sa::or_(
            &dpk_cls.getattr("retire_at")?.call_method1("is_", (py.None(),))?,
            sa::gt(&dpk_cls.getattr("retire_at")?, timestamp)?,
        )?;
        let q2 = update_fn
            .call1((&dpk_cls,))?
            .call_method1("where", (sa::eq(&dpk_cls.getattr("device_id")?, &did)?, ret_cond))?
            .call_method("values", (), Some(&ukw2))?;
        db.call_method1("execute", (q2,))?;

        let ob_kw = PyDict::new(py);
        ob_kw.set_item("id", new_uuid_v4()?)?;
        ob_kw.set_item("topic", "device.revoked")?;
        ob_kw.set_item("target", &did)?;
        ob_kw.set_item("payload", PyDict::new(py))?;
        ob_kw.set_item("created_at", timestamp)?;
        db.call_method1("add", (ob_cls.call((), Some(&ob_kw))?,))?;
    }
    let old_d = PyDict::new(py);
    old_d.set_item("status", &previous)?;
    let new_d = PyDict::new(py);
    new_d.set_item("status", "revoked")?;
    http_audit(
        py,
        db,
        request,
        actor_id,
        action,
        &device.getattr("id")?,
        Some(&cid),
        Some(old_d.as_any()),
        Some(new_d.as_any()),
    )?;
    Ok(())
}

#[pyfunction]
pub fn dev_revoke_route(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let raw_tok: String = body.getattr("reauth_token")?.extract()?;
    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(Option<Py<PyAny>>, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let dev_obj = http_owned_device(py, db, actor, device_id)?;
        let device = dev_obj.bind(py);
        let status: String = device.getattr("status")?.extract()?;
        if status == "revoked" {
            return Ok((None, dev_serialize_device(py, device)?));
        }
        let timestamp = http_now(request)?;
        auth_use_capability(py, db, actor, &raw_tok, "device-revoke", timestamp)?;
        let uid = actor.getattr("user")?.getattr("id")?;
        dev_revoke_device(py, db, request, &uid, device, timestamp, "device.revoked")?;
        let cid = device.getattr("child_id")?.unbind();
        let view = dev_serialize_device(py, device)?;
        Ok((Some(cid), view))
    })();
    let none = py.None().into_bound(py);
    let (notify_cid, result) = match res {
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
    };
    if let Some(cid) = notify_cid {
        live_publish(request, Some(cid.bind(py)))?;
    }
    Ok(result)
}

#[pyfunction]
pub fn dev_authorize_local_removal(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    user: &Bound<'_, PyAny>,
    proof: &str,
    stamp: i64,
) -> PyResult<Py<PyAny>> {
    let role: String = user.getattr("role")?.extract()?;
    if role != "parent" {
        return Ok(py.None());
    }
    let raw_proof = hex_decode(proof).map_err(PyValueError::new_err)?;
    let fp_hash = sha256_hex(&raw_proof);
    let models = py.import("server.app.models")?;
    let dev_cls = models.getattr("Device")?;
    let child_cls = models.getattr("Child")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let uid = user.getattr("id")?;

    let stmt = select_fn
        .call1((&dev_cls,))?
        .call_method1(
            "join",
            (
                &child_cls,
                sa::eq(&child_cls.getattr("id")?, dev_cls.getattr("child_id")?)?,
            ),
        )?
        .call_method1(
            "where",
            (
                sa::eq(&dev_cls.getattr("installation_fingerprint_hash")?, fp_hash)?,
                sa::eq(&child_cls.getattr("parent_id")?, &uid)?,
                sa::eq(&child_cls.getattr("lifecycle")?, "active")?,
            ),
        )?;
    let device = db.call_method1("scalar", (stmt,))?;
    if !device.is_none() {
        dev_revoke_device(
            py,
            db,
            request,
            &uid,
            &device,
            stamp,
            "device.uninstall_authorized",
        )?;
        let out = PyDict::new(py);
        out.set_item("authorized", true)?;
        return Ok(out.into_any().unbind());
    }
    Ok(py.None())
}

#[pyfunction]
pub fn dev_authorize_uninstall(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let hdrs = request.getattr("headers")?;
    if hdrs.contains("origin")? || hdrs.contains("cookie")? {
        return Err(err_unauthorized(py));
    }
    let proof: String = body.getattr("installation_proof")?.extract()?;
    auth_verify_login(py, body, request, None, Some(proof.as_str()))
}

#[pyfunction]
pub fn dev_enroll_create(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let enroll_cls = py.import("server.app.models")?.getattr("Enrollment")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let consent_ver: String = body.getattr("consent_version")?.extract()?;
    let body_cid = body.getattr("child_id")?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, db, actor, &body_cid)?;
        let child = child_obj.bind(py);
        let timestamp = http_now(request)?;
        let mkey = http_settings(request)?.bind(py).getattr("master_key")?;

        let (code, lookup) = loop {
            let bytes = random_bytes(8)?;
            let mut candidate = String::with_capacity(8);
            for b in bytes {
                candidate.push(ENROLL_ALPHABET[(b & 31) as usize] as char);
            }
            let lk = crate::security::keyed_hash(&mkey, "enrollment", &candidate)?;
            let stmt = select_fn
                .call1((enroll_cls.getattr("id")?,))?
                .call_method1("where", (sa::eq(&enroll_cls.getattr("code_hash")?, &lk)?,))?;
            if db.call_method1("scalar", (stmt,))?.is_none() {
                break (candidate, lk);
            }
        };

        let eid = new_uuid_v4()?;
        let uid = actor.getattr("user")?.getattr("id")?;
        let cid = child.getattr("id")?;
        let kw = PyDict::new(py);
        kw.set_item("id", &eid)?;
        kw.set_item("code_hash", &lookup)?;
        kw.set_item("parent_id", &uid)?;
        kw.set_item("child_id", &cid)?;
        kw.set_item("consent_version", &consent_ver)?;
        kw.set_item("consent_at", timestamp)?;
        kw.set_item("expires_at", timestamp + 600)?;
        let enrollment = enroll_cls.call((), Some(&kw))?;
        db.call_method1("add", (&enrollment,))?;

        let audit_new = PyDict::new(py);
        audit_new.set_item("consent_version", &consent_ver)?;
        http_audit(
            py,
            db,
            request,
            &uid,
            "enrollment.created",
            &eid.into_pyobject(py)?.as_any(),
            Some(&cid),
            None,
            Some(audit_new.as_any()),
        )?;
        let out = PyDict::new(py);
        out.set_item("code", code)?;
        out.set_item("expires_at", utc_text_from_ts(timestamp + 600))?;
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
pub fn dev_enroll_complete(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ip = http_peer(request)?;
    http_rate(py, request, "enrollment-ip", &ip, 15, 60)?;
    let code: String = body.getattr("code")?.extract()?;
    let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
    let lookup = crate::security::keyed_hash(&mkey, "enrollment", &code)?;
    let timestamp = http_now(request)?;

    let dev_proof: String = body.getattr("device_proof")?.extract()?;
    let inst_hash: String = body.getattr("installation_id_hash")?.extract()?;
    let valid_proof = match hex_decode(&dev_proof) {
        Ok(b) => ct_eq_bytes(sha256_hex(&b).as_bytes(), inst_hash.as_bytes()),
        Err(_) => false,
    };

    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let models = py.import("server.app.models")?;
    let enroll_cls = models.getattr("Enrollment")?;
    let child_cls = models.getattr("Child")?;
    let dev_cls = models.getattr("Device")?;
    let dt_cls = py.import("server.app.privacy_models")?.getattr("DeletionTarget")?;
    let eng = http_engine(request)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let run = (|| -> PyResult<(Option<String>, Option<Py<PyDict>>)> {
        let db = db_obj.bind(py);
        let join_cond = sa::and_(
            &sa::eq(&enroll_cls.getattr("child_id")?, child_cls.getattr("id")?)?,
            sa::eq(&enroll_cls.getattr("parent_id")?, child_cls.getattr("parent_id")?)?,
        )?;
        let stmt = select_fn
            .call1((&enroll_cls,))?
            .call_method1("join", (&child_cls, join_cond))?
            .call_method1(
                "where",
                (
                    sa::eq(&enroll_cls.getattr("code_hash")?, &lookup)?,
                    enroll_cls.getattr("used_at")?.call_method1("is_", (py.None(),))?,
                    sa::gt(&enroll_cls.getattr("expires_at")?, timestamp)?,
                    sa::lt(&enroll_cls.getattr("attempts")?, 5i64)?,
                    sa::eq(&child_cls.getattr("lifecycle")?, "active")?,
                ),
            )?;
        let record = db.call_method1("scalar", (stmt,))?;
        if !record.is_none() {
            let att: i64 = record.getattr("attempts")?.extract()?;
            record.setattr("attempts", att + 1)?;
            let ex_stmt = select_fn.call1((dev_cls.getattr("id")?,))?.call_method1(
                "where",
                (sa::eq(&dev_cls.getattr("installation_fingerprint_hash")?, &inst_hash)?,),
            )?;
            let inst_exists = !db.call_method1("scalar", (ex_stmt,))?.is_none();
            let del_proof = privacy_proof_hash(py, &mkey, &inst_hash)?;
            let deleted_inst = !db.call_method1("get", (&dt_cls, del_proof))?.is_none();

            if valid_proof && !inst_exists && !deleted_inst {
                let cid: String = record.getattr("child_id")?.extract()?;
                let did = new_uuid_v4()?;
                let d_kw = PyDict::new(py);
                d_kw.set_item("id", &did)?;
                d_kw.set_item("child_id", &cid)?;
                d_kw.set_item("enrolled_at", timestamp)?;
                d_kw.set_item("installation_fingerprint_hash", &inst_hash)?;
                let device = dev_cls.call((), Some(&d_kw))?;
                db.call_method1("add", (&device,))?;
                db.call_method0("flush")?;
                record.setattr("device_id", &did)?;
                record.setattr("used_at", timestamp)?;
                let (key_obj, raw_obj) = dev_create_policy_key(py, db, request, &device, Some(timestamp))?;

                let an = PyDict::new(py);
                an.set_item("enrollment_id", record.getattr("id")?)?;
                an.set_item("consent_version", record.getattr("consent_version")?)?;
                http_audit(
                    py,
                    db,
                    request,
                    &record.getattr("parent_id")?,
                    "device.enrolled",
                    &did.clone().into_pyobject(py)?.as_any(),
                    Some(&cid.clone().into_pyobject(py)?.as_any()),
                    None,
                    Some(an.as_any()),
                )?;

                let out = dev_issue_tokens(py, db, &device, timestamp, None)?;
                let out_d = out.bind(py);
                out_d.set_item("child_id", &cid)?;
                out_d.set_item("credential_epoch", device.getattr("credential_epoch")?)?;
                let pk = PyDict::new(py);
                pk.set_item("key_id", key_obj.bind(py).getattr("key_id")?)?;
                pk.set_item("key", crate::security::encode(raw_obj.bind(py).as_any())?)?;
                out_d.set_item("policy_key", pk)?;
                return Ok((Some(cid), Some(out)));
            }
        }
        Ok((None, None))
    })();
    let none = py.None().into_bound(py);
    let (enrolled_cid, res_opt) = match run {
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
    };
    if let Some(res) = res_opt {
        if let Some(cid) = enrolled_cid {
            live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
        }
        return Ok(res);
    }
    Err(api_error(
        py,
        400,
        "invalid_enrollment",
        "Mã ghép đôi hoặc chứng minh cài đặt không hợp lệ.",
    ))
}

#[pyfunction]
pub fn dev_refresh(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let ip = http_peer(request)?;
    http_rate(py, request, "refresh-ip", &ip, 60, 60)?;
    let timestamp = http_now(request)?;
    let rtok: String = body.getattr("refresh_token")?.extract()?;
    let rhash = sha256_hex(rtok.as_bytes());
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let update_fn = sa_mod.getattr("update")?;
    let models = py.import("server.app.models")?;
    let dc_cls = models.getattr("DeviceCredential")?;
    let dev_cls = models.getattr("Device")?;
    let child_cls = models.getattr("Child")?;
    let eng = http_engine(request)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Option<Py<PyDict>>> {
        let db = db_obj.bind(py);
        let stmt = select_fn
            .call1((&dc_cls, &dev_cls))?
            .call_method1(
                "join",
                (
                    &dev_cls,
                    sa::eq(&dev_cls.getattr("id")?, dc_cls.getattr("device_id")?)?,
                ),
            )?
            .call_method1(
                "join",
                (
                    &child_cls,
                    sa::eq(&child_cls.getattr("id")?, dev_cls.getattr("child_id")?)?,
                ),
            )?
            .call_method1(
                "where",
                (
                    sa::eq(&dc_cls.getattr("refresh_hash")?, &rhash)?,
                    sa::eq(&dev_cls.getattr("status")?, "active")?,
                    sa::eq(&child_cls.getattr("lifecycle")?, "active")?,
                    sa::gt(&dc_cls.getattr("refresh_expires")?, timestamp)?,
                    dc_cls.getattr("revoked_at")?.call_method1("is_", (py.None(),))?,
                ),
            )?;
        let row = db.call_method1("execute", (stmt,))?.call_method0("one_or_none")?;
        if !row.is_none() {
            let cred = row.get_item(0)?;
            let device = row.get_item(1)?;
            if cred.getattr("rotated_at")?.is_none() {
                cred.setattr("rotated_at", timestamp)?;
                let fam: String = cred.getattr("token_family")?.extract()?;
                let tokens = dev_issue_tokens(py, db, &device, timestamp, Some(&fam))?;
                return Ok(Some(tokens));
            }
            let did = device.getattr("id")?;
            let fam = cred.getattr("token_family")?;
            let ukw = PyDict::new(py);
            ukw.set_item("revoked_at", timestamp)?;
            let upd = update_fn
                .call1((&dc_cls,))?
                .call_method1(
                    "where",
                    (
                        sa::eq(&dc_cls.getattr("device_id")?, &did)?,
                        sa::eq(&dc_cls.getattr("token_family")?, fam)?,
                        dc_cls.getattr("revoked_at")?.call_method1("is_", (py.None(),))?,
                    ),
                )?
                .call_method("values", (), Some(&ukw))?;
            db.call_method1("execute", (upd,))?;
            http_audit(
                py,
                db,
                request,
                &did,
                "device.refresh_replay",
                &did,
                Some(&device.getattr("child_id")?),
                None,
                None,
            )?;
        }
        Ok(None)
    })();
    let none = py.None().into_bound(py);
    let out = match res {
        Ok(opt) => {
            tx.__exit__(py, &none, &none, &none)?;
            opt
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    out.ok_or_else(|| err_unauthorized(py))
}

#[pyfunction]
pub fn dev_prepare_key(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let dpk_cls = py.import("server.app.models")?.getattr("DevicePolicyKey")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let did_str = device_id.str()?.extract::<String>()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_id: String = device.getattr("id")?.extract()?;
        if dev_id != did_str {
            return Err(err_missing(py));
        }
        let stmt = select_fn.call1((&dpk_cls,))?.call_method1(
            "where",
            (
                sa::eq(&dpk_cls.getattr("device_id")?, &dev_id)?,
                dpk_cls.getattr("activate_at")?.call_method1("is_", (py.None(),))?,
                dpk_cls.getattr("retire_at")?.call_method1("is_", (py.None(),))?,
            ),
        )?;
        let pending = db.call_method1("scalar", (stmt,))?;
        if !pending.is_none() {
            let raw_b = dev_key_bytes(py, request, &pending)?;
            let out = PyDict::new(py);
            out.set_item("key_id", pending.getattr("key_id")?)?;
            out.set_item("key", crate::security::encode(raw_b.as_any())?)?;
            return Ok(out.unbind());
        }
        let (record, raw_obj) = dev_create_policy_key(py, db, request, &device, None)?;
        http_audit(
            py,
            db,
            request,
            &device.getattr("id")?,
            "device.policy_key_prepared",
            &device.getattr("id")?,
            Some(&device.getattr("child_id")?),
            None,
            None,
        )?;
        let out = PyDict::new(py);
        out.set_item("key_id", record.bind(py).getattr("key_id")?)?;
        out.set_item("key", crate::security::encode(raw_obj.bind(py).as_any())?)?;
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
pub fn dev_activate_key(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    key_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let eng = http_engine(request)?;
    let dpk_cls = py.import("server.app.models")?.getattr("DevicePolicyKey")?;
    let did_str = device_id.str()?.extract::<String>()?;
    let kid_str = key_id.str()?.extract::<String>()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_id: String = device.getattr("id")?.extract()?;
        if dev_id != did_str {
            return Err(err_missing(py));
        }
        let pending = db.call_method1("get", (&dpk_cls, (dev_id.as_str(), kid_str.as_str())))?;
        if pending.is_none() || !pending.getattr("retire_at")?.is_none() {
            return Err(err_missing(py));
        }
        if !pending.getattr("activate_at")?.is_none() {
            return Ok(());
        }
        let timestamp = http_now(request)?;
        let prev_obj = dev_current_key(py, db, &device, timestamp)?;
        prev_obj.bind(py).setattr("retire_at", timestamp + 259200)?;
        db.call_method0("flush")?;
        pending.setattr("activate_at", timestamp)?;
        http_audit(
            py,
            db,
            request,
            &device.getattr("id")?,
            "device.policy_key_activated",
            &device.getattr("id")?,
            Some(&device.getattr("child_id")?),
            None,
            None,
        )?;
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

// ---------------------------------------------------------------------------
// resources.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn res_serialize_child(py: Python<'_>, child: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("id", child.getattr("id")?)?;
    d.set_item("nickname", child.getattr("nickname")?)?;
    d.set_item("age_band", child.getattr("age_band")?)?;
    d.set_item("timezone", child.getattr("timezone")?)?;
    d.set_item("lifecycle", child.getattr("lifecycle")?)?;
    Ok(d.unbind())
}

#[pyfunction]
pub fn res_receipt(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    actor: &Bound<'_, PyAny>,
    resource: &str,
    key: Option<&str>,
    body: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let Some(k) = key else {
        return Ok(py.None());
    };
    if k.is_empty() || k.len() > 128 || !k.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(api_error(
            py,
            400,
            "idempotency_key",
            "Idempotency-Key không hợp lệ.",
        ));
    }
    let mkey = http_settings(request)?.bind(py).getattr("master_key")?;
    let uid: String = actor.getattr("user")?.getattr("id")?.extract()?;
    let method: String = request.getattr("method")?.extract()?;
    let raw_scope = format!("{uid}:{method}:{resource}:{k}");
    let scope = crate::security::keyed_hash(&mkey, "idempotency", &raw_scope)?;
    let timestamp = http_now(request)?;

    let delete_fn = py.import("sqlalchemy")?.getattr("delete")?;
    let rec_cls = py.import("server.app.models")?.getattr("Receipt")?;
    db.call_method1(
        "execute",
        (delete_fn
            .call1((&rec_cls,))?
            .call_method1("where", (sa::le(&rec_cls.getattr("expires_at")?, timestamp)?,))?,),
    )?;
    let existing = db.call_method1("get", (&rec_cls, &scope))?;
    let request_hash = policy_digest(body)?;
    if !existing.is_none() {
        let ex_hash: String = existing.getattr("request_hash")?.extract()?;
        if ex_hash != request_hash {
            return Err(api_error(
                py,
                409,
                "idempotency_conflict",
                "Khóa lặp yêu cầu đã gắn với nội dung khác.",
            ));
        }
        return Ok(existing.unbind());
    }
    let kw = PyDict::new(py);
    kw.set_item("scope", scope)?;
    kw.set_item("request_hash", request_hash)?;
    kw.set_item("expires_at", timestamp + 86400)?;
    Ok(rec_cls.call((), Some(&kw))?.unbind())
}

#[pyfunction]
pub fn res_save_receipt(
    db: &Bound<'_, PyAny>,
    record: &Bound<'_, PyAny>,
    reference: &Bound<'_, PyAny>,
) -> PyResult<()> {
    if !record.is_none() {
        record.setattr("result_ref", reference)?;
        db.call_method1("add", (record,))?;
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (request, cursor=None, limit=50))]
pub fn res_children(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    cursor: Option<&Bound<'_, PyAny>>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let child_cls = py.import("server.app.models")?.getattr("Child")?;
    let serializer = py.import("server.app.resources")?.getattr("serialize_child")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let query = http_child_query(py, actor_obj.bind(py))?;
        let cursor_str = match cursor {
            Some(c) if !c.is_none() => c.str()?.extract::<String>()?.into_pyobject(py)?.into_any().unbind(),
            _ => py.None(),
        };
        http_page(
            py,
            &db,
            query.bind(py),
            &child_cls.getattr("id")?,
            cursor_str.bind(py),
            limit,
            &serializer,
            false,
        )
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
#[pyo3(signature = (body, request, idempotency_key=None))]
pub fn res_create_child(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    idempotency_key: Option<&str>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let models = py.import("server.app.models")?;
    let child_cls = models.getattr("Child")?;
    let pol_mod = py.import("server.app.policy")?;
    let schemas_mod = py.import("server.app.schemas")?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);

        let dk = PyDict::new(py);
        dk.set_item("mode", "json")?;
        dk.set_item("exclude_none", true)?;
        let dumped = body.call_method("model_dump", (), Some(&dk))?;
        let replay_obj = res_receipt(py, db, request, actor, "children", idempotency_key, &dumped)?;
        let replay = replay_obj.bind(py);
        if !replay.is_none() {
            let rr = replay.getattr("result_ref")?;
            if !rr.is_none() && rr.is_truthy()? {
                let existing = http_owned_child(py, db, actor, &rr)?;
                return res_serialize_child(py, existing.bind(py));
            }
        }

        let ex_kw = PyDict::new(py);
        ex_kw.set_item("exclude", PySet::new(py, ["preset"])?)?;
        let child_fields = body.call_method("model_dump", (), Some(&ex_kw))?;
        let cid = new_uuid_v4()?;
        let uid = actor.getattr("user")?.getattr("id")?;
        let c_kw = child_fields.cast::<PyDict>()?.copy()?;
        c_kw.set_item("id", &cid)?;
        c_kw.set_item("parent_id", &uid)?;
        let child = child_cls.call((), Some(&c_kw))?;
        db.call_method1("add", (&child,))?;
        db.call_method0("flush")?;

        let mut draft = default_draft(
            py,
            &schemas_mod.getattr("PolicyDraft")?,
            &schemas_mod.getattr("Quota")?,
            &schemas_mod.getattr("SlotMatrix")?,
            &child,
        )?;
        let preset_any = body.getattr("preset")?;
        if !preset_any.is_none() {
            let preset: String = preset_any.extract()?;
            let dumped_draft = draft.bind(py).call_method0("model_dump")?;
            draft = apply_preset(
                py,
                &schemas_mod.getattr("PolicyDraft")?,
                dumped_draft.cast::<PyDict>()?,
                &preset,
            )?;
        }
        let stamp = http_now(request)?;
        let uid_str: String = uid.extract()?;
        save_revision(
            py,
            db,
            &pol_mod.getattr("Policy")?,
            &pol_mod.getattr("PolicyVersion")?,
            &models.getattr("Outbox")?,
            &child,
            draft.bind(py),
            &uid_str,
            stamp.into_pyobject(py)?.as_any(),
            None,
        )?;
        let public = res_serialize_child(py, &child)?;
        let cid_obj = child.getattr("id")?;
        http_audit(
            py,
            db,
            request,
            &uid,
            "child.created",
            &cid_obj,
            Some(&cid_obj),
            None,
            Some(public.bind(py).as_any()),
        )?;
        res_save_receipt(db, replay, &cid_obj)?;
        Ok(public)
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
pub fn res_get_child(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let child_obj = http_owned_child(py, &db, actor_obj.bind(py), child_id)?;
        res_serialize_child(py, child_obj.bind(py))
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn res_edit_child(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, db, actor, child_id)?;
        let child = child_obj.bind(py);
        let old = res_serialize_child(py, child)?;
        let dk = PyDict::new(py);
        dk.set_item("exclude_unset", true)?;
        let patches = body.call_method("model_dump", (), Some(&dk))?;
        for (k, v) in patches.cast::<PyDict>()?.iter() {
            let ks: String = k.extract()?;
            child.setattr(ks.as_str(), v)?;
        }
        let current = res_serialize_child(py, child)?;
        if !old.bind(py).eq(current.bind(py))? {
            let uid = actor.getattr("user")?.getattr("id")?;
            let cid = child.getattr("id")?;
            http_audit(
                py,
                db,
                request,
                &uid,
                "child.updated",
                &cid,
                Some(&cid),
                Some(old.bind(py).as_any()),
                Some(current.bind(py).as_any()),
            )?;
        }
        Ok(current)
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
pub fn res_summarize(py: Python<'_>, revision: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("policy_id", revision.getattr("id")?)?;
    d.set_item("version", revision.getattr("version")?)?;
    d.set_item("digest", revision.getattr("digest")?)?;
    let ca: i64 = revision.getattr("created_at")?.extract()?;
    let ea: i64 = revision.getattr("effective_at")?.extract()?;
    d.set_item("created_at", utc_text_from_ts(ca))?;
    d.set_item("effective_at", utc_text_from_ts(ea))?;
    Ok(d.unbind())
}

#[pyfunction]
pub fn res_filter_audit(py: Python<'_>, payload: &Bound<'_, PyDict>) -> PyResult<Py<PyDict>> {
    const FIELDS: &[&str] = &[
        "quota",
        "schedule",
        "timezone",
        "warnings",
        "group_budgets",
        "application_rules",
        "domain_rules",
        "safesearch",
        "f2",
        "default_unknown_domain_action",
        "permanent_exceptions",
        "access",
    ];
    let out = PyDict::new(py);
    for f in FIELDS {
        if let Some(v) = payload.get_item(f)? {
            out.set_item(f, v)?;
        }
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn res_tag(revision: &Bound<'_, PyAny>) -> PyResult<String> {
    let v: i64 = revision.getattr("version")?.extract()?;
    Ok(format!("\"{v}\""))
}

#[pyfunction]
#[pyo3(signature = (child_id, request, response, version=None))]
pub fn res_read_policy(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
    version: Option<i64>,
) -> PyResult<Py<PyAny>> {
    let auth_hdr = request.getattr("headers")?.call_method1("get", ("authorization",))?;
    let eng = http_engine(request)?;
    let resp_cls = py.import("fastapi")?.getattr("Response")?;
    let pol_mod = py.import("server.app.policy")?;
    let pol_cls = pol_mod.getattr("Policy")?;
    let pv_cls = pol_mod.getattr("PolicyVersion")?;
    let cid_str = child_id.str()?.extract::<String>()?;

    if auth_hdr.is_truthy()? {
        if version.is_some() {
            return Err(api_error(
                py,
                400,
                "current_policy_only",
                "Thiết bị chỉ được tải phiên bản hiện hành.",
            ));
        }
        let mut tx = TransactionCtx::new(eng);
        let db_obj = tx.__enter__(py)?;
        let res = (|| -> PyResult<Py<PyAny>> {
            let db = db_obj.bind(py);
            let pair = http_active_device(py, db, request)?;
            let device = pair.bind(py).get_item(0)?;
            let dev_cid: String = device.getattr("child_id")?.extract()?;
            if dev_cid != cid_str {
                return Err(err_missing(py));
            }
            let timestamp = http_now(request)?;
            let rev_obj = current_revision(py, db, &pol_cls, &pv_cls, &dev_cid)?;
            let revision = rev_obj.bind(py);
            let key_obj = dev_current_key(py, db, &device, timestamp)?;
            let key = key_obj.bind(py);
            if key.is_none() || revision.is_none() {
                return Err(err_missing(py));
            }
            device.setattr("last_seen", timestamp)?;
            let rv: i64 = revision.getattr("version")?.extract()?;
            let ep: i64 = device.getattr("credential_epoch")?.extract()?;
            let kid: String = key.getattr("key_id")?.extract()?;
            let etag = format!("\"{rv}.{ep}.{kid}\"");
            let inm: Option<String> = request
                .getattr("headers")?
                .call_method1("get", ("if-none-match",))?
                .extract()?;
            if inm.as_deref() == Some(etag.as_str()) {
                let hdrs = PyDict::new(py);
                hdrs.set_item("ETag", etag)?;
                let rkw = PyDict::new(py);
                rkw.set_item("status_code", 304i64)?;
                rkw.set_item("headers", hdrs)?;
                return Ok(resp_cls.call((), Some(&rkw))?.unbind());
            }
            response.getattr("headers")?.set_item("ETag", &etag)?;
            let kb = dev_key_bytes(py, request, key)?;
            let env = signed_envelope(py, revision, &device, &key.getattr("key_id")?, kb.as_any())?;
            Ok(env.into_any())
        })();
        let none = py.None().into_bound(py);
        return match res {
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
        };
    }

    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let res = (|| -> PyResult<Py<PyAny>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let child_obj = http_owned_child(py, &db, actor_obj.bind(py), child_id)?;
        let cid: String = child_obj.bind(py).getattr("id")?.extract()?;
        let rev_obj = match version {
            None => current_revision(py, &db, &pol_cls, &pv_cls, &cid)?,
            Some(v) => {
                let stmt = select_fn.call1((&pv_cls,))?.call_method1(
                    "where",
                    (
                        sa::eq(&pv_cls.getattr("child_id")?, &cid)?,
                        sa::eq(&pv_cls.getattr("version")?, v)?,
                    ),
                )?;
                db.call_method1("scalar", (stmt,))?.unbind()
            }
        };
        let revision = rev_obj.bind(py);
        if revision.is_none() {
            return Err(err_missing(py));
        }
        let etag = res_tag(revision)?;
        let inm: Option<String> = request
            .getattr("headers")?
            .call_method1("get", ("if-none-match",))?
            .extract()?;
        if inm.as_deref() == Some(etag.as_str()) {
            let hdrs = PyDict::new(py);
            hdrs.set_item("ETag", etag)?;
            let rkw = PyDict::new(py);
            rkw.set_item("status_code", 304i64)?;
            rkw.set_item("headers", hdrs)?;
            return Ok(resp_cls.call((), Some(&rkw))?.unbind());
        }
        response.getattr("headers")?.set_item("ETag", &etag)?;
        let out = PyDict::new(py);
        out.set_item("digest", revision.getattr("digest")?)?;
        out.set_item("payload", revision.getattr("payload")?)?;
        Ok(out.into_any().unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
#[pyo3(signature = (child_id, body, request, response, if_match=None, idempotency_key=None))]
pub fn res_replace_policy(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
    if_match: Option<&str>,
    idempotency_key: Option<&str>,
) -> PyResult<Py<PyDict>> {
    let Some(if_m) = if_match else {
        return Err(api_error(
            py,
            428,
            "version_required",
            "Cần gửi If-Match của policy hiện hành.",
        ));
    };
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let schemas_mod = py.import("server.app.schemas")?;
    let preset_cls = schemas_mod.getattr("PresetChange")?;
    let draft_cls = schemas_mod.getattr("PolicyDraft")?;
    let models = py.import("server.app.models")?;
    let pv_cls = models.getattr("PolicyVersion")?;
    let pol_cls = models.getattr("Policy")?;
    let ob_cls = models.getattr("Outbox")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(bool, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, db, actor, child_id)?;
        let child = child_obj.bind(py);
        let cid: String = child.getattr("id")?.extract()?;

        let is_preset = body.is_instance(&preset_cls)?;
        let draft_obj = if is_preset {
            let dk = PyDict::new(py);
            dk.set_item("mode", "json")?;
            body.call_method("model_dump", (), Some(&dk))?
                .cast::<PyDict>()?
                .clone()
                .unbind()
        } else {
            policy_document(py, body)?
        };
        let draft = draft_obj.bind(py);
        let rec_body = PyDict::new(py);
        rec_body.set_item("if_match", if_m)?;
        rec_body.set_item("draft", draft)?;

        let rpath = format!("policy/{cid}");
        let replay_obj = res_receipt(py, db, request, actor, &rpath, idempotency_key, rec_body.as_any())?;
        let replay = replay_obj.bind(py);
        if !replay.is_none() {
            let rr = replay.getattr("result_ref")?;
            if !rr.is_none() && rr.is_truthy()? {
                let stmt = select_fn.call1((&pv_cls,))?.call_method1(
                    "where",
                    (
                        sa::eq(&pv_cls.getattr("child_id")?, &cid)?,
                        sa::eq(&pv_cls.getattr("id")?, &rr)?,
                    ),
                )?;
                let prev_rev = db.call_method1("scalar", (stmt,))?;
                response.getattr("headers")?.set_item("ETag", res_tag(&prev_rev)?)?;
                return Ok((false, res_summarize(py, &prev_rev)?));
            }
        }

        let cur_obj = current_revision(py, db, &pol_cls, &pv_cls, &cid)?;
        let current = cur_obj.bind(py);
        if if_m != res_tag(current)? {
            return Err(api_error(
                py,
                412,
                "stale_version",
                "Phiên bản policy đã thay đổi.",
            ));
        }
        let cur_payload_any = current.getattr("payload")?;
        let cur_payload = cur_payload_any.cast::<PyDict>()?;
        let new_body_obj = if is_preset {
            let d_from_p = draft_from_payload(py, &draft_cls.getattr("model_fields")?, cur_payload)?;
            let preset_val: String = body.getattr("preset")?.extract()?;
            apply_preset(py, &draft_cls, d_from_p.bind(py), &preset_val)?
        } else {
            let fset = body.getattr("model_fields_set")?;
            if !fset.contains("access")? && cur_payload.contains("access")? {
                draft.set_item("access", cur_payload.get_item("access")?.unwrap())?;
                draft_cls.call_method1("model_validate", (draft,))?.unbind()
            } else {
                body.clone().unbind()
            }
        };
        let new_body = new_body_obj.bind(py);
        let stamp = http_now(request)?;
        let uid = actor.getattr("user")?.getattr("id")?;
        let uid_str: String = uid.extract()?;
        let rev_obj = match save_revision(
            py,
            db,
            &pol_cls,
            &pv_cls,
            &ob_cls,
            child,
            new_body,
            &uid_str,
            stamp.into_pyobject(py)?.as_any(),
            Some(current),
        ) {
            Ok(r) => r,
            Err(err) => {
                if err.is_instance_of::<PyValueError>(py) {
                    return Err(api_error(
                        py,
                        422,
                        "policy_invalid",
                        "Policy chứa quy tắc trùng hoặc giá trị không hợp lệ.",
                    ));
                }
                return Err(err);
            }
        };
        let revision = rev_obj.bind(py);
        child.setattr("timezone", new_body.getattr("timezone")?)?;

        let old_sum = res_summarize(py, current)?;
        let old_d = old_sum.bind(py);
        old_d.set_item("filters", res_filter_audit(py, cur_payload)?)?;

        let new_sum = res_summarize(py, revision)?;
        let new_d = new_sum.bind(py);
        let rev_payload_any = revision.getattr("payload")?;
        new_d.set_item(
            "filters",
            res_filter_audit(py, rev_payload_any.cast::<PyDict>()?)?,
        )?;

        let rev_id = revision.getattr("id")?;
        http_audit(
            py,
            db,
            request,
            &uid,
            "policy.updated",
            &rev_id,
            Some(&child.getattr("id")?),
            Some(old_d.as_any()),
            Some(new_d.as_any()),
        )?;
        res_save_receipt(db, replay, &rev_id)?;
        response.getattr("headers")?.set_item("ETag", res_tag(revision)?)?;
        Ok((true, res_summarize(py, revision)?))
    })();
    let none = py.None().into_bound(py);
    let (should_pub, out) = match res {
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
    if should_pub {
        live_publish(request, Some(child_id))?;
    }
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (child_id, request, cursor=None, limit=50))]
pub fn res_policy_history(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    cursor: Option<i64>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let pv_cls = py.import("server.app.models")?.getattr("PolicyVersion")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let summarize_fn = py.import("server.app.resources")?.getattr("summarize")?;

    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let child_obj = http_owned_child(py, &db, actor_obj.bind(py), child_id)?;
        let cid = child_obj.bind(py).getattr("id")?;
        let query = select_fn
            .call1((&pv_cls,))?
            .call_method1("where", (sa::eq(&pv_cls.getattr("child_id")?, cid)?,))?;
        let cur_obj = match cursor {
            Some(c) => c.into_pyobject(py)?.into_any().unbind(),
            None => py.None(),
        };
        http_page(
            py,
            &db,
            &query,
            &pv_cls.getattr("version")?,
            cur_obj.bind(py),
            limit,
            &summarize_fn,
            true,
        )
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn res_acknowledge_policy(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let eng = http_engine(request)?;
    let pv_cls = py.import("server.app.models")?.getattr("PolicyVersion")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let cid_str = child_id.str()?.extract::<String>()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<()> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_cid: String = device.getattr("child_id")?.extract()?;
        if dev_cid != cid_str {
            return Err(err_missing(py));
        }
        let body_ver: i64 = body.getattr("version")?.extract()?;
        let body_dig: String = body.getattr("digest")?.extract()?;
        let body_res: String = body.getattr("result")?.extract()?;

        let stmt = select_fn.call1((&pv_cls,))?.call_method1(
            "where",
            (
                sa::eq(&pv_cls.getattr("child_id")?, &dev_cid)?,
                sa::eq(&pv_cls.getattr("version")?, body_ver)?,
            ),
        )?;
        let revision = db.call_method1("scalar", (stmt,))?;
        if revision.is_none() || revision.getattr("digest")?.extract::<String>()? != body_dig {
            return Err(api_error(
                py,
                409,
                "policy_ack_mismatch",
                "Phiên bản hoặc digest xác nhận không khớp.",
            ));
        }
        device.setattr("last_seen", http_now(request)?)?;
        let cur_pv: i64 = device.getattr("current_policy_version")?.extract()?;
        let rev_ver: i64 = revision.getattr("version")?.extract()?;
        if body_res == "applied" && cur_pv < rev_ver {
            device.setattr("current_policy_version", rev_ver)?;
            let new_d = PyDict::new(py);
            new_d.set_item("version", rev_ver)?;
            http_audit(
                py,
                db,
                request,
                &device.getattr("id")?,
                "policy.applied",
                &revision.getattr("id")?,
                Some(&dev_cid.into_pyobject(py)?.as_any()),
                None,
                Some(new_d.as_any()),
            )?;
        }
        Ok(())
    })();
    let none = py.None().into_bound(py);
    match res {
        Ok(()) => {
            tx.__exit__(py, &none, &none, &none)?;
            live_publish(request, Some(child_id))?;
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
#[pyo3(signature = (child_id, request, cursor=None, limit=50))]
pub fn res_audit_history(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    cursor: Option<&Bound<'_, PyAny>>,
    limit: usize,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let tuple_fn = sa_mod.getattr("tuple_")?;
    let audit_cls = py.import("server.app.models")?.getattr("Audit")?;

    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, &db, actor, child_id)?;
        let cid = child_obj.bind(py).getattr("id")?;
        let s_role: String = actor.getattr("session")?.getattr("role")?.extract()?;

        let mut query = select_fn
            .call1((&audit_cls,))?
            .call_method1("where", (sa::eq(&audit_cls.getattr("child_id")?, cid)?,))?;
        if s_role == "child-view" {
            let acts = CHILD_AUDIT_ACTIONS.to_vec();
            query = query.call_method1(
                "where",
                (audit_cls.getattr("action")?.call_method1("in_", (acts,))?,),
            )?;
        }
        if let Some(cur) = cursor {
            if !cur.is_none() {
                let cur_str = cur.str()?.extract::<String>()?;
                let anchor_stmt =
                    query.call_method1("where", (sa::eq(&audit_cls.getattr("id")?, cur_str)?,))?;
                let anchor = db.call_method1("scalar", (anchor_stmt,))?;
                if anchor.is_none() {
                    return Err(err_missing(py));
                }
                let lhs = tuple_fn.call1((audit_cls.getattr("timestamp")?, audit_cls.getattr("id")?))?;
                let rhs = (anchor.getattr("timestamp")?, anchor.getattr("id")?);
                query = query.call_method1("where", (sa::lt(&lhs, rhs)?,))?;
            }
        }

        let ordered = query
            .call_method1(
                "order_by",
                (
                    audit_cls.getattr("timestamp")?.call_method0("desc")?,
                    audit_cls.getattr("id")?.call_method0("desc")?,
                ),
            )?
            .call_method1("limit", ((limit + 1) as i64,))?;
        let rows: Vec<Bound<'_, PyAny>> = db
            .call_method1("scalars", (ordered,))?
            .call_method0("all")?
            .try_iter()?
            .collect::<PyResult<_>>()?;

        let mkey = extract_bytes_like(&http_settings(request)?.bind(py).getattr("master_key")?)?;
        let items = PyList::empty(py);
        let take_n = rows.len().min(limit);
        for row in &rows[..take_n] {
            let rid: String = row.getattr("id")?.extract()?;
            let ts: i64 = row.getattr("timestamp")?.extract()?;
            let item = PyDict::new(py);
            item.set_item("id", &rid)?;
            item.set_item("actor", row.getattr("actor")?)?;
            item.set_item("action", row.getattr("action")?)?;
            item.set_item("target", row.getattr("target")?)?;
            item.set_item("timestamp", utc_text_from_ts(ts))?;
            item.set_item("old", row.getattr("old_redacted")?)?;
            item.set_item("new", row.getattr("new_redacted")?)?;
            if s_role == "parent" {
                let cipher_any = row.getattr("source_ip_cipher")?;
                if !cipher_any.is_none() && cipher_any.is_truthy()? {
                    let cipher = extract_bytes_like(&cipher_any)?;
                    let aad = format!("audit/{rid}/ip");
                    let plain = decrypt_aead(py, &mkey, aad.as_bytes(), &cipher)?;
                    let ip_str = String::from_utf8(plain)
                        .map_err(|_| PyValueError::new_err("Invalid UTF-8 IP"))?;
                    item.set_item("source_ip", ip_str)?;
                }
            }
            items.append(item)?;
        }
        let next_cursor = if rows.len() > limit {
            rows[limit - 1].getattr("id")?.unbind()
        } else {
            py.None()
        };
        let out = PyDict::new(py);
        out.set_item("items", items)?;
        out.set_item("next_cursor", next_cursor)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

// ---------------------------------------------------------------------------
// agent_control.py
// ---------------------------------------------------------------------------

fn ac_conflict(py: Python<'_>) -> PyErr {
    api_error(
        py,
        409,
        "operation_conflict",
        "Mã thao tác đã được dùng với nội dung khác.",
    )
}

#[pyfunction]
#[pyo3(signature = (request, path_device=None))]
pub fn ac_authenticate(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    path_device: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let res = (|| -> PyResult<String> {
        let pair = http_active_device(py, &db, request)?;
        let did: String = pair.bind(py).get_item(0)?.getattr("id")?.extract()?;
        if let Some(pd) = path_device {
            if !pd.is_none() && did != pd.str()?.extract::<String>()? {
                return Err(err_missing(py));
            }
        }
        Ok(did)
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn ac_command_view(py: Python<'_>, row: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let cmd_cls = py.import("agent.protocol")?.getattr("Command")?;
    let d = PyDict::new(py);
    for f in cmd_cls.getattr("model_fields")?.try_iter()? {
        let fname: String = f?.extract()?;
        d.set_item(&fname, row.getattr(fname.as_str())?)?;
    }
    Ok(d.unbind())
}

#[pyfunction]
pub fn ac_request_view(py: Python<'_>, row: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let view_cls = py.import("agent.protocol")?.getattr("ChildRequestView")?;
    let d = PyDict::new(py);
    for f in view_cls.getattr("model_fields")?.try_iter()? {
        let fname: String = f?.extract()?;
        d.set_item(&fname, row.getattr(fname.as_str())?)?;
    }
    Ok(d.unbind())
}

#[pyfunction]
pub fn ac_bonus_seconds(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    child: &Bound<'_, PyAny>,
    timestamp: i64,
) -> PyResult<i64> {
    let qmodels = py.import("server.app.quota_models")?;
    let qa_cls = qmodels.getattr("QuotaAccount")?;
    let cmd_cls = py.import("server.app.agent_models")?.getattr("AgentCommand")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;

    let tz: String = child.getattr("timezone")?.extract()?;
    let day_obj = local_day(
        py,
        timestamp.into_pyobject(py)?.as_any(),
        tz.as_str().into_pyobject(py)?.as_any(),
    )?;
    let day_bound = day_obj.bind(py);
    let (start, end) = day_bounds(py, day_bound, &tz)?;
    let day_iso: String = day_bound.call_method0("isoformat")?.extract()?;
    let cid: String = child.getattr("id")?.extract()?;

    let acc = db.call_method1("get", (&qa_cls, (cid.as_str(), day_iso.as_str(), "common")))?;
    if !acc.is_none() {
        return acc.getattr("reward_sec")?.extract::<i64>();
    }
    let stmt = select_fn
        .call1((func_mod.call_method0("count")?,))?
        .call_method1("select_from", (&cmd_cls,))?
        .call_method1(
            "where",
            (
                sa::eq(&cmd_cls.getattr("child_id")?, cid)?,
                sa::eq(&cmd_cls.getattr("kind")?, "add_15_minutes")?,
                sa::eq(&cmd_cls.getattr("status")?, "applied")?,
                sa::ge(&cmd_cls.getattr("created_at")?, start)?,
                sa::lt(&cmd_cls.getattr("created_at")?, end)?,
            ),
        )?;
    let cnt: i64 = db.call_method1("scalar", (stmt,))?.extract()?;
    Ok(900 * cnt)
}

#[pyfunction]
#[pyo3(signature = (body, request, *, heartbeat))]
pub fn ac_control(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    heartbeat: bool,
) -> PyResult<Py<PyDict>> {
    let body_did = body.getattr("device_id")?;
    let device_id = ac_authenticate(py, request, Some(&body_did))?;
    http_rate(
        py,
        request,
        if heartbeat { "heartbeat" } else { "agent-control" },
        &device_id,
        if heartbeat { 6 } else { 45 },
        60,
    )?;

    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let update_fn = sa_mod.getattr("update")?;
    let amodels = py.import("server.app.agent_models")?;
    let ap_cls = amodels.getattr("AgentPresence")?;
    let cmd_cls = amodels.getattr("AgentCommand")?;
    let models = py.import("server.app.models")?;
    let pol_cls = models.getattr("Policy")?;
    let child_cls = models.getattr("Child")?;
    let quota_mod = py.import("server.app.quota")?;
    let eng = http_engine(request)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(String, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let timestamp = http_now(request)?;
        if heartbeat {
            let mut row = db.call_method1("get", (&ap_cls, &device_id))?;
            let boot_id = body.getattr("boot_id")?.str()?.extract::<String>()?;
            if !row.is_none() {
                let r_boot: String = row.getattr("boot_id")?.extract()?;
                let r_seq: i64 = row.getattr("sequence")?.extract()?;
                let b_seq: i64 = body.getattr("sequence")?.extract()?;
                if r_boot == boot_id && b_seq <= r_seq {
                    return Err(api_error(
                        py,
                        409,
                        "stale_heartbeat",
                        "Nhịp tim đã được xử lý hoặc đến sai thứ tự.",
                    ));
                }
            } else {
                let kw = PyDict::new(py);
                kw.set_item("device_id", &device_id)?;
                row = ap_cls.call((), Some(&kw))?;
                db.call_method1("add", (&row,))?;
            }
            let same_boot = row
                .getattr("boot_id")?
                .extract::<Option<String>>()?
                .as_deref()
                == Some(boot_id.as_str());
            let prev_hb = if same_boot {
                row.getattr("last_heartbeat")?.unbind()
            } else {
                py.None()
            };
            row.setattr("previous_heartbeat", prev_hb)?;
            row.setattr("last_heartbeat", timestamp)?;
            row.setattr("boot_id", &boot_id)?;
            for f in [
                "sequence",
                "policy_version",
                "agent_state",
                "tray_present",
                "queued_events",
                "quota_used_sec",
            ] {
                row.setattr(f, body.getattr(f)?)?;
            }
            device.setattr("last_seen", timestamp)?;
        }

        let pending_list = ["pending", "delivered"];
        let ukw = PyDict::new(py);
        ukw.set_item("status", "expired")?;
        ukw.set_item("result", "expired")?;
        let upd = update_fn
            .call1((&cmd_cls,))?
            .call_method1(
                "where",
                (
                    sa::eq(&cmd_cls.getattr("device_id")?, device.getattr("id")?)?,
                    cmd_cls.getattr("status")?.call_method1("in_", (pending_list,))?,
                    sa::le(&cmd_cls.getattr("expires_at")?, timestamp)?,
                ),
            )?
            .call_method("values", (), Some(&ukw))?;
        db.call_method1("execute", (upd,))?;

        let w_stmt = select_fn
            .call1((&cmd_cls,))?
            .call_method1(
                "where",
                (
                    sa::eq(&cmd_cls.getattr("device_id")?, device.getattr("id")?)?,
                    cmd_cls.getattr("status")?.call_method1("in_", (pending_list,))?,
                ),
            )?
            .call_method1("order_by", (cmd_cls.getattr("created_at")?,))?;
        let waiting: Vec<Bound<'_, PyAny>> = db
            .call_method1("scalars", (w_stmt,))?
            .call_method0("all")?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let cmds_py = PyList::empty(py);
        for cmd in waiting {
            cmd.setattr("status", "delivered")?;
            cmds_py.append(ac_command_view(py, &cmd)?)?;
        }

        let cid_obj = device.getattr("child_id")?;
        let cid: String = cid_obj.extract()?;
        let latest_ver = db
            .call_method1("get", (&pol_cls, &cid))?
            .getattr("current_version")?;
        let child = db.call_method1("get", (&child_cls, &cid))?;
        let bonus = ac_bonus_seconds(py, db, &child, timestamp)?;
        let pause_u = quota_mod.getattr("pause_until")?.call1((db, &cid, timestamp))?;

        let out = PyDict::new(py);
        out.set_item("device_id", device.getattr("id")?)?;
        out.set_item("credential_epoch", device.getattr("credential_epoch")?)?;
        out.set_item("nonce", body.getattr("nonce")?)?;
        out.set_item("server_time", timestamp)?;
        out.set_item("latest_version", latest_ver)?;
        out.set_item("bonus_seconds_today", bonus)?;
        out.set_item("pause_until", pause_u)?;
        out.set_item("commands", cmds_py)?;
        Ok((cid, out.unbind()))
    })();
    let none = py.None().into_bound(py);
    let (cid, out) = match res {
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
    if heartbeat {
        live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    }
    Ok(out)
}

#[pyfunction]
pub fn ac_agent_status(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let ap_cls = py.import("server.app.agent_models")?.getattr("AgentPresence")?;
    let status_cls = py.import("agent.protocol")?.getattr("AgentStatus")?;
    let roles = PySet::new(py, ["parent", "child-view"])?;

    let res = (|| -> PyResult<Py<PyDict>> {
        let actor_obj = http_browser(py, &db, request, Some(&roles), false, true)?;
        let dev_obj = http_owned_device(py, &db, actor_obj.bind(py), device_id)?;
        let device = dev_obj.bind(py);
        let did = device.getattr("id")?;
        let state = db.call_method1("get", (&ap_cls, did))?;
        if state.is_none() || device.getattr("status")?.extract::<String>()? != "active" {
            return Err(err_missing(py));
        }
        let d = PyDict::new(py);
        for f in status_cls.getattr("model_fields")?.try_iter()? {
            let fname: String = f?.extract()?;
            d.set_item(&fname, state.getattr(fname.as_str())?)?;
        }
        Ok(d.unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn ac_hint(
    py: Python<'_>,
    websocket: &Bound<'_, PyAny>,
    device_id: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> {
    let eng = http_engine(websocket)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let func_mod = sa_mod.getattr("func")?;
    let models = py.import("server.app.models")?;
    let pol_cls = models.getattr("Policy")?;
    let ob_cls = models.getattr("Outbox")?;
    let did_str = device_id.str()?.extract::<String>()?;

    let res = (|| -> PyResult<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> {
        let pair = http_active_device(py, &db, websocket)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_id: String = device.getattr("id")?.extract()?;
        if dev_id != did_str {
            return Err(err_missing(py));
        }
        let version = db
            .call_method1("get", (&pol_cls, device.getattr("child_id")?))?
            .getattr("current_version")?;
        let m_stmt = select_fn
            .call1((func_mod.call_method1("max", (ob_cls.getattr("created_at")?,))?,))?
            .call_method1(
                "where",
                (
                    sa::eq(&ob_cls.getattr("target")?, &dev_id)?,
                    sa::eq(&ob_cls.getattr("topic")?, "agent.command")?,
                ),
            )?;
        let marker = db.call_method1("scalar", (m_stmt,))?;
        let c_stmt = select_fn
            .call1((func_mod.call_method0("count")?,))?
            .call_method1("select_from", (&ob_cls,))?
            .call_method1(
                "where",
                (
                    sa::eq(&ob_cls.getattr("target")?, &dev_id)?,
                    sa::eq(&ob_cls.getattr("topic")?, "agent.command")?,
                    sa::eq(&ob_cls.getattr("created_at")?, &marker)?,
                ),
            )?;
        let count = db.call_method1("scalar", (c_stmt,))?;
        Ok((version.unbind(), marker.unbind(), count.unbind()))
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn ac_issue_command(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let update_fn = sa_mod.getattr("update")?;
    let cmd_cls = py.import("server.app.agent_models")?.getattr("AgentCommand")?;
    let models = py.import("server.app.models")?;
    let dev_cls = models.getattr("Device")?;
    let ob_cls = models.getattr("Outbox")?;
    let quota_mod = py.import("server.app.quota")?;

    let op_id = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let body_did = body.getattr("device_id")?;
    let kind: String = body.getattr("kind")?.extract()?;
    let ttl: i64 = body.getattr("ttl_seconds")?.extract()?;
    let is_credit = kind == "add_15_minutes";

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(String, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let dev_obj = http_owned_device(py, db, actor, &body_did)?;
        let device = dev_obj.bind(py);
        if device.getattr("status")?.extract::<String>()? != "active" {
            return Err(err_missing(py));
        }
        let dev_id: String = device.getattr("id")?.extract()?;
        let cid: String = device.getattr("child_id")?.extract()?;
        let uid: String = actor.getattr("user")?.getattr("id")?.extract()?;

        let existing = db.call_method1("get", (&cmd_cls, &op_id))?;
        if !existing.is_none() {
            let ea: String = existing.getattr("actor")?.extract()?;
            let ed: String = existing.getattr("device_id")?.extract()?;
            let ek: String = existing.getattr("kind")?.extract()?;
            let et: i64 = existing.getattr("ttl_seconds")?.extract()?;
            if (ea, ed, ek, et) != (uid.clone(), dev_id.clone(), kind.clone(), ttl) {
                return Err(ac_conflict(py));
            }
            return Ok((cid, ac_command_view(py, &existing)?));
        }

        let timestamp = http_now(request)?;
        if !is_credit {
            let ukw = PyDict::new(py);
            ukw.set_item("status", "expired")?;
            ukw.set_item("result", "superseded")?;
            let upd = update_fn
                .call1((&cmd_cls,))?
                .call_method1(
                    "where",
                    (
                        sa::eq(&cmd_cls.getattr("device_id")?, &dev_id)?,
                        cmd_cls
                            .getattr("kind")?
                            .call_method1("in_", (["lock_now", "unlock"],))?,
                        cmd_cls
                            .getattr("status")?
                            .call_method1("in_", (["pending", "delivered"],))?,
                    ),
                )?
                .call_method("values", (), Some(&ukw))?;
            db.call_method1("execute", (upd,))?;
        }
        let kw = PyDict::new(py);
        kw.set_item("id", &op_id)?;
        kw.set_item("actor", &uid)?;
        kw.set_item("device_id", &dev_id)?;
        kw.set_item("child_id", &cid)?;
        kw.set_item("kind", &kind)?;
        kw.set_item("created_at", timestamp)?;
        kw.set_item("ttl_seconds", ttl)?;
        kw.set_item("expires_at", timestamp + ttl)?;
        kw.set_item("status", "pending")?;
        let row = cmd_cls.call((), Some(&kw))?;
        db.call_method1("add", (&row,))?;

        if is_credit {
            let op_key = format!("command/{op_id}");
            quota_mod
                .getattr("reward")?
                .call1((db, &cid, 900i64, op_key, timestamp))?;
        }

        let targets: Vec<String> = if is_credit {
            let tstmt = select_fn.call1((dev_cls.getattr("id")?,))?.call_method1(
                "where",
                (
                    sa::eq(&dev_cls.getattr("child_id")?, &cid)?,
                    sa::eq(&dev_cls.getattr("status")?, "active")?,
                ),
            )?;
            db.call_method1("scalars", (tstmt,))?
                .call_method0("all")?
                .extract()?
        } else {
            vec![dev_id.clone()]
        };
        for target in targets {
            let okw = PyDict::new(py);
            okw.set_item("id", new_uuid_v4()?)?;
            okw.set_item("topic", "agent.command")?;
            okw.set_item("target", target)?;
            okw.set_item("payload", PyDict::new(py))?;
            okw.set_item("created_at", timestamp)?;
            db.call_method1("add", (ob_cls.call((), Some(&okw))?,))?;
        }
        let anew = PyDict::new(py);
        anew.set_item("kind", &kind)?;
        anew.set_item("expires_at", timestamp + ttl)?;
        anew.set_item("device_id", &dev_id)?;
        http_audit(
            py,
            db,
            request,
            &uid.into_pyobject(py)?.as_any(),
            "agent.command_created",
            &op_id.into_pyobject(py)?.as_any(),
            Some(&cid.clone().into_pyobject(py)?.as_any()),
            None,
            Some(anew.as_any()),
        )?;
        Ok((cid, ac_command_view(py, &row)?))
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
    if is_credit {
        live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    }
    Ok(result)
}

#[pyfunction]
pub fn ac_get_command(
    py: Python<'_>,
    command_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let cmd_cls = py.import("server.app.agent_models")?.getattr("AgentCommand")?;
    let child_cls = py.import("server.app.models")?.getattr("Child")?;
    let cmd_str = command_id.str()?.extract::<String>()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), false, true)?;
        let cq = http_child_query(py, actor_obj.bind(py))?;
        let subq = cq
            .bind(py)
            .call_method1("with_only_columns", (child_cls.getattr("id")?,))?;
        let stmt = select_fn.call1((&cmd_cls,))?.call_method1(
            "where",
            (
                sa::eq(&cmd_cls.getattr("id")?, &cmd_str)?,
                cmd_cls.getattr("child_id")?.call_method1("in_", (subq,))?,
            ),
        )?;
        let row = db.call_method1("scalar", (stmt,))?;
        if row.is_none() {
            return Err(err_missing(py));
        }
        let st: String = row.getattr("status")?.extract()?;
        let exp: i64 = row.getattr("expires_at")?.extract()?;
        if (st == "pending" || st == "delivered") && exp <= http_now(request)? {
            row.setattr("status", "expired")?;
            row.setattr("result", "expired")?;
        }
        ac_command_view(py, &row)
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
pub fn ac_acknowledge_command(
    py: Python<'_>,
    command_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let device_id = ac_authenticate(py, request, None)?;
    http_rate(py, request, "command-ack", &device_id, 60, 60)?;
    let cmd_cls = py.import("server.app.agent_models")?.getattr("AgentCommand")?;
    let cmd_str = command_id.str()?.extract::<String>()?;
    let b_res: String = body.getattr("result")?.extract()?;

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_id: String = device.getattr("id")?.extract()?;
        let row = db.call_method1("get", (&cmd_cls, &cmd_str))?;
        if row.is_none() || row.getattr("device_id")?.extract::<String>()? != dev_id {
            return Err(err_missing(py));
        }
        let timestamp = http_now(request)?;
        if row.getattr("status")?.extract::<String>()? == "delivered" {
            if row.getattr("expires_at")?.extract::<i64>()? <= timestamp {
                row.setattr("status", "expired")?;
                row.setattr("result", "expired")?;
            } else {
                row.setattr("status", &b_res)?;
                row.setattr("result", &b_res)?;
                if b_res == "applied" {
                    row.setattr("applied_at", timestamp)?;
                } else {
                    row.setattr("applied_at", py.None())?;
                }
                let anew = PyDict::new(py);
                anew.set_item("result", &b_res)?;
                http_audit(
                    py,
                    db,
                    request,
                    &device.getattr("id")?,
                    "agent.command_result",
                    &row.getattr("id")?,
                    Some(&device.getattr("child_id")?),
                    None,
                    Some(anew.as_any()),
                )?;
            }
        }
        ac_command_view(py, &row)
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
pub fn ac_batch_events(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let device_id = ac_authenticate(py, request, None)?;
    http_rate(py, request, "agent-events", &device_id, 60, 60)?;

    let proto = py.import("agent.protocol")?;
    let agent_app_name: String = proto.getattr("AGENT_APP_NAME")?.extract()?;
    let mut legacy_subjects = HashSet::new();
    for s in proto.getattr("LEGACY_AGENT_SUBJECTS")?.try_iter()? {
        legacy_subjects.insert(s?.extract::<String>()?);
    }
    let sa_mod = py.import("sqlalchemy")?;
    let insert_fn = sa_mod.getattr("insert")?;
    let select_fn = sa_mod.getattr("select")?;
    let models = py.import("server.app.models")?;
    let rec_cls = models.getattr("Receipt")?;
    let pv_cls = models.getattr("PolicyVersion")?;
    let events_tbl = models.getattr("events")?;
    let ev_deliv = py.import("server.app.privacy_models")?.getattr("EventDelivery")?;

    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let data_py = PyList::empty(py);
    let mut pol_ids = HashSet::new();
    for ev in body.getattr("events")?.try_iter()? {
        let d = ev?.call_method("model_dump", (), Some(&dk))?;
        let pid: String = d.get_item("policy_id")?.extract()?;
        pol_ids.insert(pid);
        data_py.append(d)?;
    }
    let count = data_py.len();
    let canon = canonical_vec(data_py.as_any())?;
    let request_hash = sha256_hex(&canon);
    let batch_id = body.getattr("batch_id")?;
    let batch_str = batch_id.str()?.extract::<String>()?;
    let receipt_key = sha256_hex(format!("agent-events/{device_id}/{batch_str}").as_bytes());

    let mut tx = TransactionCtx::new(http_engine(request)?);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Option<String>> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_id: String = device.getattr("id")?.extract()?;
        let dev_cid: String = device.getattr("child_id")?.extract()?;
        let timestamp = http_now(request)?;
        let existing = db.call_method1("get", (&rec_cls, &receipt_key))?;
        let mut notify_child = None;
        if !existing.is_none() {
            let ex_h: String = existing.getattr("request_hash")?.extract()?;
            if ex_h != request_hash {
                return Err(ac_conflict(py));
            }
        } else {
            let pol_list: Vec<String> = pol_ids.into_iter().collect();
            let p_stmt = select_fn.call1((pv_cls.getattr("id")?,))?.call_method1(
                "where",
                (
                    sa::eq(&pv_cls.getattr("child_id")?, &dev_cid)?,
                    pv_cls.getattr("id")?.call_method1("in_", (pol_list,))?,
                ),
            )?;
            let revs_vec: Vec<String> = db
                .call_method1("scalars", (p_stmt,))?
                .call_method0("all")?
                .extract()?;
            let valid_revs: HashSet<String> = revs_vec.into_iter().collect();

            let mut max_ts = i64::MIN;
            let mut has_block = false;
            for item in data_py.iter() {
                let d = item.cast::<PyDict>()?;
                let edev: String = d.get_item("device_id")?.unwrap().extract()?;
                let ecid: String = d.get_item("child_id")?.unwrap().extract()?;
                let epid: String = d.get_item("policy_id")?.unwrap().extract()?;
                let ets: i64 = d.get_item("ts")?.unwrap().extract()?;
                if edev != dev_id
                    || ecid != dev_cid
                    || !valid_revs.contains(&epid)
                    || ets > timestamp + 30
                    || ets <= timestamp - 90 * 86400
                {
                    return Err(api_error(
                        py,
                        422,
                        "event_scope",
                        "Sự kiện ngoài phạm vi hoặc thời hạn.",
                    ));
                }
                if ets > max_ts {
                    max_ts = ets;
                }
                let subj: String = d.get_item("subject")?.unwrap().extract()?;
                if legacy_subjects.contains(&subj) {
                    d.set_item("subject", &agent_app_name)?;
                }
                let etype: String = d.get_item("type")?.unwrap().extract()?;
                if etype == "blocked_app" || etype == "blocked_domain" {
                    has_block = true;
                }
            }
            db.call_method1("execute", (insert_fn.call1((&events_tbl,))?, &data_py))?;
            let rkw = PyDict::new(py);
            rkw.set_item("scope", &receipt_key)?;
            rkw.set_item("request_hash", &request_hash)?;
            rkw.set_item("result_ref", count.to_string())?;
            rkw.set_item("expires_at", max_ts + 90 * 86400)?;
            db.call_method1("add", (rec_cls.call((), Some(&rkw))?,))?;
            db.call_method0("flush")?;
            let dkw = PyDict::new(py);
            dkw.set_item("scope", &receipt_key)?;
            dkw.set_item("device_id", &dev_id)?;
            db.call_method1("add", (ev_deliv.call((), Some(&dkw))?,))?;
            if has_block {
                notify_child = Some(dev_cid);
            }
        }
        Ok(notify_child)
    })();
    let none = py.None().into_bound(py);
    let notify = match res {
        Ok(nc) => {
            tx.__exit__(py, &none, &none, &none)?;
            nc
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = tx.__exit__(py, &ty, &val, &none);
            return Err(err);
        }
    };
    if let Some(cid) = notify {
        live_publish(request, Some(cid.into_pyobject(py)?.as_any()))?;
    }
    let out = PyDict::new(py);
    out.set_item("batch_id", batch_id)?;
    out.set_item("accepted", count)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn ac_child_context(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    child_id: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let auth_hdr = request.getattr("headers")?.call_method1("get", ("authorization",))?;
    if auth_hdr.is_truthy()? {
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let dev_cid: String = device.getattr("child_id")?.extract()?;
        if dev_cid != child_id.str()?.extract::<String>()? {
            return Err(err_missing(py));
        }
        let child_cls = py.import("server.app.models")?.getattr("Child")?;
        return Ok(db.call_method1("get", (&child_cls, dev_cid))?.unbind());
    }
    let roles = PySet::new(py, ["parent", "child-view"])?;
    let actor_obj = http_browser(py, db, request, Some(&roles), false, true)?;
    http_owned_child(py, db, actor_obj.bind(py), child_id)
}

#[pyfunction]
pub fn ac_transparency(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    if request
        .getattr("headers")?
        .call_method1("get", ("authorization",))?
        .is_truthy()?
    {
        let auth_id = ac_authenticate(py, request, None)?;
        http_rate(py, request, "agent-transparency", &auth_id, 20, 60)?;
    }
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let sa_mod = py.import("sqlalchemy")?;
    let select_fn = sa_mod.getattr("select")?;
    let text_fn = sa_mod.getattr("text")?;
    let pv_cls = py.import("server.app.models")?.getattr("PolicyVersion")?;
    let rep_mod = py.import("server.app.reports")?;

    let res = (|| -> PyResult<Py<PyDict>> {
        db.call_method1("execute", (text_fn.call1(("BEGIN",))?,))?;
        let child_obj = ac_child_context(py, &db, request, child_id)?;
        let child = child_obj.bind(py);
        let cid = child.getattr("id")?;
        let now_ts = http_now(request)?;
        let r_stmt = select_fn
            .call1((pv_cls.getattr("version")?, pv_cls.getattr("created_at")?))?
            .call_method1(
                "where",
                (
                    sa::eq(&pv_cls.getattr("child_id")?, &cid)?,
                    sa::gt(&pv_cls.getattr("created_at")?, now_ts - 90 * 86400)?,
                ),
            )?
            .call_method1("order_by", (pv_cls.getattr("version")?.call_method0("desc")?,))?
            .call_method1("limit", (50i64,))?;
        let revs_raw = db.call_method1("execute", (r_stmt,))?.call_method0("all")?;
        let revs = PyList::empty(py);
        let tuple_cls = py.import("builtins")?.getattr("tuple")?;
        for row in revs_raw.try_iter()? {
            revs.append(tuple_cls.call1((row?,))?)?;
        }

        let timestamp = http_now(request)?;
        let data_any = rep_mod.getattr("report")?.call1((&db, child, timestamp))?;
        let app_usage = PyList::empty(py);
        for drow in data_any.get_item("days")?.try_iter()? {
            let dr = drow?;
            let d = PyDict::new(py);
            d.set_item("day", dr.get_item("day")?)?;
            d.set_item("app_seconds", dr.get_item("used_sec")?)?;
            app_usage.append(d)?;
        }
        let rep_sub = PyDict::new(py);
        for k in [
            "today",
            "today_apps",
            "today_categories",
            "recent_blocks",
            "timezone",
            "policy_version",
        ] {
            rep_sub.set_item(k, data_any.get_item(k)?)?;
        }
        let bonus = ac_bonus_seconds(py, &db, child, timestamp)?;
        let out = PyDict::new(py);
        out.set_item("revisions", revs)?;
        out.set_item("app_usage", app_usage)?;
        out.set_item("bonus_seconds_today", bonus)?;
        out.set_item("report", rep_sub)?;
        Ok(out.unbind())
    })();
    let none = py.None().into_bound(py);
    let _ = sess.call_method1("__exit__", (&none, &none, &none));
    res
}

#[pyfunction]
pub fn ac_save_request(
    py: Python<'_>,
    db: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    child_id: &Bound<'_, PyAny>,
    device_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    actor_id: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let acr_cls = py.import("server.app.agent_models")?.getattr("AgentChildRequest")?;
    let op_str = body.getattr("operation_id")?.str()?.extract::<String>()?;
    let cid_str: String = child_id.extract()?;
    let did_opt: Option<String> = if device_id.is_none() {
        None
    } else {
        Some(device_id.extract()?)
    };
    let kind: String = body.getattr("kind")?.extract()?;
    let domain: Option<String> = body.getattr("domain")?.extract()?;

    let row = db.call_method1("get", (&acr_cls, &op_str))?;
    if !row.is_none() {
        let rc: String = row.getattr("child_id")?.extract()?;
        let rd: Option<String> = row.getattr("device_id")?.extract()?;
        let rk: String = row.getattr("kind")?.extract()?;
        let rdom: Option<String> = row.getattr("domain")?.extract()?;
        if (rc, rd, rk, rdom) != (cid_str, did_opt, kind, domain) {
            return Err(ac_conflict(py));
        }
        return ac_request_view(py, &row);
    }

    let kw = PyDict::new(py);
    kw.set_item("id", &op_str)?;
    kw.set_item("device_id", device_id)?;
    kw.set_item("child_id", &cid_str)?;
    kw.set_item("kind", &kind)?;
    kw.set_item("domain", &domain)?;
    kw.set_item("status", "pending")?;
    kw.set_item("created_at", http_now(request)?)?;
    let new_row = acr_cls.call((), Some(&kw))?;
    db.call_method1("add", (&new_row,))?;
    let anew = PyDict::new(py);
    anew.set_item("kind", &kind)?;
    http_audit(
        py,
        db,
        request,
        actor_id,
        "agent.request_created",
        &new_row.getattr("id")?,
        Some(child_id),
        None,
        Some(anew.as_any()),
    )?;
    ac_request_view(py, &new_row)
}

#[pyfunction]
pub fn ac_submit_child_view(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let sess_cls = py.import("sqlalchemy.orm")?.getattr("Session")?;
    let roles = PySet::new(py, ["child-view"])?;
    let scope: String = {
        let sess = sess_cls.call1((&eng,))?;
        let db = sess.call_method0("__enter__")?;
        let r = (|| -> PyResult<String> {
            let actor_obj = http_browser(py, &db, request, Some(&roles), true, true)?;
            http_owned_child(py, &db, actor_obj.bind(py), child_id)?
                .bind(py)
                .getattr("id")?
                .extract()
        })();
        let none = py.None().into_bound(py);
        let _ = sess.call_method1("__exit__", (&none, &none, &none));
        r?
    };

    http_rate(py, request, "browser-child-request", &scope, 10, 60)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let child_obj = http_owned_child(py, db, actor, child_id)?;
        let cid = child_obj.bind(py).getattr("id")?;
        let uid = actor.getattr("user")?.getattr("id")?;
        ac_save_request(
            py,
            db,
            request,
            &cid,
            py.None().bind(py),
            body,
            &uid,
        )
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
pub fn ac_submit_request(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let auth_id = ac_authenticate(py, request, None)?;
    http_rate(py, request, "agent-request", &auth_id, 10, 60)?;
    let eng = http_engine(request)?;
    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(Py<PyAny>, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let pair = http_active_device(py, db, request)?;
        let device = pair.bind(py).get_item(0)?;
        let cid = device.getattr("child_id")?;
        let did = device.getattr("id")?;
        let view = ac_save_request(py, db, request, &cid, &did, body, &did)?;
        Ok((cid.unbind(), view))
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
#[pyo3(signature = (child_id, request, limit=50))]
pub fn ac_request_history(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    limit: i64,
) -> PyResult<Py<PyDict>> {
    if request
        .getattr("headers")?
        .call_method1("get", ("authorization",))?
        .is_truthy()?
    {
        let auth_id = ac_authenticate(py, request, None)?;
        http_rate(py, request, "agent-request-history", &auth_id, 20, 60)?;
    }
    let eng = http_engine(request)?;
    let sess = py.import("sqlalchemy.orm")?.getattr("Session")?.call1((&eng,))?;
    let db = sess.call_method0("__enter__")?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let acr_cls = py.import("server.app.agent_models")?.getattr("AgentChildRequest")?;

    let res = (|| -> PyResult<Py<PyDict>> {
        let child_obj = ac_child_context(py, &db, request, child_id)?;
        let cid = child_obj.bind(py).getattr("id")?;
        let stmt = select_fn
            .call1((&acr_cls,))?
            .call_method1("where", (sa::eq(&acr_cls.getattr("child_id")?, cid)?,))?
            .call_method1(
                "order_by",
                (
                    acr_cls.getattr("created_at")?.call_method0("desc")?,
                    acr_cls.getattr("id")?.call_method0("desc")?,
                ),
            )?
            .call_method1("limit", (limit,))?;
        let rows = db.call_method1("scalars", (stmt,))?;
        let items = PyList::empty(py);
        for row in rows.try_iter()? {
            items.append(ac_request_view(py, &row?)?)?;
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
pub fn ac_review_request(
    py: Python<'_>,
    request_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let eng = http_engine(request)?;
    let roles = PySet::new(py, ["parent"])?;
    let select_fn = py.import("sqlalchemy")?.getattr("select")?;
    let acr_cls = py.import("server.app.agent_models")?.getattr("AgentChildRequest")?;
    let child_cls = py.import("server.app.models")?.getattr("Child")?;
    let quota_mod = py.import("server.app.quota")?;
    let req_str = request_id.str()?.extract::<String>()?;
    let b_status: String = body.getattr("status")?.extract()?;
    let b_feedback: Option<String> = body.getattr("feedback")?.extract()?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<(Py<PyAny>, Py<PyDict>)> {
        let db = db_obj.bind(py);
        let actor_obj = http_browser(py, db, request, Some(&roles), true, true)?;
        let actor = actor_obj.bind(py);
        let cq = http_child_query(py, actor)?;
        let subq = cq
            .bind(py)
            .call_method1("with_only_columns", (child_cls.getattr("id")?,))?;
        let stmt = select_fn.call1((&acr_cls,))?.call_method1(
            "where",
            (
                sa::eq(&acr_cls.getattr("id")?, &req_str)?,
                acr_cls.getattr("child_id")?.call_method1("in_", (subq,))?,
            ),
        )?;
        let row = db.call_method1("scalar", (stmt,))?;
        if row.is_none() {
            return Err(err_missing(py));
        }
        let r_status: String = row.getattr("status")?.extract()?;
        let cid = row.getattr("child_id")?;
        if r_status == "pending" {
            row.setattr("status", &b_status)?;
            row.setattr("feedback", b_feedback.as_deref())?;
            let r_kind: String = row.getattr("kind")?.extract()?;
            if r_kind == "more_time" && b_status == "approved" {
                let ts = http_now(request)?;
                let rid: String = row.getattr("id")?.extract()?;
                let op_k = format!("request/{rid}");
                quota_mod.getattr("reward")?.call1((db, &cid, 900i64, op_k, ts))?;
                quota_mod.getattr("notify")?.call1((db, &cid, ts))?;
            }
            let old_d = PyDict::new(py);
            old_d.set_item("status", "pending")?;
            let new_d = PyDict::new(py);
            new_d.set_item("status", &b_status)?;
            http_audit(
                py,
                db,
                request,
                &actor.getattr("user")?.getattr("id")?,
                "agent.request_reviewed",
                &row.getattr("id")?,
                Some(&cid),
                Some(old_d.as_any()),
                Some(new_d.as_any()),
            )?;
        } else {
            let r_fb: Option<String> = row.getattr("feedback")?.extract()?;
            if (r_status, r_fb) != (b_status, b_feedback) {
                return Err(ac_conflict(py));
            }
        }
        Ok((cid.unbind(), ac_request_view(py, &row)?))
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
pub fn ac_conflict_err(py: Python<'_>) -> PyResult<Py<PyAny>> {
    Ok(py
        .import("server.app.http")?
        .getattr("ApiError")?
        .call1((
            409i64,
            "operation_conflict",
            "Mã thao tác đã được dùng với nội dung khác.",
        ))?
        .unbind())
}
