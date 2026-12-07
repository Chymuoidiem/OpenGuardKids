use base64::Engine;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PySet};

use crate::json_jcs::extract_bytes_like;
use crate::security::{ct_eq_bytes, decrypt_aead, encrypt_aead, new_uuid_v4, random_bytes, sha256_hex};
use crate::server_core::{apply_preset, current_revision, default_draft, draft_from_payload, policy_digest, policy_document, privacy_proof_hash, save_revision, TransactionCtx};
use crate::server_db::{
    make_api_error, native_ac_acknowledge_command, native_ac_agent_status, native_ac_authenticate,
    native_ac_batch_events, native_ac_control, native_ac_get_command, native_ac_hint,
    native_ac_issue_command, native_ac_request_history, native_ac_review_request,
    native_ac_submit_child_view, native_ac_submit_request, native_ac_transparency,
    native_dev_get_device, native_dev_list_devices, native_res_acknowledge_policy,
    native_res_audit_history, native_res_children, native_res_get_child, native_res_policy_history,
    native_res_read_policy, sa_exec, sa_scalar, sa_scalar_model,
};
use crate::server_http_auth::{
    auth_use_capability, auth_verify_login, err_missing, err_unauthorized, http_active_device,
    http_audit, http_browser, http_engine, http_now, http_owned_child, http_owned_device,
    http_peer, http_rate, http_settings, live_publish,
};
use crate::time_tz::{day_bounds, local_day, utc_text_from_ts};

const ACCESS_SECONDS: i64 = 900;
const REFRESH_SECONDS: i64 = 30 * 86400;
const ENROLL_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

fn api_error(py: Python<'_>, status: u16, code: &str, message: &str) -> PyErr {
    make_api_error(py, status, code, message, None)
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
    let p = PyDict::new(py);
    p.set_item("did", device.getattr("id")?)?;
    p.set_item("ts", timestamp)?;
    Ok(sa_scalar_model(
        py,
        db,
        &dpk_cls,
        "SELECT * FROM device_policy_keys WHERE device_id = :did AND activate_at <= :ts AND retire_at IS NULL",
        &p,
    )?
    .unbind())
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
    native_dev_list_devices(py, request, child_id, cursor, limit)
}

#[pyfunction]
pub fn dev_get_device(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_dev_get_device(py, device_id, request)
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
        let ob_cls = py.import("server.app.models")?.getattr("Outbox")?;

        let rp = PyDict::new(py);
        rp.set_item("did", &did)?;
        rp.set_item("ts", timestamp)?;
        sa_exec(
            py,
            db,
            "UPDATE device_credentials SET revoked_at = :ts WHERE device_id = :did AND revoked_at IS NULL",
            &rp,
        )?;
        sa_exec(
            py,
            db,
            "UPDATE device_policy_keys SET retire_at = :ts WHERE device_id = :did AND (retire_at IS NULL OR retire_at > :ts)",
            &rp,
        )?;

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
    let dev_cls = py.import("server.app.models")?.getattr("Device")?;
    let uid = user.getattr("id")?;

    let p = PyDict::new(py);
    p.set_item("fp", fp_hash)?;
    p.set_item("uid", &uid)?;
    let device = sa_scalar_model(
        py,
        db,
        &dev_cls,
        "SELECT d.* FROM devices d JOIN children c ON c.id = d.child_id \
         WHERE d.installation_fingerprint_hash = :fp AND c.parent_id = :uid AND c.lifecycle = 'active'",
        &p,
    )?;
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
            let ep = PyDict::new(py);
            ep.set_item("ch", &lk)?;
            if sa_scalar(py, db, "SELECT id FROM enrollments WHERE code_hash = :ch", &ep)?.is_none() {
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

    let models = py.import("server.app.models")?;
    let enroll_cls = models.getattr("Enrollment")?;
    let dev_cls = models.getattr("Device")?;
    let dt_cls = py.import("server.app.privacy_models")?.getattr("DeletionTarget")?;
    let eng = http_engine(request)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let run = (|| -> PyResult<(Option<String>, Option<Py<PyDict>>)> {
        let db = db_obj.bind(py);
        let ep = PyDict::new(py);
        ep.set_item("ch", &lookup)?;
        ep.set_item("ts", timestamp)?;
        let record = sa_scalar_model(
            py,
            db,
            &enroll_cls,
            "SELECT e.* FROM enrollments e \
             JOIN children c ON e.child_id = c.id AND e.parent_id = c.parent_id \
             WHERE e.code_hash = :ch AND e.used_at IS NULL AND e.expires_at > :ts \
               AND e.attempts < 5 AND c.lifecycle = 'active'",
            &ep,
        )?;
        if !record.is_none() {
            let att: i64 = record.getattr("attempts")?.extract()?;
            record.setattr("attempts", att + 1)?;
            let ip_p = PyDict::new(py);
            ip_p.set_item("fp", &inst_hash)?;
            let inst_exists = !sa_scalar(
                py,
                db,
                "SELECT id FROM devices WHERE installation_fingerprint_hash = :fp",
                &ip_p,
            )?
            .is_none();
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
    let models = py.import("server.app.models")?;
    let dc_cls = models.getattr("DeviceCredential")?;
    let dev_cls = models.getattr("Device")?;
    let eng = http_engine(request)?;

    let mut tx = TransactionCtx::new(eng);
    let db_obj = tx.__enter__(py)?;
    let res = (|| -> PyResult<Option<Py<PyDict>>> {
        let db = db_obj.bind(py);
        let rp = PyDict::new(py);
        rp.set_item("rh", &rhash)?;
        rp.set_item("ts", timestamp)?;
        let row = sa_exec(
            py,
            db,
            "SELECT dc.id, d.id FROM device_credentials dc \
             JOIN devices d ON d.id = dc.device_id \
             JOIN children c ON c.id = d.child_id \
             WHERE dc.refresh_hash = :rh AND d.status = 'active' AND c.lifecycle = 'active' \
               AND dc.refresh_expires > :ts AND dc.revoked_at IS NULL",
            &rp,
        )?
        .call_method0("one_or_none")?;
        if !row.is_none() {
            let cred = db.call_method1("get", (&dc_cls, row.get_item(0)?))?;
            let device = db.call_method1("get", (&dev_cls, row.get_item(1)?))?;
            if cred.getattr("rotated_at")?.is_none() {
                cred.setattr("rotated_at", timestamp)?;
                let fam: String = cred.getattr("token_family")?.extract()?;
                let tokens = dev_issue_tokens(py, db, &device, timestamp, Some(&fam))?;
                return Ok(Some(tokens));
            }
            let did = device.getattr("id")?;
            let fam = cred.getattr("token_family")?;
            let up = PyDict::new(py);
            up.set_item("did", &did)?;
            up.set_item("fam", fam)?;
            up.set_item("ts", timestamp)?;
            sa_exec(
                py,
                db,
                "UPDATE device_credentials SET revoked_at = :ts \
                 WHERE device_id = :did AND token_family = :fam AND revoked_at IS NULL",
                &up,
            )?;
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
        let kp = PyDict::new(py);
        kp.set_item("did", &dev_id)?;
        let pending = sa_scalar_model(
            py,
            db,
            &dpk_cls,
            "SELECT * FROM device_policy_keys WHERE device_id = :did AND activate_at IS NULL AND retire_at IS NULL",
            &kp,
        )?;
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

    let rec_cls = py.import("server.app.models")?.getattr("Receipt")?;
    let dp = PyDict::new(py);
    dp.set_item("ts", timestamp)?;
    sa_exec(py, db, "DELETE FROM operation_receipts WHERE expires_at <= :ts", &dp)?;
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
    native_res_children(py, request, cursor, limit)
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
    native_res_get_child(py, child_id, request)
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
    native_res_read_policy(py, child_id, request, response, version)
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
                let pp = PyDict::new(py);
                pp.set_item("cid", &cid)?;
                pp.set_item("rid", &rr)?;
                let prev_rev = sa_scalar_model(
                    py,
                    db,
                    &pv_cls,
                    "SELECT * FROM policy_versions WHERE child_id = :cid AND id = :rid",
                    &pp,
                )?;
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
    native_res_policy_history(py, child_id, request, cursor, limit)
}

#[pyfunction]
pub fn res_acknowledge_policy(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<()> {
    native_res_acknowledge_policy(py, child_id, body, request)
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
    native_res_audit_history(py, child_id, request, cursor, limit)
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
    native_ac_authenticate(py, request, path_device)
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
    let cp = PyDict::new(py);
    cp.set_item("cid", cid)?;
    cp.set_item("s", start)?;
    cp.set_item("e", end)?;
    let cnt: i64 = sa_scalar(
        py,
        db,
        "SELECT COUNT(*) FROM agent_commands \
         WHERE child_id = :cid AND kind = 'add_15_minutes' AND status = 'applied' \
           AND created_at >= :s AND created_at < :e",
        &cp,
    )?
    .extract()?;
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
    native_ac_control(py, body, request, heartbeat)
}

#[pyfunction]
pub fn ac_agent_status(
    py: Python<'_>,
    device_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_ac_agent_status(py, device_id, request)
}

#[pyfunction]
pub fn ac_hint(
    py: Python<'_>,
    websocket: &Bound<'_, PyAny>,
    device_id: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> {
    native_ac_hint(py, websocket, device_id)
}

#[pyfunction]
pub fn ac_issue_command(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_ac_issue_command(py, body, request)
}

#[pyfunction]
pub fn ac_get_command(
    py: Python<'_>,
    command_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_ac_get_command(py, command_id, request)
}

#[pyfunction]
pub fn ac_acknowledge_command(
    py: Python<'_>,
    command_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_ac_acknowledge_command(py, command_id, body, request)
}

#[pyfunction]
pub fn ac_batch_events(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_ac_batch_events(py, body, request)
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
    native_ac_transparency(py, child_id, request)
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
    native_ac_submit_child_view(py, child_id, body, request)
}

#[pyfunction]
pub fn ac_submit_request(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_ac_submit_request(py, body, request)
}

#[pyfunction]
#[pyo3(signature = (child_id, request, limit=50))]
pub fn ac_request_history(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    limit: i64,
) -> PyResult<Py<PyDict>> {
    native_ac_request_history(py, child_id, request, limit)
}

#[pyfunction]
pub fn ac_review_request(
    py: Python<'_>,
    request_id: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    native_ac_review_request(py, request_id, body, request)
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
