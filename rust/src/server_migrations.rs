use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyTuple};

fn with_ctx<'py, F, R>(cm: &Bound<'py, PyAny>, f: F) -> PyResult<R>
where
    F: FnOnce(Bound<'py, PyAny>) -> PyResult<R>,
{
    let py = cm.py();
    let entered = cm.call_method0("__enter__")?;
    match f(entered) {
        Ok(val) => {
            cm.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
            Ok(val)
        }
        Err(err) => {
            let typ = err.get_type(py);
            let val = err.value(py);
            let tb = err
                .traceback(py)
                .map(|t| t.into_any())
                .unwrap_or_else(|| py.None().into_bound(py));
            let handled = cm.call_method1("__exit__", (typ, val, tb))?;
            if handled.is_truthy()? {
                Err(err)
            } else {
                Err(err)
            }
        }
    }
}

fn col<'py>(
    sa: &Bound<'py, PyAny>,
    name: &str,
    ty: &Bound<'py, PyAny>,
    fk: Option<&str>,
    nullable: Option<bool>,
    primary_key: bool,
) -> PyResult<Py<PyAny>> {
    let py = sa.py();
    let kw = PyDict::new(py);
    if primary_key {
        kw.set_item("primary_key", true)?;
    }
    if let Some(n) = nullable {
        kw.set_item("nullable", n)?;
    }
    let col_cls = sa.getattr("Column")?;
    let res = if let Some(target) = fk {
        let fk_obj = sa.getattr("ForeignKey")?.call1((target,))?;
        let args = PyTuple::new(py, [name.into_pyobject(py)?.into_any(), ty.clone(), fk_obj])?;
        col_cls.call(args, Some(&kw))?
    } else {
        let args = PyTuple::new(py, [name.into_pyobject(py)?.into_any(), ty.clone()])?;
        col_cls.call(args, Some(&kw))?
    };
    Ok(res.unbind())
}

fn sa_str<'py>(sa: &Bound<'py, PyAny>, len: usize) -> PyResult<Bound<'py, PyAny>> {
    sa.getattr("String")?.call1((len,))
}

fn sa_int<'py>(sa: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    sa.getattr("Integer")?.call0()
}

fn sa_json<'py>(sa: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    sa.getattr("JSON")?.call0()
}

fn sa_bool<'py>(sa: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    sa.getattr("Boolean")?.call0()
}

fn sa_blob<'py>(sa: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    sa.getattr("LargeBinary")?.call0()
}

fn pk_constraint<'py>(sa: &Bound<'py, PyAny>, cols: &[&str]) -> PyResult<Py<PyAny>> {
    let py = sa.py();
    let args = PyTuple::new(py, cols)?;
    Ok(sa.getattr("PrimaryKeyConstraint")?.call(args, None)?.unbind())
}

fn ck_constraint<'py>(sa: &Bound<'py, PyAny>, expr: &str, name: &str) -> PyResult<Py<PyAny>> {
    let py = sa.py();
    let kw = PyDict::new(py);
    kw.set_item("name", name)?;
    Ok(sa.getattr("CheckConstraint")?.call((expr,), Some(&kw))?.unbind())
}

fn fk_constraint<'py>(
    sa: &Bound<'py, PyAny>,
    local: &[&str],
    remote: &[&str],
) -> PyResult<Py<PyAny>> {
    let py = sa.py();
    let l = PyList::new(py, local)?;
    let r = PyList::new(py, remote)?;
    Ok(sa.getattr("ForeignKeyConstraint")?.call1((l, r))?.unbind())
}

fn uq_constraint<'py>(
    sa: &Bound<'py, PyAny>,
    cols: &[&str],
    name: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let py = sa.py();
    let args = PyTuple::new(py, cols)?;
    let kw = PyDict::new(py);
    if let Some(n) = name {
        kw.set_item("name", n)?;
    }
    Ok(sa.getattr("UniqueConstraint")?.call(args, Some(&kw))?.unbind())
}

fn create_table<'py>(op: &Bound<'py, PyAny>, name: &str, items: Vec<Py<PyAny>>) -> PyResult<()> {
    let py = op.py();
    let mut args_vec: Vec<Bound<'py, PyAny>> = Vec::with_capacity(items.len() + 1);
    args_vec.push(name.into_pyobject(py)?.into_any());
    for it in items {
        args_vec.push(it.into_bound(py));
    }
    let tup = PyTuple::new(py, args_vec)?;
    op.getattr("create_table")?.call(tup, None)?;
    Ok(())
}

fn create_index<'py>(
    op: &Bound<'py, PyAny>,
    name: &str,
    table: &str,
    cols: &[&str],
    unique: bool,
    f_prefix: bool,
    sqlite_where: Option<Bound<'py, PyAny>>,
) -> PyResult<()> {
    let py = op.py();
    let idx_name = if f_prefix {
        op.call_method1("f", (name,))?
    } else {
        name.into_pyobject(py)?.into_any()
    };
    let cols_list = PyList::new(py, cols)?;
    let kw = PyDict::new(py);
    kw.set_item("unique", unique)?;
    if let Some(w) = sqlite_where {
        kw.set_item("sqlite_where", w)?;
    }
    op.getattr("create_index")?.call((idx_name, table, cols_list), Some(&kw))?;
    Ok(())
}

#[pyfunction]
pub fn mig_run_env(py: Python<'_>) -> PyResult<()> {
    let os = py.import("os")?;
    let context = py.import("alembic")?.getattr("context")?;
    let _am = py.import("server.app.agent_models")?;
    let _pm = py.import("server.app.privacy_models")?;
    let _qm = py.import("server.app.quota_models")?;
    let make_engine = py.import("server.app.db")?.getattr("make_engine")?;
    let target_meta = py.import("server.app.models")?.getattr("Base")?.getattr("metadata")?;

    let cfg_url = context
        .getattr("config")?
        .getattr("attributes")?
        .call_method1("get", ("database_url",))?;
    let url = if cfg_url.is_none() || !cfg_url.is_truthy()? {
        os.getattr("getenv")?
            .call1(("OGK_DATABASE_URL", "sqlite:///openguard.sqlite3"))?
    } else {
        cfg_url
    };

    if context.call_method0("is_offline_mode")?.is_truthy()? {
        let kw = PyDict::new(py);
        kw.set_item("url", url)?;
        kw.set_item("target_metadata", &target_meta)?;
        kw.set_item("literal_binds", true)?;
        context.getattr("configure")?.call((), Some(&kw))?;
        let tx = context.call_method0("begin_transaction")?;
        with_ctx(&tx, |_| {
            context.call_method0("run_migrations")?;
            Ok(())
        })?;
    } else {
        let engine = make_engine.call1((url,))?;
        let res = (|| -> PyResult<()> {
            let beg = engine.call_method0("begin")?;
            with_ctx(&beg, |connection| {
                connection.call_method1("exec_driver_sql", ("BEGIN IMMEDIATE",))?;
                let kw = PyDict::new(py);
                kw.set_item("connection", &connection)?;
                kw.set_item("target_metadata", &target_meta)?;
                kw.set_item("render_as_batch", true)?;
                kw.set_item("transactional_ddl", true)?;
                context.getattr("configure")?.call((), Some(&kw))?;
                let tx = context.call_method0("begin_transaction")?;
                with_ctx(&tx, |_| {
                    context.call_method0("run_migrations")?;
                    Ok(())
                })
            })
        })();
        let _ = engine.call_method0("dispose");
        res?;
    }
    Ok(())
}

#[pyfunction]
pub fn mig_0001_upgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    let sa = py.import("sqlalchemy")?;

    create_table(&op, "operation_receipts", vec![
        col(&sa, "scope", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "request_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "result_ref", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "expires_at", &sa_int(&sa)?, None, Some(false), false)?,
        pk_constraint(&sa, &["scope"])?,
    ])?;
    create_index(&op, "ix_operation_receipts_expires_at", "operation_receipts", &["expires_at"], false, true, None)?;

    create_table(&op, "outbox", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "topic", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "target", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "payload", &sa_json(&sa)?, None, Some(false), false)?,
        col(&sa, "created_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "delivered_at", &sa_int(&sa)?, None, Some(true), false)?,
        pk_constraint(&sa, &["id"])?,
    ])?;

    create_table(&op, "rate_buckets", vec![
        col(&sa, "subject", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "window_start", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "expires_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "hits", &sa_int(&sa)?, None, Some(false), false)?,
        pk_constraint(&sa, &["subject"])?,
    ])?;
    create_index(&op, "ix_rate_buckets_expires_at", "rate_buckets", &["expires_at"], false, true, None)?;

    create_table(&op, "users", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "role", &sa_str(&sa, 12)?, None, Some(false), false)?,
        col(&sa, "login_normalized", &sa_str(&sa, 120)?, None, Some(false), false)?,
        col(&sa, "password_hash", &sa_str(&sa, 256)?, None, Some(false), false)?,
        col(&sa, "failed_count", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "locked_until", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "created_at", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "role IN ('parent','admin','child-view')", "ck_user_role")?,
        ck_constraint(&sa, "failed_count >= 0", "ck_login_failures")?,
        pk_constraint(&sa, &["id"])?,
        uq_constraint(&sa, &["login_normalized"], None)?,
    ])?;

    create_table(&op, "parent_profiles", vec![
        col(&sa, "user_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "display_name", &sa_str(&sa, 120)?, None, Some(false), false)?,
        fk_constraint(&sa, &["user_id"], &["users.id"])?,
        pk_constraint(&sa, &["user_id"])?,
    ])?;

    create_table(&op, "recovery_codes", vec![
        col(&sa, "code_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "user_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "used_at", &sa_int(&sa)?, None, Some(true), false)?,
        fk_constraint(&sa, &["user_id"], &["users.id"])?,
        pk_constraint(&sa, &["code_hash"])?,
    ])?;
    create_index(&op, "ix_recovery_codes_user_id", "recovery_codes", &["user_id"], false, true, None)?;

    create_table(&op, "totp_credentials", vec![
        col(&sa, "user_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "encrypted_secret", &sa_blob(&sa)?, None, Some(false), false)?,
        col(&sa, "pending_until", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "enabled", &sa_bool(&sa)?, None, Some(false), false)?,
        col(&sa, "last_step", &sa_int(&sa)?, None, Some(true), false)?,
        fk_constraint(&sa, &["user_id"], &["users.id"])?,
        pk_constraint(&sa, &["user_id"])?,
    ])?;

    create_table(&op, "children", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "parent_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "nickname", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "age_band", &sa_str(&sa, 5)?, None, Some(false), false)?,
        col(&sa, "timezone", &sa_str(&sa, 80)?, None, Some(false), false)?,
        col(&sa, "lifecycle", &sa_str(&sa, 16)?, None, Some(false), false)?,
        col(&sa, "data_epoch", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "age_band = '6-11'", "ck_child_age_band")?,
        ck_constraint(&sa, "lifecycle IN ('active','deleting') AND data_epoch > 0", "ck_child_state")?,
        fk_constraint(&sa, &["parent_id"], &["parent_profiles.user_id"])?,
        pk_constraint(&sa, &["id"])?,
    ])?;
    create_index(&op, "ix_children_parent_id", "children", &["parent_id", "id"], false, false, None)?;

    create_table(&op, "audit_logs", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "actor", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "action", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, None, Some(true), false)?,
        col(&sa, "target", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "timestamp", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "source_ip_cipher", &sa_blob(&sa)?, None, Some(true), false)?,
        col(&sa, "old_redacted", &sa_json(&sa)?, None, Some(true), false)?,
        col(&sa, "new_redacted", &sa_json(&sa)?, None, Some(true), false)?,
        fk_constraint(&sa, &["child_id"], &["children.id"])?,
        pk_constraint(&sa, &["id"])?,
    ])?;
    create_index(&op, "ix_audit_child_time", "audit_logs", &["child_id", "timestamp"], false, false, None)?;

    create_table(&op, "auth_sessions", vec![
        col(&sa, "token_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "user_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "child_scope_id", &sa_str(&sa, 36)?, None, Some(true), false)?,
        col(&sa, "role", &sa_str(&sa, 12)?, None, Some(false), false)?,
        col(&sa, "csrf_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "created_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "expires_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "revoked_at", &sa_int(&sa)?, None, Some(true), false)?,
        fk_constraint(&sa, &["child_scope_id"], &["children.id"])?,
        fk_constraint(&sa, &["user_id"], &["users.id"])?,
        pk_constraint(&sa, &["token_hash"])?,
    ])?;
    create_index(&op, "ix_sessions_user_expiry", "auth_sessions", &["user_id", "expires_at"], false, false, None)?;

    create_table(&op, "devices", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "installation_fingerprint_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "status", &sa_str(&sa, 12)?, None, Some(false), false)?,
        col(&sa, "enrolled_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "last_seen", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "current_policy_version", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "credential_epoch", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "status IN ('active','revoked') AND credential_epoch > 0", "ck_device_state")?,
        fk_constraint(&sa, &["child_id"], &["children.id"])?,
        pk_constraint(&sa, &["id"])?,
        uq_constraint(&sa, &["installation_fingerprint_hash"], None)?,
    ])?;
    create_index(&op, "ix_devices_child_status", "devices", &["child_id", "status"], false, false, None)?;

    create_table(&op, "policies", vec![
        col(&sa, "child_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "current_version", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "current_version >= 1", "ck_policy_head")?,
        fk_constraint(&sa, &["child_id"], &["children.id"])?,
        pk_constraint(&sa, &["child_id"])?,
    ])?;

    create_table(&op, "device_credentials", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "device_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "access_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "refresh_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "access_expires", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "refresh_expires", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "token_family", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "rotated_at", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "revoked_at", &sa_int(&sa)?, None, Some(true), false)?,
        fk_constraint(&sa, &["device_id"], &["devices.id"])?,
        pk_constraint(&sa, &["id"])?,
        uq_constraint(&sa, &["access_hash"], None)?,
        uq_constraint(&sa, &["refresh_hash"], None)?,
    ])?;
    create_index(&op, "ix_device_credentials_device_id", "device_credentials", &["device_id"], false, true, None)?;
    create_index(&op, "ix_device_credentials_token_family", "device_credentials", &["token_family"], false, true, None)?;

    create_table(&op, "device_policy_keys", vec![
        col(&sa, "device_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "key_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "encrypted_hmac_key", &sa_blob(&sa)?, None, Some(false), false)?,
        col(&sa, "activate_at", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "retire_at", &sa_int(&sa)?, None, Some(true), false)?,
        fk_constraint(&sa, &["device_id"], &["devices.id"])?,
        pk_constraint(&sa, &["device_id", "key_id"])?,
    ])?;
    let w1 = sa.getattr("text")?.call1(("activate_at IS NOT NULL AND retire_at IS NULL",))?;
    let w2 = sa.getattr("text")?.call1(("activate_at IS NULL AND retire_at IS NULL",))?;
    create_index(&op, "uq_device_current_key", "device_policy_keys", &["device_id"], true, false, Some(w1))?;
    create_index(&op, "uq_device_pending_key", "device_policy_keys", &["device_id"], true, false, Some(w2))?;

    create_table(&op, "enrollments", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "code_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "parent_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "device_id", &sa_str(&sa, 36)?, None, Some(true), false)?,
        col(&sa, "consent_version", &sa_str(&sa, 32)?, None, Some(false), false)?,
        col(&sa, "consent_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "expires_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "used_at", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "attempts", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "attempts BETWEEN 0 AND 5", "ck_enroll_attempts")?,
        fk_constraint(&sa, &["child_id"], &["children.id"])?,
        fk_constraint(&sa, &["device_id"], &["devices.id"])?,
        fk_constraint(&sa, &["parent_id"], &["parent_profiles.user_id"])?,
        pk_constraint(&sa, &["id"])?,
        uq_constraint(&sa, &["code_hash"], None)?,
        uq_constraint(&sa, &["device_id"], None)?,
    ])?;

    create_table(&op, "policy_versions", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "version", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "payload", &sa_json(&sa)?, None, Some(false), false)?,
        col(&sa, "digest", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "created_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "effective_at", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "version >= 1", "ck_policy_version")?,
        fk_constraint(&sa, &["child_id"], &["policies.child_id"])?,
        pk_constraint(&sa, &["id"])?,
        uq_constraint(&sa, &["child_id", "version"], Some("uq_child_policy_version"))?,
    ])?;

    create_table(&op, "reauth_capabilities", vec![
        col(&sa, "token_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "session_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "purpose", &sa_str(&sa, 32)?, None, Some(false), false)?,
        col(&sa, "expires_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "used_at", &sa_int(&sa)?, None, Some(true), false)?,
        fk_constraint(&sa, &["session_hash"], &["auth_sessions.token_hash"])?,
        pk_constraint(&sa, &["token_hash"])?,
    ])?;

    create_table(&op, "events", vec![
        col(&sa, "ts", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "device_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "type", &sa_str(&sa, 24)?, None, Some(false), false)?,
        col(&sa, "subject", &sa_str(&sa, 253)?, None, Some(false), false)?,
        col(&sa, "duration_sec", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "policy_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        ck_constraint(&sa, "type IN ('app_start', 'app_stop', 'domain_query', 'blocked_app', 'blocked_domain', 'quota_warning', 'locked', 'unlock_request', 'override_granted')", "ck_event_type")?,
        ck_constraint(&sa, "duration_sec >= 0", "ck_event_duration")?,
        fk_constraint(&sa, &["child_id"], &["children.id"])?,
        fk_constraint(&sa, &["device_id"], &["devices.id"])?,
        fk_constraint(&sa, &["policy_id"], &["policy_versions.id"])?,
    ])?;
    create_index(&op, "ix_events_child_ts", "events", &["child_id", "ts"], false, false, None)?;
    create_index(&op, "ix_events_child_type_ts", "events", &["child_id", "type", "ts"], false, false, None)?;
    op.call_method1(
        "execute",
        ("\n        CREATE TRIGGER policy_version_immutable\n        BEFORE UPDATE ON policy_versions\n        BEGIN\n            SELECT RAISE(ABORT, 'policy versions are immutable');\n        END\n    ",),
    )?;
    Ok(())
}

#[pyfunction]
pub fn mig_0001_downgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    op.call_method1("execute", ("DROP TRIGGER policy_version_immutable",))?;
    for tbl in [
        "events",
        "reauth_capabilities",
        "policy_versions",
        "enrollments",
        "device_policy_keys",
        "device_credentials",
        "policies",
        "devices",
        "auth_sessions",
        "audit_logs",
        "children",
        "totp_credentials",
        "recovery_codes",
        "parent_profiles",
        "users",
        "rate_buckets",
        "outbox",
        "operation_receipts",
    ] {
        op.call_method1("drop_table", (tbl,))?;
    }
    Ok(())
}

#[pyfunction]
pub fn mig_0002_upgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    let sa = py.import("sqlalchemy")?;

    create_table(&op, "agent_commands", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), true)?,
        col(&sa, "actor", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "device_id", &sa_str(&sa, 36)?, Some("devices.id"), Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), false)?,
        col(&sa, "kind", &sa_str(&sa, 24)?, None, Some(false), false)?,
        col(&sa, "ttl_seconds", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "created_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "expires_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "status", &sa_str(&sa, 12)?, None, Some(false), false)?,
        col(&sa, "result", &sa_str(&sa, 12)?, None, None, false)?,
        col(&sa, "applied_at", &sa_int(&sa)?, None, None, false)?,
        ck_constraint(&sa, "kind IN ('lock_now','unlock','add_15_minutes')", "ck_agent_command_kind")?,
        ck_constraint(&sa, "status IN ('pending','delivered','applied','failed','expired')", "ck_agent_command_status")?,
    ])?;
    create_index(&op, "ix_agent_commands_device_status", "agent_commands", &["device_id", "status", "created_at"], false, false, None)?;
    create_index(&op, "ix_agent_commands_child_credit", "agent_commands", &["child_id", "kind", "created_at"], false, false, None)?;

    create_table(&op, "agent_child_requests", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), true)?,
        col(&sa, "device_id", &sa_str(&sa, 36)?, Some("devices.id"), Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), false)?,
        col(&sa, "kind", &sa_str(&sa, 24)?, None, Some(false), false)?,
        col(&sa, "domain", &sa_str(&sa, 253)?, None, None, false)?,
        col(&sa, "status", &sa_str(&sa, 12)?, None, Some(false), false)?,
        col(&sa, "feedback", &sa_str(&sa, 240)?, None, None, false)?,
        col(&sa, "created_at", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "kind IN ('more_time','blocked_by_mistake')", "ck_agent_request_kind")?,
        ck_constraint(&sa, "status IN ('pending','reviewed','rejected')", "ck_agent_request_status")?,
    ])?;
    create_index(&op, "ix_agent_child_requests_child_created", "agent_child_requests", &["child_id", "created_at"], false, false, None)?;

    create_table(&op, "agent_presence", vec![
        col(&sa, "device_id", &sa_str(&sa, 36)?, Some("devices.id"), Some(false), true)?,
        col(&sa, "last_heartbeat", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "previous_heartbeat", &sa_int(&sa)?, None, None, false)?,
        col(&sa, "boot_id", &sa_str(&sa, 36)?, None, Some(false), false)?,
        col(&sa, "sequence", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "policy_version", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "agent_state", &sa_str(&sa, 20)?, None, Some(false), false)?,
        col(&sa, "tray_present", &sa_bool(&sa)?, None, Some(false), false)?,
        col(&sa, "queued_events", &sa_int(&sa)?, None, Some(false), false)?,
    ])?;
    Ok(())
}

#[pyfunction]
pub fn mig_0002_downgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    for tbl in ["agent_presence", "agent_child_requests", "agent_commands"] {
        op.call_method1("drop_table", (tbl,))?;
    }
    Ok(())
}

#[pyfunction]
pub fn mig_0003_upgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    let sa = py.import("sqlalchemy")?;

    create_table(&op, "quota_accounts", vec![
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), true)?,
        col(&sa, "day", &sa_str(&sa, 10)?, None, Some(false), true)?,
        col(&sa, "pool", &sa_str(&sa, 80)?, None, Some(false), true)?,
        col(&sa, "base_sec", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "reward_sec", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "consumed_sec", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "reserved_sec", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "version", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "(base_sec IS NULL OR base_sec >= 0) AND reward_sec >= 0 AND consumed_sec >= 0 AND reserved_sec >= 0", "ck_quota_nonnegative")?,
    ])?;

    create_table(&op, "quota_ledger", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), true)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), false)?,
        col(&sa, "day", &sa_str(&sa, 10)?, None, Some(false), false)?,
        col(&sa, "pool", &sa_str(&sa, 80)?, None, Some(false), false)?,
        col(&sa, "operation", &sa_str(&sa, 180)?, None, Some(false), false)?,
        col(&sa, "kind", &sa_str(&sa, 16)?, None, Some(false), false)?,
        col(&sa, "entitled", &sa_int(&sa)?, None, Some(true), false)?,
        col(&sa, "reserved", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "consumed", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "created_at", &sa_int(&sa)?, None, Some(false), false)?,
        uq_constraint(&sa, &["operation", "pool"], Some("uq_quota_operation"))?,
    ])?;

    create_table(&op, "quota_leases", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), true)?,
        col(&sa, "device_id", &sa_str(&sa, 36)?, Some("devices.id"), Some(false), false)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), false)?,
        col(&sa, "day", &sa_str(&sa, 10)?, None, Some(false), false)?,
        col(&sa, "mode", &sa_str(&sa, 8)?, None, Some(false), false)?,
        col(&sa, "epoch", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "version", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "expires_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "state", &sa_str(&sa, 8)?, None, Some(false), false)?,
        col(&sa, "request_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "envelope", &sa_json(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "mode IN ('online','offline') AND state IN ('open','closed')", "ck_lease_state")?,
    ])?;
    create_index(&op, "ix_quota_leases_device_id", "quota_leases", &["device_id"], false, false, None)?;

    create_table(&op, "lease_allocations", vec![
        col(&sa, "lease_id", &sa_str(&sa, 36)?, Some("quota_leases.id"), Some(false), true)?,
        col(&sa, "pool", &sa_str(&sa, 80)?, None, Some(false), true)?,
        col(&sa, "granted", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "consumed", &sa_int(&sa)?, None, Some(false), false)?,
        ck_constraint(&sa, "granted > 0 AND consumed >= 0 AND consumed <= granted", "ck_lease_amount")?,
    ])?;

    create_table(&op, "lease_receipts", vec![
        col(&sa, "lease_id", &sa_str(&sa, 36)?, Some("quota_leases.id"), Some(false), true)?,
        col(&sa, "sequence", &sa_int(&sa)?, None, Some(false), true)?,
        col(&sa, "digest", &sa_str(&sa, 64)?, None, Some(false), false)?,
    ])?;

    create_table(&op, "parent_tasks", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), true)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), false)?,
        col(&sa, "title", &sa_str(&sa, 80)?, None, Some(false), false)?,
        col(&sa, "description_cipher", &sa_blob(&sa)?, None, Some(false), false)?,
        col(&sa, "reward_sec", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "deadline", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "state", &sa_str(&sa, 12)?, None, Some(false), false)?,
        col(&sa, "request_hash", &sa_str(&sa, 64)?, None, Some(false), false)?,
        col(&sa, "approved_day", &sa_str(&sa, 10)?, None, Some(true), false)?,
        ck_constraint(&sa, "reward_sec > 0 AND reward_sec <= 86400 AND state IN ('open','submitted','approved','rejected','expired')", "ck_task_state")?,
    ])?;
    create_index(&op, "ix_parent_tasks_child_id", "parent_tasks", &["child_id"], false, false, None)?;

    create_table(&op, "parental_pauses", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, Some(false), true)?,
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), false)?,
        col(&sa, "starts_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "ends_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "cancelled_at", &sa_int(&sa)?, None, Some(true), false)?,
    ])?;
    create_index(&op, "ix_parental_pauses_child_id", "parental_pauses", &["child_id"], false, false, None)?;

    create_table(&op, "quota_warnings", vec![
        col(&sa, "child_id", &sa_str(&sa, 36)?, Some("children.id"), Some(false), true)?,
        col(&sa, "day", &sa_str(&sa, 10)?, None, Some(false), true)?,
        col(&sa, "version", &sa_int(&sa)?, None, Some(false), true)?,
        col(&sa, "threshold", &sa_int(&sa)?, None, Some(false), true)?,
        col(&sa, "device_id", &sa_str(&sa, 36)?, Some("devices.id"), Some(false), false)?,
    ])?;

    op.call_method1(
        "execute",
        ("CREATE TRIGGER quota_ledger_immutable BEFORE UPDATE ON quota_ledger BEGIN SELECT RAISE(ABORT, 'immutable ledger'); END",),
    )?;
    Ok(())
}

#[pyfunction]
pub fn mig_0003_downgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    op.call_method1("execute", ("DROP TRIGGER quota_ledger_immutable",))?;
    for tbl in [
        "quota_warnings",
        "parental_pauses",
        "parent_tasks",
        "lease_receipts",
        "lease_allocations",
        "quota_leases",
        "quota_ledger",
        "quota_accounts",
    ] {
        op.call_method1("drop_table", (tbl,))?;
    }
    Ok(())
}

#[pyfunction]
pub fn mig_0004_upgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    let sa = py.import("sqlalchemy")?;

    let cm = op.call_method1("batch_alter_table", ("agent_child_requests",))?;
    with_ctx(&cm, |batch| {
        let kw_null = PyDict::new(py);
        kw_null.set_item("nullable", true)?;
        batch.getattr("alter_column")?.call(("device_id",), Some(&kw_null))?;
        let kw_type = PyDict::new(py);
        kw_type.set_item("type_", "check")?;
        batch.getattr("drop_constraint")?.call(("ck_agent_request_status",), Some(&kw_type))?;
        batch.call_method1(
            "create_check_constraint",
            ("ck_agent_request_status", "status IN ('pending','approved','reviewed','rejected')"),
        )?;
        Ok(())
    })?;

    create_table(&op, "deletion_jobs", vec![
        col(&sa, "id", &sa_str(&sa, 36)?, None, None, true)?,
        col(&sa, "owner_id", &sa_str(&sa, 36)?, Some("parent_profiles.user_id"), Some(false), false)?,
        col(&sa, "requested_at", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "completed_at", &sa_int(&sa)?, None, None, false)?,
    ])?;
    create_index(&op, "ix_deletion_owner_time", "deletion_jobs", &["owner_id", "requested_at"], false, false, None)?;

    create_table(&op, "deletion_targets", vec![
        col(&sa, "proof_hash", &sa_str(&sa, 64)?, None, None, true)?,
        col(&sa, "job_id", &sa_str(&sa, 36)?, Some("deletion_jobs.id"), Some(false), false)?,
        col(&sa, "label", &sa_int(&sa)?, None, Some(false), false)?,
        col(&sa, "acked_at", &sa_int(&sa)?, None, None, false)?,
    ])?;
    create_index(&op, "ix_deletion_targets_job_id", "deletion_targets", &["job_id"], false, false, None)?;

    let fk_scope_kw = PyDict::new(py);
    fk_scope_kw.set_item("ondelete", "CASCADE")?;
    let fk_scope = sa.getattr("ForeignKey")?.call(("operation_receipts.scope",), Some(&fk_scope_kw))?;
    let c_scope_kw = PyDict::new(py);
    c_scope_kw.set_item("primary_key", true)?;
    let c_scope = sa
        .getattr("Column")?
        .call(("scope", sa_str(&sa, 64)?, fk_scope), Some(&c_scope_kw))?
        .unbind();
    let c_dev = col(&sa, "device_id", &sa_str(&sa, 36)?, Some("devices.id"), Some(false), false)?;
    create_table(&op, "event_deliveries", vec![c_scope, c_dev])?;
    create_index(&op, "ix_event_deliveries_device_id", "event_deliveries", &["device_id"], false, false, None)?;
    Ok(())
}

#[pyfunction]
pub fn mig_0004_downgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    op.call_method1("execute", ("DELETE FROM agent_child_requests WHERE device_id IS NULL",))?;
    op.call_method1("execute", ("UPDATE agent_child_requests SET status='reviewed' WHERE status='approved'",))?;
    let cm = op.call_method1("batch_alter_table", ("agent_child_requests",))?;
    with_ctx(&cm, |batch| {
        let kw_null = PyDict::new(py);
        kw_null.set_item("nullable", false)?;
        batch.getattr("alter_column")?.call(("device_id",), Some(&kw_null))?;
        let kw_type = PyDict::new(py);
        kw_type.set_item("type_", "check")?;
        batch.getattr("drop_constraint")?.call(("ck_agent_request_status",), Some(&kw_type))?;
        batch.call_method1(
            "create_check_constraint",
            ("ck_agent_request_status", "status IN ('pending','reviewed','rejected')"),
        )?;
        Ok(())
    })?;
    for tbl in ["event_deliveries", "deletion_targets", "deletion_jobs"] {
        op.call_method1("drop_table", (tbl,))?;
    }
    Ok(())
}

#[pyfunction]
pub fn mig_0005_upgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    let sa = py.import("sqlalchemy")?;
    let nullable_kw = PyDict::new(py);
    nullable_kw.set_item("nullable", true)?;
    let col_final = sa
        .getattr("Column")?
        .call(("quota_used_sec", sa_int(&sa)?), Some(&nullable_kw))?;
    let cm = op.call_method1("batch_alter_table", ("agent_presence",))?;
    with_ctx(&cm, |batch| {
        batch.call_method1("add_column", (col_final,))?;
        Ok(())
    })?;
    op.call_method1(
        "execute",
        (
            "UPDATE events SET subject = 'OpenGuard Kids' WHERE type IN ('quota_warning','locked','unlock_request','override_granted') AND subject IN ('OpenGuardKids','screen_time','schedule','eye_break','parent_command','child_request')",
        ),
    )?;
    Ok(())
}

#[pyfunction]
pub fn mig_0005_downgrade(py: Python<'_>) -> PyResult<()> {
    let op = py.import("alembic")?.getattr("op")?;
    let cm = op.call_method1("batch_alter_table", ("agent_presence",))?;
    with_ctx(&cm, |batch| {
        batch.call_method1("drop_column", ("quota_used_sec",))?;
        Ok(())
    })
}
