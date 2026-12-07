use pyo3::exceptions::{PyEOFError, PyKeyboardInterrupt, PyOSError, PyRuntimeError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};
use std::path::PathBuf;
use std::time::Duration;

use crate::cli_launchers::py_print;
use crate::json_jcs::{extract_bytes_like, parse_json_val_relaxed, JsonVal};
use crate::security::ct_eq_bytes;

fn normalize_uuid_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches("urn:uuid:").trim_matches(|c| c == '{' || c == '}');
    let mut hex = String::with_capacity(32);
    for ch in trimmed.chars() {
        if ch == '-' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return None;
        }
        hex.push(ch.to_ascii_lowercase());
    }
    if hex.len() != 32 {
        return None;
    }
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

fn extract_pins_arg(pins: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<String>> {
    match pins {
        None => Ok(Vec::new()),
        Some(v) if v.is_none() => Ok(Vec::new()),
        Some(v) => v.extract::<Vec<String>>(),
    }
}

// ============================================================================
// Callback wrapper for start_openguardkids (UI, background threads, atexit)
// ============================================================================

#[pyclass]
pub struct StartCmd {
    kind: String,
    payload: Py<PyAny>,
}

#[pymethods]
impl StartCmd {
    #[pyo3(signature = (*args, **kwargs))]
    fn __call__(
        &self,
        py: Python<'_>,
        args: &Bound<'_, PyTuple>,
        kwargs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyAny>> {
        let _ = kwargs;
        let ctx = self.payload.bind(py);
        match self.kind.as_str() {
            "noop_log" => Ok(py.None()),
            "crp_read_loop" => {
                let slf = ctx.get_item("slf")?;
                let proc_obj = if args.len() > 0 { args.get_item(0)? } else { ctx.get_item("proc")? };
                cli_start_crp_read_loop(py, &slf, &proc_obj)?;
                Ok(py.None())
            }
            "cmd_watch_stop" => {
                start_cmd_watch_stop(py, ctx)?;
                Ok(py.None())
            }
            "atexit_stop_proc" => {
                let m = ctx.get_item("mod")?;
                let p = ctx.get_item("proc")?;
                let _ = m.call_method1("stop_server_process", (p,));
                Ok(py.None())
            }
            "atexit_stop_active" => {
                let m = ctx.get_item("mod")?;
                let holder = ctx.get_item("holder")?;
                let _ = m.call_method1("stop_server_process", (holder.get_item("proc")?,));
                Ok(py.None())
            }
            _ => Ok(py.None()),
        }
    }
}

// ============================================================================
// Pure helpers for start_openguardkids.py
// ============================================================================

#[pyfunction]
pub fn cli_start_clean_console_stream_line(line: &str) -> String {
    // Strip ANSI CSI sequences and resolve carriage-return progress overwrites
    let s = line.trim_end_matches(&['\r', '\n'][..]);
    let bytes = s.as_bytes();
    let mut cleaned = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && matches!(bytes[i], 0x30..=0x3f) {
                i += 1;
            }
            while i < bytes.len() && matches!(bytes[i], 0x20..=0x2f) {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], 0x40..=0x7e) {
                i += 1;
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        cleaned.push(ch);
        i += ch.len_utf8();
    }
    if cleaned.contains('\r') {
        cleaned
            .split('\r')
            .filter(|seg| !seg.is_empty())
            .last()
            .unwrap_or("")
            .to_string()
    } else {
        cleaned
    }
}

#[pyfunction]
#[pyo3(signature = (root, *rel_paths))]
pub fn cli_start_first_existing_path(
    py: Python<'_>,
    root: &Bound<'_, PyAny>,
    rel_paths: &Bound<'_, PyTuple>,
) -> PyResult<Py<PyAny>> {
    for rel_r in rel_paths.iter() {
        let cand = root.call_method1("joinpath", (rel_r,))?;
        if cand.call_method0("is_file")?.is_truthy()? {
            return Ok(cand.unbind());
        }
    }
    Ok(py.None())
}

#[pyfunction]
pub fn cli_start_prefer_root_or_data(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    filename: &str,
) -> PyResult<Py<PyAny>> {
    let found = mod_obj.call_method1("_first_existing_path", (root, filename, format!("data/{filename}")))?;
    if !found.is_none() {
        Ok(found.unbind())
    } else {
        let _ = py;
        Ok(root.call_method1("joinpath", (filename,))?.unbind())
    }
}

#[pyfunction]
pub fn cli_start_parse_port(raw: &str) -> PyResult<i64> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(8443);
    }
    let port: i64 = text
        .parse()
        .map_err(|_| PyValueError::new_err("Cổng HTTPS phải là số nguyên từ 1 đến 65535."))?;
    if !(1..=65535).contains(&port) {
        return Err(PyValueError::new_err("Cổng HTTPS phải nằm trong khoảng 1–65535."));
    }
    Ok(port)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None))]
pub fn cli_start_find_venv_python(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let cand = r.call_method1("joinpath", (".venv", "Scripts", "python.exe"))?;
    if cand.call_method0("is_file")?.is_truthy()? {
        Ok(cand.unbind())
    } else {
        Ok(py.None())
    }
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None))]
pub fn cli_start_find_uv_command(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    if let Ok(uv) = py.import("shutil")?.call_method1("which", ("uv",)) {
        if !uv.is_none() && uv.is_truthy()? {
            return Ok(PyList::new(py, [uv.extract::<String>()?])?.into_any().unbind());
        }
    }
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let local_uv = path_cls.call_method0("home")?.call_method1("joinpath", (".local", "bin", "uv.exe"))?;
    if local_uv.call_method0("is_file")?.is_truthy()? {
        return Ok(PyList::new(py, [local_uv.str()?.extract::<String>()?])?.into_any().unbind());
    }
    let ci = mod_obj.getattr("child_inst")?;
    let sub = mod_obj.getattr("subprocess")?;
    for py_p in [
        mod_obj.call_method1("find_venv_python", (r,))?,
        path_cls.call1((py.import("sys")?.getattr("executable")?,))?,
    ] {
        if !py_p.is_none() && py_p.call_method0("is_file")?.is_truthy()? {
            let ps: String = py_p.str()?.extract()?;
            let kw = PyDict::new(py);
            kw.set_item("env", ci.call_method0("utf8_subprocess_env")?)?;
            kw.set_item("capture_output", true)?;
            kw.set_item("creationflags", ci.call_method0("nowin_creationflags")?)?;
            let chk = sub.getattr("run")?.call(([ps.as_str(), "-m", "uv", "--version"],), Some(&kw))?;
            if chk.getattr("returncode")?.extract::<i32>()? == 0 {
                return Ok(PyList::new(py, [ps.as_str(), "-m", "uv"])?.into_any().unbind());
            }
        }
    }
    Ok(py.None())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None))]
pub fn cli_start_ensure_venv_python(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let vp = mod_obj.call_method1("find_venv_python", (&r,))?;
    if !vp.is_none() {
        return Ok(vp.unbind());
    }
    let uv = mod_obj.call_method1("find_uv_command", (&r,))?;
    if uv.is_none() {
        return Err(PyRuntimeError::new_err(
            "Chưa có .venv và không tìm thấy 'uv'. Hãy cài uv hoặc chạy run_app.bat một lần trước.",
        ));
    }
    let mut cmd: Vec<String> = uv.extract()?;
    cmd.extend(["sync", "--locked", "--no-install-project"].map(|s| s.to_string()));
    let kw = PyDict::new(py);
    kw.set_item("cwd", r.str()?)?;
    kw.set_item("env", mod_obj.getattr("child_inst")?.call_method0("utf8_subprocess_env")?)?;
    let res = mod_obj.getattr("subprocess")?.getattr("run")?.call((cmd,), Some(&kw))?;
    if res.getattr("returncode")?.extract::<i32>()? != 0 {
        return Err(PyRuntimeError::new_err(
            "Không thể đồng bộ thư viện vào .venv bằng uv sync.",
        ));
    }
    let vp2 = mod_obj.call_method1("find_venv_python", (&r,))?;
    if vp2.is_none() {
        return Err(PyRuntimeError::new_err(
            "Không tìm thấy .venv\\Scripts\\python.exe sau khi uv sync.",
        ));
    }
    Ok(vp2.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None))]
pub fn cli_start_read_child_runner_profile(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let r_str: String = r.str()?.extract()?;
    let parsed_opt: Option<JsonVal> = py.detach(move || {
        let p = PathBuf::from(r_str).join(".ogk-child-runtime").join("profile.json");
        let raw = std::fs::read(&p).ok()?;
        let stripped = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
        parse_json_val_relaxed(stripped).ok()
    });
    if let Some(JsonVal::Object(map)) = parsed_opt {
        let py_obj = JsonVal::Object(map).to_py(py)?;
        return Ok(py_obj.cast_bound::<PyDict>(py)?.clone().unbind());
    }
    Ok(PyDict::new(py).unbind())
}

#[pyfunction]
pub fn cli_start_format_duration_vi(seconds: Option<i64>) -> String {
    let Some(s) = seconds else {
        return "Không giới hạn".to_string();
    };
    let total = s.max(0);
    let hours = total / 3600;
    let rem = total % 3600;
    let minutes = rem / 60;
    let secs = rem % 60;
    let mut parts = Vec::new();
    if hours > 0 {
        parts.push(format!("{hours} giờ"));
    }
    if minutes > 0 || (hours > 0 && secs > 0) {
        parts.push(format!("{minutes} phút"));
    }
    if secs > 0 || parts.is_empty() {
        parts.push(format!("{secs} giây"));
    }
    parts.join(" ")
}

#[pyfunction]
pub fn cli_start_format_countdown_clock(seconds: Option<i64>) -> String {
    let Some(s) = seconds else {
        return "Không giới hạn".to_string();
    };
    let total = s.max(0);
    let hours = total / 3600;
    let rem = total % 3600;
    let minutes = rem / 60;
    let secs = rem % 60;
    format!("{hours:02}:{minutes:02}:{secs:02}")
}

#[pyfunction]
pub fn cli_start_format_child_detail_lines(
    mod_obj: &Bound<'_, PyAny>,
    history: Option<&Bound<'_, PyAny>>,
    tasks: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<String>> {
    let req_st = mod_obj.getattr("REQUEST_STATUS_VI")?;
    let task_st = mod_obj.getattr("TASK_STATE_VI")?;
    let mut lines = vec!["=== Yêu cầu & Phản hồi từ phụ huynh ===".to_string()];
    let mut h_rows: Vec<Bound<'_, PyAny>> = Vec::new();
    if let Some(h) = history {
        if !h.is_none() {
            for r in h.try_iter()? { h_rows.push(r?); }
        }
    }
    if h_rows.is_empty() {
        lines.push("Chưa có yêu cầu nào.".to_string());
    }
    for row in h_rows {
        let kind: String = row.call_method1("get", ("kind", ""))?.str()?.extract()?;
        let dom: String = row.call_method1("get", ("domain", ""))?.str()?.extract()?;
        let title = if kind == "more_time" { "Xin thêm giờ".to_string() } else { format!("Báo chặn nhầm ({dom})") };
        let st_k = row.call_method1("get", ("status", ""))?;
        let st_lbl: String = req_st.call_method1("get", (&st_k, &st_k))?.str()?.extract()?;
        let fb = row.call_method1("get", ("feedback",))?;
        let fb_s = if !fb.is_none() && fb.is_truthy()? { format!(" — Phụ huynh: {fb}") } else { String::new() };
        lines.push(format!("• {title}: {st_lbl}{fb_s}"));
    }
    lines.push(String::new());
    lines.push("=== Nhiệm vụ thưởng giờ ===".to_string());
    let mut t_rows: Vec<Bound<'_, PyAny>> = Vec::new();
    if let Some(t) = tasks {
        if !t.is_none() {
            for r in t.try_iter()? { t_rows.push(r?); }
        }
    }
    if t_rows.is_empty() {
        lines.push("Chưa có nhiệm vụ nào.".to_string());
    }
    for t in t_rows {
        let st_k = t.call_method1("get", ("state", ""))?;
        let st_lbl: String = task_st.call_method1("get", (&st_k, &st_k))?.str()?.extract()?;
        let title: String = t.call_method1("get", ("title", ""))?.str()?.extract()?;
        let rew: i64 = t.call_method1("get", ("reward_sec", 0))?.extract()?;
        let dur = cli_start_format_duration_vi(Some(rew));
        lines.push(format!("• {title} ({st_lbl}, +{dur})"));
    }
    Ok(lines)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, origin, pins, ca_pem, child_id, device_id, username, password, otp=""))]
pub fn cli_start_verify_parent_unlock(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    origin: &str,
    pins: &Bound<'_, PyAny>,
    ca_pem: &Bound<'_, PyAny>,
    child_id: &str,
    device_id: &str,
    username: &str,
    password: &str,
    otp: &str,
) -> PyResult<(bool, String)> {
    let cleaned_user = username.trim();
    if cleaned_user.is_empty() || password.is_empty() {
        return Ok((false, "Hãy nhập đầy đủ tài khoản và mật khẩu phụ huynh.".to_string()));
    }
    let (Some(cid_norm), Some(did_norm)) = (normalize_uuid_str(child_id), normalize_uuid_str(device_id)) else {
        return Ok((false, "Chưa xác định được hồ sơ và thiết bị đã ghép đôi.".to_string()));
    };
    let verify_cls = py.import("ssl")?.getattr("SSLCertVerificationError")?;
    let run_res = (|| -> PyResult<(bool, String)> {
        let client = mod_obj.getattr("PinnedParentClient")?.call1((origin, pins, ca_pem))?;
        let login_res = client.call_method1("login", (cleaned_user, password, otp))?;
        let role: Option<String> = login_res.call_method1("get", ("role",))?.extract()?;
        if role.as_deref() != Some("parent") {
            return Ok((false, "Cần tài khoản phụ huynh quản lý thiết bị này.".to_string()));
        }
        let dev = client.call_method1("get_device", (&did_norm,))?;
        let d_id: Option<String> = dev.call_method1("get", ("id",))?.extract()?;
        let d_cid: Option<String> = dev.call_method1("get", ("child_id",))?.extract()?;
        let d_st: Option<String> = dev.call_method1("get", ("status",))?.extract()?;
        if d_id.as_deref() != Some(&did_norm) || d_cid.as_deref() != Some(&cid_norm) || d_st.as_deref() != Some("active") {
            return Ok((false, "Tài khoản này cần quyền quản lý thiết bị và hồ sơ đang ghép đôi.".to_string()));
        }
        Ok((true, "Xác thực phụ huynh thành công.".to_string()))
    })();
    match run_res {
        Ok(res) => Ok(res),
        Err(err) if err.is_instance(py, &verify_cls) => {
            Ok((false, format!("Lỗi xác minh chứng chỉ TLS/CA hoặc SPKI pin Máy Mẹ: {}", err.value(py))))
        }
        Err(err) if err.is_instance_of::<PyOSError>(py) => {
            Ok((false, "Hãy kết nối lại với Máy Mẹ để kiểm tra quyền quản lý.".to_string()))
        }
        Err(err) if err.is_instance_of::<PyRuntimeError>(py) || err.is_instance_of::<PyValueError>(py) => {
            Ok((false, "Không xác minh được tài khoản, mã TOTP hoặc quyền quản lý thiết bị.".to_string()))
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None))]
pub fn cli_start_collect_system_status(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let ci = mod_obj.getattr("child_inst")?;
    let venv_py = mod_obj.call_method1("find_venv_python", (&r,))?;
    let all_exist = |dir_prefix: Option<&str>, names: [&str; 3]| -> PyResult<bool> {
        for nm in names {
            let p = match dir_prefix {
                Some(d) => r.call_method1("joinpath", (d, nm))?,
                None => r.call_method1("joinpath", (nm,))?,
            };
            if !p.call_method0("is_file")?.is_truthy()? {
                return Ok(false);
            }
        }
        Ok(true)
    };
    let lan_ready = all_exist(None, ["lan-ca.pem", "lan-cert.pem", "lan.key"])?
        || all_exist(Some("data"), ["lan-ca.pem", "lan-cert.pem", "lan.key"])?;
    let lab_ready = all_exist(None, ["lab-ca.pem", "lab-cert.pem", "lab.key"])?
        || all_exist(Some("data"), ["lab-ca.pem", "lab-cert.pem", "lab.key"])?;
    let bundle_setup = r.call_method1("joinpath", ("OpenGuardKids-ChildInstaller", "child-setup.json"))?;
    let agent_status = ci.call_method0("inspect_agent_status")?;
    let runner_profile = mod_obj.call_method1("read_child_runner_profile", (&r,))?;
    let zip_name: String = ci.getattr("DEFAULT_CHILD_ZIP_NAME")?.extract()?;
    let db_exists = r.call_method1("joinpath", ("demo.sqlite3",))?.call_method0("is_file")?.is_truthy()?
        || r.call_method1("joinpath", ("lan.sqlite3",))?.call_method0("is_file")?.is_truthy()?
        || r.call_method1("joinpath", ("data", "demo.sqlite3"))?.call_method0("is_file")?.is_truthy()?;

    let out = PyDict::new(py);
    out.set_item("venv_ready", !venv_py.is_none())?;
    out.set_item("venv_python", if venv_py.is_none() { String::new() } else { venv_py.str()?.extract()? })?;
    out.set_item("demo_db_exists", db_exists)?;
    out.set_item("lan_cert_ready", lan_ready)?;
    out.set_item("lab_cert_ready", lab_ready)?;
    out.set_item("bundle_ready", bundle_setup.call_method0("is_file")?.is_truthy()?)?;
    out.set_item("bundle_dir", bundle_setup.getattr("parent")?.str()?)?;
    out.set_item("child_zip_ready", r.call_method1("joinpath", (zip_name,))?.call_method0("is_file")?.is_truthy()?)?;
    out.set_item("user_child_paired", runner_profile.call_method1("get", ("device_id",))?.is_truthy()?)?;
    out.set_item("child_service_state", agent_status.get_item("service_state")?)?;
    out.set_item("child_install_exists", agent_status.get_item("install_exists")?)?;
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None))]
pub fn cli_start_detect_lan_candidates_safe(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyList>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let venv_py = mod_obj.call_method1("find_venv_python", (&r,))?;
    let ci = mod_obj.getattr("child_inst")?;
    if !venv_py.is_none() && r.call_method1("joinpath", ("run_lan_server.py",))?.call_method0("is_file")?.is_truthy()? {
        let kw = PyDict::new(py);
        kw.set_item("cwd", r.str()?)?;
        kw.set_item("env", ci.call_method0("utf8_subprocess_env")?)?;
        kw.set_item("capture_output", true)?;
        kw.set_item("text", true)?;
        kw.set_item("encoding", "utf-8")?;
        kw.set_item("errors", "replace")?;
        kw.set_item("timeout", 15)?;
        kw.set_item("creationflags", ci.call_method0("nowin_creationflags")?)?;
        let proc = mod_obj.getattr("subprocess")?.getattr("run")?.call(
            ([venv_py.str()?.extract::<String>()?.as_str(), "-c", "import json, run_lan_server; print(json.dumps(run_lan_server.detect_local_ipv4_candidates()))"],),
            Some(&kw),
        )?;
        if proc.getattr("returncode")?.extract::<i32>()? == 0 {
            let out: String = proc.getattr("stdout")?.extract()?;
            if let Some(last) = out.trim().lines().last() {
                let last_s = last.to_string();
                if let Ok(JsonVal::Array(arr)) = py.detach(move || parse_json_val_relaxed(last_s.as_bytes())) {
                    let py_obj = JsonVal::Array(arr).to_py(py)?;
                    return Ok(py_obj.cast_bound::<PyList>(py)?.clone().unbind());
                }
            }
        }
    }
    let items = PyList::empty(py);
    let sock = py.import("socket")?;
    let mut seen = std::collections::HashSet::new();
    if let Ok(hn) = sock.call_method0("gethostname") {
        if let Ok(infos) = sock.call_method1("getaddrinfo", (hn, py.None(), sock.getattr("AF_INET")?)) {
            for info_r in infos.try_iter()? {
                let ip: String = info_r?.get_item(4)?.get_item(0)?.extract()?;
                if !ip.starts_with("127.") && !ip.starts_with("169.254.") && seen.insert(ip.clone()) {
                    let d = PyDict::new(py);
                    d.set_item("interface", "Host IPv4")?;
                    d.set_item("ip", ip)?;
                    items.append(d)?;
                }
            }
        }
    }
    Ok(items.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, public_host, *, port=8443, export_dir=None, root=None))]
pub fn cli_start_prepare_parent_lan_via_subprocess(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    public_host: &str,
    port: i64,
    export_dir: Option<&Bound<'_, PyAny>>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let venv_py = mod_obj.call_method1("ensure_venv_python", (&r,))?;
    let mut cmd = vec![
        venv_py.str()?.extract::<String>()?,
        r.call_method1("joinpath", ("run_lan_server.py",))?.str()?.extract::<String>()?,
        "--host".to_string(),
        public_host.to_string(),
        "--port".to_string(),
        port.to_string(),
        "--prepare-only".to_string(),
    ];
    match export_dir {
        Some(ed) if !ed.is_none() => {
            cmd.push("--export-dir".to_string());
            cmd.push(ed.str()?.extract()?);
        }
        _ => cmd.push("--no-export".to_string()),
    }
    let ci = mod_obj.getattr("child_inst")?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", r.str()?)?;
    kw.set_item("env", ci.call_method0("utf8_subprocess_env")?)?;
    kw.set_item("capture_output", true)?;
    kw.set_item("text", true)?;
    kw.set_item("encoding", "utf-8")?;
    kw.set_item("errors", "replace")?;
    kw.set_item("creationflags", ci.call_method0("nowin_creationflags")?)?;
    let proc = mod_obj.getattr("subprocess")?.getattr("run")?.call((cmd,), Some(&kw))?;
    if proc.getattr("returncode")?.extract::<i32>()? != 0 {
        let se: String = proc.getattr("stderr")?.extract()?;
        let so: String = proc.getattr("stdout")?.extract()?;
        let msg = if !se.trim().is_empty() { se.trim().to_string() } else if !so.trim().is_empty() { so.trim().to_string() } else { "Chuẩn bị cấu hình LAN thất bại.".to_string() };
        return Err(PyRuntimeError::new_err(msg));
    }
    let stdout_s: String = proc.getattr("stdout")?.extract()?;
    let jv = py
        .detach(move || parse_json_val_relaxed(stdout_s.as_bytes()))
        .map_err(PyValueError::new_err)?;
    jv.to_py(py)
}

#[pyfunction]
#[pyo3(signature = (port=8443))]
pub fn cli_start_firewall_hint_text(port: i64) -> String {
    format!(
        "New-NetFirewallRule -DisplayName 'OpenGuard Kids Lab HTTPS ({port})' -Direction Inbound -Protocol TCP -LocalPort {port} -Profile Domain,Private -RemoteAddress LocalSubnet -Action Allow"
    )
}

#[pyfunction]
pub fn cli_start_validate_pairing_code_format(code: &str) -> PyResult<String> {
    let cleaned = code.trim().to_uppercase();
    let ok = cleaned.len() == 8
        && cleaned
            .bytes()
            .all(|b| matches!(b, b'2'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z'));
    if !ok {
        return Err(PyValueError::new_err(
            "Mã ghép đôi phải gồm đúng 8 ký tự hợp lệ (2–9, A–Z trừ I/O/0/1).",
        ));
    }
    Ok(cleaned)
}

#[pyfunction]
pub fn cli_start_child_view_url(mod_obj: &Bound<'_, PyAny>, origin: &str) -> PyResult<String> {
    let vo: String = mod_obj
        .getattr("child_inst")?
        .call_method1("validate_origin", (origin,))?
        .extract()?;
    Ok(format!("{vo}/"))
}

// ============================================================================
// PinnedParentClient
// ============================================================================

#[pyfunction]
#[pyo3(signature = (mod_obj, slf, origin, pins, ca_pem=None))]
pub fn cli_start_ppc_init(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    slf: &Bound<'_, PyAny>,
    origin: &str,
    pins: &Bound<'_, PyAny>,
    ca_pem: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let ci = mod_obj.getattr("child_inst")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let vo: String = ci.call_method1("validate_origin", (origin,))?.extract()?;
    let vp = ci.call_method1("validate_pins", (pins,))?;
    let ca_obj = match ca_pem {
        Some(c) if !c.is_none() => {
            let p = path_cls.call1((c,))?;
            if !p.call_method0("is_file")?.is_truthy()? {
                return Err(PyValueError::new_err(format!("Không tìm thấy tệp CA: {c}")));
            }
            p.unbind()
        }
        _ => py.None(),
    };
    slf.setattr("origin", &vo)?;
    slf.setattr("pins", vp)?;
    slf.setattr("ca_pem", &ca_obj)?;
    let parsed = py.import("urllib.parse")?.call_method1("urlsplit", (&vo,))?;
    slf.setattr("host", parsed.getattr("hostname")?)?;
    let port: i64 = parsed.getattr("port")?.extract::<Option<i64>>()?.unwrap_or(443);
    slf.setattr("port", port)?;
    slf.setattr("cookies", PyDict::new(py))?;
    let ssl_mod = py.import("ssl")?;
    let ctx = ssl_mod.call_method1("SSLContext", (ssl_mod.getattr("PROTOCOL_TLS_CLIENT")?,))?;
    ctx.setattr("minimum_version", ssl_mod.getattr("TLSVersion")?.getattr("TLSv1_2")?)?;
    ctx.call_method0("load_default_certs")?;
    if !ca_obj.is_none(py) {
        let kw = PyDict::new(py);
        kw.set_item("cafile", ca_obj.bind(py).str()?)?;
        ctx.getattr("load_verify_locations")?.call((), Some(&kw))?;
    }
    slf.setattr("ctx", ctx)?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, slf, method, path, body=None, *, csrf=false))]
pub fn cli_start_ppc_request(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    slf: &Bound<'_, PyAny>,
    method: &str,
    path: &str,
    body: Option<&Bound<'_, PyAny>>,
    csrf: bool,
) -> PyResult<Py<PyAny>> {
    let ci = mod_obj.getattr("child_inst")?;
    let host = slf.getattr("host")?;
    let port: i64 = slf.getattr("port")?.extract()?;
    let ctx = slf.getattr("ctx")?;
    let ckw = PyDict::new(py);
    ckw.set_item("timeout", 8)?;
    ckw.set_item("context", &ctx)?;
    let conn = py.import("http.client")?.getattr("HTTPSConnection")?.call((&host, port), Some(&ckw))?;
    let fkw = PyDict::new(py); fkw.set_item("timeout", 8)?;
    let raw_sock = ci.getattr("_fast_create_connection")?.call(((&host, port),), Some(&fkw))?;
    let wkw = PyDict::new(py); wkw.set_item("server_hostname", &host)?;
    let tls_sock = match ctx.getattr("wrap_socket")?.call((&raw_sock,), Some(&wkw)) {
        Ok(s) => s,
        Err(err) => {
            let _ = raw_sock.call_method0("close");
            return Err(err);
        }
    };
    conn.setattr("sock", &tls_sock)?;
    let inner = (|| -> PyResult<Py<PyAny>> {
        let bkw = PyDict::new(py); bkw.set_item("binary_form", true)?;
        let peer = tls_sock.getattr("getpeercert")?.call((), Some(&bkw))?;
        let actual_pin: String = ci.call_method1("spki_pin_from_cert_bytes", (peer,))?.extract()?;
        let expected_pins: Vec<String> = slf.getattr("pins")?.extract()?;
        if !expected_pins.iter().any(|exp| ct_eq_bytes(actual_pin.as_bytes(), exp.as_bytes())) {
            let cls = py.import("ssl")?.getattr("SSLCertVerificationError")?;
            return Err(PyErr::from_value(cls.call1((format!("SPKI pin không khớp (server={actual_pin})."),))?));
        }
        let cookies = slf.getattr("cookies")?;
        let hdr = PyDict::new(py);
        hdr.set_item("Accept", "application/json")?;
        if cookies.is_truthy()? {
            let mut pairs = Vec::new();
            for item_r in cookies.call_method0("items")?.try_iter()? {
                let kv = item_r?;
                pairs.push(format!("{}={}", kv.get_item(0)?, kv.get_item(1)?));
            }
            hdr.set_item("Cookie", pairs.join("; "))?;
        }
        if csrf {
            hdr.set_item("Origin", slf.getattr("origin")?)?;
            hdr.set_item("X-CSRF-Token", cookies.call_method1("get", ("__Host-ogk_csrf", ""))?)?;
        }
        let payload = match body {
            Some(b) if !b.is_none() => {
                let jv = JsonVal::from_py(b)?;
                let raw_bytes = py.detach(|| jv.to_json_bytes());
                hdr.set_item("Content-Type", "application/json")?;
                PyBytes::new(py, &raw_bytes).into_any().unbind()
            }
            _ => py.None(),
        };
        let rkw = PyDict::new(py);
        rkw.set_item("body", payload)?;
        rkw.set_item("headers", hdr)?;
        conn.getattr("request")?.call((method, format!("/api/v1{path}")), Some(&rkw))?;
        let resp = conn.call_method0("getresponse")?;
        let sc_cls = py.import("http.cookies")?.getattr("SimpleCookie")?;
        for sc_r in resp.getattr("msg")?.call_method1("get_all", ("Set-Cookie", PyList::empty(py)))?.try_iter()? {
            let pc = sc_cls.call0()?;
            pc.call_method1("load", (sc_r?,))?;
            for item_r in pc.call_method0("items")?.try_iter()? {
                let kv = item_r?;
                let nm = kv.get_item(0)?;
                let morsel = kv.get_item(1)?;
                if morsel.get_item("max-age")?.extract::<String>()? == "0" {
                    cookies.call_method1("pop", (nm, py.None()))?;
                } else {
                    cookies.set_item(nm, morsel.getattr("value")?)?;
                }
            }
        }
        let raw = resp.call_method1("read", (1024 * 1024,))?;
        let data = if raw.is_truthy()? {
            let raw_b = extract_bytes_like(&raw)?;
            let jv = py
                .detach(move || parse_json_val_relaxed(&raw_b))
                .map_err(PyValueError::new_err)?;
            jv.to_py(py)?
        } else {
            py.None()
        };
        let status: i32 = resp.getattr("status")?.extract()?;
        if !(200..300).contains(&status) {
            let db = data.bind(py);
            let msg: Option<String> = if db.is_instance_of::<PyDict>() {
                db.call_method1("get", ("message_vi",))?.extract()?
            } else {
                None
            };
            return Err(PyRuntimeError::new_err(format!(
                "HTTP {status}: {}",
                msg.unwrap_or_else(|| "Yêu cầu thất bại.".to_string())
            )));
        }
        Ok((status, data).into_pyobject(py)?.into_any().unbind())
    })();
    let _ = conn.call_method0("close");
    inner
}

#[pyfunction]
#[pyo3(signature = (slf, username, password, otp=""))]
pub fn cli_start_ppc_login(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    username: &str,
    password: &str,
    otp: &str,
) -> PyResult<Py<PyAny>> {
    slf.call_method1("_request", ("GET", "/auth/csrf"))?;
    let body = PyDict::new(py);
    body.set_item("login", username.trim())?;
    body.set_item("password", password)?;
    if !otp.trim().is_empty() {
        body.set_item("otp", otp.trim())?;
    }
    let kw = PyDict::new(py); kw.set_item("csrf", true)?;
    let res = slf.getattr("_request")?.call(("POST", "/auth/login", body), Some(&kw))?;
    let d = res.get_item(1)?;
    Ok(if d.is_none() { PyDict::new(py).into_any().unbind() } else { d.unbind() })
}

#[pyfunction]
pub fn cli_start_ppc_get_device(py: Python<'_>, slf: &Bound<'_, PyAny>, device_id: &str) -> PyResult<Py<PyAny>> {
    let d = slf.call_method1("_request", ("GET", format!("/devices/{device_id}")))?.get_item(1)?;
    Ok(if d.is_none() { PyDict::new(py).into_any().unbind() } else { d.unbind() })
}

#[pyfunction]
pub fn cli_start_ppc_list_children(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyList>> {
    let d = slf.call_method1("_request", ("GET", "/children"))?.get_item(1)?;
    if d.is_none() {
        return Ok(PyList::empty(py).unbind());
    }
    let items: Vec<Bound<'_, PyAny>> = d.call_method1("get", ("items", PyList::empty(py)))?.try_iter()?.collect::<PyResult<_>>()?;
    Ok(PyList::new(py, items)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (slf, child_id, consent_version="privacy-v1"))]
pub fn cli_start_ppc_create_pairing_code(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    child_id: &str,
    consent_version: &str,
) -> PyResult<Py<PyAny>> {
    let body = PyDict::new(py);
    body.set_item("child_id", child_id)?;
    body.set_item("consent_version", consent_version)?;
    let kw = PyDict::new(py); kw.set_item("csrf", true)?;
    let d = slf.getattr("_request")?.call(("POST", "/enroll/create", body), Some(&kw))?.get_item(1)?;
    Ok(if d.is_none() { PyDict::new(py).into_any().unbind() } else { d.unbind() })
}

#[pyfunction]
#[pyo3(signature = (slf, child_id=None))]
pub fn cli_start_ppc_list_devices(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    child_id: Option<&str>,
) -> PyResult<Py<PyList>> {
    let suffix = match child_id.filter(|s| !s.is_empty()) {
        Some(c) => format!("?child_id={c}"),
        None => String::new(),
    };
    let d = slf.call_method1("_request", ("GET", format!("/devices{suffix}")))?.get_item(1)?;
    if d.is_none() {
        return Ok(PyList::empty(py).unbind());
    }
    let items: Vec<Bound<'_, PyAny>> = d.call_method1("get", ("items", PyList::empty(py)))?.try_iter()?.collect::<PyResult<_>>()?;
    Ok(PyList::new(py, items)?.unbind())
}

// ============================================================================
// ChildRunnerProcess
// ============================================================================

#[pyfunction]
#[pyo3(signature = (mod_obj, slf, root=None, runtime_dir=None))]
pub fn cli_start_crp_init(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    slf: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
    runtime_dir: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let r = match root {
        Some(v) if !v.is_none() => path_cls.call1((v,))?,
        _ => path_cls.call1((mod_obj.getattr("ROOT")?,))?,
    };
    let rd = match runtime_dir {
        Some(v) if !v.is_none() => v.clone(),
        _ => r.call_method1("joinpath", (".ogk-child-runtime",))?,
    };
    slf.setattr("root", r)?;
    slf.setattr("runtime_dir", rd)?;
    slf.setattr("_proc", py.None())?;
    slf.setattr("_write_lock", py.import("threading")?.call_method0("Lock")?)?;
    slf.setattr("_reader", py.None())?;
    slf.setattr("_on_event", py.None())?;
    slf.setattr("_on_exit", py.None())?;
    Ok(())
}

#[pyfunction]
pub fn cli_start_crp_is_running(slf: &Bound<'_, PyAny>) -> PyResult<bool> {
    let p = slf.getattr("_proc")?;
    Ok(!p.is_none() && p.call_method0("poll")?.is_none())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, slf, *, origin, pins, ca_pem, code="", child_name="", on_event=None, on_exit=None))]
pub fn cli_start_crp_start(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    slf: &Bound<'_, PyAny>,
    origin: &str,
    pins: &Bound<'_, PyAny>,
    ca_pem: &Bound<'_, PyAny>,
    code: &str,
    child_name: &str,
    on_event: Option<&Bound<'_, PyAny>>,
    on_exit: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    slf.call_method0("stop")?;
    let root = slf.getattr("root")?;
    let rd = slf.getattr("runtime_dir")?;
    let venv_py = mod_obj.call_method1("ensure_venv_python", (&root,))?;
    slf.setattr("_on_event", on_event.map(|x| x.clone().unbind()).unwrap_or_else(|| py.None()))?;
    slf.setattr("_on_exit", on_exit.map(|x| x.clone().unbind()).unwrap_or_else(|| py.None()))?;
    let ci = mod_obj.getattr("child_inst")?;
    let sub = mod_obj.getattr("subprocess")?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", root.str()?)?;
    kw.set_item("env", ci.call_method0("utf8_subprocess_env")?)?;
    kw.set_item("stdin", sub.getattr("PIPE")?)?;
    kw.set_item("stdout", sub.getattr("PIPE")?)?;
    kw.set_item("stderr", sub.getattr("STDOUT")?)?;
    kw.set_item("text", true)?;
    kw.set_item("encoding", "utf-8")?;
    kw.set_item("errors", "replace")?;
    kw.set_item("creationflags", ci.call_method0("nowin_creationflags")?)?;
    let proc = sub.getattr("Popen")?.call(
        ([venv_py.str()?.extract::<String>()?.as_str(), "-m", "agent.user_runner", "--stdio", "--runtime-dir", rd.str()?.extract::<String>()?.as_str()],),
        Some(&kw),
    )?;
    slf.setattr("_proc", &proc)?;
    let rp = PyDict::new(py);
    rp.set_item("slf", slf)?;
    rp.set_item("proc", &proc)?;
    let read_cb = Py::new(py, StartCmd { kind: "crp_read_loop".to_string(), payload: rp.into_any().unbind() })?;
    let tkw = PyDict::new(py);
    tkw.set_item("target", read_cb)?;
    tkw.set_item("args", (proc,))?;
    tkw.set_item("daemon", true)?;
    let reader = py.import("threading")?.getattr("Thread")?.call((), Some(&tkw))?;
    slf.setattr("_reader", &reader)?;
    reader.call_method0("start")?;

    let payload = PyDict::new(py);
    payload.set_item("cmd", "start")?;
    payload.set_item("origin", ci.call_method1("validate_origin", (origin,))?)?;
    let vp: Vec<String> = ci.call_method1("validate_pins", (pins,))?.extract()?;
    payload.set_item("pins", vp)?;
    payload.set_item("ca_pem", if !ca_pem.is_none() && ca_pem.is_truthy()? { ca_pem.str()?.extract::<String>()? } else { String::new() })?;
    payload.set_item("code", code.trim().to_uppercase())?;
    payload.set_item("child_name", child_name.trim())?;
    slf.call_method1("send", (payload,))?;
    Ok(())
}

#[pyfunction]
pub fn cli_start_crp_send(py: Python<'_>, slf: &Bound<'_, PyAny>, payload: &Bound<'_, PyAny>) -> PyResult<bool> {
    let proc = slf.getattr("_proc")?;
    if proc.is_none() || !proc.call_method0("poll")?.is_none() || proc.getattr("stdin")?.is_none() {
        return Ok(false);
    }
    let jv = JsonVal::from_py(payload)?;
    let line = py.detach(|| jv.to_json_string());
    let lock = slf.getattr("_write_lock")?;
    lock.call_method0("__enter__")?;
    let write_res = (|| -> PyResult<()> {
        let si = proc.getattr("stdin")?;
        si.call_method1("write", (format!("{line}\n"),))?;
        si.call_method0("flush")?;
        Ok(())
    })();
    lock.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
    write_res?;
    Ok(true)
}

#[pyfunction]
pub fn cli_start_crp_read_loop(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    proc_obj: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let stdout = proc_obj.getattr("stdout")?;
    if !stdout.is_none() {
        for line_r in stdout.try_iter()? {
            let raw: String = line_r?.extract::<String>()?.trim().to_string();
            if raw.is_empty() {
                continue;
            }
            let raw_c = raw.clone();
            let msg = match py.detach(move || parse_json_val_relaxed(raw_c.as_bytes())) {
                Ok(v) => v.to_py(py)?.into_bound(py),
                Err(_) => {
                    let d = PyDict::new(py);
                    d.set_item("event", "log")?;
                    d.set_item("data", raw)?;
                    d.into_any()
                }
            };
            let oe = slf.getattr("_on_event")?;
            if !oe.is_none() {
                oe.call1((msg,))?;
            }
        }
    }
    let rc = proc_obj.call_method0("wait")?;
    let ox = slf.getattr("_on_exit")?;
    if !ox.is_none() {
        ox.call1((rc,))?;
    }
    Ok(())
}

#[pyfunction]
pub fn cli_start_crp_disconnect(py: Python<'_>, mod_obj: &Bound<'_, PyAny>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    if slf.call_method0("is_running")?.is_truthy()? {
        let d = PyDict::new(py); d.set_item("cmd", "disconnect")?;
        slf.call_method1("send", (d,))?;
        py.detach(|| std::thread::sleep(Duration::from_millis(200)));
        slf.call_method0("stop")?;
    } else {
        let _ = mod_obj;
        let rd = slf.getattr("runtime_dir")?;
        if rd.call_method0("is_dir")?.is_truthy()? {
            let kw = PyDict::new(py); kw.set_item("missing_ok", true)?;
            for nm in ["agent.sqlite3", "agent.sqlite3-shm", "agent.sqlite3-wal", "profile.json", ".runner.key"] {
                rd.call_method1("joinpath", (nm,))?.getattr("unlink")?.call((), Some(&kw))?;
            }
        }
    }
    Ok(())
}

#[pyfunction]
pub fn cli_start_crp_stop(py: Python<'_>, mod_obj: &Bound<'_, PyAny>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let proc = slf.getattr("_proc")?;
    if proc.is_none() {
        return Ok(());
    }
    if proc.call_method0("poll")?.is_none() {
        let res = (|| -> PyResult<()> {
            let d = PyDict::new(py); d.set_item("cmd", "stop")?;
            slf.call_method1("send", (d,))?;
            let wkw = PyDict::new(py); wkw.set_item("timeout", 5)?;
            proc.getattr("wait")?.call((), Some(&wkw))?;
            Ok(())
        })();
        if res.is_err() {
            mod_obj.call_method1("stop_server_process", (&proc,))?;
        }
    }
    slf.setattr("_proc", py.None())?;
    Ok(())
}

// ============================================================================
// Server/Pipeline/Export orchestration for start_openguardkids.py
// ============================================================================

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None, *, include_demo_profile=false))]
pub fn cli_start_infer_server_trust_defaults(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
    include_demo_profile: bool,
) -> PyResult<Py<PyDict>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let ci = mod_obj.getattr("child_inst")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let runner_meta = if include_demo_profile {
        mod_obj.call_method1("read_child_runner_profile", (&r,))?
    } else {
        PyDict::new(py).into_any()
    };
    let bundle_setup = r.call_method1("joinpath", ("OpenGuardKids-ChildInstaller", "child-setup.json"))?;
    if bundle_setup.call_method0("is_file")?.is_truthy()? {
        let loaded = ci.call_method1("detect_local_defaults", (bundle_setup.getattr("parent")?,))?;
        if loaded.call_method1("get", ("origin",))?.is_truthy()? && loaded.call_method1("get", ("pins",))?.is_truthy()? {
            return Ok(loaded.cast::<PyDict>()?.clone().unbind());
        }
    }
    let lan_cert = mod_obj.call_method1("_first_existing_path", (&r, "lan-cert.pem", "data/lan-cert.pem"))?;
    let lan_ca = mod_obj.call_method1("_first_existing_path", (&r, "lan-ca.pem", "data/lan-ca.pem"))?;
    if !lan_cert.is_none() && !lan_ca.is_none() {
        let d = PyDict::new(py);
        d.set_item("origin", "https://localhost:8443")?;
        d.set_item("pins", PyList::new(py, [ci.call_method1("spki_pin_from_cert_file", (&lan_cert,))?])?)?;
        d.set_item("ca_pem", lan_ca.str()?)?;
        d.set_item("cert_pem", lan_cert.str()?)?;
        return Ok(d.unbind());
    }
    let defaults = ci.call_method1("detect_local_defaults", (&r,))?.cast::<PyDict>()?.clone();
    let d_pins = defaults.call_method1("get", ("pins",))?.is_truthy()?;
    let d_orig = defaults.call_method1("get", ("origin",))?.is_truthy()?;
    if (!d_pins || !d_orig) && runner_meta.call_method1("get", ("origin",))?.is_truthy()? {
        defaults.set_item("origin", runner_meta.call_method1("get", ("origin", ""))?)?;
        let rpins = runner_meta.call_method1("get", ("pins", PyList::empty(py)))?;
        let p_vec: Vec<Bound<'_, PyAny>> = rpins.try_iter()?.collect::<PyResult<_>>()?;
        defaults.set_item("pins", PyList::new(py, p_vec)?)?;
        let rca = runner_meta.call_method1("get", ("ca_pem",))?;
        if !rca.is_none() && rca.is_truthy()? && path_cls.call1((&rca,))?.call_method0("is_file")?.is_truthy()? {
            defaults.set_item("ca_pem", rca)?;
        }
    }
    if !defaults.call_method1("get", ("origin",))?.is_truthy()? {
        defaults.set_item("origin", "https://localhost:8443")?;
    }
    Ok(defaults.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None, *, origin="", pins=None, ca_pem=None, cli=false))]
pub fn cli_start_child_installer_command(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
    origin: &str,
    pins: Option<&Bound<'_, PyAny>>,
    ca_pem: Option<&Bound<'_, PyAny>>,
    cli: bool,
) -> PyResult<Vec<String>> {
    let pins = extract_pins_arg(pins)?;
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let sys_exe: String = py.import("sys")?.getattr("executable")?.extract()?;
    let inst_py: String = r.call_method1("joinpath", ("install_child_agent.py",))?.str()?.extract()?;
    let mut cmd = vec![sys_exe, inst_py, if cli { "--cli" } else { "--gui" }.to_string()];
    if !origin.trim().is_empty() {
        cmd.push("--origin".to_string());
        cmd.push(origin.trim().to_string());
    }
    for p in pins {
        if !p.trim().is_empty() {
            cmd.push("--pin".to_string());
            cmd.push(p.trim().to_string());
        }
    }
    if let Some(ca) = ca_pem {
        if !ca.is_none() && ca.is_truthy()? {
            cmd.push("--ca".to_string());
            cmd.push(ca.str()?.extract()?);
        }
    }
    Ok(cmd)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, mode, public_host="localhost", port=8443, root=None, stream_output=false))]
pub fn cli_start_launch_server_process(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    mode: &str,
    public_host: &str,
    port: i64,
    root: Option<&Bound<'_, PyAny>>,
    stream_output: bool,
) -> PyResult<Py<PyAny>> {
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let ps1: String = r.call_method1("joinpath", ("run_app.ps1",))?.str()?.extract()?;
    let mut ps_args = vec![
        "powershell.exe".to_string(),
        "-NoProfile".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-File".to_string(),
        ps1,
        "-Port".to_string(),
        port.to_string(),
        "-NoBrowser".to_string(),
    ];
    if mode == "lan" {
        let host_clean = public_host.trim_matches(&['[', ']'][..]);
        let listen_host = if host_clean.contains(':') { "::" } else { "0.0.0.0" };
        ps_args.extend([
            "-ListenHost".to_string(), listen_host.to_string(),
            "-PublicHost".to_string(), public_host.to_string(),
            "-CertFile".to_string(), mod_obj.call_method1("_prefer_root_or_data", (&r, "lan-cert.pem"))?.str()?.extract()?,
            "-KeyFilePem".to_string(), mod_obj.call_method1("_prefer_root_or_data", (&r, "lan.key"))?.str()?.extract()?,
            "-CaFile".to_string(), mod_obj.call_method1("_prefer_root_or_data", (&r, "lan-ca.pem"))?.str()?.extract()?,
            "-SkipCertGen".to_string(),
        ]);
    }
    let ci = mod_obj.getattr("child_inst")?;
    let sub = mod_obj.getattr("subprocess")?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", r.str()?)?;
    kw.set_item("env", ci.call_method0("utf8_subprocess_env")?)?;
    if stream_output {
        kw.set_item("stdin", sub.getattr("DEVNULL")?)?;
        kw.set_item("stdout", sub.getattr("PIPE")?)?;
        kw.set_item("stderr", sub.getattr("STDOUT")?)?;
        kw.set_item("text", true)?;
        kw.set_item("encoding", "utf-8")?;
        kw.set_item("errors", "replace")?;
        kw.set_item("creationflags", ci.call_method0("nowin_creationflags")?)?;
    }
    Ok(sub.getattr("Popen")?.call((ps_args,), Some(&kw))?.unbind())
}

#[pyfunction]
pub fn cli_start_stop_server_process(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    proc: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let Some(p) = proc else {
        return Ok(false);
    };
    if p.is_none() || !p.call_method0("poll")?.is_none() {
        return Ok(false);
    }
    let sub = mod_obj.getattr("subprocess")?;
    if py.import("sys")?.getattr("platform")?.extract::<String>()? == "win32" {
        let pid: String = p.getattr("pid")?.str()?.extract()?;
        let kw = PyDict::new(py); kw.set_item("capture_output", true)?;
        sub.getattr("run")?.call((["taskkill", "/F", "/T", "/PID", pid.as_str()],), Some(&kw))?;
    } else {
        p.call_method0("terminate")?;
    }
    let tex_cls = sub.getattr("TimeoutExpired")?;
    let wkw = PyDict::new(py); wkw.set_item("timeout", 5)?;
    match p.getattr("wait")?.call((), Some(&wkw)) {
        Ok(_) => Ok(true),
        Err(err) if err.is_instance(py, &tex_cls) => {
            p.call_method0("kill")?;
            Ok(true)
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
#[pyo3(signature = (mod_obj, origin, *, cert_path, ca_path, pins=None, proc=None, timeout=90.0))]
pub fn cli_start_wait_for_server_ready(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    origin: &str,
    cert_path: &Bound<'_, PyAny>,
    ca_path: &Bound<'_, PyAny>,
    pins: Option<&Bound<'_, PyAny>>,
    proc: Option<&Bound<'_, PyAny>>,
    timeout: f64,
) -> PyResult<Py<PyDict>> {
    let time_mod = py.import("time")?;
    let ci = mod_obj.getattr("child_inst")?;
    let deadline = time_mod.call_method0("monotonic")?.extract::<f64>()? + timeout;
    let mut last_message = "Đang chờ server khởi động...".to_string();
    let mut cert_cands = vec![cert_path.clone()];
    let mut ca_cands = vec![ca_path.clone()];
    if cert_path.getattr("parent")?.getattr("name")?.extract::<String>()? != "data" {
        cert_cands.push(cert_path.getattr("parent")?.call_method1("joinpath", ("data", cert_path.getattr("name")?))?);
    }
    if ca_path.getattr("parent")?.getattr("name")?.extract::<String>()? != "data" {
        ca_cands.push(ca_path.getattr("parent")?.call_method1("joinpath", ("data", ca_path.getattr("name")?))?);
    }
    while time_mod.call_method0("monotonic")?.extract::<f64>()? < deadline {
        if let Some(p) = proc {
            if !p.is_none() {
                let rc = p.call_method0("poll")?;
                if !rc.is_none() {
                    return Err(PyRuntimeError::new_err(format!("Server kết thúc sớm với mã {rc}.")));
                }
            }
        }
        let mut active_cert = cert_path.clone();
        for c in &cert_cands {
            if c.call_method0("is_file")?.is_truthy()? { active_cert = c.clone(); break; }
        }
        let mut active_ca = ca_path.clone();
        for c in &ca_cands {
            if c.call_method0("is_file")?.is_truthy()? { active_ca = c.clone(); break; }
        }
        let mut active_pins: Vec<String> = match pins {
            Some(ps) if !ps.is_none() && ps.is_truthy()? => ps.extract()?,
            _ => Vec::new(),
        };
        if active_pins.is_empty() && active_cert.call_method0("is_file")?.is_truthy()? {
            if let Ok(p) = ci.call_method1("spki_pin_from_cert_file", (&active_cert,)) {
                active_pins = vec![p.extract()?];
            }
        }
        if !active_pins.is_empty() && active_ca.call_method0("is_file")?.is_truthy()? {
            let res = ci.call_method1("check_server_connection", (origin, &active_pins, &active_ca))?;
            last_message = res.call_method1("get", ("message", last_message))?.extract()?;
            if res.call_method1("get", ("ok",))?.is_truthy()? {
                let out = PyDict::new(py);
                out.call_method1("update", (res,))?;
                out.set_item("origin", origin)?;
                out.set_item("pin", &active_pins[0])?;
                out.set_item("ca_pem", active_ca.str()?)?;
                return Ok(out.unbind());
            }
        }
        py.detach(|| std::thread::sleep(Duration::from_millis(500)));
    }
    Err(PyTimeoutError::new_err(format!(
        "Quá thời gian chờ server sẵn sàng tại {origin}: {last_message}"
    )))
}

#[pyfunction]
#[pyo3(signature = (mod_obj, mode, *, host="", port=8443, ca_pem=None, pins=None, export_dir=None, open_browser=true, root=None, stream_output=false, log_fn=None))]
pub fn cli_start_execute_mode_pipeline(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    mode: &str,
    host: &str,
    port: i64,
    ca_pem: Option<&Bound<'_, PyAny>>,
    pins: Option<&Bound<'_, PyAny>>,
    export_dir: Option<&Bound<'_, PyAny>>,
    open_browser: bool,
    root: Option<&Bound<'_, PyAny>>,
    stream_output: bool,
    log_fn: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let pins = extract_pins_arg(pins)?;
    let modes = mod_obj.getattr("MODES")?;
    if !modes.contains(mode)? {
        return Err(PyValueError::new_err(format!("Chế độ không hợp lệ: {mode}")));
    }
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let ed = match export_dir {
        Some(v) => v.clone(),
        None => mod_obj.getattr("DEFAULT_BUNDLE_DIR")?,
    };
    let emit = |msg: &str| -> PyResult<()> {
        if let Some(f) = log_fn {
            if !f.is_none() {
                f.call1((msg,))?;
            }
        }
        Ok(())
    };
    let ml = mod_obj.getattr("MODE_LABELS")?.get_item(mode)?;
    emit(&format!("[Bước 1] Đã chọn: {ml}"))?;

    if mode == "localhost" {
        let origin = format!("https://localhost:{port}");
        emit("[Bước 2] Đang khởi chạy Server cục bộ (127.0.0.1)...")?;
        let lkw = PyDict::new(py);
        lkw.set_item("mode", "local")?; lkw.set_item("port", port)?;
        lkw.set_item("root", &r)?; lkw.set_item("stream_output", stream_output)?;
        let proc = mod_obj.getattr("launch_server_process")?.call((), Some(&lkw))?;
        let wkw = PyDict::new(py);
        wkw.set_item("cert_path", mod_obj.call_method1("_prefer_root_or_data", (&r, "lab-cert.pem"))?)?;
        wkw.set_item("ca_path", mod_obj.call_method1("_prefer_root_or_data", (&r, "lab-ca.pem"))?)?;
        wkw.set_item("proc", &proc)?;
        let ready = mod_obj.getattr("wait_for_server_ready")?.call((origin,), Some(&wkw))?;
        emit(&format!("[Bước 2] Server cục bộ đã sẵn sàng tại {} (Pin: {}).", ready.get_item("origin")?, ready.get_item("pin")?))?;
        if open_browser {
            emit(&format!("[Bước 3] Đang mở Web Dashboard trên trình duyệt: {}", ready.get_item("origin")?))?;
            mod_obj.getattr("webbrowser")?.call_method1("open", (ready.get_item("origin")?,))?;
        }
        let out = PyDict::new(py);
        out.call_method1("update", (ready,))?;
        out.set_item("mode", mode)?;
        out.set_item("proc", proc)?;
        return Ok(out.unbind());
    }
    if mode == "lan-parent" {
        let mut selected = host.trim().to_string();
        if selected.is_empty() {
            let cands = mod_obj.call_method1("detect_lan_candidates_safe", (&r,))?;
            let cv: Vec<Bound<'_, PyAny>> = cands.try_iter()?.collect::<PyResult<_>>()?;
            selected = if cv.is_empty() { "ogk-lab.local".to_string() } else { cv[0].get_item("ip")?.extract()? };
        }
        emit(&format!("[Bước 2] Đang tạo/kiểm tra chứng chỉ đa SAN & gói Máy Con cho {selected}:{port}..."))?;
        let pkw = PyDict::new(py);
        pkw.set_item("port", port)?; pkw.set_item("export_dir", &ed)?; pkw.set_item("root", &r)?;
        let info = mod_obj.getattr("prepare_parent_lan_via_subprocess")?.call((selected,), Some(&pkw))?;
        emit(&format!("[Bước 2] Origin LAN: {} | SPKI Pin: {}", info.get_item("origin")?, info.get_item("pin")?))?;
        if info.call_method1("get", ("export_dir",))?.is_truthy()? {
            emit(&format!("[Bước 2] Đã cập nhật cấu hình gói Máy Con ({} tệp)", info.get_item("bundle_files")?))?;
        }
        let lkw = PyDict::new(py);
        lkw.set_item("mode", "lan")?;
        lkw.set_item("public_host", info.get_item("public_host")?)?;
        lkw.set_item("port", info.get_item("port")?)?;
        lkw.set_item("root", &r)?;
        lkw.set_item("stream_output", stream_output)?;
        let proc = mod_obj.getattr("launch_server_process")?.call((), Some(&lkw))?;
        let path_cls = py.import("pathlib")?.getattr("Path")?;
        let wkw = PyDict::new(py);
        wkw.set_item("cert_path", path_cls.call1((info.get_item("cert_path")?,))?)?;
        wkw.set_item("ca_path", path_cls.call1((info.get_item("ca_path")?,))?)?;
        wkw.set_item("pins", vec![info.get_item("pin")?.extract::<String>()?])?;
        wkw.set_item("proc", &proc)?;
        let ready = mod_obj.getattr("wait_for_server_ready")?.call((info.get_item("origin")?,), Some(&wkw))?;
        emit(&format!("[Bước 2] Server Máy Mẹ đã sẵn sàng tại {}.", ready.get_item("origin")?))?;
        if open_browser {
            emit(&format!("[Bước 3] Đang mở Web Dashboard phụ huynh trên trình duyệt: {}", ready.get_item("origin")?))?;
            mod_obj.getattr("webbrowser")?.call_method1("open", (ready.get_item("origin")?,))?;
        }
        let out = PyDict::new(py);
        out.call_method1("update", (info,))?;
        out.call_method1("update", (ready,))?;
        out.set_item("mode", mode)?;
        out.set_item("proc", proc)?;
        return Ok(out.unbind());
    }
    let defaults = mod_obj.call_method1("infer_server_trust_defaults", (&r,))?;
    let act_orig = if !host.is_empty() { host.to_string() } else { defaults.call_method1("get", ("origin", ""))?.extract()? };
    let act_pins: Vec<String> = if !pins.is_empty() { pins } else { defaults.call_method1("get", ("pins", PyList::empty(py)))?.extract()? };
    let act_ca = match ca_pem {
        Some(c) if !c.is_none() && c.is_truthy()? => c.clone(),
        _ => defaults.call_method1("get", ("ca_pem",))?,
    };
    emit("Mở trình cài đặt Windows Service. Sau khi cài, nhập mã ghép đôi trong biểu tượng khay hệ thống.")?;
    let ckw = PyDict::new(py);
    ckw.set_item("origin", act_orig)?;
    ckw.set_item("pins", act_pins)?;
    ckw.set_item("ca_pem", act_ca)?;
    let cmd = mod_obj.getattr("child_installer_command")?.call((&r,), Some(&ckw))?;
    let rkw = PyDict::new(py);
    rkw.set_item("cwd", &r)?;
    rkw.set_item("env", mod_obj.getattr("child_inst")?.call_method0("utf8_subprocess_env")?)?;
    let result = mod_obj.getattr("subprocess")?.getattr("run")?.call((cmd,), Some(&rkw))?;
    let out = PyDict::new(py);
    out.set_item("mode", mode)?;
    out.set_item("proc", py.None())?;
    out.set_item("installer_exit_code", result.getattr("returncode")?)?;
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, root=None, zip_path=None, lan_host="", port=8443, origin="", pins=None, ca_pem=None, cert_pem=None))]
pub fn cli_start_export_child_zip_package(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
    zip_path: Option<&Bound<'_, PyAny>>,
    lan_host: &str,
    port: i64,
    origin: &str,
    pins: Option<&Bound<'_, PyAny>>,
    ca_pem: Option<&Bound<'_, PyAny>>,
    cert_pem: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let pins = extract_pins_arg(pins)?;
    let r = match root {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let zp = match zip_path {
        Some(v) if !v.is_none() => v.clone(),
        _ => mod_obj.getattr("DEFAULT_CHILD_ZIP")?,
    };
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let ci = mod_obj.getattr("child_inst")?;
    let mut act_origin = origin.trim().to_string();
    let mut act_pins: Vec<String> = pins.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let mut act_ca = ca_pem.map(|x| x.clone().unbind()).unwrap_or_else(|| py.None());
    let mut act_cert = cert_pem.map(|x| x.clone().unbind()).unwrap_or_else(|| py.None());

    if !lan_host.trim().is_empty() {
        let pkw = PyDict::new(py);
        pkw.set_item("port", port)?; pkw.set_item("export_dir", py.None())?; pkw.set_item("root", &r)?;
        let info = mod_obj.getattr("prepare_parent_lan_via_subprocess")?.call((lan_host.trim(),), Some(&pkw))?;
        act_origin = info.get_item("origin")?.extract()?;
        act_pins = vec![info.get_item("pin")?.extract()?];
        act_ca = path_cls.call1((info.get_item("ca_path")?,))?.unbind();
        act_cert = path_cls.call1((info.get_item("cert_path")?,))?.unbind();
    } else {
        let defaults = mod_obj.call_method1("infer_server_trust_defaults", (&r,))?;
        if act_origin.is_empty() {
            act_origin = defaults.call_method1("get", ("origin", ""))?.extract::<Option<String>>()?.unwrap_or_default();
        }
        if act_pins.is_empty() {
            act_pins = defaults.call_method1("get", ("pins", PyList::empty(py)))?.extract::<Option<Vec<String>>>()?.unwrap_or_default();
        }
        if act_ca.is_none(py) {
            let dc: Option<String> = defaults.call_method1("get", ("ca_pem",))?.extract()?;
            if let Some(s) = dc.filter(|x| !x.is_empty()) {
                let cp = path_cls.call1((&s,))?;
                if cp.call_method0("is_file")?.is_truthy()? { act_ca = cp.unbind(); }
            }
        }
        if act_cert.is_none(py) {
            let dc: Option<String> = defaults.call_method1("get", ("cert_pem",))?.extract()?;
            if let Some(s) = dc.filter(|x| !x.is_empty()) {
                let cp = path_cls.call1((&s,))?;
                if cp.call_method0("is_file")?.is_truthy()? { act_cert = cp.unbind(); }
            }
        }
    }
    let ekw = PyDict::new(py);
    ekw.set_item("origin", act_origin)?;
    ekw.set_item("pins", act_pins)?;
    ekw.set_item("ca_pem", act_ca)?;
    ekw.set_item("cert_pem", act_cert)?;
    ekw.set_item("source_root", r)?;
    ekw.set_item("overwrite", true)?;
    Ok(ci.getattr("export_child_zip")?.call((zp,), Some(&ekw))?.unbind())
}

// ============================================================================
// Web-Native Desktop GUI launcher (delegated lazily to ui_bridge, 0% Tkinter)
// ============================================================================

#[pyfunction]
#[pyo3(signature = (mod_obj, initial_mode="localhost", *, auto_open_browser=true, demo_child=false))]
pub fn cli_start_launch_gui(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    initial_mode: &str,
    auto_open_browser: bool,
    demo_child: bool,
) -> PyResult<i32> {
    let ui_bridge = py.import("ui_bridge")?;
    let kw = PyDict::new(py);
    kw.set_item("initial_mode", initial_mode)?;
    kw.set_item("auto_open_browser", auto_open_browser)?;
    kw.set_item("demo_child", demo_child)?;
    ui_bridge
        .getattr("launch_desktop_window")?
        .call((mod_obj,), Some(&kw))?
        .extract()
}

// ============================================================================
// CLI wait / menu / parser / main for start_openguardkids.py
// ============================================================================

fn start_cmd_watch_stop(py: Python<'_>, wctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let proc = wctx.get_item("proc")?;
    let stream = wctx.get_item("stream")?;
    let flag = wctx.get_item("flag")?;
    let log_fn = wctx.get_item("log_fn")?;
    let mod_obj = wctx.get_item("mod")?;
    while proc.call_method0("poll")?.is_none() && !flag.get_item("flag")?.is_truthy()? {
        let Ok(line_r) = stream.call_method0("readline") else { break; };
        let line: String = line_r.extract()?;
        if line.is_empty() {
            break;
        }
        if matches!(line.trim().to_lowercase().as_str(), "stop" | "s" | "q" | "quit" | "exit") {
            flag.set_item("flag", true)?;
            mod_obj.call_method1("stop_server_process", (&proc,))?;
            log_fn.call1(("[OK] Đã dừng Server an toàn.",))?;
            break;
        }
    }
    let _ = py;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, proc, *, stdin_stream=None, log_fn=None))]
pub fn cli_start_wait_for_server_in_cmd(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    proc: &Bound<'_, PyAny>,
    stdin_stream: Option<&Bound<'_, PyAny>>,
    log_fn: Option<&Bound<'_, PyAny>>,
) -> PyResult<i32> {
    if proc.is_none() {
        return Ok(0);
    }
    let builtins = py.import("builtins")?;
    let lfn = match log_fn {
        Some(f) if !f.is_none() => f.clone(),
        _ => builtins.getattr("print")?,
    };
    let stream = match stdin_stream {
        Some(s) if !s.is_none() => s.clone(),
        _ => py.import("sys")?.getattr("stdin")?,
    };
    let flag = PyDict::new(py);
    flag.set_item("flag", false)?;
    let interactive = !stream.is_none()
        && stream
            .call_method0("isatty")
            .ok()
            .and_then(|v| v.is_truthy().ok())
            .unwrap_or(false);
    if interactive {
        lfn.call1(("[CMD] Server đang chạy. Gõ 'stop' (hoặc 'q') rồi nhấn Enter, hoặc nhấn Ctrl+C để dừng Server an toàn.",))?;
        let wp = PyDict::new(py);
        wp.set_item("mod", mod_obj)?; wp.set_item("proc", proc)?;
        wp.set_item("stream", &stream)?; wp.set_item("flag", &flag)?; wp.set_item("log_fn", &lfn)?;
        let cb = Py::new(py, StartCmd { kind: "cmd_watch_stop".to_string(), payload: wp.into_any().unbind() })?;
        let tkw = PyDict::new(py); tkw.set_item("target", cb)?; tkw.set_item("daemon", true)?;
        py.import("threading")?.getattr("Thread")?.call((), Some(&tkw))?.call_method0("start")?;
    }
    match proc.call_method0("wait") {
        Ok(rc) => {
            if flag.get_item("flag")?.unwrap().is_truthy()? {
                Ok(0)
            } else if rc.is_none() {
                Ok(0)
            } else {
                rc.extract()
            }
        }
        Err(err) if err.is_instance_of::<PyKeyboardInterrupt>(py) => {
            mod_obj.call_method1("stop_server_process", (proc,))?;
            lfn.call1(("[OK] Đã dừng Server (Ctrl+C).",))?;
            Ok(0)
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, open_browser=true))]
pub fn cli_start_run_cli_menu(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    open_browser: bool,
) -> PyResult<i32> {
    let mod_root = mod_obj.getattr("ROOT")?;
    let holder = PyDict::new(py);
    holder.set_item("proc", py.None())?;
    let ap_p = PyDict::new(py); ap_p.set_item("mod", mod_obj)?; ap_p.set_item("holder", &holder)?;
    let exit_cb = Py::new(py, StartCmd { kind: "atexit_stop_active".to_string(), payload: ap_p.into_any().unbind() })?;
    py.import("atexit")?.call_method1("register", (exit_cb,))?;

    let input_fn = py.import("builtins")?.getattr("input")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let ci = mod_obj.getattr("child_inst")?;
    let sub = mod_obj.getattr("subprocess")?;
    let sys_exe: String = py.import("sys")?.getattr("executable")?.extract()?;
    let zip_name: String = ci.getattr("DEFAULT_CHILD_ZIP_NAME")?.extract()?;

    let res = (|| -> PyResult<i32> {
        loop {
            let st = mod_obj.call_method1("collect_system_status", (&mod_root,))?;
            let ap = holder.get_item("proc")?.unwrap();
            let srv_run = !ap.is_none() && ap.call_method0("poll")?.is_none();
            py_print(py, "\n====================================================")?;
            py_print(py, "  OPENGUARD KIDS - TRUNG TAM DIEU KHIEN & GHEP DOI   ")?;
            py_print(py, "====================================================")?;
            py_print(
                py,
                format!(
                    "Server: {} | .venv: {} | Zip May Con: {}",
                    if srv_run { "DANG CHAY" } else { "DUNG" },
                    if st.call_method1("get", ("venv_ready",))?.is_truthy()? { "Co" } else { "Chua" },
                    if st.call_method1("get", ("child_zip_ready",))?.is_truthy()? { "San sang" } else { "Chua" }
                ),
            )?;
            py_print(py, "----------------------------------------------------")?;
            py_print(py, "1. [Chế độ 1] Chạy đơn máy (Localhost 127.0.0.1) & Mở Web")?;
            py_print(py, "2. [Chế độ 2] Ghép đôi 2 máy LAN/VM — MÁY MẸ (Parent Host) & Mở Web")?;
            py_print(py, "3. [Chế độ 3] Máy Con — Mở trình cài Windows Service")?;
            py_print(py, "4. [Máy Mẹ] Đăng nhập tạo mã ghép đôi 8 ký tự / xem thiết bị")?;
            py_print(py, "5. [VM] Cài cố định Windows Service (install_child_agent.py --cli)")?;
            py_print(py, "6. [Điều khiển] Dừng Server đang chạy (hoặc gõ 'stop')")?;
            py_print(py, "7. [Đóng gói] Xuất gói OpenGuardKids-ChildPC.zip cho máy khác")?;
            py_print(py, "8. [Kiểm thử] Chạy pytest nhanh / toàn bộ bộ test")?;
            py_print(py, "0. Thoát (và tự dừng Server nếu đang chạy)")?;

            let choice: String = match input_fn.call1(("\nChọn chức năng (0-8, hoặc 'stop'): ",)) {
                Ok(v) => v.extract::<String>()?.trim().to_string(),
                Err(err)
                    if err.is_instance_of::<PyEOFError>(py) || err.is_instance_of::<PyKeyboardInterrupt>(py) =>
                {
                    return Ok(0);
                }
                Err(err) => return Err(err),
            };
            if choice == "0" {
                return Ok(0);
            }
            let step: PyResult<()> = (|| -> PyResult<()> {
                let p_cur = holder.get_item("proc")?.unwrap();
                match choice.as_str() {
                    "1" => {
                        mod_obj.call_method1("stop_server_process", (&p_cur,))?;
                        let kw = PyDict::new(py);
                        kw.set_item("open_browser", open_browser)?;
                        kw.set_item("root", &mod_root)?;
                        kw.set_item("log_fn", py.import("builtins")?.getattr("print")?)?;
                        let r = mod_obj.getattr("execute_mode_pipeline")?.call(("localhost",), Some(&kw))?;
                        holder.set_item("proc", r.get_item("proc")?)?;
                    }
                    "2" => {
                        mod_obj.call_method1("stop_server_process", (&p_cur,))?;
                        let cands: Vec<Bound<'_, PyAny>> = mod_obj.call_method1("detect_lan_candidates_safe", (&mod_root,))?.try_iter()?.collect::<PyResult<_>>()?;
                        let def_ip: String = if cands.is_empty() { "ogk-lab.local".to_string() } else { cands[0].get_item("ip")?.extract()? };
                        if !cands.is_empty() {
                            let s = cands.iter().map(|i| format!("{} ({})", i.get_item("ip").unwrap(), i.get_item("interface").unwrap())).collect::<Vec<_>>().join(", ");
                            py_print(py, format!("IP gợi ý: {s}"))?;
                        }
                        let raw: String = input_fn.call1((format!("Nhập IP/tên máy chủ [{def_ip}]: "),))?.extract()?;
                        let host = if raw.trim().is_empty() { def_ip } else { raw.trim().to_string() };
                        let kw = PyDict::new(py);
                        kw.set_item("host", host)?; kw.set_item("open_browser", open_browser)?;
                        kw.set_item("root", &mod_root)?; kw.set_item("log_fn", py.import("builtins")?.getattr("print")?)?;
                        let r = mod_obj.getattr("execute_mode_pipeline")?.call(("lan-parent",), Some(&kw))?;
                        holder.set_item("proc", r.get_item("proc")?)?;
                    }
                    "3" => {
                        let defs = mod_obj.call_method1("infer_server_trust_defaults", (&mod_root,))?;
                        let d_orig: String = defs.call_method1("get", ("origin", "https://localhost:8443"))?.extract()?;
                        let d_ca: String = defs.call_method1("get", ("ca_pem", ""))?.extract()?;
                        let dp: Vec<String> = defs.call_method1("get", ("pins", PyList::empty(py)))?.extract::<Option<Vec<String>>>()?.unwrap_or_default();
                        let d_pin = dp.first().map(|s| s.as_str()).unwrap_or("");
                        let orig_in: String = input_fn.call1((format!("URL Máy Mẹ [{d_orig}]: "),))?.extract()?;
                        let ca_in: String = input_fn.call1((format!("CA PEM [{d_ca}]: "),))?.extract()?;
                        let pin_in: String = input_fn.call1((format!("SPKI Pin [{d_pin}]: "),))?.extract()?;
                        let orig = if orig_in.trim().is_empty() { d_orig } else { orig_in.trim().to_string() };
                        let ca = if ca_in.trim().is_empty() { d_ca } else { ca_in.trim().to_string() };
                        let pin = if pin_in.trim().is_empty() { d_pin.to_string() } else { pin_in.trim().to_string() };
                        let kw = PyDict::new(py);
                        kw.set_item("host", orig)?;
                        kw.set_item("ca_pem", if ca.is_empty() { py.None() } else { path_cls.call1((ca,))?.unbind() })?;
                        if pin.is_empty() { kw.set_item("pins", PyList::empty(py))?; } else { kw.set_item("pins", vec![pin])?; }
                        kw.set_item("open_browser", open_browser)?;
                        kw.set_item("root", &mod_root)?;
                        kw.set_item("log_fn", py.import("builtins")?.getattr("print")?)?;
                        mod_obj.getattr("execute_mode_pipeline")?.call(("lan-child",), Some(&kw))?;
                    }
                    "4" => {
                        let defs = mod_obj.call_method1("infer_server_trust_defaults", (&mod_root,))?;
                        let d_orig: String = defs.call_method1("get", ("origin", "https://localhost:8443"))?.extract()?;
                        let d_ca: String = defs.call_method1("get", ("ca_pem", ""))?.extract()?;
                        let dp: Vec<String> = defs.call_method1("get", ("pins", PyList::empty(py)))?.extract::<Option<Vec<String>>>()?.unwrap_or_default();
                        let d_pin = dp.first().map(|s| s.as_str()).unwrap_or("");
                        let o_in: String = input_fn.call1((format!("Origin [{d_orig}]: "),))?.extract()?;
                        let p_in: String = input_fn.call1((format!("SPKI Pin [{d_pin}]: "),))?.extract()?;
                        let c_in: String = input_fn.call1((format!("CA PEM [{d_ca}]: "),))?.extract()?;
                        let u_in: String = input_fn.call1(("Tài khoản phụ huynh [demo.parent]: ",))?.extract()?;
                        let pw: String = py.import("getpass")?.getattr("getpass")?.call1(("Mật khẩu phụ huynh: ",))?.extract()?;
                        let otp: String = input_fn.call1(("TOTP (bỏ trống nếu không bật): ",))?.extract::<String>()?.trim().to_string();
                        let ca_s = if c_in.trim().is_empty() { d_ca } else { c_in.trim().to_string() };
                        let cl = mod_obj.getattr("PinnedParentClient")?.call1((
                            if o_in.trim().is_empty() { d_orig } else { o_in.trim().to_string() },
                            vec![if p_in.trim().is_empty() { d_pin.to_string() } else { p_in.trim().to_string() }],
                            if ca_s.is_empty() { py.None() } else { path_cls.call1((ca_s,))?.unbind() },
                        ))?;
                        cl.call_method1("login", (if u_in.trim().is_empty() { "demo.parent" } else { u_in.trim() }, pw, otp))?;
                        let kids: Vec<Bound<'_, PyAny>> = cl.call_method0("list_children")?.try_iter()?.collect::<PyResult<_>>()?;
                        for (idx, r) in kids.iter().enumerate() {
                            py_print(py, format!("  {}. {} ({})", idx + 1, r.get_item("nickname")?, r.get_item("id")?))?;
                        }
                        let pick_s: String = input_fn.call1(("Chọn hồ sơ [1]: ",))?.extract()?;
                        let pick = pick_s.trim().parse::<usize>().unwrap_or(1);
                        let kid = &kids[pick - 1];
                        let ok: String = input_fn.call1(("Xác nhận đồng ý privacy-v1? Nhập YES: ",))?.extract()?;
                        if ok.trim() == "YES" {
                            let ci_r = cl.call_method1("create_pairing_code", (kid.get_item("id")?,))?;
                            py_print(py, format!("[OK] Mã ghép đôi: {} (hết hạn {})", ci_r.get_item("code")?, ci_r.get_item("expires_at")?))?;
                        }
                        py_print(py, format!("Thiết bị: {}", cl.call_method1("list_devices", (kid.get_item("id")?,))?))?;
                    }
                    "5" => {
                        let inst_s: String = mod_obj.getattr("CHILD_INST_PY")?.str()?.extract()?;
                        let rkw = PyDict::new(py); rkw.set_item("cwd", mod_root.str()?)?; rkw.set_item("env", ci.call_method0("utf8_subprocess_env")?)?;
                        sub.getattr("run")?.call(([sys_exe.as_str(), inst_s.as_str(), "--cli"],), Some(&rkw))?;
                    }
                    "6" | "s" | "S" | "stop" | "STOP" => {
                        if mod_obj.call_method1("stop_server_process", (&p_cur,))?.is_truthy()? {
                            holder.set_item("proc", py.None())?;
                            py_print(py, "[OK] Đã dừng Server.")?;
                        } else {
                            py_print(py, "[THÔNG BÁO] Hiện không có Server nào đang chạy từ phiên CMD này.")?;
                        }
                    }
                    "7" => {
                        let cands: Vec<Bound<'_, PyAny>> = mod_obj.call_method1("detect_lan_candidates_safe", (&mod_root,))?.try_iter()?.collect::<PyResult<_>>()?;
                        let def_ip: String = if cands.is_empty() { "ogk-lab.local".to_string() } else { cands[0].get_item("ip")?.extract()? };
                        let h_in: String = input_fn.call1((format!("Xuất {zip_name} cho IP/tên [{def_ip}] (Enter để xuất, 'n' bỏ qua): "),))?.extract::<String>()?.trim().to_string();
                        if h_in.to_lowercase() != "n" {
                            let zkw = PyDict::new(py); zkw.set_item("root", &mod_root)?; zkw.set_item("lan_host", if h_in.is_empty() { def_ip } else { h_in })?;
                            let r = mod_obj.getattr("export_child_zip_package")?.call((), Some(&zkw))?;
                            py_print(py, format!("[OK] Đã xuất tại {} ({} tệp)", r.get_item("zip_path")?, r.get_item("files")?))?;
                        }
                    }
                    "8" => {
                        let sub_c: String = input_fn.call1(("Chọn: (1) Test nhanh, (2) Toàn bộ pytest: ",))?.extract::<String>()?.trim().to_string();
                        let vp_s: String = mod_obj.call_method1("ensure_venv_python", (&mod_root,))?.str()?.extract()?;
                        let rkw = PyDict::new(py); rkw.set_item("cwd", mod_root.str()?)?; rkw.set_item("env", ci.call_method0("utf8_subprocess_env")?)?;
                        if sub_c == "1" {
                            sub.getattr("run")?.call(([vp_s.as_str(), "-m", "pytest", "-q", "tests/test_child_installer.py"],), Some(&rkw))?;
                        } else if sub_c == "2" {
                            sub.getattr("run")?.call(([vp_s.as_str(), "-m", "pytest", "-v"],), Some(&rkw))?;
                        }
                    }
                    _ => py_print(py, "Lựa chọn không hợp lệ.")?,
                }
                Ok(())
            })();
            if let Err(err) = step {
                py_print(py, format!("[LOI] {}", err.value(py)))?;
            }
        }
    })();
    let _ = mod_obj.call_method1("stop_server_process", (holder.get_item("proc")?.unwrap(),));
    res
}

#[pyfunction]
pub fn cli_start_build_arg_parser(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let ap_kw = PyDict::new(py); ap_kw.set_item("description", mod_obj.getattr("__doc__")?)?;
    let parser = py.import("argparse")?.getattr("ArgumentParser")?.call((), Some(&ap_kw))?;
    let add = parser.getattr("add_argument")?;
    let modes = mod_obj.getattr("MODES")?;
    for (flag, help) in [
        ("--gui", "Mở giao diện điều khiển Tkinter (mặc định)."),
        ("--cli", "Mở menu dòng lệnh tương tác."),
        ("--demo-child", "Thử giao diện và bộ đếm với hồ sơ thử; không thực thi kiểm soát Windows."),
        ("--no-browser", "Không tự mở trình duyệt web."),
        ("--status", "In trạng thái hệ thống dạng JSON rồi thoát."),
    ] {
        let k = PyDict::new(py); k.set_item("action", "store_true")?; k.set_item("help", help)?;
        add.call((flag,), Some(&k))?;
    }
    for (flag, help) in [
        ("--panel", "Mở giao diện GUI/CLI với chế độ được chọn sẵn."),
        ("--mode", "Chạy thẳng phương thức ghép đôi (localhost, lan-parent, lan-child)."),
    ] {
        let k = PyDict::new(py); k.set_item("choices", &modes)?; k.set_item("help", help)?;
        add.call((flag,), Some(&k))?;
    }
    let kh = PyDict::new(py); kh.set_item("default", "")?; kh.set_item("help", "IP/hostname Máy Mẹ (cho lan-parent) hoặc URL Origin Máy Mẹ (cho lan-child).")?;
    add.call(("--host",), Some(&kh))?;
    let kp = PyDict::new(py); kp.set_item("type", py.import("builtins")?.getattr("int")?)?; kp.set_item("default", 8443)?; kp.set_item("help", "Cổng HTTPS (mặc định 8443).")?;
    add.call(("--port",), Some(&kp))?;
    let kca = PyDict::new(py); kca.set_item("help", "Đường dẫn tệp CA PEM (cho lan-child).")?;
    add.call(("--ca",), Some(&kca))?;
    let kpin = PyDict::new(py); kpin.set_item("action", "append")?; kpin.set_item("default", PyList::empty(py))?; kpin.set_item("help", "SPKI SHA-256 pin (cho lan-child).")?;
    add.call(("--pin",), Some(&kpin))?;
    Ok(parser.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, argv=None))]
pub fn cli_start_main(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    argv: Option<&Bound<'_, PyAny>>,
) -> PyResult<i32> {
    mod_obj.getattr("child_inst")?.call_method0("configure_utf8_console")?;
    let parser = mod_obj.call_method0("build_arg_parser")?;
    let args = match argv {
        Some(v) => parser.call_method1("parse_args", (v,))?,
        None => parser.call_method1("parse_args", (py.None(),))?,
    };
    let mod_root = mod_obj.getattr("ROOT")?;
    if args.getattr("status")?.is_truthy()? {
        let st = mod_obj.call_method1("collect_system_status", (&mod_root,))?;
        let jv = JsonVal::from_py(&st)?;
        let txt = py.detach(|| jv.to_json_pretty_string(2));
        py_print(py, txt)?;
        return Ok(0);
    }
    let demo_child = args.getattr("demo_child")?.is_truthy()?;
    let panel_val: Option<String> = args.getattr("panel")?.extract()?;
    if demo_child && (args.getattr("cli")?.is_truthy()? || !args.getattr("mode")?.is_none() || !matches!(panel_val.as_deref(), None | Some("lan-child"))) {
        parser.call_method1("error", ("--demo-child mở riêng giao diện mô phỏng Máy Con",))?;
    }
    let no_browser = args.getattr("no_browser")?.is_truthy()?;
    let mode_arg: Option<String> = args.getattr("mode")?.extract()?;
    if let Some(ref mode_s) = mode_arg {
        if !args.getattr("gui")?.is_truthy()? {
            let path_cls = py.import("pathlib")?.getattr("Path")?;
            let ca_a = args.getattr("ca")?;
            let ekw = PyDict::new(py);
            ekw.set_item("host", args.getattr("host")?)?;
            ekw.set_item("port", args.getattr("port")?)?;
            ekw.set_item("ca_pem", if ca_a.is_none() { py.None() } else { path_cls.call1((ca_a,))?.unbind() })?;
            ekw.set_item("pins", args.getattr("pin")?)?;
            ekw.set_item("open_browser", !no_browser)?;
            ekw.set_item("root", &mod_root)?;
            ekw.set_item("log_fn", py.import("builtins")?.getattr("print")?)?;
            let res = mod_obj.getattr("execute_mode_pipeline")?.call((mode_s,), Some(&ekw))?;
            let proc = res.call_method1("get", ("proc",))?;
            if !proc.is_none() {
                let ap = PyDict::new(py); ap.set_item("mod", mod_obj)?; ap.set_item("proc", &proc)?;
                let exit_cb = Py::new(py, StartCmd { kind: "atexit_stop_proc".to_string(), payload: ap.into_any().unbind() })?;
                py.import("atexit")?.call_method1("register", (exit_cb,))?;
                return mod_obj.call_method1("wait_for_server_in_cmd", (proc,))?.extract();
            }
            return res.call_method1("get", ("installer_exit_code", 0))?.extract();
        }
    }
    if args.getattr("cli")?.is_truthy()? {
        let kw = PyDict::new(py); kw.set_item("open_browser", !no_browser)?;
        return mod_obj.getattr("run_cli_menu")?.call((), Some(&kw))?.extract();
    }
    let selected_panel = if demo_child {
        "lan-child".to_string()
    } else if let Some(m) = mode_arg {
        m
    } else if let Some(p) = panel_val {
        p
    } else {
        "localhost".to_string()
    };
    let lkw = PyDict::new(py);
    lkw.set_item("initial_mode", selected_panel)?;
    lkw.set_item("auto_open_browser", !no_browser)?;
    lkw.set_item("demo_child", demo_child)?;
    match mod_obj.getattr("launch_gui")?.call((), Some(&lkw)) {
        Ok(v) => v.extract(),
        Err(err) => {
            if args.getattr("gui")?.is_truthy()? {
                return Err(err);
            }
            py_print(py, format!("[THÔNG BÁO] Không mở được giao diện đồ họa ({}); chuyển sang chế độ dòng lệnh.", err.value(py)))?;
            let ckw = PyDict::new(py); ckw.set_item("open_browser", !no_browser)?;
            mod_obj.getattr("run_cli_menu")?.call((), Some(&ckw))?.extract()
        }
    }
}
