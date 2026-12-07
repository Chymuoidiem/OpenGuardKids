use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pyo3::exceptions::{PyAttributeError, PyKeyboardInterrupt, PyOSError, PyRuntimeError, PySystemExit, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyTuple};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use crate::json_jcs::{parse_json_val_relaxed, JsonVal};
use crate::security::new_uuid_v4;

static CACHED_PRINT: OnceLock<Py<PyAny>> = OnceLock::new();

pub(crate) fn py_print(py: Python<'_>, text: impl AsRef<str>) -> PyResult<()> {
    let f = if let Some(c) = CACHED_PRINT.get() {
        c.bind(py).clone()
    } else {
        let obj = py.import("builtins")?.getattr("print")?;
        let _ = CACHED_PRINT.set(obj.clone().unbind());
        obj
    };
    f.call1((text.as_ref(),))?;
    Ok(())
}

#[pyclass]
pub struct GlobalsView {
    ns: Py<PyDict>,
}

#[pymethods]
impl GlobalsView {
    #[new]
    fn new(ns: Bound<'_, PyDict>) -> Self {
        Self { ns: ns.unbind() }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
        match self.ns.bind(py).get_item(name)? {
            Some(v) => Ok(v.unbind()),
            None => Err(PyAttributeError::new_err(name.to_string())),
        }
    }

    fn __setattr__(&self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        self.ns.bind(py).set_item(name, value)
    }
}

pub(crate) fn utf8_env(py: Python<'_>) -> PyResult<Py<PyDict>> {
    let os = py.import("os")?;
    let env = PyDict::new(py);
    env.call_method1("update", (os.getattr("environ")?,))?;
    env.set_item("PYTHONUTF8", "1")?;
    env.set_item("PYTHONIOENCODING", "utf-8")?;
    Ok(env.unbind())
}

pub(crate) fn nowin_flags(py: Python<'_>) -> PyResult<u32> {
    if !cfg!(windows) {
        return Ok(0);
    }
    let sub = py.import("subprocess")?;
    let flag: u32 = sub
        .getattr("CREATE_NO_WINDOW")
        .map(|v| v.extract().unwrap_or(0))
        .unwrap_or(0);
    Ok(flag)
}

pub(crate) fn encode_ps16(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    STANDARD.encode(bytes)
}

pub(crate) fn is_ip_private_str(ip_text: &str) -> Option<bool> {
    let addr: IpAddr = ip_text.parse().ok()?;
    Some(match addr {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    })
}

// ============================================================================
// Callback wrapper for launchers/scripts (serve_quiet, observe_f1_vm, etc.)
// ============================================================================

#[pyclass]
pub struct LauncherCmd {
    kind: String,
    payload: Py<PyAny>,
}

#[pymethods]
impl LauncherCmd {
    #[pyo3(signature = (*args, **kwargs))]
    fn __call__(
        &self,
        py: Python<'_>,
        args: &Bound<'_, PyTuple>,
        kwargs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyAny>> {
        match self.kind.as_str() {
            "proactor_conn_lost" => {
                let d = self.payload.bind(py);
                let orig = d.get_item("orig")?;
                let transport = args.get_item(0)?;
                let rest = PyTuple::new(py, args.iter().skip(1))?;
                let mut full_args = vec![transport.clone()];
                full_args.extend(rest.iter());
                match orig.call(
                    PyTuple::new(py, full_args)?,
                    kwargs,
                ) {
                    Ok(v) => Ok(v.unbind()),
                    Err(err) => {
                        let cre = py.import("builtins")?.getattr("ConnectionResetError")?;
                        if !err.is_instance(py, &cre) {
                            return Err(err);
                        }
                        let winerr: Option<i64> = err
                            .value(py)
                            .getattr("winerror")
                            .ok()
                            .and_then(|v| v.extract().ok())
                            .flatten();
                        if winerr != Some(10054) {
                            return Err(err);
                        }
                        if let Ok(sock) = transport.getattr("_sock") {
                            if !sock.is_none() {
                                let _ = sock.call_method0("close");
                                let _ = transport.setattr("_sock", py.None());
                            }
                        }
                        if let Ok(srv) = transport.getattr("_server") {
                            if !srv.is_none() {
                                if let Ok(det) = srv.getattr("_detach") {
                                    if det.is_callable() {
                                        let _ = det.call0();
                                    }
                                }
                                let _ = transport.setattr("_server", py.None());
                            }
                        }
                        Ok(py.None())
                    }
                }
            }
            "mf1_sample" => Ok(mf1_sample_dict(py)?.into_any()),
            "obs_wndproc" => {
                let obs = self.payload.bind(py);
                let hwnd = args.get_item(0)?;
                let msg = args.get_item(1)?;
                let wp = args.get_item(2)?;
                let lp = args.get_item(3)?;
                obs_wndproc(py, &obs, &hwnd, &msg, &wp, &lp)
            }
            "obs_poll" => {
                let obs = self.payload.bind(py);
                obs_poll(py, &obs)?;
                Ok(py.None())
            }
            "obs_start" => {
                let obs = self.payload.bind(py);
                obs_start(py, &obs)?;
                Ok(py.None())
            }
            "obs_event" => {
                let d = self.payload.bind(py);
                let obs = d.get_item("obs")?;
                let ev: String = d.get_item("ev")?.extract()?;
                obs_record(py, &obs, &ev, None, None)
            }
            "bm_policy_pred" => {
                let d = self.payload.bind(py);
                let api = d.get_item("api")?;
                let dev: String = d.get_item("device")?.extract()?;
                let ver: i64 = d.get_item("version")?.extract()?;
                let res = api.call1(("GET", format!("/devices/{dev}")))?;
                let item = res.get_item(1)?;
                let cur: i64 = if item.is_none() {
                    0
                } else {
                    item.call_method1("get", ("current_policy_version", 0i64))?.extract()?
                };
                Ok((cur >= ver).into_pyobject(py)?.to_owned().into_any().unbind())
            }
            "bm_cmd_pred" => {
                let d = self.payload.bind(py);
                let api = d.get_item("api")?;
                let st = d.get_item("state")?;
                let cid: String = d.get_item("cid")?.extract()?;
                let res = api.call1(("GET", format!("/commands/{cid}")))?;
                let body = res.get_item(1)?;
                if !body.is_none() {
                    st.call_method1("update", (body,))?;
                }
                let s_val: Option<String> = st.call_method1("get", ("status",))?.extract()?;
                let done = matches!(s_val.as_deref(), Some("applied" | "failed" | "expired"));
                Ok(done.into_pyobject(py)?.to_owned().into_any().unbind())
            }
            _ => Ok(py.None()),
        }
    }
}

// ============================================================================
// agent_bootstrap.py
// ============================================================================

#[pyfunction]
#[pyo3(signature = (argv=None))]
pub fn cli_agent_bootstrap_main(py: Python<'_>, argv: Option<Vec<String>>) -> PyResult<()> {
    let args = match argv {
        Some(v) => v,
        None => py
            .import("sys")?
            .getattr("argv")?
            .extract::<Vec<String>>()?,
    };
    let tail = args.get(1..).unwrap_or(&[]);
    if tail == ["service"] {
        py.import("agent.windows_service")?.call_method0("start")?;
        Ok(())
    } else if tail.len() == 3 && tail[0] == "tray" {
        let pid: i64 = tail[1]
            .parse()
            .map_err(|e| PyValueError::new_err(format!("invalid pid: {e}")))?;
        let key_bytes = py
            .import("builtins")?
            .getattr("bytes")?
            .call_method1("fromhex", (&tail[2],))?;
        py.import("agent.tray")?
            .call_method1("start", (pid, key_bytes))?;
        Ok(())
    } else if tail == ["authorize-uninstall"] {
        py.import("agent.uninstall")?.call_method0("authorize")?;
        Ok(())
    } else {
        Err(PySystemExit::new_err("Expected service, tray or authorize-uninstall"))
    }
}

// ============================================================================
// serve_quiet.py
// ============================================================================

#[pyfunction]
pub fn cli_patch_proactor_winerror_10054(py: Python<'_>) -> PyResult<()> {
    let sys_mod = py.import("sys")?;
    let plat: String = sys_mod.getattr("platform")?.extract()?;
    if plat != "win32" {
        return Ok(());
    }
    let transport_cls = py
        .import("asyncio.proactor_events")?
        .getattr("_ProactorBasePipeTransport")?;
    let orig = transport_cls.getattr("_call_connection_lost")?;
    let payload = PyDict::new(py);
    payload.set_item("orig", &orig)?;
    let cmd = Py::new(
        py,
        LauncherCmd {
            kind: "proactor_conn_lost".to_string(),
            payload: payload.into_any().unbind(),
        },
    )?;
    // Wrap in a real Python function so it acts as a bound-method descriptor on
    // `_ProactorBasePipeTransport` and supports writable metadata for `functools.wraps`.
    let ns = PyDict::new(py);
    ns.set_item("_ogk_cmd", cmd)?;
    let py_fn = py.eval(c"lambda *a, **kw: _ogk_cmd(*a, **kw)", Some(&ns), None)?;
    let functools = py.import("functools")?;
    let wrapped = functools.getattr("wraps")?.call1((orig,))?.call1((py_fn,))?;
    transport_cls.setattr("_call_connection_lost", wrapped)?;
    Ok(())
}

#[pyfunction]
pub fn cli_serve_quiet_main(py: Python<'_>) -> PyResult<()> {
    cli_patch_proactor_winerror_10054(py)?;
    let runpy = py.import("runpy")?;
    let asyncio = py.import("asyncio")?;
    let cancelled = asyncio.getattr("CancelledError")?;
    let kw = PyDict::new(py);
    kw.set_item("run_name", "__main__")?;
    kw.set_item("alter_sys", true)?;
    match runpy.getattr("run_module")?.call(("server.app.serve",), Some(&kw)) {
        Ok(_) => Ok(()),
        Err(err)
            if err.is_instance_of::<PyKeyboardInterrupt>(py) || err.is_instance(py, &cancelled) =>
        {
            let sys_mod = py.import("sys")?;
            let out = sys_mod.getattr("stdout")?;
            out.call_method1("write", ("\n[OK] Da dung OpenGuard Kids Server.\n",))?;
            out.call_method0("flush")?;
            Err(PySystemExit::new_err(0))
        }
        Err(err) => Err(err),
    }
}

// ============================================================================
// run_openguardkids.py
// ============================================================================

#[pyfunction]
pub fn cli_rog_get_venv_python(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let base: PathBuf = mod_obj.getattr("BASE_DIR")?.extract()?;
    let os_name: String = py.import("os")?.getattr("name")?.extract()?;
    let rel = if os_name == "nt" {
        base.join(".venv").join("Scripts").join("python.exe")
    } else {
        base.join(".venv").join("bin").join("python")
    };
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    Ok(path_cls.call1((rel.to_string_lossy().as_ref(),))?.unbind())
}

#[pyfunction]
pub fn cli_rog_find_launcher_bat(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let base = mod_obj.getattr("BASE_DIR")?;
    for entry in base.call_method1("glob", ("*.bat",))?.try_iter()? {
        let bat = entry?;
        let kw = PyDict::new(py);
        kw.set_item("encoding", "utf-8")?;
        kw.set_item("errors", "ignore")?;
        if let Ok(content) = bat.getattr("read_text")?.call((), Some(&kw)) {
            if content.extract::<String>()?.to_lowercase().contains("run_app.ps1") {
                return Ok(bat.unbind());
            }
        }
    }
    Ok(py.None())
}

#[pyfunction]
pub fn cli_rog_check_required_files(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<()> {
    let base: PathBuf = mod_obj.getattr("BASE_DIR")?.extract()?;
    let ps1: PathBuf = mod_obj.getattr("PS1_FILE")?.extract()?;
    if !base.join("pyproject.toml").exists() || !base.join("alembic.ini").exists() {
        py_print(py, "[LỖI] Hãy đặt file này ngay trong thư mục gốc dự án (cùng cấp pyproject.toml).")?;
        return Err(PySystemExit::new_err(1));
    }
    if !ps1.exists() {
        let name = ps1.file_name().and_then(|n| n.to_str()).unwrap_or("run_app.ps1");
        py_print(py, format!("[LỖI] Không tìm thấy file '{name}' trong thư mục dự án."))?;
        return Err(PySystemExit::new_err(1));
    }
    Ok(())
}

#[pyfunction]
pub fn cli_rog_ensure_uv_command(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let shutil = py.import("shutil")?;
    if !shutil.call_method1("which", ("uv",))?.is_none() {
        return Ok(PyList::new(py, ["uv"])?.into_any().unbind());
    }
    let sys_mod = py.import("sys")?;
    let exe: String = sys_mod.getattr("executable")?.extract()?;
    let base = mod_obj.getattr("BASE_DIR")?;
    let sub = mod_obj.getattr("subprocess")?;
    let utf8_e = mod_obj.call_method0("utf8_subprocess_env")?;
    let devnull = sub.getattr("DEVNULL")?;

    let kw = PyDict::new(py);
    kw.set_item("cwd", &base)?;
    kw.set_item("env", &utf8_e)?;
    kw.set_item("stdout", &devnull)?;
    kw.set_item("stderr", &devnull)?;
    let chk = sub
        .getattr("run")?
        .call(([exe.as_str(), "-m", "uv", "--version"],), Some(&kw))?;
    if chk.getattr("returncode")?.extract::<i32>()? == 0 {
        return Ok(PyList::new(py, [exe.as_str(), "-m", "uv"])?.into_any().unbind());
    }
    let ver_info = sys_mod.getattr("version_info")?;
    let major: u32 = ver_info.get_item(0)?.extract()?;
    let minor: u32 = ver_info.get_item(1)?.extract()?;
    if (major, minor) < (3, 11) {
        py_print(py, format!("[LỖI] Đang dùng Python {major}.{minor}, nhưng dự án yêu cầu Python 3.11 trở lên."))?;
        return Ok(py.None());
    }
    py_print(py, "\n>>> Chưa tìm thấy 'uv'. Đang tự động cài đặt 'uv' bằng pip...")?;
    let kw2 = PyDict::new(py);
    kw2.set_item("cwd", &base)?;
    kw2.set_item("env", &utf8_e)?;
    let inst = sub
        .getattr("run")?
        .call(([exe.as_str(), "-m", "pip", "install", "uv"],), Some(&kw2))?;
    if inst.getattr("returncode")?.extract::<i32>()? != 0 {
        py_print(py, "[LỖI] Không thể cài 'uv' bằng pip. Hãy kiểm tra kết nối Internet rồi thử lại.")?;
        return Ok(py.None());
    }
    py_print(py, "[OK] Đã cài xong 'uv'.")?;
    Ok(PyList::new(py, [exe.as_str(), "-m", "uv"])?.into_any().unbind())
}

#[pyfunction]
pub fn cli_rog_launch_via_scripts(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<()> {
    let base = mod_obj.getattr("BASE_DIR")?;
    let ps1 = mod_obj.getattr("PS1_FILE")?;
    let ps1_str: String = ps1.str()?.extract()?;
    let ps1_name: String = ps1.getattr("name")?.extract()?;
    let bat = mod_obj.call_method0("find_launcher_bat")?;
    let cmd = if !bat.is_none() {
        let bat_str: String = bat.str()?.extract()?;
        let bat_name: String = bat.getattr("name")?.extract()?;
        py_print(py, format!("\n>>> Đang chạy qua launcher: {bat_name} -> {ps1_name}"))?;
        PyList::new(py, ["cmd.exe", "/c", &bat_str])?
    } else {
        py_print(py, format!("\n>>> Không thấy file .bat, chạy trực tiếp: {ps1_name}"))?;
        PyList::new(
            py,
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", &ps1_str],
        )?
    };
    let sub = mod_obj.getattr("subprocess")?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", &base)?;
    kw.set_item("env", mod_obj.call_method0("utf8_subprocess_env")?)?;
    match sub.getattr("run")?.call((cmd,), Some(&kw)) {
        Ok(res) => {
            let rc: i32 = res.getattr("returncode")?.extract()?;
            if rc != 0 {
                py_print(py, format!("\n[THÔNG BÁO] Tiến trình kết thúc với mã: {rc}"))?;
            }
            Ok(())
        }
        Err(err) if err.is_instance_of::<PyKeyboardInterrupt>(py) => {
            py_print(py, "\n[OK] Đã dừng chương trình.")?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn cli_rog_run_pytest_suite(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<()> {
    let venv_py = mod_obj.call_method0("get_venv_python")?;
    let base = mod_obj.getattr("BASE_DIR")?;
    let sub = mod_obj.getattr("subprocess")?;
    let utf8_e = mod_obj.call_method0("utf8_subprocess_env")?;
    if !venv_py.call_method0("exists")?.is_truthy()? {
        let uv_cmd = mod_obj.call_method0("ensure_uv_command")?;
        if uv_cmd.is_none() {
            return Ok(());
        }
        py_print(py, "\n>>> Chưa có .venv, đang đồng bộ thư viện bằng uv sync...")?;
        let sync_args: Vec<String> = uv_cmd.extract::<Vec<String>>()?.into_iter()
            .chain(["sync".to_string(), "--locked".to_string(), "--no-install-project".to_string()])
            .collect();
        let kw = PyDict::new(py);
        kw.set_item("cwd", &base)?;
        kw.set_item("env", &utf8_e)?;
        let sync_res = sub.getattr("run")?.call((sync_args,), Some(&kw))?;
        if sync_res.getattr("returncode")?.extract::<i32>()? != 0 {
            py_print(py, "[LỖI] Không thể đồng bộ thư viện vào .venv.")?;
            return Ok(());
        }
        if !venv_py.call_method0("exists")?.is_truthy()? {
            py_print(py, format!("[LỖI] Không tìm thấy Python tại {} sau khi đồng bộ.", venv_py.str()?))?;
            return Ok(());
        }
    }
    py_print(py, "\n>>> Đang chạy toàn bộ bộ kiểm thử pytest (-v để hiện từng bài test)...")?;
    let vpy_str: String = venv_py.str()?.extract()?;
    let kw2 = PyDict::new(py);
    kw2.set_item("cwd", &base)?;
    kw2.set_item("env", &utf8_e)?;
    match sub
        .getattr("run")?
        .call(([vpy_str.as_str(), "-m", "pytest", "-v"],), Some(&kw2))
    {
        Ok(res) => {
            let rc: i32 = res.getattr("returncode")?.extract()?;
            if rc == 0 {
                py_print(py, "\n[OK] Toàn bộ bộ kiểm thử pytest đã đạt.")?;
            } else {
                py_print(py, format!("\n[CẢNH BÁO] pytest kết thúc với mã {rc}. Xem chi tiết lỗi phía trên."))?;
            }
            Ok(())
        }
        Err(err) if err.is_instance_of::<PyKeyboardInterrupt>(py) => {
            py_print(py, "\n[OK] Đã dừng chạy kiểm thử.")?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn cli_rog_main(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<()> {
    mod_obj.call_method0("configure_utf8_console")?;
    mod_obj.call_method0("check_required_files")?;
    let input_fn = py.import("builtins")?.getattr("input")?;
    loop {
        py_print(py, "\n====================================================")?;
        py_print(py, "      OPENGUARD KIDS - TRÌNH ĐIỀU KHIỂN PYTHON      ")?;
        py_print(py, "====================================================")?;
        py_print(py, "1. Khởi chạy Server & tự động mở Web Dashboard (dùng .bat + run_app.ps1)")?;
        py_print(py, "2. Chạy toàn bộ bộ kiểm thử tự động (pytest -v)")?;
        py_print(py, "3. Chạy kiểm thử trước, sau đó tự mở Web Dashboard")?;
        py_print(py, "0. Thoát")?;
        let choice: String = input_fn
            .call1(("\nChọn chức năng (0-3): ",))?
            .extract::<String>()?
            .trim()
            .to_string();
        match choice.as_str() {
            "1" => {
                mod_obj.call_method0("launch_via_scripts")?;
            }
            "2" => {
                mod_obj.call_method0("run_pytest_suite")?;
            }
            "3" => {
                mod_obj.call_method0("run_pytest_suite")?;
                mod_obj.call_method0("launch_via_scripts")?;
            }
            "0" => {
                py_print(py, "Đã thoát.")?;
                break;
            }
            _ => py_print(py, "Lựa chọn không hợp lệ, hãy nhập 0, 1, 2 hoặc 3.")?,
        }
    }
    Ok(())
}

// ============================================================================
// run_lan_server.py
// ============================================================================

#[pyfunction]
pub fn cli_lan_is_virtual_or_vpn(name: &str, ip_text: &str) -> bool {
    let lowered = name.to_lowercase();
    const TAGS: [&str; 14] = [
        "virtualbox",
        "vmware",
        "vethernet",
        "hyper-v",
        "wsl",
        "loopback",
        "vpn",
        "radmin",
        "hamachi",
        "zerotier",
        "tailscale",
        "wireguard",
        "tap-",
        "tun",
    ];
    if TAGS.iter().any(|t| lowered.contains(t)) {
        return true;
    }
    match is_ip_private_str(ip_text) {
        Some(is_priv) => !is_priv,
        None => false,
    }
}

#[pyfunction]
pub fn cli_lan_detect_local_ipv4_candidates(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Vec<Py<PyDict>>> {
    let mut rows_vec: Vec<(String, String)> = Vec::new();
    let plat: String = py.import("sys")?.getattr("platform")?.extract()?;
    if plat == "win32" {
        let script = concat!(
            "$__ogkUtf8 = New-Object System.Text.UTF8Encoding($false); ",
            "try { [Console]::OutputEncoding = $__ogkUtf8 } catch {}; ",
            "$OutputEncoding = $__ogkUtf8; ",
            "$up = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }; ",
            "$aliases = @{}; foreach ($a in $up) { $aliases[$a.ifIndex] = $a.Name }; ",
            "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ",
            "Where-Object { $aliases.ContainsKey($_.InterfaceIndex) -and ",
            "$_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ",
            "ForEach-Object { [pscustomobject]@{ interface=$aliases[$_.InterfaceIndex]; ip=$_.IPAddress } } | ",
            "ConvertTo-Json -Compress"
        );
        let enc = mod_obj.call_method1("encode_ps_command", (script,))?.extract::<String>()?;
        let sub = mod_obj.getattr("subprocess")?;
        let kw = PyDict::new(py);
        kw.set_item("env", mod_obj.call_method0("utf8_subprocess_env")?)?;
        kw.set_item("capture_output", true)?;
        kw.set_item("text", true)?;
        kw.set_item("encoding", "utf-8")?;
        kw.set_item("errors", "replace")?;
        kw.set_item("timeout", 10)?;
        kw.set_item("creationflags", mod_obj.call_method0("nowin_creationflags")?)?;
        let proc = sub.getattr("run")?.call(
            (["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc.as_str()],),
            Some(&kw),
        )?;
        let rc: i32 = proc.getattr("returncode")?.extract()?;
        let stdout: String = proc.getattr("stdout")?.extract()?;
        if rc == 0 && !stdout.trim().is_empty() {
            let trimmed = stdout.trim().to_string();
            if let Ok(jv) = py.detach(move || parse_json_val_relaxed(trimmed.as_bytes())) {
                let parsed = jv.to_py(py)?.into_bound(py);
                let items: Vec<Bound<'_, PyAny>> = if parsed.is_instance_of::<PyList>() {
                    parsed.try_iter()?.collect::<PyResult<Vec<_>>>()?
                } else {
                    vec![parsed]
                };
                for item in items {
                    if item.is_instance_of::<PyDict>() {
                        let ip = item
                            .call_method1("get", ("ip", ""))?
                            .extract::<Option<String>>()?
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        let iface_raw = item
                            .call_method1("get", ("interface", ""))?
                            .extract::<Option<String>>()?
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        let iface = if iface_raw.is_empty() {
                            "Network".to_string()
                        } else {
                            iface_raw
                        };
                        if !ip.is_empty() {
                            rows_vec.push((iface, ip));
                        }
                    }
                }
            }
        }
    }
    if rows_vec.is_empty() {
        let sock = py.import("socket")?;
        let mut seen: HashSet<String> = HashSet::new();
        if let Ok(hn) = sock.call_method0("gethostname") {
            if let Ok(infos) = sock.call_method1("getaddrinfo", (hn, py.None(), sock.getattr("AF_INET")?)) {
                for info_r in infos.try_iter()? {
                    let info = info_r?;
                    let ip: String = info.get_item(4)?.get_item(0)?.extract()?;
                    if !ip.starts_with("127.") && !ip.starts_with("169.254.") && seen.insert(ip.clone()) {
                        rows_vec.push(("Host IPv4".to_string(), ip));
                    }
                }
            }
        }
    }
    rows_vec.sort_by(|a, b| {
        let va = cli_lan_is_virtual_or_vpn(&a.0, &a.1);
        let vb = cli_lan_is_virtual_or_vpn(&b.0, &b.1);
        va.cmp(&vb)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
            .then_with(|| a.1.cmp(&b.1))
    });
    let mut seen_ips: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (iface, ip) in rows_vec {
        if seen_ips.insert(ip.clone()) {
            let d = PyDict::new(py);
            d.set_item("interface", iface)?;
            d.set_item("ip", ip)?;
            out.push(d.unbind());
        }
    }
    Ok(out)
}

#[pyfunction]
pub fn cli_lan_normalize_public_host(raw: &str) -> PyResult<String> {
    let host = raw.trim();
    if host.is_empty() {
        return Err(PyValueError::new_err(
            "Hãy nhập IP LAN hoặc tên máy chủ (ví dụ: 192.168.1.15 hoặc ogk-lab.local).",
        ));
    }
    if host.contains("://")
        || host
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#' | '@' | ' '))
    {
        return Err(PyValueError::new_err(
            "Chỉ nhập IP hoặc tên máy chủ, không kèm https://, cổng hay đường dẫn.",
        ));
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    if stripped.contains('%') {
        if let Ok(_) = stripped.split('%').next().unwrap_or("").parse::<std::net::Ipv6Addr>() {
            return Err(PyValueError::new_err(
                "Hãy dùng địa chỉ IPv6 không kèm mã giao diện hoặc nhập tên máy chủ.",
            ));
        }
    }
    if let Ok(addr) = stripped.parse::<IpAddr>() {
        if addr.is_unspecified() {
            return Err(PyValueError::new_err(
                "Không thể dùng địa chỉ 0.0.0.0 / :: làm địa chỉ kết nối cho máy trẻ.",
            ));
        }
        return Ok(addr.to_string());
    }
    if host.contains(':') {
        return Err(PyValueError::new_err(
            "Tên máy chủ không được chứa dấu ':' (cổng cấu hình riêng).",
        ));
    }
    if host == "0.0.0.0" {
        return Err(PyValueError::new_err(
            "Không thể dùng 0.0.0.0 làm địa chỉ kết nối cho máy trẻ.",
        ));
    }
    Ok(host.to_lowercase())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, public_host, port=8443))]
pub fn cli_lan_build_lan_origin(
    _py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    public_host: &str,
    port: i64,
) -> PyResult<String> {
    if !(1..=65535).contains(&port) {
        return Err(PyValueError::new_err("Cổng phải nằm trong khoảng 1–65535."));
    }
    let normalized = cli_lan_normalize_public_host(public_host)?;
    let host_part = match normalized.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => normalized,
    };
    let origin = if port == 443 {
        format!("https://{host_part}")
    } else {
        format!("https://{host_part}:{port}")
    };
    mod_obj
        .call_method1("validate_origin", (origin,))?
        .extract()
}

#[pyfunction]
pub fn cli_lan_san_key(value: &str) -> String {
    match value.parse::<IpAddr>() {
        Ok(addr) => format!("ip:{addr}"),
        Err(_) => format!("dns:{}", value.to_lowercase()),
    }
}

#[pyfunction]
pub fn cli_lan_cert_covers_sans(
    py: Python<'_>,
    cert_path: &Bound<'_, PyAny>,
    expected_sans: Vec<String>,
) -> PyResult<bool> {
    let raw = match cert_path.call_method0("read_bytes") {
        Ok(b) => b,
        Err(_) => return Ok(false),
    };
    let x509 = py.import("cryptography.x509")?;
    let cert = match x509.call_method1("load_pem_x509_certificate", (raw,)) {
        Ok(c) => c,
        Err(_) => return Ok(false),
    };
    let san_cls = x509.getattr("SubjectAlternativeName")?;
    let san_ext = match cert
        .getattr("extensions")?
        .call_method1("get_extension_for_class", (san_cls,))
    {
        Ok(e) => e.getattr("value")?,
        Err(_) => return Ok(false),
    };
    let dt_mod = py.import("datetime")?;
    let now_utc = dt_mod
        .getattr("datetime")?
        .call_method1("now", (dt_mod.getattr("timezone")?.getattr("utc")?,))?;
    let day_delta = dt_mod.getattr("timedelta")?.call1((1,))?;
    let cutoff = now_utc.call_method1("__add__", (day_delta,))?;
    if cert.getattr("not_valid_after_utc")?.le(&cutoff)? {
        return Ok(false);
    }
    let mut present: HashSet<String> = HashSet::new();
    for name_r in san_ext
        .call_method1("get_values_for_type", (x509.getattr("DNSName")?,))?
        .try_iter()?
    {
        let s: String = name_r?.extract()?;
        present.insert(format!("dns:{}", s.to_lowercase()));
    }
    for ip_r in san_ext
        .call_method1("get_values_for_type", (x509.getattr("IPAddress")?,))?
        .try_iter()?
    {
        let s: String = ip_r?.str()?.extract()?;
        present.insert(format!("ip:{s}"));
    }
    Ok(expected_sans
        .iter()
        .all(|item| present.contains(&cli_lan_san_key(item))))
}

#[pyfunction]
#[pyo3(signature = (mod_obj, public_host, *, ca_path, cert_path, key_path))]
pub fn cli_lan_ensure_lan_certificates(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    public_host: &str,
    ca_path: &Bound<'_, PyAny>,
    cert_path: &Bound<'_, PyAny>,
    key_path: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let normalized = cli_lan_normalize_public_host(public_host)?;
    let mut req: Vec<String> = Vec::new();
    for cand in ["localhost", "127.0.0.1", normalized.as_str()] {
        if !req.iter().any(|x| x == cand) {
            req.push(cand.to_string());
        }
    }
    let req_tup = PyTuple::new(py, &req)?;
    let reuse = ca_path.call_method0("is_file")?.is_truthy()?
        && cert_path.call_method0("is_file")?.is_truthy()?
        && key_path.call_method0("is_file")?.is_truthy()?
        && mod_obj
            .call_method1("cert_covers_sans", (cert_path, &req_tup))?
            .is_truthy()?;
    if reuse {
        let out = PyDict::new(py);
        out.set_item("pin", mod_obj.call_method1("spki_pin_from_cert_file", (cert_path,))?)?;
        out.set_item("reused", true)?;
        out.set_item("sans", req_tup)?;
        return Ok(out.unbind());
    }
    let trustme = py.import("trustme")?;
    let ca = trustme.call_method0("CA")?;
    let leaf = ca.getattr("issue_cert")?.call(req_tup.clone(), None)?;
    for p in [ca_path, cert_path, key_path] {
        let kw = PyDict::new(py);
        kw.set_item("parents", true)?;
        kw.set_item("exist_ok", true)?;
        p.getattr("parent")?.getattr("mkdir")?.call((), Some(&kw))?;
    }
    ca.getattr("cert_pem")?.call_method1("write_to_path", (ca_path,))?;
    leaf.getattr("cert_chain_pems")?
        .get_item(0)?
        .call_method1("write_to_path", (cert_path,))?;
    leaf.getattr("private_key_pem")?
        .call_method1("write_to_path", (key_path,))?;
    let out = PyDict::new(py);
    out.set_item("pin", mod_obj.call_method1("spki_pin_from_cert_file", (cert_path,))?)?;
    out.set_item("reused", false)?;
    out.set_item("sans", req_tup)?;
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, public_host, *, port=8443, root=None, export_dir=None))]
pub fn cli_lan_prepare_lan_environment(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    public_host: &str,
    port: i64,
    root: Option<&Bound<'_, PyAny>>,
    export_dir: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let origin = cli_lan_build_lan_origin(py, mod_obj, public_host, port)?;
    let normalized = cli_lan_normalize_public_host(public_host)?;
    let root_obj = match root {
        Some(r) if !r.is_none() => r.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let mod_root = mod_obj.getattr("ROOT")?;
    let ca_path = root_obj.call_method1("joinpath", (mod_obj.getattr("DEFAULT_CA_NAME")?,))?;
    let cert_path = root_obj.call_method1("joinpath", (mod_obj.getattr("DEFAULT_CERT_NAME")?,))?;
    let key_path = root_obj.call_method1("joinpath", (mod_obj.getattr("DEFAULT_KEY_NAME")?,))?;
    let cert_kw = PyDict::new(py);
    cert_kw.set_item("ca_path", &ca_path)?;
    cert_kw.set_item("cert_path", &cert_path)?;
    cert_kw.set_item("key_path", &key_path)?;
    let cert_info = mod_obj
        .getattr("ensure_lan_certificates")?
        .call((&normalized,), Some(&cert_kw))?;
    let pin = cert_info.get_item("pin")?;

    let bundle_info = match export_dir {
        Some(ed) if !ed.is_none() => {
            let bkw = PyDict::new(py);
            bkw.set_item("origin", &origin)?;
            bkw.set_item("pins", PyList::new(py, [&pin])?)?;
            bkw.set_item("ca_pem", &ca_path)?;
            bkw.set_item("cert_pem", &cert_path)?;
            bkw.set_item("source_root", &mod_root)?;
            bkw.set_item("overwrite", true)?;
            Some(mod_obj.getattr("export_child_bundle")?.call((ed,), Some(&bkw))?)
        }
        _ => None,
    };

    let listen_host = if normalized.contains(':') { "::" } else { "0.0.0.0" };
    let out = PyDict::new(py);
    out.set_item("origin", origin)?;
    out.set_item("public_host", normalized)?;
    out.set_item("listen_host", listen_host)?;
    out.set_item("port", port)?;
    out.set_item("pin", pin)?;
    out.set_item("reused_cert", cert_info.get_item("reused")?)?;
    let sans_list: Vec<Bound<'_, PyAny>> = cert_info
        .get_item("sans")?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    out.set_item("sans", PyList::new(py, sans_list)?)?;
    out.set_item("ca_path", ca_path.str()?)?;
    out.set_item("cert_path", cert_path.str()?)?;
    out.set_item("key_path", key_path.str()?)?;
    match bundle_info {
        Some(bi) => {
            out.set_item("export_dir", bi.get_item("destination")?)?;
            out.set_item("bundle_files", bi.get_item("files")?)?;
        }
        None => {
            out.set_item("export_dir", py.None())?;
            out.set_item("bundle_files", 0)?;
        }
    }
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, info, *, root=None, no_browser=false))]
pub fn cli_lan_build_run_app_ps_args(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    info: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
    no_browser: bool,
) -> PyResult<Vec<String>> {
    let root_obj = match root {
        Some(r) if !r.is_none() => r.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let ps_script: String = root_obj.call_method1("joinpath", ("run_app.ps1",))?.str()?.extract()?;
    let mut args = vec![
        "powershell.exe".to_string(),
        "-NoProfile".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-File".to_string(),
        ps_script,
        "-ListenHost".to_string(),
        info.get_item("listen_host")?.extract()?,
        "-Port".to_string(),
        info.get_item("port")?.str()?.extract()?,
        "-PublicHost".to_string(),
        info.get_item("public_host")?.extract()?,
        "-CertFile".to_string(),
        info.get_item("cert_path")?.extract()?,
        "-KeyFilePem".to_string(),
        info.get_item("key_path")?.extract()?,
        "-CaFile".to_string(),
        info.get_item("ca_path")?.extract()?,
        "-SkipCertGen".to_string(),
    ];
    if no_browser {
        args.push("-NoBrowser".to_string());
    }
    let _ = py;
    Ok(args)
}

#[pyfunction]
#[pyo3(signature = (port=8443))]
pub fn cli_lan_firewall_hint_command(port: i64) -> String {
    format!(
        "New-NetFirewallRule -DisplayName 'OpenGuard Kids Lab HTTPS ({port})' -Direction Inbound -Protocol TCP -LocalPort {port} -Profile Domain,Private -RemoteAddress LocalSubnet -Action Allow"
    )
}

#[pyfunction]
pub fn cli_lan_interactive_options(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let candidates = mod_obj.call_method0("detect_local_ipv4_candidates")?;
    let cvec: Vec<Bound<'_, PyAny>> = candidates.try_iter()?.collect::<PyResult<_>>()?;
    let def_port: i64 = mod_obj.getattr("DEFAULT_PORT")?.extract()?;
    let def_export = mod_obj.getattr("DEFAULT_EXPORT_DIR")?;
    let input_fn = py.import("builtins")?.getattr("input")?;

    py_print(py, "\n====================================================")?;
    py_print(py, "   OPENGUARD KIDS - KHOI CHAY SERVER QUA LAN / VM   ")?;
    py_print(py, "====================================================")?;
    let (default_host, prompt) = if !cvec.is_empty() {
        py_print(py, "Các địa chỉ IPv4 phát hiện được trên máy chủ:")?;
        for (idx, item) in cvec.iter().enumerate() {
            let ip: String = item.get_item("ip")?.extract()?;
            let iface: String = item.get_item("interface")?.extract()?;
            py_print(py, format!("  {}. {}  ({})", idx + 1, ip, iface))?;
        }
        let d_host: String = cvec[0].get_item("ip")?.extract()?;
        let p = format!("Chọn số thứ tự (1-{}) hoặc nhập IP/tên máy chủ [{d_host}]: ", cvec.len());
        (d_host, p)
    } else {
        let d_host = "ogk-lab.local".to_string();
        let p = format!("Nhập IP LAN hoặc tên máy chủ (VD 192.168.1.15 / ogk-lab.local) [{d_host}]: ");
        (d_host, p)
    };

    let public_host = loop {
        let raw: String = input_fn.call1((&prompt,))?.extract::<String>()?.trim().to_string();
        let chosen_raw = if raw.is_empty() {
            default_host.clone()
        } else if raw.chars().all(|c| c.is_ascii_digit()) {
            let idx = raw.parse::<usize>().unwrap_or(0);
            if (1..=cvec.len()).contains(&idx) {
                cvec[idx - 1].get_item("ip")?.extract()?
            } else {
                raw
            }
        } else {
            raw
        };
        match cli_lan_normalize_public_host(&chosen_raw) {
            Ok(h) => break h,
            Err(e) => py_print(py, format!("[LOI] {}", e.value(py)))?,
        }
    };

    let port_val = loop {
        let port_raw: String = input_fn
            .call1((format!("Cổng HTTPS [{def_port}]: "),))?
            .extract::<String>()?
            .trim()
            .to_string();
        let pv: i64 = if port_raw.is_empty() {
            def_port
        } else if port_raw.chars().all(|c| c.is_ascii_digit()) {
            port_raw.parse().unwrap_or(-1)
        } else {
            -1
        };
        match cli_lan_build_lan_origin(py, mod_obj, &public_host, pv) {
            Ok(_) => break pv,
            Err(e) => py_print(py, format!("[LOI] {}", e.value(py)))?,
        }
    };

    let exp_name: String = def_export.getattr("name")?.extract()?;
    let exp_ans: String = input_fn
        .call1((format!("Xuất/cập nhật gói cài đặt sạch cho máy trẻ tại '{exp_name}'? [Y/n]: "),))?
        .extract::<String>()?
        .trim()
        .to_lowercase();
    let export_dir = if matches!(exp_ans.as_str(), "n" | "no" | "k" | "khong") {
        py.None()
    } else {
        def_export.unbind()
    };
    Ok((public_host, port_val, export_dir).into_pyobject(py)?.into_any().unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, argv=None))]
pub fn cli_lan_main(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    argv: Option<&Bound<'_, PyAny>>,
) -> PyResult<i32> {
    mod_obj.call_method0("configure_utf8_console")?;
    let def_port: i64 = mod_obj.getattr("DEFAULT_PORT")?.extract()?;
    let def_export = mod_obj.getattr("DEFAULT_EXPORT_DIR")?;
    let mod_root = mod_obj.getattr("ROOT")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;

    let ap_kw = PyDict::new(py);
    ap_kw.set_item("description", mod_obj.getattr("__doc__")?)?;
    let parser = py.import("argparse")?.getattr("ArgumentParser")?.call((), Some(&ap_kw))?;
    let add_arg = parser.getattr("add_argument")?;

    let k1 = PyDict::new(py);
    k1.set_item("help", "IP LAN hoặc tên máy chủ để máy trẻ kết nối (VD 192.168.1.15).")?;
    add_arg.call(("--host",), Some(&k1))?;

    let k2 = PyDict::new(py);
    k2.set_item("type", py.import("builtins")?.getattr("int")?)?;
    k2.set_item("default", def_port)?;
    k2.set_item("help", "Cổng HTTPS (mặc định 8443).")?;
    add_arg.call(("--port",), Some(&k2))?;

    let k3 = PyDict::new(py);
    k3.set_item("help", "Thư mục đích chứa gói cài đặt sạch cho máy trẻ.")?;
    add_arg.call(("--export-dir",), Some(&k3))?;

    for (flag, help) in [
        ("--no-export", "Không xuất gói cài đặt cho máy trẻ."),
        ("--prepare-only", "Chỉ tạo chứng chỉ/gói cài đặt rồi thoát (không bật server)."),
        ("--no-browser", "Không tự mở trình duyệt trên máy chủ."),
    ] {
        let kf = PyDict::new(py);
        kf.set_item("action", "store_true")?;
        kf.set_item("help", help)?;
        add_arg.call((flag,), Some(&kf))?;
    }

    let args = match argv {
        Some(v) => parser.call_method1("parse_args", (v,))?,
        None => parser.call_method1("parse_args", (py.None(),))?,
    };
    let host_arg: Option<String> = args.getattr("host")?.extract()?;
    let no_export = args.getattr("no_export")?.is_truthy()?;
    let exp_arg = args.getattr("export_dir")?;

    let (public_host, port, export_dir) = if let Some(h) = host_arg.filter(|s| !s.is_empty()) {
        let ph = mod_obj.call_method1("normalize_public_host", (h,))?.extract::<String>()?;
        let pt: i64 = args.getattr("port")?.extract()?;
        let ed = if no_export {
            py.None()
        } else if !exp_arg.is_none() && exp_arg.is_truthy()? {
            path_cls.call1((exp_arg,))?.unbind()
        } else {
            def_export.unbind()
        };
        (ph, pt, ed)
    } else {
        let tup = mod_obj.call_method0("_interactive_options")?;
        let ph: String = tup.get_item(0)?.extract()?;
        let pt: i64 = tup.get_item(1)?.extract()?;
        let mut ed = tup.get_item(2)?.unbind();
        if no_export {
            ed = py.None();
        } else if !exp_arg.is_none() && exp_arg.is_truthy()? {
            ed = path_cls.call1((exp_arg,))?.unbind();
        }
        (ph, pt, ed)
    };

    let p_kw = PyDict::new(py);
    p_kw.set_item("port", port)?;
    p_kw.set_item("root", &mod_root)?;
    p_kw.set_item("export_dir", &export_dir)?;
    let info = mod_obj.getattr("prepare_lan_environment")?.call((public_host,), Some(&p_kw))?;

    if args.getattr("prepare_only")?.is_truthy()? {
        let jv = JsonVal::from_py(&info)?;
        let txt = py.detach(|| jv.to_json_pretty_string(2));
        py_print(py, txt)?;
        return Ok(0);
    }

    py_print(py, "\n----------------------------------------------------")?;
    py_print(py, format!("Dashboard URL : {}", info.get_item("origin")?))?;
    py_print(py, format!("SPKI Pin      : {}", info.get_item("pin")?))?;
    py_print(py, format!("Chứng chỉ CA  : {}", info.get_item("ca_path")?))?;
    let exp_out = info.get_item("export_dir")?;
    if !exp_out.is_none() && exp_out.is_truthy()? {
        py_print(
            py,
            format!(
                "Gói máy trẻ   : {} ({} tệp)",
                exp_out,
                info.get_item("bundle_files")?
            ),
        )?;
        py_print(py, " -> Hãy chép thư mục này sang máy trẻ (hoặc VM), rồi chạy 'install_child_agent.bat'.")?;
    }
    let out_port: i64 = info.get_item("port")?.extract()?;
    let fw_hint: String = mod_obj.call_method1("firewall_hint_command", (out_port,))?.extract()?;
    py_print(py, "\n[Lưu ý Firewall]")?;
    py_print(py, "Chương trình KHÔNG tự thay đổi Windows Firewall của bạn.")?;
    py_print(py, format!("Nếu máy trẻ không kết nối được tới cổng {out_port}, mở PowerShell (Admin) trên máy chủ và chạy:"))?;
    py_print(py, format!("  {fw_hint}"))?;
    py_print(py, "----------------------------------------------------\n")?;

    let c_kw = PyDict::new(py);
    c_kw.set_item("root", &mod_root)?;
    c_kw.set_item("no_browser", args.getattr("no_browser")?)?;
    let cmd = mod_obj.getattr("build_run_app_ps_args")?.call((&info,), Some(&c_kw))?;
    let r_kw = PyDict::new(py);
    r_kw.set_item("cwd", mod_root.str()?)?;
    r_kw.set_item("env", mod_obj.call_method0("utf8_subprocess_env")?)?;
    let completed = mod_obj.getattr("subprocess")?.getattr("run")?.call((cmd,), Some(&r_kw))?;
    completed.getattr("returncode")?.extract()
}

// ============================================================================
// scripts/benchmark_m4.py
// ============================================================================

#[pyfunction]
pub fn cli_bm_percentile(
    py: Python<'_>,
    values: &Bound<'_, PyAny>,
    fraction: f64,
) -> PyResult<Py<PyAny>> {
    let items: Vec<Bound<'_, PyAny>> = py
        .import("builtins")?
        .call_method1("sorted", (values,))?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    if items.is_empty() {
        return Err(PyValueError::new_err("No samples"));
    }
    let raw_idx = (fraction * (items.len() as f64)).ceil() as isize - 1;
    let idx = raw_idx.max(0) as usize;
    Ok(items[idx].clone().unbind())
}

#[pyfunction]
pub fn cli_bm_summary(py: Python<'_>, values: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let items: Vec<Bound<'_, PyAny>> = values.try_iter()?.collect::<PyResult<_>>()?;
    let list_py = PyList::new(py, &items)?;
    let out = PyDict::new(py);
    out.set_item("n", items.len())?;
    out.set_item("p50", cli_bm_percentile(py, list_py.as_any(), 0.5)?)?;
    out.set_item("p95", cli_bm_percentile(py, list_py.as_any(), 0.95)?)?;
    out.set_item("max", py.import("builtins")?.call_method1("max", (list_py,))?)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn cli_bm_write(
    py: Python<'_>,
    path: &Bound<'_, PyAny>,
    header: &Bound<'_, PyAny>,
    rows: &Bound<'_, PyAny>,
    values: &Bound<'_, PyAny>,
    unit: &str,
) -> PyResult<Py<PyDict>> {
    let open_fn = py.import("builtins")?.getattr("open")?;
    let okw = PyDict::new(py);
    okw.set_item("newline", "")?;
    okw.set_item("encoding", "utf-8")?;
    let stream = open_fn.call((path, "w"), Some(&okw))?;
    let csv_mod = py.import("csv")?;
    let res = (|| -> PyResult<()> {
        let writer = csv_mod.call_method1("writer", (&stream,))?;
        writer.call_method1("writerow", (header,))?;
        writer.call_method1("writerows", (rows,))?;
        Ok(())
    })();
    let _ = stream.call_method0("close");
    res?;
    let val_items: Vec<Bound<'_, PyAny>> = values.try_iter()?.collect::<PyResult<_>>()?;
    let vlen = val_items.len();
    let vlist = PyList::new(py, val_items)?;
    let result = cli_bm_summary(py, vlist.as_any())?.into_bound(py);
    result.set_item("unit", unit)?;
    result.set_item("raw", path.str()?)?;
    let jv = JsonVal::from_py(result.as_any())?;
    let line = py.detach(|| jv.to_json_string());
    py_print(py, line)?;
    if vlen < 30 {
        let stderr = py.import("sys")?.getattr("stderr")?;
        stderr.call_method1(
            "write",
            ("WARNING: fewer than 30 samples; M4 requires at least 30.\n",),
        )?;
    }
    Ok(result.unbind())
}

#[pyfunction]
#[pyo3(signature = (server, port, names, samples, *, tcp=false, timeout=3.0, clock=None))]
pub fn cli_bm_dns_samples(
    py: Python<'_>,
    server: &str,
    port: u16,
    names: Vec<String>,
    samples: usize,
    tcp: bool,
    timeout: f64,
    clock: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyList>> {
    let d_msg = py.import("dns.message")?;
    let d_qry = py.import("dns.query")?;
    let d_rc = py.import("dns.rcode")?;
    let clk = match clock {
        Some(c) if !c.is_none() => c.clone(),
        _ => py.import("time")?.getattr("perf_counter")?,
    };
    let mut rows: Vec<Py<PyAny>> = Vec::with_capacity(samples);
    for idx in 0..samples {
        let name = &names[idx % names.len()];
        let q = d_msg.call_method1("make_query", (name.as_str(), "A"))?;
        let started: f64 = clk.call0()?.extract()?;
        let qfn = d_qry.getattr(if tcp { "tcp" } else { "udp" })?;
        let qkw = PyDict::new(py);
        qkw.set_item("port", port)?;
        qkw.set_item("timeout", timeout)?;
        let outcome: String = match qfn.call((q, server), Some(&qkw)) {
            Ok(resp) => d_rc.call_method1("to_text", (resp.call_method0("rcode")?,))?.extract()?,
            Err(err) => err.get_type(py).getattr("__name__")?.extract()?,
        };
        let elapsed_f: f64 = clk.call0()?.extract::<f64>()? - started;
        let ms = (elapsed_f * 1000.0 * 1000.0).round() / 1000.0;
        let tup = (idx, name.as_str(), ms, outcome).into_pyobject(py)?.into_any().unbind();
        rows.push(tup);
    }
    Ok(PyList::new(py, rows)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (pid, samples, interval, *, sleep=None))]
pub fn cli_bm_process_samples(
    py: Python<'_>,
    pid: u32,
    samples: usize,
    interval: f64,
    sleep: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyList>> {
    let psutil = py.import("psutil")?;
    let time_mod = py.import("time")?;
    let custom_slp = sleep.filter(|s| !s.is_none());
    let proc_obj = psutil.call_method1("Process", (pid,))?;
    proc_obj.call_method1("cpu_percent", (py.None(),))?;
    let mut rows: Vec<Py<PyAny>> = Vec::with_capacity(samples);
    for idx in 0..samples {
        if let Some(s) = custom_slp {
            s.call1((interval,))?;
        } else if interval > 0.0 {
            py.detach(|| std::thread::sleep(Duration::from_secs_f64(interval)));
        }
        let cm = proc_obj.call_method0("oneshot")?;
        cm.call_method0("__enter__")?;
        let row_res = (|| -> PyResult<Py<PyAny>> {
            let ts: f64 = time_mod.call_method0("time")?.extract()?;
            let cpu: f64 = proc_obj.call_method1("cpu_percent", (py.None(),))?.extract()?;
            let rss: u64 = proc_obj.call_method0("memory_info")?.getattr("rss")?.extract()?;
            Ok((idx, ts, cpu, rss).into_pyobject(py)?.into_any().unbind())
        })();
        cm.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        rows.push(row_res?);
    }
    Ok(PyList::new(py, rows)?.unbind())
}

#[pyfunction]
pub fn cli_bm_service_pid(py: Python<'_>, name: &str) -> PyResult<u32> {
    let w32s = py.import("win32service")?;
    let mgr = w32s.call_method1("OpenSCManager", (py.None(), py.None(), w32s.getattr("SC_MANAGER_CONNECT")?))?;
    let res = (|| -> PyResult<u32> {
        let svc = w32s.call_method1("OpenService", (&mgr, name, w32s.getattr("SERVICE_QUERY_STATUS")?))?;
        let pid_res = w32s
            .call_method1("QueryServiceStatusEx", (&svc,))?
            .get_item("ProcessId")?
            .extract::<u32>();
        let _ = w32s.call_method1("CloseServiceHandle", (&svc,));
        pid_res
    })();
    let _ = w32s.call_method1("CloseServiceHandle", (&mgr,));
    res
}

#[pyfunction]
pub fn cli_bm_client_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    origin: &str,
    ca_file: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let ssl = py.import("ssl")?;
    let ur = py.import("urllib.request")?;
    let cj = py.import("http.cookiejar")?;
    let ckw = PyDict::new(py);
    ckw.set_item("cafile", ca_file)?;
    let ctx = ssl.getattr("create_default_context")?.call((), Some(&ckw))?;
    ctx.setattr("minimum_version", ssl.getattr("TLSVersion")?.getattr("TLSv1_2")?)?;
    slf.setattr("origin", origin)?;
    slf.setattr("csrf", "")?;
    let hkw = PyDict::new(py);
    hkw.set_item("context", ctx)?;
    let opener = ur.call_method1(
        "build_opener",
        (
            ur.getattr("HTTPSHandler")?.call((), Some(&hkw))?,
            ur.getattr("HTTPCookieProcessor")?.call1((cj.call_method0("CookieJar")?,))?,
        ),
    )?;
    slf.setattr("opener", opener)?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, method, path, body=None, headers=None))]
pub fn cli_bm_client_call(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    method: &str,
    path: &str,
    body: Option<&Bound<'_, PyAny>>,
    headers: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("urllib.request")?;
    let ue = py.import("urllib.error")?;
    let json = py.import("json")?;
    let origin: String = slf.getattr("origin")?.extract()?;
    let csrf: String = slf.getattr("csrf")?.extract()?;
    let data = match body {
        Some(b) if !b.is_none() => json.call_method1("dumps", (b,))?.call_method0("encode")?,
        _ => py.None().into_bound(py),
    };
    let rkw = PyDict::new(py);
    rkw.set_item("method", method)?;
    rkw.set_item("data", data)?;
    let req = ur.getattr("Request")?.call((format!("{origin}/api/v1{path}"),), Some(&rkw))?;
    let hdr = PyDict::new(py);
    hdr.set_item("Content-Type", "application/json")?;
    hdr.set_item("Origin", origin)?;
    hdr.set_item("X-CSRF-Token", csrf)?;
    if let Some(h) = headers {
        if !h.is_none() {
            hdr.call_method1("update", (h,))?;
        }
    }
    for p in hdr.call_method0("items")?.try_iter()? {
        let kv = p?;
        req.call_method1("add_header", (kv.get_item(0)?, kv.get_item(1)?))?;
    }
    let http_err = ue.getattr("HTTPError")?;
    let builtins_dict = py.import("builtins")?.getattr("dict")?;
    let okw = PyDict::new(py);
    okw.set_item("timeout", 10)?;
    match slf.getattr("opener")?.getattr("open")?.call((&req,), Some(&okw)) {
        Ok(resp) => {
            let r = (|| -> PyResult<Py<PyAny>> {
                let raw = resp.call_method0("read")?;
                let data_v = if raw.is_truthy()? {
                    json.call_method1("loads", (raw,))?.unbind()
                } else {
                    py.None()
                };
                let st = resp.getattr("status")?.unbind();
                let hd = builtins_dict.call1((resp.getattr("headers")?,))?.unbind();
                Ok((st, data_v, hd).into_pyobject(py)?.into_any().unbind())
            })();
            let _ = resp.call_method0("close");
            r
        }
        Err(err) if err.is_instance(py, &http_err) => {
            let ev = err.value(py);
            let st = ev.getattr("code")?.unbind();
            let hd = builtins_dict.call1((ev.getattr("headers")?,))?.unbind();
            Ok((st, py.None(), hd).into_pyobject(py)?.into_any().unbind())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
#[pyo3(signature = (slf, login, password, otp=None))]
pub fn cli_bm_client_login(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    login: &str,
    password: &str,
    otp: Option<String>,
) -> PyResult<()> {
    let c_res = slf.call1(("GET", "/auth/csrf"))?;
    slf.setattr("csrf", c_res.get_item(1)?.get_item("csrf_token")?)?;
    let body = PyDict::new(py);
    body.set_item("login", login)?;
    body.set_item("password", password)?;
    if let Some(code) = otp {
        if !code.is_empty() {
            body.set_item("otp", code)?;
        }
    }
    let l_res = slf.call1(("POST", "/auth/login", body))?;
    if l_res.get_item(0)?.extract::<i32>()? != 200 {
        return Err(PySystemExit::new_err("Parent login failed"));
    }
    slf.setattr("csrf", l_res.get_item(1)?.get_item("csrf_token")?)?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (predicate, timeout, *, clock=None, sleep=None, poll=0.1))]
pub fn cli_bm_wait_for(
    py: Python<'_>,
    predicate: &Bound<'_, PyAny>,
    timeout: f64,
    clock: Option<&Bound<'_, PyAny>>,
    sleep: Option<&Bound<'_, PyAny>>,
    poll: f64,
) -> PyResult<bool> {
    let time_mod = py.import("time")?;
    let clk = match clock {
        Some(c) if !c.is_none() => c.clone(),
        _ => time_mod.getattr("monotonic")?,
    };
    let custom_slp = sleep.filter(|s| !s.is_none());
    let deadline: f64 = clk.call0()?.extract::<f64>()? + timeout;
    while clk.call0()?.extract::<f64>()? < deadline {
        if predicate.call0()?.is_truthy()? {
            return Ok(true);
        }
        if let Some(s) = custom_slp {
            s.call1((poll,))?;
        } else if poll > 0.0 {
            py.detach(|| std::thread::sleep(Duration::from_secs_f64(poll)));
        }
    }
    Ok(false)
}

#[pyfunction]
#[pyo3(signature = (api, child, device, samples, *, timeout=120.0, clock=None, sleep=None))]
pub fn cli_bm_policy_samples(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    child: &str,
    device: &str,
    samples: usize,
    timeout: f64,
    clock: Option<&Bound<'_, PyAny>>,
    sleep: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyList>> {
    let time_mod = py.import("time")?;
    let clk = match clock {
        Some(c) if !c.is_none() => c.clone(),
        _ => time_mod.getattr("monotonic")?,
    };
    let slp = match sleep {
        Some(s) if !s.is_none() => s.clone(),
        _ => time_mod.getattr("sleep")?,
    };
    let uuid4 = py.import("uuid")?.getattr("uuid4")?;
    let mut rows: Vec<Py<PyAny>> = Vec::with_capacity(samples);
    for idx in 0..samples {
        let cur_r = api.call1(("GET", format!("/policy/{child}")))?;
        let st: i32 = cur_r.get_item(0)?.extract()?;
        if st != 200 {
            return Err(PySystemExit::new_err(format!("Cannot read policy ({st})")));
        }
        let current = cur_r.get_item(1)?;
        let headers = cur_r.get_item(2)?;
        let payload = current.get_item("payload")?;
        let draft = PyDict::new(py);
        for key in [
            "timezone",
            "quota",
            "schedule",
            "application_rules",
            "domain_rules",
            "group_budgets",
            "safesearch",
            "warnings",
            "default_unknown_domain_action",
            "f2",
        ] {
            if payload.contains(key)? {
                draft.set_item(key, payload.get_item(key)?)?;
            }
        }
        for kind in ["application_rules", "domain_rules"] {
            let cleaned = PyList::empty(py);
            for r_any in draft.get_item(kind)?.unwrap().try_iter()? {
                let d = PyDict::new(py);
                for p in r_any?.call_method0("items")?.try_iter()? {
                    let kv = p?;
                    let k: String = kv.get_item(0)?.extract()?;
                    if k != "actor" {
                        d.set_item(k, kv.get_item(1)?)?;
                    }
                }
                cleaned.append(d)?;
            }
            draft.set_item(kind, cleaned)?;
        }
        let dr_old = draft.get_item("domain_rules")?.unwrap();
        let old_len = dr_old.len()?;
        let rules = PyList::empty(py);
        for r_any in dr_old.try_iter()? {
            let r = r_any?;
            if r.get_item("domain")?.extract::<String>()? != "ogk-benchmark.invalid" {
                rules.append(r)?;
            }
        }
        if rules.len() == old_len {
            let nr = PyDict::new(py);
            nr.set_item("id", uuid4.call0()?.str()?)?;
            nr.set_item("domain", "ogk-benchmark.invalid")?;
            nr.set_item("include_subdomains", false)?;
            nr.set_item("action", "allow")?;
            nr.set_item("category", "uncategorized")?;
            nr.set_item("reason", py.None())?;
            rules.append(nr)?;
        }
        draft.set_item("domain_rules", rules)?;

        let started: f64 = clk.call0()?.extract()?;
        let put_h = PyDict::new(py);
        let etag_a = headers.call_method1("get", ("ETag",))?;
        let etag = if etag_a.is_none() || !etag_a.is_truthy()? {
            headers.call_method1("get", ("etag",))?
        } else {
            etag_a
        };
        put_h.set_item("If-Match", etag)?;
        put_h.set_item("Idempotency-Key", uuid4.call0()?.str()?)?;
        let saved_r = api.call1(("PUT", format!("/policy/{child}"), draft, put_h))?;
        let s2: i32 = saved_r.get_item(0)?.extract()?;
        if s2 != 200 {
            return Err(PySystemExit::new_err(format!("Policy save failed ({s2})")));
        }
        let ver: i64 = saved_r.get_item(1)?.get_item("version")?.extract()?;
        let pd = PyDict::new(py);
        pd.set_item("api", api)?;
        pd.set_item("device", device)?;
        pd.set_item("version", ver)?;
        let pred = Py::new(
            py,
            LauncherCmd {
                kind: "bm_policy_pred".to_string(),
                payload: pd.into_any().unbind(),
            },
        )?;
        let applied = cli_bm_wait_for(py, pred.bind(py), timeout, Some(&clk), Some(&slp), 0.1)?;
        let lat: Py<PyAny> = if applied {
            let ms = ((clk.call0()?.extract::<f64>()? - started) * 1000.0 * 10.0).round() / 10.0;
            ms.into_pyobject(py)?.into_any().unbind()
        } else {
            "".into_pyobject(py)?.into_any().unbind()
        };
        rows.push((idx, ver, lat, applied).into_pyobject(py)?.into_any().unbind());
    }
    Ok(PyList::new(py, rows)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, device, kind, samples, *, timeout=30.0, clock=None, sleep=None))]
pub fn cli_bm_command_samples(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    device: &str,
    kind: &str,
    samples: usize,
    timeout: f64,
    clock: Option<&Bound<'_, PyAny>>,
    sleep: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyList>> {
    let time_mod = py.import("time")?;
    let clk = match clock {
        Some(c) if !c.is_none() => c.clone(),
        _ => time_mod.getattr("monotonic")?,
    };
    let slp = match sleep {
        Some(s) if !s.is_none() => s.clone(),
        _ => time_mod.getattr("sleep")?,
    };
    let mut rows: Vec<Py<PyAny>> = Vec::with_capacity(samples);
    for idx in 0..samples {
        let started: f64 = clk.call0()?.extract()?;
        let body = PyDict::new(py);
        body.set_item("operation_id", new_uuid_v4()?)?;
        body.set_item("device_id", device)?;
        body.set_item("kind", kind)?;
        body.set_item("ttl_seconds", 60)?;
        let cmd_r = api.call1(("POST", "/commands", body))?;
        let st: i32 = cmd_r.get_item(0)?.extract()?;
        if st != 201 {
            return Err(PySystemExit::new_err(format!("Command failed ({st})")));
        }
        let cid: String = cmd_r.get_item(1)?.get_item("id")?.extract()?;
        let st_map = PyDict::new(py);
        let pd = PyDict::new(py);
        pd.set_item("api", api)?;
        pd.set_item("state", &st_map)?;
        pd.set_item("cid", &cid)?;
        let pred = Py::new(
            py,
            LauncherCmd {
                kind: "bm_cmd_pred".to_string(),
                payload: pd.into_any().unbind(),
            },
        )?;
        let applied = cli_bm_wait_for(py, pred.bind(py), timeout, Some(&clk), Some(&slp), 0.1)?;
        let lat: Py<PyAny> = if applied {
            let ms = ((clk.call0()?.extract::<f64>()? - started) * 1000.0 * 10.0).round() / 10.0;
            ms.into_pyobject(py)?.into_any().unbind()
        } else {
            "".into_pyobject(py)?.into_any().unbind()
        };
        let status_str: String = st_map.call_method1("get", ("status", "pending"))?.extract()?;
        rows.push((idx, cid, lat, status_str).into_pyobject(py)?.into_any().unbind());
    }
    Ok(PyList::new(py, rows)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, argv=None))]
pub fn cli_bm_main(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    argv: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let ap_mod = py.import("argparse")?;
    let builtins = py.import("builtins")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let ap_kw = PyDict::new(py);
    ap_kw.set_item("description", mod_obj.getattr("__doc__")?)?;
    ap_kw.set_item("formatter_class", ap_mod.getattr("RawDescriptionHelpFormatter")?)?;
    let parser = ap_mod.getattr("ArgumentParser")?.call((), Some(&ap_kw))?;
    let add = parser.getattr("add_argument")?;

    let k_mode = PyDict::new(py);
    k_mode.set_item("choices", ("dns", "process", "policy", "command"))?;
    add.call(("mode",), Some(&k_mode))?;

    let k_samp = PyDict::new(py);
    k_samp.set_item("type", builtins.getattr("int")?)?;
    k_samp.set_item("default", 30)?;
    add.call(("--samples",), Some(&k_samp))?;

    let k_out = PyDict::new(py);
    k_out.set_item("type", &path_cls)?;
    k_out.set_item("required", true)?;
    add.call(("--out",), Some(&k_out))?;

    let k_srv = PyDict::new(py);
    k_srv.set_item("default", "127.0.0.1")?;
    add.call(("--server",), Some(&k_srv))?;

    let k_port = PyDict::new(py);
    k_port.set_item("type", builtins.getattr("int")?)?;
    k_port.set_item("default", 53)?;
    add.call(("--port",), Some(&k_port))?;

    let k_tcp = PyDict::new(py);
    k_tcp.set_item("action", "store_true")?;
    add.call(("--tcp",), Some(&k_tcp))?;

    let k_names = PyDict::new(py);
    k_names.set_item("type", &path_cls)?;
    k_names.set_item("help", "One safe lab domain per line")?;
    add.call(("--names",), Some(&k_names))?;

    let k_svc = PyDict::new(py);
    k_svc.set_item("default", "OpenGuardKids")?;
    add.call(("--service",), Some(&k_svc))?;

    let k_int = PyDict::new(py);
    k_int.set_item("type", builtins.getattr("float")?)?;
    k_int.set_item("default", 1.0)?;
    add.call(("--interval",), Some(&k_int))?;

    for flag in ["--origin", "--ca", "--login", "--child", "--device"] {
        add.call1((flag,))?;
    }
    let k_kind = PyDict::new(py);
    k_kind.set_item("choices", ("unlock", "lock_now", "add_15_minutes"))?;
    k_kind.set_item("default", "unlock")?;
    add.call(("--kind",), Some(&k_kind))?;

    let args = match argv {
        Some(v) => parser.call_method1("parse_args", (v,))?,
        None => parser.call_method1("parse_args", (py.None(),))?,
    };
    let mode: String = args.getattr("mode")?.extract()?;
    let samples: usize = args.getattr("samples")?.extract()?;
    let out = args.getattr("out")?;

    if mode == "dns" {
        let rkw = PyDict::new(py);
        rkw.set_item("encoding", "utf-8")?;
        let text: String = args.getattr("names")?.getattr("read_text")?.call((), Some(&rkw))?.extract()?;
        let names: Vec<String> = text.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        let dkw = PyDict::new(py);
        dkw.set_item("tcp", args.getattr("tcp")?)?;
        let rows = mod_obj.getattr("dns_samples")?.call(
            (args.getattr("server")?, args.getattr("port")?, names, samples),
            Some(&dkw),
        )?;
        let ok = PyList::empty(py);
        for r_any in rows.try_iter()? {
            let r = r_any?;
            let rc: String = r.get_item(3)?.extract()?;
            if rc == "NOERROR" || rc == "NXDOMAIN" {
                ok.append(r.get_item(2)?)?;
            }
        }
        let vals = if !ok.is_empty() { ok } else { PyList::new(py, [f64::INFINITY])? };
        return Ok(mod_obj
            .call_method1("write", (out, ("sample", "name", "latency_ms", "outcome"), rows, vals, "ms"))?
            .unbind());
    }
    if mode == "process" {
        let pid = mod_obj.call_method1("service_pid", (args.getattr("service")?,))?;
        let rows = mod_obj.call_method1("process_samples", (pid, samples, args.getattr("interval")?))?;
        let mib = PyList::empty(py);
        let cpu = PyList::empty(py);
        for r_any in rows.try_iter()? {
            let r = r_any?;
            mib.append(r.get_item(3)?.extract::<f64>()? / 1048576.0)?;
            cpu.append(r.get_item(2)?)?;
        }
        mod_obj.call_method1(
            "write",
            (out.call_method1("with_suffix", (".rss.csv",))?, ("sample", "unix_time", "cpu_percent", "rss_bytes"), &rows, mib, "MiB"),
        )?;
        return Ok(mod_obj
            .call_method1("write", (out, ("sample", "unix_time", "cpu_percent", "rss_bytes"), rows, cpu, "cpu_percent"))?
            .unbind());
    }
    let api = mod_obj.call_method1("ParentAPI", (args.getattr("origin")?, args.getattr("ca")?))?;
    let gp = py.import("getpass")?.getattr("getpass")?;
    let pw = gp.call1(("Parent password: ",))?;
    let totp_s: String = builtins.getattr("input")?.call1(("TOTP (blank if disabled): ",))?.extract()?;
    let totp = if totp_s.trim().is_empty() {
        py.None()
    } else {
        totp_s.trim().into_pyobject(py)?.into_any().unbind()
    };
    api.call_method1("login", (args.getattr("login")?, pw, totp))?;
    let (rows, header): (Bound<'_, PyAny>, (&str, &str, &str, &str)) = if mode == "policy" {
        (
            mod_obj.call_method1("policy_samples", (api, args.getattr("child")?, args.getattr("device")?, samples))?,
            ("sample", "version", "latency_ms", "applied"),
        )
    } else {
        (
            mod_obj.call_method1("command_samples", (api, args.getattr("device")?, args.getattr("kind")?, samples))?,
            ("sample", "command_id", "latency_ms", "status"),
        )
    };
    let values = PyList::empty(py);
    for r_any in rows.try_iter()? {
        let r = r_any?;
        let v = r.get_item(2)?;
        if v.extract::<String>().map(|s| !s.is_empty()).unwrap_or(true) {
            values.append(v)?;
        }
    }
    let final_vals = if !values.is_empty() {
        values
    } else {
        PyList::new(py, [f64::INFINITY])?
    };
    Ok(mod_obj
        .call_method1("write", (out, header, rows, final_vals, "ms"))?
        .unbind())
}

// ============================================================================
// scripts/measure_f1_counter.py
// ============================================================================

fn mf1_sample_dict(py: Python<'_>) -> PyResult<Py<PyDict>> {
    let aw = py
        .import("agent.activity_windows")?
        .call_method0("awake_clock")?;
    let d = PyDict::new(py);
    d.set_item("app", "study.exe")?;
    d.set_item("idle_sec", 0)?;
    d.set_item("awake_mono", aw)?;
    Ok(d.unbind())
}

#[pyfunction]
pub fn cli_mf1_main(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<i32> {
    let ap_mod = py.import("argparse")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let builtins = py.import("builtins")?;
    let kw_ap = PyDict::new(py);
    kw_ap.set_item("description", mod_obj.getattr("__doc__")?)?;
    let parser = ap_mod.getattr("ArgumentParser")?.call((), Some(&kw_ap))?;
    let add = parser.getattr("add_argument")?;

    for f in ["--origin", "--pin"] {
        let k = PyDict::new(py);
        k.set_item("required", true)?;
        add.call((f,), Some(&k))?;
    }
    for f in ["--ca", "--credentials", "--output"] {
        let k = PyDict::new(py);
        k.set_item("type", &path_cls)?;
        k.set_item("required", true)?;
        add.call((f,), Some(&k))?;
    }
    let ks = PyDict::new(py);
    ks.set_item("type", builtins.getattr("int")?)?;
    ks.set_item("default", 180)?;
    add.call(("--seconds",), Some(&ks))?;
    let args = parser.call_method0("parse_args")?;

    let origin: String = args.getattr("origin")?.extract()?;
    let seconds: i64 = args.getattr("seconds")?.extract()?;
    let host: Option<String> = py
        .import("urllib.parse")?
        .call_method1("urlsplit", (&origin,))?
        .getattr("hostname")?
        .extract()?;
    if !matches!(host.as_deref(), Some("127.0.0.1" | "localhost" | "::1")) || !(1..=3600).contains(&seconds) {
        parser.call_method1("error", ("Use a disposable loopback lab and 1..3600 seconds only.",))?;
    }
    let rkw = PyDict::new(py);
    rkw.set_item("encoding", "utf-8-sig")?;
    let raw_tok: String = args.getattr("credentials")?.getattr("read_text")?.call((), Some(&rkw))?.extract()?;
    let token = py
        .detach(move || parse_json_val_relaxed(raw_tok.as_bytes()))
        .map_err(PyValueError::new_err)?
        .to_py(py)?
        .into_bound(py);

    let threading = py.import("threading")?;
    let stop = threading.call_method0("Event")?;
    let rt_mod = py.import("agent.runtime")?;
    let st_mod = py.import("agent.storage")?;
    let tr_mod = py.import("agent.transport")?;
    let aw_mod = py.import("agent.activity_windows")?;
    let elapsed_clock = aw_mod.getattr("elapsed_clock")?;

    let bridge = rt_mod.call_method0("TrayBridge")?;
    bridge.call_method1("attach", (9,))?;
    let p_act = PyDict::new(py);
    p_act.set_item("pid", 1)?;
    p_act.set_item("idle_sec", 0)?;
    let p_msg = PyDict::new(py);
    p_msg.set_item("op", "pulse")?;
    p_msg.set_item("activity", &p_act)?;
    bridge.call_method1("receive", (9, &p_msg))?;

    let sample_fn = Py::new(
        py,
        LauncherCmd {
            kind: "mf1_sample".to_string(),
            payload: py.None(),
        },
    )?;
    let act_ns = PyDict::new(py);
    act_ns.set_item("sample", sample_fn)?;
    let act_cls = builtins.call_method1("type", ("Activity", (), act_ns))?;
    let activity = act_cls.call0()?;

    let out_path = args.getattr("output")?;
    let wallet = out_path.call_method1("with_suffix", (".wallet",))?;
    let mkw = PyDict::new(py);
    mkw.set_item("parents", true)?;
    mkw.set_item("exist_ok", true)?;
    wallet.getattr("mkdir")?.call((), Some(&mkw))?;

    let store = st_mod.call_method1("Store", (wallet, st_mod.call_method0("DPAPI")?))?;
    let transport = tr_mod.call_method1(
        "Transport",
        (origin, PyList::new(py, [args.getattr("pin")?])?, args.getattr("ca")?),
    )?;
    let akw = PyDict::new(py);
    akw.set_item("clock", &elapsed_clock)?;
    akw.set_item("activity", activity)?;
    let agent = rt_mod
        .getattr("Agent")?
        .call((store, transport, &bridge, &stop), Some(&akw))?;

    let key = token.get_item("policy_key")?;
    let keys = PyDict::new(py);
    keys.set_item(key.get_item("key_id")?, key.get_item("key")?)?;
    let skw = PyDict::new(py);
    skw.set_item("credentials", &token)?;
    skw.set_item("active_key", key.get_item("key_id")?)?;
    skw.set_item("keys", keys)?;
    agent.getattr("_save")?.call((), Some(&skw))?;
    agent.setattr("access_deadline", elapsed_clock.call0()?.extract::<f64>()? + 840.0)?;
    let ckw = PyDict::new(py);
    ckw.set_item("heartbeat", true)?;
    agent.getattr("_controls")?.call((), Some(&ckw))?;
    agent.call_method0("sync_quota")?;

    let mut off_rem: i64 = 0;
    for r_any in agent
        .getattr("counter")?
        .getattr("data")?
        .get_item("leases")?
        .call_method0("values")?
        .try_iter()?
    {
        let r = r_any?;
        let g = r.get_item("grant")?;
        if g.get_item("mode")?.extract::<String>()? == "offline" {
            off_rem += g.get_item("seconds")?.extract::<i64>()? - r.get_item("consumed")?.extract::<i64>()?;
        }
    }
    if off_rem != seconds {
        return Err(PyValueError::new_err(
            "Reserve exactly the probe duration for this fresh lab device first.",
        ));
    }

    let mut warning_at: Option<f64> = None;
    let time_mod = py.import("time")?;
    let perf = time_mod.getattr("perf_counter")?;
    let started: f64 = perf.call0()?.extract()?;
    let tkw = PyDict::new(py);
    tkw.set_item("target", agent.getattr("quota_loop")?)?;
    let worker = threading.getattr("Thread")?.call((), Some(&tkw))?;
    worker.call_method0("start")?;
    let mut dispatch: Option<f64> = None;
    let run_res: PyResult<()> = (|| {
        while perf.call0()?.extract::<f64>()? - started < (seconds as f64) + 10.0 {
            if !worker.call_method0("is_alive")?.is_truthy()? {
                return Err(PyRuntimeError::new_err(
                    "Counter stopped; encrypted wallet retained for reconciliation.",
                ));
            }
            bridge.call_method1("receive", (9, &p_msg))?;
            let elapsed = perf.call0()?.extract::<f64>()? - started;
            let qn: String = agent.getattr("quota_notice")?.extract()?;
            if warning_at.is_none() && qn.contains("Còn 1 phút") {
                warning_at = Some(elapsed);
            }
            if bridge.getattr("quota_action")?.is_truthy()? {
                dispatch = Some(perf.call0()?.extract::<f64>()? - started);
                break;
            }
            stop.call_method1("wait", (0.01f64,))?;
        }
        Ok(())
    })();
    let _ = stop.call_method0("set");
    let _ = worker.call_method1("join", (5,));
    run_res?;

    agent.getattr("counter")?.call_method1(
        "reconcile",
        (
            agent.getattr("_api")?,
            &token,
            agent.getattr("state")?.get_item("keys")?,
            agent.call_method0("now")?,
            agent.getattr("policy")?,
        ),
    )?;
    let cid: String = token.get_item("child_id")?.extract()?;
    let balances = agent
        .call_method1("_api", ("GET", format!("/quota/{cid}")))?
        .get_item("pools")?
        .get_item("common")?;
    let res = PyDict::new(py);
    res.set_item("duration_sec", seconds)?;
    res.set_item("dispatch_elapsed_sec", dispatch)?;
    res.set_item("one_minute_warning_elapsed_sec", warning_at)?;
    res.set_item("account", &balances)?;
    res.set_item("measurement_clock", "time.perf_counter / QPC")?;
    res.set_item("active_clock", "QueryUnbiasedInterruptTimePrecise")?;
    res.set_item("activity", "synthetic; real timer, DPAPI, SQLite and pinned HTTPS")?;
    res.set_item("windows_lock_called", false)?;
    res.set_item("windows_e2e", "NOT TESTED")?;

    let pkw = PyDict::new(py);
    pkw.set_item("parents", true)?;
    pkw.set_item("exist_ok", true)?;
    out_path.getattr("parent")?.getattr("mkdir")?.call((), Some(&pkw))?;
    let jv = JsonVal::from_py(res.as_any())?;
    let (pretty, compact) = py.detach(|| (jv.to_json_pretty_string(2), jv.to_json_string()));
    let wkw = PyDict::new(py);
    wkw.set_item("encoding", "utf-8")?;
    out_path.getattr("write_text")?.call((pretty,), Some(&wkw))?;
    py_print(py, compact)?;
    let consumed: i64 = balances.get_item("consumed")?.extract()?;
    Ok(if dispatch.is_some() && consumed == seconds { 0 } else { 1 })
}

// ============================================================================
// scripts/observe_f1_vm.py
// ============================================================================

#[pyfunction]
pub fn cli_obs_idle_ms(_py: Python<'_>) -> PyResult<u32> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::GetTickCount;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
        let mut lii = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if unsafe { GetLastInputInfo(&mut lii) } == 0 {
            return Err(PyOSError::new_err(std::io::Error::last_os_error().to_string()));
        }
        let now = unsafe { GetTickCount() };
        Ok(now.wrapping_sub(lii.dwTime))
    }
    #[cfg(not(windows))]
    {
        let _ = py;
        Ok(0)
    }
}

#[pyfunction]
pub fn cli_obs_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    output: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
) -> PyResult<()> {
    slf.setattr("root", root)?;
    slf.setattr("output", output)?;
    slf.setattr("session", session)?;
    slf.setattr("started", py.None())?;
    slf.setattr("is_idle", py.None())?;
    slf.setattr("window", py.None())?;
    slf.setattr("registered", false)?;
    slf.setattr("previous_sample", py.None())?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, event, qpc=None, extra=None))]
pub fn cli_obs_record(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    event: &str,
    qpc: Option<i64>,
    extra: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    obs_record(py, slf, event, qpc, extra)
}

fn obs_record(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    event: &str,
    qpc: Option<i64>,
    extra: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    let qpc_val: i64 = match qpc {
        Some(v) => v,
        None => py.import("time")?.call_method0("perf_counter_ns")?.extract()?,
    };
    let dt_mod = py.import("datetime")?;
    let utc = dt_mod
        .getattr("datetime")?
        .call_method1("now", (dt_mod.getattr("timezone")?.getattr("utc")?,))?
        .call_method0("isoformat")?;
    let row = PyDict::new(py);
    row.set_item("event", event)?;
    row.set_item("qpc_ns", qpc_val)?;
    row.set_item("utc", utc)?;
    row.set_item("session", slf.getattr("session")?)?;
    if let Some(ex) = extra {
        row.call_method1("update", (ex,))?;
    }
    let started = slf.getattr("started")?;
    if !started.is_none() {
        let s_val: i64 = started.extract()?;
        row.set_item("since_start_sec", ((qpc_val - s_val) as f64) / 1_000_000_000.0)?;
    }
    let jv = JsonVal::from_py(row.as_any())?;
    let line = py.detach(|| jv.to_json_string());
    let out = slf.getattr("output")?;
    out.call_method1("write", (format!("{line}\n"),))?;
    out.call_method0("flush")?;
    Ok(row.into_any().unbind())
}

#[pyfunction]
pub fn cli_obs_wndproc(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    hwnd: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    wparam: &Bound<'_, PyAny>,
    lparam: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    obs_wndproc(py, slf, hwnd, message, wparam, lparam)
}

fn obs_wndproc(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    hwnd: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    wparam: &Bound<'_, PyAny>,
    lparam: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let qpc: i64 = py.import("time")?.call_method0("perf_counter_ns")?.extract()?;
    let msg: i64 = message.extract()?;
    let wp: i64 = wparam.extract()?;
    let lp: i64 = lparam.extract()?;
    let sess: i64 = slf.getattr("session")?.extract()?;
    if msg == 0x02B1 && lp == sess {
        let ev = match wp {
            7 => Some("wts_lock"),
            8 => Some("wts_unlock"),
            _ => None,
        };
        if let Some(e) = ev {
            obs_record(py, slf, e, Some(qpc), None)?;
            return Ok(0i32.into_pyobject(py)?.into_any().unbind());
        }
    }
    let wm_pb: i64 = py.import("win32con")?.getattr("WM_POWERBROADCAST")?.extract()?;
    if msg == wm_pb {
        let ev = match wp {
            4 => Some("power_suspend"),
            7 => Some("power_resume_suspend"),
            18 => Some("power_resume_automatic"),
            _ => None,
        };
        if let Some(e) = ev {
            obs_record(py, slf, e, Some(qpc), None)?;
            return Ok(1i32.into_pyobject(py)?.into_any().unbind());
        }
    }
    Ok(py
        .import("win32gui")?
        .call_method1("DefWindowProc", (hwnd, message, wparam, lparam))?
        .unbind())
}

#[pyfunction]
pub fn cli_obs_poll(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    obs_poll(py, slf)
}

fn obs_poll(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    py.import("win32gui")?.call_method0("PumpWaitingMessages")?;
    let stamp: i64 = py.import("time")?.call_method0("perf_counter_ns")?.extract()?;
    let prev = slf.getattr("previous_sample")?;
    if !prev.is_none() {
        let p_val: i64 = prev.extract()?;
        if stamp - p_val > 1_000_000_000 {
            let ex = PyDict::new(py);
            ex.set_item("gap_sec", ((stamp - p_val) as f64) / 1e9)?;
            obs_record(py, slf, "observer_gap", Some(stamp), Some(&ex))?;
        }
    }
    slf.setattr("previous_sample", stamp)?;
    let idle = cli_obs_idle_ms(py)?;
    let is_idle = idle >= 300_000;
    let prev_idle: Option<bool> = slf.getattr("is_idle")?.extract()?;
    if prev_idle != Some(is_idle) {
        let ex = PyDict::new(py);
        ex.set_item("idle_ms", idle)?;
        obs_record(
            py,
            slf,
            if is_idle { "idle_at_least_300s" } else { "idle_below_300s" },
            Some(stamp),
            Some(&ex),
        )?;
        slf.setattr("is_idle", is_idle)?;
    }
    let cb = Py::new(
        py,
        LauncherCmd {
            kind: "obs_poll".to_string(),
            payload: slf.clone().unbind(),
        },
    )?;
    slf.getattr("root")?.call_method1("after", (25, cb))?;
    Ok(())
}

#[pyfunction]
pub fn cli_obs_start(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    obs_start(py, slf)
}

fn obs_start(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    if slf.getattr("started")?.is_none() {
        let now: i64 = py.import("time")?.call_method0("perf_counter_ns")?.extract()?;
        slf.setattr("started", now)?;
        obs_record(py, slf, "operator_start", Some(now), None)?;
    }
    Ok(())
}

#[pyfunction]
pub fn cli_obs_run(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let w32a = py.import("win32api")?;
    let w32g = py.import("win32gui")?;
    let w32t = py.import("win32ts")?;
    let tk = py.import("tkinter")?;
    let wc = w32g.call_method0("WNDCLASS")?;
    let hinst = w32a.call_method1("GetModuleHandle", (py.None(),))?;
    let uuid_hex: String = py.import("uuid")?.call_method0("uuid4")?.getattr("hex")?.extract()?;
    let wp_cb = Py::new(
        py,
        LauncherCmd {
            kind: "obs_wndproc".to_string(),
            payload: slf.clone().unbind(),
        },
    )?;
    wc.setattr("hInstance", &hinst)?;
    wc.setattr("lpszClassName", format!("OGKLabObserver{uuid_hex}"))?;
    wc.setattr("lpfnWndProc", wp_cb)?;
    let atom = w32g.call_method1("RegisterClass", (&wc,))?;
    let body_res = (|| -> PyResult<()> {
        let hwnd = w32g.call_method1(
            "CreateWindow",
            (&atom, "OGK lab notifications", 0, 0, 0, 0, 0, 0, 0, &hinst, py.None()),
        )?;
        slf.setattr("window", &hwnd)?;
        w32t.call_method1("WTSRegisterSessionNotification", (&hwnd, 0))?;
        slf.setattr("registered", true)?;
        let ex = PyDict::new(py);
        ex.set_item(
            "os_build",
            py.import("sys")?.call_method0("getwindowsversion")?.getattr("build")?,
        )?;
        obs_record(py, slf, "observer_ready", None, Some(&ex))?;

        let root = slf.getattr("root")?;
        root.call_method1("title", ("OpenGuard Kids F1 - VM observer",))?;
        let lkw = PyDict::new(py);
        lkw.set_item("text", "Records lab timestamps and Windows session/power events.")?;
        let pkw = PyDict::new(py);
        pkw.set_item("padx", 18)?;
        pkw.set_item("pady", 12)?;
        tk.getattr("Label")?.call((&root,), Some(&lkw))?.getattr("pack")?.call((), Some(&pkw))?;

        let start_cb = Py::new(
            py,
            LauncherCmd {
                kind: "obs_start".to_string(),
                payload: slf.clone().unbind(),
            },
        )?;
        let fkw = PyDict::new(py);
        fkw.set_item("fill", "x")?;
        let b1k = PyDict::new(py);
        b1k.set_item("text", "Mark test start")?;
        b1k.set_item("command", start_cb)?;
        tk.getattr("Button")?.call((&root,), Some(&b1k))?.getattr("pack")?.call((), Some(&fkw))?;

        for (ev, label) in [
            ("operator_warning_seen", "Mark warning seen"),
            ("operator_policy_submitted", "Mark policy submission"),
            ("operator_end", "Mark test end"),
        ] {
            let pd = PyDict::new(py);
            pd.set_item("obs", slf)?;
            pd.set_item("ev", ev)?;
            let ev_cb = Py::new(
                py,
                LauncherCmd {
                    kind: "obs_event".to_string(),
                    payload: pd.into_any().unbind(),
                },
            )?;
            let bk = PyDict::new(py);
            bk.set_item("text", label)?;
            bk.set_item("command", ev_cb)?;
            tk.getattr("Button")?.call((&root,), Some(&bk))?.getattr("pack")?.call((), Some(&fkw))?;
        }
        let poll_cb = Py::new(
            py,
            LauncherCmd {
                kind: "obs_poll".to_string(),
                payload: slf.clone().unbind(),
            },
        )?;
        root.call_method1("after", (0, poll_cb))?;
        root.call_method0("mainloop")?;
        Ok(())
    })();
    if slf.getattr("registered")?.is_truthy()? {
        let _ = w32t.call_method1("WTSUnRegisterSessionNotification", (slf.getattr("window")?,));
    }
    let wnd = slf.getattr("window")?;
    if !wnd.is_none() {
        let _ = w32g.call_method1("DestroyWindow", (wnd,));
    }
    let _ = w32g.call_method1("UnregisterClass", (atom, hinst));
    let _ = obs_record(py, slf, "observer_closed", None, None);
    body_res
}

#[pyfunction]
pub fn cli_obs_main(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<()> {
    let ap_mod = py.import("argparse")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let kw_ap = PyDict::new(py);
    kw_ap.set_item("description", mod_obj.getattr("__doc__")?)?;
    let parser = ap_mod.getattr("ArgumentParser")?.call((), Some(&kw_ap))?;
    let add = parser.getattr("add_argument")?;

    let k1 = PyDict::new(py);
    k1.set_item("action", "store_true")?;
    k1.set_item("required", true)?;
    add.call(("--authorized-vm",), Some(&k1))?;

    let k2 = PyDict::new(py);
    k2.set_item("type", &path_cls)?;
    k2.set_item("required", true)?;
    k2.set_item("help", "New JSONL file in the guest lab directory")?;
    add.call(("--output",), Some(&k2))?;

    let args = parser.call_method0("parse_args")?;
    let w32t = py.import("win32ts")?;
    let pid: u32 = py.import("os")?.call_method0("getpid")?.extract()?;
    let sess: i64 = w32t.call_method1("ProcessIdToSessionId", (pid,))?.extract()?;
    let active: i64 = w32t.call_method0("WTSGetActiveConsoleSessionId")?.extract()?;
    if sess == 0 || sess != active {
        parser.call_method1("error", ("Run in the VM's interactive console session, not Session 0 or RDP.",))?;
    }
    let okw = PyDict::new(py);
    okw.set_item("encoding", "utf-8")?;
    let stream = args.getattr("output")?.getattr("open")?.call(("x",), Some(&okw))?;
    let run_res = (|| -> PyResult<()> {
        let tk_root = py.import("tkinter")?.call_method0("Tk")?;
        let obs = mod_obj.call_method1("Observer", (tk_root, &stream, sess))?;
        obs.call_method0("run")?;
        Ok(())
    })();
    let _ = stream.call_method0("close");
    run_res
}

// ============================================================================
// scripts/test_agent_vm_backend.py
// ============================================================================

#[pyfunction]
pub fn cli_vm_check(py: Python<'_>, condition: bool, description: &str) -> PyResult<()> {
    if !condition {
        return Err(PySystemExit::new_err(format!("FAIL: {description}")));
    }
    py_print(py, format!("PASS: {description}"))?;
    Ok(())
}

#[pyfunction]
pub fn cli_vm_main(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<()> {
    let ap_mod = py.import("argparse")?;
    let uuid_mod = py.import("uuid")?;
    let uuid_cls = uuid_mod.getattr("UUID")?;
    let uuid4 = uuid_mod.getattr("uuid4")?;
    let ap_kw = PyDict::new(py);
    ap_kw.set_item("description", mod_obj.getattr("__doc__")?)?;
    let parser = ap_mod.getattr("ArgumentParser")?.call((), Some(&ap_kw))?;
    let add = parser.getattr("add_argument")?;

    let k_req_flag = PyDict::new(py);
    k_req_flag.set_item("action", "store_true")?;
    k_req_flag.set_item("required", true)?;
    add.call(("--authorized-vm",), Some(&k_req_flag))?;

    for f in ["--origin", "--login"] {
        let k = PyDict::new(py);
        k.set_item("required", true)?;
        add.call((f,), Some(&k))?;
    }
    add.call1(("--ca",))?;

    let k_pin = PyDict::new(py);
    k_pin.set_item("action", "append")?;
    k_pin.set_item("required", true)?;
    add.call(("--pin",), Some(&k_pin))?;

    for f in ["--device-id", "--child-id"] {
        let k = PyDict::new(py);
        k.set_item("type", &uuid_cls)?;
        add.call((f,), Some(&k))?;
    }
    let k_otp = PyDict::new(py);
    k_otp.set_item("action", "store_true")?;
    add.call(("--otp",), Some(&k_otp))?;

    let k_mode = PyDict::new(py);
    k_mode.set_item(
        "choices",
        ("devices", "status", "heartbeat", "lock", "unlock", "pair-code", "expect-no-tray"),
    )?;
    k_mode.set_item("required", true)?;
    add.call(("--mode",), Some(&k_mode))?;

    let args = parser.call_method0("parse_args")?;
    let mode: String = args.getattr("mode")?.extract()?;
    if mode != "pair-code" && mode != "devices" && args.getattr("device_id")?.is_none() {
        parser.call_method1("error", ("--device-id is required for this mode",))?;
    }
    if mode == "pair-code" && args.getattr("child_id")?.is_none() {
        parser.call_method1("error", ("--child-id is required for pair-code",))?;
    }

    let tr_mod = py.import("agent.transport")?;
    let api_prefix: String = tr_mod.getattr("API")?.extract()?;
    let csrf_cookie: String = py.import("server.app.security")?.getattr("CSRF_COOKIE")?.extract()?;
    let origin: String = args.getattr("origin")?.extract()?;
    let tls = tr_mod
        .call_method1("Transport", (&origin, args.getattr("pin")?, args.getattr("ca")?))?
        .getattr("tls")?;
    let httpx_kw = PyDict::new(py);
    httpx_kw.set_item("base_url", &origin)?;
    httpx_kw.set_item("verify", tls)?;
    httpx_kw.set_item("trust_env", false)?;
    httpx_kw.set_item("timeout", 5)?;
    let client = py.import("httpx2")?.getattr("Client")?.call((), Some(&httpx_kw))?;
    client.call_method0("__enter__")?;

    let api_call = |method: &str, path: &str, data: Option<&Bound<'_, PyAny>>| -> PyResult<Bound<'_, PyAny>> {
        let opt = PyDict::new(py);
        if method != "GET" {
            let hdr = PyDict::new(py);
            hdr.set_item("Origin", &origin)?;
            let ck = client.getattr("cookies")?.call_method1("get", (&csrf_cookie, ""))?;
            hdr.set_item("X-CSRF-Token", ck)?;
            opt.set_item("headers", hdr)?;
            match data {
                Some(d) => opt.set_item("json", d)?,
                None => opt.set_item("json", py.None())?,
            }
        }
        let reply = client.getattr("request")?.call((method, format!("{api_prefix}{path}")), Some(&opt))?;
        reply.call_method0("raise_for_status")?;
        reply.call_method0("json")
    };

    let res = (|| -> PyResult<()> {
        api_call("GET", "/auth/csrf", None)?;
        let gp = py.import("getpass")?.getattr("getpass")?;
        let login_d = PyDict::new(py);
        login_d.set_item("login", args.getattr("login")?)?;
        login_d.set_item("password", gp.call1(("Lab parent password: ",))?)?;
        if args.getattr("otp")?.is_truthy()? {
            login_d.set_item("otp", gp.call1(("TOTP: ",))?)?;
        }
        api_call("POST", "/auth/login", Some(login_d.as_any()))?;
        if mode == "pair-code" {
            let b = PyDict::new(py);
            b.set_item("child_id", args.getattr("child_id")?.str()?)?;
            b.set_item("consent_version", "privacy-v1")?;
            let code = api_call("POST", "/enroll/create", Some(b.as_any()))?.get_item("code")?;
            py_print(py, code.str()?.extract::<String>()?)?;
            return Ok(());
        }
        if mode == "devices" {
            py_print(py, api_call("GET", "/devices", None)?.str()?.extract::<String>()?)?;
            return Ok(());
        }
        let device: String = args.getattr("device_id")?.str()?.extract()?;
        let status_path = format!("/devices/{device}/agent-status");
        let time_mod = py.import("time")?;
        let mono = time_mod.getattr("monotonic")?;
        if mode == "status" || mode == "expect-no-tray" {
            let report = api_call("GET", &status_path, None)?;
            py_print(py, report.str()?.extract::<String>()?)?;
            if mode == "expect-no-tray" {
                let deadline = mono.call0()?.extract::<f64>()? + 75.0;
                while mono.call0()?.extract::<f64>()? < deadline {
                    py.detach(|| std::thread::sleep(Duration::from_secs(5)));
                    let cur = api_call("GET", &status_path, None)?;
                    for f in ["boot_id", "sequence", "last_heartbeat"] {
                        if !cur.get_item(f)?.eq(&report.get_item(f)?)? {
                            mod_obj.call_method1("check", (false, "The device sent a heartbeat after the tray became unavailable"))?;
                        }
                    }
                }
                mod_obj.call_method1("check", (true, "No further heartbeat for 75 seconds. Verify SCM is stopped on the VM."))?;
            }
            return Ok(());
        }
        if mode == "heartbeat" {
            let first = api_call("GET", &status_path, None)?;
            let f_seq: i64 = first.get_item("sequence")?.extract()?;
            let f_boot = first.get_item("boot_id")?;
            let deadline = mono.call0()?.extract::<f64>()? + 75.0;
            while mono.call0()?.extract::<f64>()? < deadline {
                let rep = api_call("GET", &status_path, None)?;
                if rep.get_item("sequence")?.extract::<i64>()? > f_seq && rep.get_item("boot_id")?.eq(&f_boot)? {
                    let interval: i64 = rep.get_item("last_heartbeat")?.extract::<i64>()?
                        - rep.get_item("previous_heartbeat")?.extract::<i64>()?;
                    mod_obj.call_method1("check", ((58..=62).contains(&interval), format!("Heartbeat interval: {interval} s")))?;
                    mod_obj.call_method1("check", (rep.get_item("tray_present")?, "Heartbeat sees the authenticated tray"))?;
                    mod_obj.call_method1("check", (!rep.get_item("quota_used_sec")?.is_none(), "Heartbeat reports this device's used quota"))?;
                    return Ok(());
                }
                py.detach(|| std::thread::sleep(Duration::from_secs(1)));
            }
            return Err(PySystemExit::new_err("FAIL: no consecutive heartbeat in 75 s"));
        }
        let ans: String = py
            .import("builtins")?
            .getattr("input")?
            .call1((format!("Type VM to send {mode} to device {device}: "),))?
            .extract()?;
        if ans != "VM" {
            return Err(PySystemExit::new_err("No command sent."));
        }
        let kind = if mode == "lock" { "lock_now" } else { "unlock" };
        let start: f64 = mono.call0()?.extract()?;
        let body = PyDict::new(py);
        body.set_item("operation_id", uuid4.call0()?.str()?)?;
        body.set_item("device_id", &device)?;
        body.set_item("kind", kind)?;
        body.set_item("ttl_seconds", 60)?;
        let cmd = api_call("POST", "/commands", Some(body.as_any()))?;
        let cid: String = cmd.get_item("id")?.extract()?;
        for _ in 0..35 {
            let item = api_call("GET", &format!("/commands/{cid}"), None)?;
            let st: String = item.get_item("status")?.extract()?;
            if matches!(st.as_str(), "applied" | "failed" | "expired") {
                let secs = mono.call0()?.extract::<f64>()? - start;
                mod_obj.call_method1("check", (st == "applied", format!("Agent acknowledged {kind}")))?;
                mod_obj.call_method1("check", (secs < 5.0, format!("Parent request to agent ACK: {secs:.2} s")))?;
                py_print(py, "MANUAL: observe the Windows console and record the result.")?;
                return Ok(());
            }
            py.detach(|| std::thread::sleep(Duration::from_millis(200)));
        }
        Err(PySystemExit::new_err("FAIL: command did not reach a terminal state"))
    })();
    let _ = client.call_method1("__exit__", (py.None(), py.None(), py.None()));
    res
}
