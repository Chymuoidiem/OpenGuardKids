use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use crate::cli_launcher_app::{
    cli_start_clean_console_stream_line, cli_start_parse_port, cli_start_validate_pairing_code_format,
};
use crate::json_jcs::{parse_json_val_relaxed, JsonVal};
use crate::x509::compute_spki_pin_from_cert_bytes;

static CACHED_PATH_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_TIMER_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_THREAD_CLS: OnceLock<Py<PyAny>> = OnceLock::new();

fn cached_path_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_PATH_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let obj = py.import("pathlib")?.getattr("Path")?;
    let _ = CACHED_PATH_CLS.set(obj.clone().unbind());
    Ok(obj)
}

fn cached_timer_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_TIMER_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let obj = py.import("threading")?.getattr("Timer")?;
    let _ = CACHED_TIMER_CLS.set(obj.clone().unbind());
    Ok(obj)
}

fn cached_thread_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_THREAD_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let obj = py.import("threading")?.getattr("Thread")?;
    let _ = CACHED_THREAD_CLS.set(obj.clone().unbind());
    Ok(obj)
}

const MAX_PENDING_LOGS: usize = 500;
const COALESCE_INTERVAL_MS: u64 = 55;
const CONFIG_FILENAME: &str = ".ogk-launcher-config.json";

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct CoalesceInner {
    logs: Vec<String>,
    patches: BTreeMap<String, String>,
    timer_armed: bool,
    last_flush: Option<Instant>,
}

#[pyclass]
pub struct UiCoalescer {
    interval_ms: u64,
    seq: AtomicU64,
    inner: Mutex<CoalesceInner>,
}

#[pymethods]
impl UiCoalescer {
    #[new]
    #[pyo3(signature = (interval_ms = COALESCE_INTERVAL_MS))]
    pub fn new(interval_ms: u64) -> Self {
        Self {
            interval_ms: interval_ms.clamp(16, 250),
            seq: AtomicU64::new(0),
            inner: Mutex::new(CoalesceInner {
                logs: Vec::new(),
                patches: BTreeMap::new(),
                timer_armed: false,
                last_flush: None,
            }),
        }
    }

    pub fn bump_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    pub fn push_log(&self, line: &str) -> bool {
        let cleaned = cli_start_clean_console_stream_line(line);
        let trimmed = cleaned.trim_end();
        if trimmed.is_empty() {
            return false;
        }
        let mut g = self.inner.lock().unwrap();
        g.logs.push(trimmed.to_string());
        if g.logs.len() > MAX_PENDING_LOGS {
            let extra = g.logs.len() - MAX_PENDING_LOGS;
            g.logs.drain(0..extra);
        }
        if !g.timer_armed {
            g.timer_armed = true;
            true
        } else {
            false
        }
    }

    pub fn push_patch_json(&self, key: &str, json_val: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.patches.insert(key.to_string(), json_val.to_string());
        if !g.timer_armed {
            g.timer_armed = true;
            true
        } else {
            false
        }
    }

    pub fn flush_delay_sec(&self) -> f64 {
        let g = self.inner.lock().unwrap();
        let ms = match g.last_flush {
            None => self.interval_ms,
            Some(prev) => {
                let elapsed = prev.elapsed().as_millis() as u64;
                self.interval_ms.saturating_sub(elapsed).max(8)
            }
        };
        (ms as f64) / 1000.0
    }

    pub fn drain_json(&self) -> Option<String> {
        let mut g = self.inner.lock().unwrap();
        g.timer_armed = false;
        if g.logs.is_empty() && g.patches.is_empty() {
            return None;
        }
        g.last_flush = Some(Instant::now());
        let logs = std::mem::take(&mut g.logs);
        let patches = std::mem::take(&mut g.patches);

        let mut out = String::from("{\"logs\":[");
        for (i, line) in logs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_escape_str(line));
        }
        out.push_str("],\"patches\":{");
        for (i, (k, v)) in patches.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_escape_str(k));
            out.push(':');
            out.push_str(v);
        }
        out.push_str("}}");
        Some(out)
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap();
        g.logs.clear();
        g.patches.clear();
        g.timer_armed = false;
    }

    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }
}

#[pyclass]
pub struct BridgeCmd {
    kind: String,
    payload: Py<PyAny>,
}

#[pymethods]
impl BridgeCmd {
    #[pyo3(signature = (*args, **kwargs))]
    fn __call__(
        &self,
        py: Python<'_>,
        args: &Bound<'_, pyo3::types::PyTuple>,
        kwargs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyAny>> {
        let _ = kwargs;
        let ctx = self.payload.bind(py);
        match self.kind.as_str() {
            "flush_timer" => {
                bridge_flush_to_window(py, ctx)?;
                Ok(py.None())
            }
            "log_arg" => {
                if args.len() > 0 {
                    let msg: String = args.get_item(0)?.str()?.extract()?;
                    bridge_emit_log(py, ctx, &msg)?;
                }
                Ok(py.None())
            }
            "stream_proc" => {
                bridge_stream_proc_worker(py, &ctx.get_item("api")?, &ctx.get_item("proc")?)?;
                Ok(py.None())
            }
            "mode_worker" => {
                bridge_mode_worker(py, ctx.cast::<PyDict>()?)?;
                Ok(py.None())
            }
            "on_child_event" => {
                if args.len() > 0 {
                    let msg = args.get_item(0)?;
                    bridge_on_child_event(py, ctx, &msg)?;
                }
                Ok(py.None())
            }
            "on_child_exit" => {
                bridge_on_child_exit(py, ctx)?;
                Ok(py.None())
            }
            "pytest_worker" => {
                bridge_pytest_worker(py, ctx.cast::<PyDict>()?)?;
                Ok(py.None())
            }
            "on_shown" => {
                let win = ctx.get_item("win")?;
                let theme: String = ctx.get_item("theme")?.extract()?;
                let season: String = ctx
                    .get_item("season")
                    .ok()
                    .and_then(|v| v.extract::<String>().ok())
                    .unwrap_or_else(|| "default".to_string());
                let _ = ui_apply_dwm_titlebar(py, &win, &theme, &season);
                Ok(py.None())
            }
            "on_loaded" => {
                let api = ctx.get_item("api")?;
                let state_obj = api.getattr("_state")?;
                let state = state_obj.cast::<PyDict>()?;
                if let Some(win) = state.get_item("window")? {
                    if !win.is_none() {
                        if let Ok(snap) = build_snapshot_dict(py, &api) {
                            if let Ok(jv) = JsonVal::from_py(snap.as_any()) {
                                let json_s = py.detach(|| jv.to_json_string());
                                let js = format!("window.__ogkPush && window.__ogkPush({{\"logs\":[],\"patches\":{{\"snapshot\":{json_s}}}}});");
                                let _ = win.call_method1("evaluate_js", (js,));
                            }
                        }
                    }
                }
                Ok(py.None())
            }
            "on_closing" => {
                let allow = bridge_handle_window_closing(py, ctx)?;
                Ok(allow.into_pyobject(py)?.to_owned().into_any().unbind())
            }
            _ => Ok(py.None()),
        }
    }
}

fn config_path_from_root(root_str: &str) -> PathBuf {
    PathBuf::from(root_str).join(CONFIG_FILENAME)
}

fn default_config_dict(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("theme", "light")?;
    d.set_item("season", "default")?;
    d.set_item("mode", "localhost")?;
    d.set_item("port", 8443)?;
    d.set_item("port_preset", "8443")?;
    d.set_item("lan_host", "")?;
    d.set_item("auto_open_browser", true)?;
    d.set_item("auto_export_lan", true)?;
    d.set_item("ready_timeout", 45)?;
    d.set_item("origin", "")?;
    d.set_item("pin", "")?;
    d.set_item("ca_pem", "")?;
    d.set_item("expires_minutes", 15)?;
    d.set_item("pytest_scope", "quick")?;
    d.set_item("log_collapsed", true)?;
    Ok(d)
}

fn apply_config_patch<'py>(
    py: Python<'py>,
    cfg: &Bound<'py, PyDict>,
    patch: &Bound<'py, PyDict>,
) -> PyResult<()> {
    let _ = py;
    if let Some(v) = patch.get_item("theme")? {
        let s: String = v.extract().unwrap_or_else(|_| "light".to_string());
        if s == "dark" || s == "light" {
            cfg.set_item("theme", s)?;
        }
    }
    if let Some(v) = patch.get_item("season")? {
        let s: String = v.extract().unwrap_or_else(|_| "default".to_string());
        if s == "default" || s == "christmas" {
            cfg.set_item("season", s)?;
        }
    }
    if let Some(v) = patch.get_item("mode")? {
        let s: String = v.extract().unwrap_or_default();
        if matches!(s.as_str(), "localhost" | "lan-parent" | "lan-child") {
            cfg.set_item("mode", s)?;
        }
    }
    if let Some(v) = patch.get_item("port")? {
        let raw = v.str()?.extract::<String>()?;
        if let Ok(p) = cli_start_parse_port(&raw) {
            cfg.set_item("port", p)?;
            let preset = match p {
                8443 => "8443",
                9443 => "9443",
                _ => "custom",
            };
            cfg.set_item("port_preset", preset)?;
        }
    }
    if let Some(v) = patch.get_item("port_preset")? {
        let s: String = v.extract().unwrap_or_default();
        match s.as_str() {
            "8443" => {
                cfg.set_item("port_preset", "8443")?;
                cfg.set_item("port", 8443)?;
            }
            "9443" => {
                cfg.set_item("port_preset", "9443")?;
                cfg.set_item("port", 9443)?;
            }
            "custom" => {
                cfg.set_item("port_preset", "custom")?;
            }
            _ => {}
        }
    }
    for key in ["lan_host", "origin", "pin", "ca_pem"] {
        if let Some(v) = patch.get_item(key)? {
            let s: String = v.extract().unwrap_or_default();
            cfg.set_item(key, s.trim())?;
        }
    }
    for key in ["auto_open_browser", "auto_export_lan", "log_collapsed"] {
        if let Some(v) = patch.get_item(key)? {
            cfg.set_item(key, v.is_truthy()?)?;
        }
    }
    if let Some(v) = patch.get_item("ready_timeout")? {
        if let Ok(n) = v.extract::<i64>() {
            cfg.set_item("ready_timeout", n.clamp(15, 120))?;
        }
    }
    if let Some(v) = patch.get_item("expires_minutes")? {
        if let Ok(n) = v.extract::<i64>() {
            cfg.set_item("expires_minutes", n.clamp(5, 120))?;
        }
    }
    if let Some(v) = patch.get_item("pytest_scope")? {
        let s: String = v.extract().unwrap_or_default();
        if s == "quick" || s == "full" {
            cfg.set_item("pytest_scope", s)?;
        }
    }
    Ok(())
}

#[pyfunction]
pub fn ui_load_config(py: Python<'_>, root_path: &str) -> PyResult<Py<PyDict>> {
    let cfg = default_config_dict(py)?;
    let path = config_path_from_root(root_path);
    let parsed_opt: Option<JsonVal> = py.detach(move || {
        let raw = fs::read(&path).ok()?;
        let stripped = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
        parse_json_val_relaxed(stripped).ok()
    });
    if let Some(jv) = parsed_opt {
        if let Ok(py_obj) = jv.to_py(py) {
            if let Ok(patch) = py_obj.bind(py).cast::<PyDict>() {
                let _ = apply_config_patch(py, &cfg, patch);
            }
        }
    }
    Ok(cfg.unbind())
}

#[pyfunction]
pub fn ui_save_config(
    py: Python<'_>,
    root_path: &str,
    patch: &Bound<'_, PyDict>,
) -> PyResult<Py<PyDict>> {
    let current_py = ui_load_config(py, root_path)?;
    let cfg = current_py.bind(py);
    apply_config_patch(py, cfg, patch)?;
    let jv = JsonVal::from_py(cfg.as_any())?;
    let target = config_path_from_root(root_path);
    py.detach(move || -> Result<(), String> {
        let serialized = jv.to_json_pretty_string(2);
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = PathBuf::from(format!("{}.tmp", target.display()));
        fs::write(&tmp, serialized.as_bytes()).map_err(|e| e.to_string())?;
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
        Ok(())
    })
    .map_err(PyRuntimeError::new_err)?;
    Ok(current_py)
}

#[pyfunction]
#[pyo3(signature = (mode, *, child_locked=false, server_running=false, server_starting=false, child_running=false, child_profile_saved=false, pytest_running=false))]
pub fn ui_build_capabilities(
    py: Python<'_>,
    mode: &str,
    child_locked: bool,
    server_running: bool,
    server_starting: bool,
    child_running: bool,
    child_profile_saved: bool,
    pytest_running: bool,
) -> PyResult<Py<PyDict>> {
    let norm_mode = if matches!(mode, "localhost" | "lan-parent" | "lan-child") {
        mode
    } else {
        "localhost"
    };
    let genre = if child_locked { "child-locked" } else { norm_mode };

    let caps = PyDict::new(py);
    caps.set_item("genre", genre)?;
    caps.set_item("mode", norm_mode)?;
    caps.set_item("child_locked", child_locked)?;
    caps.set_item("show_mode_sidebar", !child_locked)?;
    caps.set_item("needs_lan_host", !child_locked && norm_mode == "lan-parent")?;
    caps.set_item("needs_port", !child_locked && (norm_mode == "localhost" || norm_mode == "lan-parent"))?;
    caps.set_item("needs_browser_toggle", !child_locked)?;
    caps.set_item("needs_auto_export_lan", !child_locked && norm_mode == "lan-parent")?;
    caps.set_item("needs_ready_timeout", !child_locked && (norm_mode == "localhost" || norm_mode == "lan-parent"))?;
    caps.set_item("needs_origin_trust", !child_locked)?;
    caps.set_item("needs_pairing_admin", !child_locked && (norm_mode == "localhost" || norm_mode == "lan-parent"))?;
    caps.set_item("needs_child_setup", !child_locked && norm_mode == "lan-child")?;
    caps.set_item("needs_packaging_tools", !child_locked)?;
    caps.set_item("needs_pytest_runner", !child_locked && (norm_mode == "localhost" || norm_mode == "lan-parent"))?;
    caps.set_item("needs_child_console", child_locked)?;
    caps.set_item("pytest_running", pytest_running)?;

    let tabs = PyList::empty(py);
    if child_locked {
        for (id, label) in [
            ("child_tasks", "Nhiệm vụ & Hỗ trợ"),
            ("child_history", "Lịch sử hôm nay"),
        ] {
            let td = PyDict::new(py);
            td.set_item("id", id)?;
            td.set_item("label", label)?;
            tabs.append(td)?;
        }
    } else if norm_mode == "lan-child" {
        for (id, label) in [
            ("connect", "Máy Mẹ & Kết nối"),
            ("pairing", "Ghép đôi Máy Con"),
            ("tools", "Dịch vụ & Đóng gói"),
        ] {
            let td = PyDict::new(py);
            td.set_item("id", id)?;
            td.set_item("label", label)?;
            tabs.append(td)?;
        }
    } else {
        for (id, label) in [
            ("connect", "Kết nối & Mạng"),
            ("pairing", "Ghép đôi & Thiết bị"),
            ("tools", "Đóng gói & Kiểm thử"),
        ] {
            let td = PyDict::new(py);
            td.set_item("id", id)?;
            td.set_item("label", label)?;
            tabs.append(td)?;
        }
    }
    caps.set_item("tabs", tabs)?;

    let primary = PyDict::new(py);
    let stop = PyDict::new(py);
    let secondary = PyList::empty(py);

    if child_locked {
        primary.set_item("id", "open_child_web")?;
        primary.set_item("label", "Mở bảng tin web của trẻ")?;
        primary.set_item("icon", "globe")?;
        primary.set_item("disabled", false)?;
        primary.set_item("busy", false)?;

        stop.set_item("visible", false)?;
        stop.set_item("enabled", false)?;
        stop.set_item("label", "Dừng dịch vụ")?;
        stop.set_item("kbd", "Ctrl+.")?;

        let s1 = PyDict::new(py);
        s1.set_item("id", "child_more_time")?;
        s1.set_item("label", "Xin thêm giờ")?;
        s1.set_item("icon", "clock")?;
        s1.set_item("disabled", !child_running)?;
        secondary.append(s1)?;

        let s2 = PyDict::new(py);
        s2.set_item("id", "unlock_parent")?;
        s2.set_item("label", "Mở khóa Phụ huynh")?;
        s2.set_item("icon", "lock-open")?;
        s2.set_item("disabled", false)?;
        secondary.append(s2)?;
    } else if norm_mode == "lan-child" {
        primary.set_item("id", "open_child_installer")?;
        primary.set_item("label", "Cài Dịch vụ Windows")?;
        primary.set_item("icon", "shield")?;
        primary.set_item("disabled", false)?;
        primary.set_item("busy", false)?;

        stop.set_item("visible", true)?;
        stop.set_item("enabled", child_running || server_running)?;
        stop.set_item("label", if child_running { "Dừng Máy Con" } else { "Dừng dịch vụ" })?;
        stop.set_item("kbd", "Ctrl+.")?;

        if child_profile_saved {
            let s1 = PyDict::new(py);
            s1.set_item("id", if child_running { "lock_child_console" } else { "run_saved_child" })?;
            s1.set_item("label", if child_running { "Mở Bảng của trẻ" } else { "Chạy hồ sơ đã lưu" })?;
            s1.set_item("icon", "play")?;
            s1.set_item("disabled", false)?;
            secondary.append(s1)?;

            let s2 = PyDict::new(py);
            s2.set_item("id", "open_child_web")?;
            s2.set_item("label", "Mở Web của trẻ")?;
            s2.set_item("icon", "globe")?;
            s2.set_item("disabled", false)?;
            secondary.append(s2)?;
        } else {
            let s1 = PyDict::new(py);
            s1.set_item("id", "focus_pairing_tab")?;
            s1.set_item("label", "Ghép đôi mã 8 ký tự")?;
            s1.set_item("icon", "link")?;
            s1.set_item("disabled", false)?;
            secondary.append(s1)?;
        }
    } else {
        if server_running {
            primary.set_item("id", "open_parent_web")?;
            primary.set_item("label", "Mở bảng điều khiển web")?;
            primary.set_item("icon", "globe")?;
            primary.set_item("disabled", false)?;
            primary.set_item("busy", false)?;
        } else {
            primary.set_item("id", "start_mode")?;
            primary.set_item(
                "label",
                if server_starting {
                    "Đang khởi động Server..."
                } else if norm_mode == "lan-parent" {
                    "Bật Máy Mẹ LAN"
                } else {
                    "Khởi chạy & Mở Web"
                },
            )?;
            primary.set_item("icon", "play")?;
            primary.set_item("disabled", server_starting)?;
            primary.set_item("busy", server_starting)?;
        }

        stop.set_item("visible", true)?;
        stop.set_item("enabled", server_running || server_starting)?;
        stop.set_item("label", "Dừng Server")?;
        stop.set_item("kbd", "Ctrl+.")?;

        if server_running {
            let s1 = PyDict::new(py);
            s1.set_item("id", "restart_server")?;
            s1.set_item("label", "Khởi động lại")?;
            s1.set_item("icon", "refresh")?;
            s1.set_item("disabled", server_starting)?;
            secondary.append(s1)?;

            let s2 = PyDict::new(py);
            s2.set_item("id", "export_zip")?;
            s2.set_item("label", "Xuất gói .zip")?;
            s2.set_item("icon", "package")?;
            s2.set_item("disabled", false)?;
            secondary.append(s2)?;
        } else {
            let s1 = PyDict::new(py);
            s1.set_item("id", "export_zip")?;
            s1.set_item("label", "Xuất gói Máy Con (.zip)")?;
            s1.set_item("icon", "package")?;
            s1.set_item("disabled", false)?;
            secondary.append(s1)?;
        }
    }

    caps.set_item("primary_action", primary)?;
    caps.set_item("stop_action", stop)?;
    caps.set_item("secondary_actions", secondary)?;
    Ok(caps.unbind())
}

#[cfg(windows)]
type DwmSetWindowAttributeFn = unsafe extern "system" fn(
    hwnd: *mut core::ffi::c_void,
    dw_attribute: u32,
    pv_attribute: *const core::ffi::c_void,
    cb_attribute: u32,
) -> i32;

#[cfg(windows)]
static DWM_SET_ATTR_FN: OnceLock<Option<DwmSetWindowAttributeFn>> = OnceLock::new();

#[cfg(windows)]
fn load_dwm_set_window_attribute() -> Option<DwmSetWindowAttributeFn> {
    *DWM_SET_ATTR_FN.get_or_init(|| unsafe {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        let mut dll: Vec<u16> = "dwmapi.dll".encode_utf16().collect();
        dll.push(0);
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, b"DwmSetWindowAttribute\0".as_ptr());
        proc.map(|f| std::mem::transmute::<_, DwmSetWindowAttributeFn>(f))
    })
}

#[pyfunction]
#[pyo3(signature = (window, theme, season="default"))]
pub fn ui_apply_dwm_titlebar(
    py: Python<'_>,
    window: &Bound<'_, PyAny>,
    theme: &str,
    season: &str,
) -> PyResult<bool> {
    #[cfg(not(windows))]
    {
        let _ = (py, window, theme, season);
        return Ok(false);
    }
    #[cfg(windows)]
    {
        let mut hwnd_val: isize = 0;
        if let Ok(direct_id) = window.extract::<i64>() {
            hwnd_val = direct_id as isize;
        } else if let Ok(native) = window.getattr("native") {
            if !native.is_none() {
                if let Ok(handle) = native.getattr("Handle") {
                    if let Ok(h) = handle.call_method0("ToInt64") {
                        hwnd_val = h.extract::<i64>().unwrap_or(0) as isize;
                    } else if let Ok(h) = handle.extract::<i64>() {
                        hwnd_val = h as isize;
                    }
                }
            }
        }
        let fallback_title: Option<String> = if hwnd_val == 0 {
            window
                .getattr("title")
                .ok()
                .and_then(|t| t.extract::<String>().ok())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let is_dark = theme == "dark";
        let is_christmas = season == "christmas";
        let applied = py.detach(move || -> bool {
            let mut hwnd = hwnd_val as *mut core::ffi::c_void;
            if hwnd.is_null() {
                if let Some(title_s) = fallback_title {
                    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;
                    let mut wide: Vec<u16> = title_s.encode_utf16().collect();
                    wide.push(0);
                    hwnd = unsafe { FindWindowW(std::ptr::null(), wide.as_ptr()) };
                }
            }
            if hwnd.is_null() {
                return false;
            }
            let Some(set_attr) = load_dwm_set_window_attribute() else {
                return false;
            };
            let dark_val: i32 = if is_dark { 1 } else { 0 };
            let mut ok = false;
            let hr20 = unsafe {
                set_attr(
                    hwnd,
                    20,
                    (&dark_val as *const i32) as *const core::ffi::c_void,
                    std::mem::size_of::<i32>() as u32,
                )
            };
            if hr20 == 0 {
                ok = true;
            } else {
                let hr19 = unsafe {
                    set_attr(
                        hwnd,
                        19,
                        (&dark_val as *const i32) as *const core::ffi::c_void,
                        std::mem::size_of::<i32>() as u32,
                    )
                };
                if hr19 == 0 {
                    ok = true;
                }
            }
            // DWMWA_CAPTION_COLOR (35): COLORREF 0x00BBGGRR matching --bg-app
            let colorref: i32 = match (is_dark, is_christmas) {
                (true, true) => 0x00050604,   // #040605
                (true, false) => 0x00000000,  // #000000
                (false, true) => 0x00EFF4F6,  // #F6F4EF
                (false, false) => 0x00EFF3F4, // #F4F3EF
            };
            let hr35 = unsafe {
                set_attr(
                    hwnd,
                    35,
                    (&colorref as *const i32) as *const core::ffi::c_void,
                    std::mem::size_of::<i32>() as u32,
                )
            };
            if hr35 == 0 {
                ok = true;
            }
            ok
        });
        Ok(applied)
    }
}

fn ensure_launcher_mod<'py>(py: Python<'py>, state: &Bound<'py, PyDict>) -> PyResult<Bound<'py, PyAny>> {
    let existing = state.get_item("launcher_mod")?;
    if let Some(m) = existing {
        if !m.is_none() {
            return Ok(m);
        }
    }
    let m = py.import("start_openguardkids")?;
    state.set_item("launcher_mod", &m)?;
    Ok(m.into_any())
}

fn ensure_child_runner<'py>(py: Python<'py>, state: &Bound<'py, PyDict>) -> PyResult<Bound<'py, PyAny>> {
    let existing = state.get_item("child_runner")?;
    if let Some(c) = existing {
        if !c.is_none() {
            return Ok(c);
        }
    }
    let mod_obj = ensure_launcher_mod(py, state)?;
    let cr = mod_obj.getattr("ChildRunnerProcess")?.call0()?;
    state.set_item("child_runner", &cr)?;
    Ok(cr)
}

fn first_existing_file(root: &Path, rel_paths: &[&str]) -> Option<PathBuf> {
    for rel in rel_paths {
        let p = root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(windows)]
fn fast_query_service_state_rust(service_name: &str) -> String {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_PAUSED, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED,
    };
    let mut wide: Vec<u16> = service_name.encode_utf16().collect();
    wide.push(0);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "Chưa cài đặt".to_string();
        }
        let svc = OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return "Chưa cài đặt".to_string();
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return "Chưa cài đặt".to_string();
        }
        match status.dwCurrentState {
            SERVICE_RUNNING => "Running".to_string(),
            SERVICE_STOPPED => "Stopped".to_string(),
            SERVICE_PAUSED => "Paused".to_string(),
            _ => "Đang chuyển trạng thái".to_string(),
        }
    }
}

#[cfg(not(windows))]
fn fast_query_service_state_rust(_service_name: &str) -> String {
    "Chưa cài đặt".to_string()
}

#[cfg(windows)]
fn fast_detect_lan_candidates_native() -> Vec<(String, String)> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let mut out = Vec::new();
    let mut buf_len: u32 = 16384;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut ret;
    for _ in 0..4 {
        ret = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        if ret != NO_ERROR {
            return out;
        }
        let mut seen = HashSet::new();
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let ad = unsafe { &*ptr };
            if ad.OperStatus == 1 && ad.IfType != 24 {
                let iface = if !ad.FriendlyName.is_null() {
                    let mut len = 0usize;
                    unsafe {
                        while *ad.FriendlyName.add(len) != 0 && len < 260 {
                            len += 1;
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(ad.FriendlyName, len))
                    }
                } else {
                    "LAN".to_string()
                };
                let mut ua = ad.FirstUnicastAddress;
                while !ua.is_null() {
                    let addr = unsafe { (*ua).Address.lpSockaddr };
                    if !addr.is_null() {
                        let fam = unsafe { (*addr).sa_family };
                        if fam == AF_INET {
                            let sa_in = addr as *const SOCKADDR_IN;
                            let bytes = unsafe { (*sa_in).sin_addr.S_un.S_addr.to_ne_bytes() };
                            let ip = format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
                            if !ip.starts_with("127.") && !ip.starts_with("169.254.") && seen.insert(ip.clone()) {
                                out.push((iface.clone(), ip));
                            }
                        }
                    }
                    ua = unsafe { (*ua).Next };
                }
            }
            ptr = ad.Next;
        }
        break;
    }
    out
}

#[cfg(not(windows))]
fn fast_detect_lan_candidates_native() -> Vec<(String, String)> {
    Vec::new()
}

fn fast_detect_lan_candidates_rust(py: Python<'_>) -> PyResult<Py<PyList>> {
    let pairs = py.detach(fast_detect_lan_candidates_native);
    let items = PyList::empty(py);
    for (iface, ip) in pairs {
        let d = PyDict::new(py);
        d.set_item("interface", iface)?;
        d.set_item("ip", ip)?;
        items.append(d)?;
    }
    Ok(items.unbind())
}

struct ChildProfileNative {
    enrolled: bool,
    child_name: String,
    device_id: String,
    child_id: String,
    origin: String,
    pins: Vec<String>,
    ca_pem: String,
}

impl ChildProfileNative {
    fn read(root_path: &Path) -> Self {
        let mut out = Self {
            enrolled: false,
            child_name: String::new(),
            device_id: String::new(),
            child_id: String::new(),
            origin: String::new(),
            pins: Vec::new(),
            ca_pem: String::new(),
        };
        let profile_path = root_path.join(".ogk-child-runtime").join("child-profile.json");
        if let Ok(raw) = fs::read(&profile_path) {
            let stripped = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
            if let Ok(JsonVal::Object(map)) = parse_json_val_relaxed(stripped) {
                if let Some(JsonVal::Bool(b)) = map.get("enrolled") {
                    out.enrolled = *b;
                }
                if let Some(JsonVal::Str(s)) = map.get("child_name") {
                    out.child_name = s.clone();
                }
                if let Some(JsonVal::Str(s)) = map.get("device_id") {
                    out.device_id = s.clone();
                }
                if let Some(JsonVal::Str(s)) = map.get("child_id") {
                    out.child_id = s.clone();
                }
                if let Some(JsonVal::Str(s)) = map.get("origin") {
                    out.origin = s.clone();
                }
                if let Some(JsonVal::Array(arr)) = map.get("pins") {
                    out.pins = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                }
                if let Some(JsonVal::Str(s)) = map.get("ca_pem") {
                    out.ca_pem = s.clone();
                }
            }
        }
        out
    }

    fn to_py(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let out = PyDict::new(py);
        out.set_item("enrolled", self.enrolled)?;
        out.set_item("child_name", &self.child_name)?;
        out.set_item("device_id", &self.device_id)?;
        out.set_item("child_id", &self.child_id)?;
        out.set_item("origin", &self.origin)?;
        out.set_item("pins", PyList::new(py, &self.pins)?)?;
        out.set_item("ca_pem", &self.ca_pem)?;
        Ok(out.unbind())
    }
}

fn fast_read_child_profile_rust(py: Python<'_>, root_path: &Path) -> PyResult<Py<PyDict>> {
    let pb = root_path.to_path_buf();
    let prof = py.detach(move || ChildProfileNative::read(&pb));
    prof.to_py(py)
}

struct SystemStatusNative {
    venv_ready: bool,
    venv_python: String,
    demo_db_exists: bool,
    lan_cert_ready: bool,
    lab_cert_ready: bool,
    bundle_ready: bool,
    bundle_dir: String,
    child_zip_ready: bool,
    user_child_paired: bool,
    child_service_state: String,
    child_install_exists: bool,
}

impl SystemStatusNative {
    fn collect(root_path: &Path, prof: &ChildProfileNative) -> Self {
        let venv_py_win = root_path.join(".venv").join("Scripts").join("python.exe");
        let venv_py_posix = root_path.join(".venv").join("bin").join("python");
        let venv_py = if venv_py_win.is_file() {
            Some(venv_py_win)
        } else if venv_py_posix.is_file() {
            Some(venv_py_posix)
        } else {
            None
        };
        let has_all = |dir: Option<&str>, names: [&str; 3]| -> bool {
            let base = match dir {
                Some(d) => root_path.join(d),
                None => root_path.to_path_buf(),
            };
            names.iter().all(|n| base.join(n).is_file())
        };
        let lan_ready = has_all(None, ["lan-ca.pem", "lan-cert.pem", "lan.key"])
            || has_all(Some("data"), ["lan-ca.pem", "lan-cert.pem", "lan.key"]);
        let lab_ready = has_all(None, ["lab-ca.pem", "lab-cert.pem", "lab.key"])
            || has_all(Some("data"), ["lab-ca.pem", "lab-cert.pem", "lab.key"]);
        let bundle_dir = root_path.join("OpenGuardKids-ChildInstaller");
        let bundle_setup = bundle_dir.join("child-setup.json");
        let zip_path = root_path.join("OpenGuardKids-ChildPC.zip");
        let db_exists = root_path.join("demo.sqlite3").is_file()
            || root_path.join("lan.sqlite3").is_file()
            || root_path.join("data").join("demo.sqlite3").is_file();
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let install_exists = Path::new(&pf).join("OpenGuardKids").exists();
        let service_state = fast_query_service_state_rust("OpenGuardKids");
        Self {
            venv_ready: venv_py.is_some(),
            venv_python: venv_py
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            demo_db_exists: db_exists,
            lan_cert_ready: lan_ready,
            lab_cert_ready: lab_ready,
            bundle_ready: bundle_setup.is_file(),
            bundle_dir: bundle_dir.to_string_lossy().into_owned(),
            child_zip_ready: zip_path.is_file(),
            user_child_paired: !prof.device_id.is_empty(),
            child_service_state: service_state,
            child_install_exists: install_exists,
        }
    }

    fn to_py(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let out = PyDict::new(py);
        out.set_item("venv_ready", self.venv_ready)?;
        out.set_item("venv_python", &self.venv_python)?;
        out.set_item("demo_db_exists", self.demo_db_exists)?;
        out.set_item("lan_cert_ready", self.lan_cert_ready)?;
        out.set_item("lab_cert_ready", self.lab_cert_ready)?;
        out.set_item("bundle_ready", self.bundle_ready)?;
        out.set_item("bundle_dir", &self.bundle_dir)?;
        out.set_item("child_zip_ready", self.child_zip_ready)?;
        out.set_item("user_child_paired", self.user_child_paired)?;
        out.set_item("child_service_state", &self.child_service_state)?;
        out.set_item("child_install_exists", self.child_install_exists)?;
        Ok(out.unbind())
    }
}

struct TrustDefaultsNative {
    origin: String,
    pins: Vec<String>,
    ca_pem: String,
}

impl TrustDefaultsNative {
    fn infer(root_path: &Path) -> Self {
        let mut out = Self {
            origin: "https://localhost:8443".to_string(),
            pins: Vec::new(),
            ca_pem: String::new(),
        };
        let bundle_setup = root_path.join("OpenGuardKids-ChildInstaller").join("child-setup.json");
        if let Ok(raw) = fs::read(&bundle_setup) {
            let stripped = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
            if let Ok(JsonVal::Object(map)) = parse_json_val_relaxed(stripped) {
                let orig = map
                    .get("origin")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let pins: Vec<String> = map
                    .get("pins")
                    .and_then(|v| match v {
                        JsonVal::Array(a) => Some(
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect(),
                        ),
                        _ => None,
                    })
                    .unwrap_or_default();
                let ca_rel = map
                    .get("ca_pem")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if !orig.is_empty() && !pins.is_empty() {
                    out.origin = orig;
                    out.pins = pins;
                    if !ca_rel.is_empty() {
                        let cp = Path::new(ca_rel);
                        let full_ca = if cp.is_absolute() {
                            cp.to_path_buf()
                        } else {
                            bundle_setup.parent().unwrap().join(cp)
                        };
                        if full_ca.is_file() {
                            out.ca_pem = full_ca.to_string_lossy().into_owned();
                        }
                    }
                    return out;
                }
            }
        }

        if let (Some(cert_p), Some(ca_p)) = (
            first_existing_file(root_path, &["lan-cert.pem", "data/lan-cert.pem"]),
            first_existing_file(root_path, &["lan-ca.pem", "data/lan-ca.pem"]),
        ) {
            if let Ok(raw) = fs::read(&cert_p) {
                if let Ok(pin) = compute_spki_pin_from_cert_bytes(&raw) {
                    out.pins.push(pin);
                }
            }
            out.ca_pem = ca_p.to_string_lossy().into_owned();
            return out;
        }

        if let Some(cert_p) = first_existing_file(root_path, &["lab-cert.pem", "data/lab-cert.pem"]) {
            if let Ok(raw) = fs::read(&cert_p) {
                if let Ok(pin) = compute_spki_pin_from_cert_bytes(&raw) {
                    out.pins.push(pin);
                }
            }
        }
        if let Some(ca_p) = first_existing_file(root_path, &["lab-ca.pem", "data/lab-ca.pem"]) {
            out.ca_pem = ca_p.to_string_lossy().into_owned();
        }
        out
    }
}

fn resolve_origin_pins_ca_with_defaults(
    py: Python<'_>,
    cfg_dict: &Bound<'_, PyDict>,
    defaults: &TrustDefaultsNative,
) -> PyResult<(String, Vec<String>, Py<PyAny>)> {
    let mut origin = cfg_dict
        .get_item("origin")?
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default()
        .trim()
        .to_string();
    if origin.is_empty() {
        origin = if defaults.origin.is_empty() {
            "https://localhost:8443".to_string()
        } else {
            defaults.origin.clone()
        };
    }

    let pin_s = cfg_dict
        .get_item("pin")?
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default()
        .trim()
        .to_string();
    let pins: Vec<String> = if !pin_s.is_empty() {
        vec![pin_s]
    } else {
        defaults.pins.clone()
    };

    let ca_s = cfg_dict
        .get_item("ca_pem")?
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default()
        .trim()
        .to_string();
    let default_ca = defaults.ca_pem.clone();
    let resolved_ca: Option<String> = py.detach(move || {
        if !ca_s.is_empty() && Path::new(&ca_s).is_file() {
            Some(ca_s)
        } else if !default_ca.is_empty() && Path::new(&default_ca).is_file() {
            Some(default_ca)
        } else {
            None
        }
    });
    let ca_obj = if let Some(ca_path) = resolved_ca {
        cached_path_cls(py)?.call1((ca_path,))?.unbind()
    } else {
        py.None()
    };
    Ok((origin, pins, ca_obj))
}

fn resolve_origin_pins_ca(
    py: Python<'_>,
    state: &Bound<'_, PyDict>,
) -> PyResult<(String, Vec<String>, Py<PyAny>)> {
    let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
    let cfg = state.get_item("config")?.unwrap();
    let cfg_dict = cfg.cast::<PyDict>()?;
    let defaults = py.detach(move || TrustDefaultsNative::infer(Path::new(&root_s)));
    resolve_origin_pins_ca_with_defaults(py, cfg_dict, &defaults)
}

fn schedule_coalescer_flush(py: Python<'_>, api: &Bound<'_, PyAny>) -> PyResult<()> {
    let coalescer_obj = api.getattr("_coalescer")?;
    let coalescer = coalescer_obj.cast::<UiCoalescer>()?;
    let delay = coalescer.borrow().flush_delay_sec();
    let p = PyDict::new(py);
    p.set_item("api", api)?;
    let cb = Py::new(
        py,
        BridgeCmd {
            kind: "flush_timer".to_string(),
            payload: p.into_any().unbind(),
        },
    )?;
    let timer = cached_timer_cls(py)?.call1((delay, cb))?;
    timer.setattr("daemon", true)?;
    timer.call_method0("start")?;
    Ok(())
}

fn bridge_flush_to_window(_py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let api = ctx.get_item("api")?;
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    if state
        .get_item("closing")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false)
    {
        return Ok(());
    }
    let coalescer_obj = api.getattr("_coalescer")?;
    let payload_opt = coalescer_obj.cast::<UiCoalescer>()?.borrow().drain_json();
    let Some(payload_json) = payload_opt else {
        return Ok(());
    };
    if let Some(win) = state.get_item("window")? {
        if !win.is_none() {
            let js = format!("window.__ogkPush && window.__ogkPush({payload_json});");
            let _ = win.call_method1("evaluate_js", (js,));
        }
    }
    Ok(())
}

fn bridge_emit_log(py: Python<'_>, ctx: &Bound<'_, PyAny>, msg: &str) -> PyResult<()> {
    let api = ctx.get_item("api")?;
    let cleaned = cli_start_clean_console_stream_line(msg);
    let trimmed = cleaned.trim_end();
    if trimmed.is_empty() {
        return Ok(());
    }
    {
        let lock = api.getattr("_lock")?;
        let _guard = lock.call_method0("__enter__")?;
        let state_obj = api.getattr("_state")?;
        let logs = state_obj.get_item("logs")?;
        let logs_list = logs.cast::<PyList>()?;
        logs_list.append(trimmed)?;
        while logs_list.len() > MAX_PENDING_LOGS {
            let _ = logs_list.del_item(0);
        }
        let _ = lock.call_method1("__exit__", (py.None(), py.None(), py.None()));
    }
    let coalescer_obj = api.getattr("_coalescer")?;
    let need_arm = coalescer_obj.cast::<UiCoalescer>()?.borrow().push_log(trimmed);
    if need_arm {
        let _ = schedule_coalescer_flush(py, &api);
    }
    Ok(())
}

fn push_patch_dict(py: Python<'_>, api: &Bound<'_, PyAny>, key: &str, val: &Bound<'_, PyAny>) -> PyResult<()> {
    let jv = JsonVal::from_py(val)?;
    let json_s = py.detach(|| jv.to_json_string());
    let need_arm = api
        .getattr("_coalescer")?
        .cast::<UiCoalescer>()?
        .borrow()
        .push_patch_json(key, &json_s);
    if need_arm {
        let _ = schedule_coalescer_flush(py, api);
    }
    Ok(())
}

fn build_snapshot_dict<'py>(py: Python<'py>, api: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
    let (prof_native, sys_native, trust_native) = py.detach(move || {
        let rp = Path::new(&root_s);
        let prof = ChildProfileNative::read(rp);
        let sys = SystemStatusNative::collect(rp, &prof);
        let trust = TrustDefaultsNative::infer(rp);
        (prof, sys, trust)
    });
    let prof_py = prof_native.to_py(py)?;
    let prof = prof_py.bind(py);
    let sys_st = sys_native.to_py(py)?;
    state.set_item("system_status", &sys_st)?;

    let cfg_obj = state.get_item("config")?.unwrap();
    let cfg = cfg_obj.cast::<PyDict>()?;
    let mode = cfg
        .get_item("mode")?
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_else(|| "localhost".to_string());
    let theme = cfg
        .get_item("theme")?
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_else(|| "light".to_string());
    let season = cfg
        .get_item("season")?
        .and_then(|v| v.extract::<String>().ok())
        .filter(|s| s == "christmas" || s == "default")
        .unwrap_or_else(|| "default".to_string());
    let child_locked = state
        .get_item("child_locked")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false);
    let server_proc = state.get_item("server_proc")?;
    let server_running = match server_proc {
        Some(ref p) if !p.is_none() => p.call_method0("poll")?.is_none(),
        _ => false,
    };
    state.set_item("server_running", server_running)?;
    let server_starting = state
        .get_item("server_starting")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false);
    let pytest_running = state
        .get_item("pytest_running")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false);

    let child_running = match state.get_item("child_runner")? {
        Some(ref cr) if !cr.is_none() => cr.call_method0("is_running")?.is_truthy()?,
        _ => false,
    };
    let child_profile_saved = prof_native.enrolled;

    let caps = ui_build_capabilities(
        py,
        &mode,
        child_locked,
        server_running,
        server_starting,
        child_running,
        child_profile_saved,
        pytest_running,
    )?;

    let (origin, pins, _ca) = resolve_origin_pins_ca_with_defaults(py, cfg, &trust_native)?;
    let child_web = format!("{}/child", origin.trim_end_matches('/'));

    let snap = PyDict::new(py);
    snap.set_item("theme", theme)?;
    snap.set_item("season", season)?;
    snap.set_item("mode", mode)?;
    snap.set_item("child_locked", child_locked)?;
    snap.set_item("server_running", server_running)?;
    snap.set_item("server_starting", server_starting)?;
    snap.set_item("child_running", child_running)?;
    snap.set_item("child_profile_saved", child_profile_saved)?;
    snap.set_item("pytest_running", pytest_running)?;
    snap.set_item("config", cfg)?;
    snap.set_item("capabilities", caps.bind(py))?;
    snap.set_item("system_status", sys_st)?;
    snap.set_item("lan_candidates", state.get_item("lan_candidates")?.unwrap())?;
    snap.set_item("effective_origin", origin)?;
    snap.set_item("effective_pin", pins.first().cloned().unwrap_or_default())?;
    snap.set_item("child_web_url", child_web)?;
    snap.set_item("child_snapshot", state.get_item("child_snapshot")?.unwrap())?;
    snap.set_item("child_profile", prof)?;
    snap.set_item(
        "parent_auth",
        {
            let pa = PyDict::new(py);
            let tok = state
                .get_item("parent_token")?
                .and_then(|v| v.extract::<String>().ok())
                .unwrap_or_default();
            pa.set_item("authenticated", !tok.is_empty())?;
            pa.set_item(
                "username",
                state
                    .get_item("parent_username")?
                    .and_then(|v| v.extract::<String>().ok())
                    .unwrap_or_default(),
            )?;
            pa.set_item(
                "children",
                state
                    .get_item("parent_children")?
                    .unwrap_or_else(|| PyList::empty(py).into_any()),
            )?;
            pa.set_item(
                "devices",
                state
                    .get_item("paired_devices")?
                    .unwrap_or_else(|| PyList::empty(py).into_any()),
            )?;
            pa.set_item(
                "pairing_code",
                state
                    .get_item("last_pairing_code")?
                    .and_then(|v| v.extract::<String>().ok())
                    .unwrap_or_default(),
            )?;
            pa.set_item(
                "pairing_expires",
                state
                    .get_item("last_pairing_expires")?
                    .and_then(|v| v.extract::<String>().ok())
                    .unwrap_or_default(),
            )?;
            pa
        },
    )?;
    snap.set_item("logs", state.get_item("logs")?.unwrap())?;
    Ok(snap)
}

#[pyfunction]
#[pyo3(signature = (api, initial_mode="localhost", *, demo_child=false))]
pub fn ui_bridge_init_state(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    initial_mode: &str,
    demo_child: bool,
) -> PyResult<()> {
    let mod_obj = py.import("start_openguardkids")?;
    let root = mod_obj.getattr("ROOT")?;
    let root_s: String = root.str()?.extract()?;
    let root_path = Path::new(&root_s);
    let cfg_py = ui_load_config(py, &root_s)?;
    let cfg = cfg_py.bind(py);
    let mode = if demo_child {
        "lan-child".to_string()
    } else if matches!(initial_mode, "localhost" | "lan-parent" | "lan-child") {
        initial_mode.to_string()
    } else {
        cfg.get_item("mode")?
            .and_then(|v| v.extract::<String>().ok())
            .unwrap_or_else(|| "localhost".to_string())
    };
    cfg.set_item("mode", &mode)?;

    let lan_candidates_py = fast_detect_lan_candidates_rust(py)?;
    let lan_candidates = lan_candidates_py.bind(py);
    let cur_lan: String = cfg
        .get_item("lan_host")?
        .and_then(|v| v.extract().ok())
        .unwrap_or_default();
    if cur_lan.is_empty() {
        for item_res in lan_candidates.try_iter()? {
            if let Ok(item) = item_res {
                let ip: String = item.call_method1("get", ("ip", ""))?.extract().unwrap_or_default();
                if !ip.is_empty() && ip != "127.0.0.1" {
                    cfg.set_item("lan_host", ip)?;
                    break;
                }
            }
        }
    }

    let prof_py = fast_read_child_profile_rust(py, root_path)?;
    let prof = prof_py.bind(py);
    let snap = PyDict::new(py);
    snap.set_item("running", false)?;
    snap.set_item("enrolled", prof.get_item("enrolled")?.unwrap_or_else(|| false.into_pyobject(py).unwrap().to_owned().into_any()))?;
    snap.set_item("child_name", prof.get_item("child_name")?.unwrap_or_else(|| "".into_pyobject(py).unwrap().into_any()))?;
    snap.set_item("device_id", prof.get_item("device_id")?.unwrap_or_else(|| "".into_pyobject(py).unwrap().into_any()))?;
    snap.set_item("child_id", prof.get_item("child_id")?.unwrap_or_else(|| "".into_pyobject(py).unwrap().into_any()))?;
    snap.set_item("policy_version", 0)?;
    snap.set_item("online", false)?;
    snap.set_item("remaining_sec", py.None())?;
    snap.set_item("used_sec", 0)?;
    snap.set_item("daily_limit_sec", 0)?;
    snap.set_item("simulated_locked", false)?;
    snap.set_item("lock_notice", "")?;
    snap.set_item("tasks", PyList::empty(py))?;
    snap.set_item("history", PyList::empty(py))?;
    snap.set_item("notice", "")?;

    let state = PyDict::new(py);
    state.set_item("root", root)?;
    state.set_item("root_str", root_s)?;
    state.set_item("launcher_mod", &mod_obj)?;
    state.set_item("window", py.None())?;
    state.set_item("config", cfg)?;
    state.set_item("lan_candidates", lan_candidates)?;
    state.set_item("system_status", PyDict::new(py))?;
    state.set_item("demo_child", demo_child)?;
    state.set_item("child_locked", demo_child)?;
    state.set_item("allow_close", false)?;
    state.set_item("closing", false)?;
    state.set_item("server_proc", py.None())?;
    state.set_item("server_starting", false)?;
    state.set_item("server_running", false)?;
    state.set_item("pytest_running", false)?;
    state.set_item("pair_busy", false)?;
    state.set_item("pending_pair_lock", false)?;
    state.set_item("child_runner", py.None())?;
    state.set_item("parent_client", py.None())?;
    state.set_item("parent_token", "")?;
    state.set_item("parent_username", "")?;
    state.set_item("parent_children", PyList::empty(py))?;
    state.set_item("paired_devices", PyList::empty(py))?;
    state.set_item("last_pairing_code", "")?;
    state.set_item("last_pairing_expires", "")?;
    state.set_item("child_snapshot", snap)?;
    state.set_item("logs", PyList::empty(py))?;

    api.setattr("_state", state)?;
    Ok(())
}

#[pyfunction]
pub fn ui_bridge_get_initial_state(py: Python<'_>, api: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let snap = build_snapshot_dict(py, api)?;
    Ok(snap.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, theme, seq=0))]
pub fn ui_bridge_set_theme(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    theme: &str,
    seq: u64,
) -> PyResult<Py<PyDict>> {
    let t = if theme == "dark" { "dark" } else { "light" };
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
    let patch = PyDict::new(py);
    patch.set_item("theme", t)?;
    let updated_cfg = ui_save_config(py, &root_s, &patch)?;
    let season = updated_cfg
        .bind(py)
        .get_item("season")?
        .and_then(|v| v.extract::<String>().ok())
        .filter(|s| s == "christmas" || s == "default")
        .unwrap_or_else(|| "default".to_string());
    state.set_item("config", &updated_cfg)?;
    if let Some(win) = state.get_item("window")? {
        if !win.is_none() {
            let _ = ui_apply_dwm_titlebar(py, &win, t, &season);
        }
    }
    let res = PyDict::new(py);
    res.set_item("ok", true)?;
    res.set_item("theme", t)?;
    res.set_item("season", season)?;
    res.set_item("seq", seq)?;
    Ok(res.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, season, seq=0))]
pub fn ui_bridge_set_season(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    season: &str,
    seq: u64,
) -> PyResult<Py<PyDict>> {
    let s = if season == "christmas" { "christmas" } else { "default" };
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
    let patch = PyDict::new(py);
    patch.set_item("season", s)?;
    let updated_cfg = ui_save_config(py, &root_s, &patch)?;
    let theme = updated_cfg
        .bind(py)
        .get_item("theme")?
        .and_then(|v| v.extract::<String>().ok())
        .filter(|t| t == "dark" || t == "light")
        .unwrap_or_else(|| "light".to_string());
    state.set_item("config", &updated_cfg)?;
    if let Some(win) = state.get_item("window")? {
        if !win.is_none() {
            let _ = ui_apply_dwm_titlebar(py, &win, &theme, s);
        }
    }
    let res = PyDict::new(py);
    res.set_item("ok", true)?;
    res.set_item("season", s)?;
    res.set_item("theme", theme)?;
    res.set_item("seq", seq)?;
    Ok(res.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, mode, seq=0))]
pub fn ui_bridge_select_mode(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    mode: &str,
    seq: u64,
) -> PyResult<Py<PyDict>> {
    if !matches!(mode, "localhost" | "lan-parent" | "lan-child") {
        return Err(PyValueError::new_err(format!("Chế độ không hợp lệ: {mode}")));
    }
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    if state
        .get_item("child_locked")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false)
    {
        return Err(PyRuntimeError::new_err("Bảng điều khiển đang khóa ở chế độ Trẻ em."));
    }
    let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
    let patch = PyDict::new(py);
    patch.set_item("mode", mode)?;
    let updated_cfg = ui_save_config(py, &root_s, &patch)?;
    state.set_item("config", updated_cfg)?;
    let snap = build_snapshot_dict(py, api)?;
    snap.set_item("seq", seq)?;
    Ok(snap.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, patch, seq=0))]
pub fn ui_bridge_update_settings(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    patch: &Bound<'_, PyDict>,
    seq: u64,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
    let updated_cfg = ui_save_config(py, &root_s, patch)?;
    let sync_dwm = patch.contains("theme")? || patch.contains("season")?;
    if sync_dwm {
        if let Some(win) = state.get_item("window")? {
            if !win.is_none() {
                let cfg_b = updated_cfg.bind(py);
                let theme = cfg_b
                    .get_item("theme")?
                    .and_then(|v| v.extract::<String>().ok())
                    .unwrap_or_else(|| "light".to_string());
                let season = cfg_b
                    .get_item("season")?
                    .and_then(|v| v.extract::<String>().ok())
                    .unwrap_or_else(|| "default".to_string());
                let _ = ui_apply_dwm_titlebar(py, &win, &theme, &season);
            }
        }
    }
    state.set_item("config", updated_cfg)?;
    let snap = build_snapshot_dict(py, api)?;
    snap.set_item("seq", seq)?;
    Ok(snap.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, mode="", seq=0))]
pub fn ui_bridge_start_mode(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    mode: &str,
    seq: u64,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let cfg_obj = state.get_item("config")?.unwrap();
    let cfg = cfg_obj.cast::<PyDict>()?;
    let target_mode = if mode.trim().is_empty() {
        cfg.get_item("mode")?
            .and_then(|v| v.extract::<String>().ok())
            .unwrap_or_else(|| "localhost".to_string())
    } else {
        mode.trim().to_string()
    };

    if target_mode == "lan-child" {
        return ui_bridge_open_child_installer_subprocess(py, api);
    }

    if state
        .get_item("server_starting")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false)
    {
        return Err(PyRuntimeError::new_err("Hệ thống đang khởi động, vui lòng chờ."));
    }

    let port_raw = cfg.get_item("port")?.unwrap().str()?.extract::<String>()?;
    let port = cli_start_parse_port(&port_raw)?;
    let lan_host = cfg
        .get_item("lan_host")?
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default();
    if target_mode == "lan-parent" && lan_host.trim().is_empty() {
        return Err(PyValueError::new_err("Vui lòng chọn hoặc nhập IP LAN của Máy Mẹ."));
    }

    state.set_item("server_starting", true)?;
    let wp = PyDict::new(py);
    wp.set_item("api", api)?;
    wp.set_item("mode", &target_mode)?;
    wp.set_item("host", lan_host.trim())?;
    wp.set_item("port", port)?;
    wp.set_item(
        "auto_export",
        cfg.get_item("auto_export_lan")?
            .and_then(|v| v.is_truthy().ok())
            .unwrap_or(true),
    )?;
    wp.set_item(
        "open_browser",
        cfg.get_item("auto_open_browser")?
            .and_then(|v| v.is_truthy().ok())
            .unwrap_or(true),
    )?;
    let cb = Py::new(
        py,
        BridgeCmd {
            kind: "mode_worker".to_string(),
            payload: wp.into_any().unbind(),
        },
    )?;
    let tk = PyDict::new(py);
    tk.set_item("target", cb)?;
    tk.set_item("daemon", true)?;
    cached_thread_cls(py)?.call((), Some(&tk))?.call_method0("start")?;

    let snap = build_snapshot_dict(py, api)?;
    snap.set_item("seq", seq)?;
    Ok(snap.unbind())
}

fn bridge_mode_worker(py: Python<'_>, wp: &Bound<'_, PyDict>) -> PyResult<()> {
    let api = wp.get_item("api")?.unwrap();
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let root = mod_obj.getattr("ROOT")?;
    let mode: String = wp.get_item("mode")?.unwrap().extract()?;
    let host: String = wp.get_item("host")?.unwrap().extract()?;
    let port: i64 = wp.get_item("port")?.unwrap().extract()?;
    let auto_export = wp.get_item("auto_export")?.unwrap().is_truthy()?;
    let open_browser = wp.get_item("open_browser")?.unwrap().is_truthy()?;

    let lctx = PyDict::new(py);
    lctx.set_item("api", &api)?;
    let _ = bridge_emit_log(py, &lctx, &format!("> Bắt đầu chế độ {mode}..."));

    let log_cb = Py::new(
        py,
        BridgeCmd {
            kind: "log_arg".to_string(),
            payload: lctx.clone().into_any().unbind(),
        },
    )?;
    let ekw = PyDict::new(py);
    ekw.set_item("host", &host)?;
    ekw.set_item("port", port)?;
    ekw.set_item(
        "export_dir",
        if mode == "lan-parent" && auto_export {
            mod_obj.getattr("DEFAULT_BUNDLE_DIR")?
        } else {
            py.None().into_bound(py)
        },
    )?;
    ekw.set_item("open_browser", open_browser)?;
    ekw.set_item("root", &root)?;
    ekw.set_item("stream_output", true)?;
    ekw.set_item("log_fn", log_cb)?;

    match mod_obj.getattr("execute_mode_pipeline")?.call((mode.as_str(),), Some(&ekw)) {
        Ok(res) => {
            state.set_item("server_starting", false)?;
            let proc = res.call_method1("get", ("proc",))?;
            if !proc.is_none() {
                state.set_item("server_proc", &proc)?;
                state.set_item("server_running", true)?;
                let sp = PyDict::new(py);
                sp.set_item("api", &api)?;
                sp.set_item("proc", proc)?;
                let scb = Py::new(
                    py,
                    BridgeCmd {
                        kind: "stream_proc".to_string(),
                        payload: sp.into_any().unbind(),
                    },
                )?;
                let tk = PyDict::new(py);
                tk.set_item("target", scb)?;
                tk.set_item("daemon", true)?;
                let _ = cached_thread_cls(py)?
                    .call((), Some(&tk))?
                    .call_method0("start");
            }
            let patch = PyDict::new(py);
            for (rk, ck) in [("origin", "origin"), ("pin", "pin"), ("ca_pem", "ca_pem")] {
                let v = res.call_method1("get", (rk,))?;
                if !v.is_none() && v.is_truthy().unwrap_or(false) {
                    let s: String = v.str()?.extract()?;
                    patch.set_item(ck, s)?;
                }
            }
            let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
            if patch.len() > 0 {
                if let Ok(updated_cfg) = ui_save_config(py, &root_s, &patch) {
                    state.set_item("config", updated_cfg)?;
                }
            }
            let _ = bridge_emit_log(py, &lctx, "[OK] Dịch vụ OpenGuard Kids đã sẵn sàng.");
            if let Ok(snap) = build_snapshot_dict(py, &api) {
                let _ = push_patch_dict(py, &api, "snapshot", &snap);
            }
        }
        Err(err) => {
            state.set_item("server_starting", false)?;
            let _ = bridge_emit_log(py, &lctx, &format!("[LOI] {}", err.value(py)));
            let err_d = PyDict::new(py);
            err_d.set_item("message", err.value(py).str()?)?;
            let _ = push_patch_dict(py, &api, "error_banner", &err_d);
            if let Ok(snap) = build_snapshot_dict(py, &api) {
                let _ = push_patch_dict(py, &api, "snapshot", &snap);
            }
        }
    }
    Ok(())
}

fn bridge_stream_proc_worker(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    proc: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let stdout = proc.getattr("stdout")?;
    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;
    if !stdout.is_none() {
        let iter_obj = stdout.try_iter()?;
        for raw_res in iter_obj {
            let Ok(raw_line) = raw_res else { break; };
            let state_obj = api.getattr("_state")?;
            if state_obj
                .cast::<PyDict>()?
                .get_item("closing")?
                .and_then(|v| v.is_truthy().ok())
                .unwrap_or(false)
            {
                break;
            }
            let cleaned = cli_start_clean_console_stream_line(&raw_line.str()?.extract::<String>()?);
            let t = cleaned.trim();
            if !t.is_empty() {
                let _ = bridge_emit_log(py, &lctx, t);
            }
        }
    }
    let _ = proc.call_method0("poll");
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    if state.get_item("server_proc")?.map(|p| p.is(proc)).unwrap_or(false) {
        state.set_item("server_proc", py.None())?;
        state.set_item("server_running", false)?;
        let _ = bridge_emit_log(py, &lctx, "[INFO] Server đã dừng.");
        if let Ok(snap) = build_snapshot_dict(py, api) {
            let _ = push_patch_dict(py, api, "snapshot", &snap);
        }
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (api, seq=0))]
pub fn ui_bridge_stop_services(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    seq: u64,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;

    if let Some(cr) = state.get_item("child_runner")? {
        if !cr.is_none() && cr.call_method0("is_running")?.is_truthy()? {
            cr.call_method0("stop")?;
            let _ = bridge_emit_log(py, &lctx, "[OK] Đã dừng tiến trình Máy Con.");
        }
    }
    if let Some(proc) = state.get_item("server_proc")? {
        if !proc.is_none() {
            let _ = mod_obj.call_method1("stop_server_process", (&proc,));
            state.set_item("server_proc", py.None())?;
            state.set_item("server_running", false)?;
            let _ = bridge_emit_log(py, &lctx, "[OK] Đã dừng Server.");
        }
    }
    let snap = build_snapshot_dict(py, api)?;
    snap.set_item("seq", seq)?;
    Ok(snap.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, seq=0))]
pub fn ui_bridge_restart_server(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    seq: u64,
) -> PyResult<Py<PyDict>> {
    let _ = ui_bridge_stop_services(py, api, seq)?;
    ui_bridge_start_mode(py, api, "", seq)
}

#[pyfunction]
#[pyo3(signature = (api, target="parent"))]
pub fn ui_bridge_open_web_url(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    target: &str,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let (origin, _pins, _ca) = resolve_origin_pins_ca(py, state)?;
    let url = if target == "child" {
        mod_obj.call_method1("child_view_url", (&origin,))?.extract::<String>()?
    } else {
        origin
    };
    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;
    let _ = bridge_emit_log(py, &lctx, &format!("> Mở trình duyệt: {url}"));
    mod_obj.getattr("webbrowser")?.call_method1("open", (&url,))?;
    let res = PyDict::new(py);
    res.set_item("ok", true)?;
    res.set_item("url", url)?;
    Ok(res.unbind())
}

#[pyfunction]
pub fn ui_bridge_open_child_installer_subprocess(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let root = mod_obj.getattr("ROOT")?;
    let (origin, pins, ca) = resolve_origin_pins_ca(py, state)?;
    let ckw = PyDict::new(py);
    ckw.set_item("origin", &origin)?;
    ckw.set_item("pins", pins)?;
    ckw.set_item("ca_pem", ca)?;
    ckw.set_item("cli", false)?;
    let cmd = mod_obj.getattr("child_installer_command")?.call((&root,), Some(&ckw))?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", root.str()?)?;
    mod_obj.getattr("subprocess")?.getattr("Popen")?.call((cmd,), Some(&kw))?;
    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;
    let _ = bridge_emit_log(
        py,
        &lctx,
        "[OK] Đã mở Trình cài đặt Dịch vụ Windows (tiến trình độc lập).",
    );
    let res = PyDict::new(py);
    res.set_item("ok", true)?;
    Ok(res.unbind())
}

#[pyfunction]
pub fn ui_bridge_open_child_demo_subprocess(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let py_exe = mod_obj.getattr("sys")?.getattr("executable")?;
    let start_py = mod_obj.getattr("ROOT")?.call_method1("joinpath", ("start_openguardkids.py",))?;
    let cmd = PyList::new(py, [py_exe.str()?, start_py.str()?, "--demo-child".into_pyobject(py)?.str()?])?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", mod_obj.getattr("ROOT")?.str()?)?;
    mod_obj.getattr("subprocess")?.getattr("Popen")?.call((cmd,), Some(&kw))?;
    let res = PyDict::new(py);
    res.set_item("ok", true)?;
    Ok(res.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, username, password, otp=""))]
pub fn ui_bridge_parent_login(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    username: &str,
    password: &str,
    otp: &str,
) -> PyResult<Py<PyDict>> {
    if username.trim().is_empty() || password.is_empty() {
        return Err(PyValueError::new_err("Vui lòng nhập tài khoản và mật khẩu phụ huynh."));
    }
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let (origin, pins, ca) = resolve_origin_pins_ca(py, state)?;
    let pkw = PyDict::new(py);
    pkw.set_item("ca_pem", &ca)?;
    pkw.set_item("pins", pins)?;
    let client = mod_obj.getattr("PinnedParentClient")?.call((&origin,), Some(&pkw))?;
    let token: String = client
        .call_method1("login", (username.trim(), password, otp.trim()))?
        .extract()?;
    let children = client.call_method1("list_children", (&token,))?;
    let devices = client.call_method1("list_devices", (&token,))?;

    state.set_item("parent_client", &client)?;
    state.set_item("parent_token", &token)?;
    state.set_item("parent_username", username.trim())?;
    state.set_item("parent_children", &children)?;
    state.set_item("paired_devices", &devices)?;

    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;
    let _ = bridge_emit_log(py, &lctx, &format!("[OK] Đã đăng nhập phụ huynh ({}).", username.trim()));
    Ok(build_snapshot_dict(py, api)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, child_id="", expires_minutes=15, consent_ack=false))]
pub fn ui_bridge_generate_pairing_code(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    child_id: &str,
    expires_minutes: i64,
    consent_ack: bool,
) -> PyResult<Py<PyDict>> {
    if !consent_ack {
        return Err(PyValueError::new_err(
            "Vui lòng xác nhận thông báo minh bạch privacy-v1 trước khi tạo mã ghép đôi.",
        ));
    }
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let client = state.get_item("parent_client")?.unwrap_or_else(|| py.None().into_bound(py));
    let token: String = state
        .get_item("parent_token")?
        .and_then(|v| v.extract().ok())
        .unwrap_or_default();
    if client.is_none() || token.is_empty() {
        return Err(PyRuntimeError::new_err("Hãy đăng nhập phụ huynh trước."));
    }
    let picked_child = if !child_id.trim().is_empty() {
        child_id.trim().to_string()
    } else {
        let ch_list = state.get_item("parent_children")?.unwrap();
        let mut first_id = String::new();
        for item_res in ch_list.try_iter()? {
            if let Ok(item) = item_res {
                first_id = item.call_method1("get", ("id", ""))?.extract().unwrap_or_default();
                if !first_id.is_empty() {
                    break;
                }
            }
        }
        first_id
    };
    if picked_child.is_empty() {
        return Err(PyValueError::new_err("Chưa có hồ sơ trẻ em trên server."));
    }
    let mins = expires_minutes.clamp(5, 120);
    let res = client.call_method1(
        "create_pairing_code",
        (&token, &picked_child, mins, "privacy-v1"),
    )?;
    let code: String = res.call_method1("get", ("code", ""))?.extract()?;
    let expires_at: String = res.call_method1("get", ("expires_at", ""))?.extract()?;
    state.set_item("last_pairing_code", &code)?;
    state.set_item("last_pairing_expires", &expires_at)?;

    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;
    let _ = bridge_emit_log(
        py,
        &lctx,
        &format!("[OK] Mã ghép đôi 8 ký tự: {code} (hết hạn {expires_at})."),
    );
    Ok(build_snapshot_dict(py, api)?.unbind())
}

#[pyfunction]
pub fn ui_bridge_list_parent_devices(py: Python<'_>, api: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let client = state.get_item("parent_client")?.unwrap_or_else(|| py.None().into_bound(py));
    let token: String = state
        .get_item("parent_token")?
        .and_then(|v| v.extract().ok())
        .unwrap_or_default();
    if client.is_none() || token.is_empty() {
        return Err(PyRuntimeError::new_err("Hãy đăng nhập phụ huynh trước."));
    }
    let devices = client.call_method1("list_devices", (&token,))?;
    state.set_item("paired_devices", &devices)?;
    Ok(build_snapshot_dict(py, api)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, code="", use_saved=false, lock_console=true))]
pub fn ui_bridge_pair_child_demo(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    code: &str,
    use_saved: bool,
    lock_console: bool,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let cr = ensure_child_runner(py, state)?;
    let (origin, pins, ca) = resolve_origin_pins_ca(py, state)?;
    let norm_code = if use_saved {
        String::new()
    } else {
        cli_start_validate_pairing_code_format(code)?
    };
    let root = mod_obj.getattr("ROOT")?;
    let prof = mod_obj.call_method1("read_child_runner_profile", (&root,))?;
    if use_saved && !prof.call_method1("get", ("enrolled", false))?.is_truthy()? {
        return Err(PyRuntimeError::new_err(
            "Chưa có hồ sơ Máy Con đã ghép đôi. Hãy nhập mã 8 ký tự trước.",
        ));
    }
    let child_name: String = prof.call_method1("get", ("child_name", ""))?.extract().unwrap_or_default();
    let p_ev = PyDict::new(py);
    p_ev.set_item("api", api)?;
    let ev_cb = Py::new(
        py,
        BridgeCmd {
            kind: "on_child_event".to_string(),
            payload: p_ev.clone().into_any().unbind(),
        },
    )?;
    let ex_cb = Py::new(
        py,
        BridgeCmd {
            kind: "on_child_exit".to_string(),
            payload: p_ev.into_any().unbind(),
        },
    )?;
    let skw = PyDict::new(py);
    skw.set_item("origin", &origin)?;
    skw.set_item("pins", pins)?;
    skw.set_item("ca_pem", ca)?;
    skw.set_item("code", &norm_code)?;
    skw.set_item("child_name", child_name)?;
    skw.set_item("on_event", ev_cb)?;
    skw.set_item("on_exit", ex_cb)?;
    cr.getattr("start")?.call((), Some(&skw))?;
    if lock_console {
        state.set_item("child_locked", true)?;
    }
    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;
    let _ = bridge_emit_log(
        py,
        &lctx,
        if use_saved {
            "[OK] Đang kết nối hồ sơ Máy Con đã lưu..."
        } else {
            "[OK] Đang ghép đôi Máy Con với mã 8 ký tự..."
        },
    );
    Ok(build_snapshot_dict(py, api)?.unbind())
}

fn bridge_on_child_event(py: Python<'_>, ctx: &Bound<'_, PyAny>, msg: &Bound<'_, PyAny>) -> PyResult<()> {
    let api = ctx.get_item("api")?;
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let ev_type: String = msg.call_method1("get", ("event", ""))?.extract().unwrap_or_default();
    let lctx = PyDict::new(py);
    lctx.set_item("api", &api)?;
    match ev_type.as_str() {
        "log" => {
            let line: String = msg.call_method1("get", ("message", ""))?.extract().unwrap_or_default();
            bridge_emit_log(py, &lctx, &line)?;
        }
        "state" => {
            let snap_obj = state.get_item("child_snapshot")?.unwrap();
            let snap = snap_obj.cast::<PyDict>()?;
            for k in [
                "running",
                "enrolled",
                "child_name",
                "device_id",
                "child_id",
                "policy_version",
                "online",
                "remaining_sec",
                "used_sec",
                "daily_limit_sec",
                "simulated_locked",
                "lock_notice",
                "tasks",
                "history",
            ] {
                if msg.call_method1("__contains__", (k,))?.is_truthy()? {
                    snap.set_item(k, msg.get_item(k)?)?;
                }
            }
            if snap.call_method1("get", ("enrolled", false))?.is_truthy()? {
                state.set_item("child_locked", true)?;
            }
            if let Ok(full_snap) = build_snapshot_dict(py, &api) {
                let _ = push_patch_dict(py, &api, "snapshot", &full_snap);
            }
        }
        "error" => {
            let emsg: String = msg.call_method1("get", ("message", ""))?.extract().unwrap_or_default();
            let _ = bridge_emit_log(py, &lctx, &format!("[LOI] Máy Con: {emsg}"));
            let err_d = PyDict::new(py);
            err_d.set_item("message", emsg)?;
            let _ = push_patch_dict(py, &api, "error_banner", &err_d);
        }
        _ => {}
    }
    Ok(())
}

fn bridge_on_child_exit(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let api = ctx.get_item("api")?;
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let snap_obj = state.get_item("child_snapshot")?.unwrap();
    let snap = snap_obj.cast::<PyDict>()?;
    snap.set_item("running", false)?;
    snap.set_item("online", false)?;
    snap.set_item("simulated_locked", false)?;
    if let Ok(full_snap) = build_snapshot_dict(py, &api) {
        let _ = push_patch_dict(py, &api, "snapshot", &full_snap);
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (api, action, payload=None))]
pub fn ui_bridge_child_action(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    action: &str,
    payload: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let cr = ensure_child_runner(py, state)?;
    let cmd = PyDict::new(py);
    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;

    match action {
        "more_time" => {
            cmd.set_item("cmd", "more_time")?;
            if !cr.call_method1("send", (cmd,))?.is_truthy()? {
                return Err(PyRuntimeError::new_err("Máy Con chưa kết nối tới Máy Mẹ."));
            }
            let _ = bridge_emit_log(py, &lctx, "> Đã gửi yêu cầu Xin thêm giờ tới phụ huynh.");
        }
        "task_submit" => {
            let tid = payload
                .and_then(|p| p.get_item("task_id").ok().flatten())
                .and_then(|v| v.extract::<String>().ok())
                .unwrap_or_default();
            if tid.is_empty() {
                return Err(PyValueError::new_err("Vui lòng chọn nhiệm vụ."));
            }
            cmd.set_item("cmd", "task_submit")?;
            cmd.set_item("task_id", tid)?;
            if !cr.call_method1("send", (cmd,))?.is_truthy()? {
                return Err(PyRuntimeError::new_err("Máy Con chưa kết nối tới Máy Mẹ."));
            }
            let _ = bridge_emit_log(py, &lctx, "> Đã gửi hoàn thành nhiệm vụ để phụ huynh duyệt.");
        }
        "report_domain" => {
            let dom = payload
                .and_then(|p| p.get_item("domain").ok().flatten())
                .and_then(|v| v.extract::<String>().ok())
                .unwrap_or_default();
            if dom.trim().is_empty() {
                return Err(PyValueError::new_err("Vui lòng nhập tên miền hợp lệ."));
            }
            cmd.set_item("cmd", "report_domain")?;
            cmd.set_item("domain", dom.trim())?;
            if !cr.call_method1("send", (cmd,))?.is_truthy()? {
                return Err(PyRuntimeError::new_err("Máy Con chưa kết nối tới Máy Mẹ."));
            }
            let _ = bridge_emit_log(py, &lctx, &format!("> Đã báo chặn nhầm cho tên miền '{}'.", dom.trim()));
        }
        "refresh" => {
            cmd.set_item("cmd", "refresh_view")?;
            let _ = cr.call_method1("send", (cmd,))?;
        }
        "disconnect" => {
            cr.call_method0("disconnect")?;
            state.set_item("child_locked", false)?;
            let snap_obj = state.get_item("child_snapshot")?.unwrap();
            let snap = snap_obj.cast::<PyDict>()?;
            snap.set_item("running", false)?;
            snap.set_item("enrolled", false)?;
            snap.set_item("online", false)?;
            snap.set_item("child_name", "")?;
            snap.set_item("device_id", "")?;
            snap.set_item("remaining_sec", py.None())?;
            snap.set_item("simulated_locked", false)?;
            let _ = bridge_emit_log(py, &lctx, "[OK] Đã ngắt kết nối Máy Con.");
        }
        "lock_console" => {
            state.set_item("child_locked", true)?;
        }
        _ => return Err(PyValueError::new_err(format!("Hành động không hỗ trợ: {action}"))),
    }

    Ok(build_snapshot_dict(py, api)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, username, password, otp="", intent="unlock"))]
pub fn ui_bridge_verify_unlock(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    username: &str,
    password: &str,
    otp: &str,
    intent: &str,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let (origin, pins, ca) = resolve_origin_pins_ca(py, state)?;
    let snap_obj = state.get_item("child_snapshot")?.unwrap();
    let child_id: String = snap_obj.call_method1("get", ("child_id", ""))?.extract().unwrap_or_default();
    let device_id: String = snap_obj.call_method1("get", ("device_id", ""))?.extract().unwrap_or_default();

    let vkw = PyDict::new(py);
    vkw.set_item("origin", &origin)?;
    vkw.set_item("pins", pins)?;
    vkw.set_item("ca_pem", ca)?;
    vkw.set_item("child_id", child_id)?;
    vkw.set_item("device_id", device_id)?;
    vkw.set_item("username", username.trim())?;
    vkw.set_item("password", password)?;
    vkw.set_item("otp", otp.trim())?;
    let res = mod_obj.getattr("verify_parent_unlock")?.call((), Some(&vkw))?;
    let ok = res.get_item(0)?.is_truthy()?;
    let msg: String = res.get_item(1)?.extract()?;

    let out = PyDict::new(py);
    out.set_item("ok", ok)?;
    out.set_item("message", &msg)?;
    out.set_item("intent", intent)?;
    if ok {
        let lctx = PyDict::new(py);
        lctx.set_item("api", api)?;
        match intent {
            "dismiss_sim_lock" => {
                if let Some(cr) = state.get_item("child_runner")? {
                    if !cr.is_none() {
                        let d = PyDict::new(py);
                        d.set_item("cmd", "dismiss_lock")?;
                        let _ = cr.call_method1("send", (d,))?;
                    }
                }
                let snap = snap_obj.cast::<PyDict>()?;
                snap.set_item("simulated_locked", false)?;
                snap.set_item("lock_notice", "")?;
                let _ = bridge_emit_log(py, &lctx, &format!("[OK] Phụ huynh gỡ khóa tạm thời ({msg})."));
            }
            "close" => {
                state.set_item("allow_close", true)?;
                state.set_item("child_locked", false)?;
                let _ = bridge_emit_log(py, &lctx, &format!("[OK] Phụ huynh xác thực đóng ứng dụng ({msg})."));
                if let Some(win) = state.get_item("window")? {
                    if !win.is_none() {
                        let _ = win.call_method0("destroy");
                    }
                }
            }
            _ => {
                state.set_item("child_locked", false)?;
                let _ = bridge_emit_log(py, &lctx, &format!("[OK] Phụ huynh đã mở khóa Trung Tâm Điều Khiển ({msg})."));
            }
        }
        out.set_item("snapshot", build_snapshot_dict(py, api)?)?;
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn ui_bridge_export_child_zip(py: Python<'_>, api: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let root = mod_obj.getattr("ROOT")?;
    let cfg_obj = state.get_item("config")?.unwrap();
    let cfg = cfg_obj.cast::<PyDict>()?;
    let port_raw = cfg.get_item("port")?.unwrap().str()?.extract::<String>()?;
    let port = cli_start_parse_port(&port_raw)?;
    let lan_host: String = cfg.get_item("lan_host")?.unwrap().extract().unwrap_or_default();
    let mode: String = cfg.get_item("mode")?.unwrap().extract().unwrap_or_default();
    let (origin, pins, ca) = resolve_origin_pins_ca(py, state)?;

    let ekw = PyDict::new(py);
    ekw.set_item("root", root)?;
    if mode == "lan-parent" && !lan_host.trim().is_empty() {
        ekw.set_item("lan_host", lan_host.trim())?;
        ekw.set_item("port", port)?;
    } else {
        ekw.set_item("origin", origin)?;
        ekw.set_item("pins", pins)?;
        ekw.set_item("ca_pem", ca)?;
    }
    let res = mod_obj.getattr("export_child_zip_package")?.call((), Some(&ekw))?;
    let lctx = PyDict::new(py);
    lctx.set_item("api", api)?;
    let zp: String = res.get_item("zip_path")?.extract()?;
    let nf: usize = res.get_item("files")?.extract()?;
    let _ = bridge_emit_log(
        py,
        &lctx,
        &format!("[OK] Đã xuất gói .zip sạch: {zp} ({nf} tệp, không chứa khóa bí mật hay SQLite)."),
    );
    let out = PyDict::new(py);
    out.set_item("ok", true)?;
    out.set_item("result", res)?;
    out.set_item("snapshot", build_snapshot_dict(py, api)?)?;
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (api, scope="quick"))]
pub fn ui_bridge_run_pytest(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    scope: &str,
) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    if state
        .get_item("pytest_running")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false)
    {
        return Err(PyRuntimeError::new_err("Phiên kiểm thử pytest đang chạy."));
    }
    state.set_item("pytest_running", true)?;
    let wp = PyDict::new(py);
    wp.set_item("api", api)?;
    wp.set_item("quick", scope != "full")?;
    let cb = Py::new(
        py,
        BridgeCmd {
            kind: "pytest_worker".to_string(),
            payload: wp.into_any().unbind(),
        },
    )?;
    let tk = PyDict::new(py);
    tk.set_item("target", cb)?;
    tk.set_item("daemon", true)?;
    cached_thread_cls(py)?.call((), Some(&tk))?.call_method0("start")?;

    Ok(build_snapshot_dict(py, api)?.unbind())
}

fn bridge_pytest_worker(py: Python<'_>, wp: &Bound<'_, PyDict>) -> PyResult<()> {
    let api = wp.get_item("api")?.unwrap();
    let quick = wp.get_item("quick")?.unwrap().is_truthy()?;
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let root = mod_obj.getattr("ROOT")?;
    let lctx = PyDict::new(py);
    lctx.set_item("api", &api)?;

    let py_exe: String = mod_obj
        .call_method1("ensure_venv_python", (&root,))
        .and_then(|p| p.str()?.extract::<String>())
        .unwrap_or_else(|_| mod_obj.getattr("sys").unwrap().getattr("executable").unwrap().str().unwrap().extract().unwrap());
    let cmd = PyList::new(py, [&py_exe, "-m", "pytest", "-p", "no:cacheprovider"])?;
    if quick {
        cmd.append("-k")?;
        cmd.append("test_child_installer or test_desktop_ui")?;
    }
    cmd.append("-q")?;
    let _ = bridge_emit_log(
        py,
        &lctx,
        if quick { "> Chạy kiểm thử nhanh..." } else { "> Chạy toàn bộ bộ kiểm thử..." },
    );
    let sp_mod = mod_obj.getattr("subprocess")?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", root.str()?)?;
    kw.set_item("stdout", sp_mod.getattr("PIPE")?)?;
    kw.set_item("stderr", sp_mod.getattr("STDOUT")?)?;
    kw.set_item("text", true)?;
    kw.set_item("encoding", "utf-8")?;
    kw.set_item("errors", "replace")?;
    kw.set_item("bufsize", 1)?;

    match sp_mod.getattr("Popen")?.call((cmd,), Some(&kw)) {
        Ok(proc) => {
            if let Ok(iter) = proc.getattr("stdout")?.try_iter() {
                for raw in iter.flatten() {
                    if state
                        .get_item("closing")?
                        .and_then(|v| v.is_truthy().ok())
                        .unwrap_or(false)
                    {
                        break;
                    }
                    let line = cli_start_clean_console_stream_line(&raw.str()?.extract::<String>()?);
                    if !line.trim().is_empty() {
                        let _ = bridge_emit_log(py, &lctx, line.trim());
                    }
                }
            }
            let rc: i32 = proc.call_method0("wait")?.extract().unwrap_or(1);
            let _ = bridge_emit_log(
                py,
                &lctx,
                if rc == 0 { "[OK] Kiểm thử hoàn tất (0 lỗi)." } else { "[CANH BAO] Có bài kiểm thử thất bại." },
            );
        }
        Err(err) => {
            let _ = bridge_emit_log(py, &lctx, &format!("[LOI] Không chạy được pytest: {}", err.value(py)));
        }
    }
    state.set_item("pytest_running", false)?;
    if let Ok(snap) = build_snapshot_dict(py, &api) {
        let _ = push_patch_dict(py, &api, "snapshot", &snap);
    }
    Ok(())
}

#[pyfunction]
pub fn ui_bridge_pick_ca_file(py: Python<'_>, api: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let win = state.get_item("window")?.unwrap_or_else(|| py.None().into_bound(py));
    let out = PyDict::new(py);
    out.set_item("ok", false)?;
    out.set_item("path", "")?;
    if win.is_none() {
        return Ok(out.unbind());
    }
    let webview = py.import("webview")?;
    let ft = ("Chứng chỉ PEM/CRT (*.pem;*.crt;*.cer)",);
    let kw = PyDict::new(py);
    kw.set_item("allow_multiple", false)?;
    kw.set_item("file_types", ft)?;
    let chosen = win.getattr("create_file_dialog")?.call((webview.getattr("OPEN_DIALOG")?,), Some(&kw))?;
    if !chosen.is_none() {
        if let Ok(iter) = chosen.try_iter() {
            for item_res in iter {
                if let Ok(p) = item_res {
                    let s: String = p.str()?.extract()?;
                    if !s.is_empty() {
                        let patch = PyDict::new(py);
                        patch.set_item("ca_pem", &s)?;
                        let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
                        let updated_cfg = ui_save_config(py, &root_s, &patch)?;
                        state.set_item("config", updated_cfg)?;
                        out.set_item("ok", true)?;
                        out.set_item("path", s)?;
                        out.set_item("snapshot", build_snapshot_dict(py, api)?)?;
                        break;
                    }
                }
            }
        }
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn ui_bridge_get_firewall_command(py: Python<'_>, api: &Bound<'_, PyAny>) -> PyResult<String> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let mod_obj = ensure_launcher_mod(py, state)?;
    let cfg = state.get_item("config")?.unwrap();
    let port_raw = cfg.cast::<PyDict>()?.get_item("port")?.unwrap().str()?.extract::<String>()?;
    let port = cli_start_parse_port(&port_raw)?;
    mod_obj.call_method1("firewall_hint_text", (port,))?.extract()
}

#[pyfunction]
#[pyo3(signature = (api, text, label=""))]
pub fn ui_bridge_copy_text(
    py: Python<'_>,
    api: &Bound<'_, PyAny>,
    text: &str,
    label: &str,
) -> PyResult<Py<PyDict>> {
    #[cfg(windows)]
    let copied = {
        let text_owned = text.to_string();
        py.detach(move || -> bool {
            use std::io::Write;
            use std::os::windows::process::CommandExt;
            use std::process::{Command, Stdio};
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let mut cmd = Command::new("clip");
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW);
            if let Ok(mut child) = cmd.spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text_owned.as_bytes());
                }
                return child.wait().map(|s| s.success()).unwrap_or(false);
            }
            false
        })
    };
    #[cfg(not(windows))]
    let copied = false;
    if !label.trim().is_empty() {
        let lctx = PyDict::new(py);
        lctx.set_item("api", api)?;
        let _ = bridge_emit_log(py, &lctx, &format!("> Đã sao chép {}.", label.trim()));
    }
    let out = PyDict::new(py);
    out.set_item("ok", copied || !text.is_empty())?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn ui_bridge_clear_logs(py: Python<'_>, api: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    state.set_item("logs", PyList::empty(py))?;
    api.getattr("_coalescer")?.cast::<UiCoalescer>()?.borrow().clear();
    let out = PyDict::new(py);
    out.set_item("ok", true)?;
    Ok(out.unbind())
}

fn bridge_handle_window_closing(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<bool> {
    let api = ctx.get_item("api")?;
    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    let child_locked = state
        .get_item("child_locked")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false);
    let allow_close = state
        .get_item("allow_close")?
        .and_then(|v| v.is_truthy().ok())
        .unwrap_or(false);
    if child_locked && !allow_close {
        if let Some(win) = state.get_item("window")? {
            if !win.is_none() {
                let _ = win.call_method1("evaluate_js", ("window.__ogkOpenUnlockModal && window.__ogkOpenUnlockModal('close');",));
            }
        }
        return Ok(false);
    }
    state.set_item("closing", true)?;
    let _ = ui_bridge_stop_services(py, &api, 0);
    Ok(true)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, initial_mode="localhost", auto_open_browser=true, demo_child=false))]
pub fn ui_launch_desktop_window(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    initial_mode: &str,
    auto_open_browser: bool,
    demo_child: bool,
) -> PyResult<i32> {
    let _ = auto_open_browser;
    let ui_bridge_mod = py.import("ui_bridge")?;
    let api = ui_bridge_mod
        .getattr("BridgeAPI")?
        .call1((initial_mode, demo_child))?;

    let state_obj = api.getattr("_state")?;
    let state = state_obj.cast::<PyDict>()?;
    state.set_item("launcher_mod", mod_obj)?;
    let cfg = state.get_item("config")?.unwrap();
    let cfg_dict = cfg.cast::<PyDict>()?;
    let theme: String = cfg_dict
        .get_item("theme")?
        .and_then(|v| v.extract().ok())
        .unwrap_or_else(|| "light".to_string());
    let season: String = cfg_dict
        .get_item("season")?
        .and_then(|v| v.extract().ok())
        .filter(|s| s == "christmas" || s == "default")
        .unwrap_or_else(|| "default".to_string());
    let root_path = mod_obj.getattr("ROOT")?;
    let ui_html = root_path.call_method1("joinpath", ("ui", "index.html"))?;
    let html_uri = ui_html.call_method0("as_uri")?.str()?.extract::<String>()?;

    let webview = py.import("webview")?;
    let bg = match (theme.as_str(), season.as_str()) {
        ("dark", "christmas") => "#040605",
        ("light", "christmas") => "#F6F4EF",
        ("dark", _) => "#000000",
        _ => "#F4F3EF",
    };
    let wkw = PyDict::new(py);
    wkw.set_item("js_api", &api)?;
    wkw.set_item("width", 1120)?;
    wkw.set_item("height", 760)?;
    wkw.set_item("min_size", (920, 660))?;
    wkw.set_item("frameless", false)?;
    wkw.set_item("background_color", bg)?;
    wkw.set_item("text_select", false)?;

    let win = webview.getattr("create_window")?.call(
        ("OpenGuard Kids · Trung tâm điều khiển", &html_uri),
        Some(&wkw),
    )?;
    state.set_item("window", &win)?;

    let shown_ctx = PyDict::new(py);
    shown_ctx.set_item("win", &win)?;
    shown_ctx.set_item("theme", &theme)?;
    shown_ctx.set_item("season", &season)?;
    let shown_cb = Py::new(
        py,
        BridgeCmd {
            kind: "on_shown".to_string(),
            payload: shown_ctx.into_any().unbind(),
        },
    )?;
    let loaded_ctx = PyDict::new(py);
    loaded_ctx.set_item("api", &api)?;
    let loaded_cb = Py::new(
        py,
        BridgeCmd {
            kind: "on_loaded".to_string(),
            payload: loaded_ctx.into_any().unbind(),
        },
    )?;
    let closing_ctx = PyDict::new(py);
    closing_ctx.set_item("api", &api)?;
    let closing_cb = Py::new(
        py,
        BridgeCmd {
            kind: "on_closing".to_string(),
            payload: closing_ctx.into_any().unbind(),
        },
    )?;
    win.getattr("events")?.getattr("shown")?.call_method1("__iadd__", (shown_cb,))?;
    win.getattr("events")?.getattr("loaded")?.call_method1("__iadd__", (loaded_cb,))?;
    win.getattr("events")?.getattr("closing")?.call_method1("__iadd__", (closing_cb,))?;

    if demo_child {
        let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
        let prof = fast_read_child_profile_rust(py, Path::new(&root_s))?;
        if prof.bind(py).get_item("enrolled")?.map(|v| v.is_truthy().unwrap_or(false)).unwrap_or(false) {
            let _ = ui_bridge_pair_child_demo(py, &api, "", true, true);
        }
    }

    let root_s: String = state.get_item("root_str")?.unwrap().extract()?;
    let cache_dir = Path::new(&root_s).join(".ogk-webview-cache");
    let _ = fs::create_dir_all(&cache_dir);

    let skw = PyDict::new(py);
    skw.set_item("gui", "edgechromium")?;
    skw.set_item("debug", false)?;
    skw.set_item("private_mode", false)?;
    skw.set_item("storage_path", cache_dir.to_string_lossy().into_owned())?;
    webview.getattr("start")?.call((), Some(&skw))?;
    Ok(0)
}
