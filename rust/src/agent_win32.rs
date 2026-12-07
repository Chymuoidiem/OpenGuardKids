use pyo3::exceptions::{PyKeyError, PyOSError, PyPermissionError, PyTimeoutError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyTuple};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::agent_core::{
    is_canonical_uuid, notices_block_message, notices_friendly_notice, FileId,
};
#[cfg(windows)]
use crate::agent_core::{file_identity_from_path, hash_file_native};
use crate::agent_engine::{ag_revoke_local, ag_send_pending, py_dict_get_i64, LOCK_NOTICE, UNLOCK_NOTICE};
use crate::json_jcs::{extract_bytes_like, parse_json_bytes, parse_json_val, JsonVal};
use crate::security::{
    bytes_to_hex, ct_eq_bytes, decrypt_aead, encrypt_aead, hmac_sha256_bytes, new_uuid_v4, random_bytes,
};
use crate::server_core::normalize_domain_uts46;
use crate::time_tz::local_parts_for_ts;

static CACHED_PYWT_ERR: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_PATH_CLS_W32: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_MONO_W32: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_ACT_IMAGE_OWNER: OnceLock<Py<PyAny>> = OnceLock::new();

fn cached_pywt_err<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_PYWT_ERR.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("pywintypes")?.getattr("error")?;
    let _ = CACHED_PYWT_ERR.set(c.clone().unbind());
    Ok(c)
}

fn make_pywintypes_err(py: Python<'_>, code: u32, func: &str, msg: &str) -> PyErr {
    if let Ok(cls) = cached_pywt_err(py) {
        if let Ok(inst) = cls.call1((code as i64, func, msg)) {
            return PyErr::from_value(inst);
        }
    }
    PyOSError::new_err(format!("{func} failed with Win32 error {code}: {msg}"))
}

fn cached_path_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_PATH_CLS_W32.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("pathlib")?.getattr("Path")?;
    let _ = CACHED_PATH_CLS_W32.set(c.clone().unbind());
    Ok(c)
}

fn cached_mono<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(f) = CACHED_MONO_W32.get() {
        return Ok(f.bind(py).clone());
    }
    let f = py.import("time")?.getattr("monotonic")?;
    let _ = CACHED_MONO_W32.set(f.clone().unbind());
    Ok(f)
}

#[cfg(windows)]
mod native_win32 {
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenSessionId, TokenUser, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, ReadFile, WriteFile};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeClientSessionId,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, IsProcessCritical, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    pub struct OwnedHandle(pub HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub unsafe fn sid_ptr_to_string(sid: PSID) -> Result<String, u32> {
        if sid.is_null() {
            return Err(87);
        }
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut wide_ptr) == 0 || wide_ptr.is_null() {
            return Err(GetLastError());
        }
        let mut len = 0usize;
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide_ptr, len));
        LocalFree(wide_ptr as *mut _);
        Ok(s)
    }

    pub fn token_sid(token: HANDLE) -> Result<String, u32> {
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(unsafe { GetLastError() });
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut _,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        unsafe { sid_ptr_to_string(tu.User.Sid) }
    }

    pub fn token_session_id(token: HANDLE) -> Result<u32, u32> {
        let mut sess: u32 = 0;
        let mut needed: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenSessionId,
                &mut sess as *mut u32 as *mut _,
                std::mem::size_of::<u32>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(sess)
    }

    pub fn process_sid(proc_h: HANDLE) -> Result<String, u32> {
        let mut tok: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(proc_h, TOKEN_QUERY, &mut tok) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        let _guard = OwnedHandle(tok);
        token_sid(tok)
    }

    pub fn process_image_path(proc_h: HANDLE) -> Result<String, u32> {
        let mut buf = vec![0u16; 4096];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(proc_h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == 122 {
                // ERROR_INSUFFICIENT_BUFFER: retry with 32768
                buf.resize(32768, 0);
                len = buf.len() as u32;
                let ok2 = unsafe {
                    QueryFullProcessImageNameW(proc_h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
                };
                if ok2 == 0 {
                    return Err(unsafe { GetLastError() });
                }
            } else {
                return Err(err);
            }
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }

    pub fn process_create_time_ft(proc_h: HANDLE) -> Result<(u64, f64), u32> {
        let mut creation: FILETIME = unsafe { std::mem::zeroed() };
        let mut exit: FILETIME = unsafe { std::mem::zeroed() };
        let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
        let mut user: FILETIME = unsafe { std::mem::zeroed() };
        if unsafe { GetProcessTimes(proc_h, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        let ft = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
        let secs = (ft as i128 - 116_444_736_000_000_000i128) as f64 / 10_000_000.0;
        Ok((ft, secs))
    }

    pub fn process_create_time(proc_h: HANDLE) -> Result<f64, u32> {
        Ok(process_create_time_ft(proc_h)?.1)
    }

    pub fn file_owner_sid(path: &str) -> Result<String, u32> {
        let w = wide(path);
        let mut owner_sid: PSID = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        let res = unsafe { sid_ptr_to_string(owner_sid) };
        if !sd.is_null() {
            unsafe {
                LocalFree(sd as *mut _);
            }
        }
        res
    }

    pub fn active_console_session() -> u32 {
        unsafe { WTSGetActiveConsoleSessionId() }
    }

    pub fn pid_to_session(pid: u32) -> Result<u32, u32> {
        let mut sess: u32 = 0;
        if unsafe { ProcessIdToSessionId(pid, &mut sess) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(sess)
    }

    pub fn enum_pids() -> Result<Vec<u32>, u32> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Err(unsafe { GetLastError() });
        }
        let _guard = OwnedHandle(snap);
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut pids = Vec::with_capacity(256);
        if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
            loop {
                if entry.th32ProcessID > 4 {
                    pids.push(entry.th32ProcessID);
                }
                if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        Ok(pids)
    }

    pub fn open_process_query(pid: u32) -> Result<OwnedHandle, u32> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return Err(unsafe { GetLastError() });
        }
        Ok(OwnedHandle(h))
    }

    pub fn open_process_terminate(pid: u32) -> Result<OwnedHandle, u32> {
        let h = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, 0, pid)
        };
        if h.is_null() {
            return Err(unsafe { GetLastError() });
        }
        Ok(OwnedHandle(h))
    }

    pub fn is_process_critical(proc_h: HANDLE) -> Result<bool, u32> {
        let mut crit: i32 = 0;
        if unsafe { IsProcessCritical(proc_h, &mut crit) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(crit != 0)
    }

    pub fn terminate_process(proc_h: HANDLE, code: u32) -> Result<(), u32> {
        if unsafe { TerminateProcess(proc_h, code) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(())
    }

    pub fn is_fixed_drive(path: &str) -> bool {
        let bytes = path.as_bytes();
        if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
            return false;
        }
        let anchor = format!("{}:\\", bytes[0] as char);
        let w = wide(&anchor);
        unsafe { GetDriveTypeW(w.as_ptr()) == 3 }
    }

    pub fn pipe_accept(pipe: HANDLE) -> Result<bool, u32> {
        let ok = unsafe { ConnectNamedPipe(pipe, ptr::null_mut()) };
        if ok != 0 {
            return Ok(true);
        }
        let err = unsafe { GetLastError() };
        match err {
            535 => Ok(true),  // ERROR_PIPE_CONNECTED
            536 => Ok(false), // ERROR_PIPE_LISTENING
            232 => {
                // ERROR_NO_DATA
                unsafe {
                    DisconnectNamedPipe(pipe);
                }
                Ok(false)
            }
            _ => Err(err),
        }
    }

    pub fn pipe_disconnect(pipe: HANDLE) {
        unsafe {
            DisconnectNamedPipe(pipe);
        }
    }

    pub fn pipe_peer_is_tray(pipe: HANDLE, pid: u32, sid: &str, session: u32) -> Result<bool, u32> {
        let mut cpid: u32 = 0;
        let mut csess: u32 = 0;
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut cpid) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        if unsafe { GetNamedPipeClientSessionId(pipe, &mut csess) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        if cpid != pid || csess != session {
            return Ok(false);
        }
        let proc_h = open_process_query(pid)?;
        let mut tok: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(proc_h.0, TOKEN_QUERY, &mut tok) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        let _tguard = OwnedHandle(tok);
        let t_sid = token_sid(tok)?;
        let t_sess = token_session_id(tok)?;
        Ok(t_sid == sid && t_sess == session)
    }

    pub fn pipe_read_once(pipe: HANDLE, max_msg: usize) -> Result<Vec<u8>, u32> {
        let mut buf = vec![0u8; max_msg];
        let mut read: u32 = 0;
        let ok = unsafe { ReadFile(pipe, buf.as_mut_ptr(), max_msg as u32, &mut read, ptr::null_mut()) };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        buf.truncate(read as usize);
        Ok(buf)
    }

    pub fn pipe_write_all(pipe: HANDLE, data: &[u8]) -> Result<usize, u32> {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                pipe,
                data.as_ptr(),
                data.len() as u32,
                &mut written,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(written as usize)
    }
}

fn normalize_win_path_lower(p: &str) -> String {
    let mut s = p.replace('/', "\\").to_ascii_lowercase();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

fn win_path_is_relative_to(path_norm: &str, root_norm: &str) -> bool {
    if root_norm.is_empty() {
        return false;
    }
    if path_norm == root_norm {
        return true;
    }
    if root_norm.ends_with('\\') {
        path_norm.starts_with(root_norm)
    } else {
        path_norm.starts_with(root_norm)
            && path_norm.as_bytes().get(root_norm.len()) == Some(&b'\\')
    }
}

fn native_browser_roots_for_path(path_norm: &str) -> Vec<String> {
    let file_name = path_norm.rsplit('\\').next().unwrap_or("");
    let rel = match file_name {
        "chrome.exe" => r"google\chrome\application\chrome.exe",
        "msedge.exe" => r"microsoft\edge\application\msedge.exe",
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                let root_norm = normalize_win_path_lower(&val);
                let expected = format!(r"{root_norm}\{rel}");
                if path_norm == expected {
                    out.push(root_norm);
                }
            }
        }
    }
    out
}

const IPC_NAME: &str = "OpenGuardKids";
const IPC_SYSTEM: &str = "S-1-5-18";
const IPC_MAX_MESSAGE: usize = 128 * 1024;
const IPC_PIPE_TIMEOUT: f64 = 0.65;
const IPC_PIPE_USER_ACCESS: u32 = 0x0012_0183;
const IPC_SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const IPC_PIPE_REJECT_REMOTE: u32 = 0x8;
const IPC_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;

const TRAY_TITLE: &str = "OpenGuard Kids";
const TRAY_TITLE_FULL: &str = "OpenGuard Kids – Người Bạn Đồng Hành";
const TRAY_CANVAS: &str = "#f8f9fc";
const TRAY_SURFACE: &str = "#ffffff";
const TRAY_INK: &str = "#293042";
const TRAY_MUTED: &str = "#606a7d";
const TRAY_HEADER: &str = "#3c344f";
const TRAY_LAVENDER: &str = "#eceaf5";
const TRAY_PEACH: &str = "#fff0e5";
const TRAY_MESSAGE: u32 = 0x0400 + 24;
const NIF_MESSAGE: u32 = 1;
const NIF_ICON: u32 = 2;
const NIF_TIP: u32 = 4;
const NIF_INFO: u32 = 16;
const NIM_ADD: u32 = 0;
const NIM_MODIFY: u32 = 1;
const NIM_DELETE: u32 = 2;
const WTS_LOCK: i64 = 7;
const WTS_UNLOCK: i64 = 8;
const TRAY_START_TIMEOUT: f64 = 10.0;
const PROFILE_META_FILE: &str = "profile.json";

fn with_lock<F, R>(py: Python<'_>, lock: &Bound<'_, PyAny>, f: F) -> PyResult<R>
where
    F: FnOnce() -> PyResult<R>,
{
    lock.call_method0("__enter__")?;
    let res = f();
    let none = py.None().into_bound(py);
    match &res {
        Ok(_) => {
            lock.call_method1("__exit__", (&none, &none, &none))?;
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = lock.call_method1("__exit__", (&ty, &val, &none));
        }
    }
    res
}

fn is_valid_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_pairing_code(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'9'))
}

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_exe_name(s: &str) -> bool {
    if !s.ends_with(".exe") {
        return false;
    }
    let stem = &s[..s.len() - 4];
    let n = stem.chars().count();
    (1..=120).contains(&n)
        && !stem
            .chars()
            .any(|c| (c as u32) < 0x20 || matches!(c, '\\' | '/' | ':' | '?' | '*' | '<' | '>' | '"' | '|'))
}

fn is_safety_app(name: &str) -> bool {
    matches!(
        name,
        "explorer.exe"
            | "searchhost.exe"
            | "shellexperiencehost.exe"
            | "startmenuexperiencehost.exe"
            | "lockapp.exe"
            | "logonui.exe"
            | "csrss.exe"
            | "dwm.exe"
            | "winlogon.exe"
            | "svchost.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "ctfmon.exe"
            | "conhost.exe"
            | "python.exe"
            | "pythonw.exe"
    )
}

fn is_trusted_owner(sid: &str) -> bool {
    matches!(
        sid,
        "S-1-5-18"
            | "S-1-5-32-544"
            | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    )
}

fn raise_win_error(py: Python<'_>, code: Option<i32>) -> PyErr {
    if let Ok(ctypes) = py.import("ctypes") {
        if let Ok(fn_we) = ctypes.getattr("WinError") {
            let err_obj = match code {
                Some(c) => fn_we.call1((c,)),
                None => fn_we.call0(),
            };
            if let Ok(inst) = err_obj {
                return PyErr::from_value(inst);
            }
        }
    }
    PyOSError::new_err("Windows API error")
}

#[cfg(windows)]
fn handle_as_isize(py: Python<'_>, handle: &Bound<'_, PyAny>) -> PyResult<isize> {
    py.import("builtins")?.getattr("int")?.call1((handle,))?.extract()
}

// ---------------------------------------------------------------------------
// agent/ipc.py
// ---------------------------------------------------------------------------

#[pyclass]
pub struct ManagedHandle {
    handle: Py<PyAny>,
}

#[pymethods]
impl ManagedHandle {
    #[new]
    fn new(handle: Py<PyAny>) -> Self {
        Self { handle }
    }

    fn __enter__(&self, py: Python<'_>) -> Py<PyAny> {
        self.handle.clone_ref(py)
    }

    #[pyo3(signature = (_exc_type=None, _exc_val=None, _exc_tb=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.handle.bind(py).call_method0("Close")?;
        Ok(false)
    }
}

#[pyfunction]
pub fn ipc_pipe_name(session: &Bound<'_, PyAny>) -> PyResult<String> {
    let s = session.str()?.extract::<String>()?;
    Ok(format!(r"\\.\pipe\OpenGuardKids.Tray.v1.{s}"))
}

#[pyfunction]
pub fn ipc_token_sid(py: Python<'_>, token: &Bound<'_, PyAny>) -> PyResult<String> {
    #[cfg(windows)]
    {
        let raw_h = handle_as_isize(py, token)?;
        return py
            .detach(|| native_win32::token_sid(raw_h as windows_sys::Win32::Foundation::HANDLE))
            .map_err(|code| make_pywintypes_err(py, code, "GetTokenInformation", "Token SID lookup failed"));
    }
    #[cfg(not(windows))]
    {
        let win32sec = py.import("win32security")?;
        let info = win32sec.call_method1("GetTokenInformation", (token, win32sec.getattr("TokenUser")?))?;
        let sid = info.get_item(0)?;
        win32sec.call_method1("ConvertSidToStringSid", (sid,))?.extract()
    }
}

#[pyfunction]
pub fn ipc_security_attributes(py: Python<'_>, sddl: &str) -> PyResult<Py<PyAny>> {
    let pywt = py.import("pywintypes")?;
    let win32sec = py.import("win32security")?;
    let sa = pywt.getattr("SECURITY_ATTRIBUTES")?.call0()?;
    let sd = win32sec.call_method1("ConvertStringSecurityDescriptorToSecurityDescriptor", (sddl, 1i64))?;
    sa.setattr("SECURITY_DESCRIPTOR", sd)?;
    Ok(sa.unbind())
}

#[pyfunction]
pub fn ipc_pack<'py>(py: Python<'py>, data: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    let jval = JsonVal::from_py(data)?;
    let bytes = py.detach(|| jval.to_json_bytes());
    if bytes.len() > IPC_MAX_MESSAGE {
        return Err(PyValueError::new_err("IPC message exceeds size limit"));
    }
    Ok(PyBytes::new(py, &bytes))
}

#[pyfunction]
pub fn ipc_read(py: Python<'_>, pipe: &Bound<'_, PyAny>, deadline: f64) -> PyResult<Py<PyAny>> {
    #[cfg(windows)]
    {
        let raw_h = handle_as_isize(py, pipe)?;
        let now: f64 = cached_mono(py)?.call0()?.extract()?;
        let rem = (deadline - now).max(0.0);
        let rust_deadline = Instant::now() + Duration::from_secs_f64(rem);

        enum ReadOutcome {
            Ok(JsonVal),
            Timeout,
            InvalidMsg(&'static str),
            WinErr(u32),
        }

        let outcome = py.detach(move || {
            let h = raw_h as windows_sys::Win32::Foundation::HANDLE;
            while Instant::now() < rust_deadline {
                match native_win32::pipe_read_once(h, IPC_MAX_MESSAGE) {
                    Ok(raw) => {
                        if raw.is_empty() {
                            return ReadOutcome::InvalidMsg("Invalid IPC message");
                        }
                        match parse_json_val(&raw, IPC_MAX_MESSAGE) {
                            Ok(val @ JsonVal::Object(_)) => return ReadOutcome::Ok(val),
                            Ok(_) => return ReadOutcome::InvalidMsg("Expected IPC object"),
                            Err(_) => return ReadOutcome::InvalidMsg("Invalid IPC message"),
                        }
                    }
                    Err(232) => {
                        // ERROR_NO_DATA: non-blocking pipe has no message yet
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(code) => return ReadOutcome::WinErr(code),
                }
            }
            ReadOutcome::Timeout
        });

        return match outcome {
            ReadOutcome::Ok(val) => val.to_py(py),
            ReadOutcome::Timeout => Err(PyTimeoutError::new_err("IPC read deadline")),
            ReadOutcome::InvalidMsg(m) => Err(PyValueError::new_err(m)),
            ReadOutcome::WinErr(code) => Err(make_pywintypes_err(py, code, "ReadFile", "Named pipe read failed")),
        };
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe, deadline);
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn ipc_write(py: Python<'_>, pipe: &Bound<'_, PyAny>, value: &Bound<'_, PyAny>) -> PyResult<()> {
    let jval = JsonVal::from_py(value)?;
    #[cfg(windows)]
    {
        let raw_h = handle_as_isize(py, pipe)?;
        let res = py.detach(move || -> Result<(), (bool, u32, &'static str)> {
            let bytes = jval.to_json_bytes();
            if bytes.len() > IPC_MAX_MESSAGE {
                return Err((false, 0, "IPC message exceeds size limit"));
            }
            let h = raw_h as windows_sys::Win32::Foundation::HANDLE;
            match native_win32::pipe_write_all(h, &bytes) {
                Ok(n) if n == bytes.len() => Ok(()),
                Ok(_) => Err((false, 1, "Incomplete IPC write")),
                Err(code) => Err((true, code, "WriteFile failed")),
            }
        });
        return match res {
            Ok(()) => Ok(()),
            Err((true, code, msg)) => Err(make_pywintypes_err(py, code, "WriteFile", msg)),
            Err((false, 0, msg)) => Err(PyValueError::new_err(msg)),
            Err((false, _, msg)) => Err(PyOSError::new_err(msg)),
        };
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe, jval);
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn ipc_validate(_py: Python<'_>, body: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let Ok(d) = body.cast::<PyDict>() else {
        return Err(PyValueError::new_err("Expected IPC object"));
    };
    let op_opt: Option<String> = match d.get_item("op")? {
        Some(v) if !v.is_none() => Some(v.extract()?),
        _ => None,
    };
    if op_opt.as_deref() == Some("pulse") && d.len() == 1 {
        return Ok(body.clone().unbind());
    }
    if d.len() == 2 && op_opt.as_deref() == Some("pulse") {
        if let Some(val) = d.get_item("activity")? {
            let Ok(vd) = val.cast::<PyDict>() else {
                return Err(PyValueError::new_err("Invalid activity sample"));
            };
            if vd.len() != 2 {
                return Err(PyValueError::new_err("Invalid activity sample"));
            }
            let Some(pid_v) = vd.get_item("pid")? else {
                return Err(PyValueError::new_err("Invalid activity sample"));
            };
            let Some(idle_v) = vd.get_item("idle_sec")? else {
                return Err(PyValueError::new_err("Invalid activity sample"));
            };
            if pid_v.is_instance_of::<PyBool>() || !pid_v.is_instance_of::<PyInt>() {
                return Err(PyValueError::new_err("Invalid activity sample"));
            }
            let pid_i: i64 = pid_v.extract()?;
            if !(0..4_294_967_296).contains(&pid_i) {
                return Err(PyValueError::new_err("Invalid activity sample"));
            }
            if idle_v.is_instance_of::<PyBool>()
                || (!idle_v.is_instance_of::<PyInt>() && !idle_v.is_instance_of::<PyFloat>())
            {
                return Err(PyValueError::new_err("Invalid activity sample"));
            }
            let idle_f: f64 = idle_v.extract()?;
            if !(0.0..=86400.0).contains(&idle_f) {
                return Err(PyValueError::new_err("Invalid activity sample"));
            }
            return Ok(body.clone().unbind());
        }
    }
    let id_str = match d.get_item("id")? {
        Some(v) => v
            .extract::<String>()
            .map_err(|_| PyValueError::new_err("Invalid IPC request ID"))?,
        None => return Err(PyValueError::new_err("Invalid IPC request ID")),
    };
    if !is_canonical_uuid(&id_str) {
        return Err(PyValueError::new_err("Invalid IPC request ID"));
    }
    let mut allowed: HashSet<&str> = HashSet::from(["id", "op"]);
    match op_opt.as_deref() {
        Some("enroll") => {
            allowed.insert("code");
            let code_str = match d.get_item("code")? {
                Some(v) => v
                    .extract::<String>()
                    .map_err(|_| PyValueError::new_err("Invalid pairing code"))?,
                None => return Err(PyValueError::new_err("Invalid pairing code")),
            };
            if !is_valid_pairing_code(&code_str) {
                return Err(PyValueError::new_err("Invalid pairing code"));
            }
        }
        Some("submit") => {
            allowed.insert("kind");
            allowed.insert("domain");
            let kind: Option<String> = match d.get_item("kind")? {
                Some(v) if !v.is_none() => Some(v.extract()?),
                _ => None,
            };
            if !matches!(kind.as_deref(), Some("more_time" | "blocked_by_mistake")) {
                return Err(PyValueError::new_err("Unknown request"));
            }
            if let Some(dom_any) = d.get_item("domain")? {
                if !dom_any.is_none() {
                    let Ok(dom_str) = dom_any.extract::<String>() else {
                        return Err(PyValueError::new_err("Invalid domain"));
                    };
                    if dom_str.chars().count() > 253 {
                        return Err(PyValueError::new_err("Invalid domain"));
                    }
                }
            }
        }
        Some("task_submit") => {
            allowed.insert("task_id");
            let tid_str = match d.get_item("task_id")? {
                Some(v) => v.extract::<String>()?,
                None => return Err(PyValueError::new_err("Invalid task ID")),
            };
            if !is_canonical_uuid(&tid_str) {
                return Err(PyValueError::new_err("Invalid task ID"));
            }
        }
        Some("refresh_view") => {}
        _ => return Err(PyValueError::new_err("Unknown IPC operation")),
    }
    if d.len() != allowed.len() || !allowed.iter().all(|k| d.contains(*k).unwrap_or(false)) {
        return Err(PyValueError::new_err("Unexpected IPC fields"));
    }
    Ok(body.clone().unbind())
}

#[pyfunction]
pub fn ipc_peer_is_tray(
    py: Python<'_>,
    pipe: &Bound<'_, PyAny>,
    pid: i64,
    sid: &str,
    session: i64,
) -> PyResult<bool> {
    #[cfg(windows)]
    {
        let raw_h = handle_as_isize(py, pipe)?;
        let sid_owned = sid.to_string();
        return py
            .detach(move || {
                native_win32::pipe_peer_is_tray(
                    raw_h as windows_sys::Win32::Foundation::HANDLE,
                    pid as u32,
                    &sid_owned,
                    session as u32,
                )
            })
            .map_err(|code| make_pywintypes_err(py, code, "GetNamedPipeClientProcessId", "Pipe peer check failed"));
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe, pid, sid, session);
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn ipc_open_listener(
    py: Python<'_>,
    session: &Bound<'_, PyAny>,
    sid: &str,
) -> PyResult<Py<PyAny>> {
    if !is_valid_sid(sid) {
        return Err(PyValueError::new_err("Expected Windows SID"));
    }
    let sddl = format!("O:SYG:SYD:P(A;;GA;;;SY)(A;;0x{IPC_PIPE_USER_ACCESS:08x};;;{sid})");
    let sa = ipc_security_attributes(py, &sddl)?;
    let win32pipe = py.import("win32pipe")?;
    let open_mode = win32pipe.getattr("PIPE_ACCESS_DUPLEX")?.extract::<u32>()? | IPC_FIRST_PIPE_INSTANCE;
    let pipe_mode = win32pipe.getattr("PIPE_TYPE_MESSAGE")?.extract::<u32>()?
        | win32pipe.getattr("PIPE_READMODE_MESSAGE")?.extract::<u32>()?
        | win32pipe.getattr("PIPE_NOWAIT")?.extract::<u32>()?
        | IPC_PIPE_REJECT_REMOTE;
    let pname = ipc_pipe_name(session)?;
    Ok(win32pipe
        .call_method1(
            "CreateNamedPipe",
            (pname, open_mode, pipe_mode, 1i64, IPC_MAX_MESSAGE, IPC_MAX_MESSAGE, 100i64, sa),
        )?
        .unbind())
}

#[pyfunction]
pub fn ipc_accept(py: Python<'_>, pipe: &Bound<'_, PyAny>) -> PyResult<bool> {
    #[cfg(windows)]
    {
        let raw_h = handle_as_isize(py, pipe)?;
        return py
            .detach(move || {
                native_win32::pipe_accept(raw_h as windows_sys::Win32::Foundation::HANDLE)
            })
            .map_err(|code| make_pywintypes_err(py, code, "ConnectNamedPipe", "ConnectNamedPipe failed"));
    }
    #[cfg(not(windows))]
    {
        let _ = pipe;
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn ipc_serve_once(
    py: Python<'_>,
    pipe: &Bound<'_, PyAny>,
    pid: i64,
    sid: &str,
    session: i64,
    capability: &Bound<'_, PyAny>,
    dispatch: &Bound<'_, PyAny>,
) -> PyResult<()> {
    if !ipc_accept(py, pipe)? {
        return Ok(());
    }
    let pywt_err = cached_pywt_err(py)?;
    let cap = extract_bytes_like(capability)?;
    let mono_fn = cached_mono(py)?;

    let run = (|| -> PyResult<()> {
        if !ipc_peer_is_tray(py, pipe, pid, sid, session)? {
            return Ok(());
        }
        let nonce = bytes_to_hex(&random_bytes(32)?);
        let deadline = mono_fn.call0()?.extract::<f64>()? + IPC_PIPE_TIMEOUT;
        let chal = PyDict::new(py);
        chal.set_item("challenge", &nonce)?;
        chal.set_item("version", 1i64)?;
        ipc_write(py, pipe, chal.as_any())?;
        let req_obj = ipc_read(py, pipe, deadline)?;
        let req = req_obj.bind(py);
        let Ok(req_d) = req.cast::<PyDict>() else {
            return Ok(());
        };
        let Some(proof_any) = req_d.get_item("proof")? else {
            return Ok(());
        };
        let Ok(proof_str) = proof_any.extract::<String>() else {
            return Ok(());
        };
        if req_d.len() != 2 || !req_d.contains("body")? {
            return Ok(());
        }
        let body = req_d.get_item("body")?.unwrap();
        let packed = ipc_pack(py, &body)?;
        let mut msg = Vec::with_capacity(nonce.len() + 1 + packed.len()?);
        msg.extend_from_slice(nonce.as_bytes());
        msg.push(0);
        msg.extend_from_slice(packed.as_bytes());
        let expected = bytes_to_hex(&hmac_sha256_bytes(&cap, &msg));
        if !proof_str.is_ascii() || !ct_eq_bytes(proof_str.as_bytes(), expected.as_bytes()) {
            return Ok(());
        }
        if !body.is_instance_of::<PyDict>() {
            return Ok(());
        }
        let result = match ipc_validate(py, &body) {
            Ok(valid) => match dispatch.call1((session, valid)) {
                Ok(r) => r.unbind(),
                Err(err)
                    if err.is_instance_of::<PyValueError>(py)
                        || err.is_instance_of::<PyTypeError>(py)
                        || err.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) =>
                {
                    let d = PyDict::new(py);
                    d.set_item("error", "Dữ liệu không hợp lệ. Em hãy kiểm tra lại.")?;
                    d.into_any().unbind()
                }
                Err(err) => return Err(err),
            },
            Err(err)
                if err.is_instance_of::<PyValueError>(py)
                    || err.is_instance_of::<PyTypeError>(py)
                    || err.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) =>
            {
                let d = PyDict::new(py);
                d.set_item("error", "Dữ liệu không hợp lệ. Em hãy kiểm tra lại.")?;
                d.into_any().unbind()
            }
            Err(err) => return Err(err),
        };
        ipc_write(py, pipe, result.bind(py))?;
        ipc_read(py, pipe, deadline)?;
        Ok(())
    })();

    #[cfg(windows)]
    if let Ok(raw_h) = handle_as_isize(py, pipe) {
        py.detach(|| native_win32::pipe_disconnect(raw_h as windows_sys::Win32::Foundation::HANDLE));
    }
    match run {
        Ok(()) => Ok(()),
        Err(err)
            if err.is_instance_of::<PyOSError>(py)
                || err.is_instance(py, &pywt_err)
                || err.is_instance_of::<PyValueError>(py)
                || err.is_instance_of::<pyo3::exceptions::PyRecursionError>(py) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn ipc_scm_pid(py: Python<'_>) -> PyResult<i64> {
    let win32svc = py.import("win32service")?;
    let manager = win32svc.call_method1(
        "OpenSCManager",
        (py.None(), py.None(), win32svc.getattr("SC_MANAGER_CONNECT")?),
    )?;
    let svc_res = (|| -> PyResult<i64> {
        let svc = win32svc.call_method1(
            "OpenService",
            (&manager, IPC_NAME, win32svc.getattr("SERVICE_QUERY_STATUS")?),
        )?;
        let res = win32svc
            .call_method1("QueryServiceStatusEx", (&svc,))?
            .get_item("ProcessId")?
            .extract::<i64>();
        let _ = win32svc.call_method1("CloseServiceHandle", (&svc,));
        res
    })();
    let _ = win32svc.call_method1("CloseServiceHandle", (&manager,));
    svc_res
}

#[pyfunction]
pub fn ipc_exchange(
    py: Python<'_>,
    session: &Bound<'_, PyAny>,
    capability: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let cap = extract_bytes_like(capability)?;
    let win32file = py.import("win32file")?;
    let win32con = py.import("win32con")?;
    let win32sec = py.import("win32security")?;
    let win32pipe = py.import("win32pipe")?;
    let pname = ipc_pipe_name(session)?;
    let sqos = win32con.getattr("SECURITY_SQOS_PRESENT")?.extract::<u32>()? | IPC_SECURITY_IDENTIFICATION;
    let handle = win32file.call_method1(
        "CreateFile",
        (pname, IPC_PIPE_USER_ACCESS, 0i64, py.None(), win32con.getattr("OPEN_EXISTING")?, sqos, py.None()),
    )?;
    let mh = ManagedHandle::new(handle.unbind());
    let p = mh.__enter__(py);
    let pb = p.bind(py);
    let run = (|| -> PyResult<Py<PyAny>> {
        let owner_sid = win32sec
            .call_method1(
                "GetSecurityInfo",
                (
                    pb,
                    win32sec.getattr("SE_KERNEL_OBJECT")?,
                    win32sec.getattr("OWNER_SECURITY_INFORMATION")?,
                ),
            )?
            .call_method0("GetSecurityDescriptorOwner")?;
        let owner_str: String = win32sec.call_method1("ConvertSidToStringSid", (owner_sid,))?.extract()?;
        let pid: i64 = win32pipe.call_method1("GetNamedPipeServerProcessId", (pb,))?.extract()?;
        let srv_sess: i64 = win32pipe.call_method1("GetNamedPipeServerSessionId", (pb,))?.extract()?;
        if owner_str != IPC_SYSTEM || pid == 0 || pid != ipc_scm_pid(py)? || srv_sess != 0 {
            return Err(PyPermissionError::new_err("IPC peer is not the OpenGuard Kids service"));
        }
        let mode = win32pipe.getattr("PIPE_READMODE_MESSAGE")?.extract::<u32>()?
            | win32pipe.getattr("PIPE_NOWAIT")?.extract::<u32>()?;
        win32pipe.call_method1("SetNamedPipeHandleState", (pb, mode, py.None(), py.None()))?;
        let deadline = py.import("time")?.getattr("monotonic")?.call0()?.extract::<f64>()? + IPC_PIPE_TIMEOUT;
        let chal_obj = ipc_read(py, pb, deadline)?;
        let chal = chal_obj.bind(py);
        let ver: Option<i64> = chal.call_method1("get", ("version",))?.extract()?;
        let nonce_opt: Option<String> = chal.call_method1("get", ("challenge",))?.extract()?;
        let Some(nonce) = nonce_opt else {
            return Err(PyValueError::new_err("Invalid service challenge"));
        };
        if ver != Some(1) || !is_valid_hex64(&nonce) {
            return Err(PyValueError::new_err("Invalid service challenge"));
        }
        let packed = ipc_pack(py, body)?;
        let mut msg = Vec::with_capacity(nonce.len() + 1 + packed.len()?);
        msg.extend_from_slice(nonce.as_bytes());
        msg.push(0);
        msg.extend_from_slice(packed.as_bytes());
        let proof = bytes_to_hex(&hmac_sha256_bytes(&cap, &msg));
        let msg_d = PyDict::new(py);
        msg_d.set_item("proof", proof)?;
        msg_d.set_item("body", body)?;
        ipc_write(py, pb, msg_d.as_any())?;
        let res = ipc_read(py, pb, deadline)?;
        let ack = PyDict::new(py);
        ack.set_item("received", true)?;
        ipc_write(py, pb, ack.as_any())?;
        Ok(res)
    })();
    let _ = mh.__exit__(py, None, None, None);
    run
}

// ---------------------------------------------------------------------------
// agent/activity_windows.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn act_trusted_roots(py: Python<'_>) -> PyResult<Py<PyTuple>> {
    let os_mod = py.import("os")?;
    let sys_mod = py.import("sys")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let sysroot = os_mod.getattr("environ")?.call_method1("get", ("SystemRoot", r"C:\Windows"))?;
    let exe_parent = path_cls.call1((sys_mod.getattr("executable")?,))?.getattr("parent")?;
    let base_prefix = sys_mod.getattr("base_prefix")?;
    let mut seen: Vec<Bound<'_, PyAny>> = Vec::new();
    for raw in [sysroot, exe_parent, base_prefix] {
        if !raw.is_none() && raw.is_truthy()? {
            let p = path_cls.call1((raw,))?;
            if !seen.iter().any(|existing| existing.eq(&p).unwrap_or(false)) {
                seen.push(p);
            }
        }
    }
    let tup_items: Vec<Py<PyAny>> = seen.into_iter().map(|b| b.unbind()).collect();
    Ok(PyTuple::new(py, tup_items)?.unbind())
}

#[pyfunction]
pub fn act_image_owner(py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<String> {
    let p_str: String = path.str()?.extract()?;
    #[cfg(windows)]
    {
        return py
            .detach(move || native_win32::file_owner_sid(&p_str))
            .map_err(|code| make_pywintypes_err(py, code, "GetNamedSecurityInfoW", "Owner SID query failed"));
    }
    #[cfg(not(windows))]
    {
        let _ = p_str;
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
#[pyo3(signature = (path, roots=None, owner=None))]
pub fn act_protected_image(
    py: Python<'_>,
    path: &Bound<'_, PyAny>,
    roots: Option<&Bound<'_, PyAny>>,
    owner: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let path_str: String = path.str()?.extract()?;
    let path_norm = normalize_win_path_lower(&path_str);

    let root_norms: Vec<String> = match roots {
        Some(r) if !r.is_none() && r.is_truthy()? => {
            let mut v = Vec::new();
            for item in r.try_iter()? {
                let s: String = item?.str()?.extract()?;
                v.push(normalize_win_path_lower(&s));
            }
            v
        }
        _ => {
            let tr = act_trusted_roots(py)?;
            let mut v = Vec::new();
            for item in tr.bind(py).iter() {
                let s: String = item.str()?.extract()?;
                v.push(normalize_win_path_lower(&s));
            }
            v
        }
    };
    if !root_norms.iter().any(|r| win_path_is_relative_to(&path_norm, r)) {
        return Ok(false);
    }

    // Check if `owner` is absent or the default `activity_windows.image_owner`
    let default_owner = CACHED_ACT_IMAGE_OWNER.get_or_init(|| {
        py.import("agent.activity_windows")
            .and_then(|m| m.getattr("image_owner"))
            .map(|f| f.unbind())
            .unwrap_or_else(|_| py.None())
    });
    let use_native_owner = match owner {
        None => true,
        Some(f) if f.is_none() => true,
        Some(f) if !default_owner.is_none(py) && f.is(default_owner.bind(py)) => true,
        _ => false,
    };

    #[cfg(windows)]
    if use_native_owner {
        let p_clone = path_str;
        return Ok(py.detach(move || {
            native_win32::file_owner_sid(&p_clone)
                .map(|sid| is_trusted_owner(&sid))
                .unwrap_or(false)
        }));
    }

    let owner_fn = owner.unwrap();
    let pywt_err = cached_pywt_err(py)?;
    match owner_fn.call1((path,)).and_then(|v| v.extract::<String>()) {
        Ok(sid) => Ok(is_trusted_owner(&sid)),
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance(py, &pywt_err) => Ok(false),
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn act_image_path(py: Python<'_>, handle: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    #[cfg(windows)]
    {
        let raw_h = handle_as_isize(py, handle)?;
        let s = py
            .detach(|| native_win32::process_image_path(raw_h as windows_sys::Win32::Foundation::HANDLE))
            .map_err(|code| raise_win_error(py, Some(code as i32)))?;
        return Ok(cached_path_cls(py)?.call1((s,))?.unbind());
    }
    #[cfg(not(windows))]
    {
        let _ = handle;
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn act_elapsed_clock() -> PyResult<f64> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;
        return Ok(unsafe { GetTickCount64() } as f64 / 1000.0);
    }
    #[cfg(not(windows))]
    {
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn act_awake_clock() -> PyResult<f64> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTimePrecise;
        let mut ticks: u64 = 0;
        unsafe { QueryUnbiasedInterruptTimePrecise(&mut ticks) };
        return Ok(ticks as f64 / 10_000_000.0);
    }
    #[cfg(not(windows))]
    {
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn act_tray_sample(py: Python<'_>) -> PyResult<Py<PyDict>> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
        let mut lii = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if unsafe { GetLastInputInfo(&mut lii) } == 0 {
            return Err(raise_win_error(py, None));
        }
        let hwnd = unsafe { GetForegroundWindow() };
        let mut pid: u32 = 0;
        if !hwnd.is_null() {
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        }
        let now_ms = (unsafe { GetTickCount64() } & 0xFFFF_FFFF) as u32;
        let mut idle_ms = now_ms.wrapping_sub(lii.dwTime);
        if idle_ms >= 0x8000_0000 {
            idle_ms = 0;
        }
        let idle_sec = (idle_ms as f64 / 1000.0).min(86400.0);
        let d = PyDict::new(py);
        d.set_item("idle_sec", idle_sec)?;
        d.set_item("pid", pid as i64)?;
        return Ok(d.unbind());
    }
    #[cfg(not(windows))]
    {
        let _ = py;
        Err(PyOSError::new_err("Windows required"))
    }
}

#[derive(Clone)]
pub struct ProcSampleData {
    pub app: String,
    pub sha256: Option<String>,
    pub hash_state: &'static str,
    pub study_browser: bool,
    pub protected: bool,
    pub idle_sec: f64,
    pub pid: i64,
    pub created: f64,
    pub sid: String,
    pub awake_mono: f64,
    pub image_identity: FileId,
}

impl ProcSampleData {
    fn to_py_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let out = PyDict::new(py);
        out.set_item("app", &self.app)?;
        match &self.sha256 {
            Some(h) => out.set_item("sha256", h)?,
            None => out.set_item("sha256", py.None())?,
        }
        out.set_item("hash_state", self.hash_state)?;
        out.set_item("study_browser", self.study_browser)?;
        out.set_item("protected", self.protected)?;
        out.set_item("idle_sec", self.idle_sec)?;
        out.set_item("pid", self.pid)?;
        out.set_item("created", self.created)?;
        out.set_item("sid", &self.sid)?;
        out.set_item("awake_mono", self.awake_mono)?;
        out.set_item("image_identity", self.image_identity)?;
        Ok(out.into_any().unbind())
    }
}

#[derive(Clone)]
struct CachedProcMeta {
    sid: String,
    created: f64,
    path_raw: String,
    path_norm: String,
    app: String,
    fid: FileId,
    fixed_drive: bool,
}

struct IdentityCaches {
    hash_cache: HashMap<(String, FileId), Option<String>>,
    in_flight: HashSet<(String, FileId)>,
    protected_cache: HashMap<(String, FileId), bool>,
    browser_cache: HashMap<(String, FileId), bool>,
    proc_cache: HashMap<(u32, u64), CachedProcMeta>,
    drive_types: [u8; 26],
}

#[pyclass(frozen)]
pub struct NativeIdentity {
    roots_norm: Vec<String>,
    caches: Arc<Mutex<IdentityCaches>>,
    hash_tx: Mutex<Option<mpsc::Sender<(String, FileId)>>>,
}

impl NativeIdentity {
    fn create(roots_norm: Vec<String>) -> Self {
        let caches = Arc::new(Mutex::new(IdentityCaches {
            hash_cache: HashMap::with_capacity(128),
            in_flight: HashSet::with_capacity(16),
            protected_cache: HashMap::with_capacity(128),
            browser_cache: HashMap::with_capacity(128),
            proc_cache: HashMap::with_capacity(256),
            drive_types: [0u8; 26],
        }));
        let (tx, rx) = mpsc::channel::<(String, FileId)>();
        let caches_bg = Arc::clone(&caches);
        let _ = std::thread::Builder::new()
            .name("ogk-identity-rs".to_string())
            .spawn(move || {
                while let Ok((path_str, fid)) = rx.recv() {
                    #[cfg(windows)]
                    let digest = hash_file_native(&path_str, fid).ok().flatten();
                    #[cfg(not(windows))]
                    let digest: Option<String> = None;

                    let key = (normalize_win_path_lower(&path_str), fid);
                    if let Ok(mut g) = caches_bg.lock() {
                        g.in_flight.remove(&key);
                        if g.hash_cache.len() > 256 {
                            g.hash_cache.clear();
                        }
                        g.hash_cache.insert(key, digest);
                    }
                }
            });
        Self {
            roots_norm,
            caches,
            hash_tx: Mutex::new(Some(tx)),
        }
    }

    fn close_worker(&self) {
        if let Ok(mut g) = self.hash_tx.lock() {
            *g = None;
        }
    }

    #[cfg(windows)]
    fn is_protected_native(&self, path_raw: &str, path_norm: &str, fid: FileId) -> bool {
        let key = (path_norm.to_string(), fid);
        if let Ok(g) = self.caches.lock() {
            if let Some(&val) = g.protected_cache.get(&key) {
                return val;
            }
        }
        let val = if self
            .roots_norm
            .iter()
            .any(|r| win_path_is_relative_to(path_norm, r))
        {
            native_win32::file_owner_sid(path_raw)
                .map(|sid| is_trusted_owner(&sid))
                .unwrap_or(false)
        } else {
            false
        };
        if let Ok(mut g) = self.caches.lock() {
            if g.protected_cache.len() > 256 {
                g.protected_cache.clear();
            }
            g.protected_cache.insert(key, val);
        }
        val
    }

    #[cfg(windows)]
    fn is_fixed_drive_cached(&self, path_raw: &str) -> bool {
        let b = path_raw.as_bytes();
        if b.len() >= 2 && b[1] == b':' {
            let letter = b[0].to_ascii_uppercase();
            if letter.is_ascii_uppercase() {
                let idx = (letter - b'A') as usize;
                let cached = self
                    .caches
                    .lock()
                    .map(|g| g.drive_types[idx])
                    .unwrap_or(0);
                if cached != 0 {
                    return cached == 1;
                }
                let fixed = native_win32::is_fixed_drive(path_raw);
                if let Ok(mut g) = self.caches.lock() {
                    g.drive_types[idx] = if fixed { 1 } else { 2 };
                }
                return fixed;
            }
        }
        native_win32::is_fixed_drive(path_raw)
    }

    #[cfg(windows)]
    fn sample_pid_native(
        &self,
        pid: u32,
        idle_sec: f64,
        session: u32,
        expected_sid: Option<&str>,
        check_console_session: bool,
    ) -> Option<ProcSampleData> {
        if check_console_session && native_win32::active_console_session() != session {
            return None;
        }
        if native_win32::pid_to_session(pid).ok()? != session {
            return None;
        }
        let proc_h = native_win32::open_process_query(pid).ok()?;
        let (created_ft, created) = native_win32::process_create_time_ft(proc_h.0).ok()?;

        let meta_opt = {
            let g = self.caches.lock().unwrap_or_else(|e| e.into_inner());
            g.proc_cache.get(&(pid, created_ft)).cloned()
        };

        let meta = match meta_opt {
            Some(m) => {
                drop(proc_h);
                if let Some(exp) = expected_sid {
                    if !exp.is_empty() && m.sid != exp {
                        return None;
                    }
                }
                if !m.fixed_drive {
                    return None;
                }
                m
            }
            None => {
                let sid = native_win32::process_sid(proc_h.0).ok()?;
                if let Some(exp) = expected_sid {
                    if !exp.is_empty() && sid != exp {
                        return None;
                    }
                }
                let path_raw = native_win32::process_image_path(proc_h.0).ok()?;
                drop(proc_h);

                let fixed_drive = self.is_fixed_drive_cached(&path_raw);
                if !fixed_drive {
                    let dummy = CachedProcMeta {
                        sid,
                        created,
                        path_raw,
                        path_norm: String::new(),
                        app: String::new(),
                        fid: (0, 0, 0, 0),
                        fixed_drive: false,
                    };
                    if let Ok(mut g) = self.caches.lock() {
                        if g.proc_cache.len() > 1024 {
                            g.proc_cache.clear();
                        }
                        g.proc_cache.insert((pid, created_ft), dummy);
                    }
                    return None;
                }
                let fid = file_identity_from_path(&path_raw).ok()?;
                let path_norm = normalize_win_path_lower(&path_raw);
                let app = path_norm.rsplit('\\').next().unwrap_or("").to_string();
                let m = CachedProcMeta {
                    sid,
                    created,
                    path_raw,
                    path_norm,
                    app,
                    fid,
                    fixed_drive: true,
                };
                if let Ok(mut g) = self.caches.lock() {
                    if g.proc_cache.len() > 1024 {
                        g.proc_cache.clear();
                    }
                    g.proc_cache.insert((pid, created_ft), m.clone());
                }
                m
            }
        };

        let key = (meta.path_norm.clone(), meta.fid);

        let (sha256, hash_state) = {
            let mut g = self.caches.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = g.hash_cache.get(&key) {
                match entry {
                    Some(h) if !h.is_empty() => (Some(h.clone()), "ready"),
                    _ => (None, "failed"),
                }
            } else {
                if !g.in_flight.contains(&key) && g.in_flight.len() < 8 {
                    if let Ok(tx_g) = self.hash_tx.lock() {
                        if let Some(ref tx) = *tx_g {
                            if tx.send((meta.path_raw.clone(), meta.fid)).is_ok() {
                                g.in_flight.insert(key.clone());
                            }
                        }
                    }
                }
                (None, "pending")
            }
        };

        let study_browser = {
            let cached = {
                let g = self.caches.lock().unwrap_or_else(|e| e.into_inner());
                g.browser_cache.get(&key).copied()
            };
            match cached {
                Some(b) => b,
                None => {
                    let broots = native_browser_roots_for_path(&meta.path_norm);
                    let is_br = !broots.is_empty()
                        && broots.iter().any(|r| win_path_is_relative_to(&meta.path_norm, r))
                        && native_win32::file_owner_sid(&meta.path_raw)
                            .map(|owner| is_trusted_owner(&owner))
                            .unwrap_or(false);
                    let mut g = self.caches.lock().unwrap_or_else(|e| e.into_inner());
                    if g.browser_cache.len() > 256 {
                        g.browser_cache.clear();
                    }
                    g.browser_cache.insert(key.clone(), is_br);
                    is_br
                }
            }
        };

        let protected = self.is_protected_native(&meta.path_raw, &meta.path_norm, meta.fid);
        let awake_mono = act_awake_clock().unwrap_or(0.0);

        Some(ProcSampleData {
            app: meta.app,
            sha256,
            hash_state,
            study_browser,
            protected,
            idle_sec,
            pid: pid as i64,
            created: meta.created,
            sid: meta.sid,
            awake_mono,
            image_identity: meta.fid,
        })
    }

    #[cfg(windows)]
    fn scan_candidates_native(&self, session: u32, expected_sid: Option<&str>) -> Vec<ProcSampleData> {
        if native_win32::active_console_session() != session {
            return Vec::new();
        }
        let Ok(pids) = native_win32::enum_pids() else {
            return Vec::new();
        };
        let live_set: HashSet<u32> = pids.iter().copied().collect();
        let mut out = Vec::with_capacity(64);
        for pid in pids {
            if let Some(sample) = self.sample_pid_native(pid, 0.0, session, expected_sid, false) {
                out.push(sample);
            }
        }
        if let Ok(mut g) = self.caches.lock() {
            g.proc_cache.retain(|&(pid, _), _| live_set.contains(&pid));
        }
        out
    }
}

#[pyclass]
pub struct CandidateIter {
    items: Vec<ProcSampleData>,
    idx: usize,
}

#[pymethods]
impl CandidateIter {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(mut slf: PyRefMut<'_, Self>, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        if slf.idx < slf.items.len() {
            let idx = slf.idx;
            slf.idx += 1;
            return Ok(Some(slf.items[idx].to_py_dict(py)?));
        }
        Ok(None)
    }
}

#[pyfunction]
pub fn act_identity_init(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let roots_tup = act_trusted_roots(py)?;
    let mut roots_norm = Vec::new();
    for r in roots_tup.bind(py).iter() {
        if let Ok(s) = r.str().and_then(|v| v.extract::<String>()) {
            roots_norm.push(normalize_win_path_lower(&s));
        }
    }
    slf.setattr("roots", roots_tup)?;
    slf.setattr("cache", PyDict::new(py))?;
    slf.setattr("protected", PyDict::new(py))?;
    slf.setattr("browsers", PyDict::new(py))?;
    slf.setattr("pending", PyDict::new(py))?;
    slf.setattr("_native_identity", Py::new(py, NativeIdentity::create(roots_norm))?)?;
    Ok(())
}

#[pyfunction]
pub fn act_identity_user_sid(py: Python<'_>, handle: &Bound<'_, PyAny>) -> PyResult<String> {
    #[cfg(windows)]
    {
        let raw_h = handle_as_isize(py, handle)?;
        return py
            .detach(|| native_win32::process_sid(raw_h as windows_sys::Win32::Foundation::HANDLE))
            .map_err(|code| make_pywintypes_err(py, code, "OpenProcessToken", "Process SID query failed"));
    }
    #[cfg(not(windows))]
    {
        let _ = handle;
        Err(PyOSError::new_err("Windows required"))
    }
}

#[pyfunction]
pub fn act_identity_is_protected(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    path: &Bound<'_, PyAny>,
    identity: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    #[cfg(windows)]
    if let Ok(nat_any) = slf.getattr("_native_identity") {
        if let Ok(nat) = nat_any.cast::<NativeIdentity>() {
            if let Ok(fid) = identity.extract::<FileId>() {
                let path_raw: String = path.str()?.extract()?;
                let nat_py = nat.clone().unbind();
                return Ok(py.detach(move || {
                    let path_norm = normalize_win_path_lower(&path_raw);
                    nat_py.get().is_protected_native(&path_raw, &path_norm, fid)
                }));
            }
        }
    }
    act_protected_image(py, path, Some(&slf.getattr("roots")?), None)
}

#[pyfunction]
#[pyo3(signature = (slf, value, session, expected_sid=None))]
pub fn act_identity_sample(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    expected_sid: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    if value.is_none() || !value.is_truthy()? {
        return Ok(py.None());
    }
    let pid: i64 = value.get_item("pid")?.extract()?;
    if pid <= 0 {
        return Ok(py.None());
    }
    let idle_sec: f64 = value.get_item("idle_sec")?.extract()?;
    let sess_u32: u32 = match session.extract::<i64>() {
        Ok(s) if s >= 0 => s as u32,
        _ => return Ok(py.None()),
    };
    let esid_opt: Option<String> = match expected_sid {
        Some(v) if !v.is_none() && v.is_truthy()? => Some(v.extract()?),
        _ => None,
    };

    #[cfg(windows)]
    if let Ok(nat_any) = slf.getattr("_native_identity") {
        if let Ok(nat) = nat_any.cast::<NativeIdentity>() {
            let nat_py = nat.clone().unbind();
            let sample_opt = py.detach(move || {
                nat_py.get().sample_pid_native(
                    pid as u32,
                    idle_sec,
                    sess_u32,
                    esid_opt.as_deref(),
                    true,
                )
            });
            return match sample_opt {
                Some(s) => s.to_py_dict(py),
                None => Ok(py.None()),
            };
        }
    }
    Ok(py.None())
}

#[pyfunction]
pub fn act_identity_candidates(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    sid: &Bound<'_, PyAny>,
) -> PyResult<Py<CandidateIter>> {
    let sess_u32: u32 = match session.extract::<i64>() {
        Ok(s) if s >= 0 => s as u32,
        _ => {
            return Py::new(
                py,
                CandidateIter {
                    items: Vec::new(),
                    idx: 0,
                },
            );
        }
    };
    let esid_opt: Option<String> = if !sid.is_none() && sid.is_truthy()? {
        Some(sid.extract()?)
    } else {
        None
    };

    #[cfg(windows)]
    if let Ok(nat_any) = slf.getattr("_native_identity") {
        if let Ok(nat) = nat_any.cast::<NativeIdentity>() {
            let nat_py = nat.clone().unbind();
            let items = py.detach(move || {
                nat_py
                    .get()
                    .scan_candidates_native(sess_u32, esid_opt.as_deref())
            });
            return Py::new(py, CandidateIter { items, idx: 0 });
        }
    }
    Py::new(
        py,
        CandidateIter {
            items: Vec::new(),
            idx: 0,
        },
    )
}

#[pyfunction]
pub fn act_identity_close(_py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    if let Ok(nat_any) = slf.getattr("_native_identity") {
        if let Ok(nat) = nat_any.cast::<NativeIdentity>() {
            nat.get().close_worker();
        }
    }
    Ok(())
}

#[pyfunction]
pub fn act_identity_block_group(
    py: Python<'_>,
    _slf: &Bound<'_, PyAny>,
    sample: &Bound<'_, PyAny>,
    session: Option<i64>,
) -> PyResult<bool> {
    let app: String = sample.get_item("app")?.extract()?;
    let protected = sample
        .call_method1("get", ("protected", true))?
        .is_truthy()?;
    let sid_opt: Option<String> = sample.call_method1("get", ("sid",))?.extract()?;
    if (is_safety_app(&app) && protected)
        || session.is_none()
        || sid_opt.as_deref().is_none_or(|s| s.is_empty())
    {
        return Ok(false);
    }
    let sess = session.unwrap() as u32;
    let sid_expected = sid_opt.unwrap();
    let pid: u32 = sample.get_item("pid")?.extract::<i64>()? as u32;
    let expected_created: f64 = sample.get_item("created")?.extract()?;
    let expected_fid: FileId = sample.get_item("image_identity")?.extract()?;

    #[cfg(windows)]
    {
        return Ok(py.detach(move || {
            if native_win32::active_console_session() != sess {
                return false;
            }
            let Ok(proc_h) = native_win32::open_process_terminate(pid) else {
                return false;
            };
            if native_win32::pid_to_session(pid).ok() != Some(sess) {
                return false;
            }
            if native_win32::process_sid(proc_h.0).ok().as_deref() != Some(sid_expected.as_str()) {
                return false;
            }
            let Ok(ctime) = native_win32::process_create_time(proc_h.0) else {
                return false;
            };
            if (ctime - expected_created).abs() > 1e-4 {
                return false;
            }
            if native_win32::is_process_critical(proc_h.0).unwrap_or(true) {
                return false;
            }
            let Ok(raw_path) = native_win32::process_image_path(proc_h.0) else {
                return false;
            };
            let resolved_str = std::fs::canonicalize(&raw_path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| raw_path.clone());
            let path_norm = normalize_win_path_lower(&resolved_str);
            if let Ok(sysroot) = std::env::var("SystemRoot") {
                let win_res = std::fs::canonicalize(&sysroot)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or(sysroot);
                let win_norm = normalize_win_path_lower(&win_res);
                if win_path_is_relative_to(&path_norm, &win_norm)
                    && native_win32::file_owner_sid(&raw_path)
                        .map(|o| is_trusted_owner(&o))
                        .unwrap_or(false)
                {
                    return false;
                }
            }
            let pname = path_norm.rsplit('\\').next().unwrap_or("");
            let Ok(fid) = file_identity_from_path(&raw_path) else {
                return false;
            };
            if pname != app || fid != expected_fid {
                return false;
            }
            if native_win32::active_console_session() != sess {
                return false;
            }
            native_win32::terminate_process(proc_h.0, 1).is_ok()
        }));
    }
    #[cfg(not(windows))]
    {
        let _ = (sess, sid_expected, pid, expected_created, expected_fid);
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// agent/windows_service.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn ws_console_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    target_sid: &str,
    bridge: &Bound<'_, PyAny>,
    stop: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let ev_cls = py.import("threading")?.getattr("Event")?;
    slf.setattr("sid", target_sid)?;
    slf.setattr("bridge", bridge)?;
    slf.setattr("stop", stop)?;
    slf.setattr("ready", ev_cls.call0()?)?;
    slf.setattr("unavailable", ev_cls.call0()?)?;
    Ok(())
}

#[pyfunction]
pub fn ws_console_token(py: Python<'_>, slf: &Bound<'_, PyAny>, session: i64) -> PyResult<Py<PyAny>> {
    if session == 0 || session == 0xFFFF_FFFF {
        return Ok(py.None());
    }
    let ws_mod = py.import("agent.windows_service")?;
    let win32ts = ws_mod.getattr("win32ts")?;
    let win32sec = ws_mod.getattr("win32security")?;
    let pywt_err = ws_mod.getattr("pywintypes")?.getattr("error")?;
    let tok = match win32ts.call_method1("WTSQueryUserToken", (session,)) {
        Ok(t) => t,
        Err(err) if err.is_instance(py, &pywt_err) => return Ok(py.None()),
        Err(err) => return Err(err),
    };
    let check = (|| -> PyResult<bool> {
        let tsid = ipc_token_sid(py, &tok)?;
        let expected_sid: String = slf.getattr("sid")?.extract()?;
        if tsid != expected_sid {
            return Ok(false);
        }
        let elev = win32sec.call_method1("GetTokenInformation", (&tok, win32sec.getattr("TokenElevation")?))?;
        let elev_ty: i64 = win32sec
            .call_method1("GetTokenInformation", (&tok, win32sec.getattr("TokenElevationType")?))?
            .extract()?;
        if elev.is_truthy()? || elev_ty != 1 {
            return Ok(false);
        }
        let groups = win32sec.call_method1("GetTokenInformation", (&tok, win32sec.getattr("TokenGroups")?))?;
        for g_any in groups.try_iter()? {
            let group = g_any?.get_item(0)?;
            let gs: String = win32sec.call_method1("ConvertSidToStringSid", (group,))?.extract()?;
            if gs == "S-1-5-32-544" {
                return Ok(false);
            }
        }
        Ok(true)
    })();
    match check {
        Ok(true) => Ok(tok.unbind()),
        Ok(false) => {
            tok.call_method0("Close")?;
            Ok(py.None())
        }
        Err(err) => {
            let _ = tok.call_method0("Close");
            Err(err)
        }
    }
}

#[pyfunction]
pub fn ws_console_launch(
    py: Python<'_>,
    _slf: &Bound<'_, PyAny>,
    token: &Bound<'_, PyAny>,
    session: i64,
    capability: &Bound<'_, PyAny>,
) -> PyResult<Py<PyTuple>> {
    let ws_mod = py.import("agent.windows_service")?;
    let path_cls = ws_mod.getattr("Path")?;
    let launcher = path_cls
        .call1((ws_mod.getattr("sys")?.getattr("executable")?,))?
        .call_method1("with_name", ("pythonw.exe",))?;
    let root = path_cls
        .call1((ws_mod.getattr("__file__")?,))?
        .call_method0("resolve")?
        .getattr("parents")?
        .get_item(1)?;
    let cap_hex = bytes_to_hex(&extract_bytes_like(capability)?);
    let bs_path = root.call_method1("__truediv__", ("agent_bootstrap.py",))?;
    let argv = PyList::new(
        py,
        [
            launcher.str()?.extract::<String>()?,
            "-I".to_string(),
            "-S".to_string(),
            bs_path.str()?.extract::<String>()?,
            "tray".to_string(),
            session.to_string(),
            cap_hex,
        ],
    )?;
    let command = ws_mod.getattr("subprocess")?.call_method1("list2cmdline", (argv,))?;
    let win32proc = ws_mod.getattr("win32process")?;
    let startup = win32proc.call_method0("STARTUPINFO")?;
    startup.setattr("lpDesktop", r"winsta0\default")?;
    let env = ws_mod
        .getattr("win32profile")?
        .call_method1("CreateEnvironmentBlock", (token, false))?;
    let created = win32proc.call_method1(
        "CreateProcessAsUser",
        (
            token,
            launcher.str()?,
            command,
            py.None(),
            py.None(),
            false,
            ws_mod.getattr("win32con")?.getattr("CREATE_UNICODE_ENVIRONMENT")?,
            env,
            root.str()?,
            startup,
        ),
    )?;
    let process = created.get_item(0)?;
    let thread = created.get_item(1)?;
    let pid = created.get_item(2)?;
    thread.call_method0("Close")?;
    Ok(PyTuple::new(py, [process.unbind(), pid.unbind()])?.unbind())
}

#[pyfunction]
pub fn ws_console_run(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let ws_mod = py.import("agent.windows_service")?;
    let stop = slf.getattr("stop")?;
    let bridge = slf.getattr("bridge")?;
    let ready = slf.getattr("ready")?;
    let unavailable = slf.getattr("unavailable")?;
    let mut process: Option<Py<PyAny>> = None;

    let run = (|| -> PyResult<()> {
        while !stop.call_method0("is_set")?.is_truthy()? {
            let win32ts = ws_mod.getattr("win32ts")?;
            let session = win32ts.call_method0("WTSGetActiveConsoleSessionId")?;
            let token = slf.call_method1("token", (&session,))?;
            if token.is_none() {
                stop.call_method1("wait", (1i64,))?;
                continue;
            }
            let ipc_mod = ws_mod.getattr("ipc")?;
            let sid = slf.getattr("sid")?;
            let t_ctx = ipc_mod.call_method1("managed_handle", (token,))?;
            let l_ctx = ipc_mod.call_method1("managed_handle", (ipc_mod.call_method1("open_listener", (&session, &sid))?,))?;
            let t_ent = t_ctx.call_method0("__enter__")?;
            let l_ent = l_ctx.call_method0("__enter__");
            let inner = (|| -> PyResult<()> {
                let listener = l_ent?;
                let cap_bytes = random_bytes(32)?;
                bridge.call_method1("attach", (&session,))?;
                let launched = slf.call_method1("launch", (&t_ent, &session, PyBytes::new(py, &cap_bytes)))?;
                let proc = launched.get_item(0)?;
                let pid = launched.get_item(1)?;
                process = Some(proc.clone().unbind());
                let time_mod = ws_mod.getattr("time")?;
                let win32event = ws_mod.getattr("win32event")?;
                let deadline = time_mod.getattr("monotonic")?.call0()?.extract::<f64>()? + TRAY_START_TIMEOUT;
                let wait_timeout_val = win32event.getattr("WAIT_TIMEOUT")?;
                while !stop.call_method0("is_set")?.is_truthy()?
                    && ws_mod.getattr("win32ts")?.call_method0("WTSGetActiveConsoleSessionId")?.eq(&session)?
                    && ws_mod.getattr("win32event")?.call_method1("WaitForSingleObject", (&proc, 0i64))?.eq(&wait_timeout_val)?
                {
                    let present = bridge.call_method0("presence")?.get_item(0)?.is_truthy()?;
                    if present {
                        ready.call_method0("set")?;
                    } else if ready.call_method0("is_set")?.is_truthy()?
                        || time_mod.getattr("monotonic")?.call0()?.extract::<f64>()? >= deadline
                    {
                        return Ok(());
                    }
                    ws_mod.getattr("ipc")?.call_method1(
                        "serve_once",
                        (&listener, &pid, &sid, &session, PyBytes::new(py, &cap_bytes), bridge.getattr("receive")?),
                    )?;
                    stop.call_method1("wait", (0.025f64,))?;
                }
                Ok(())
            })();
            let none = py.None().into_bound(py);
            let _ = l_ctx.call_method1("__exit__", (&none, &none, &none));
            let _ = t_ctx.call_method1("__exit__", (&none, &none, &none));
            inner?;
            break;
        }
        Ok(())
    })();

    if let Err(exc) = run {
        let exc_name: String = exc.get_type(py).name()?.extract()?;
        let we = exc
            .value(py)
            .getattr("winerror")
            .and_then(|v| v.str()?.extract::<String>())
            .unwrap_or_default();
        ws_mod
            .getattr("LOG")?
            .call_method1("error", ("Tray session unavailable: %s (%s)", exc_name, we))?;
    }
    bridge.call_method1("attach", (py.None(),))?;
    if !stop.call_method0("is_set")?.is_truthy()? {
        ws_mod
            .getattr("LOG")?
            .call_method1("warning", ("Stopping the service because the tray is unavailable.",))?;
        unavailable.call_method0("set")?;
        stop.call_method0("set")?;
    }
    if let Some(p) = process {
        let _ = p.bind(py).call_method0("Close");
    }
    Ok(())
}

#[pyfunction]
pub fn ws_run_network_script(py: Python<'_>, arguments: &Bound<'_, PyAny>, timeout: f64) -> PyResult<()> {
    let ws_mod = py.import("agent.windows_service")?;
    let path_cls = ws_mod.getattr("Path")?;
    let powershell = path_cls
        .call1((ws_mod.getattr("os")?.getattr("environ")?.get_item("SystemRoot")?,))?
        .call_method1("__truediv__", ("System32/WindowsPowerShell/v1.0/powershell.exe",))?;
    let script = path_cls
        .call1((ws_mod.getattr("__file__")?,))?
        .call_method0("resolve")?
        .getattr("parents")?
        .get_item(1)?
        .call_method1("__truediv__", ("scripts/Set-F2LabNetwork.ps1",))?;
    let cmd = PyList::new(
        py,
        [
            powershell.str()?.extract::<String>()?,
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-File".to_string(),
            script.str()?.extract::<String>()?,
        ],
    )?;
    for arg in arguments.try_iter()? {
        cmd.append(arg?)?;
    }
    let sp = ws_mod.getattr("subprocess")?;
    let devnull = sp.getattr("DEVNULL")?;
    let kw = PyDict::new(py);
    kw.set_item("check", true)?;
    kw.set_item("timeout", timeout)?;
    kw.set_item("stdout", &devnull)?;
    kw.set_item("stderr", &devnull)?;
    let cflags = if sp.hasattr("CREATE_NO_WINDOW")? {
        sp.getattr("CREATE_NO_WINDOW")?.extract::<i64>()?
    } else {
        0
    };
    kw.set_item("creationflags", cflags)?;
    sp.getattr("run")?.call((cmd,), Some(&kw))?;
    Ok(())
}

#[pyfunction]
pub fn ws_restore_lab_network(py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<()> {
    if !path.call_method1("__truediv__", ("f2-network-backup.json",))?.call_method0("is_file")?.is_truthy()? {
        return Ok(());
    }
    let sub_err = py.import("subprocess")?.getattr("SubprocessError")?;
    let args = PyList::new(py, ["-Action", "Restore", "-Apply", "-SkipRestart"])?;
    match ws_run_network_script(py, args.as_any(), 25.0) {
        Ok(()) => Ok(()),
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance(py, &sub_err) => {
            let ename: String = err.get_type(py).name()?.extract()?;
            py.import("agent.windows_service")?
                .getattr("LOG")?
                .call_method1("error", ("Could not restore lab DNS: %s", ename))?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn ws_auto_dns_settings(py: Python<'_>, settings: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let auto = settings.call_method1("get", ("dns_auto",))?;
    let Ok(ad) = auto.cast::<PyDict>() else {
        return Ok(py.None());
    };
    let iface_any = ad.call_method1("get", ("interface",))?;
    let Ok(iface) = iface_any.extract::<String>() else {
        return Ok(py.None());
    };
    if iface.trim().is_empty() || iface.chars().count() > 256 {
        return Ok(py.None());
    }
    let port_any = ad.call_method1("get", ("port", 53i64))?;
    let int_cls = py.import("builtins")?.getattr("int")?;
    if !port_any.get_type().is(&int_cls) {
        return Ok(py.None());
    }
    let port: i64 = port_any.extract()?;
    if !(1..=65535).contains(&port) {
        return Ok(py.None());
    }
    let up_str: String = match ad.call_method1("get", ("upstream", ""))?.extract() {
        Ok(s) => s,
        Err(_) => return Ok(py.None()),
    };
    let Ok(ip) = up_str.parse::<std::net::IpAddr>() else {
        return Ok(py.None());
    };
    if ip.is_unspecified() || (ip.is_loopback() && port == 53) {
        return Ok(py.None());
    }
    let out = PyDict::new(py);
    out.set_item("interface", iface)?;
    out.set_item("upstream", ip.to_string())?;
    out.set_item("port", port)?;
    let mbd = ad.call_method1("get", ("manage_browser_dns",))?;
    let aad = ad.call_method1("get", ("allow_additional_adapters",))?;
    out.set_item("manage_browser_dns", mbd.is_instance_of::<PyBool>() && mbd.is_truthy()?)?;
    out.set_item(
        "allow_additional_adapters",
        aad.is_instance_of::<PyBool>() && aad.is_truthy()?,
    )?;
    Ok(out.into_any().unbind())
}

#[pyfunction]
pub fn ws_auto_dns_arguments(py: Python<'_>, auto: &Bound<'_, PyAny>) -> PyResult<Py<PyList>> {
    let out = PyList::new(
        py,
        [
            "-Action",
            "Enable",
            "-InterfaceAlias",
            &auto.get_item("interface")?.extract::<String>()?,
            "-Upstream",
            &auto.get_item("upstream")?.extract::<String>()?,
            "-UpstreamPort",
            &auto.get_item("port")?.str()?.extract::<String>()?,
            "-Apply",
            "-SkipRestart",
        ],
    )?;
    if auto.get_item("manage_browser_dns")?.is_truthy()? {
        out.append("-ManageBrowserDns")?;
    }
    if auto.get_item("allow_additional_adapters")?.is_truthy()? {
        out.append("-AllowAdditionalAdapters")?;
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn ws_enable_auto_dns(py: Python<'_>, auto: &Bound<'_, PyAny>) -> PyResult<bool> {
    let sub_err = py.import("subprocess")?.getattr("SubprocessError")?;
    let args = ws_auto_dns_arguments(py, auto)?;
    let log = py.import("agent.windows_service")?.getattr("LOG")?;
    match ws_run_network_script(py, args.bind(py).as_any(), 40.0) {
        Ok(()) => {
            log.call_method1("info", ("Website filtering active on %s.", auto.get_item("interface")?))?;
            Ok(true)
        }
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance(py, &sub_err) => {
            let ename: String = err.get_type(py).name()?.extract()?;
            log.call_method1(
                "error",
                ("Could not point %s DNS at the agent: %s", auto.get_item("interface")?, ename),
            )?;
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn ws_service_init(py: Python<'_>, slf: &Bound<'_, PyAny>, args: &Bound<'_, PyAny>) -> PyResult<()> {
    let ws_mod = py.import("agent.windows_service")?;
    let cls = ws_mod.getattr("OpenGuardService")?;
    py.import("builtins")?.getattr("super")?.call1((cls, slf))?.call_method1("__init__", (args,))?;
    slf.setattr("stop", ws_mod.getattr("Event")?.call0()?)?;
    slf.setattr("bridge", ws_mod.getattr("TrayBridge")?.call0()?)?;
    Ok(())
}

#[pyfunction]
pub fn ws_service_accepted_controls(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<i64> {
    let ws_mod = py.import("agent.windows_service")?;
    let cls = ws_mod.getattr("OpenGuardService")?;
    let base: i64 = py
        .import("builtins")?
        .getattr("super")?
        .call1((cls, slf))?
        .call_method0("GetAcceptedControls")?
        .extract()?;
    let acc: i64 = ws_mod.getattr("win32service")?.getattr("SERVICE_ACCEPT_SESSIONCHANGE")?.extract()?;
    Ok(base | acc)
}

#[pyfunction]
pub fn ws_service_svc_stop(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let sp = py.import("win32service")?.getattr("SERVICE_STOP_PENDING")?;
    let kw = PyDict::new(py);
    kw.set_item("waitHint", 12000i64)?;
    slf.call_method("ReportServiceStatus", (sp,), Some(&kw))?;
    slf.getattr("stop")?.call_method0("set")?;
    Ok(())
}

#[pyfunction]
pub fn ws_service_svc_other_ex(
    slf: &Bound<'_, PyAny>,
    control: i64,
    event_type: i64,
    data: &Bound<'_, PyAny>,
) -> PyResult<i64> {
    let svc_sc: i64 = slf
        .py()
        .import("win32service")?
        .getattr("SERVICE_CONTROL_SESSIONCHANGE")?
        .extract()?;
    if control == svc_sc
        && (event_type == WTS_LOCK || event_type == WTS_UNLOCK)
        && data.is_instance_of::<PyTuple>()
        && data.is_truthy()?
    {
        slf.getattr("bridge")?
            .call_method1("session_change", (data.get_item(0)?, event_type == WTS_LOCK))?;
    }
    Ok(0)
}

#[pyfunction]
pub fn ws_service_svc_do_run(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let ws_mod = py.import("agent.windows_service")?;
    let win32sec = ws_mod.getattr("win32security")?;
    let win32api = ws_mod.getattr("win32api")?;
    let win32con = ws_mod.getattr("win32con")?;
    let tok = win32sec.call_method1(
        "OpenProcessToken",
        (win32api.call_method0("GetCurrentProcess")?, win32con.getattr("TOKEN_QUERY")?),
    )?;
    let mh = ManagedHandle::new(tok.unbind());
    let t = mh.__enter__(py);
    let sid_ok = ipc_token_sid(py, t.bind(py))? == IPC_SYSTEM;
    let _ = mh.__exit__(py, None, None, None);
    if !sid_ok {
        return Err(PyPermissionError::new_err("OpenGuard Kids requires LocalSystem"));
    }

    let path_cls = ws_mod.getattr("Path")?;
    let path = path_cls
        .call1((ws_mod.getattr("os")?.getattr("environ")?.get_item("ProgramData")?,))?
        .call_method1("__truediv__", ("OpenGuardKids",))?;
    let lkw = PyDict::new(py);
    lkw.set_item("maxBytes", 256000i64)?;
    lkw.set_item("backupCount", 2i64)?;
    lkw.set_item("encoding", "utf-8")?;
    let handler = ws_mod
        .getattr("RotatingFileHandler")?
        .call((path.call_method1("__truediv__", ("agent.log",))?,), Some(&lkw))?;
    let logging_mod = ws_mod.getattr("logging")?;
    handler.call_method1(
        "setFormatter",
        (logging_mod.call_method1("Formatter", ("%(asctime)s %(levelname)s %(message)s",))?,),
    )?;
    let log = ws_mod.getattr("LOG")?;
    log.call_method1("setLevel", (logging_mod.getattr("INFO")?,))?;
    log.call_method1("addHandler", (&handler,))?;

    let mut console: Option<Bound<'_, PyAny>> = None;
    let mut console_thread: Option<Bound<'_, PyAny>> = None;
    let mut dns: Option<Bound<'_, PyAny>> = None;
    let mut lab: Option<Bound<'_, PyAny>> = None;
    let mut browser: Option<Bound<'_, PyAny>> = None;
    let mut identity: Option<Bound<'_, PyAny>> = None;
    let mut auto_dns: Option<Bound<'_, PyAny>> = None;

    let stop = slf.getattr("stop")?;
    let bridge = slf.getattr("bridge")?;

    let run = (|| -> PyResult<()> {
        let cfg_bytes = path.call_method1("__truediv__", ("config.json",))?.call_method0("read_bytes")?;
        let mut settings = parse_json_bytes(py, &extract_bytes_like(&cfg_bytes)?, 8192)?.into_bound(py);
        let ad = ws_auto_dns_settings(py, &settings)?.into_bound(py);
        if !ad.is_none() {
            auto_dns = Some(ad.clone());
            if path
                .call_method1("__truediv__", ("f2-network-backup.json",))?
                .call_method0("is_file")?
                .is_truthy()?
            {
                ws_restore_lab_network(py, &path)?;
                let cfg_b2 = path.call_method1("__truediv__", ("config.json",))?.call_method0("read_bytes")?;
                settings = parse_json_bytes(py, &extract_bytes_like(&cfg_b2)?, 8192)?.into_bound(py);
            }
        }
        let c = ws_mod.getattr("Console")?.call1((settings.get_item("sid")?, &bridge, &stop))?;
        let tkw = PyDict::new(py);
        tkw.set_item("target", c.getattr("run")?)?;
        tkw.set_item("daemon", true)?;
        tkw.set_item("name", "ogk-tray")?;
        let ct = ws_mod.getattr("Thread")?.call((), Some(&tkw))?;
        ct.call_method0("start")?;
        console = Some(c.clone());
        console_thread = Some(ct);
        while !stop.call_method0("is_set")?.is_truthy()?
            && !c.getattr("ready")?.call_method1("wait", (0.25f64,))?.is_truthy()?
        {}
        if stop.call_method0("is_set")?.is_truthy()? {
            return Ok(());
        }
        let id_obj = ws_mod.getattr("Identity")?.call0()?;
        identity = Some(id_obj.clone());
        let ca = path.call_method1("__truediv__", ("ca.pem",))?;
        let ca_arg = if ca.call_method0("is_file")?.is_truthy()? {
            ca.unbind()
        } else {
            py.None()
        };
        let transport = ws_mod.getattr("Transport")?.call1((
            settings.get_item("origin")?,
            settings.get_item("pins")?,
            ca_arg,
        ))?;
        let skw = PyDict::new(py);
        skw.set_item("publish_removal_proof", true)?;
        let store = ws_mod
            .getattr("Store")?
            .call((&path, ws_mod.getattr("DPAPI")?.call0()?), Some(&skw))?;
        let akw = PyDict::new(py);
        akw.set_item("clock", ws_mod.getattr("elapsed_clock")?)?;
        akw.set_item("activity", &id_obj)?;
        akw.set_item("sid", settings.get_item("sid")?)?;
        let agent = ws_mod
            .getattr("Agent")?
            .call((&store, transport, &bridge, &stop), Some(&akw))?;
        store.call_method1("write_removal_proof", (agent.getattr("state")?.call_method1("get", ("proof",))?,))?;
        let svc_host = ws_mod.getattr("urlsplit")?.call1((settings.get_item("origin")?,))?.getattr("hostname")?;
        let df = ws_mod
            .getattr("DomainFilter")?
            .call1((ws_mod.getattr("load_catalog")?.call0()?, svc_host))?;
        agent.setattr("domain_filter", df)?;

        let bs_kw = PyDict::new(py);
        bs_kw.set_item("clock", ws_mod.getattr("elapsed_clock")?)?;
        agent.setattr("browser_study", ws_mod.getattr("BrowserStudy")?.call((), Some(&bs_kw))?)?;
        match ws_mod.getattr("StudySignalServer")?.call1((agent.getattr("browser_update")?,)) {
            Ok(b) => browser = Some(b),
            Err(err) if err.is_instance_of::<PyOSError>(py) => {
                agent.setattr("browser_study", py.None())?;
                log.call_method1(
                    "warning",
                    ("Study browser listener could not start. Browser use will follow the common quota.",),
                )?;
            }
            Err(err) => return Err(err),
        }

        let net = settings.call_method1("get", ("dns",))?;
        let eff_net = if !net.is_none() && net.is_truthy()? {
            Some(net)
        } else {
            auto_dns.clone()
        };
        if let Some(nw) = eff_net {
            let upstream = ws_mod
                .getattr("Resolver")?
                .call1((nw.get_item("upstream")?, nw.call_method1("get", ("port", 53i64))?))?;
            let proxy = ws_mod.getattr("DNSProxy")?.call1((
                upstream,
                agent.getattr("domain_decision")?,
                agent.getattr("domain_blocked")?,
                agent.getattr("domain_queried")?,
            ))?;
            match ws_mod.getattr("DNSListeners")?.call1((proxy,)) {
                Ok(d) => dns = Some(d),
                Err(err) if err.is_instance_of::<PyOSError>(py) && auto_dns.is_some() => {
                    log.call_method1("error", ("DNS listener could not start on 127.0.0.1:53; website filtering is off.",))?;
                }
                Err(err) => return Err(err),
            }
        }
        if let Some(ref ad_b) = auto_dns {
            if dns.is_some() {
                ws_enable_auto_dns(py, ad_b)?;
            }
        }
        let lab_s = settings.call_method1("get", ("https_lab",))?;
        if !lab_s.is_none() && lab_s.is_truthy()? {
            let lkw2 = PyDict::new(py);
            lkw2.set_item("port", lab_s.call_method1("get", ("port", 8443i64))?)?;
            match ws_mod.getattr("LabHTTPS")?.call(
                (
                    lab_s.get_item("domain")?,
                    lab_s.get_item("address")?,
                    lab_s.call_method1("get", ("origin_port", 443i64))?,
                    path.call_method1("__truediv__", ("lab-leaf.pem",))?,
                    path.call_method1("__truediv__", ("lab-key.pem",))?,
                    path.call_method1("__truediv__", ("lab-origin-ca.pem",))?,
                    agent.getattr("filter_context")?,
                    agent.getattr("domain_blocked")?,
                ),
                Some(&lkw2),
            ) {
                Ok(l) => lab = Some(l),
                Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance_of::<PyValueError>(py) => {
                    log.call_method1("error", ("HTTPS lab listener could not start",))?;
                }
                Err(err) => return Err(err),
            }
        }
        log.call_method1("info", ("Service started under LocalSystem.",))?;
        agent.call_method0("run")?;
        Ok(())
    })();

    let _ = stop.call_method0("set");
    let _ = bridge.call_method1("attach", (py.None(),));
    let unavail = console
        .as_ref()
        .is_some_and(|c| c.getattr("unavailable").and_then(|u| u.call_method0("is_set")?.is_truthy()).unwrap_or(false));
    if unavail || auto_dns.is_some() {
        if let Ok(sp) = py.import("win32service").and_then(|m| m.getattr("SERVICE_STOP_PENDING")) {
            let rkw = PyDict::new(py);
            let _ = rkw.set_item("waitHint", 30000i64);
            let _ = slf.call_method("ReportServiceStatus", (sp,), Some(&rkw));
        }
        let _ = ws_restore_lab_network(py, &path);
    }
    if let Some(b) = browser {
        let _ = b.call_method0("close");
    }
    if let Some(l) = lab {
        let _ = l.call_method0("close");
    }
    if let Some(d) = dns {
        let _ = d.call_method0("close");
    }
    if let Some(id_obj) = identity {
        let _ = id_obj.call_method0("close");
    }
    if let Some(ct) = console_thread {
        let _ = ct.call_method1("join", (2i64,));
    }
    let _ = log.call_method1("removeHandler", (&handler,));
    let _ = handler.call_method0("close");
    run
}

#[pyfunction]
pub fn ws_start(py: Python<'_>) -> PyResult<()> {
    let sm = py.import("servicemanager")?;
    let svc_cls = py.import("agent.windows_service")?.getattr("OpenGuardService")?;
    sm.call_method0("Initialize")?;
    sm.call_method1("PrepareToHostSingle", (svc_cls,))?;
    sm.call_method0("StartServiceCtrlDispatcher")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// agent/tray.py
// ---------------------------------------------------------------------------

#[pyclass]
struct TrayActionCb {
    tray: Py<PyAny>,
    mode: String,
    arg1: Option<String>,
}

#[pymethods]
impl TrayActionCb {
    fn __call__(&self, py: Python<'_>) -> PyResult<()> {
        let t = self.tray.bind(py);
        match self.mode.as_str() {
            "more_time" => tray_submit(py, t, "more_time", None),
            "refresh" => tray_refresh(py, t),
            "task_submit" => {
                let tid = self.arg1.as_deref().unwrap_or("");
                let d = PyDict::new(py);
                d.set_item("task_id", tid)?;
                tray_enqueue(py, t, "task_submit", Some(&d))
            }
            "quit" => {
                t.getattr("root")?.call_method0("quit")?;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[pyclass]
struct TrayCanvasConfigureCb {
    canvas: Py<PyAny>,
    window_id: Py<PyAny>,
}

#[pymethods]
impl TrayCanvasConfigureCb {
    fn __call__(&self, py: Python<'_>, event: &Bound<'_, PyAny>) -> PyResult<()> {
        let kw = PyDict::new(py);
        kw.set_item("width", event.getattr("width")?)?;
        self.canvas
            .bind(py)
            .call_method("itemconfigure", (self.window_id.bind(py),), Some(&kw))?;
        Ok(())
    }
}

#[pyclass]
struct TrayFrameConfigureCb {
    canvas: Py<PyAny>,
}

#[pymethods]
impl TrayFrameConfigureCb {
    fn __call__(&self, py: Python<'_>, _event: &Bound<'_, PyAny>) -> PyResult<()> {
        let c = self.canvas.bind(py);
        let kw = PyDict::new(py);
        kw.set_item("scrollregion", c.call_method1("bbox", ("all",))?)?;
        c.call_method("configure", (), Some(&kw))?;
        Ok(())
    }
}

#[pyclass]
struct TrayFocusCb {
    canvas: Py<PyAny>,
    frame: Py<PyAny>,
}

#[pymethods]
impl TrayFocusCb {
    fn __call__(&self, py: Python<'_>, event: &Bound<'_, PyAny>) -> PyResult<()> {
        let w = event.getattr("widget")?;
        let f = self.frame.bind(py);
        let c = self.canvas.bind(py);
        let top: f64 = w.call_method0("winfo_rooty")?.extract::<f64>()? - f.call_method0("winfo_rooty")?.extract::<f64>()?;
        let yv = c.call_method0("yview")?;
        let start: f64 = yv.get_item(0)?.extract()?;
        let end: f64 = yv.get_item(1)?.extract()?;
        let height: f64 = f.call_method0("winfo_height")?.extract::<f64>()?.max(1.0);
        let wh: f64 = w.call_method0("winfo_height")?.extract()?;
        if top / height < start {
            c.call_method1("yview_moveto", (top / height,))?;
        } else if (top + wh) / height > end {
            let ch: f64 = c.call_method0("winfo_height")?.extract()?;
            c.call_method1("yview_moveto", ((top + wh - ch) / height,))?;
        }
        Ok(())
    }
}

#[pyclass]
struct TrayMouseWheelCb {
    canvas: Py<PyAny>,
    outer: Py<PyAny>,
}

#[pymethods]
impl TrayMouseWheelCb {
    fn __call__(&self, py: Python<'_>, event: &Bound<'_, PyAny>) -> PyResult<()> {
        let ws: String = event.getattr("widget")?.str()?.extract()?;
        let os_pfx = format!("{}.", self.outer.bind(py).str()?.extract::<String>()?);
        if ws.starts_with(&os_pfx) {
            let delta: i64 = event.getattr("delta")?.extract()?;
            self.canvas.bind(py).call_method1("yview_scroll", (-(delta / 120), "units"))?;
        }
        Ok(())
    }
}

#[pyclass]
struct TrayWrapCb {
    widget: Py<PyAny>,
}

#[pymethods]
impl TrayWrapCb {
    fn __call__(&self, py: Python<'_>, event: &Bound<'_, PyAny>) -> PyResult<()> {
        let w: i64 = event.getattr("width")?.extract()?;
        let kw = PyDict::new(py);
        kw.set_item("wraplength", (w - 4).max(110))?;
        self.widget.bind(py).call_method("configure", (), Some(&kw))?;
        Ok(())
    }
}

#[pyfunction]
pub fn tray_duration(seconds: i64) -> String {
    let s = seconds.max(0);
    let hours = s / 3600;
    let rest = s % 3600;
    let minutes = rest / 60;
    let rem = rest % 60;
    let mut parts = Vec::new();
    for (v, u) in [(hours, "giờ"), (minutes, "phút"), (rem, "giây")] {
        if v != 0 {
            parts.push(format!("{v} {u}"));
        }
    }
    if parts.is_empty() {
        "0 phút".to_string()
    } else {
        parts.join(" ")
    }
}

#[pyfunction]
pub fn tray_lock_interactive() -> PyResult<bool> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
        use windows_sys::Win32::System::Shutdown::LockWorkStation;
        use windows_sys::Win32::System::Threading::GetCurrentProcessId;
        let pid = unsafe { GetCurrentProcessId() };
        let mut sess: u32 = 0;
        if unsafe { ProcessIdToSessionId(pid, &mut sess) } != 0 && sess == 0 {
            return Ok(false);
        }
        return Ok(unsafe { LockWorkStation() } != 0);
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

#[pyfunction]
pub fn tray_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    capability: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let tray_mod = py.import("agent.tray")?;
    let tk = tray_mod.getattr("tk")?;
    let ttk = tray_mod.getattr("ttk")?;
    let win32gui = tray_mod.getattr("win32gui")?;
    let win32api = tray_mod.getattr("win32api")?;
    let threading = py.import("threading")?;
    let q_mod = py.import("queue")?;

    slf.setattr("session", session)?;
    slf.setattr("capability", capability)?;
    slf.setattr("closed", threading.getattr("Event")?.call0()?)?;
    slf.setattr("work", q_mod.getattr("Queue")?.call1((8i64,))?)?;
    slf.setattr("replies", q_mod.getattr("Queue")?.call1((8i64,))?)?;
    slf.setattr("visible", threading.getattr("Event")?.call0()?)?;
    slf.setattr("last_reply", py.import("time")?.getattr("monotonic")?.call0()?)?;
    slf.setattr("view", PyDict::new(py))?;
    slf.setattr("last_notice", py.None())?;
    slf.setattr("last_block", py.None())?;
    slf.setattr("last_gui_tick", 0.0f64)?;
    slf.setattr("last_action", py.None())?;
    slf.setattr("last_result", PyDict::new(py))?;
    slf.setattr("pending", PyDict::new(py))?;

    let root = tk.getattr("Tk")?.call0()?;
    root.call_method1("title", (TRAY_TITLE_FULL,))?;
    root.call_method1("geometry", ("630x670",))?;
    root.call_method1("minsize", (420i64, 410i64))?;
    let ckw = PyDict::new(py);
    ckw.set_item("background", TRAY_CANVAS)?;
    root.call_method("configure", (), Some(&ckw))?;
    root.call_method1("protocol", ("WM_DELETE_WINDOW", root.getattr("withdraw")?))?;
    slf.setattr("root", &root)?;

    let make_sv = |val: &str| -> PyResult<Py<PyAny>> {
        let skw = PyDict::new(py);
        skw.set_item("value", val)?;
        Ok(tk.getattr("StringVar")?.call((), Some(&skw))?.unbind())
    };
    let banner_sv = make_sv(&tray_mod.getattr("STARTUP")?.extract::<String>()?)?;
    let state_sv = make_sv("Đang kết nối với dịch vụ…")?;
    let rem_sv = make_sv("Đang tải…")?;
    let bal_sv = tk.getattr("StringVar")?.call0()?.unbind();
    let blk_sv = tk.getattr("StringVar")?.call0()?.unbind();
    let req_sv = tk.getattr("StringVar")?.call0()?.unbind();
    let fb_sv = tk.getattr("StringVar")?.call0()?.unbind();
    slf.setattr("banner", &banner_sv)?;
    slf.setattr("state", &state_sv)?;
    slf.setattr("remaining", &rem_sv)?;
    slf.setattr("balance_detail", &bal_sv)?;
    slf.setattr("block", &blk_sv)?;
    slf.setattr("request_notice", &req_sv)?;
    slf.setattr("feedback", &fb_sv)?;

    let style = ttk.getattr("Style")?.call1((&root,))?;
    let st_kw1 = PyDict::new(py);
    st_kw1.set_item("font", ("Segoe UI", 11i64))?;
    st_kw1.set_item("padding", (10i64, 7i64))?;
    style.call_method("configure", ("Child.TButton",), Some(&st_kw1))?;
    let st_kw2 = PyDict::new(py);
    st_kw2.set_item("arrowsize", 16i64)?;
    style.call_method("configure", ("Child.Vertical.TScrollbar",), Some(&st_kw2))?;

    let frame = tray_scrollable(py, &root)?;
    let hkw = PyDict::new(py);
    hkw.set_item("bg", TRAY_HEADER)?;
    hkw.set_item("padx", 16i64)?;
    hkw.set_item("pady", 12i64)?;
    let header = tk.getattr("Frame")?.call((&frame,), Some(&hkw))?;
    let pkw1 = PyDict::new(py);
    pkw1.set_item("fill", "x")?;
    pkw1.set_item("padx", 12i64)?;
    pkw1.set_item("pady", (12i64, 0i64))?;
    header.call_method("pack", (), Some(&pkw1))?;
    tray_label_raw(py, &header, Some(TRAY_TITLE_FULL), None, TRAY_HEADER, TRAY_SURFACE, 16, true)?;
    tray_label_raw(py, &header, Some("● Ứng dụng đang chạy công khai"), None, TRAY_HEADER, TRAY_LAVENDER, 11, false)?;

    let qkw = PyDict::new(py);
    qkw.set_item("bg", TRAY_LAVENDER)?;
    qkw.set_item("padx", 16i64)?;
    qkw.set_item("pady", 12i64)?;
    let quota = tk.getattr("Frame")?.call((&frame,), Some(&qkw))?;
    let pkw2 = PyDict::new(py);
    pkw2.set_item("fill", "x")?;
    pkw2.set_item("padx", 12i64)?;
    pkw2.set_item("pady", (10i64, 0i64))?;
    quota.call_method("pack", (), Some(&pkw2))?;
    tray_label_raw(py, &quota, Some("Thời gian còn lại hôm nay"), None, TRAY_LAVENDER, TRAY_INK, 11, true)?;
    tray_label_raw(py, &quota, None, Some(rem_sv.bind(py)), TRAY_LAVENDER, TRAY_INK, 21, true)?;
    let pb_kw = PyDict::new(py);
    pb_kw.set_item("mode", "determinate")?;
    slf.setattr("quota_progress", ttk.getattr("Progressbar")?.call((&quota,), Some(&pb_kw))?)?;
    slf.setattr(
        "balance_label",
        tray_label_raw(py, &quota, None, Some(bal_sv.bind(py)), TRAY_LAVENDER, TRAY_MUTED, 11, false)?,
    )?;
    tray_label_raw(py, &quota, None, Some(state_sv.bind(py)), TRAY_LAVENDER, TRAY_INK, 11, false)?;

    let nkw = PyDict::new(py);
    nkw.set_item("bg", TRAY_PEACH)?;
    nkw.set_item("padx", 16i64)?;
    nkw.set_item("pady", 8i64)?;
    let notices = tk.getattr("Frame")?.call((&frame,), Some(&nkw))?;
    notices.call_method("pack", (), Some(&pkw2))?;
    tray_label_raw(py, &notices, Some("Nhắc em"), None, TRAY_PEACH, TRAY_INK, 11, true)?;
    tray_label_raw(py, &notices, None, Some(banner_sv.bind(py)), TRAY_PEACH, TRAY_INK, 11, false)?;
    let blk_lbl = tray_label_raw(py, &notices, None, Some(blk_sv.bind(py)), TRAY_PEACH, TRAY_INK, 11, true)?;
    blk_lbl.bind(py).call_method0("pack_forget")?;
    slf.setattr("block_label", blk_lbl)?;

    let akw = PyDict::new(py);
    akw.set_item("bg", TRAY_CANVAS)?;
    akw.set_item("padx", 12i64)?;
    akw.set_item("pady", 6i64)?;
    let actions = tk.getattr("Frame")?.call((&frame,), Some(&akw))?;
    let pkw3 = PyDict::new(py);
    pkw3.set_item("fill", "x")?;
    actions.call_method("pack", (), Some(&pkw3))?;

    let mt_cb = Py::new(py, TrayActionCb { tray: slf.clone().unbind(), mode: "more_time".into(), arg1: None })?;
    let rf_cb = Py::new(py, TrayActionCb { tray: slf.clone().unbind(), mode: "refresh".into(), arg1: None })?;
    slf.setattr("more_time", tray_button(py, &actions, "Xin thêm giờ", mt_cb.bind(py))?)?;
    slf.setattr("false_block", tray_button(py, &actions, "Báo trang bị chặn nhầm", &slf.getattr("report_domain")?)?)?;
    tray_button(py, &actions, "Báo cáo, quy tắc và phản hồi", rf_cb.bind(py))?;
    tray_button(py, &actions, "Ứng dụng này ghi nhận gì về em?", &slf.getattr("privacy")?)?;
    tray_button(py, &actions, "Nhiệm vụ của em", &slf.getattr("show_tasks")?)?;
    slf.setattr("pair_button", tray_button(py, &actions, "Ghép đôi với phụ huynh", &slf.getattr("pair")?)?)?;
    tray_button(py, &actions, "Trợ giúp · Tổng đài 111", &slf.getattr("emergency")?)?;
    tray_label_raw(py, frame.bind(py), None, Some(fb_sv.bind(py)), TRAY_CANVAS, TRAY_INK, 11, false)?;
    tray_label_raw(py, frame.bind(py), None, Some(req_sv.bind(py)), TRAY_CANVAS, TRAY_INK, 11, false)?;

    slf.setattr("taskbar_created", win32gui.call_method1("RegisterWindowMessage", ("TaskbarCreated",))?)?;
    let cls = win32gui.call_method0("WNDCLASS")?;
    cls.setattr("hInstance", win32api.call_method1("GetModuleHandle", (py.None(),))?)?;
    cls.setattr("lpszClassName", "OpenGuardKids.Tray")?;
    cls.setattr("lpfnWndProc", slf.getattr("window_proc")?)?;
    let atom = win32gui.call_method1("RegisterClass", (&cls,))?;
    slf.setattr("atom", &atom)?;
    slf.setattr(
        "hwnd",
        win32gui.call_method1(
            "CreateWindowEx",
            (0i64, atom, TRAY_TITLE, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, cls.getattr("hInstance")?, py.None()),
        )?,
    )?;
    slf.setattr("icon", win32gui.call_method1("LoadIcon", (0i64, 32518i64))?)?;
    tray_install_icon(py, slf)?;
    tray_balloon(py, slf, &tray_mod.getattr("STARTUP")?.extract::<String>()?)?;
    root.call_method1("after", (100i64, slf.getattr("update")?))?;
    let th_kw = PyDict::new(py);
    th_kw.set_item("target", slf.getattr("ipc_loop")?)?;
    th_kw.set_item("name", "ogk-tray-ipc")?;
    th_kw.set_item("daemon", true)?;
    threading.getattr("Thread")?.call((), Some(&th_kw))?.call_method0("start")?;
    Ok(())
}

#[pyfunction]
pub fn tray_scrollable(py: Python<'_>, parent: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let tray_mod = py.import("agent.tray")?;
    let tk = tray_mod.getattr("tk")?;
    let ttk = tray_mod.getattr("ttk")?;

    let okw = PyDict::new(py);
    okw.set_item("bg", TRAY_CANVAS)?;
    let outer = tk.getattr("Frame")?.call((parent,), Some(&okw))?;
    let pkw = PyDict::new(py);
    pkw.set_item("fill", "both")?;
    pkw.set_item("expand", true)?;
    outer.call_method("pack", (), Some(&pkw))?;

    let ckw = PyDict::new(py);
    ckw.set_item("bg", TRAY_CANVAS)?;
    ckw.set_item("highlightthickness", 0i64)?;
    let canvas = tk.getattr("Canvas")?.call((&outer,), Some(&ckw))?;

    let skw = PyDict::new(py);
    skw.set_item("orient", "vertical")?;
    skw.set_item("command", canvas.getattr("yview")?)?;
    skw.set_item("style", "Child.Vertical.TScrollbar")?;
    let scroll = ttk.getattr("Scrollbar")?.call((&outer,), Some(&skw))?;
    let c_conf = PyDict::new(py);
    c_conf.set_item("yscrollcommand", scroll.getattr("set")?)?;
    canvas.call_method("configure", (), Some(&c_conf))?;

    let spkw = PyDict::new(py);
    spkw.set_item("side", "right")?;
    spkw.set_item("fill", "y")?;
    scroll.call_method("pack", (), Some(&spkw))?;

    let cpkw = PyDict::new(py);
    cpkw.set_item("side", "left")?;
    cpkw.set_item("fill", "both")?;
    cpkw.set_item("expand", true)?;
    canvas.call_method("pack", (), Some(&cpkw))?;

    let frame = tk.getattr("Frame")?.call((&canvas,), Some(&okw))?;
    let wkw = PyDict::new(py);
    wkw.set_item("window", &frame)?;
    wkw.set_item("anchor", "nw")?;
    let win_id = canvas.call_method("create_window", (0i64, 0i64), Some(&wkw))?;

    let cc_cb = Py::new(py, TrayCanvasConfigureCb { canvas: canvas.clone().unbind(), window_id: win_id.unbind() })?;
    let fc_cb = Py::new(py, TrayFrameConfigureCb { canvas: canvas.clone().unbind() })?;
    canvas.call_method1("bind", ("<Configure>", cc_cb))?;
    frame.call_method1("bind", ("<Configure>", fc_cb))?;

    let focus_cb = Py::new(py, TrayFocusCb { canvas: canvas.clone().unbind(), frame: frame.clone().unbind() })?;
    let wheel_cb = Py::new(py, TrayMouseWheelCb { canvas: canvas.unbind(), outer: outer.unbind() })?;
    let bkw = PyDict::new(py);
    bkw.set_item("add", "+")?;
    parent.call_method("bind", ("<MouseWheel>", wheel_cb), Some(&bkw))?;
    frame.setattr("scroll_focus", focus_cb)?;
    Ok(frame.unbind())
}

fn tray_label_raw(
    py: Python<'_>,
    parent: &Bound<'_, PyAny>,
    text: Option<&str>,
    textvariable: Option<&Bound<'_, PyAny>>,
    bg: &str,
    fg: &str,
    size: i64,
    bold: bool,
) -> PyResult<Py<PyAny>> {
    let tk = py.import("agent.tray")?.getattr("tk")?;
    let kw = PyDict::new(py);
    kw.set_item("bg", bg)?;
    kw.set_item("fg", fg)?;
    kw.set_item("font", ("Segoe UI", size, if bold { "bold" } else { "normal" }))?;
    kw.set_item("anchor", "w")?;
    kw.set_item("justify", "left")?;
    kw.set_item("wraplength", 360i64)?;
    if let Some(t) = text {
        kw.set_item("text", t)?;
    }
    if let Some(tv) = textvariable {
        kw.set_item("textvariable", tv)?;
    }
    let widget = tk.getattr("Label")?.call((parent,), Some(&kw))?;
    let pkw = PyDict::new(py);
    pkw.set_item("fill", "x")?;
    pkw.set_item("pady", 2i64)?;
    widget.call_method("pack", (), Some(&pkw))?;
    let wcb = Py::new(py, TrayWrapCb { widget: widget.clone().unbind() })?;
    widget.call_method1("bind", ("<Configure>", wcb))?;
    Ok(widget.unbind())
}

#[pyfunction]
#[pyo3(signature = (parent, *, bg=TRAY_CANVAS, fg=TRAY_INK, size=11, bold=false, options=None))]
pub fn tray_label(
    py: Python<'_>,
    parent: &Bound<'_, PyAny>,
    bg: &str,
    fg: &str,
    size: i64,
    bold: bool,
    options: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    let tk = py.import("agent.tray")?.getattr("tk")?;
    let kw = PyDict::new(py);
    if let Some(opts) = options {
        kw.call_method1("update", (opts,))?;
    }
    kw.set_item("bg", bg)?;
    kw.set_item("fg", fg)?;
    kw.set_item("font", ("Segoe UI", size, if bold { "bold" } else { "normal" }))?;
    kw.set_item("anchor", "w")?;
    kw.set_item("justify", "left")?;
    kw.set_item("wraplength", 360i64)?;
    let widget = tk.getattr("Label")?.call((parent,), Some(&kw))?;
    let pkw = PyDict::new(py);
    pkw.set_item("fill", "x")?;
    pkw.set_item("pady", 2i64)?;
    widget.call_method("pack", (), Some(&pkw))?;
    let wcb = Py::new(py, TrayWrapCb { widget: widget.clone().unbind() })?;
    widget.call_method1("bind", ("<Configure>", wcb))?;
    Ok(widget.unbind())
}

#[pyfunction]
pub fn tray_button(
    py: Python<'_>,
    parent: &Bound<'_, PyAny>,
    text: &str,
    action: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ttk = py.import("agent.tray")?.getattr("ttk")?;
    let kw = PyDict::new(py);
    kw.set_item("text", text)?;
    kw.set_item("command", action)?;
    kw.set_item("style", "Child.TButton")?;
    let widget = ttk.getattr("Button")?.call((parent,), Some(&kw))?;
    let pkw = PyDict::new(py);
    pkw.set_item("fill", "x")?;
    pkw.set_item("pady", 2i64)?;
    widget.call_method("pack", (), Some(&pkw))?;
    let mut anc = parent.clone();
    while !anc.is_none() && !anc.hasattr("scroll_focus")? {
        anc = anc.getattr("master")?;
    }
    if !anc.is_none() {
        widget.call_method1("bind", ("<FocusIn>", anc.getattr("scroll_focus")?))?;
    }
    Ok(widget.unbind())
}

#[pyfunction]
pub fn tray_icon_data(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyTuple>> {
    Ok(PyTuple::new(
        py,
        [
            slf.getattr("hwnd")?.unbind(),
            1i64.into_pyobject(py)?.into_any().unbind(),
            (NIF_MESSAGE | NIF_ICON | NIF_TIP).into_pyobject(py)?.into_any().unbind(),
            TRAY_MESSAGE.into_pyobject(py)?.into_any().unbind(),
            slf.getattr("icon")?.unbind(),
            TRAY_TITLE.into_pyobject(py)?.into_any().unbind(),
        ],
    )?
    .unbind())
}

#[pyfunction]
pub fn tray_install_icon(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let win32gui = py.import("win32gui")?;
    let pywt_err = py.import("pywintypes")?.getattr("error")?;
    let vis = slf.getattr("visible")?;
    match win32gui.call_method1("Shell_NotifyIcon", (NIM_ADD, tray_icon_data(py, slf)?)) {
        Ok(_) => {
            vis.call_method0("set")?;
        }
        Err(err) if err.is_instance(py, &pywt_err) => {
            vis.call_method0("clear")?;
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

#[pyfunction]
pub fn tray_balloon(py: Python<'_>, slf: &Bound<'_, PyAny>, message: &str) -> PyResult<()> {
    let vis = slf.getattr("visible")?;
    if !vis.call_method0("is_set")?.is_truthy()? {
        return Ok(());
    }
    let truncated: String = message.chars().take(250).collect();
    let win32gui = py.import("win32gui")?;
    let pywt_err = py.import("pywintypes")?.getattr("error")?;
    let data = (slf.getattr("hwnd")?, 1i64, NIF_INFO, 0i64, 0i64, "", truncated, 2500i64, TRAY_TITLE, 1i64);
    match win32gui.call_method1("Shell_NotifyIcon", (NIM_MODIFY, data)) {
        Ok(_) => {}
        Err(err) if err.is_instance(py, &pywt_err) => {
            vis.call_method0("clear")?;
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

#[pyfunction]
pub fn tray_window_proc(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    hwnd: i64,
    message: u32,
    wparam: i64,
    lparam: i64,
) -> PyResult<Py<PyAny>> {
    let win32con = py.import("win32con")?;
    let lbu: i64 = win32con.getattr("WM_LBUTTONUP")?.extract()?;
    let rbu: i64 = win32con.getattr("WM_RBUTTONUP")?.extract()?;
    if message == slf.getattr("taskbar_created")?.extract::<u32>()? {
        slf.getattr("visible")?.call_method0("clear")?;
        tray_install_icon(py, slf)?;
    } else if message == TRAY_MESSAGE && (lparam == lbu || lparam == rbu) {
        slf.getattr("root")?.call_method1("after_idle", (slf.getattr("show")?,))?;
    }
    Ok(py.import("win32gui")?.call_method1("DefWindowProc", (hwnd, message, wparam, lparam))?.unbind())
}

#[pyfunction]
pub fn tray_show(slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let r = slf.getattr("root")?;
    r.call_method0("deiconify")?;
    r.call_method0("lift")?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, op, fields=None))]
pub fn tray_enqueue(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    op: &str,
    fields: Option<&Bound<'_, PyDict>>,
) -> PyResult<()> {
    let fdict = fields;
    let get_opt = |k: &str| -> PyResult<Py<PyAny>> {
        match fdict {
            Some(d) => Ok(d.call_method1("get", (k,))?.unbind()),
            None => Ok(py.None()),
        }
    };
    let key = PyTuple::new(
        py,
        [
            op.into_pyobject(py)?.into_any().unbind(),
            get_opt("kind")?,
            get_opt("domain")?,
            get_opt("task_id")?,
        ],
    )?;
    let pending = slf.getattr("pending")?;
    let job_id: String = pending.call_method1("get", (&key, new_uuid_v4()?))?.extract()?;
    let item = PyDict::new(py);
    item.set_item("id", &job_id)?;
    item.set_item("op", op)?;
    if let Some(fd) = fdict {
        item.call_method1("update", (fd,))?;
    }
    let full_cls = py.import("queue")?.getattr("Full")?;
    let fb = slf.getattr("feedback")?;
    match slf.getattr("work")?.call_method1("put_nowait", (item,)) {
        Ok(_) => {
            pending.set_item(&key, &job_id)?;
            fb.call_method1("set", ("Đang gửi yêu cầu…",))?;
        }
        Err(err) if err.is_instance(py, &full_cls) => {
            fb.call_method1("set", ("Ứng dụng đang bận. Em hãy thử lại.",))?;
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

#[pyfunction]
pub fn tray_pair(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    if slf.getattr("view")?.call_method1("get", ("enrolled",))?.is_truthy()? {
        slf.getattr("feedback")?.call_method1("set", ("Máy đã ghép đôi.",))?;
        return Ok(());
    }
    let sd = py.import("agent.tray")?.getattr("simpledialog")?;
    let kw = PyDict::new(py);
    kw.set_item("parent", slf.getattr("root")?)?;
    let code: Option<String> = sd
        .call_method(
            "askstring",
            (TRAY_TITLE, "Nhập mã 8 ký tự do phụ huynh cung cấp."),
            Some(&kw),
        )?
        .extract()?;
    if let Some(c) = code {
        if !c.is_empty() {
            let f = PyDict::new(py);
            f.set_item("code", c.trim().to_ascii_uppercase())?;
            tray_enqueue(py, slf, "enroll", Some(&f))?;
        }
    }
    Ok(())
}

#[pyfunction]
pub fn tray_privacy(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let win = slf.call_method0("root").ok();
    let _ = win;
    let pw = slf.getattr("root").ok();
    let _ = pw;
    let existing = py.import("builtins")?.getattr("getattr")?.call1((slf, "privacy_window", py.None()))?;
    if !existing.is_none() && existing.call_method0("winfo_exists")?.is_truthy()? {
        existing.call_method0("lift")?;
        return Ok(());
    }
    let pair = tray_text_window(py, slf, "Ứng dụng này ghi nhận gì về em?")?;
    let w = pair.bind(py).get_item(0)?;
    let copy = pair.bind(py).get_item(1)?;
    slf.setattr("privacy_window", w)?;
    copy.call_method1("insert", ("1.0", py.import("agent.tray")?.getattr("PRIVACY")?))?;
    let ckw = PyDict::new(py);
    ckw.set_item("state", "disabled")?;
    copy.call_method("configure", (), Some(&ckw))?;
    Ok(())
}

#[pyfunction]
pub fn tray_emergency(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let kw = PyDict::new(py);
    kw.set_item("parent", slf.getattr("root")?)?;
    py.import("agent.tray")?.getattr("messagebox")?.call_method(
        "showinfo",
        (
            TRAY_TITLE,
            "Nếu em cần giúp đỡ, hãy gọi Tổng đài bảo vệ trẻ em 111. Windows vẫn quản lý màn hình đăng nhập và các tính năng khẩn cấp.",
        ),
        Some(&kw),
    )?;
    Ok(())
}

#[pyfunction]
pub fn tray_submit(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    kind: &str,
    domain: Option<&str>,
) -> PyResult<()> {
    let f = PyDict::new(py);
    f.set_item("kind", kind)?;
    f.set_item("domain", domain)?;
    tray_enqueue(py, slf, "submit", Some(&f))
}

#[pyfunction]
pub fn tray_report_domain(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let notice = slf.getattr("view")?.call_method1("get", ("block",))?;
    let initial: String = if !notice.is_none()
        && notice.call_method1("get", ("kind",))?.extract::<Option<String>>()?.as_deref() == Some("domain")
    {
        notice.call_method1("get", ("subject", ""))?.extract()?
    } else {
        String::new()
    };
    let sd = py.import("agent.tray")?.getattr("simpledialog")?;
    let kw = PyDict::new(py);
    kw.set_item("initialvalue", initial)?;
    kw.set_item("parent", slf.getattr("root")?)?;
    let dom_opt: Option<String> = sd
        .call_method(
            "askstring",
            (TRAY_TITLE, "Nhập tên miền, ví dụ school.example. Không nhập cả địa chỉ trang."),
            Some(&kw),
        )?
        .extract()?;
    if let Some(d) = dom_opt {
        if !d.is_empty() {
            match normalize_domain_uts46(py, d.trim()) {
                Ok(norm) => tray_submit(py, slf, "blocked_by_mistake", Some(&norm))?,
                Err(err) if err.is_instance_of::<PyValueError>(py) => {
                    slf.getattr("feedback")?
                        .call_method1("set", ("Em chỉ cần nhập tên miền, ví dụ school.example.",))?;
                }
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

#[pyfunction]
pub fn tray_refresh(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    tray_enqueue(py, slf, "refresh_view", None)?;
    tray_show_data(py, slf)
}

#[pyfunction]
pub fn tray_show_tasks(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    tray_enqueue(py, slf, "refresh_view", None)?;
    let existing = py.import("builtins")?.getattr("getattr")?.call1((slf, "task_window", py.None()))?;
    if !existing.is_none() && existing.call_method0("winfo_exists")?.is_truthy()? {
        existing.call_method0("lift")?;
        return Ok(());
    }
    let tk = py.import("agent.tray")?.getattr("tk")?;
    let tw = tk.getattr("Toplevel")?.call1((slf.getattr("root")?,))?;
    tw.call_method1("title", ("Nhiệm vụ và thời gian thưởng",))?;
    tw.call_method1("geometry", ("560x450",))?;
    slf.setattr("task_window", &tw)?;
    slf.setattr("task_frame", tray_scrollable(py, &tw)?)?;
    tray_render_tasks(py, slf)
}

#[pyfunction]
pub fn tray_render_tasks(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let tw = py.import("builtins")?.getattr("getattr")?.call1((slf, "task_window", py.None()))?;
    if tw.is_none() || !tw.call_method0("winfo_exists")?.is_truthy()? {
        return Ok(());
    }
    let frame = slf.getattr("task_frame")?;
    for w in frame.call_method0("winfo_children")?.try_iter()? {
        w?.call_method0("destroy")?;
    }
    let tk = py.import("agent.tray")?.getattr("tk")?;
    let tasks = slf.getattr("view")?.call_method1("get", ("tasks", PyList::empty(py)))?;
    let mut has_any = false;
    for r_any in tasks.try_iter()? {
        has_any = true;
        let row = r_any?;
        let state_str: String = row.get_item("state")?.extract()?;
        let status = match state_str.as_str() {
            "open" => "Chưa gửi",
            "submitted" => "Đang chờ duyệt",
            "approved" => "Đã thưởng",
            "rejected" => "Chưa được duyệt",
            "expired" => "Đã hết hạn",
            other => return Err(PyKeyError::new_err(other.to_string())),
        };
        let ckw = PyDict::new(py);
        ckw.set_item("bg", TRAY_SURFACE)?;
        ckw.set_item("padx", 12i64)?;
        ckw.set_item("pady", 8i64)?;
        let card = tk.getattr("Frame")?.call((&frame,), Some(&ckw))?;
        let pkw = PyDict::new(py);
        pkw.set_item("fill", "x")?;
        pkw.set_item("padx", 12i64)?;
        pkw.set_item("pady", 5i64)?;
        card.call_method("pack", (), Some(&pkw))?;
        let title: String = row.get_item("title")?.extract()?;
        let rew: i64 = row.get_item("reward_sec")?.extract()?;
        let desc: String = row.get_item("description")?.extract()?;
        tray_label_raw(py, &card, Some(&title), None, TRAY_SURFACE, TRAY_INK, 11, true)?;
        tray_label_raw(py, &card, Some(&format!("{status} · Thưởng {}", tray_duration(rew))), None, TRAY_SURFACE, TRAY_INK, 11, false)?;
        tray_label_raw(py, &card, Some(&desc), None, TRAY_SURFACE, TRAY_INK, 11, false)?;
        if state_str == "open" {
            let tid: String = row.get_item("id")?.extract()?;
            let cb = Py::new(py, TrayActionCb { tray: slf.clone().unbind(), mode: "task_submit".into(), arg1: Some(tid) })?;
            tray_button(py, &card, "Em đã hoàn thành", cb.bind(py))?;
        }
    }
    if !has_any {
        tray_label_raw(py, &frame, Some("Đang tải hoặc chưa có nhiệm vụ."), None, TRAY_CANVAS, TRAY_INK, 11, false)?;
    }
    Ok(())
}

#[pyfunction]
pub fn tray_text_window(py: Python<'_>, slf: &Bound<'_, PyAny>, title: &str) -> PyResult<Py<PyTuple>> {
    let tray_mod = py.import("agent.tray")?;
    let tk = tray_mod.getattr("tk")?;
    let ttk = tray_mod.getattr("ttk")?;
    let wkw = PyDict::new(py);
    wkw.set_item("bg", TRAY_CANVAS)?;
    let window = tk.getattr("Toplevel")?.call((slf.getattr("root")?,), Some(&wkw))?;
    window.call_method1("title", (title,))?;
    window.call_method1("geometry", ("620x470",))?;
    tray_label_raw(py, &window, Some(title), None, TRAY_CANVAS, TRAY_INK, 16, true)?;
    let fkw = PyDict::new(py);
    fkw.set_item("padding", 12i64)?;
    let frame = ttk.getattr("Frame")?.call((&window,), Some(&fkw))?;
    let pkw1 = PyDict::new(py);
    pkw1.set_item("fill", "both")?;
    pkw1.set_item("expand", true)?;
    frame.call_method("pack", (), Some(&pkw1))?;
    let skw = PyDict::new(py);
    skw.set_item("orient", "vertical")?;
    let scroll = ttk.getattr("Scrollbar")?.call((&frame,), Some(&skw))?;
    let xkw = PyDict::new(py);
    xkw.set_item("wrap", "word")?;
    xkw.set_item("padx", 12i64)?;
    xkw.set_item("pady", 10i64)?;
    xkw.set_item("bg", TRAY_SURFACE)?;
    xkw.set_item("fg", TRAY_INK)?;
    xkw.set_item("font", ("Segoe UI", 11i64))?;
    xkw.set_item("yscrollcommand", scroll.getattr("set")?)?;
    let copy = tk.getattr("Text")?.call((&frame,), Some(&xkw))?;
    let cf = PyDict::new(py);
    cf.set_item("command", copy.getattr("yview")?)?;
    scroll.call_method("config", (), Some(&cf))?;
    let spkw = PyDict::new(py);
    spkw.set_item("side", "right")?;
    spkw.set_item("fill", "y")?;
    scroll.call_method("pack", (), Some(&spkw))?;
    copy.call_method("pack", (), Some(&pkw1))?;
    Ok(PyTuple::new(py, [window.unbind(), copy.unbind()])?.unbind())
}

#[pyfunction]
pub fn tray_show_data(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let existing = py.import("builtins")?.getattr("getattr")?.call1((slf, "data_window", py.None()))?;
    if !existing.is_none() && existing.call_method0("winfo_exists")?.is_truthy()? {
        existing.call_method0("lift")?;
        return Ok(());
    }
    let pair = tray_text_window(py, slf, "Báo cáo của em")?;
    slf.setattr("data_window", pair.bind(py).get_item(0)?)?;
    slf.setattr("data_text", pair.bind(py).get_item(1)?)?;
    tray_render_data(py, slf)
}

#[pyfunction]
pub fn tray_render_data(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let dw = py.import("builtins")?.getattr("getattr")?.call1((slf, "data_window", py.None()))?;
    if dw.is_none() || !dw.call_method0("winfo_exists")?.is_truthy()? {
        return Ok(());
    }
    let view = slf.getattr("view")?;
    let data = view.call_method1("get", ("transparency",))?;
    let mut lines: Vec<String> = Vec::new();
    if data.is_none() {
        lines.push("Chưa tải được dữ liệu. Em có thể đóng rồi mở lại cửa sổ này để thử lại.".to_string());
    } else {
        let rep = data.call_method1("get", ("report",))?;
        let rep_b = if rep.is_none() { PyDict::new(py).into_any() } else { rep };
        let today = rep_b.call_method1("get", ("today", PyDict::new(py)))?;
        let used: i64 = py_dict_get_i64(&today, "used_sec", 0)?;
        let rem: Option<i64> = today.call_method1("get", ("remaining_sec",))?.extract()?;
        lines.push(format!("Hôm nay em đã dùng {}.", tray_duration(used)));
        lines.push(match rem {
            None => "Em không có giới hạn phút.".to_string(),
            Some(r) => format!("Em còn {} theo số liệu đã đồng bộ.", tray_duration(r)),
        });
        lines.push(String::new());
        lines.push("Các ứng dụng em dùng nhiều:".to_string());
        let apps = rep_b.call_method1("get", ("today_apps", PyList::empty(py)))?;
        let mut any_app = false;
        for row_any in apps.try_iter()? {
            any_app = true;
            let row = row_any?;
            lines.push(format!(
                "{} · {}",
                row.get_item("name")?.extract::<String>()?,
                tray_duration(row.get_item("seconds")?.extract()?)
            ));
        }
        if !any_app {
            lines.push("Chưa có dữ liệu.".to_string());
        }
        lines.push(String::new());
        lines.push("Nhóm website máy đã hỏi địa chỉ:".to_string());
        let cats = rep_b.call_method1("get", ("today_categories", PyList::empty(py)))?;
        let mut any_cat = false;
        for row_any in cats.try_iter()? {
            any_cat = true;
            let row = row_any?;
            lines.push(format!(
                "{} · {} lượt hỏi địa chỉ",
                row.get_item("name")?.extract::<String>()?,
                row.get_item("queries")?.extract::<i64>()?
            ));
        }
        if !any_cat {
            lines.push("Chưa có dữ liệu.".to_string());
        }
        if view.call_method1("get", ("server_offline",))?.is_truthy()? {
            lines.insert(0, "Chưa kết nối được máy chủ. Đây là dữ liệu lần trước.".to_string());
        }
        lines.push(format!(
            "Bố mẹ đã thưởng hôm nay {}.",
            tray_duration(data.get_item("bonus_seconds_today")?.extract()?)
        ));
        lines.push(String::new());
        lines.push("Các lần thay đổi quy tắc:".to_string());
        let tz: String = rep_b
            .call_method1("get", ("timezone",))?
            .extract::<Option<String>>()?
            .unwrap_or_else(|| "Asia/Ho_Chi_Minh".to_string());
        for rev in data.get_item("revisions")?.try_iter()? {
            let r = rev?;
            let ver: i64 = r.get_item(0)?.extract()?;
            let st: i64 = r.get_item(1)?.extract()?;
            let (yy, mo, dd, hh, mm, _, _) = local_parts_for_ts(py, st, &tz)?;
            lines.push(format!("Quy tắc số {ver} · {dd:02}/{mo:02}/{yy:04} {hh:02}:{mm:02}"));
        }
        let excs = view.call_method1("get", ("exceptions", PyList::empty(py)))?;
        let mut exc_items = Vec::new();
        for it in excs.try_iter()? {
            exc_items.push(it?.get_item("subject")?.extract::<String>()?);
        }
        if !exc_items.is_empty() {
            lines.push(String::new());
            lines.push("Tài nguyên được miễn lọc:".to_string());
            lines.extend(exc_items);
        }
    }
    lines.push(String::new());
    lines.push("Yêu cầu và phản hồi của bố mẹ".to_string());
    let history = view.call_method1("get", ("history",))?;
    if history.is_none() || !history.is_truthy()? {
        lines.push("Đang tải hoặc chưa có yêu cầu.".to_string());
    } else {
        for r_any in history.try_iter()? {
            let row = r_any?;
            let title = if row.get_item("kind")?.extract::<String>()? == "more_time" {
                "Xin thêm giờ".to_string()
            } else {
                format!("Báo chặn nhầm · {}", row.get_item("domain")?.extract::<String>()?)
            };
            let st_code: String = row.get_item("status")?.extract()?;
            let st_vi = match st_code.as_str() {
                "pending" => "Đang chờ",
                "reviewed" => "Đã xem xét",
                "approved" => "Đã duyệt",
                "rejected" => "Đã từ chối",
                other => return Err(PyKeyError::new_err(other.to_string())),
            };
            let fb: Option<String> = row.get_item("feedback")?.extract()?;
            let mut line = format!("{title} · {st_vi}");
            if let Some(f) = fb {
                if !f.is_empty() {
                    line.push_str(&format!("\nBố mẹ nhắn em · {f}"));
                }
            }
            lines.push(line);
        }
    }
    let dt = slf.getattr("data_text")?;
    let scroll = dt.call_method0("yview")?.get_item(0)?;
    let kw_norm = PyDict::new(py);
    kw_norm.set_item("state", "normal")?;
    dt.call_method("configure", (), Some(&kw_norm))?;
    dt.call_method1("delete", ("1.0", "end"))?;
    dt.call_method1("insert", ("1.0", lines.join("\n")))?;
    let kw_dis = PyDict::new(py);
    kw_dis.set_item("state", "disabled")?;
    dt.call_method("configure", (), Some(&kw_dis))?;
    dt.call_method1("yview_moveto", (scroll,))?;
    Ok(())
}

#[pyfunction]
pub fn tray_exchange_job(py: Python<'_>, slf: &Bound<'_, PyAny>, body: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let mono_fn = py.import("time")?.getattr("monotonic")?;
    let pywt_err = py.import("pywintypes")?.getattr("error")?;
    let ex_fn = py.import("agent.tray")?.getattr("exchange")?;
    let deadline = mono_fn.call0()?.extract::<f64>()? + 1.5;
    loop {
        match ex_fn.call1((slf.getattr("session")?, slf.getattr("capability")?, body)) {
            Ok(v) => return Ok(v.unbind()),
            Err(err) if err.is_instance(py, &pywt_err) => {
                let we: i64 = err.value(py).getattr("winerror")?.extract()?;
                if (we != 2 && we != 231) || mono_fn.call0()?.extract::<f64>()? >= deadline {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
        slf.getattr("closed")?.call_method1("wait", (0.05f64,))?;
    }
}

#[pyfunction]
pub fn tray_ipc_loop(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let tray_mod = py.import("agent.tray")?;
    let ex_fn = tray_mod.getattr("exchange")?;
    let sample_fn = tray_mod.getattr("tray_sample")?;
    let pywt_err = py.import("pywintypes")?.getattr("error")?;
    let full_cls = py.import("queue")?.getattr("Full")?;
    let empty_cls = py.import("queue")?.getattr("Empty")?;
    let mono_fn = py.import("time")?.getattr("monotonic")?;
    let closed = slf.getattr("closed")?;
    let visible = slf.getattr("visible")?;
    let replies = slf.getattr("replies")?;
    let work = slf.getattr("work")?;

    while !closed.call_method0("is_set")?.is_truthy()? {
        let now_m: f64 = mono_fn.call0()?.extract()?;
        let lg: f64 = slf.getattr("last_gui_tick")?.extract()?;
        if visible.call_method0("is_set")?.is_truthy()? && now_m - lg < 1.5 {
            let run = (|| -> PyResult<()> {
                let pulse = PyDict::new(py);
                pulse.set_item("op", "pulse")?;
                pulse.set_item("activity", sample_fn.call0()?)?;
                let view = ex_fn.call1((slf.getattr("session")?, slf.getattr("capability")?, pulse))?;
                match replies.call_method1("put_nowait", (view,)) {
                    Ok(_) => {}
                    Err(e) if e.is_instance(py, &full_cls) => {}
                    Err(e) => return Err(e),
                }
                let body_opt = match work.call_method0("get_nowait") {
                    Ok(b) => Some(b),
                    Err(e) if e.is_instance(py, &empty_cls) => None,
                    Err(e) => return Err(e),
                };
                if let Some(body) = body_opt {
                    match tray_exchange_job(py, slf, &body) {
                        Ok(resp) => {
                            if resp.bind(py).call_method1("get", ("error",))?.is_truthy()? {
                                let _ = replies.call_method1("put_nowait", (resp,));
                            }
                        }
                        Err(e)
                            if e.is_instance_of::<PyOSError>(py)
                                || e.is_instance_of::<PyValueError>(py)
                                || e.is_instance(py, &pywt_err) =>
                        {
                            let d = PyDict::new(py);
                            d.set_item("error", "Chưa gửi được. Em có thể thử lại.")?;
                            let _ = replies.call_method1("put_nowait", (d,));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            })();
            match run {
                Ok(()) => {}
                Err(e)
                    if e.is_instance_of::<PyOSError>(py)
                        || e.is_instance_of::<PyValueError>(py)
                        || e.is_instance(py, &pywt_err)
                        || e.is_instance(py, &full_cls) => {}
                Err(e) => return Err(e),
            }
        }
        closed.call_method1("wait", (0.35f64,))?;
    }
    Ok(())
}

#[pyfunction]
pub fn tray_apply_lock(py: Python<'_>, slf: &Bound<'_, PyAny>, action: &Bound<'_, PyAny>) -> PyResult<()> {
    let latest = slf.getattr("view")?.call_method1("get", ("action",))?;
    let mono: f64 = py.import("time")?.getattr("monotonic")?.call0()?.extract()?;
    if !latest.is_none()
        && latest.is_truthy()?
        && latest.get_item("id")?.eq(&action.get_item("id")?)?
        && slf.getattr("visible")?.call_method0("is_set")?.is_truthy()?
        && mono < action.get_item("deadline")?.extract::<f64>()?
    {
        tray_lock_interactive()?;
    }
    Ok(())
}

#[pyfunction]
pub fn tray_render_status(py: Python<'_>, slf: &Bound<'_, PyAny>, reply: &Bound<'_, PyAny>) -> PyResult<()> {
    let enrolled = reply.call_method1("get", ("enrolled",))?.is_truthy()?;
    let offline = reply.call_method1("get", ("server_offline",))?.is_truthy()?;
    let pair_btn = slf.getattr("pair_button")?;
    let connection = if !enrolled {
        pair_btn.call_method1("state", (["!disabled"],))?;
        "Máy chưa ghép đôi với bố mẹ."
    } else {
        pair_btn.call_method1("state", (["disabled"],))?;
        if offline {
            "Đang dùng dữ liệu trên máy · Mất kết nối máy chủ."
        } else if reply.call_method1("get", ("version",))?.is_truthy()? {
            "Đã kết nối máy chủ."
        } else {
            "Đang chờ kết nối để cập nhật quy tắc."
        }
    };
    let flag = if enrolled { "!disabled" } else { "disabled" };
    slf.getattr("more_time")?.call_method1("state", ([flag],))?;
    slf.getattr("false_block")?.call_method1("state", ([flag],))?;

    let st_code: Option<String> = reply.call_method1("get", ("state",))?.extract()?;
    let mut state_text = match st_code.as_deref() {
        Some("waiting_tray") => "Đang kết nối với khay hệ thống.",
        Some("waiting_policy") => "Đang tải quy tắc.",
        Some("active") => "Đã nhận quy tắc của phụ huynh.",
        Some("locked") => "Windows đang khóa.",
        Some("fail_open") => "Chưa xác minh được kết nối. Ứng dụng đang tạm ngừng kiểm soát.",
        _ => "Đang kết nối…",
    }
    .to_string();
    if let Ok(Some(ov)) = reply.call_method1("get", ("override_until",))?.extract::<Option<i64>>() {
        let dt_mod = py.import("datetime")?.getattr("datetime")?;
        let formatted: String = dt_mod
            .call_method1("fromtimestamp", (ov,))?
            .call_method1("__format__", ("%H:%M",))?
            .extract()?;
        state_text.push_str(&format!(" Đã gỡ khóa khẩn đến {formatted}."));
    }
    let active = matches!(st_code.as_deref(), Some("active" | "locked"));
    let counter = reply.call_method1("get", ("f1", PyDict::new(py)))?;
    let wall_now: f64 = py.import("time")?.getattr("time")?.call0()?.extract()?;
    let pause_u: f64 = counter.call_method1("get", ("pause_until", 0.0f64))?.extract()?;
    if active && pause_u > wall_now {
        state_text.push_str(" Bố mẹ đang tạm dừng giới hạn.");
    }
    slf.getattr("state")?.call_method1("set", (format!("{connection}\n{state_text}"),))?;

    let trans = reply.call_method1("get", ("transparency",))?;
    let rep = if !trans.is_none() && trans.is_truthy()? {
        trans.call_method1("get", ("report",))?
    } else {
        py.None().into_bound(py)
    };
    let today = if !rep.is_none() && rep.is_truthy()? {
        rep.call_method1("get", ("today",))?
    } else {
        py.None().into_bound(py)
    };
    let rem_opt: Option<i64> = if active && !counter.call_method1("get", ("time_uncertain",))?.is_truthy()? {
        counter.call_method1("get", ("remaining",))?.extract::<Option<f64>>()?.map(|f| f as i64)
    } else {
        None
    };
    let rem_lbl = slf.getattr("remaining")?;
    let mut detail = String::new();
    if let Some(r) = rem_opt {
        rem_lbl.call_method1("set", (tray_duration(r),))?;
        detail = "Ước tính từ bộ đếm trên máy này.".to_string();
    } else if !today.is_none() && today.is_truthy()? {
        let last: Option<i64> = today.get_item("remaining_sec")?.extract()?;
        rem_lbl.call_method1(
            "set",
            (match last {
                None => "Không giới hạn".to_string(),
                Some(l) => tray_duration(l),
            },),
        )?;
        detail = "Theo lần đồng bộ trước.".to_string();
    } else {
        rem_lbl.call_method1("set", ("Chưa có số liệu",))?;
    }
    let bal_sv = slf.getattr("balance_detail")?;
    bal_sv.call_method1("set", (&detail,))?;
    let pb = slf.getattr("quota_progress")?;
    if !today.is_none() && today.is_truthy()? && !today.get_item("quota_sec")?.is_none() {
        let qsec: i64 = today.get_item("quota_sec")?.extract()?;
        let rsec: i64 = today.get_item("reward_sec")?.extract()?;
        let total = qsec + rsec;
        let used: i64 = today
            .call_method1("get", ("common_used_sec", today.get_item("used_sec")?))?
            .extract()?;
        let ckw = PyDict::new(py);
        ckw.set_item("maximum", if total != 0 { total } else { 1 })?;
        ckw.set_item("value", if total != 0 { total.min(used) } else { 1 })?;
        pb.call_method("configure", (), Some(&ckw))?;
        if !pb.call_method0("winfo_manager")?.is_truthy()? {
            let pkw = PyDict::new(py);
            pkw.set_item("fill", "x")?;
            pkw.set_item("pady", 5i64)?;
            pkw.set_item("before", slf.getattr("balance_label")?)?;
            pb.call_method("pack", (), Some(&pkw))?;
        }
        bal_sv.call_method1(
            "set",
            (format!("{detail} Đã dùng {} trong tổng {} đã đồng bộ.", tray_duration(used), tray_duration(total)),),
        )?;
    } else {
        pb.call_method0("pack_forget")?;
    }
    Ok(())
}

#[pyfunction]
pub fn tray_show_request_updates(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    previous: &Bound<'_, PyAny>,
    current: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let mut pending = HashSet::new();
    if !previous.is_none() && previous.is_truthy()? {
        for r in previous.try_iter()? {
            let row = r?;
            if row.get_item("status")?.extract::<String>()? == "pending" {
                pending.insert(row.get_item("id")?.extract::<String>()?);
            }
        }
    }
    let mut updated = Vec::new();
    if !current.is_none() && current.is_truthy()? {
        for r in current.try_iter()? {
            let row = r?;
            let id: String = row.get_item("id")?.extract()?;
            let st: String = row.get_item("status")?.extract()?;
            if pending.contains(&id) && st != "pending" {
                updated.push(row);
            }
        }
    }
    if updated.is_empty() {
        return Ok(false);
    }
    let mut messages = Vec::new();
    for row in updated {
        let st: String = row.get_item("status")?.extract()?;
        let kind: String = row.get_item("kind")?.extract()?;
        let base = if st == "approved" && kind == "more_time" {
            "Bố mẹ đã đồng ý cho em thêm giờ."
        } else if st == "rejected" {
            "Bố mẹ chưa đồng ý với yêu cầu của em."
        } else {
            "Bố mẹ đã xem yêu cầu của em."
        };
        let fb: Option<String> = row.get_item("feedback")?.extract()?;
        let mut msg = base.to_string();
        if let Some(f) = fb {
            if !f.is_empty() {
                msg.push_str(&format!(" Bố mẹ nhắn em · {f}"));
            }
        }
        messages.push(msg);
    }
    slf.getattr("request_notice")?.call_method1("set", (messages.join("\n"),))?;
    let balloon_txt = if messages.len() == 1 {
        messages[0].as_str()
    } else {
        "Bố mẹ đã trả lời các yêu cầu của em. Mở OpenGuard Kids để đọc phản hồi."
    };
    tray_balloon(py, slf, balloon_txt)?;
    Ok(true)
}

#[pyfunction]
pub fn tray_update(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let win32gui = py.import("win32gui")?;
    win32gui.call_method0("PumpWaitingMessages")?;
    let visible = slf.getattr("visible")?;
    let root = slf.getattr("root")?;
    if !visible.call_method0("is_set")?.is_truthy()? {
        root.call_method0("quit")?;
        return Ok(());
    }
    let mono_fn = py.import("time")?.getattr("monotonic")?;
    let now_m: f64 = mono_fn.call0()?.extract()?;
    slf.setattr("last_gui_tick", now_m)?;
    let last_ic: f64 = py.import("builtins")?.getattr("getattr")?.call1((slf, "last_icon_check", 0.0f64))?.extract()?;
    if now_m - last_ic > 1.0 {
        slf.setattr("last_icon_check", now_m)?;
        let pywt_err = py.import("pywintypes")?.getattr("error")?;
        match win32gui.call_method1("Shell_NotifyIcon", (NIM_MODIFY, tray_icon_data(py, slf)?)) {
            Ok(_) => {
                visible.call_method0("set")?;
            }
            Err(err) if err.is_instance(py, &pywt_err) => {
                visible.call_method0("clear")?;
                tray_install_icon(py, slf)?;
                if !visible.call_method0("is_set")?.is_truthy()? {
                    root.call_method0("quit")?;
                    return Ok(());
                }
            }
            Err(err) => return Err(err),
        }
    }
    let previous = slf.getattr("view")?;
    let empty_cls = py.import("queue")?.getattr("Empty")?;
    let replies = slf.getattr("replies")?;
    loop {
        let reply = match replies.call_method0("get_nowait") {
            Ok(r) => r,
            Err(err) if err.is_instance(py, &empty_cls) => break,
            Err(err) => return Err(err),
        };
        if reply.contains("error")? {
            slf.getattr("feedback")?.call_method1("set", (reply.get_item("error")?,))?;
            continue;
        }
        slf.setattr("last_reply", mono_fn.call0()?)?;
        let resp_changed = tray_show_request_updates(
            py,
            slf,
            &slf.getattr("view")?.call_method1("get", ("history",))?,
            &reply.call_method1("get", ("history",))?,
        )?;
        slf.setattr("view", &reply)?;
        let notice: Option<String> = reply.call_method1("get", ("notice",))?.extract()?;
        let n_id = reply.call_method1("get", ("notice_id",))?;
        let n_key = PyTuple::new(py, [n_id.unbind(), notice.clone().into_pyobject(py)?.into_any().unbind()])?;
        if let Some(ref n_txt) = notice {
            if !n_txt.is_empty() && !n_key.eq(&slf.getattr("last_notice")?)? {
                let fn_txt = notices_friendly_notice(n_txt);
                let banner = slf.getattr("banner")?;
                banner.call_method1("set", (&fn_txt,))?;
                if !(resp_changed && n_txt == "Em có câu trả lời mới từ phụ huynh.") {
                    tray_balloon(py, slf, &banner.call_method0("get")?.extract::<String>()?)?;
                }
                slf.setattr("last_notice", &n_key)?;
            }
        }
        let blocked = reply.call_method1("get", ("block",))?;
        let block_sv = slf.getattr("block")?;
        if !blocked.is_none() && blocked.is_truthy()? && !blocked.get_item("id")?.eq(&slf.getattr("last_block")?)? {
            slf.setattr("last_block", blocked.get_item("id")?)?;
            let bmsg = notices_block_message(&blocked)?;
            block_sv.call_method1("set", (&bmsg,))?;
            let pkw = PyDict::new(py);
            pkw.set_item("fill", "x")?;
            pkw.set_item("pady", 2i64)?;
            slf.getattr("block_label")?.call_method("pack", (), Some(&pkw))?;
            tray_balloon(py, slf, &block_sv.call_method0("get")?.extract::<String>()?)?;
            tray_show(slf)?;
        } else if (blocked.is_none() || !blocked.is_truthy()?) && !block_sv.call_method0("get")?.extract::<String>()?.is_empty() {
            slf.setattr("last_block", py.None())?;
            block_sv.call_method1("set", ("",))?;
            slf.getattr("block_label")?.call_method0("pack_forget")?;
        }
        let last_res = slf.getattr("last_result")?;
        let pending = slf.getattr("pending")?;
        for r_any in reply.call_method1("get", ("results", PyList::empty(py)))?.try_iter()? {
            let res = r_any?;
            let job: String = res.get_item("id")?.extract()?;
            let text: String = res.get_item("message")?.extract()?;
            if last_res.call_method1("get", (&job,))?.extract::<Option<String>>()?.as_deref() != Some(&text) {
                last_res.set_item(&job, &text)?;
                slf.getattr("feedback")?.call_method1("set", (&text,))?;
                let pairs: Vec<(Bound<'_, PyAny>, String)> = pending
                    .call_method0("items")?
                    .try_iter()?
                    .map(|p| {
                        let b = p?;
                        Ok((b.get_item(0)?, b.get_item(1)?.extract::<String>()?))
                    })
                    .collect::<PyResult<_>>()?;
                for (k, v) in pairs {
                    if v == job && (text.starts_with("Đã ") || text.starts_with("Máy đã ")) {
                        pending.del_item(k)?;
                    }
                }
            }
        }
        let action = reply.call_method1("get", ("action",))?;
        let mnow: f64 = mono_fn.call0()?.extract()?;
        if !action.is_none()
            && action.is_truthy()?
            && action.get_item("type")?.extract::<String>()? == "lock"
            && !action.get_item("id")?.eq(&slf.getattr("last_action")?)?
            && mnow < action.get_item("deadline")?.extract::<f64>()?
            && visible.call_method0("is_set")?.is_truthy()?
        {
            slf.setattr("last_action", action.get_item("id")?)?;
            let f_notice = notices_friendly_notice(&action.get_item("notice")?.extract::<String>()?);
            let banner = slf.getattr("banner")?;
            banner.call_method1("set", (&f_notice,))?;
            tray_balloon(py, slf, &banner.call_method0("get")?.extract::<String>()?)?;
            tray_show(slf)?;
            let delay = if action.call_method1("get", ("immediate",))?.is_truthy()? {
                0i64
            } else {
                450i64
            };
            root.call_method1("after", (delay, slf.getattr("apply_lock")?, action))?;
        }
    }
    let cur_view = slf.getattr("view")?;
    if !previous.eq(&cur_view)? {
        tray_render_status(py, slf, &cur_view)?;
        if ["transparency", "history", "exceptions", "server_offline"].iter().any(|k| {
            !previous
                .call_method1("get", (*k,))
                .and_then(|a| Ok(a.eq(&cur_view.call_method1("get", (*k,))?)?))
                .unwrap_or(true)
        }) {
            tray_render_data(py, slf)?;
        }
        if !previous.call_method1("get", ("tasks",))?.eq(&cur_view.call_method1("get", ("tasks",))?)? {
            tray_render_tasks(py, slf)?;
        }
    }
    let mnow: f64 = mono_fn.call0()?.extract()?;
    let lr: f64 = slf.getattr("last_reply")?.extract()?;
    let active_sess: i64 = py.import("win32ts")?.call_method0("WTSGetActiveConsoleSessionId")?.extract()?;
    if mnow - lr > 8.0 || active_sess != slf.getattr("session")?.extract::<i64>()? {
        root.call_method0("quit")?;
    } else {
        root.call_method1("after", (100i64, slf.getattr("update")?))?;
    }
    Ok(())
}

#[pyfunction]
pub fn tray_run(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let root = slf.getattr("root")?;
    let res = root.call_method0("mainloop");
    let _ = slf.getattr("closed")?.call_method0("set");
    let win32gui = py.import("win32gui")?;
    let hwnd = slf.getattr("hwnd")?;
    let _ = win32gui.call_method1("Shell_NotifyIcon", (NIM_DELETE, (&hwnd, 1i64)));
    let _ = win32gui.call_method1("DestroyWindow", (hwnd,));
    let _ = root.call_method0("destroy");
    res?;
    Ok(())
}

#[pyfunction]
pub fn tray_start(py: Python<'_>, session: i64, capability: &Bound<'_, PyAny>) -> PyResult<()> {
    let win32ts = py.import("win32ts")?;
    let win32api = py.import("win32api")?;
    let cur_sess: i64 = win32ts
        .call_method1("ProcessIdToSessionId", (win32api.call_method0("GetCurrentProcessId")?,))?
        .extract()?;
    if session == 0 || capability.len()? != 32 || cur_sess != session {
        return Err(PyPermissionError::new_err("Tray must run in its authenticated user session"));
    }
    let tray_cls = py.import("agent.tray")?.getattr("Tray")?;
    tray_cls.call1((session, capability))?.call_method0("run")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// agent/uninstall.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn uninst_authorize(py: Python<'_>) -> PyResult<()> {
    let uninst = py.import("agent.uninstall")?;
    let os_mod = py.import("os")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let sys_exit = py.import("builtins")?.getattr("SystemExit")?;
    let store_cls = uninst.getattr("Store")?;
    let trans_cls = uninst.getattr("Transport")?;
    let http_err_cls = uninst.getattr("HTTPError")?;

    let dir = path_cls
        .call1((os_mod.getattr("environ")?.get_item("ProgramData")?,))?
        .call_method1("__truediv__", ("OpenGuardKids",))?;
    let cfg_bytes = dir.call_method1("__truediv__", ("config.json",))?.call_method0("read_bytes")?;
    let settings = parse_json_bytes(py, &extract_bytes_like(&cfg_bytes)?, 8192)?.into_bound(py);
    let ca = dir.call_method1("__truediv__", ("ca.pem",))?;
    let ca_arg = if ca.call_method0("is_file")?.is_truthy()? {
        ca.unbind()
    } else {
        py.None()
    };
    let transport = trans_cls.call1((settings.get_item("origin")?, settings.get_item("pins")?, ca_arg))?;
    let proof = store_cls.call_method1("installation_proof", (&dir,))?;
    if proof.is_none() {
        let store = store_cls.call1((&dir, py.None()))?;
        let db = store.call_method0("connection")?;
        let has_row = db
            .call_method1("execute", ("SELECT 1 FROM agent_state LIMIT 1",))?
            .call_method0("fetchone")?
            .is_truthy()?;
        let _ = db.call_method0("close");
        if has_row {
            return Err(PyErr::from_value(sys_exit.call1((
                "Thiết bị chưa có bằng chứng cài đặt. Hãy khởi động lại dịch vụ rồi thử lại.",
            ))?));
        }
        return Ok(());
    }
    let builtins = py.import("builtins")?;
    let gp = py.import("getpass")?.getattr("getpass")?;
    let login = builtins
        .call_method1("input", ("Tài khoản phụ huynh: ",))?
        .extract::<String>()?
        .trim()
        .to_string();
    let password: String = gp.call1(("Mật khẩu phụ huynh: ",))?.extract()?;
    let second = gp
        .call1(("Mã TOTP hoặc mã khôi phục (bỏ trống nếu chưa bật): ",))?
        .extract::<String>()?
        .trim()
        .to_string();
    let body = PyDict::new(py);
    body.set_item("login", login)?;
    body.set_item("password", password)?;
    body.set_item("installation_proof", proof)?;
    if !second.is_empty() {
        let key = if second.len() == 6 && second.bytes().all(|b| b.is_ascii_digit()) {
            "otp"
        } else {
            "recovery_code"
        };
        body.set_item(key, second)?;
    }
    let hkw = PyDict::new(py);
    hkw.set_item("body", body)?;
    let res = match transport.getattr("http")?.call(("POST", "/devices/authorize-uninstall"), Some(&hkw)) {
        Ok(v) => v,
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance(py, &http_err_cls) => {
            return Err(PyErr::from_value(sys_exit.call1((
                "Chưa xác thực được với máy chủ. Kiểm tra kết nối và thông tin phụ huynh.",
            ))?));
        }
        Err(err) => return Err(err),
    };
    let expected = PyDict::new(py);
    expected.set_item("authorized", true)?;
    if !res.eq(&expected)? {
        return Err(PyErr::from_value(sys_exit.call1(("Máy chủ chưa xác nhận gỡ thiết bị.",))?));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// agent/user_runner.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn ur_windows_awake_clock(py: Python<'_>) -> PyResult<f64> {
    if std::env::consts::OS == "windows" {
        if let Ok(v) = act_awake_clock() {
            return Ok(v);
        }
    }
    py.import("time")?.getattr("monotonic")?.call0()?.extract()
}

#[pyfunction]
pub fn ur_fallback_tray_sample(py: Python<'_>) -> PyResult<Py<PyAny>> {
    if std::env::consts::OS != "windows" {
        return Ok(py.None());
    }
    match act_tray_sample(py) {
        Ok(d) => Ok(d.into_any()),
        Err(_) => Ok(py.None()),
    }
}

#[pyfunction]
pub fn ur_detect_windows_session_and_sid(py: Python<'_>) -> PyResult<(i64, Option<String>)> {
    if std::env::consts::OS != "windows" {
        return Ok((1, None));
    }
    let pid = std::process::id() as i64;
    let mut session_id: i64 = 1;
    if let Ok(wts) = py.import("win32ts") {
        if let Ok(v) = wts.call_method1("ProcessIdToSessionId", (pid,)) {
            if let Ok(s) = v.extract::<i64>() {
                session_id = s;
            }
        }
    } else {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
            let mut s: u32 = 1;
            if unsafe { ProcessIdToSessionId(pid as u32, &mut s) } != 0 {
                session_id = s as i64;
            }
        }
    }
    let mut sid: Option<String> = None;
    if let (Ok(wapi), Ok(wcon), Ok(wsec)) = (
        py.import("win32api"),
        py.import("win32con"),
        py.import("win32security"),
    ) {
        if let Ok(proc_h) = wapi.call_method1(
            "OpenProcess",
            (wcon.getattr("PROCESS_QUERY_LIMITED_INFORMATION")?, false, pid),
        ) {
            if let Ok(tok) = wsec.call_method1("OpenProcessToken", (&proc_h, wsec.getattr("TOKEN_QUERY")?)) {
                if let Ok(usid) = wsec
                    .call_method1("GetTokenInformation", (&tok, wsec.getattr("TokenUser")?))
                    .and_then(|v| v.get_item(0))
                {
                    if let Ok(s_str) = wsec
                        .call_method1("ConvertSidToStringSid", (usid,))
                        .and_then(|v| v.extract::<String>())
                    {
                        sid = Some(s_str);
                    }
                }
                let _ = wapi.call_method1("CloseHandle", (tok,));
            }
            let _ = wapi.call_method1("CloseHandle", (proc_h,));
        }
    }
    Ok((session_id, sid))
}

#[pyfunction]
pub fn ur_adapter_init(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let mut ident = py.None();
    let mut tsamp = py.None();
    if let Ok(aw) = py.import("agent.activity_windows") {
        if let Ok(id_cls) = aw.getattr("Identity") {
            if let Ok(inst) = id_cls.call0() {
                ident = inst.unbind();
            }
        }
        if let Ok(fn_ts) = aw.getattr("tray_sample") {
            tsamp = fn_ts.unbind();
        }
    }
    slf.setattr("_identity", ident)?;
    slf.setattr("_tray_sample", tsamp)?;
    Ok(())
}

#[pyfunction]
pub fn ur_adapter_pulse_activity(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let mut raw = py.None();
    let ts_fn = slf.getattr("_tray_sample")?;
    if !ts_fn.is_none() {
        if let Ok(r) = ts_fn.call0() {
            raw = r.unbind();
        }
    }
    if raw.is_none(py) {
        raw = ur_fallback_tray_sample(py)?;
    }
    let rb = raw.bind(py);
    if let Ok(d) = rb.cast::<PyDict>() {
        let int_cls = py.import("builtins")?.getattr("int")?;
        let float_cls = py.import("builtins")?.getattr("float")?;
        let pid_any = d.call_method1("get", ("pid",))?;
        let idle_any = d.call_method1("get", ("idle_sec",))?;
        if pid_any.is_instance(&int_cls)? && (idle_any.is_instance(&int_cls)? || idle_any.is_instance(&float_cls)?) {
            let pid_v: i64 = pid_any.extract()?;
            let idle_v: f64 = idle_any.extract()?;
            let out = PyDict::new(py);
            out.set_item("pid", pid_v.max(0))?;
            out.set_item("idle_sec", idle_v.clamp(0.0, 86400.0))?;
            return Ok(out.into_any().unbind());
        }
    }
    Ok(py.None())
}

#[pyfunction]
#[pyo3(signature = (slf, value, session, expected_sid=None))]
pub fn ur_adapter_sample(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
    session: i64,
    expected_sid: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    if value.is_none() || !value.is_truthy()? {
        return Ok(py.None());
    }
    let ident = slf.getattr("_identity")?;
    if !ident.is_none() {
        if let Ok(res) = ident.call_method1("sample", (value, session, expected_sid)) {
            if !res.is_none() {
                return Ok(res.unbind());
            }
        }
    }
    let pid: i64 = value
        .call_method1("get", ("pid", 0i64))?
        .extract::<Option<i64>>()?
        .unwrap_or(0);
    if pid <= 0 {
        let active_console: Option<i64> = if let Ok(wts) = py.import("win32ts") {
            wts.call_method0("WTSGetActiveConsoleSessionId").and_then(|v| v.extract()).ok()
        } else {
            #[cfg(windows)]
            {
                use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
                Some(unsafe { WTSGetActiveConsoleSessionId() } as i64)
            }
            #[cfg(not(windows))]
            {
                None
            }
        };
        if active_console.is_some_and(|ac| ac != session) {
            return Ok(py.None());
        }
        let d = PyDict::new(py);
        d.set_item("app", "explorer.exe")?;
        d.set_item("sha256", py.None())?;
        d.set_item("hash_state", "failed")?;
        d.set_item("study_browser", false)?;
        d.set_item("protected", true)?;
        d.set_item("idle_sec", value.call_method1("get", ("idle_sec", 0.0f64))?.extract::<f64>()?)?;
        d.set_item("pid", 0i64)?;
        d.set_item("created", 0.0f64)?;
        d.set_item("sid", py.None())?;
        d.set_item("awake_mono", ur_windows_awake_clock(py)?)?;
        d.set_item("image_identity", py.None())?;
        return Ok(d.into_any().unbind());
    }
    let active_console: Option<i64>;
    let mut proc_session: Option<i64> = None;
    if let Ok(wts) = py.import("win32ts") {
        active_console = wts.call_method0("WTSGetActiveConsoleSessionId").and_then(|v| v.extract()).ok();
        proc_session = wts.call_method1("ProcessIdToSessionId", (pid,)).and_then(|v| v.extract()).ok();
    } else {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
            active_console = Some(unsafe { WTSGetActiveConsoleSessionId() } as i64);
            let mut s: u32 = 0;
            if unsafe { ProcessIdToSessionId(pid as u32, &mut s) } != 0 {
                proc_session = Some(s as i64);
            }
        }
    }
    if active_console.is_some_and(|ac| ac != session) || proc_session.is_some_and(|ps| ps != session) {
        return Ok(py.None());
    }
    let Ok(proc) = py.import("psutil")?.call_method1("Process", (pid,)) else {
        return Ok(py.None());
    };
    let Ok(raw_name) = proc.call_method0("name").and_then(|n| n.extract::<Option<String>>()) else {
        return Ok(py.None());
    };
    let name = raw_name.unwrap_or_default().to_ascii_lowercase();
    if !is_valid_exe_name(&name) {
        return Ok(py.None());
    }
    let Ok(created) = proc.call_method0("create_time") else {
        return Ok(py.None());
    };
    let d = PyDict::new(py);
    d.set_item("app", name)?;
    d.set_item("sha256", py.None())?;
    d.set_item("hash_state", "failed")?;
    d.set_item("study_browser", false)?;
    d.set_item("protected", true)?;
    d.set_item("idle_sec", value.call_method1("get", ("idle_sec", 0.0f64))?.extract::<f64>()?)?;
    d.set_item("pid", pid)?;
    d.set_item("created", created)?;
    d.set_item("sid", py.None())?;
    d.set_item("awake_mono", ur_windows_awake_clock(py)?)?;
    d.set_item("image_identity", py.None())?;
    Ok(d.into_any().unbind())
}

#[pyfunction]
pub fn ur_adapter_close(slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let ident = slf.getattr("_identity")?;
    if !ident.is_none() {
        let _ = ident.call_method0("close");
    }
    Ok(())
}

#[pyfunction]
pub fn ur_build_activity_adapter(py: Python<'_>) -> PyResult<Py<PyAny>> {
    if std::env::consts::OS != "windows" {
        return Ok(py.None());
    }
    Ok(py
        .import("agent.user_runner")?
        .getattr("_UserModeActivityAdapter")?
        .call0()
        .map_or_else(|_| py.None(), |v| v.unbind()))
}

#[pyfunction]
pub fn ur_aes_init(_py: Python<'_>, slf: &Bound<'_, PyAny>, directory: &Bound<'_, PyAny>) -> PyResult<()> {
    let dir_pb = PathBuf::from(directory.str()?.extract::<String>()?);
    let _ = std::fs::create_dir_all(&dir_pb);
    let key_file = dir_pb.join(".runner.key");
    if key_file.is_file() {
        if let Ok(raw) = std::fs::read(&key_file) {
            if raw.len() == 32 {
                slf.setattr("_raw_key", PyBytes::new(slf.py(), &raw))?;
                slf.setattr("key_file", directory.call_method1("__truediv__", (".runner.key",))?)?;
                return Ok(());
            }
        }
    }
    let key = random_bytes(32)?;
    std::fs::write(&key_file, &key).map_err(|e| PyOSError::new_err(e.to_string()))?;
    slf.setattr("_raw_key", PyBytes::new(slf.py(), &key))?;
    slf.setattr("key_file", directory.call_method1("__truediv__", (".runner.key",))?)?;
    Ok(())
}

#[pyfunction]
pub fn ur_aes_protect<'py>(
    py: Python<'py>,
    slf: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = extract_bytes_like(&slf.getattr("_raw_key")?)?;
    let plain = extract_bytes_like(data)?;
    let ct = encrypt_aead(py, &key, b"", &plain)?;
    Ok(PyBytes::new(py, &ct))
}

#[pyfunction]
pub fn ur_aes_unprotect<'py>(
    py: Python<'py>,
    slf: &Bound<'_, PyAny>,
    raw: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = extract_bytes_like(&slf.getattr("_raw_key")?)?;
    let ct = extract_bytes_like(raw)?;
    let plain = decrypt_aead(py, &key, b"", &ct)?;
    Ok(PyBytes::new(py, &plain))
}

#[pyfunction]
pub fn ur_build_user_protector(py: Python<'_>, directory: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let kw = PyDict::new(py);
    kw.set_item("parents", true)?;
    kw.set_item("exist_ok", true)?;
    directory.call_method("mkdir", (), Some(&kw))?;
    let ur_mod = py.import("agent.user_runner")?;
    if std::env::consts::OS == "windows" {
        if let Ok(dpapi) = ur_mod.getattr("DPAPI")?.call0() {
            if let Ok(probe) = dpapi.call_method1("protect", (PyBytes::new(py, b"ogk-probe"),)) {
                if let Ok(back) = dpapi.call_method1("unprotect", (probe,)) {
                    if extract_bytes_like(&back).is_ok_and(|b| b == b"ogk-probe") {
                        return Ok(dpapi.unbind());
                    }
                }
            }
        }
    }
    Ok(ur_mod.getattr("LocalAESProtector")?.call1((directory,))?.unbind())
}

#[pyfunction]
pub fn ur_read_runner_profile(py: Python<'_>, runtime_dir: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let dir_pb = PathBuf::from(runtime_dir.str()?.extract::<String>()?);
    let path = dir_pb.join(PROFILE_META_FILE);
    if !path.is_file() {
        return Ok(PyDict::new(py).unbind());
    }
    match std::fs::read(&path) {
        Ok(bytes) => match parse_json_bytes(py, &bytes, 1024 * 1024) {
            Ok(obj) => {
                if let Ok(d) = obj.bind(py).cast::<PyDict>() {
                    Ok(d.clone().unbind())
                } else {
                    Ok(PyDict::new(py).unbind())
                }
            }
            Err(_) => Ok(PyDict::new(py).unbind()),
        },
        Err(_) => Ok(PyDict::new(py).unbind()),
    }
}

#[pyfunction]
pub fn ur_write_runner_profile(
    py: Python<'_>,
    runtime_dir: &Bound<'_, PyAny>,
    payload: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let dir_pb = PathBuf::from(runtime_dir.str()?.extract::<String>()?);
    std::fs::create_dir_all(&dir_pb).map_err(|e| PyOSError::new_err(e.to_string()))?;
    let clean = PyDict::new(py);
    clean.set_item("origin", payload.call_method1("get", ("origin", ""))?)?;
    let pins_raw = payload.call_method1("get", ("pins", PyList::empty(py)))?;
    let pins_list = if pins_raw.is_none() {
        PyList::empty(py)
    } else {
        let pvec: Vec<Bound<'_, PyAny>> = pins_raw.try_iter()?.collect::<PyResult<_>>()?;
        PyList::new(py, &pvec)?
    };
    clean.set_item("pins", pins_list)?;
    for k in ["ca_pem", "child_id", "child_name", "device_id"] {
        let v = payload.call_method1("get", (k, ""))?;
        clean.set_item(k, if v.is_none() || !v.is_truthy()? { py.import("builtins")?.getattr("str")?.call1(("",))? } else { v })?;
    }
    let jkw = PyDict::new(py);
    jkw.set_item("ensure_ascii", false)?;
    jkw.set_item("indent", 2i64)?;
    let dumped: String = py.import("json")?.getattr("dumps")?.call((clean,), Some(&jkw))?.extract()?;
    let tmp = dir_pb.join(format!("{PROFILE_META_FILE}.tmp"));
    std::fs::write(&tmp, format!("{dumped}\n").as_bytes()).map_err(|e| PyOSError::new_err(e.to_string()))?;
    std::fs::rename(&tmp, dir_pb.join(PROFILE_META_FILE)).map_err(|e| PyOSError::new_err(e.to_string()))?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, origin, pins, ca_pem=None, *, runtime_dir=None, child_name="", session_id=None, on_update=None))]
pub fn ur_runner_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    origin: &str,
    pins: &Bound<'_, PyAny>,
    ca_pem: Option<&Bound<'_, PyAny>>,
    runtime_dir: Option<&Bound<'_, PyAny>>,
    child_name: &str,
    session_id: Option<i64>,
    on_update: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let ur_mod = py.import("agent.user_runner")?;
    let path_cls = ur_mod.getattr("Path")?;
    let threading = ur_mod
        .getattr("threading")
        .or_else(|_| py.import("threading").map(|m| m.into_any()))?;

    let clean_origin = origin.trim().trim_end_matches('/').to_string();
    let pins_list = PyList::empty(py);
    for p in pins.try_iter()? {
        let s: String = p?.extract()?;
        let t = s.trim();
        if !t.is_empty() {
            pins_list.append(t)?;
        }
    }
    let ca_str: Option<String> = match ca_pem {
        Some(c) if !c.is_none() && c.is_truthy()? => Some(c.str()?.extract()?),
        _ => None,
    };
    let rdir = match runtime_dir {
        Some(d) if !d.is_none() => path_cls.call1((d,))?,
        _ => ur_mod.getattr("DEFAULT_RUNTIME_DIR")?,
    };
    let kw_m = PyDict::new(py);
    kw_m.set_item("parents", true)?;
    kw_m.set_item("exist_ok", true)?;
    rdir.call_method("mkdir", (), Some(&kw_m))?;

    slf.setattr("origin", clean_origin)?;
    slf.setattr("pins", pins_list)?;
    slf.setattr("ca_pem", ca_str)?;
    slf.setattr("runtime_dir", &rdir)?;

    let (det_sess, det_sid) = ur_detect_windows_session_and_sid(py)?;
    slf.setattr("session_id", session_id.unwrap_or(det_sess))?;
    slf.setattr("_user_sid", det_sid)?;
    let activity = ur_build_activity_adapter(py)?;
    slf.setattr("_activity", &activity)?;
    slf.setattr("on_update", on_update.map_or_else(|| py.None(), |u| u.clone().unbind()))?;

    let saved_meta = ur_read_runner_profile(py, &rdir)?;
    let cname = if !child_name.trim().is_empty() {
        child_name.trim().to_string()
    } else {
        saved_meta.bind(py).call_method1("get", ("child_name", ""))?.extract()?
    };
    slf.setattr("child_name", cname)?;
    let protector = ur_build_user_protector(py, &rdir)?;
    let store = ur_mod.getattr("Store")?.call1((&rdir, &protector))?;
    let transport = ur_mod.getattr("Transport")?.call1((
        slf.getattr("origin")?,
        slf.getattr("pins")?,
        slf.getattr("ca_pem")?,
    ))?;
    let bridge = ur_mod.getattr("TrayBridge")?.call0()?;
    let stop_event = threading.getattr("Event")?.call0()?;
    let akw = PyDict::new(py);
    akw.set_item("activity", activity)?;
    akw.set_item("sid", slf.getattr("_user_sid")?)?;
    akw.set_item("windows_lock_available", false)?;
    let agent = ur_mod
        .getattr("Agent")?
        .call((&store, &transport, &bridge, &stop_event), Some(&akw))?;

    slf.setattr("protector", protector)?;
    slf.setattr("store", store)?;
    slf.setattr("transport", transport)?;
    slf.setattr("bridge", bridge)?;
    slf.setattr("stop_event", stop_event)?;
    slf.setattr("agent", &agent)?;
    slf.setattr("_lock", threading.getattr("Lock")?.call0()?)?;
    slf.setattr("_agent_thread", py.None())?;
    slf.setattr("_pulse_thread", py.None())?;
    slf.setattr("_running", false)?;
    slf.setattr("_last_action_id", py.None())?;
    slf.setattr("_dismissed_quota_sig", py.None())?;
    slf.setattr("_lock_reason", py.None())?;
    slf.setattr("_lock_quota_sig", py.None())?;
    slf.setattr("_simulated_locked", false)?;
    slf.setattr("_lock_notice", "")?;
    slf.setattr("_last_view", PyDict::new(py))?;
    slf.setattr("_last_results_seen", PyDict::new(py))?;
    slf.setattr("_last_job_feedback", "")?;
    let has_cred = agent.getattr("credentials")?.is_truthy()?;
    slf.setattr("_was_enrolled", has_cred)?;
    if has_cred {
        ur_runner_persist_profile(py, slf)?;
    }
    Ok(())
}

#[pyfunction]
pub fn ur_runner_persist_profile(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let creds = slf.getattr("agent")?.getattr("credentials")?;
    if creds.is_none() || !creds.is_truthy()? {
        return Ok(());
    }
    let payload = PyDict::new(py);
    payload.set_item("origin", slf.getattr("origin")?)?;
    payload.set_item("pins", slf.getattr("pins")?)?;
    payload.set_item("ca_pem", slf.getattr("ca_pem")?)?;
    payload.set_item("child_id", creds.call_method1("get", ("child_id", ""))?)?;
    payload.set_item("child_name", slf.getattr("child_name")?)?;
    payload.set_item("device_id", creds.call_method1("get", ("device_id", ""))?)?;
    ur_write_runner_profile(py, &slf.getattr("runtime_dir")?, payload.as_any())
}

#[pyfunction]
pub fn ur_runner_build_pulse(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let out = PyDict::new(py);
    out.set_item("op", "pulse")?;
    let act = slf.getattr("_activity")?;
    if !act.is_none() && act.is_truthy()? && !slf.getattr("_simulated_locked")?.is_truthy()? {
        let samp = act.call_method0("pulse_activity")?;
        if !samp.is_none() {
            out.set_item("activity", samp)?;
        }
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn ur_runner_quota_epoch_sig(py: Python<'_>, slf: &Bound<'_, PyAny>, reply: &Bound<'_, PyAny>) -> PyResult<Py<PyTuple>> {
    let tr = reply.call_method1("get", ("transparency",))?;
    let tr_b = if tr.is_none() { PyDict::new(py).into_any() } else { tr };
    let f1 = reply.call_method1("get", ("f1",))?;
    let f1_b = if f1.is_none() { PyDict::new(py).into_any() } else { f1 };
    Ok(PyTuple::new(
        py,
        [
            reply.call_method1("get", ("version", 0i64))?.unbind(),
            tr_b.call_method1("get", ("bonus_seconds_today", 0i64))?.unbind(),
            slf.getattr("agent")?.getattr("last_credit")?.unbind(),
            f1_b.call_method1("get", ("pause_until", 0i64))?.unbind(),
            reply.call_method1("get", ("override_until",))?.unbind(),
        ],
    )?
    .unbind())
}

#[pyfunction]
#[pyo3(signature = (slf, code, *, child_name=""))]
pub fn ur_runner_enroll(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    code: &str,
    child_name: &str,
) -> PyResult<String> {
    let cleaned = code.trim().to_ascii_uppercase();
    if !child_name.trim().is_empty() {
        slf.setattr("child_name", child_name.trim())?;
    }
    let agent = slf.getattr("agent")?;
    let msg: String = agent.call_method1("enroll", (cleaned,))?.extract()?;
    if agent.getattr("credentials")?.is_truthy()? {
        slf.setattr("_was_enrolled", true)?;
        ur_runner_persist_profile(py, slf)?;
    }
    ur_runner_emit_update(slf)?;
    Ok(msg)
}

#[pyfunction]
#[pyo3(signature = (slf, *, wait_sync_seconds=0.0))]
pub fn ur_runner_start(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    wait_sync_seconds: f64,
) -> PyResult<()> {
    let lock = slf.getattr("_lock")?;
    let started = with_lock(py, &lock, || {
        if slf.getattr("_running")?.is_truthy()? {
            return Ok(false);
        }
        slf.getattr("stop_event")?.call_method0("clear")?;
        let bridge = slf.getattr("bridge")?;
        let sess = slf.getattr("session_id")?;
        bridge.call_method1("attach", (&sess,))?;
        bridge.call_method1("receive", (&sess, ur_runner_build_pulse(py, slf)?))?;
        slf.setattr("_running", true)?;
        let thread_cls = py.import("threading")?.getattr("Thread")?;
        let pkw = PyDict::new(py);
        pkw.set_item("target", slf.getattr("_pulse_loop")?)?;
        pkw.set_item("name", "ogk-user-pulse")?;
        pkw.set_item("daemon", true)?;
        let pt = thread_cls.call((), Some(&pkw))?;
        let akw = PyDict::new(py);
        akw.set_item("target", slf.getattr("_run_agent")?)?;
        akw.set_item("name", "ogk-user-agent")?;
        akw.set_item("daemon", true)?;
        let at = thread_cls.call((), Some(&akw))?;
        slf.setattr("_pulse_thread", &pt)?;
        slf.setattr("_agent_thread", &at)?;
        pt.call_method0("start")?;
        at.call_method0("start")?;
        Ok(true)
    })?;
    if started && wait_sync_seconds > 0.0 && slf.getattr("agent")?.getattr("credentials")?.is_truthy()? {
        ur_runner_wait_until_synced(py, slf, wait_sync_seconds)?;
    }
    Ok(())
}

#[pyfunction]
pub fn ur_runner_run_agent(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let res = slf.getattr("agent")?.call_method0("run");
    let _ = with_lock(py, &slf.getattr("_lock")?, || slf.setattr("_running", false));
    let _ = ur_runner_emit_update(slf);
    res.map(|_| ())
}

#[pyfunction]
pub fn ur_runner_sync_child_name_from_view(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    view: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let tr_v = view.call_method1("get", ("transparency",))?;
    let tr = if !tr_v.is_none() && tr_v.is_truthy()? {
        tr_v
    } else {
        let sn = slf.getattr("agent")?.getattr("snapshot")?;
        if !sn.is_none() && sn.is_truthy()? {
            sn
        } else {
            PyDict::new(py).into_any()
        }
    };
    let rep_v = tr.call_method1("get", ("report",))?;
    let rep = if !rep_v.is_none() && rep_v.is_truthy()? {
        rep_v
    } else {
        PyDict::new(py).into_any()
    };
    let mut cand = String::new();
    for src in [&rep, &tr] {
        for key in ["nickname", "child_name"] {
            if let Ok(Some(s)) = src.call_method1("get", (key,))?.extract::<Option<String>>() {
                if !s.trim().is_empty() {
                    cand = s.trim().to_string();
                    break;
                }
            }
        }
        if !cand.is_empty() {
            break;
        }
    }
    let cur_name: String = slf.getattr("child_name")?.extract()?;
    if !cand.is_empty() && cand != cur_name {
        slf.setattr("child_name", cand)?;
        ur_runner_persist_profile(py, slf)?;
    }
    Ok(())
}

#[pyfunction]
pub fn ur_runner_pulse_loop(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let mut last_snapshot_sig: Option<Py<PyTuple>> = None;
    let stop_event = slf.getattr("stop_event")?;
    let agent = slf.getattr("agent")?;
    let bridge = slf.getattr("bridge")?;
    let sess = slf.getattr("session_id")?;
    let wall_fn = py.import("time")?.getattr("time")?;

    while !stop_event.call_method0("is_set")?.is_truthy()? {
        if slf.getattr("_was_enrolled")?.is_truthy()? && !agent.getattr("credentials")?.is_truthy()? {
            let dir_pb = PathBuf::from(slf.getattr("runtime_dir")?.str()?.extract::<String>()?);
            let _ = std::fs::remove_file(dir_pb.join(PROFILE_META_FILE));
            slf.setattr("_was_enrolled", false)?;
            slf.setattr("_simulated_locked", false)?;
            slf.setattr("_lock_reason", py.None())?;
            slf.setattr("_lock_quota_sig", py.None())?;
            slf.setattr("_lock_notice", "")?;
            ur_runner_emit_update(slf)?;
            break;
        }
        let reply = bridge.call_method1("receive", (&sess, ur_runner_build_pulse(py, slf)?))?;
        if reply.is_instance_of::<PyDict>() && !reply.contains("error")? {
            slf.setattr("_last_view", &reply)?;
            ur_runner_sync_child_name_from_view(py, slf, &reply)?;
            let seen_map = slf.getattr("_last_results_seen")?;
            for res_any in reply.call_method1("get", ("results", PyList::empty(py)))?.try_iter()? {
                let res = res_any?;
                let jid: String = res.call_method1("get", ("id", ""))?.extract()?;
                let msg: String = res.call_method1("get", ("message", ""))?.extract()?;
                if !jid.is_empty() && seen_map.call_method1("get", (&jid,))?.extract::<Option<String>>()?.as_deref() != Some(&msg) {
                    seen_map.set_item(&jid, &msg)?;
                    slf.setattr("_last_job_feedback", &msg)?;
                }
            }
            let action = reply.call_method1("get", ("action",))?;
            let quota_sig = ur_runner_quota_epoch_sig(py, slf, &reply)?;
            if !action.is_none()
                && action.is_truthy()?
                && action.call_method1("get", ("type",))?.extract::<Option<String>>()?.as_deref() == Some("lock")
            {
                let aid = action.call_method1("get", ("id",))?;
                if !aid.eq(&slf.getattr("_last_action_id")?)? && !quota_sig.bind(py).eq(&slf.getattr("_dismissed_quota_sig")?)? {
                    let ntxt: String = action
                        .call_method1("get", ("notice",))?
                        .extract::<Option<String>>()?
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| LOCK_NOTICE.to_string());
                    slf.setattr("_last_action_id", aid)?;
                    slf.setattr(
                        "_lock_reason",
                        if ntxt.to_lowercase().contains("khung giờ") { "schedule" } else { "quota" },
                    )?;
                    slf.setattr("_lock_quota_sig", &quota_sig)?;
                    slf.setattr("_simulated_locked", true)?;
                    slf.setattr("_lock_notice", ntxt)?;
                    ur_runner_emit_update(slf)?;
                }
            }
            if slf.getattr("_simulated_locked")?.is_truthy()? {
                let f1_v = reply.call_method1("get", ("f1",))?;
                let f1 = if f1_v.is_none() { PyDict::new(py).into_any() } else { f1_v };
                let l_reason: Option<String> = slf.getattr("_lock_reason")?.extract()?;
                let f1_reason: Option<String> = f1.call_method1("get", ("reason",))?.extract()?;
                let f1_rem: Option<f64> = f1.call_method1("get", ("remaining",))?.extract()?;
                let sched_reopen = l_reason.as_deref() == Some("schedule") && f1_reason.as_deref() != Some("schedule");
                let quota_restored = l_reason.as_deref() == Some("quota")
                    && f1_reason.is_none()
                    && !f1.call_method1("get", ("time_uncertain",))?.is_truthy()?
                    && f1_rem.is_none_or(|r| r > 0.0);
                let now_f: f64 = agent
                    .call_method0("now")?
                    .extract::<Option<f64>>()?
                    .unwrap_or(wall_fn.call0()?.extract::<f64>()?);
                let pause_u: f64 = f1.call_method1("get", ("pause_until", 0.0f64))?.extract()?;
                if sched_reopen
                    || quota_restored
                    || !quota_sig.bind(py).eq(&slf.getattr("_lock_quota_sig")?)?
                    || reply.call_method1("get", ("override_until",))?.is_truthy()?
                    || pause_u > now_f
                {
                    slf.setattr("_simulated_locked", false)?;
                    slf.setattr("_lock_reason", py.None())?;
                    slf.setattr("_lock_quota_sig", py.None())?;
                    slf.setattr("_lock_notice", "")?;
                    ur_runner_emit_update(slf)?;
                }
            }

            let remaining_sec = ur_runner_effective_remaining_sec(py, slf, Some(&reply))?;
            let used_sec = ur_runner_effective_used_sec(py, slf, Some(&reply), remaining_sec)?;
            let f1_v = reply.call_method1("get", ("f1",))?;
            let f1 = if f1_v.is_none() { PyDict::new(py).into_any() } else { f1_v };
            let tr_v = reply.call_method1("get", ("transparency",))?;
            let tr = if tr_v.is_none() { PyDict::new(py).into_any() } else { tr_v };
            let rep_v = tr.call_method1("get", ("report",))?;
            let rep = if rep_v.is_none() { PyDict::new(py).into_any() } else { rep_v };
            let tod_v = rep.call_method1("get", ("today",))?;
            let today_rep = if tod_v.is_none() { PyDict::new(py).into_any() } else { tod_v };
            let now_ts: i64 = agent
                .call_method0("now")?
                .extract::<Option<i64>>()?
                .unwrap_or(wall_fn.call0()?.extract::<f64>()? as i64);
            let today_day: String = today_rep.call_method1("get", ("day", ""))?.extract::<Option<String>>()?.unwrap_or_default();
            let lc1 = f1.call_method1("get", ("local_consumed",))?;
            let local_map = if !lc1.is_none() && lc1.is_truthy()? {
                lc1
            } else {
                let lc2 = agent.getattr("counter")?.getattr("data")?.call_method1("get", ("daily_consumed",))?;
                if !lc2.is_none() && lc2.is_truthy()? { lc2 } else { PyDict::new(py).into_any() }
            };
            let local_today: i64 = if !today_day.is_empty() {
                py_dict_get_i64(&local_map, &today_day, 0)?
            } else {
                let mut sum = 0i64;
                for v in local_map.call_method0("values")?.try_iter()? {
                    sum += v?.extract::<Option<i64>>()?.unwrap_or(0);
                }
                sum
            };
            let pause_u = py_dict_get_i64(&f1, "pause_until", 0)?;
            let ov_u = py_dict_get_i64(&reply, "override_until", 0)?;
            let hist_tup = {
                let h_raw = reply.call_method1("get", ("history",))?;
                let mut items = Vec::new();
                if !h_raw.is_none() && h_raw.is_truthy()? {
                    for h_any in h_raw.try_iter()? {
                        let h = h_any?;
                        items.push(PyTuple::new(
                            py,
                            [
                                h.call_method1("get", ("id",))?.unbind(),
                                h.call_method1("get", ("status",))?.unbind(),
                                h.call_method1("get", ("feedback",))?.unbind(),
                            ],
                        )?);
                    }
                }
                PyTuple::new(py, &items)?
            };
            let task_tup = {
                let t_raw = reply.call_method1("get", ("tasks",))?;
                let mut items = Vec::new();
                if !t_raw.is_none() && t_raw.is_truthy()? {
                    for t_any in t_raw.try_iter()? {
                        let t = t_any?;
                        items.push(PyTuple::new(
                            py,
                            [
                                t.call_method1("get", ("id",))?.unbind(),
                                t.call_method1("get", ("state",))?.unbind(),
                                t.call_method1("get", ("title",))?.unbind(),
                                t.call_method1("get", ("reward_sec",))?.unbind(),
                            ],
                        )?);
                    }
                }
                PyTuple::new(py, &items)?
            };
            let sig = PyTuple::new(
                py,
                [
                    agent.getattr("credentials")?.is_truthy()?.into_pyobject(py)?.to_owned().into_any().unbind(),
                    (!agent.getattr("anchor")?.is_none()).into_pyobject(py)?.to_owned().into_any().unbind(),
                    reply.call_method1("get", ("transparency",))?.is_truthy()?.into_pyobject(py)?.to_owned().into_any().unbind(),
                    reply.call_method1("get", ("enrolled",))?.unbind(),
                    reply.call_method1("get", ("state",))?.unbind(),
                    reply.call_method1("get", ("version",))?.unbind(),
                    reply.call_method1("get", ("notice",))?.unbind(),
                    reply.call_method1("get", ("server_offline",))?.unbind(),
                    slf.getattr("_simulated_locked")?.unbind(),
                    remaining_sec.into_pyobject(py)?.into_any().unbind(),
                    used_sec.into_pyobject(py)?.into_any().unbind(),
                    local_today.into_pyobject(py)?.into_any().unbind(),
                    today_rep.call_method1("get", ("quota_sec",))?.unbind(),
                    today_rep.call_method1("get", ("reward_sec",))?.unbind(),
                    today_rep.call_method1("get", ("remaining_sec",))?.unbind(),
                    today_rep.call_method1("get", ("study_used_sec",))?.unbind(),
                    tr.call_method1("get", ("bonus_seconds_today",))?.unbind(),
                    pause_u.into_pyobject(py)?.into_any().unbind(),
                    (pause_u > now_ts).into_pyobject(py)?.to_owned().into_any().unbind(),
                    ov_u.into_pyobject(py)?.into_any().unbind(),
                    (ov_u > now_ts).into_pyobject(py)?.to_owned().into_any().unbind(),
                    f1.call_method1("get", ("reason", ""))?.extract::<Option<String>>()?.unwrap_or_default().into_pyobject(py)?.into_any().unbind(),
                    hist_tup.into_any().unbind(),
                    task_tup.into_any().unbind(),
                    agent.getattr("last_credit")?.unbind(),
                    slf.getattr("child_name")?.unbind(),
                    slf.getattr("_last_job_feedback")?.unbind(),
                    agent.getattr("ws_ready")?.call_method0("is_set")?.unbind(),
                ],
            )?;
            let changed = match &last_snapshot_sig {
                None => true,
                Some(prev) => !sig.eq(prev.bind(py))?,
            };
            if changed {
                last_snapshot_sig = Some(sig.unbind());
                ur_runner_emit_update(slf)?;
            }
        }
        stop_event.call_method1("wait", (0.1f64,))?;
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, view=None))]
pub fn ur_runner_effective_remaining_sec(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    view: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<i64>> {
    let src = match view {
        Some(v) if !v.is_none() => v.clone(),
        _ => {
            let lv = slf.getattr("_last_view")?;
            if !lv.is_none() && lv.is_truthy()? { lv } else { PyDict::new(py).into_any() }
        }
    };
    let agent = slf.getattr("agent")?;
    let pol = agent.getattr("policy")?;
    let stamp_opt: Option<i64> = agent.call_method0("now")?.extract()?;
    if !pol.is_none() && pol.is_truthy()? {
        if let Some(st) = stamp_opt {
            let tz: String = pol.get_item("timezone")?.extract()?;
            let (_, _, _, _, _, _, wd) = local_parts_for_ts(py, st, &tz)?;
            let qk = if wd >= 5 { "weekend_sec" } else { "weekday_sec" };
            if pol.get_item("quota")?.get_item(qk)?.is_none() {
                return Ok(None);
            }
        }
    }
    let f1_v = src.call_method1("get", ("f1",))?;
    let f1 = if !f1_v.is_none() && f1_v.is_truthy()? {
        f1_v
    } else {
        let qv = agent.getattr("quota_view")?;
        if !qv.is_none() && qv.is_truthy()? { qv } else { PyDict::new(py).into_any() }
    };
    let state_val: String = src
        .call_method1("get", ("state",))?
        .extract::<Option<String>>()?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| if pol.is_truthy().unwrap_or(false) { "active".into() } else { String::new() });
    let live: Option<f64> = if (state_val == "active" || state_val == "locked")
        && !f1.call_method1("get", ("time_uncertain",))?.is_truthy()?
    {
        f1.call_method1("get", ("remaining",))?.extract()?
    } else {
        None
    };
    if let Some(val) = live {
        return Ok(Some(((val - 1e-7).ceil() as i64).max(0)));
    }
    let sn_v = src.call_method1("get", ("transparency",))?;
    let snapshot = if !sn_v.is_none() && sn_v.is_truthy()? {
        sn_v
    } else {
        let asn = agent.getattr("snapshot")?;
        if !asn.is_none() && asn.is_truthy()? { asn } else { PyDict::new(py).into_any() }
    };
    let rep_v = snapshot.call_method1("get", ("report",))?;
    let rep = if !rep_v.is_none() && rep_v.is_truthy()? { rep_v } else { PyDict::new(py).into_any() };
    let tod_v = rep.call_method1("get", ("today",))?;
    let today = if !tod_v.is_none() && tod_v.is_truthy()? { tod_v } else { PyDict::new(py).into_any() };
    today.call_method1("get", ("remaining_sec",))?.extract()
}

#[pyfunction]
#[pyo3(signature = (slf, view=None, remaining_sec=None))]
pub fn ur_runner_effective_used_sec(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    view: Option<&Bound<'_, PyAny>>,
    remaining_sec: Option<i64>,
) -> PyResult<i64> {
    let src = match view {
        Some(v) if !v.is_none() => v.clone(),
        _ => {
            let lv = slf.getattr("_last_view")?;
            if !lv.is_none() && lv.is_truthy()? { lv } else { PyDict::new(py).into_any() }
        }
    };
    let agent = slf.getattr("agent")?;
    let f1_v = src.call_method1("get", ("f1",))?;
    let f1 = if !f1_v.is_none() && f1_v.is_truthy()? {
        f1_v
    } else {
        let qv = agent.getattr("quota_view")?;
        if !qv.is_none() && qv.is_truthy()? { qv } else { PyDict::new(py).into_any() }
    };
    let sn_v = src.call_method1("get", ("transparency",))?;
    let snapshot = if !sn_v.is_none() && sn_v.is_truthy()? {
        sn_v
    } else {
        let asn = agent.getattr("snapshot")?;
        if !asn.is_none() && asn.is_truthy()? { asn } else { PyDict::new(py).into_any() }
    };
    let rep_v = snapshot.call_method1("get", ("report",))?;
    let report = if !rep_v.is_none() && rep_v.is_truthy()? { rep_v } else { PyDict::new(py).into_any() };
    let tod_v = report.call_method1("get", ("today",))?;
    let today = if !tod_v.is_none() && tod_v.is_truthy()? { tod_v } else { PyDict::new(py).into_any() };
    let today_day: Option<String> = today.call_method1("get", ("day",))?.extract()?;
    let quota_sec: Option<i64> = today.call_method1("get", ("quota_sec",))?.extract()?;
    let reward_sec = py_dict_get_i64(&today, "reward_sec", 0)?;
    let study_used_sec = py_dict_get_i64(&today, "study_used_sec", 0)?;
    let mut used_sec = py_dict_get_i64(&today, "used_sec", 0)?;

    let counter = agent.getattr("counter")?;
    let lc_v = f1.call_method1("get", ("local_consumed",))?;
    let local_map = if !lc_v.is_none() && lc_v.is_truthy()? {
        lc_v
    } else {
        let dc = counter.getattr("data")?.call_method1("get", ("daily_consumed",))?;
        if !dc.is_none() && dc.is_truthy()? { dc } else { PyDict::new(py).into_any() }
    };
    let slc = agent.getattr("snapshot_local_consumed")?;
    let snap_local_map = if !slc.is_none() && slc.is_truthy()? { slc } else { PyDict::new(py).into_any() };
    let (counter_day, counter_credit): (Option<String>, f64) = with_lock(py, &counter.getattr("guard")?, || {
        let ctx = counter.getattr("context")?;
        let cd = if ctx.is_none() { None } else { ctx.get_item(0)?.extract()? };
        let cc = counter
            .getattr("credit")?
            .extract::<Option<f64>>()?
            .unwrap_or(0.0);
        Ok((cd, cc))
    })?;
    if let (Some(cd), Some(td)) = (&counter_day, &today_day) {
        if td != cd {
            let local_cur = py_dict_get_i64(&local_map, cd, 0)? as f64;
            return Ok(((local_cur - counter_credit + 1e-7).floor() as i64).max(0));
        }
    }
    if let Some(ref td) = today_day {
        let credit = if counter_day.as_deref().is_none_or(|cd| cd == td.as_str()) {
            counter_credit
        } else {
            0.0
        };
        let local_today = py_dict_get_i64(&local_map, td, 0)?;
        let local_elapsed = (((local_today as f64) - credit + 1e-7).floor() as i64).max(0);
        let snap_local_today = py_dict_get_i64(&snap_local_map, td, 0)?;
        let unreported_local = (local_elapsed - snap_local_today).max(0);
        used_sec = (used_sec + unreported_local).max(local_elapsed + study_used_sec);
    }
    let pol = agent.getattr("policy")?;
    let cur_ver: Option<i64> = if !pol.is_none() && pol.is_truthy()? {
        pol.call_method1("get", ("version",))?.extract()?
    } else {
        None
    };
    let snap_ver: Option<i64> = report.call_method1("get", ("policy_version",))?.extract()?;
    let snap_bonus = snapshot.call_method1("get", ("bonus_seconds_today",))?;
    let cur_bonus = agent.getattr("last_credit")?;
    let bonus_match = cur_bonus.is_none() || cur_bonus.eq(&snap_bonus)?;
    let day_match = counter_day.is_none() || today_day.is_none() || today_day == counter_day;
    let snapshot_matches_live = cur_ver.is_some() && snap_ver == cur_ver && bonus_match && day_match;
    if snapshot_matches_live {
        if let (Some(qs), Some(rs)) = (quota_sec, remaining_sec) {
            let live_cap = (qs + reward_sec - rs).max(0) + study_used_sec;
            let raw_used = py_dict_get_i64(&today, "used_sec", 0)?;
            if !f1.call_method1("get", ("time_uncertain",))?.is_truthy()?
                && !f1.call_method1("get", ("remaining",))?.is_none()
                && raw_used <= qs + reward_sec + study_used_sec
            {
                used_sec = live_cap;
            } else {
                used_sec = used_sec.max(live_cap);
            }
        }
    }
    Ok(used_sec)
}

#[pyfunction]
#[pyo3(signature = (slf, timeout=8.0))]
pub fn ur_runner_wait_until_synced(py: Python<'_>, slf: &Bound<'_, PyAny>, timeout: f64) -> PyResult<bool> {
    let mono_fn = py.import("time")?.getattr("monotonic")?;
    let deadline = mono_fn.call0()?.extract::<f64>()? + timeout;
    let stop = slf.getattr("stop_event")?;
    let agent = slf.getattr("agent")?;
    while mono_fn.call0()?.extract::<f64>()? < deadline && !stop.call_method0("is_set")?.is_truthy()? {
        let hb: Option<String> = agent.getattr("last_heartbeat_state")?.extract()?;
        if !agent.getattr("policy")?.is_none()
            && !agent.getattr("snapshot")?.is_none()
            && !agent.getattr("anchor")?.is_none()
            && matches!(hb.as_deref(), Some("active" | "locked"))
        {
            return Ok(true);
        }
        stop.call_method1("wait", (0.05f64,))?;
    }
    let hb: Option<String> = agent.getattr("last_heartbeat_state")?.extract()?;
    Ok(!agent.getattr("policy")?.is_none()
        && !agent.getattr("anchor")?.is_none()
        && matches!(hb.as_deref(), Some("active" | "locked")))
}

#[pyfunction]
pub fn ur_runner_dismiss_simulated_lock(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    if slf.getattr("_simulated_locked")?.is_truthy()? {
        let lv = slf.getattr("_last_view")?;
        let src = if !lv.is_none() && lv.is_truthy()? { lv } else { PyDict::new(py).into_any() };
        slf.setattr("_dismissed_quota_sig", ur_runner_quota_epoch_sig(py, slf, &src)?)?;
    }
    slf.setattr("_simulated_locked", false)?;
    slf.setattr("_lock_reason", py.None())?;
    slf.setattr("_lock_quota_sig", py.None())?;
    slf.setattr("_lock_notice", "")?;
    ur_runner_emit_update(slf)
}

#[pyfunction]
pub fn ur_runner_request_more_time(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("id", new_uuid_v4()?)?;
    d.set_item("op", "submit")?;
    d.set_item("kind", "more_time")?;
    d.set_item("domain", py.None())?;
    let res = slf.getattr("bridge")?.call_method1("receive", (slf.getattr("session_id")?, d))?;
    slf.getattr("agent")?.getattr("changed")?.call_method0("set")?;
    Ok(res.unbind())
}

#[pyfunction]
pub fn ur_runner_report_blocked_domain(py: Python<'_>, slf: &Bound<'_, PyAny>, domain: &str) -> PyResult<Py<PyAny>> {
    let clean = normalize_domain_uts46(py, domain.trim())
        .map_err(|_| PyValueError::new_err("Tên miền không hợp lệ. Ví dụ: school.example"))?;
    let d = PyDict::new(py);
    d.set_item("id", new_uuid_v4()?)?;
    d.set_item("op", "submit")?;
    d.set_item("kind", "blocked_by_mistake")?;
    d.set_item("domain", clean)?;
    let res = slf.getattr("bridge")?.call_method1("receive", (slf.getattr("session_id")?, d))?;
    slf.getattr("agent")?.getattr("changed")?.call_method0("set")?;
    Ok(res.unbind())
}

#[pyfunction]
pub fn ur_runner_submit_task(py: Python<'_>, slf: &Bound<'_, PyAny>, task_id: &str) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("id", new_uuid_v4()?)?;
    d.set_item("op", "task_submit")?;
    d.set_item("task_id", task_id)?;
    let res = slf.getattr("bridge")?.call_method1("receive", (slf.getattr("session_id")?, d))?;
    slf.getattr("agent")?.getattr("changed")?.call_method0("set")?;
    Ok(res.unbind())
}

#[pyfunction]
pub fn ur_runner_refresh_view(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("id", new_uuid_v4()?)?;
    d.set_item("op", "refresh_view")?;
    let res = slf.getattr("bridge")?.call_method1("receive", (slf.getattr("session_id")?, d))?;
    slf.getattr("agent")?.getattr("changed")?.call_method0("set")?;
    Ok(res.unbind())
}

#[pyfunction]
pub fn ur_runner_stop(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let agent = slf.getattr("agent")?;
    let should_flush = agent.getattr("offline_since")?.is_none()
        && agent.getattr("credentials")?.is_truthy()?
        && !agent.call_method0("now")?.is_none()
        && !agent.getattr("policy")?.is_none();
    slf.getattr("stop_event")?.call_method0("set")?;
    let (agent_t, pulse_t) = with_lock(py, &slf.getattr("_lock")?, || {
        slf.setattr("_running", false)?;
        Ok((slf.getattr("_agent_thread")?.unbind(), slf.getattr("_pulse_thread")?.unbind()))
    })?;
    let at_b = agent_t.bind(py);
    if !at_b.is_none() && at_b.call_method0("is_alive")?.is_truthy()? {
        at_b.call_method1("join", (5i64,))?;
    }
    let pt_b = pulse_t.bind(py);
    if !pt_b.is_none() && pt_b.call_method0("is_alive")?.is_truthy()? {
        pt_b.call_method1("join", (2i64,))?;
    }
    let counter = agent.getattr("counter")?;
    counter.call_method0("seal_active_online")?;
    if should_flush
        && agent.getattr("credentials")?.is_truthy()?
        && !agent.call_method0("now")?.is_none()
        && !agent.getattr("policy")?.is_none()
    {
        let transport = slf.getattr("transport")?;
        let has_to = transport.hasattr("timeout")?;
        let old_to = if has_to { Some(transport.getattr("timeout")?.unbind()) } else { None };
        let flush_res = (|| -> PyResult<()> {
            if has_to {
                transport.setattr("timeout", 1.5f64)?;
            }
            ag_send_pending(py, &agent)?;
            counter.call_method1(
                "reconcile",
                (
                    agent.getattr("_api")?,
                    agent.getattr("credentials")?,
                    agent.getattr("state")?.get_item("keys")?,
                    agent.call_method0("now")?,
                    agent.getattr("policy")?,
                ),
            )?;
            Ok(())
        })();
        if let Some(ot) = old_to {
            let _ = transport.setattr("timeout", ot);
        }
        if let Err(err) = flush_res {
            let ws_exc = py.import("websockets.exceptions")?.getattr("WebSocketException")?;
            if !err.is_instance_of::<PyOSError>(py)
                && !err.is_instance_of::<PyValueError>(py)
                && !err.is_instance_of::<PyKeyError>(py)
                && !err.is_instance_of::<PyTypeError>(py)
                && !err.is_instance(py, &ws_exc)
            {
                return Err(err);
            }
        }
    }
    let act = slf.getattr("_activity")?;
    if !act.is_none() {
        let _ = act.call_method0("close");
    }
    let _ = slf.getattr("transport")?.call_method0("close");
    ur_runner_emit_update(slf)
}

#[pyfunction]
pub fn ur_runner_disconnect(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    ur_runner_stop(py, slf)?;
    ag_revoke_local(py, &slf.getattr("agent")?, None)?;
    let dir_pb = PathBuf::from(slf.getattr("runtime_dir")?.str()?.extract::<String>()?);
    let _ = std::fs::remove_file(dir_pb.join(PROFILE_META_FILE));
    slf.setattr("child_name", "")?;
    slf.setattr("_simulated_locked", false)?;
    slf.setattr("_lock_reason", py.None())?;
    slf.setattr("_lock_quota_sig", py.None())?;
    slf.setattr("_dismissed_quota_sig", py.None())?;
    slf.setattr("_lock_notice", "")?;
    slf.setattr("_last_view", PyDict::new(py))?;
    slf.setattr("_last_job_feedback", "")?;
    ur_runner_emit_update(slf)
}

#[pyfunction]
pub fn ur_runner_status_snapshot(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
    let agent = slf.getattr("agent")?;
    let creds_v = agent.getattr("credentials")?;
    let creds = if !creds_v.is_none() && creds_v.is_truthy()? { creds_v } else { PyDict::new(py).into_any() };
    let pol_v = agent.getattr("policy")?;
    let pol = if !pol_v.is_none() && pol_v.is_truthy()? { pol_v } else { PyDict::new(py).into_any() };
    let view_v = slf.getattr("_last_view")?;
    let view = if !view_v.is_none() && view_v.is_truthy()? { view_v } else { PyDict::new(py).into_any() };
    ur_runner_sync_child_name_from_view(py, slf, &view)?;
    let sn_v = view.call_method1("get", ("transparency",))?;
    let snapshot = if !sn_v.is_none() && sn_v.is_truthy()? {
        sn_v
    } else {
        let asn = agent.getattr("snapshot")?;
        if !asn.is_none() && asn.is_truthy()? { asn } else { PyDict::new(py).into_any() }
    };
    let rep_v = snapshot.call_method1("get", ("report",))?;
    let report = if !rep_v.is_none() && rep_v.is_truthy()? { rep_v } else { PyDict::new(py).into_any() };
    let tod_v = report.call_method1("get", ("today",))?;
    let today = if !tod_v.is_none() && tod_v.is_truthy()? { tod_v } else { PyDict::new(py).into_any() };
    let f1_v = view.call_method1("get", ("f1",))?;
    let f1 = if !f1_v.is_none() && f1_v.is_truthy()? {
        f1_v
    } else {
        let qv = agent.getattr("quota_view")?;
        if !qv.is_none() && qv.is_truthy()? { qv } else { PyDict::new(py).into_any() }
    };
    let st_v = agent.getattr("state")?;
    let state = if !st_v.is_none() && st_v.is_truthy()? { st_v } else { PyDict::new(py).into_any() };
    let raw_notice: String = view
        .call_method1("get", ("notice",))?
        .extract::<Option<String>>()?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| agent.getattr("notice").and_then(|v| v.extract::<String>()).unwrap_or_default());

    let running = slf.getattr("_running")?.is_truthy()?;
    let sim_locked = slf.getattr("_simulated_locked")?.is_truthy()?;
    let enrolled = creds.is_truthy()?;
    let state_label = if !enrolled {
        "unpaired".to_string()
    } else if sim_locked {
        "simulated_lock".to_string()
    } else if running {
        view.call_method1("get", ("state",))?
            .extract::<Option<String>>()?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| if pol.is_truthy().unwrap_or(false) { "active".into() } else { "waiting_policy".into() })
    } else {
        "stopped".to_string()
    };

    let remaining_sec = ur_runner_effective_remaining_sec(py, slf, Some(&view))?;
    let quota_sec = today.call_method1("get", ("quota_sec",))?;
    let reward_sec = py_dict_get_i64(&today, "reward_sec", 0)?;
    let used_sec = ur_runner_effective_used_sec(py, slf, Some(&view), remaining_sec)?;
    let wall_now: f64 = py.import("time")?.getattr("time")?.call0()?.extract()?;
    let srv_now: i64 = agent
        .call_method0("now")?
        .extract::<Option<i64>>()?
        .unwrap_or(wall_now as i64);

    let pause_u = f1
        .call_method1("get", ("pause_until",))?
        .extract::<Option<i64>>()?
        .filter(|&v| v != 0)
        .unwrap_or(py_dict_get_i64(&state, "pause_until", 0)?);
    let ov_u = view
        .call_method1("get", ("override_until",))?
        .extract::<Option<i64>>()?
        .filter(|&v| v != 0)
        .unwrap_or(py_dict_get_i64(&state, "override_until", 0)?);

    let out = PyDict::new(py);
    out.set_item("running", running)?;
    out.set_item("enrolled", enrolled)?;
    out.set_item("origin", slf.getattr("origin")?)?;
    out.set_item("child_id", creds.call_method1("get", ("child_id", ""))?)?;
    out.set_item("child_name", slf.getattr("child_name")?)?;
    out.set_item("device_id", creds.call_method1("get", ("device_id", ""))?)?;
    let pver = pol
        .call_method1("get", ("version",))?
        .extract::<Option<i64>>()?
        .filter(|&v| v != 0)
        .unwrap_or(py_dict_get_i64(&view, "version", 0)?);
    out.set_item("policy_version", pver)?;
    out.set_item("agent_state", state_label)?;
    out.set_item(
        "online",
        running && agent.getattr("offline_since")?.is_none() && !agent.getattr("anchor")?.is_none(),
    )?;
    out.set_item("ws_connected", agent.getattr("ws_ready")?.call_method0("is_set")?.is_truthy()?)?;
    out.set_item("remaining_sec", remaining_sec)?;
    out.set_item("quota_sec", quota_sec)?;
    out.set_item("used_sec", used_sec)?;
    out.set_item("reward_sec", reward_sec)?;
    out.set_item("bonus_seconds_today", snapshot.call_method1("get", ("bonus_seconds_today", 0i64))?)?;
    out.set_item("pause_until", pause_u)?;
    out.set_item("override_until", ov_u)?;
    out.set_item("f1_reason", f1.call_method1("get", ("reason", ""))?.extract::<Option<String>>()?.unwrap_or_default())?;
    out.set_item("server_now", srv_now)?;
    out.set_item(
        "notice",
        if !raw_notice.is_empty() { notices_friendly_notice(&raw_notice) } else { String::new() },
    )?;
    out.set_item("job_feedback", slf.getattr("_last_job_feedback")?)?;
    out.set_item("simulated_locked", sim_locked && enrolled)?;
    out.set_item("lock_notice", if enrolled { slf.getattr("_lock_notice")?.extract::<String>()? } else { String::new() })?;
    out.set_item("transparency", &snapshot)?;

    let v_hist = view.call_method1("get", ("history",))?;
    let eff_hist = if !v_hist.is_none() && v_hist.is_truthy()? {
        v_hist
    } else {
        let ah = agent.getattr("history")?;
        if !ah.is_none() && ah.is_truthy()? { ah } else { PyList::empty(py).into_any() }
    };
    out.set_item("history", eff_hist)?;

    let v_tasks = view.call_method1("get", ("tasks",))?;
    let eff_tasks = if !v_tasks.is_none() && v_tasks.is_truthy()? {
        v_tasks
    } else {
        let at = agent.getattr("tasks")?;
        if !at.is_none() && at.is_truthy()? { at } else { PyList::empty(py).into_any() }
    };
    out.set_item("tasks", eff_tasks)?;

    let v_exc = view.call_method1("get", ("exceptions",))?;
    let eff_exc = if !v_exc.is_none() && v_exc.is_truthy()? {
        v_exc
    } else {
        let pe = pol.call_method1("get", ("permanent_exceptions",))?;
        if !pe.is_none() && pe.is_truthy()? { pe } else { PyList::empty(py).into_any() }
    };
    out.set_item("exceptions", eff_exc)?;

    let revs = snapshot.call_method1("get", ("revisions",))?;
    out.set_item("revisions", if !revs.is_none() && revs.is_truthy()? { revs } else { PyList::empty(py).into_any() })?;
    out.set_item("unlock_notice", raw_notice == UNLOCK_NOTICE)?;
    Ok(out.unbind())
}

#[pyfunction]
pub fn ur_runner_emit_update(slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let cb = slf.getattr("on_update")?;
    if !cb.is_none() {
        let py = slf.py();
        if let Ok(snap) = ur_runner_status_snapshot(py, slf) {
            let _ = cb.call1((snap,));
        }
    }
    Ok(())
}

#[pyclass]
struct StdioOnStatusCb {
    emit_lock: Py<PyAny>,
    json_mod: Py<PyAny>,
}

#[pymethods]
impl StdioOnStatusCb {
    fn __call__(&self, py: Python<'_>, snap: &Bound<'_, PyAny>) -> PyResult<()> {
        stdio_emit(py, self.emit_lock.bind(py), self.json_mod.bind(py), "status", snap)
    }
}

fn stdio_emit(
    py: Python<'_>,
    emit_lock: &Bound<'_, PyAny>,
    json_mod: &Bound<'_, PyAny>,
    event_name: &str,
    payload: &Bound<'_, PyAny>,
) -> PyResult<()> {
    with_lock(py, emit_lock, || {
        let obj = PyDict::new(py);
        obj.set_item("event", event_name)?;
        obj.set_item("data", payload)?;
        let jkw = PyDict::new(py);
        jkw.set_item("ensure_ascii", false)?;
        let line: String = json_mod.getattr("dumps")?.call((obj,), Some(&jkw))?.extract()?;
        let pkw = PyDict::new(py);
        pkw.set_item("flush", true)?;
        py.import("builtins")?.getattr("print")?.call((line,), Some(&pkw))?;
        Ok(())
    })
}

#[pyfunction]
pub fn ur_stdio_loop(py: Python<'_>, runtime_dir: &Bound<'_, PyAny>) -> PyResult<i64> {
    let ur_mod = py.import("agent.user_runner")?;
    let json_mod = py.import("json")?;
    let emit_lock = py.import("threading")?.getattr("Lock")?.call0()?;
    let mut runner: Option<Py<PyAny>> = None;

    let on_status_cb = Py::new(
        py,
        StdioOnStatusCb {
            emit_lock: emit_lock.clone().unbind(),
            json_mod: json_mod.clone().unbind().into(),
        },
    )?;

    let stdin = py.import("sys")?.getattr("stdin")?;
    let res = (|| -> PyResult<i64> {
        for raw_any in stdin.try_iter()? {
            let raw: String = raw_any?.extract()?;
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let step: PyResult<Option<i64>> = (|| {
                let cmd = json_mod.call_method1("loads", (line,))?;
                let op: Option<String> = cmd.call_method1("get", ("cmd",))?.extract()?;
                match op.as_deref() {
                    Some("start") => {
                        if let Some(ref ex) = runner {
                            ex.bind(py).call_method0("stop")?;
                        }
                        let kw = PyDict::new(py);
                        kw.set_item("runtime_dir", runtime_dir)?;
                        let cname: String = cmd.call_method1("get", ("child_name", ""))?.extract::<Option<String>>()?.unwrap_or_default();
                        kw.set_item("child_name", &cname)?;
                        kw.set_item("on_update", &on_status_cb)?;
                        let ca_opt = cmd.call_method1("get", ("ca_pem",))?;
                        let ca_arg = if !ca_opt.is_none() && ca_opt.is_truthy()? { ca_opt.unbind() } else { py.None() };
                        let r = ur_mod.getattr("EmbeddedChildRunner")?.call(
                            (cmd.get_item("origin")?, cmd.get_item("pins")?, ca_arg),
                            Some(&kw),
                        )?;
                        let code: String = cmd
                            .call_method1("get", ("code", ""))?
                            .extract::<Option<String>>()?
                            .unwrap_or_default()
                            .trim()
                            .to_ascii_uppercase();
                        if !code.is_empty() {
                            let ekw = PyDict::new(py);
                            ekw.set_item("child_name", &cname)?;
                            r.call_method("enroll", (code,), Some(&ekw))?;
                        }
                        let wkw = PyDict::new(py);
                        wkw.set_item(
                            "wait_sync_seconds",
                            cmd.call_method1("get", ("wait_sync", 4.0f64))?.extract::<f64>()?,
                        )?;
                        r.call_method("start", (), Some(&wkw))?;
                        let snap = r.call_method0("status_snapshot")?;
                        runner = Some(r.unbind());
                        stdio_emit(py, &emit_lock, &json_mod, "started", &snap)?;
                    }
                    Some("more_time") => {
                        if let Some(ref r) = runner {
                            let ack = r.bind(py).call_method0("request_more_time")?;
                            stdio_emit(py, &emit_lock, &json_mod, "ack", &ack)?;
                        }
                    }
                    Some("report_domain") => {
                        if let Some(ref r) = runner {
                            let dom: String = cmd.call_method1("get", ("domain", ""))?.extract::<Option<String>>()?.unwrap_or_default();
                            let ack = r.bind(py).call_method1("report_blocked_domain", (dom,))?;
                            stdio_emit(py, &emit_lock, &json_mod, "ack", &ack)?;
                        }
                    }
                    Some("task_submit") => {
                        if let Some(ref r) = runner {
                            let tid: String = cmd.call_method1("get", ("task_id", ""))?.extract::<Option<String>>()?.unwrap_or_default();
                            let ack = r.bind(py).call_method1("submit_task", (tid,))?;
                            stdio_emit(py, &emit_lock, &json_mod, "ack", &ack)?;
                        }
                    }
                    Some("refresh_view") => {
                        if let Some(ref r) = runner {
                            let ack = r.bind(py).call_method0("refresh_view")?;
                            stdio_emit(py, &emit_lock, &json_mod, "ack", &ack)?;
                        }
                    }
                    Some("dismiss_lock") => {
                        if let Some(ref r) = runner {
                            r.bind(py).call_method0("dismiss_simulated_lock")?;
                        }
                    }
                    Some("status") => {
                        let snap = if let Some(ref r) = runner {
                            r.bind(py).call_method0("status_snapshot")?
                        } else {
                            let d = PyDict::new(py);
                            d.set_item("running", false)?;
                            d.set_item("enrolled", false)?;
                            d.into_any()
                        };
                        stdio_emit(py, &emit_lock, &json_mod, "status", &snap)?;
                    }
                    Some("disconnect") => {
                        if let Some(r) = runner.take() {
                            r.bind(py).call_method0("disconnect")?;
                        } else {
                            let dir_pb = PathBuf::from(runtime_dir.str()?.extract::<String>()?);
                            let _ = std::fs::remove_file(dir_pb.join(PROFILE_META_FILE));
                        }
                        stdio_emit(py, &emit_lock, &json_mod, "disconnected", PyDict::new(py).as_any())?;
                    }
                    Some("stop") => {
                        if let Some(r) = runner.take() {
                            r.bind(py).call_method0("stop")?;
                        }
                        stdio_emit(py, &emit_lock, &json_mod, "stopped", PyDict::new(py).as_any())?;
                        return Ok(Some(0));
                    }
                    _ => {}
                }
                Ok(None)
            })();
            match step {
                Ok(Some(code)) => return Ok(code),
                Ok(None) => {}
                Err(exc) => {
                    let ed = PyDict::new(py);
                    ed.set_item("type", exc.get_type(py).name()?)?;
                    ed.set_item("message", exc.value(py).str()?)?;
                    stdio_emit(py, &emit_lock, &json_mod, "error", ed.as_any())?;
                }
            }
        }
        Ok(0)
    })();
    if let Some(r) = runner {
        let _ = r.bind(py).call_method0("stop");
    }
    res
}

#[pyfunction]
#[pyo3(signature = (argv=None))]
pub fn ur_main(py: Python<'_>, argv: Option<&Bound<'_, PyAny>>) -> PyResult<i64> {
    let ur_mod = py.import("agent.user_runner")?;
    let argparse = py.import("argparse")?;
    let pkw = PyDict::new(py);
    pkw.set_item("description", ur_mod.getattr("__doc__")?)?;
    let parser = argparse.getattr("ArgumentParser")?.call((), Some(&pkw))?;
    let kw1 = PyDict::new(py);
    kw1.set_item("action", "store_true")?;
    kw1.set_item("help", "Run JSON-line control loop over stdin/stdout.")?;
    parser.call_method("add_argument", ("--stdio",), Some(&kw1))?;
    let kw2 = PyDict::new(py);
    kw2.set_item("default", ur_mod.getattr("DEFAULT_RUNTIME_DIR")?.str()?)?;
    kw2.set_item("help", "Directory for user-mode agent state.")?;
    parser.call_method("add_argument", ("--runtime-dir",), Some(&kw2))?;
    let args = match argv {
        Some(a) if !a.is_none() => parser.call_method1("parse_args", (a,))?,
        _ => parser.call_method0("parse_args")?,
    };
    if args.getattr("stdio")?.is_truthy()? {
        let path_obj = ur_mod.getattr("Path")?.call1((args.getattr("runtime_dir")?,))?;
        return ur_stdio_loop(py, &path_obj);
    }
    parser.call_method0("print_help")?;
    Ok(0)
}

#[pyfunction]
pub fn ur_adapter_block_group(
    _slf: &Bound<'_, PyAny>,
    _sample: &Bound<'_, PyAny>,
    _session: &Bound<'_, PyAny>,
) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_and_pairing_and_duration_helpers() {
        assert!(is_valid_sid("S-1-5-18"));
        assert!(is_valid_sid("S-1-5-21-100-200-300-1001"));
        assert!(!is_valid_sid("S-2-5-18"));
        assert!(is_valid_pairing_code("ABCD2345"));
        assert!(!is_valid_pairing_code("ABCD01IO"));
        assert_eq!(tray_duration(0), "0 phút");
        assert_eq!(tray_duration(3665), "1 giờ 1 phút 5 giây");
    }
}
