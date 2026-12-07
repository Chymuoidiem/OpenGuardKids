use hmac_sha256::Hash;
use pyo3::exceptions::{PyFileNotFoundError, PyOSError, PyPermissionError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict, PyList, PyTuple};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use crate::dns_wire::normalize_domain_fast_ascii;
use crate::domain::{normalize_domain, psl_privatesuffix};
use crate::json_jcs::{extract_bytes_like, parse_json_bytes, parse_json_val_relaxed, JsonVal};
use crate::security::{bytes_to_hex, new_uuid_v4};
use crate::server_core::{normalize_domain_uts46, study_setting};
use crate::sqlite_native::{ensure_sqlite_loaded, SqlConn, SqlErr, SqlParam};
use crate::time_tz::local_parts_for_ts;

static DECISION_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_EXEC_MOD: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_PATH_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_STORAGE_MOD: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_EVENT_CLS: OnceLock<Py<PyAny>> = OnceLock::new();

pub type FileId = (u64, u64, u64, i64);

struct FileHashCache {
    map: HashMap<(String, FileId), String>,
    order: VecDeque<(String, FileId)>,
}

impl FileHashCache {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(256),
            order: VecDeque::with_capacity(256),
        }
    }

    fn get(&self, key: &(String, FileId)) -> Option<String> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: (String, FileId), digest: String) {
        if !self.map.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.map.insert(key, digest);
        while self.map.len() > 512 {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
    }
}

static FILE_HASH_CACHE: OnceLock<Mutex<FileHashCache>> = OnceLock::new();

#[cfg(windows)]
pub fn file_identity_from_handle(handle: windows_sys::Win32::Foundation::HANDLE) -> Result<FileId, i32> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(unsafe { GetLastError() } as i32);
    }
    let mut id_info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let dev: u64 = if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            &mut id_info as *mut _ as *mut _,
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    } != 0
    {
        id_info.VolumeSerialNumber
    } else {
        info.dwVolumeSerialNumber as u64
    };
    let ino: u64 = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let size: u64 = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    let ft: u64 = ((info.ftLastWriteTime.dwHighDateTime as u64) << 32)
        | (info.ftLastWriteTime.dwLowDateTime as u64);
    let mtime_ns: i64 = ((ft as i128 - 116_444_736_000_000_000i128) * 100i128) as i64;
    Ok((dev, ino, size, mtime_ns))
}

#[cfg(windows)]
pub fn file_identity_from_path(path: &str) -> Result<FileId, std::io::Error> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
    }
    let res = file_identity_from_handle(h).map_err(std::io::Error::from_raw_os_error);
    unsafe {
        CloseHandle(h);
    }
    res
}

/// Pure-Rust GIL-free streaming SHA-256 with TOCTOU identity checks + verified LRU cache.
#[cfg(windows)]
pub fn hash_file_native(path: &str, expected: FileId) -> Result<Option<String>, std::io::Error> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    // Fast metadata-only check (FILE_READ_ATTRIBUTES) to serve verified cache hits
    // without triggering AV content scans via GENERIC_READ.
    let id0 = file_identity_from_path(path)?;
    if id0 != expected {
        return Ok(None);
    }
    let cache_key = (path.to_ascii_lowercase(), expected);
    let cache = FILE_HASH_CACHE.get_or_init(|| Mutex::new(FileHashCache::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(cached_hex) = guard.get(&cache_key) {
            return Ok(Some(cached_hex));
        }
    }

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)?;
    let raw_h = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let id1 = file_identity_from_handle(raw_h).map_err(std::io::Error::from_raw_os_error)?;
    if id1 != expected {
        return Ok(None);
    }

    let mut hasher = Hash::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = bytes_to_hex(&hasher.finalize());
    let id2 = file_identity_from_handle(raw_h).map_err(std::io::Error::from_raw_os_error)?;
    drop(file);
    if id2 != expected {
        return Ok(None);
    }
    let id3 = file_identity_from_path(path)?;
    if id3 != expected {
        return Ok(None);
    }
    if let Ok(mut guard) = cache.lock() {
        guard.insert(cache_key, digest.clone());
    }
    Ok(Some(digest))
}

#[pyclass(frozen)]
pub struct NativeDomainFilter {
    pub catalog: HashMap<String, String>,
    pub service_domain: Option<String>,
}

#[inline]
fn dict_get<'py>(obj: &Bound<'py, PyAny>, key: &str) -> PyResult<Option<Bound<'py, PyAny>>> {
    if let Ok(d) = obj.cast::<PyDict>() {
        d.get_item(key)
    } else {
        let v = obj.call_method1("get", (key,))?;
        if v.is_none() {
            Ok(None)
        } else {
            Ok(Some(v))
        }
    }
}

#[inline]
fn dict_get_bool(obj: &Bound<'_, PyAny>, key: &str, default: bool) -> PyResult<bool> {
    match dict_get(obj, key)? {
        Some(v) => v.is_truthy(),
        None => Ok(default),
    }
}

#[inline]
fn dict_get_opt_str(obj: &Bound<'_, PyAny>, key: &str) -> PyResult<Option<String>> {
    match dict_get(obj, key)? {
        Some(v) if !v.is_none() => Ok(Some(v.extract()?)),
        _ => Ok(None),
    }
}

#[inline]
fn suffix_slices(domain: &str) -> Vec<&str> {
    let mut out = Vec::with_capacity(6);
    if !domain.contains('.') {
        return out;
    }
    out.push(domain);
    let bytes = domain.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            let rest = &domain[i + 1..];
            if rest.contains('.') {
                out.push(rest);
            }
        }
    }
    out
}

const DEFAULT_CATALOG_CSV: &str = include_str!("../../agent/domain_catalog.csv");
const AGENT_APP_NAME: &str = "OpenGuard Kids";
const MAX_AGE: i64 = 90 * 86400;

// ---------------------------------------------------------------------------
// executable.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn exec_file_identity(py: Python<'_>, stat: &Bound<'_, PyAny>) -> PyResult<Py<PyTuple>> {
    let tuple = PyTuple::new(
        py,
        [
            stat.getattr("st_dev")?,
            stat.getattr("st_ino")?,
            stat.getattr("st_size")?,
            stat.getattr("st_mtime_ns")?,
        ],
    )?;
    Ok(tuple.unbind())
}

#[pyfunction]
pub fn exec_hash_file(
    py: Python<'_>,
    path: &Bound<'_, PyAny>,
    expected: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    #[cfg(windows)]
    {
        // Fast pure-Rust zero-GIL path unless `Path.open` was monkeypatched by a unit test
        let path_cls = match CACHED_PATH_CLS.get() {
            Some(c) => c.bind(py).clone(),
            None => {
                let c = py.import("pathlib")?.getattr("Path")?;
                let _ = CACHED_PATH_CLS.set(c.clone().unbind());
                c
            }
        };
        let exec_mod = match CACHED_EXEC_MOD.get() {
            Some(m) => m.bind(py).clone(),
            None => {
                let m = py.import("agent.executable")?.into_any();
                let _ = CACHED_EXEC_MOD.set(m.clone().unbind());
                m
            }
        };
        let unpatched = exec_mod
            .getattr("_ORIG_PATH_OPEN")
            .ok()
            .and_then(|orig| path_cls.getattr("open").ok().map(|cur| cur.is(&orig)))
            .unwrap_or(false);

        if unpatched {
            if let Ok(exp_id) = expected.extract::<FileId>() {
                let path_str: String = path.str()?.extract()?;
                let res = py.detach(|| hash_file_native(&path_str, exp_id));
                return match res {
                    Ok(Some(hex)) => Ok(hex.into_pyobject(py)?.into_any().unbind()),
                    Ok(None) => Ok(py.None()),
                    Err(e) => match e.kind() {
                        std::io::ErrorKind::NotFound => Err(PyFileNotFoundError::new_err(e.to_string())),
                        std::io::ErrorKind::PermissionDenied => {
                            Err(PyPermissionError::new_err(e.to_string()))
                        }
                        _ => Err(PyOSError::new_err(e.to_string())),
                    },
                };
            }
        }
    }

    let os_mod = py.import("os")?;
    let fstat_fn = os_mod.getattr("fstat")?;
    let stream_ctx = path.call_method1("open", ("rb",))?;
    let stream = stream_ctx.call_method0("__enter__")?;
    let run = (|| -> PyResult<Option<String>> {
        let fileno = stream.call_method0("fileno")?;
        let st1 = fstat_fn.call1((&fileno,))?;
        if !exec_file_identity(py, &st1)?.bind(py).eq(expected)? {
            return Ok(None);
        }
        let mut hasher = Hash::new();
        loop {
            let chunk_obj = stream.call_method1("read", (65536i64,))?;
            let chunk = extract_bytes_like(&chunk_obj)?;
            if chunk.is_empty() {
                break;
            }
            hasher.update(&chunk);
        }
        let digest = bytes_to_hex(&hasher.finalize());
        let st2 = fstat_fn.call1((&fileno,))?;
        if !exec_file_identity(py, &st2)?.bind(py).eq(expected)? {
            return Ok(None);
        }
        Ok(Some(digest))
    })();
    let none = py.None().into_bound(py);
    let digest_opt = match run {
        Ok(v) => {
            stream_ctx.call_method1("__exit__", (&none, &none, &none))?;
            v
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = stream_ctx.call_method1("__exit__", (&ty, &val, &none));
            return Err(err);
        }
    };
    let Some(val) = digest_opt else {
        return Ok(py.None());
    };
    let st3 = path.call_method0("stat")?;
    if exec_file_identity(py, &st3)?.bind(py).eq(expected)? {
        Ok(val.into_pyobject(py)?.into_any().unbind())
    } else {
        Ok(py.None())
    }
}

// ---------------------------------------------------------------------------
// notices.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn notices_friendly_notice(message: &str) -> String {
    if message.starts_with("Còn ") {
        return format!("{message} Đây là giờ dùng máy theo quy tắc bố mẹ đặt.");
    }
    if message.starts_with("Em hãy nhìn một vật") {
        return format!("Đến lúc nghỉ mắt 20-20-20. {message}");
    }
    if message.starts_with("Đã hết khung giờ") {
        return "Ngoài giờ dùng máy theo lịch bố mẹ đặt. Em có thể xem lịch hoặc xin thêm giờ."
            .to_string();
    }
    if message.starts_with("Đã hết ngân sách") {
        return "Đã hết thời gian được cấp cho máy này. Em hãy kết nối để cập nhật thời gian hoặc xin thêm giờ."
            .to_string();
    }
    if message.starts_with("Nhóm ứng dụng này đã hết giờ") {
        return "Đã hết thời gian của nhóm ứng dụng theo quy tắc bố mẹ đặt. Em có thể chọn ứng dụng khác được phép."
            .to_string();
    }
    message.to_string()
}

#[pyfunction]
pub fn notices_block_message(block: &Bound<'_, PyAny>) -> PyResult<String> {
    let kind: String = block.get_item("kind")?.extract()?;
    let subject_val: String = block.get_item("subject")?.extract()?;
    let reason: String = block.get_item("reason")?.extract()?;
    let rule: String = block.get_item("rule")?.extract()?;
    let actor: String = block.get_item("actor")?.extract()?;
    let is_website = kind == "domain";
    let subject = if is_website { "Website" } else { "Ứng dụng" };
    let guidance = if is_website {
        "Em có thể bấm Báo trang bị chặn nhầm."
    } else {
        "Em có thể nhờ bố mẹ xem lại quy tắc hoặc xin thêm giờ nếu đã hết giờ."
    };
    Ok(format!(
        "{subject} {subject_val} đã bị chặn. {reason}\n{rule} · {actor}. {guidance}"
    ))
}

// ---------------------------------------------------------------------------
// protocol.py validators
// ---------------------------------------------------------------------------

pub fn is_valid_app_name(s: &str) -> bool {
    if !s.ends_with(".exe") {
        return false;
    }
    let stem = &s[..s.len() - 4];
    let stem_chars = stem.chars().count();
    if !(1..=120).contains(&stem_chars) {
        return false;
    }
    !stem.chars().any(|c| {
        (c as u32) < 0x20 || matches!(c, '\\' | '/' | ':' | '?' | '*' | '<' | '>' | '"' | '|')
    })
}

fn is_legacy_subject(s: &str) -> bool {
    matches!(
        s,
        "OpenGuardKids" | "screen_time" | "schedule" | "eye_break" | "parent_command" | "child_request"
    )
}

#[pyfunction]
pub fn proto_event_minimal_subject(
    py: Python<'_>,
    model_obj: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let etype: String = model_obj.getattr("type")?.extract()?;
    let dur: i64 = model_obj.getattr("duration_sec")?.extract()?;
    let subject: String = model_obj.getattr("subject")?.extract()?;

    if etype != "app_stop" && dur != 0 {
        return Err(PyValueError::new_err("Only app_stop can carry duration"));
    }
    if etype == "domain_query" || etype == "blocked_domain" {
        let norm = normalize_domain_uts46(py, &subject)?;
        let ed = psl_privatesuffix(&subject);
        if subject != norm || ed.as_deref() != Some(subject.as_str()) {
            return Err(PyValueError::new_err("Use a normalized domain only"));
        }
    } else if etype == "app_start" || etype == "app_stop" || etype == "blocked_app" {
        if !is_valid_app_name(&subject) {
            return Err(PyValueError::new_err("String should match AppName pattern"));
        }
    } else {
        let accept_legacy = model_obj.getattr("accept_legacy_subjects")?.is_truthy()?;
        if subject != AGENT_APP_NAME && !(accept_legacy && is_legacy_subject(&subject)) {
            return Err(PyValueError::new_err(
                "Expected the OpenGuard Kids application name",
            ));
        }
    }
    Ok(model_obj.clone().unbind())
}

#[pyfunction]
pub fn proto_child_request_subject(
    py: Python<'_>,
    model_obj: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let kind: String = model_obj.getattr("kind")?.extract()?;
    let domain_any = model_obj.getattr("domain")?;
    let domain: Option<String> = domain_any.extract()?;
    if kind == "more_time" && domain.is_some() {
        return Err(PyValueError::new_err("A time request cannot contain a domain"));
    }
    if kind == "blocked_by_mistake" {
        let Some(dom) = domain else {
            return Err(PyValueError::new_err("A normalized domain is required"));
        };
        if dom.is_empty() {
            return Err(PyValueError::new_err("A normalized domain is required"));
        }
        let norm = normalize_domain_uts46(py, &dom).unwrap_or_default();
        if dom != norm {
            return Err(PyValueError::new_err("A normalized domain is required"));
        }
    }
    Ok(model_obj.clone().unbind())
}

// ---------------------------------------------------------------------------
// filter_policy.py
// ---------------------------------------------------------------------------

fn category_name_vi(cat: &str) -> &'static str {
    match cat {
        "education" => "giáo dục",
        "entertainment" => "giải trí",
        "social" => "mạng xã hội",
        "games" => "trò chơi",
        "age_inappropriate" => "không phù hợp lứa tuổi",
        "adult" => "nội dung người lớn",
        "gambling" => "cờ bạc",
        "violence" => "bạo lực",
        _ => "chưa phân loại",
    }
}

fn is_safety_domain(domain: &str) -> bool {
    matches!(domain, "tongdai111.vn" | "canhsatpccc.gov.vn")
}

fn is_doh_endpoint(domain: &str) -> bool {
    matches!(
        domain,
        "dns.google"
            | "cloudflare-dns.com"
            | "dns.quad9.net"
            | "doh.opendns.com"
            | "dns.adguard-dns.com"
            | "mozilla.cloudflare-dns.com"
            | "one.one.one.one"
            | "dns.nextdns.io"
            | "dns0.eu"
            | "doh.cleanbrowsing.org"
            | "family.cloudflare-dns.com"
            | "security.cloudflare-dns.com"
            | "chrome.cloudflare-dns.com"
    )
}

fn is_safety_app(name: &str) -> bool {
    matches!(
        name,
        "csrss.exe"
            | "ctfmon.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "fontdrvhost.exe"
            | "lsass.exe"
            | "logonui.exe"
            | "registry.exe"
            | "services.exe"
            | "sihost.exe"
            | "smss.exe"
            | "svchost.exe"
            | "system.exe"
            | "taskmgr.exe"
            | "userinit.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "wudfhost.exe"
            | "python.exe"
            | "pythonw.exe"
            | "securityhealthsystray.exe"
            | "utilman.exe"
            | "osk.exe"
            | "magnify.exe"
            | "narrator.exe"
    )
}

fn default_app_group(name: &str) -> Option<&'static str> {
    match name {
        "scratch.exe" | "scratch 3.exe" | "geogebra.exe" | "tuxmath.exe" | "tuxtype.exe" => {
            Some("education")
        }
        "minecraft.exe" | "minecraftlauncher.exe" | "robloxplayerbeta.exe" | "steam.exe" => {
            Some("games")
        }
        _ => None,
    }
}

fn is_school_browser(name: &str) -> bool {
    matches!(name, "chrome.exe" | "msedge.exe" | "firefox.exe")
}

fn is_study_excluded_browser(name: &str) -> bool {
    is_school_browser(name)
        || matches!(
            name,
            "brave.exe"
                | "opera.exe"
                | "vivaldi.exe"
                | "iexplore.exe"
                | "waterfox.exe"
                | "librewolf.exe"
                | "chromium.exe"
                | "tor.exe"
        )
}

fn safesearch_provider_info(provider: &str) -> Option<(&'static str, &'static [&'static str])> {
    match provider {
        "google" => Some((
            "forcesafesearch.google.com",
            &["www.google.com", "google.com", "www.google.com.vn", "google.com.vn"],
        )),
        "bing" => Some(("strict.bing.com", &["www.bing.com", "bing.com"])),
        "youtube" => Some((
            "restrict.youtube.com",
            &[
                "www.youtube.com",
                "m.youtube.com",
                "youtubei.googleapis.com",
                "youtube.googleapis.com",
                "www.youtube-nocookie.com",
            ],
        )),
        _ => None,
    }
}

fn make_decision(
    py: Python<'_>,
    action: &str,
    reason: &str,
    rule: &str,
    actor: &str,
    category: &str,
    target: Option<&str>,
    timed: bool,
) -> PyResult<Py<PyAny>> {
    let cls = match DECISION_CLS.get() {
        Some(c) => c.bind(py).clone(),
        None => {
            let c = py.import("agent.filter_policy")?.getattr("Decision")?;
            let _ = DECISION_CLS.set(c.clone().unbind());
            c
        }
    };
    let tgt = match target {
        Some(t) => t.into_pyobject(py)?.into_any().unbind(),
        None => py.None(),
    };
    Ok(cls
        .call1((action, reason, rule, actor, category, tgt, timed))?
        .unbind())
}

#[pyfunction]
pub fn fp_suffixes(domain: &str) -> Vec<String> {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(labels.len() - 1);
    for start in 0..(labels.len() - 1) {
        out.push(labels[start..].join("."));
    }
    out
}

#[pyfunction]
#[pyo3(signature = (rules, name, sha256=None))]
pub fn fp_app_rule(
    py: Python<'_>,
    rules: &Bound<'_, PyAny>,
    name: &str,
    sha256: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let mut matches: Vec<Bound<'_, PyAny>> = Vec::new();
    let rules_vec: Vec<Bound<'_, PyAny>> = rules.try_iter()?.collect::<PyResult<_>>()?;
    if let Some(h) = sha256 {
        if !h.is_empty() {
            for r in &rules_vec {
                let r_h: Option<String> = r.call_method1("get", ("sha256",))?.extract()?;
                if r_h.as_deref() == Some(h) {
                    matches.push(r.clone());
                }
            }
        }
    }
    if matches.is_empty() {
        for r in &rules_vec {
            let r_h = r.call_method1("get", ("sha256",))?;
            let no_h = r_h.is_none() || !r_h.is_truthy()?;
            if no_h && r.get_item("name")?.extract::<String>()? == name {
                matches.push(r.clone());
            }
        }
    }
    for m in &matches {
        if m.call_method1("get", ("action",))?
            .extract::<Option<String>>()?
            .as_deref()
            == Some("block")
        {
            return Ok(m.clone().unbind());
        }
    }
    Ok(matches
        .into_iter()
        .next()
        .map(|m| m.unbind())
        .unwrap_or_else(|| py.None()))
}

#[pyfunction]
#[pyo3(signature = (rules, name, sha256=None))]
pub fn fp_app_group(
    py: Python<'_>,
    rules: &Bound<'_, PyAny>,
    name: &str,
    sha256: Option<&str>,
) -> PyResult<Option<String>> {
    let r_obj = fp_app_rule(py, rules, name, sha256)?;
    let r = r_obj.bind(py);
    if !r.is_none() {
        if let Ok(gid) = r.call_method1("get", ("group_id",)) {
            if let Ok(Some(s)) = gid.extract::<Option<String>>() {
                if !s.is_empty() {
                    return Ok(Some(s));
                }
            }
        }
    }
    Ok(default_app_group(name).map(|s| s.to_string()))
}

#[pyfunction]
pub fn fp_approved_study_rule(rule: &Bound<'_, PyAny>) -> PyResult<bool> {
    if rule.is_none() || !rule.is_truthy()? {
        return Ok(false);
    }
    let act: Option<String> = rule.call_method1("get", ("action",))?.extract()?;
    let gid: Option<String> = rule.call_method1("get", ("group_id",))?.extract()?;
    let sha: Option<String> = rule.call_method1("get", ("sha256",))?.extract()?;
    let name: String = rule.get_item("name")?.extract()?;
    Ok(act.as_deref() == Some("allow")
        && gid.as_deref() == Some("education")
        && sha.as_deref().is_some_and(|s| !s.is_empty())
        && !is_study_excluded_browser(&name)
        && !is_safety_app(&name))
}

#[pyfunction]
#[pyo3(signature = (policy, name, sha256=None))]
pub fn fp_approved_study_app(
    py: Python<'_>,
    policy: &Bound<'_, PyAny>,
    name: &str,
    sha256: Option<&str>,
) -> PyResult<bool> {
    let Some(h) = sha256 else {
        return Ok(false);
    };
    if h.is_empty() || is_study_excluded_browser(name) || is_safety_app(name) {
        return Ok(false);
    }
    let rule = fp_app_rule(py, &policy.get_item("application_rules")?, name, Some(h))?;
    fp_approved_study_rule(rule.bind(py))
}

#[pyfunction]
pub fn fp_study_slot_open(
    py: Python<'_>,
    policy: &Bound<'_, PyAny>,
    weekday: usize,
    slot: usize,
) -> PyResult<bool> {
    let window_obj = study_setting(py, policy)?;
    let window = window_obj.bind(py);
    if window.is_none() {
        return Ok(false);
    }
    let sched_open = policy
        .get_item("schedule")?
        .get_item("days")?
        .get_item(weekday)?
        .get_item(slot)?
        .is_truthy()?;
    if !sched_open {
        return Ok(false);
    }
    if let Ok(s) = window.extract::<String>() {
        if s == "shared_schedule" {
            return Ok(true);
        }
    }
    let start: usize = window.get_item("start_slot")?.extract()?;
    let end: usize = window.get_item("end_slot")?.extract()?;
    Ok(slot >= start && slot < end)
}

#[pyfunction]
#[pyo3(signature = (policy, stamp, *, include_web=false))]
pub fn fp_study_access_open(
    py: Python<'_>,
    policy: &Bound<'_, PyAny>,
    stamp: i64,
    include_web: bool,
) -> PyResult<bool> {
    if study_setting(py, policy)?.is_none(py) {
        return Ok(false);
    }
    let tz: String = policy.get_item("timezone")?.extract()?;
    let (_, _, _, hh, mm, _, wd) = local_parts_for_ts(py, stamp, &tz)?;
    let slot = (hh * 2 + mm / 30) as usize;
    if !fp_study_slot_open(py, policy, wd as usize, slot)? {
        return Ok(false);
    }
    let mut has_edu_budget = false;
    for g in policy.get_item("group_budgets")?.try_iter()? {
        let row = g?;
        if row.get_item("group_id")?.extract::<String>()? == "education" {
            let lim: Option<i64> = row.get_item("daily_limit_sec")?.extract()?;
            if lim.unwrap_or(0) > 0 {
                has_edu_budget = true;
                break;
            }
        }
    }
    if !has_edu_budget {
        return Ok(false);
    }
    if include_web {
        return Ok(true);
    }
    let rules = policy.get_item("application_rules")?;
    let mut blocked_hashes = HashSet::new();
    let rules_vec: Vec<Bound<'_, PyAny>> = rules.try_iter()?.collect::<PyResult<_>>()?;
    for r in &rules_vec {
        if r.get_item("action")?.extract::<String>()? == "block" {
            if let Ok(Some(s)) = r.call_method1("get", ("sha256",))?.extract::<Option<String>>() {
                blocked_hashes.insert(s);
            }
        }
    }
    for r in &rules_vec {
        if fp_approved_study_rule(r)? {
            let s: String = r.get_item("sha256")?.extract()?;
            if !blocked_hashes.contains(&s) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[pyfunction]
pub fn fp_school_or_safety(
    policy: &Bound<'_, PyAny>,
    parents: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let parent_list: Vec<String> = parents.try_iter()?.map(|x| x?.extract::<String>()).collect::<PyResult<_>>()?;
    let mut schools = HashSet::new();
    if let Ok(f2) = policy.call_method1("get", ("f2",)) {
        if !f2.is_none() {
            if let Ok(vs) = f2.call_method1("get", ("verified_schools",)) {
                if !vs.is_none() {
                    for s in vs.try_iter()? {
                        schools.insert(s?.extract::<String>()?);
                    }
                }
            }
        }
    }
    for cand in &parent_list {
        if is_safety_domain(cand) || schools.contains(cand) {
            return Ok(true);
        }
    }
    let parent_set: HashSet<&str> = parent_list.iter().map(|s| s.as_str()).collect();
    if let Ok(pe) = policy.call_method1("get", ("permanent_exceptions",)) {
        if !pe.is_none() {
            for entry in pe.try_iter()? {
                let e = entry?;
                if e.get_item("kind")?.extract::<String>()? == "domain" {
                    let subj: String = e.get_item("subject")?.extract()?;
                    if parent_set.contains(subj.as_str()) {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

#[pyfunction]
#[pyo3(signature = (rule, identifier, category="uncategorized"))]
pub fn fp_parent_rule(
    py: Python<'_>,
    rule: &Bound<'_, PyAny>,
    identifier: &str,
    category: &str,
) -> PyResult<Py<PyAny>> {
    let action: String = rule
        .call_method1("get", ("action", "allow"))?
        .extract()?;
    let reason_opt: Option<String> = rule.call_method1("get", ("reason",))?.extract()?;
    let reason = match reason_opt {
        Some(r) if !r.is_empty() => r,
        _ => {
            if action == "block" {
                "Phụ huynh đã giới hạn mục này.".to_string()
            } else {
                "Phụ huynh cho phép mục này.".to_string()
            }
        }
    };
    make_decision(py, &action, &reason, identifier, "Phụ huynh", category, None, false)
}

#[pyfunction]
#[pyo3(signature = (policy, name, sha256=None, protected=true, *, stamp=None))]
pub fn fp_decide_app(
    py: Python<'_>,
    policy: &Bound<'_, PyAny>,
    name: &str,
    sha256: Option<&str>,
    protected: bool,
    stamp: Option<i64>,
) -> PyResult<Py<PyAny>> {
    if protected && is_safety_app(name) {
        return make_decision(
            py,
            "allow",
            "Ứng dụng thiết yếu.",
            "An toàn Windows",
            "Mặc định hệ thống",
            "uncategorized",
            None,
            false,
        );
    }
    if let Ok(pe) = policy.call_method1("get", ("permanent_exceptions",)) {
        if !pe.is_none() {
            for entry in pe.try_iter()? {
                let e = entry?;
                if e.get_item("kind")?.extract::<String>()? == "application"
                    && e.get_item("subject")?.extract::<String>()? == name
                {
                    return make_decision(
                        py,
                        "allow",
                        "Ứng dụng thiết yếu.",
                        "An toàn Windows",
                        "Mặc định hệ thống",
                        "uncategorized",
                        None,
                        false,
                    );
                }
            }
        }
    }

    let rule_obj = fp_app_rule(py, &policy.get_item("application_rules")?, name, sha256)?;
    let rule = rule_obj.bind(py);
    if !rule.is_none() {
        let rname: String = rule.get_item("name")?.extract()?;
        let ident = format!("Quy tắc ứng dụng {rname}");
        return fp_parent_rule(py, rule, &ident, "uncategorized");
    }

    let mut preset: Option<String> = None;
    if let Ok(acc) = policy.call_method1("get", ("access",)) {
        if !acc.is_none() {
            preset = acc.call_method1("get", ("preset",))?.extract()?;
        }
    }
    let group = default_app_group(name);
    if group == Some("games") {
        let blocked_by_preset = if preset.as_deref() == Some("strict") {
            true
        } else if preset.as_deref() == Some("balanced") {
            if let Some(ts) = stamp {
                let tz: String = policy.get_item("timezone")?.extract()?;
                let (_, _, _, _, _, _, wd) = local_parts_for_ts(py, ts, &tz)?;
                wd < 5
            } else {
                false
            }
        } else {
            false
        };
        if blocked_by_preset {
            let reason = if preset.as_deref() == Some("strict") {
                "Chế độ Chặt chẽ chặn trò chơi."
            } else {
                "Trò chơi chỉ được mở vào cuối tuần."
            };
            return make_decision(
                py,
                "block",
                reason,
                "Chế độ hồ sơ",
                "Phụ huynh",
                "uncategorized",
                None,
                false,
            );
        }
    }

    let mut default_app_action: Option<String> = None;
    if let Ok(f2) = policy.call_method1("get", ("f2",)) {
        if !f2.is_none() {
            default_app_action = f2.call_method1("get", ("default_app_action",))?.extract()?;
        }
    }
    if default_app_action.as_deref() == Some("block") {
        if preset.as_deref() == Some("strict") && (group == Some("education") || is_school_browser(name)) {
            return make_decision(
                py,
                "allow",
                "Ứng dụng học tập hoặc trình duyệt học tập.",
                "Chế độ hồ sơ",
                "Mặc định hệ thống",
                "uncategorized",
                None,
                false,
            );
        }
        return make_decision(
            py,
            "block",
            "Ứng dụng chưa được phụ huynh cho phép.",
            "Danh sách cho phép",
            "Phụ huynh",
            "uncategorized",
            None,
            false,
        );
    }

    make_decision(
        py,
        "allow",
        "Ứng dụng được phép theo mặc định.",
        "Ứng dụng mặc định",
        "Mặc định hệ thống",
        "uncategorized",
        None,
        false,
    )
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            fields.push(std::mem::take(&mut cur));
        } else if c != '\r' {
            cur.push(c);
        }
    }
    fields.push(cur);
    fields
}

#[pyfunction]
#[pyo3(signature = (path=None))]
pub fn fp_load_catalog(py: Python<'_>, path: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyDict>> {
    let text = match path {
        Some(p) if !p.is_none() => {
            let pstr = p.str()?.extract::<String>()?;
            std::fs::read_to_string(&pstr)
                .map_err(|e| PyOSError::new_err(format!("Cannot read catalog '{pstr}': {e}")))?
        }
        _ => DEFAULT_CATALOG_CSV.to_string(),
    };
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header_line) = lines.next() else {
        return Ok(PyDict::new(py).unbind());
    };
    let header = parse_csv_line(header_line);
    let dom_idx = header.iter().position(|h| h.trim() == "domain").unwrap_or(0);
    let cat_idx = header.iter().position(|h| h.trim() == "category").unwrap_or(1);

    let out = PyDict::new(py);
    for line in lines {
        let row = parse_csv_line(line);
        if row.len() > dom_idx.max(cat_idx) {
            let norm = normalize_domain(py, &row[dom_idx])?;
            out.set_item(norm, row[cat_idx].trim())?;
        }
    }
    Ok(out.unbind())
}

#[pyfunction]
pub fn fp_catalog_category(
    catalog: &Bound<'_, PyDict>,
    parents: &Bound<'_, PyAny>,
) -> PyResult<String> {
    for p in parents.try_iter()? {
        let name: String = p?.extract()?;
        if let Some(val) = catalog.get_item(name.as_str())? {
            return val.extract();
        }
    }
    Ok("uncategorized".to_string())
}

#[pyfunction]
pub fn fp_match_domain_rule(
    py: Python<'_>,
    rules: &Bound<'_, PyDict>,
    parents: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    for (idx, p) in parents.try_iter()?.enumerate() {
        let name: String = p?.extract()?;
        if let Some(rule) = rules.get_item(name.as_str())? {
            if idx == 0 || rule.get_item("include_subdomains")?.is_truthy()? {
                return Ok(rule.unbind());
            }
        }
    }
    Ok(py.None())
}

#[pyfunction]
pub fn fp_category_action(policy: &Bound<'_, PyAny>, category: &str) -> PyResult<String> {
    let acc_opt = dict_get(policy, "access")?;
    if let Some(ref acc) = acc_opt {
        if acc.is_truthy()? && !dict_get_bool(acc, "category_filter_enabled", true)? {
            return Ok("allow".to_string());
        }
    }
    if category == "uncategorized" {
        let action: String = policy.get_item("default_unknown_domain_action")?.extract()?;
        return Ok(if action == "block_with_review" {
            "block".to_string()
        } else {
            action
        });
    }
    let def = match category {
        "education" => "allow",
        "entertainment" | "games" => "timed",
        _ => "block",
    };
    if let Some(ref acc) = acc_opt {
        if acc.is_truthy()? {
            if let Some(cat_acts) = dict_get(acc, "category_actions")? {
                if !cat_acts.is_none() {
                    if let Some(act) = dict_get_opt_str(&cat_acts, category)? {
                        return Ok(act);
                    }
                }
            }
        }
    }
    Ok(def.to_string())
}

#[pyfunction]
pub fn fp_category_budget_group(category: &str) -> Option<&'static str> {
    if category == "games" || category == "education" {
        Some(if category == "games" { "games" } else { "education" })
    } else {
        None
    }
}

#[pyfunction]
pub fn fp_category_slot_open(
    policy: &Bound<'_, PyAny>,
    category: &str,
    weekday: usize,
    slot: usize,
) -> PyResult<bool> {
    if let Some(acc) = dict_get(policy, "access")? {
        if acc.is_truthy()? {
            let preset = dict_get_opt_str(&acc, "preset")?;
            if category == "games" && preset.as_deref() == Some("balanced") && weekday < 5 {
                return Ok(false);
            }
            if let Some(cws) = dict_get(&acc, "category_windows")? {
                if !cws.is_none() {
                    if let Some(win) = dict_get(&cws, category)? {
                        if !win.is_none() {
                            let s_slot: usize = win.get_item("start_slot")?.extract()?;
                            let e_slot: usize = win.get_item("end_slot")?.extract()?;
                            if !(slot >= s_slot && slot < e_slot) {
                                return Ok(false);
                            }
                        }
                    }
                }
            }
        }
    }
    policy
        .get_item("schedule")?
        .get_item("days")?
        .get_item(weekday)?
        .get_item(slot)?
        .is_truthy()
}

#[pyfunction]
pub fn fp_decide_category(
    py: Python<'_>,
    policy: &Bound<'_, PyAny>,
    category: &str,
    stamp: i64,
    quota: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let acc_opt = dict_get(policy, "access")?;
    if let Some(ref acc) = acc_opt {
        if acc.is_truthy()? && !dict_get_bool(acc, "category_filter_enabled", true)? {
            return make_decision(
                py,
                "allow",
                "Phụ huynh đã tắt bộ lọc theo danh mục.",
                "Danh mục website",
                "Phụ huynh",
                category,
                None,
                false,
            );
        }
    }
    let action = fp_category_action(policy, category)?;
    if action == "allow" {
        let reason = format!("Cho phép nhóm {}.", category_name_vi(category));
        return make_decision(
            py,
            "allow",
            &reason,
            "Danh mục website",
            "Mặc định hệ thống",
            category,
            None,
            false,
        );
    }
    if action == "timed" {
        let tz: String = policy.get_item("timezone")?.extract()?;
        let (_, _, _, hh, mm, _, wd) = local_parts_for_ts(py, stamp, &tz)?;
        if let Some(ref acc) = acc_opt {
            if acc.is_truthy()? {
                let preset = dict_get_opt_str(acc, "preset")?;
                if category == "games" && preset.as_deref() == Some("balanced") && wd < 5 {
                    return make_decision(
                        py,
                        "block",
                        "Trò chơi chỉ được mở vào cuối tuần.",
                        "Chế độ hồ sơ",
                        "Phụ huynh",
                        category,
                        None,
                        false,
                    );
                }
            }
        }
        let slot = (hh * 2 + mm / 30) as usize;
        if fp_category_slot_open(policy, category, wd as usize, slot)? {
            let bg = fp_category_budget_group(category);
            let quota_ok = quota.call1((bg,))?.is_truthy()?;
            if quota_ok {
                return make_decision(
                    py,
                    "allow",
                    "Đang trong thời gian được phép.",
                    "Lịch và hạn mức",
                    "Phụ huynh",
                    category,
                    None,
                    true,
                );
            }
        }
        return make_decision(
            py,
            "block",
            "Đã ngoài lịch hoặc không còn thời gian sử dụng.",
            "Lịch và hạn mức",
            "Phụ huynh",
            category,
            None,
            false,
        );
    }
    let reason = format!("Trang thuộc nhóm {}.", category_name_vi(category));
    make_decision(
        py,
        "block",
        &reason,
        "Danh mục website",
        "Mặc định hệ thống",
        category,
        None,
        false,
    )
}

#[pyclass]
struct AlwaysTrueQuota;
#[pymethods]
impl AlwaysTrueQuota {
    fn __call__(&self, _group: &Bound<'_, PyAny>) -> bool {
        true
    }
}

fn check_school_or_safety_slices(policy: &Bound<'_, PyAny>, parents: &[&str]) -> PyResult<bool> {
    for &cand in parents {
        if is_safety_domain(cand) {
            return Ok(true);
        }
    }
    if let Some(f2) = dict_get(policy, "f2")? {
        if !f2.is_none() {
            if let Some(vs) = dict_get(&f2, "verified_schools")? {
                if !vs.is_none() {
                    for s in vs.try_iter()? {
                        let s_str: String = s?.extract()?;
                        if parents.iter().any(|&p| p == s_str) {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }
    if let Some(pe) = dict_get(policy, "permanent_exceptions")? {
        if !pe.is_none() {
            for entry in pe.try_iter()? {
                let e = entry?;
                if e.get_item("kind")?.extract::<String>()? == "domain" {
                    let subj: String = e.get_item("subject")?.extract()?;
                    if parents.iter().any(|&p| p == subj) {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

#[pyfunction]
pub fn fp_domain_filter_decide(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    policy: &Bound<'_, PyAny>,
    domain: &str,
    stamp: i64,
    quota: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let parents = suffix_slices(domain);
    let nat_opt = slf
        .getattr("_native")
        .ok()
        .and_then(|v| v.cast::<NativeDomainFilter>().ok().map(|c| c.clone()));

    let svc_match = if let Some(ref nat) = nat_opt {
        nat.get().service_domain.as_deref() == Some(domain)
    } else {
        let svc_dom: Option<String> = slf.getattr("service_domain")?.extract()?;
        svc_dom.as_deref() == Some(domain)
    };
    if svc_match || check_school_or_safety_slices(policy, &parents)? {
        return make_decision(
            py,
            "allow",
            "Tài nguyên thiết yếu đã được miễn lọc.",
            "Ngoại lệ an toàn",
            "Mặc định hệ thống",
            "uncategorized",
            None,
            false,
        );
    }

    let f2_opt = dict_get(policy, "f2")?;
    let block_doh = match f2_opt.as_ref() {
        Some(f) if !f.is_none() => dict_get_bool(f, "block_doh", true)?,
        _ => true,
    };
    if block_doh {
        let mut custom_hit = false;
        if let Some(ref f) = f2_opt {
            if !f.is_none() {
                if let Some(de) = dict_get(f, "doh_endpoints")? {
                    if !de.is_none() {
                        for item in de.try_iter()? {
                            let s: String = item?.extract()?;
                            if parents.iter().any(|&p| p == s) {
                                custom_hit = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        let is_doh = custom_hit
            || domain == "use-application-dns.net"
            || parents.iter().any(|&c| is_doh_endpoint(c));
        if is_doh {
            let actor = if custom_hit {
                "Phụ huynh"
            } else {
                "Mặc định hệ thống"
            };
            return make_decision(
                py,
                "block",
                "Quy tắc DNS bảo vệ bộ lọc.",
                "Điểm cuối DoH",
                actor,
                "uncategorized",
                None,
                false,
            );
        }
    }

    // Lookup category directly in Rust HashMap (0 Python dict lookups!)
    let mut category = String::from("uncategorized");
    if let Some(ref nat) = nat_opt {
        let cat_map = &nat.get().catalog;
        for &p in &parents {
            if let Some(c) = cat_map.get(p) {
                category = c.clone();
                break;
            }
        }
    } else {
        let catalog_any = slf.getattr("catalog")?;
        let catalog = catalog_any.cast::<PyDict>()?;
        for &p in &parents {
            if let Some(v) = catalog.get_item(p)? {
                category = v.extract()?;
                break;
            }
        }
    }

    // Match most-specific domain rule directly without allocating a temporary PyDict!
    let mut best_rule: Option<(usize, Bound<'_, PyAny>)> = None;
    let dr_any = policy.get_item("domain_rules")?;
    for r in dr_any.try_iter()? {
        let rule = r?;
        let r_dom: String = rule.get_item("domain")?.extract()?;
        for (idx, &p) in parents.iter().enumerate() {
            if p == r_dom {
                if idx == 0 || rule.get_item("include_subdomains")?.is_truthy()? {
                    if best_rule.as_ref().is_none_or(|(best_i, _)| idx <= *best_i) {
                        best_rule = Some((idx, rule));
                    }
                }
                break;
            }
        }
    }

    let mut explicit: Option<Py<PyAny>> = None;
    if let Some((_, rule)) = best_rule {
        let r_act: String = rule.get_item("action")?.extract()?;
        if r_act == "category" {
            category = rule.get_item("category")?.extract()?;
        } else {
            let r_dom: String = rule.get_item("domain")?.extract()?;
            let r_cat: String = rule.get_item("category")?.extract()?;
            let exp = fp_parent_rule(py, &rule, &format!("Quy tắc tên miền {r_dom}"), &r_cat)?;
            if r_act == "block" {
                return Ok(exp);
            }
            explicit = Some(exp);
        }
    }

    let acc_opt = dict_get(policy, "access")?;
    let preset: Option<String> = match acc_opt.as_ref() {
        Some(a) if a.is_truthy()? => dict_get_opt_str(a, "preset")?,
        _ => None,
    };
    let search = policy.get_item("safesearch")?;
    if search.get_item("enabled")?.is_truthy()? {
        let def_unknown: String = policy.get_item("default_unknown_domain_action")?.extract()?;
        for p_any in search.get_item("providers")?.try_iter()? {
            let provider: String = p_any?.extract()?;
            let Some((target, domains)) = safesearch_provider_info(&provider) else {
                continue;
            };
            if domain == target {
                return make_decision(
                    py,
                    "allow",
                    "Đích phân giải của chế độ tìm kiếm an toàn.",
                    &format!("SafeSearch {provider}"),
                    "Mặc định hệ thống",
                    &category,
                    None,
                    false,
                );
            }
            if domains.contains(&domain) {
                let mut timed = false;
                if explicit.is_none()
                    && (provider == "youtube"
                        || category != "uncategorized"
                        || preset.as_deref() == Some("strict")
                        || def_unknown == "timed")
                {
                    let search_cat = if provider == "youtube" && category == "uncategorized" {
                        "entertainment"
                    } else {
                        category.as_str()
                    };
                    let lim = fp_decide_category(py, policy, search_cat, stamp, quota)?;
                    if lim.bind(py).getattr("action")?.extract::<String>()? == "block" {
                        return Ok(lim);
                    }
                    timed = lim.bind(py).getattr("timed")?.is_truthy()?;
                }
                return make_decision(
                    py,
                    "rewrite",
                    "Chế độ tìm kiếm an toàn.",
                    &format!("SafeSearch {provider}"),
                    "Mặc định hệ thống",
                    &category,
                    Some(target),
                    timed,
                );
            }
        }
    }
    if let Some(exp) = explicit {
        return Ok(exp);
    }
    fp_decide_category(py, policy, &category, stamp, quota)
}

#[pyfunction]
pub fn fp_domain_filter_study_site(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    policy: &Bound<'_, PyAny>,
    domain: &str,
    stamp: i64,
) -> PyResult<bool> {
    if domain.is_empty() {
        return Ok(false);
    }
    let svc_dom: Option<String> = slf.getattr("service_domain")?.extract()?;
    if svc_dom.as_deref() == Some(domain) {
        return Ok(false);
    }
    let parent_strs = fp_suffixes(domain);
    let parents_tuple = PyTuple::new(py, &parent_strs)?;
    let rules_dict = PyDict::new(py);
    for r in policy.get_item("domain_rules")?.try_iter()? {
        let rule = r?;
        rules_dict.set_item(rule.get_item("domain")?, &rule)?;
    }
    let rule_obj = fp_match_domain_rule(py, &rules_dict, parents_tuple.as_any())?;
    let rule = rule_obj.bind(py);
    let catalog_any = slf.getattr("catalog")?;
    let catalog = catalog_any.cast::<PyDict>()?;
    let category: String = if !rule.is_none() {
        let act: String = rule.get_item("action")?.extract()?;
        if act == "block" {
            return Ok(false);
        }
        if act == "category" {
            rule.get_item("category")?.extract()?
        } else {
            fp_catalog_category(catalog, parents_tuple.as_any())?
        }
    } else {
        fp_catalog_category(catalog, parents_tuple.as_any())?
    };

    let mut is_school = false;
    if let Ok(f2) = policy.call_method1("get", ("f2",)) {
        if !f2.is_none() {
            if let Ok(vs) = f2.call_method1("get", ("verified_schools",)) {
                if !vs.is_none() {
                    let mut school_set = HashSet::new();
                    for item in vs.try_iter()? {
                        school_set.insert(item?.extract::<String>()?);
                    }
                    is_school = parent_strs.iter().any(|p| school_set.contains(p));
                }
            }
        }
    }
    if category != "education" && !is_school {
        return Ok(false);
    }
    let always = Py::new(py, AlwaysTrueQuota)?;
    let dec = fp_domain_filter_decide(py, slf, policy, domain, stamp, always.bind(py).as_any())?;
    let action: String = dec.bind(py).getattr("action")?.extract()?;
    Ok(action == "allow" || action == "rewrite")
}

// ---------------------------------------------------------------------------
// storage.py (Native Win32 DPAPI + encrypted SQLite queue)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win32_dpapi {
    use core::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
    };

    fn utf16_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn protect(data: &[u8], entropy: Option<&[u8]>, flags: u32) -> Result<Vec<u8>, u32> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: if data.is_empty() { ptr::null_mut() } else { data.as_ptr() as *mut u8 },
        };
        let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
            cbData: e.len() as u32,
            pbData: if e.is_empty() { ptr::null_mut() } else { e.as_ptr() as *mut u8 },
        });
        let entropy_ptr = entropy_blob
            .as_ref()
            .map(|b| b as *const CRYPT_INTEGER_BLOB)
            .unwrap_or(ptr::null());
        let desc = utf16_z("OpenGuard Kids");
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                desc.as_ptr(),
                entropy_ptr,
                ptr::null(),
                ptr::null(),
                flags,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(unsafe { windows_sys::Win32::Foundation::GetLastError() });
        }
        let out = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
            .to_vec();
        unsafe {
            LocalFree(out_blob.pbData as *mut c_void);
        }
        Ok(out)
    }

    pub fn unprotect(data: &[u8], entropy: Option<&[u8]>, flags: u32) -> Result<Vec<u8>, u32> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: if data.is_empty() { ptr::null_mut() } else { data.as_ptr() as *mut u8 },
        };
        let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
            cbData: e.len() as u32,
            pbData: if e.is_empty() { ptr::null_mut() } else { e.as_ptr() as *mut u8 },
        });
        let entropy_ptr = entropy_blob
            .as_ref()
            .map(|b| b as *const CRYPT_INTEGER_BLOB)
            .unwrap_or(ptr::null());
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                entropy_ptr,
                ptr::null(),
                ptr::null(),
                flags,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(unsafe { windows_sys::Win32::Foundation::GetLastError() });
        }
        let out = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
            .to_vec();
        unsafe {
            LocalFree(out_blob.pbData as *mut c_void);
        }
        Ok(out)
    }
}

#[pyfunction]
pub fn dpapi_protect<'py>(
    py: Python<'py>,
    entropy: &Bound<'py, PyAny>,
    data: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let raw = extract_bytes_like(data)?;
    let ent = extract_bytes_like(entropy)?;
    #[cfg(windows)]
    {
        let res = py
            .detach(|| win32_dpapi::protect(&raw, Some(&ent), 1))
            .map_err(|code| {
                PyOSError::new_err(format!("CryptProtectData failed with Win32 error {code}"))
            })?;
        return Ok(PyBytes::new(py, &res));
    }
    #[cfg(not(windows))]
    {
        let _ = (raw, ent);
        Err(PyOSError::new_err("DPAPI is only supported on Windows"))
    }
}

#[pyfunction]
pub fn dpapi_unprotect<'py>(
    py: Python<'py>,
    entropy: &Bound<'py, PyAny>,
    data: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let raw = extract_bytes_like(data)?;
    let ent = extract_bytes_like(entropy)?;
    #[cfg(windows)]
    {
        let res = py
            .detach(|| win32_dpapi::unprotect(&raw, Some(&ent), 1))
            .map_err(|code| {
                PyOSError::new_err(format!("CryptUnprotectData failed with Win32 error {code}"))
            })?;
        return Ok(PyBytes::new(py, &res));
    }
    #[cfg(not(windows))]
    {
        let _ = (raw, ent);
        Err(PyOSError::new_err("DPAPI is only supported on Windows"))
    }
}

#[pyclass(frozen)]
pub struct NativeStore {
    pub dir_path: PathBuf,
    pub conn: Mutex<SqlConn>,
    pub use_native_dpapi: bool,
    pub dpapi_entropy: Vec<u8>,
    pub publish_removal_proof: bool,
}

impl NativeStore {
    fn open_conn(db_path: &str) -> Result<SqlConn, SqlErr> {
        let conn = SqlConn::open(db_path)?;
        conn.exec_batch(
            "PRAGMA busy_timeout=3000;
             PRAGMA secure_delete=ON;
             PRAGMA synchronous=NORMAL;
             PRAGMA cache_size=-16384;
             CREATE TABLE IF NOT EXISTS agent_state (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1), blob BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS queued (
                 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
                 batch_id TEXT, blob BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS ix_queued_ts ON queued(ts);
             CREATE TABLE IF NOT EXISTS quota_state (
                 singleton INTEGER PRIMARY KEY CHECK(singleton=1), blob BLOB NOT NULL
             );",
        )?;
        Ok(conn)
    }

    #[cfg(windows)]
    fn seal_bytes_native(&self, json_bytes: &[u8]) -> Result<Vec<u8>, String> {
        win32_dpapi::protect(json_bytes, Some(&self.dpapi_entropy), 1)
            .map_err(|code| format!("CryptProtectData failed with Win32 error {code}"))
    }

    #[cfg(windows)]
    fn unseal_bytes_native(&self, blob: &[u8]) -> Result<Vec<u8>, String> {
        win32_dpapi::unprotect(blob, Some(&self.dpapi_entropy), 1)
            .map_err(|code| format!("CryptUnprotectData failed with Win32 error {code}"))
    }
}

fn get_native_store<'py>(slf: &Bound<'py, PyAny>) -> Option<Bound<'py, NativeStore>> {
    slf.getattr("_native_store")
        .ok()
        .and_then(|v| v.cast::<NativeStore>().ok().map(|c| c.clone()))
}

fn cached_storage_mod<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(m) = CACHED_STORAGE_MOD.get() {
        return Ok(m.bind(py).clone());
    }
    let m = py.import("agent.storage")?.into_any();
    let _ = CACHED_STORAGE_MOD.set(m.clone().unbind());
    Ok(m)
}

fn cached_event_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_EVENT_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("agent.protocol")?.getattr("Event")?;
    let _ = CACHED_EVENT_CLS.set(c.clone().unbind());
    Ok(c)
}

pub fn is_canonical_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

fn is_allowed_event_type(s: &str) -> bool {
    matches!(
        s,
        "app_start"
            | "app_stop"
            | "domain_query"
            | "blocked_app"
            | "blocked_domain"
            | "quota_warning"
            | "locked"
            | "unlock_request"
            | "override_granted"
    )
}

/// Fast pure-Rust 7-field F3 Event validation + compact JSON serialization (zero Pydantic overhead).
/// Returns `Ok(Some((etype, ts, json_bytes)))` for valid dict events, or `Ok(None)` to defer to Pydantic.
fn fast_validate_event_dict(
    py: Python<'_>,
    value: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, i64, Vec<u8>)>> {
    let Ok(d) = value.cast::<PyDict>() else {
        return Ok(None);
    };
    if d.len() != 7 {
        return Ok(None);
    }
    let Some(ts_o) = d.get_item("ts")? else { return Ok(None); };
    let Some(dev_o) = d.get_item("device_id")? else { return Ok(None); };
    let Some(cid_o) = d.get_item("child_id")? else { return Ok(None); };
    let Some(ty_o) = d.get_item("type")? else { return Ok(None); };
    let Some(subj_o) = d.get_item("subject")? else { return Ok(None); };
    let Some(dur_o) = d.get_item("duration_sec")? else { return Ok(None); };
    let Some(pid_o) = d.get_item("policy_id")? else { return Ok(None); };

    if ts_o.is_instance_of::<pyo3::types::PyBool>() || dur_o.is_instance_of::<pyo3::types::PyBool>() {
        return Ok(None);
    }
    let Ok(ts) = ts_o.extract::<i64>() else { return Ok(None); };
    let Ok(dur) = dur_o.extract::<i64>() else { return Ok(None); };
    if ts < 0 || dur < 0 || dur > 86400 {
        return Ok(None);
    }
    let Ok(dev) = dev_o.extract::<String>() else { return Ok(None); };
    let Ok(cid) = cid_o.extract::<String>() else { return Ok(None); };
    let Ok(pid) = pid_o.extract::<String>() else { return Ok(None); };
    let Ok(etype) = ty_o.extract::<String>() else { return Ok(None); };
    let Ok(subj) = subj_o.extract::<String>() else { return Ok(None); };

    if !is_canonical_uuid(&dev) || !is_canonical_uuid(&cid) || !is_canonical_uuid(&pid) {
        return Ok(None);
    }
    if !is_allowed_event_type(&etype) || subj.is_empty() || subj.len() > 253 {
        return Ok(None);
    }
    if etype != "app_stop" && dur != 0 {
        return Ok(None);
    }
    if etype == "domain_query" || etype == "blocked_domain" {
        let norm_ok = match normalize_domain_fast_ascii(&subj) {
            Ok(Some(n)) => n == subj,
            Ok(None) => normalize_domain_uts46(py, &subj).ok().as_deref() == Some(subj.as_str()),
            Err(()) => false,
        };
        if !norm_ok || psl_privatesuffix(&subj).as_deref() != Some(subj.as_str()) {
            return Ok(None);
        }
    } else if etype == "app_start" || etype == "app_stop" || etype == "blocked_app" {
        if !is_valid_app_name(&subj) {
            return Ok(None);
        }
    } else if subj != AGENT_APP_NAME {
        return Ok(None);
    }

    let mut m = BTreeMap::new();
    m.insert("ts".to_string(), JsonVal::Int(ts));
    m.insert("device_id".to_string(), JsonVal::Str(dev));
    m.insert("child_id".to_string(), JsonVal::Str(cid));
    m.insert("type".to_string(), JsonVal::Str(etype.clone()));
    m.insert("subject".to_string(), JsonVal::Str(subj));
    m.insert("duration_sec".to_string(), JsonVal::Int(dur));
    m.insert("policy_id".to_string(), JsonVal::Str(pid));
    Ok(Some((etype, ts, JsonVal::Object(m).to_json_bytes())))
}

#[pyfunction]
#[pyo3(signature = (slf, directory, protector, *, publish_removal_proof=false))]
pub fn store_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    directory: &Bound<'_, PyAny>,
    protector: &Bound<'_, PyAny>,
    publish_removal_proof: bool,
) -> PyResult<()> {
    ensure_sqlite_loaded(py);
    slf.setattr("path", directory)?;
    slf.setattr("protector", protector)?;
    slf.setattr("publish_removal_proof", publish_removal_proof)?;

    let dir_str: String = directory.str()?.extract()?;
    let dir_pb = PathBuf::from(&dir_str);
    let db_path = dir_pb.join("agent.sqlite3").to_string_lossy().into_owned();

    let st_mod = cached_storage_mod(py)?;
    let dpapi_cls = st_mod.getattr("DPAPI")?;
    let is_native_dpapi = cfg!(windows)
        && protector.is_instance(&dpapi_cls).unwrap_or(false)
        && st_mod
            .getattr("_ORIG_DPAPI_PROTECT")
            .ok()
            .and_then(|o| dpapi_cls.getattr("protect").ok().map(|c| c.is(&o)))
            .unwrap_or(false)
        && st_mod
            .getattr("_ORIG_DPAPI_UNPROTECT")
            .ok()
            .and_then(|o| dpapi_cls.getattr("unprotect").ok().map(|c| c.is(&o)))
            .unwrap_or(false);

    let entropy = if is_native_dpapi {
        protector
            .getattr("entropy")
            .and_then(|e| extract_bytes_like(&e))
            .unwrap_or_else(|_| b"OpenGuard Kids agent state v1".to_vec())
    } else {
        Vec::new()
    };

    let conn = py
        .detach(|| NativeStore::open_conn(&db_path))
        .map_err(|e| PyOSError::new_err(e.to_string()))?;

    let native = Py::new(
        py,
        NativeStore {
            dir_path: dir_pb,
            conn: Mutex::new(conn),
            use_native_dpapi: is_native_dpapi,
            dpapi_entropy: entropy,
            publish_removal_proof,
        },
    )?;
    slf.setattr("_native_store", native)?;
    Ok(())
}

#[pyfunction]
pub fn store_connection(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let sqlite = py.import("sqlite3")?;
    let db_path = slf.getattr("path")?.call_method1("__truediv__", ("agent.sqlite3",))?;
    let db = sqlite.call_method1("connect", (db_path,))?;
    db.call_method1("execute", ("PRAGMA busy_timeout=3000",))?;
    db.call_method1("execute", ("PRAGMA secure_delete=ON",))?;
    db.call_method1("execute", ("PRAGMA synchronous=FULL",))?;
    Ok(db.unbind())
}

#[pyfunction]
pub fn store_seal(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let jval = JsonVal::from_py(data)?;
    #[cfg(windows)]
    if let Some(nat) = get_native_store(slf) {
        if nat.get().use_native_dpapi {
            let nat_py = nat.unbind();
            let blob = py
                .detach(|| {
                    let raw = jval.to_json_bytes();
                    nat_py.get().seal_bytes_native(&raw)
                })
                .map_err(PyOSError::new_err)?;
            return Ok(PyBytes::new(py, &blob).into_any().unbind());
        }
    }
    let raw_bytes = py.detach(|| jval.to_json_bytes());
    let raw = PyBytes::new(py, &raw_bytes);
    Ok(slf.getattr("protector")?.call_method1("protect", (raw,))?.unbind())
}

#[pyfunction]
pub fn store_unseal(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    raw: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    #[cfg(windows)]
    if let Some(nat) = get_native_store(slf) {
        if nat.get().use_native_dpapi {
            let blob = extract_bytes_like(raw)?;
            let nat_py = nat.unbind();
            let jval = py
                .detach(|| {
                    let plain = nat_py.get().unseal_bytes_native(&blob)?;
                    parse_json_val_relaxed(&plain)
                })
                .map_err(PyOSError::new_err)?;
            return jval.to_py(py);
        }
    }
    let plain_obj = slf.getattr("protector")?.call_method1("unprotect", (raw,))?;
    let bytes = extract_bytes_like(&plain_obj)?;
    parse_json_bytes(py, &bytes, 16 * 1024 * 1024)
}

#[pyfunction]
pub fn store_read(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        let blob_opt: Option<Vec<u8>> = py
            .detach(|| -> Result<Option<Vec<u8>>, SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                Ok(conn
                    .query_one("SELECT blob FROM agent_state WHERE singleton=1", &[])?
                    .map(|r| r.blob(0).to_vec()))
            })
            .map_err(|e| PyOSError::new_err(e.to_string()))?;
        let Some(blob) = blob_opt else {
            return Ok(PyDict::new(py).into_any().unbind());
        };
        #[cfg(windows)]
        if nat_py.get().use_native_dpapi {
            let jval = py
                .detach(|| {
                    let plain = nat_py.get().unseal_bytes_native(&blob)?;
                    parse_json_val_relaxed(&plain)
                })
                .map_err(PyOSError::new_err)?;
            return jval.to_py(py);
        }
        return store_unseal(py, slf, PyBytes::new(py, &blob).as_any());
    }
    Ok(PyDict::new(py).into_any().unbind())
}

#[pyfunction]
pub fn store_installation_proof(
    py: Python<'_>,
    directory: &Bound<'_, PyAny>,
) -> PyResult<Option<String>> {
    let dir_str = directory.str()?.extract::<String>()?;
    let path = PathBuf::from(dir_str).join("removal-proof.dpapi");
    py.detach(|| -> Result<Option<String>, String> {
        if !path.is_file() {
            return Ok(None);
        }
        let raw = std::fs::read(&path).map_err(|e| format!("Cannot read removal proof: {e}"))?;
        #[cfg(windows)]
        {
            let plain = win32_dpapi::unprotect(&raw, None, 1)
                .map_err(|code| format!("CryptUnprotectData failed: {code}"))?;
            let s = String::from_utf8(plain).map_err(|_| "Invalid UTF-8 proof".to_string())?;
            Ok(Some(s))
        }
        #[cfg(not(windows))]
        {
            let _ = raw;
            Err("DPAPI is only supported on Windows".to_string())
        }
    })
    .map_err(PyOSError::new_err)
}

#[pyfunction]
pub fn store_write_removal_proof(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    proof: Option<&str>,
) -> PyResult<()> {
    if !slf.getattr("publish_removal_proof")?.is_truthy()? {
        return Ok(());
    }
    let Some(p) = proof else {
        return Ok(());
    };
    if p.is_empty() {
        return Ok(());
    }
    let dir_pb = if let Some(nat) = get_native_store(slf) {
        nat.get().dir_path.clone()
    } else {
        PathBuf::from(slf.getattr("path")?.str()?.extract::<String>()?)
    };
    let p_owned = p.to_string();
    py.detach(move || -> Result<(), String> {
        let path = dir_pb.join("removal-proof.dpapi");
        if path.exists() {
            if let Ok(raw) = std::fs::read(&path) {
                #[cfg(windows)]
                if let Ok(plain) = win32_dpapi::unprotect(&raw, None, 1) {
                    if plain == p_owned.as_bytes() {
                        return Ok(());
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            let protected = win32_dpapi::protect(p_owned.as_bytes(), None, 5)
                .map_err(|code| format!("CryptProtectData failed: {code}"))?;
            let pending = dir_pb.join("removal-proof.pending");
            std::fs::write(&pending, &protected).map_err(|e| format!("Write proof failed: {e}"))?;
            std::fs::rename(&pending, &path).map_err(|e| format!("Replace proof failed: {e}"))?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err("DPAPI is only supported on Windows".to_string())
        }
    })
    .map_err(PyOSError::new_err)
}

#[pyfunction]
pub fn store_write(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let proof: Option<String> = dict_get_opt_str(data, "proof")?;
    store_write_removal_proof(py, slf, proof.as_deref())?;
    let jval = JsonVal::from_py(data)?;
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        let sealed_vec: Vec<u8> = {
            #[cfg(windows)]
            if nat_py.get().use_native_dpapi {
                py.detach(|| {
                    let raw = jval.to_json_bytes();
                    nat_py.get().seal_bytes_native(&raw)
                })
                .map_err(PyOSError::new_err)?
            } else {
                let raw = py.detach(|| jval.to_json_bytes());
                let protected = slf
                    .getattr("protector")?
                    .call_method1("protect", (PyBytes::new(py, &raw),))?;
                extract_bytes_like(&protected)?
            }
            #[cfg(not(windows))]
            {
                let raw = py.detach(|| jval.to_json_bytes());
                let protected = slf
                    .getattr("protector")?
                    .call_method1("protect", (PyBytes::new(py, &raw),))?;
                extract_bytes_like(&protected)?
            }
        };
        return py
            .detach(|| -> Result<(), SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                conn.immediate_tx::<_, SqlErr, _>(|tx| {
                    tx.execute(
                        "INSERT INTO agent_state(singleton, blob) VALUES(1, ?1) ON CONFLICT(singleton) DO UPDATE SET blob=excluded.blob",
                        &[SqlParam::Blob(&sealed_vec)],
                    )?;
                    Ok(())
                })
            })
            .map_err(|e| PyOSError::new_err(e.to_string()));
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
pub fn store_add_event(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let st_mod = cached_storage_mod(py)?;
    let max_events: i64 = st_mod.getattr("MAX_EVENTS")?.extract()?;
    let dns_limit: i64 = st_mod.getattr("DNS_QUERY_LIMIT")?.extract()?;

    let (etype, ets, json_bytes) = if let Some(fast) = fast_validate_event_dict(py, value)? {
        fast
    } else {
        let ev_cls = cached_event_cls(py)?;
        let event = ev_cls.call_method1("model_validate", (value,))?;
        let et: String = event.getattr("type")?.extract()?;
        let ts: i64 = event.getattr("ts")?.extract()?;
        let dk = PyDict::new(py);
        dk.set_item("mode", "json")?;
        let dumped = event.call_method("model_dump", (), Some(&dk))?;
        let jval = JsonVal::from_py(&dumped)?;
        (et, ts, py.detach(|| jval.to_json_bytes()))
    };
    let limit = if etype == "domain_query" { dns_limit } else { max_events };

    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        #[cfg(windows)]
        if nat_py.get().use_native_dpapi {
            return py
                .detach(|| -> Result<bool, String> {
                    let blob = nat_py.get().seal_bytes_native(&json_bytes)?;
                    let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                    conn.immediate_tx::<bool, SqlErr, _>(|tx| {
                        let cnt = tx
                            .query_scalar_i64("SELECT count(*) FROM queued", &[])?
                            .unwrap_or(0);
                        if cnt >= limit {
                            return Ok(false);
                        }
                        tx.execute(
                            "INSERT INTO queued(ts, blob) VALUES (?1, ?2)",
                            &[SqlParam::Int(ets), SqlParam::Blob(&blob)],
                        )?;
                        Ok(true)
                    })
                    .map_err(|e| e.to_string())
                })
                .map_err(PyOSError::new_err);
        }
        let protected = slf
            .getattr("protector")?
            .call_method1("protect", (PyBytes::new(py, &json_bytes),))?;
        let blob = extract_bytes_like(&protected)?;
        return py
            .detach(|| -> Result<bool, SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                conn.immediate_tx::<bool, SqlErr, _>(|tx| {
                    let cnt = tx
                        .query_scalar_i64("SELECT count(*) FROM queued", &[])?
                        .unwrap_or(0);
                    if cnt >= limit {
                        return Ok(false);
                    }
                    tx.execute(
                        "INSERT INTO queued(ts, blob) VALUES (?1, ?2)",
                        &[SqlParam::Int(ets), SqlParam::Blob(&blob)],
                    )?;
                    Ok(true)
                })
            })
            .map_err(|e| PyOSError::new_err(e.to_string()));
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
pub fn store_count(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<i64> {
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        return py
            .detach(|| -> Result<i64, SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                Ok(conn
                    .query_scalar_i64("SELECT count(*) FROM queued", &[])?
                    .unwrap_or(0))
            })
            .map_err(|e| PyOSError::new_err(e.to_string()));
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
pub fn store_prune_sql(db: &Bound<'_, PyAny>, stamp: i64) -> PyResult<()> {
    let cutoff = stamp - MAX_AGE;
    db.call_method1(
        "execute",
        (
            "DELETE FROM queued WHERE ts <= ? OR batch_id IN\n                      (SELECT batch_id FROM queued WHERE ts <= ?)",
            (cutoff, cutoff),
        ),
    )?;
    Ok(())
}

#[pyfunction]
pub fn store_prune(py: Python<'_>, slf: &Bound<'_, PyAny>, stamp: i64) -> PyResult<()> {
    let cutoff = stamp - MAX_AGE;
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        return py
            .detach(|| -> Result<(), SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                conn.immediate_tx::<_, SqlErr, _>(|tx| {
                    tx.execute(
                        "DELETE FROM queued WHERE ts <= ?1 OR batch_id IN (SELECT batch_id FROM queued WHERE ts <= ?2)",
                        &[SqlParam::Int(cutoff), SqlParam::Int(cutoff)],
                    )?;
                    Ok(())
                })
            })
            .map_err(|e| PyOSError::new_err(e.to_string()));
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
pub fn store_batch(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    trusted_now: i64,
) -> PyResult<Py<PyAny>> {
    let cutoff = trusted_now - MAX_AGE;
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        // Fast pure-Rust path when using native DPAPI
        #[cfg(windows)]
        if nat_py.get().use_native_dpapi {
            let batch_res = py
                .detach(|| -> Result<Option<(String, Vec<JsonVal>)>, String> {
                    let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                    conn.immediate_tx::<Option<(String, Vec<JsonVal>)>, SqlErr, _>(|tx| {
                        tx.execute(
                            "DELETE FROM queued WHERE ts <= ?1 OR batch_id IN (SELECT batch_id FROM queued WHERE ts <= ?2)",
                            &[SqlParam::Int(cutoff), SqlParam::Int(cutoff)],
                        )?;
                        let head = tx.query_one("SELECT batch_id FROM queued ORDER BY id LIMIT 1", &[])?;
                        let Some(head_row) = head else {
                            return Ok(None);
                        };
                        if let Some(bid) = head_row.opt_string(0) {
                            let rows = tx.query_all(
                                "SELECT blob FROM queued WHERE batch_id=?1 ORDER BY id",
                                &[SqlParam::Str(&bid)],
                            )?;
                            let mut events_out = Vec::with_capacity(rows.len());
                            for r in rows {
                                let plain = nat_py
                                    .get()
                                    .unseal_bytes_native(r.blob(0))
                                    .map_err(|m| SqlErr { code: -1, extended_code: -1, message: m })?;
                                let jv = parse_json_val_relaxed(&plain)
                                    .map_err(|m| SqlErr { code: -1, extended_code: -1, message: m })?;
                                events_out.push(jv);
                            }
                            return Ok(Some((bid, events_out)));
                        }
                        let batch_id = new_uuid_v4()
                            .map_err(|e| SqlErr { code: -1, extended_code: -1, message: e.to_string() })?;
                        let rows = tx.query_all(
                            "SELECT id, blob FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100",
                            &[],
                        )?;
                        let mut events_out = Vec::with_capacity(rows.len());
                        for r in rows {
                            let ident = r.i64(0);
                            let plain = nat_py
                                .get()
                                .unseal_bytes_native(r.blob(1))
                                .map_err(|m| SqlErr { code: -1, extended_code: -1, message: m })?;
                            let mut jv = parse_json_val_relaxed(&plain)
                                .map_err(|m| SqlErr { code: -1, extended_code: -1, message: m })?;
                            let needs_norm = jv
                                .get("subject")
                                .and_then(|s| s.as_str())
                                .is_some_and(is_legacy_subject);
                            if needs_norm {
                                if let Some(obj) = jv.as_object_mut() {
                                    obj.insert("subject".to_string(), JsonVal::Str(AGENT_APP_NAME.to_string()));
                                }
                                let new_blob = nat_py
                                    .get()
                                    .seal_bytes_native(&jv.to_json_bytes())
                                    .map_err(|m| SqlErr { code: -1, extended_code: -1, message: m })?;
                                tx.execute(
                                    "UPDATE queued SET blob=?1 WHERE id=?2",
                                    &[SqlParam::Blob(&new_blob), SqlParam::Int(ident)],
                                )?;
                            }
                            events_out.push(jv);
                        }
                        tx.execute(
                            "UPDATE queued SET batch_id=?1 WHERE id IN (SELECT id FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100)",
                            &[SqlParam::Str(&batch_id)],
                        )?;
                        Ok(Some((batch_id, events_out)))
                    })
                    .map_err(|e| e.to_string())
                })
                .map_err(PyOSError::new_err)?;
            return match batch_res {
                None => Ok(py.None()),
                Some((bid, evs)) => {
                    let list = PyList::empty(py);
                    for ev in evs {
                        list.append(ev.to_py(py)?)?;
                    }
                    let out = PyDict::new(py);
                    out.set_item("batch_id", bid)?;
                    out.set_item("events", list)?;
                    Ok(out.into_any().unbind())
                }
            };
        }

        // Custom protector path (still uses persistent SqlConn!)
        let fetched = py
            .detach(|| -> Result<Option<(Option<String>, Vec<(i64, Vec<u8>)>)>, SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                conn.immediate_tx::<Option<(Option<String>, Vec<(i64, Vec<u8>)>)>, SqlErr, _>(|tx| {
                    tx.execute(
                        "DELETE FROM queued WHERE ts <= ?1 OR batch_id IN (SELECT batch_id FROM queued WHERE ts <= ?2)",
                        &[SqlParam::Int(cutoff), SqlParam::Int(cutoff)],
                    )?;
                    let head = tx.query_one("SELECT batch_id FROM queued ORDER BY id LIMIT 1", &[])?;
                    let Some(head_row) = head else {
                        return Ok(None);
                    };
                    if let Some(bid) = head_row.opt_string(0) {
                        let rows = tx.query_all(
                            "SELECT id, blob FROM queued WHERE batch_id=?1 ORDER BY id",
                            &[SqlParam::Str(&bid)],
                        )?;
                        let items = rows.into_iter().map(|r| (r.i64(0), r.blob(1).to_vec())).collect();
                        Ok(Some((Some(bid), items)))
                    } else {
                        let rows = tx.query_all(
                            "SELECT id, blob FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100",
                            &[],
                        )?;
                        let items = rows.into_iter().map(|r| (r.i64(0), r.blob(1).to_vec())).collect();
                        Ok(Some((None, items)))
                    }
                })
            })
            .map_err(|e| PyOSError::new_err(e.to_string()))?;

        let Some((existing_bid, rows)) = fetched else {
            return Ok(py.None());
        };
        let events_py = PyList::empty(py);
        if let Some(bid) = existing_bid {
            for (_, blob) in rows {
                events_py.append(store_unseal(py, slf, PyBytes::new(py, &blob).as_any())?)?;
            }
            let out = PyDict::new(py);
            out.set_item("batch_id", bid)?;
            out.set_item("events", events_py)?;
            return Ok(out.into_any().unbind());
        }
        let batch_id = new_uuid_v4()?;
        let mut updates: Vec<(i64, Vec<u8>)> = Vec::new();
        for (ident, blob) in rows {
            let val_obj = store_unseal(py, slf, PyBytes::new(py, &blob).as_any())?;
            let val = val_obj.bind(py);
            let subj: String = val.get_item("subject")?.extract()?;
            if is_legacy_subject(&subj) {
                val.set_item("subject", AGENT_APP_NAME)?;
                let ev_cls = cached_event_cls(py)?;
                let validated = ev_cls.call_method1("model_validate", (val,))?;
                let dk = PyDict::new(py);
                dk.set_item("mode", "json")?;
                let dumped = validated.call_method("model_dump", (), Some(&dk))?;
                let new_blob = store_seal(py, slf, &dumped)?;
                updates.push((ident, extract_bytes_like(new_blob.bind(py))?));
            }
            events_py.append(val)?;
        }
        let bid_clone = batch_id.clone();
        py.detach(|| -> Result<(), SqlErr> {
            let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.immediate_tx::<_, SqlErr, _>(|tx| {
                for (ident, nb) in &updates {
                    tx.execute(
                        "UPDATE queued SET blob=?1 WHERE id=?2",
                        &[SqlParam::Blob(nb), SqlParam::Int(*ident)],
                    )?;
                }
                tx.execute(
                    "UPDATE queued SET batch_id=?1 WHERE id IN (SELECT id FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100)",
                    &[SqlParam::Str(&bid_clone)],
                )?;
                Ok(())
            })
        })
        .map_err(|e| PyOSError::new_err(e.to_string()))?;
        let out = PyDict::new(py);
        out.set_item("batch_id", batch_id)?;
        out.set_item("events", events_py)?;
        return Ok(out.into_any().unbind());
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
pub fn store_ack(py: Python<'_>, slf: &Bound<'_, PyAny>, batch_id: &str) -> PyResult<()> {
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        let bid = batch_id.to_string();
        return py
            .detach(|| -> Result<(), SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                conn.immediate_tx::<_, SqlErr, _>(|tx| {
                    tx.execute("DELETE FROM queued WHERE batch_id=?1", &[SqlParam::Str(&bid)])?;
                    Ok(())
                })
            })
            .map_err(|e| PyOSError::new_err(e.to_string()));
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
#[pyo3(signature = (slf, pending=None))]
pub fn store_clear(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    pending: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let pend_opt = pending.filter(|p| !p.is_none() && p.is_truthy().unwrap_or(false));
    let keep_proof = match pend_opt {
        Some(p) => dict_get_bool(p, "retired_proof", false)?,
        None => false,
    };
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        let sealed_pending: Option<Vec<u8>> = match pend_opt {
            Some(p) => {
                let s = store_seal(py, slf, p)?;
                Some(extract_bytes_like(s.bind(py))?)
            }
            None => None,
        };
        let pub_proof = nat_py.get().publish_removal_proof;
        let dir_pb = nat_py.get().dir_path.clone();
        return py
            .detach(|| -> Result<(), SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                conn.immediate_tx::<_, SqlErr, _>(|tx| {
                    tx.execute("DELETE FROM queued", &[])?;
                    tx.execute("DELETE FROM agent_state", &[])?;
                    tx.execute("DELETE FROM quota_state", &[])?;
                    if let Some(ref blob) = sealed_pending {
                        tx.execute(
                            "INSERT INTO agent_state VALUES (1, ?1)",
                            &[SqlParam::Blob(blob)],
                        )?;
                    }
                    Ok(())
                })?;
                if pub_proof && !keep_proof {
                    for name in ["removal-proof.dpapi", "removal-proof.pending"] {
                        let _ = std::fs::remove_file(dir_pb.join(name));
                    }
                }
                let _ = conn.exec_batch("PRAGMA wal_checkpoint(TRUNCATE)");
                Ok(())
            })
            .map_err(|e| PyOSError::new_err(e.to_string()));
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
pub fn store_read_quota(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        let blob_opt: Option<Vec<u8>> = py
            .detach(|| -> Result<Option<Vec<u8>>, SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                Ok(conn
                    .query_one("SELECT blob FROM quota_state WHERE singleton=1", &[])?
                    .map(|r| r.blob(0).to_vec()))
            })
            .map_err(|e| PyOSError::new_err(e.to_string()))?;
        let Some(blob) = blob_opt else {
            return Ok(PyDict::new(py).into_any().unbind());
        };
        #[cfg(windows)]
        if nat_py.get().use_native_dpapi {
            let jval = py
                .detach(|| {
                    let plain = nat_py.get().unseal_bytes_native(&blob)?;
                    parse_json_val_relaxed(&plain)
                })
                .map_err(PyOSError::new_err)?;
            return jval.to_py(py);
        }
        return store_unseal(py, slf, PyBytes::new(py, &blob).as_any());
    }
    Ok(PyDict::new(py).into_any().unbind())
}

#[pyfunction]
pub fn store_write_quota(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let jval = JsonVal::from_py(value)?;
    if let Some(nat) = get_native_store(slf) {
        let nat_py = nat.unbind();
        let sealed_vec: Vec<u8> = {
            #[cfg(windows)]
            if nat_py.get().use_native_dpapi {
                py.detach(|| {
                    let raw = jval.to_json_bytes();
                    nat_py.get().seal_bytes_native(&raw)
                })
                .map_err(PyOSError::new_err)?
            } else {
                let raw = py.detach(|| jval.to_json_bytes());
                let protected = slf
                    .getattr("protector")?
                    .call_method1("protect", (PyBytes::new(py, &raw),))?;
                extract_bytes_like(&protected)?
            }
            #[cfg(not(windows))]
            {
                let raw = py.detach(|| jval.to_json_bytes());
                let protected = slf
                    .getattr("protector")?
                    .call_method1("protect", (PyBytes::new(py, &raw),))?;
                extract_bytes_like(&protected)?
            }
        };
        return py
            .detach(|| -> Result<(), SqlErr> {
                let mut conn = nat_py.get().conn.lock().unwrap_or_else(|e| e.into_inner());
                conn.immediate_tx::<_, SqlErr, _>(|tx| {
                    tx.execute(
                        "INSERT INTO quota_state VALUES (1, ?1) ON CONFLICT(singleton) DO UPDATE SET blob=excluded.blob",
                        &[SqlParam::Blob(&sealed_vec)],
                    )?;
                    Ok(())
                })
            })
            .map_err(|e| PyOSError::new_err(e.to_string()));
    }
    Err(PyOSError::new_err("Store not initialized"))
}

#[pyfunction]
pub fn bs_noop(py: Python<'_>) -> Py<PyAny> {
    py.None()
}

#[pyfunction]
#[pyo3(signature = (slf, upstream, decide, blocked, queried=None))]
pub fn dns_proxy_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    upstream: &Bound<'_, PyAny>,
    decide: &Bound<'_, PyAny>,
    blocked: &Bound<'_, PyAny>,
    queried: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    slf.setattr("upstream", upstream)?;
    slf.setattr("decide", decide)?;
    slf.setattr("blocked", blocked)?;
    slf.setattr("queried", queried.map(|q| q.clone().unbind()).unwrap_or_else(|| py.None()))?;
    slf.setattr("_ogk_native_dns_proxy", true)?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, catalog, service_domain=None))]
pub fn fp_domain_filter_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    catalog: &Bound<'_, PyAny>,
    service_domain: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    slf.setattr("catalog", catalog)?;
    let svc_opt: Option<String> = match service_domain {
        Some(s) if !s.is_none() => Some(s.extract()?),
        _ => None,
    };
    slf.setattr(
        "service_domain",
        service_domain
            .map(|s| s.clone().unbind())
            .unwrap_or_else(|| py.None()),
    )?;
    let mut cat_map = HashMap::new();
    if let Ok(d) = catalog.cast::<PyDict>() {
        cat_map.reserve(d.len());
        for (k, v) in d.iter() {
            if let (Ok(ks), Ok(vs)) = (k.extract::<String>(), v.extract::<String>()) {
                cat_map.insert(ks, vs);
            }
        }
    }
    slf.setattr(
        "_native",
        Py::new(
            py,
            NativeDomainFilter {
                catalog: cat_map,
                service_domain: svc_opt,
            },
        )?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_name_and_suffixes_and_notices() {
        assert!(is_valid_app_name("chrome.exe"));
        assert!(!is_valid_app_name("chrome.EXE"));
        assert!(!is_valid_app_name("a/b.exe"));
        assert_eq!(
            fp_suffixes("a.b.example.com"),
            vec!["a.b.example.com", "b.example.com", "example.com"]
        );
        assert!(notices_friendly_notice("Còn 5 phút.").contains("bố mẹ đặt"));
    }
}
