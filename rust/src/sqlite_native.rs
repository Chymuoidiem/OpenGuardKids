//! Zero-dependency native SQLite C-API binding over the in-process `sqlite3.dll`.
//!
//! Uses the exact same SQLite 3.50+ binary loaded by Python's `_sqlite3` so WAL,
//! busy locking, and schema state remain 100% unified with SQLAlchemy / Alembic
//! while running queries and `BEGIN IMMEDIATE` transactions completely outside
//! the Python GIL (`py.detach`).

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use std::collections::HashMap;
use std::ffi::{c_char, c_double, c_int, c_void, CStr, CString};
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

// SQLite result & flag constants
pub const SQLITE_OK: c_int = 0;
pub const SQLITE_BUSY: c_int = 5;
pub const SQLITE_LOCKED: c_int = 6;
pub const SQLITE_CONSTRAINT: c_int = 19;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;

pub const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
pub const SQLITE_OPEN_NOMUTEX: c_int = 0x0000_8000;
pub const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

pub const SQLITE_INTEGER: c_int = 1;
pub const SQLITE_FLOAT: c_int = 2;
pub const SQLITE_TEXT: c_int = 3;
pub const SQLITE_BLOB: c_int = 4;
pub const SQLITE_NULL: c_int = 5;

#[repr(C)]
pub struct Sqlite3 {
    _priv: [u8; 0],
}

#[repr(C)]
pub struct Sqlite3Stmt {
    _priv: [u8; 0],
}

type DestructorFn = isize;
const SQLITE_TRANSIENT: isize = -1;

struct SqliteApi {
    open_v2: unsafe extern "C" fn(*const c_char, *mut *mut Sqlite3, c_int, *const c_char) -> c_int,
    close_v2: unsafe extern "C" fn(*mut Sqlite3) -> c_int,
    exec: unsafe extern "C" fn(
        *mut Sqlite3,
        *const c_char,
        *mut c_void,
        *mut c_void,
        *mut *mut c_char,
    ) -> c_int,
    busy_timeout: unsafe extern "C" fn(*mut Sqlite3, c_int) -> c_int,
    extended_result_codes: unsafe extern "C" fn(*mut Sqlite3, c_int) -> c_int,
    get_autocommit: unsafe extern "C" fn(*mut Sqlite3) -> c_int,
    prepare_v2: unsafe extern "C" fn(
        *mut Sqlite3,
        *const c_char,
        c_int,
        *mut *mut Sqlite3Stmt,
        *mut *const c_char,
    ) -> c_int,
    finalize: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    reset: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    clear_bindings: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    step: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    bind_null: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    bind_int64: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, i64) -> c_int,
    bind_double: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, c_double) -> c_int,
    bind_text:
        unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, *const c_char, c_int, DestructorFn) -> c_int,
    bind_blob:
        unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, *const c_void, c_int, DestructorFn) -> c_int,
    column_count: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    column_type: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    column_int64: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> i64,
    column_double: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_double,
    column_text: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const u8,
    column_bytes: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    column_blob: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const c_void,
    changes: unsafe extern "C" fn(*mut Sqlite3) -> c_int,
    errcode: unsafe extern "C" fn(*mut Sqlite3) -> c_int,
    extended_errcode: unsafe extern "C" fn(*mut Sqlite3) -> c_int,
    errmsg: unsafe extern "C" fn(*mut Sqlite3) -> *const c_char,
    free: unsafe extern "C" fn(*mut c_void),
}

unsafe impl Send for SqliteApi {}
unsafe impl Sync for SqliteApi {}

static SQLITE_API: OnceLock<Result<SqliteApi, String>> = OnceLock::new();
static EXTRA_SQLITE_DLL_PATH: OnceLock<String> = OnceLock::new();

/// Ensure Python's `_sqlite3` DLL is mapped in-process (called once while holding GIL).
pub fn ensure_sqlite_loaded(py: Python<'_>) {
    if SQLITE_API.get().is_some() {
        return;
    }
    if EXTRA_SQLITE_DLL_PATH.get().is_none() {
        let _ = py.import("_sqlite3");
        if let Ok(sys) = py.import("sys") {
            if let Ok(bp) = sys.getattr("base_prefix").and_then(|v| v.extract::<String>()) {
                let cand = format!("{bp}\\DLLs\\sqlite3.dll");
                let _ = EXTRA_SQLITE_DLL_PATH.set(cand);
            }
        }
    }
}

#[cfg(windows)]
fn load_sqlite_api() -> Result<SqliteApi, String> {
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LoadLibraryW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let mut module = unsafe { GetModuleHandleW(wide("sqlite3.dll").as_ptr()) };
    if module.is_null() {
        module = unsafe { LoadLibraryW(wide("sqlite3.dll").as_ptr()) };
    }
    if module.is_null() {
        if let Some(p) = EXTRA_SQLITE_DLL_PATH.get() {
            module = unsafe { LoadLibraryW(wide(p).as_ptr()) };
        }
    }
    if module.is_null() {
        // Fallback for standalone `cargo test` outside Python: probe common uv/Python paths.
        if let Ok(appdata) = std::env::var("APPDATA") {
            let uv_root = std::path::PathBuf::from(appdata).join("uv").join("python");
            if let Ok(entries) = std::fs::read_dir(&uv_root) {
                for ent in entries.flatten() {
                    let dll = ent.path().join("DLLs").join("sqlite3.dll");
                    if dll.is_file() {
                        if let Some(s) = dll.to_str() {
                            module = unsafe { LoadLibraryW(wide(s).as_ptr()) };
                            if !module.is_null() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    if module.is_null() {
        return Err("Failed to load sqlite3.dll".to_string());
    }

    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            let ptr = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
            match ptr {
                Some(f) => unsafe { std::mem::transmute::<_, $ty>(f) },
                None => return Err(format!("Missing sqlite3 symbol: {}", $name)),
            }
        }};
    }

    let init_fn: unsafe extern "C" fn() -> c_int = sym!("sqlite3_initialize", _);
    let init_rc = unsafe { init_fn() };
    if init_rc != SQLITE_OK {
        return Err(format!("sqlite3_initialize failed with rc={init_rc}"));
    }

    Ok(SqliteApi {
        open_v2: sym!("sqlite3_open_v2", _),
        close_v2: sym!("sqlite3_close_v2", _),
        exec: sym!("sqlite3_exec", _),
        busy_timeout: sym!("sqlite3_busy_timeout", _),
        extended_result_codes: sym!("sqlite3_extended_result_codes", _),
        get_autocommit: sym!("sqlite3_get_autocommit", _),
        prepare_v2: sym!("sqlite3_prepare_v2", _),
        finalize: sym!("sqlite3_finalize", _),
        reset: sym!("sqlite3_reset", _),
        clear_bindings: sym!("sqlite3_clear_bindings", _),
        step: sym!("sqlite3_step", _),
        bind_null: sym!("sqlite3_bind_null", _),
        bind_int64: sym!("sqlite3_bind_int64", _),
        bind_double: sym!("sqlite3_bind_double", _),
        bind_text: sym!("sqlite3_bind_text", _),
        bind_blob: sym!("sqlite3_bind_blob", _),
        column_count: sym!("sqlite3_column_count", _),
        column_type: sym!("sqlite3_column_type", _),
        column_int64: sym!("sqlite3_column_int64", _),
        column_double: sym!("sqlite3_column_double", _),
        column_text: sym!("sqlite3_column_text", _),
        column_bytes: sym!("sqlite3_column_bytes", _),
        column_blob: sym!("sqlite3_column_blob", _),
        changes: sym!("sqlite3_changes", _),
        errcode: sym!("sqlite3_errcode", _),
        extended_errcode: sym!("sqlite3_extended_errcode", _),
        errmsg: sym!("sqlite3_errmsg", _),
        free: sym!("sqlite3_free", _),
    })
}

#[cfg(not(windows))]
fn load_sqlite_api() -> Result<SqliteApi, String> {
    Err("Native sqlite3.dll loader is Windows-only".to_string())
}

fn api() -> Result<&'static SqliteApi, SqlErr> {
    let res = SQLITE_API.get_or_init(load_sqlite_api);
    match res {
        Ok(a) => Ok(a),
        Err(msg) => Err(SqlErr {
            code: -1,
            extended_code: -1,
            message: msg.clone(),
        }),
    }
}

#[derive(Debug, Clone)]
pub struct SqlErr {
    pub code: i32,
    pub extended_code: i32,
    pub message: String,
}

impl SqlErr {
    #[inline]
    pub fn is_busy(&self) -> bool {
        let base = self.code & 0xff;
        base == SQLITE_BUSY || base == SQLITE_LOCKED
    }

    #[inline]
    pub fn is_constraint(&self) -> bool {
        (self.code & 0xff) == SQLITE_CONSTRAINT
    }
}

impl std::fmt::Display for SqlErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SQLite error ({}/{}): {}", self.code, self.extended_code, self.message)
    }
}

impl std::error::Error for SqlErr {}

impl From<SqlErr> for PyErr {
    fn from(err: SqlErr) -> Self {
        PyRuntimeError::new_err(err.to_string())
    }
}

#[derive(Debug, Clone)]
pub enum SqlParam<'a> {
    Null,
    Int(i64),
    Float(f64),
    Str(&'a str),
    Blob(&'a [u8]),
}

impl<'a> From<i64> for SqlParam<'a> {
    #[inline]
    fn from(v: i64) -> Self {
        SqlParam::Int(v)
    }
}

impl<'a> From<i32> for SqlParam<'a> {
    #[inline]
    fn from(v: i32) -> Self {
        SqlParam::Int(v as i64)
    }
}

impl<'a> From<bool> for SqlParam<'a> {
    #[inline]
    fn from(v: bool) -> Self {
        SqlParam::Int(if v { 1 } else { 0 })
    }
}

impl<'a> From<f64> for SqlParam<'a> {
    #[inline]
    fn from(v: f64) -> Self {
        SqlParam::Float(v)
    }
}

impl<'a> From<&'a str> for SqlParam<'a> {
    #[inline]
    fn from(v: &'a str) -> Self {
        SqlParam::Str(v)
    }
}

impl<'a> From<&'a String> for SqlParam<'a> {
    #[inline]
    fn from(v: &'a String) -> Self {
        SqlParam::Str(v.as_str())
    }
}

impl<'a> From<&'a [u8]> for SqlParam<'a> {
    #[inline]
    fn from(v: &'a [u8]) -> Self {
        SqlParam::Blob(v)
    }
}

impl<'a> From<Option<i64>> for SqlParam<'a> {
    #[inline]
    fn from(v: Option<i64>) -> Self {
        match v {
            Some(n) => SqlParam::Int(n),
            None => SqlParam::Null,
        }
    }
}

impl<'a> From<Option<&'a str>> for SqlParam<'a> {
    #[inline]
    fn from(v: Option<&'a str>) -> Self {
        match v {
            Some(s) => SqlParam::Str(s),
            None => SqlParam::Null,
        }
    }
}

impl<'a> From<Option<&'a [u8]>> for SqlParam<'a> {
    #[inline]
    fn from(v: Option<&'a [u8]>) -> Self {
        match v {
            Some(b) => SqlParam::Blob(b),
            None => SqlParam::Null,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SqlVal {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlVal {
    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self, SqlVal::Null)
    }

    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SqlVal::Int(n) => Some(*n),
            _ => None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            SqlVal::Float(f) => Some(*f),
            SqlVal::Int(n) => Some(*n as f64),
            _ => None,
        }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            SqlVal::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_blob(&self) -> Option<&[u8]> {
        match self {
            SqlVal::Blob(b) => Some(b.as_slice()),
            SqlVal::Text(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_bool(&self) -> bool {
        match self {
            SqlVal::Int(n) => *n != 0,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SqlRow {
    pub cols: Vec<SqlVal>,
}

impl SqlRow {
    #[inline]
    pub fn get(&self, idx: usize) -> &SqlVal {
        &self.cols[idx]
    }

    #[inline]
    pub fn i64(&self, idx: usize) -> i64 {
        self.cols[idx].as_i64().unwrap_or(0)
    }

    #[inline]
    pub fn i64_at(&self, idx: usize) -> i64 {
        self.i64(idx)
    }

    #[inline]
    pub fn opt_i64(&self, idx: usize) -> Option<i64> {
        self.cols[idx].as_i64()
    }

    #[inline]
    pub fn str(&self, idx: usize) -> &str {
        self.cols[idx].as_str().unwrap_or("")
    }

    #[inline]
    pub fn str_at(&self, idx: usize) -> &str {
        self.str(idx)
    }

    #[inline]
    pub fn opt_str(&self, idx: usize) -> Option<&str> {
        self.cols[idx].as_str()
    }

    #[inline]
    pub fn opt_string(&self, idx: usize) -> Option<String> {
        self.cols[idx].as_str().map(|s| s.to_string())
    }

    #[inline]
    pub fn blob(&self, idx: usize) -> &[u8] {
        self.cols[idx].as_blob().unwrap_or(&[])
    }

    #[inline]
    pub fn blob_at(&self, idx: usize) -> &[u8] {
        self.blob(idx)
    }

    #[inline]
    pub fn opt_blob(&self, idx: usize) -> Option<&[u8]> {
        self.cols[idx].as_blob()
    }

    #[inline]
    pub fn bool(&self, idx: usize) -> bool {
        self.cols[idx].as_bool()
    }
}

/// Safe wrapper over a single `sqlite3*` handle with prepared statement cache.
pub struct SqlConn {
    db: *mut Sqlite3,
    stmts: HashMap<&'static str, *mut Sqlite3Stmt>,
    api: &'static SqliteApi,
}

// Each SqlConn is owned by one caller or guarded by a Mutex in NativeDbPool.
unsafe impl Send for SqlConn {}

impl Drop for SqlConn {
    fn drop(&mut self) {
        for (_, stmt) in self.stmts.drain() {
            unsafe {
                (self.api.finalize)(stmt);
            }
        }
        if !self.db.is_null() {
            unsafe {
                (self.api.close_v2)(self.db);
            }
            self.db = ptr::null_mut();
        }
    }
}

impl SqlConn {
    pub fn open(path: &str) -> Result<Self, SqlErr> {
        let api = api()?;
        let c_path = CString::new(path).map_err(|_| SqlErr {
            code: -1,
            extended_code: -1,
            message: "Database path contains interior NUL byte".to_string(),
        })?;
        let mut db: *mut Sqlite3 = ptr::null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX;
        let rc = unsafe { (api.open_v2)(c_path.as_ptr(), &mut db, flags, ptr::null()) };
        if rc != SQLITE_OK || db.is_null() {
            let msg = if !db.is_null() {
                let m = unsafe {
                    let p = (api.errmsg)(db);
                    if p.is_null() {
                        "sqlite3_open_v2 failed".to_string()
                    } else {
                        CStr::from_ptr(p).to_string_lossy().into_owned()
                    }
                };
                unsafe {
                    (api.close_v2)(db);
                }
                m
            } else {
                "sqlite3_open_v2 failed".to_string()
            };
            return Err(SqlErr {
                code: rc,
                extended_code: rc,
                message: msg,
            });
        }
        unsafe {
            (api.extended_result_codes)(db, 1);
            (api.busy_timeout)(db, 5000);
        }
        let conn = Self {
            db,
            stmts: HashMap::with_capacity(64),
            api,
        };
        // Match server/app/db.py + agent/storage.py PRAGMAs (synchronous=NORMAL for WAL speed + secure_delete=ON per NT4/D44).
        conn.exec_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA cache_size=-16384; PRAGMA busy_timeout=5000;",
        )?;
        Ok(conn)
    }

    fn last_error(&self, rc: c_int) -> SqlErr {
        let base = unsafe { (self.api.errcode)(self.db) };
        let ext = unsafe { (self.api.extended_errcode)(self.db) };
        let msg = unsafe {
            let p = (self.api.errmsg)(self.db);
            if p.is_null() {
                format!("sqlite error {rc}")
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        SqlErr {
            code: if base != 0 { base } else { rc },
            extended_code: if ext != 0 { ext } else { rc },
            message: msg,
        }
    }

    #[inline]
    pub fn is_autocommit(&self) -> bool {
        unsafe { (self.api.get_autocommit)(self.db) != 0 }
    }

    pub fn exec_batch(&self, sql: &str) -> Result<(), SqlErr> {
        let c_sql = CString::new(sql).map_err(|_| SqlErr {
            code: -1,
            extended_code: -1,
            message: "SQL contains interior NUL".to_string(),
        })?;
        let mut errmsg: *mut c_char = ptr::null_mut();
        let rc = unsafe {
            (self.api.exec)(
                self.db,
                c_sql.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut errmsg,
            )
        };
        if rc != SQLITE_OK {
            let msg = if !errmsg.is_null() {
                let s = unsafe { CStr::from_ptr(errmsg).to_string_lossy().into_owned() };
                unsafe {
                    (self.api.free)(errmsg as *mut c_void);
                }
                s
            } else {
                self.last_error(rc).message
            };
            let ext = unsafe { (self.api.extended_errcode)(self.db) };
            return Err(SqlErr {
                code: rc,
                extended_code: ext,
                message: msg,
            });
        }
        Ok(())
    }

    fn prepare_cached(&mut self, sql: &'static str) -> Result<*mut Sqlite3Stmt, SqlErr> {
        if let Some(&stmt) = self.stmts.get(sql) {
            unsafe {
                (self.api.reset)(stmt);
                (self.api.clear_bindings)(stmt);
            }
            return Ok(stmt);
        }
        let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.db,
                sql.as_ptr() as *const c_char,
                sql.len() as c_int,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(self.last_error(rc));
        }
        self.stmts.insert(sql, stmt);
        Ok(stmt)
    }

    fn bind_params(&self, stmt: *mut Sqlite3Stmt, params: &[SqlParam<'_>]) -> Result<(), SqlErr> {
        for (i, p) in params.iter().enumerate() {
            let idx = (i + 1) as c_int;
            let rc = match p {
                SqlParam::Null => unsafe { (self.api.bind_null)(stmt, idx) },
                SqlParam::Int(n) => unsafe { (self.api.bind_int64)(stmt, idx, *n) },
                SqlParam::Float(f) => unsafe { (self.api.bind_double)(stmt, idx, *f) },
                SqlParam::Str(s) => unsafe {
                    (self.api.bind_text)(
                        stmt,
                        idx,
                        s.as_ptr() as *const c_char,
                        s.len() as c_int,
                        SQLITE_TRANSIENT,
                    )
                },
                SqlParam::Blob(b) => unsafe {
                    let ptr_b = if b.is_empty() {
                        b"".as_ptr() as *const c_void
                    } else {
                        b.as_ptr() as *const c_void
                    };
                    (self.api.bind_blob)(stmt, idx, ptr_b, b.len() as c_int, SQLITE_TRANSIENT)
                },
            };
            if rc != SQLITE_OK {
                return Err(self.last_error(rc));
            }
        }
        Ok(())
    }

    fn read_row(&self, stmt: *mut Sqlite3Stmt, col_count: c_int) -> SqlRow {
        let mut cols = Vec::with_capacity(col_count as usize);
        for c in 0..col_count {
            let ty = unsafe { (self.api.column_type)(stmt, c) };
            let val = match ty {
                SQLITE_NULL => SqlVal::Null,
                SQLITE_INTEGER => SqlVal::Int(unsafe { (self.api.column_int64)(stmt, c) }),
                SQLITE_FLOAT => SqlVal::Float(unsafe { (self.api.column_double)(stmt, c) }),
                SQLITE_TEXT => {
                    let ptr_t = unsafe { (self.api.column_text)(stmt, c) };
                    let len = unsafe { (self.api.column_bytes)(stmt, c) } as usize;
                    if ptr_t.is_null() || len == 0 {
                        SqlVal::Text(String::new())
                    } else {
                        let slice = unsafe { std::slice::from_raw_parts(ptr_t, len) };
                        SqlVal::Text(String::from_utf8_lossy(slice).into_owned())
                    }
                }
                SQLITE_BLOB => {
                    let ptr_b = unsafe { (self.api.column_blob)(stmt, c) } as *const u8;
                    let len = unsafe { (self.api.column_bytes)(stmt, c) } as usize;
                    if ptr_b.is_null() || len == 0 {
                        SqlVal::Blob(Vec::new())
                    } else {
                        let slice = unsafe { std::slice::from_raw_parts(ptr_b, len) };
                        SqlVal::Blob(slice.to_vec())
                    }
                }
                _ => SqlVal::Null,
            };
            cols.push(val);
        }
        SqlRow { cols }
    }

    /// Execute a cached DML statement (`INSERT`, `UPDATE`, `DELETE`) and return affected row count.
    pub fn execute(&mut self, sql: &'static str, params: &[SqlParam<'_>]) -> Result<usize, SqlErr> {
        let stmt = self.prepare_cached(sql)?;
        self.bind_params(stmt, params)?;
        let rc = unsafe { (self.api.step)(stmt) };
        unsafe {
            (self.api.reset)(stmt);
        }
        if rc != SQLITE_DONE && rc != SQLITE_ROW {
            return Err(self.last_error(rc));
        }
        Ok(unsafe { (self.api.changes)(self.db).max(0) as usize })
    }

    /// Execute a cached `SELECT` query and return all rows.
    pub fn query_all(
        &mut self,
        sql: &'static str,
        params: &[SqlParam<'_>],
    ) -> Result<Vec<SqlRow>, SqlErr> {
        let stmt = self.prepare_cached(sql)?;
        self.bind_params(stmt, params)?;
        let col_count = unsafe { (self.api.column_count)(stmt) };
        let mut rows = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(stmt) };
            match rc {
                SQLITE_ROW => rows.push(self.read_row(stmt, col_count)),
                SQLITE_DONE => break,
                _ => {
                    unsafe {
                        (self.api.reset)(stmt);
                    }
                    return Err(self.last_error(rc));
                }
            }
        }
        unsafe {
            (self.api.reset)(stmt);
        }
        Ok(rows)
    }

    /// Execute a dynamic (uncached) `SELECT` query with parameters (for dynamic `IN (...)` / filters).
    pub fn query_dynamic(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
    ) -> Result<Vec<SqlRow>, SqlErr> {
        self.query_all_dynamic(sql, params)
    }

    /// Execute a dynamic (uncached) `SELECT` query with parameters (for dynamic `IN (...)` / filters).
    pub fn query_all_dynamic(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
    ) -> Result<Vec<SqlRow>, SqlErr> {
        let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.db,
                sql.as_ptr() as *const c_char,
                sql.len() as c_int,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(self.last_error(rc));
        }
        let run = (|| -> Result<Vec<SqlRow>, SqlErr> {
            self.bind_params(stmt, params)?;
            let col_count = unsafe { (self.api.column_count)(stmt) };
            let mut rows = Vec::new();
            loop {
                let step_rc = unsafe { (self.api.step)(stmt) };
                match step_rc {
                    SQLITE_ROW => rows.push(self.read_row(stmt, col_count)),
                    SQLITE_DONE => break,
                    _ => return Err(self.last_error(step_rc)),
                }
            }
            Ok(rows)
        })();
        unsafe {
            (self.api.finalize)(stmt);
        }
        run
    }

    /// Execute a dynamic (uncached) DML statement with parameters.
    pub fn execute_dynamic(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<usize, SqlErr> {
        let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.db,
                sql.as_ptr() as *const c_char,
                sql.len() as c_int,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(self.last_error(rc));
        }
        let run = (|| -> Result<usize, SqlErr> {
            self.bind_params(stmt, params)?;
            let step_rc = unsafe { (self.api.step)(stmt) };
            if step_rc != SQLITE_DONE && step_rc != SQLITE_ROW {
                return Err(self.last_error(step_rc));
            }
            Ok(unsafe { (self.api.changes)(self.db).max(0) as usize })
        })();
        unsafe {
            (self.api.finalize)(stmt);
        }
        run
    }

    /// Execute a cached `SELECT` query and return the first row, if any.
    pub fn query_one(
        &mut self,
        sql: &'static str,
        params: &[SqlParam<'_>],
    ) -> Result<Option<SqlRow>, SqlErr> {
        let stmt = self.prepare_cached(sql)?;
        self.bind_params(stmt, params)?;
        let col_count = unsafe { (self.api.column_count)(stmt) };
        let rc = unsafe { (self.api.step)(stmt) };
        let res = match rc {
            SQLITE_ROW => Ok(Some(self.read_row(stmt, col_count))),
            SQLITE_DONE => Ok(None),
            _ => Err(self.last_error(rc)),
        };
        unsafe {
            (self.api.reset)(stmt);
        }
        res
    }

    /// Execute a cached query returning a single integer scalar.
    pub fn query_scalar_i64(
        &mut self,
        sql: &'static str,
        params: &[SqlParam<'_>],
    ) -> Result<Option<i64>, SqlErr> {
        Ok(self.query_one(sql, params)?.and_then(|r| r.opt_i64(0)))
    }

    /// Run `f` inside a `BEGIN IMMEDIATE` transaction with bounded retry on `SQLITE_BUSY`/`SQLITE_LOCKED`.
    pub fn immediate_tx<T, E, F>(&mut self, f: F) -> Result<T, E>
    where
        E: From<SqlErr>,
        F: FnOnce(&mut SqlConn) -> Result<T, E>,
    {
        for attempt in 0..40u32 {
            match self.exec_batch("BEGIN IMMEDIATE") {
                Ok(()) => break,
                Err(e) if e.is_busy() && attempt < 39 => {
                    let wait_ms = ((attempt as u64) + 1).min(25) * 2;
                    std::thread::sleep(Duration::from_millis(wait_ms));
                    continue;
                }
                Err(e) => return Err(E::from(e)),
            }
        }
        match f(self) {
            Ok(val) => {
                if let Err(e) = self.exec_batch("COMMIT") {
                    let _ = self.exec_batch("ROLLBACK");
                    return Err(E::from(e));
                }
                Ok(val)
            }
            Err(err) => {
                if !self.is_autocommit() {
                    let _ = self.exec_batch("ROLLBACK");
                }
                Err(err)
            }
        }
    }

    /// Run a read-only snapshot cleanly (`BEGIN DEFERRED` or autocommit).
    pub fn read_tx<T, E, F>(&mut self, f: F) -> Result<T, E>
    where
        E: From<SqlErr>,
        F: FnOnce(&mut SqlConn) -> Result<T, E>,
    {
        if let Err(e) = self.exec_batch("BEGIN DEFERRED") {
            return Err(E::from(e));
        }
        let res = f(self);
        if !self.is_autocommit() {
            let _ = self.exec_batch("ROLLBACK");
        }
        res
    }
}

/// Normalize SQLAlchemy `sqlite:///...` URL to a filesystem path accepted by `sqlite3_open_v2`.
pub fn sqlite_path_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("sqlite:///") {
        if rest.is_empty() || rest == ":memory:" {
            return None;
        }
        // On Windows, SQLAlchemy URLs look like `sqlite:///C:/path/to/db.sqlite3`.
        return Some(rest.to_string());
    }
    if trimmed.starts_with("sqlite:") {
        return None;
    }
    if !trimmed.is_empty() && trimmed != ":memory:" {
        return Some(trimmed.to_string());
    }
    None
}

struct PoolInner {
    db_path: String,
    idle: Mutex<Vec<SqlConn>>,
    max_idle: usize,
}

pub struct PooledConn {
    pool: Arc<PoolInner>,
    conn: Option<SqlConn>,
}

impl std::ops::Deref for PooledConn {
    type Target = SqlConn;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("PooledConn missing inner conn")
    }
}

impl std::ops::DerefMut for PooledConn {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn.as_mut().expect("PooledConn missing inner conn")
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if !conn.is_autocommit() {
                let _ = conn.exec_batch("ROLLBACK");
            }
            if conn.is_autocommit() {
                if let Ok(mut guard) = self.pool.idle.lock() {
                    if guard.len() < self.pool.max_idle {
                        guard.push(conn);
                    }
                }
            }
        }
    }
}

#[pyclass]
#[derive(Clone)]
pub struct NativeDbPool {
    inner: Arc<PoolInner>,
}

impl NativeDbPool {
    pub fn from_path(db_path: String) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                db_path,
                idle: Mutex::new(Vec::with_capacity(8)),
                max_idle: 16,
            }),
        }
    }

    pub fn db_path(&self) -> &str {
        &self.inner.db_path
    }

    pub fn checkout(&self) -> Result<PooledConn, SqlErr> {
        let existing = {
            let mut guard = self.inner.idle.lock().unwrap_or_else(|e| e.into_inner());
            guard.pop()
        };
        let conn = match existing {
            Some(c) => c,
            None => SqlConn::open(&self.inner.db_path)?,
        };
        Ok(PooledConn {
            pool: Arc::clone(&self.inner),
            conn: Some(conn),
        })
    }

    pub fn close_all(&self) {
        if let Ok(mut guard) = self.inner.idle.lock() {
            guard.clear();
        }
    }
}

#[pyclass]
pub struct DisposeWrapper {
    pool: Arc<PoolInner>,
    orig: Py<PyAny>,
}

#[pymethods]
impl DisposeWrapper {
    #[pyo3(signature = (*args, **kwargs))]
    fn __call__(
        &self,
        py: Python<'_>,
        args: &Bound<'_, pyo3::types::PyTuple>,
        kwargs: Option<&Bound<'_, pyo3::types::PyDict>>,
    ) -> PyResult<Py<PyAny>> {
        let pool = Arc::clone(&self.pool);
        py.detach(move || {
            if let Ok(mut guard) = pool.idle.lock() {
                guard.clear();
            }
        });
        Ok(self.orig.bind(py).call(args, kwargs)?.unbind())
    }
}

#[pymethods]
impl NativeDbPool {
    #[new]
    pub fn py_new(py: Python<'_>, database_url: &str) -> PyResult<Self> {
        ensure_sqlite_loaded(py);
        let path = sqlite_path_from_url(database_url)
            .ok_or_else(|| PyRuntimeError::new_err("NativeDbPool requires a file-backed sqlite:/// URL"))?;
        Ok(Self::from_path(path))
    }

    pub fn close(&self, py: Python<'_>) {
        py.detach(|| self.close_all());
    }

    pub fn wrap_dispose(&self, py: Python<'_>, orig: Py<PyAny>) -> PyResult<Py<DisposeWrapper>> {
        Py::new(
            py,
            DisposeWrapper {
                pool: Arc::clone(&self.inner),
                orig,
            },
        )
    }

    #[getter]
    pub fn path(&self) -> &str {
        &self.inner.db_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn native_sqlite_crud_and_concurrent_immediate_tx() {
        let tmp = std::env::temp_dir().join(format!(
            "ogk_sqlite_native_test_{}.sqlite3",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let path_str = tmp.to_string_lossy().to_string();

        let pool = NativeDbPool::from_path(path_str.clone());
        {
            let conn = pool.checkout().expect("open sqlite3.dll");
            conn.exec_batch(
                "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
                 INSERT INTO kv (k, v) VALUES ('cnt', 0);",
            )
            .expect("create table");
        }

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = pool.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..25 {
                    let mut c = p.checkout().expect("checkout");
                    c.immediate_tx::<_, SqlErr, _>(|tx| {
                        let cur = tx
                            .query_scalar_i64("SELECT v FROM kv WHERE k = ?1", &[SqlParam::Str("cnt")])?
                            .unwrap_or(0);
                        tx.execute(
                            "UPDATE kv SET v = ?1 WHERE k = ?2",
                            &[SqlParam::Int(cur + 1), SqlParam::Str("cnt")],
                        )?;
                        Ok(())
                    })
                    .expect("tx");
                }
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }

        let mut check = pool.checkout().expect("checkout");
        let final_val = check
            .query_scalar_i64("SELECT v FROM kv WHERE k = ?1", &[SqlParam::Str("cnt")])
            .expect("query")
            .unwrap();
        assert_eq!(final_val, 100);
        drop(check);
        pool.close_all();

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(format!("{path_str}-wal"));
        let _ = std::fs::remove_file(format!("{path_str}-shm"));
    }
}
