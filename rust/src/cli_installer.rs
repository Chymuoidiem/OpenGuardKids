use base64::engine::general_purpose::STANDARD;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use pyo3::exceptions::{PyFileNotFoundError, PyOSError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

use crate::cli_launchers::{encode_ps16, nowin_flags, py_print, utf8_env};
use crate::json_jcs::{extract_bytes_like, parse_json_val_relaxed, JsonVal};
use crate::security::{ct_eq_bytes, sha256_bytes};

const VIRTUAL_ADAPTER_TAGS: [&str; 17] = [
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
    "nordlynx",
    "openvpn",
    "tap-",
    "tun",
    "wintun",
];

// ============================================================================
// Callback wrapper for install_child_agent.launch_gui
// ============================================================================

#[pyclass]
pub struct InstCmd {
    kind: String,
    payload: Py<PyAny>,
}

#[pymethods]
impl InstCmd {
    #[pyo3(signature = (*_args, **_kwargs))]
    fn __call__(
        &self,
        py: Python<'_>,
        _args: &Bound<'_, PyTuple>,
        _kwargs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyAny>> {
        let ctx = self.payload.bind(py);
        match self.kind.as_str() {
            "on_elevate" => {
                inst_gui_on_elevate(py, ctx)?;
                Ok(py.None())
            }
            "on_install_uv" => {
                inst_gui_on_install_uv(py, ctx)?;
                Ok(py.None())
            }
            "uv_worker" => {
                let d = ctx;
                let parent_ctx = d.get_item("ctx")?;
                let mod_obj = parent_ctx.get_item("mod")?;
                let py_str: String = d.get_item("py_str")?.extract()?;
                let path_cls = py.import("pathlib")?.getattr("Path")?;
                let res = mod_obj.call_method1("install_uv_with_python", (path_cls.call1((&py_str,))?,))?;
                let done_p = PyDict::new(py);
                done_p.set_item("ctx", &parent_ctx)?;
                done_p.set_item("py_str", py_str)?;
                done_p.set_item("code", res.get_item(0)?)?;
                done_p.set_item("out", res.get_item(1)?)?;
                let cb = Py::new(py, InstCmd { kind: "uv_done".to_string(), payload: done_p.into_any().unbind() })?;
                parent_ctx.get_item("root")?.call_method1("after", (0, cb))?;
                Ok(py.None())
            }
            "uv_done" => {
                let c = ctx.get_item("ctx")?;
                let st = c.get_item("state")?;
                if st.get_item("closing")?.is_truthy()? {
                    return Ok(py.None());
                }
                let out: String = ctx.get_item("out")?.extract()?;
                let code: i32 = ctx.get_item("code")?.extract()?;
                if !out.is_empty() {
                    inst_gui_log(&c, &out)?;
                }
                let root = c.get_item("root")?;
                if code == 0 {
                    let mod_obj = c.get_item("mod")?;
                    let py_d = PyDict::new(py);
                    py_d.set_item("path", ctx.get_item("py_str")?)?;
                    let uv_f = mod_obj.call_method1("find_uv_exe", (PyList::new(py, [py_d])?,))?;
                    if !uv_f.is_none() {
                        c.get_item("uv_var")?.call_method1("set", (uv_f.str()?,))?;
                    }
                    inst_gui_log(&c, "[OK] Đã cài xong uv.")?;
                    inst_gui_refresh_env(py, &c)?;
                } else {
                    let kw = PyDict::new(py);
                    kw.set_item("parent", root)?;
                    c.get_item("messagebox")?.getattr("showerror")?.call(("OpenGuard Kids", "Không cài được uv qua pip."), Some(&kw))?;
                }
                Ok(py.None())
            }
            "ps_worker" => {
                let p_ctx = ctx.get_item("ctx")?;
                let mod_obj = p_ctx.get_item("mod")?;
                let rkw = PyDict::new(py);
                rkw.set_item("cwd", mod_obj.getattr("ROOT")?)?;
                let res = mod_obj.getattr("run_ps_encoded")?.call((ctx.get_item("script")?,), Some(&rkw))?;
                let done_p = PyDict::new(py);
                done_p.set_item("ctx", &p_ctx)?;
                done_p.set_item("title", ctx.get_item("title")?)?;
                done_p.set_item("code", res.get_item(0)?)?;
                done_p.set_item("out", res.get_item(1)?)?;
                done_p.set_item("on_success", ctx.get_item("on_success")?)?;
                let cb = Py::new(py, InstCmd { kind: "ps_done".to_string(), payload: done_p.into_any().unbind() })?;
                p_ctx.get_item("root")?.call_method1("after", (0, cb))?;
                Ok(py.None())
            }
            "ps_done" => {
                let c = ctx.get_item("ctx")?;
                if c.get_item("state")?.get_item("closing")?.is_truthy()? {
                    return Ok(py.None());
                }
                let out: String = ctx.get_item("out")?.extract()?;
                let code: i32 = ctx.get_item("code")?.extract()?;
                let title: String = ctx.get_item("title")?.extract()?;
                if !out.is_empty() {
                    inst_gui_log(&c, &out)?;
                }
                if code == 0 {
                    inst_gui_log(&c, &format!("[OK] {title} hoàn tất."))?;
                    let ons = ctx.get_item("on_success")?;
                    if !ons.is_none() {
                        ons.call0()?;
                    }
                } else {
                    inst_gui_log(&c, &format!("[LOI] {title} thất bại (mã thoát {code})."))?;
                    let kw = PyDict::new(py);
                    kw.set_item("parent", c.get_item("root")?)?;
                    c.get_item("messagebox")?.getattr("showerror")?.call(
                        ("OpenGuard Kids", format!("{title} thất bại (mã {code}). Xem chi tiết trong nhật ký.")),
                        Some(&kw),
                    )?;
                }
                inst_gui_refresh_env(py, &c)?;
                Ok(py.None())
            }
            "check_worker" => {
                let p_ctx = ctx.get_item("ctx")?;
                let mod_obj = p_ctx.get_item("mod")?;
                let res = mod_obj.call_method1(
                    "check_server_connection",
                    (ctx.get_item("origin")?, ctx.get_item("pins")?, ctx.get_item("ca_path")?),
                )?;
                let done_p = PyDict::new(py);
                done_p.set_item("ctx", &p_ctx)?;
                done_p.set_item("res", res)?;
                let cb = Py::new(py, InstCmd { kind: "check_done".to_string(), payload: done_p.into_any().unbind() })?;
                p_ctx.get_item("root")?.call_method1("after", (0, cb))?;
                Ok(py.None())
            }
            "check_done" => {
                let c = ctx.get_item("ctx")?;
                if c.get_item("state")?.get_item("closing")?.is_truthy()? {
                    return Ok(py.None());
                }
                let res = ctx.get_item("res")?;
                let msg: String = res.get_item("message")?.extract()?;
                inst_gui_log(&c, &msg)?;
                let kw = PyDict::new(py);
                kw.set_item("parent", c.get_item("root")?)?;
                let mb = c.get_item("messagebox")?;
                if res.get_item("ok")?.is_truthy()? {
                    mb.getattr("showinfo")?.call(("OpenGuard Kids", msg), Some(&kw))?;
                } else {
                    inst_gui_set_log_visible(&c, true)?;
                    mb.getattr("showwarning")?.call(("OpenGuard Kids", msg), Some(&kw))?;
                }
                Ok(py.None())
            }
            "on_check_server" => {
                inst_gui_on_check_server(py, ctx)?;
                Ok(py.None())
            }
            "on_install" => {
                inst_gui_on_install(py, ctx)?;
                Ok(py.None())
            }
            "after_install" => {
                let mod_obj = ctx.get_item("mod")?;
                let tkw = PyDict::new(py);
                tkw.set_item("stage", "CheckService")?;
                let script = mod_obj.getattr("build_test_ps_script")?.call((), Some(&tkw))?;
                let after_chk_p = PyDict::new(py);
                after_chk_p.set_item("ctx", ctx)?;
                after_chk_p.set_item("child_account", ctx.get_item("_inst_child")?)?;
                after_chk_p.set_item("want_web_filter", ctx.get_item("_inst_wf")?)?;
                after_chk_p.set_item("web_script", ctx.get_item("_inst_wscript")?)?;
                let after_chk = Py::new(py, InstCmd { kind: "after_check".to_string(), payload: after_chk_p.into_any().unbind() })?;
                inst_gui_run_ps_bg(py, ctx, "Kiểm tra Service sau cài đặt", &script.extract::<String>()?, Some(after_chk.into_any()))?;
                Ok(py.None())
            }
            "after_check" => {
                let c = ctx.get_item("ctx")?;
                let mod_obj = c.get_item("mod")?;
                let acc: String = ctx.get_item("child_account")?.extract()?;
                let p_inst: String = mod_obj.call_method1("pairing_instructions", (acc,))?.extract()?;
                inst_gui_log(&c, &format!("\n{p_inst}"))?;
                if ctx.get_item("want_web_filter")?.is_truthy()? {
                    let w_script: String = ctx.get_item("web_script")?.extract()?;
                    let ok_cb = Py::new(py, InstCmd { kind: "log_wf_note".to_string(), payload: c.clone().unbind() })?;
                    inst_gui_run_ps_bg(py, &c, "Bật lọc website", &w_script, Some(ok_cb.into_any()))?;
                }
                Ok(py.None())
            }
            "log_wf_note" => {
                let note: String = ctx.get_item("mod")?.getattr("WEB_FILTER_NOTE")?.extract()?;
                inst_gui_log(ctx, &note)?;
                Ok(py.None())
            }
            "on_remove" => {
                inst_gui_on_remove(py, ctx)?;
                Ok(py.None())
            }
            "toggle_log" => {
                let vis = ctx.get_item("state")?.get_item("log_visible")?.is_truthy()?;
                inst_gui_set_log_visible(ctx, !vis)?;
                Ok(py.None())
            }
            "on_close" => {
                ctx.get_item("state")?.set_item("closing", true)?;
                ctx.get_item("root")?.call_method0("destroy")?;
                Ok(py.None())
            }
            "browse_ca" => {
                inst_gui_browse(py, ctx, &ctx.get_item("ca_var")?, &[("PEM/CRT", "*.pem *.crt *.cer")])?;
                Ok(py.None())
            }
            "browse_py" => {
                inst_gui_browse(py, ctx, &ctx.get_item("python_var")?, &[("Python", "python.exe")])?;
                Ok(py.None())
            }
            "browse_uv" => {
                inst_gui_browse(py, ctx, &ctx.get_item("uv_var")?, &[("uv.exe", "uv.exe")])?;
                Ok(py.None())
            }
            "on_open_advanced" => {
                inst_gui_on_open_advanced(py, ctx)?;
                Ok(py.None())
            }
            "adv_pick_cert_pin" => {
                inst_gui_adv_pick_cert_pin(py, ctx)?;
                Ok(py.None())
            }
            "adv_refresh_env" => {
                inst_gui_refresh_env(py, &ctx.get_item("ctx")?)?;
                Ok(py.None())
            }
            "adv_do_plan" => {
                inst_gui_adv_do_plan(py, ctx)?;
                Ok(py.None())
            }
            "adv_do_update_trust" => {
                inst_gui_adv_do_update_trust(py, ctx)?;
                Ok(py.None())
            }
            "adv_check_svc" => {
                let c = ctx.get_item("ctx")?;
                let tkw = PyDict::new(py);
                tkw.set_item("stage", "CheckService")?;
                let script: String = c.get_item("mod")?.getattr("build_test_ps_script")?.call((), Some(&tkw))?.extract()?;
                inst_gui_run_ps_bg(py, &c, "Kiểm tra Service (CheckService)", &script, None)?;
                Ok(py.None())
            }
            "adv_do_check_child" => {
                inst_gui_adv_do_check_child(py, ctx)?;
                Ok(py.None())
            }
            "adv_do_export_bundle" => {
                inst_gui_adv_do_export_bundle(py, ctx)?;
                Ok(py.None())
            }
            "adv_do_copy_ext" => {
                inst_gui_adv_do_copy_ext(py, ctx)?;
                Ok(py.None())
            }
            "adv_do_dns_enable" => {
                inst_gui_adv_do_dns_enable(py, ctx)?;
                Ok(py.None())
            }
            "adv_do_dns_restore" => {
                inst_gui_adv_do_dns_restore(py, ctx)?;
                Ok(py.None())
            }
            "adv_enable_wf" => {
                inst_gui_enable_web_filter(py, &ctx.get_item("ctx")?, Some(ctx.get_item("adv")?), true)?;
                Ok(py.None())
            }
            "adv_disable_wf" => {
                inst_gui_disable_web_filter(py, &ctx.get_item("ctx")?, Some(ctx.get_item("adv")?))?;
                Ok(py.None())
            }
            _ => Ok(py.None()),
        }
    }
}

// ============================================================================
// Pure helpers & validators
// ============================================================================

#[pyfunction]
#[pyo3(signature = (*, title, banner, script_name, extra_args="", missing_python_hint))]
pub fn cli_inst_build_bat_launcher(
    title: &str,
    banner: &str,
    script_name: &str,
    extra_args: &str,
    missing_python_hint: &str,
) -> String {
    let trimmed = extra_args.trim();
    let arg_suffix = if trimmed.is_empty() {
        String::new()
    } else {
        format!(" {trimmed}")
    };
    format!(
        "@echo off\n\
title {title}\n\
setlocal EnableExtensions\n\
chcp 65001 >nul 2>nul\n\
set \"PYTHONUTF8=1\"\n\
set \"PYTHONIOENCODING=utf-8\"\n\
cd /d \"%~dp0\"\n\
\n\
echo ========================================================\n\
echo {banner}\n\
echo ========================================================\n\
\n\
if not exist \"{script_name}\" goto :NO_SCRIPT\n\
\n\
if not exist \".venv\\Scripts\\python.exe\" goto :CHECK_PF\n\
\".venv\\Scripts\\python.exe\" -c \"import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)\" >nul 2>nul\n\
if errorlevel 1 goto :CHECK_PF\n\
\".venv\\Scripts\\python.exe\" \"{script_name}\"{arg_suffix} %*\n\
goto :CHECK_ERR\n\
\n\
:CHECK_PF\n\
set \"PF_PY=\"\n\
for /f \"delims=\" %%D in ('dir /b /ad /o-n \"%ProgramFiles%\\Python3*\" 2^>nul') do call :TRY_PF \"%ProgramFiles%\\%%D\\python.exe\"\n\
if defined PF_PY goto :USE_PF_PY\n\
if not defined ProgramW6432 goto :CHECK_PYTHON\n\
for /f \"delims=\" %%D in ('dir /b /ad /o-n \"%ProgramW6432%\\Python3*\" 2^>nul') do call :TRY_PF \"%ProgramW6432%\\%%D\\python.exe\"\n\
if defined PF_PY goto :USE_PF_PY\n\
goto :CHECK_PYTHON\n\
\n\
:TRY_PF\n\
if defined PF_PY exit /b 0\n\
if not exist \"%~1\" exit /b 0\n\
\"%~1\" -I -c \"import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)\" >nul 2>nul\n\
if not errorlevel 1 set \"PF_PY=%~1\"\n\
exit /b 0\n\
\n\
:USE_PF_PY\n\
\"%PF_PY%\" \"{script_name}\"{arg_suffix} %*\n\
goto :CHECK_ERR\n\
\n\
:CHECK_PYTHON\n\
where python >nul 2>nul\n\
if errorlevel 1 goto :CHECK_PY_LAUNCHER\n\
python -c \"import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)\" >nul 2>nul\n\
if errorlevel 1 goto :CHECK_PY_LAUNCHER\n\
python \"{script_name}\"{arg_suffix} %*\n\
goto :CHECK_ERR\n\
\n\
:CHECK_PY_LAUNCHER\n\
where py >nul 2>nul\n\
if errorlevel 1 goto :CHECK_UV\n\
py -3 -c \"import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)\" >nul 2>nul\n\
if errorlevel 1 goto :CHECK_UV\n\
py -3 \"{script_name}\"{arg_suffix} %*\n\
goto :CHECK_ERR\n\
\n\
:CHECK_UV\n\
where uv >nul 2>nul\n\
if not errorlevel 1 goto :USE_UV\n\
if exist \"%USERPROFILE%\\.local\\bin\\uv.exe\" goto :USE_LOCAL_UV\n\
goto :NO_PYTHON\n\
\n\
:USE_UV\n\
uv run --no-project python \"{script_name}\"{arg_suffix} %*\n\
goto :CHECK_ERR\n\
\n\
:USE_LOCAL_UV\n\
\"%USERPROFILE%\\.local\\bin\\uv.exe\" run --no-project python \"{script_name}\"{arg_suffix} %*\n\
goto :CHECK_ERR\n\
\n\
:NO_PYTHON\n\
echo [LOI] Khong tim thay Python 3.11+ tren may nay.\n\
echo {missing_python_hint}\n\
pause\n\
exit /b 1\n\
\n\
:NO_SCRIPT\n\
echo [LOI] Khong tim thay file {script_name} trong thu muc hien tai.\n\
pause\n\
exit /b 1\n\
\n\
:CHECK_ERR\n\
if not errorlevel 1 exit /b 0\n\
echo.\n\
echo [LOI] Chuong trinh ket thuc voi loi (%ERRORLEVEL%).\n\
pause\n\
exit /b %ERRORLEVEL%\n"
    )
}

fn read_der_tlv(data: &[u8], offset: usize) -> Result<(u8, usize, &[u8], usize), String> {
    let total = data.len();
    if offset >= total {
        return Err("Chứng chỉ DER bị cắt ngắn.".to_string());
    }
    let tag = data[offset];
    let mut pos = offset + 1;
    if (tag & 0x1F) == 0x1F {
        loop {
            if pos >= total {
                return Err("Thẻ ASN.1 DER không hợp lệ.".to_string());
            }
            let octet = data[pos];
            pos += 1;
            if (octet & 0x80) == 0 {
                break;
            }
        }
    }
    if pos >= total {
        return Err("Thiếu độ dài ASN.1 DER.".to_string());
    }
    let first_len = data[pos];
    pos += 1;
    let length = if first_len < 0x80 {
        first_len as usize
    } else if first_len == 0x80 {
        return Err("Không hỗ trợ độ dài không xác định (BER) trong chứng chỉ DER.".to_string());
    } else {
        let num_octets = (first_len & 0x7F) as usize;
        if num_octets > 4 || pos + num_octets > total {
            return Err("Độ dài ASN.1 DER vượt quá giới hạn.".to_string());
        }
        let lb = &data[pos..pos + num_octets];
        if lb[0] == 0 {
            return Err("Độ dài ASN.1 DER không ở dạng chuẩn.".to_string());
        }
        let mut len = 0usize;
        for &b in lb {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err("Độ dài ASN.1 DER không ở dạng tối giản.".to_string());
        }
        pos += num_octets;
        len
    };
    let end = pos
        .checked_add(length)
        .ok_or_else(|| "Độ dài ASN.1 DER vượt quá giới hạn.".to_string())?;
    if end > total {
        return Err("Nội dung ASN.1 DER bị thiếu byte.".to_string());
    }
    Ok((tag, offset, &data[pos..end], end))
}

fn extract_spki_bytes(cert_der: &[u8]) -> Result<&[u8], String> {
    let (outer_tag, _, cert_body, outer_end) = read_der_tlv(cert_der, 0)?;
    if outer_tag != 0x30 || outer_end != cert_der.len() {
        return Err("Không phải chứng chỉ X.509 DER hợp lệ.".to_string());
    }
    let (tbs_tag, _, tbs_body, _) = read_der_tlv(cert_body, 0)?;
    if tbs_tag != 0x30 {
        return Err("Thiếu phần TBSCertificate trong chứng chỉ.".to_string());
    }
    let mut pos = 0usize;
    let (mut tag, _, _, mut end) = read_der_tlv(tbs_body, pos)?;
    if tag == 0xA0 {
        pos = end;
        (tag, _, _, end) = read_der_tlv(tbs_body, pos)?;
    }
    for expected in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        if tag != expected {
            return Err("Cấu trúc TBSCertificate không đúng chuẩn X.509.".to_string());
        }
        pos = end;
        (tag, _, _, end) = read_der_tlv(tbs_body, pos)?;
    }
    if tag != 0x30 {
        return Err("Thiếu SubjectPublicKeyInfo trong chứng chỉ.".to_string());
    }
    Ok(&tbs_body[pos..end])
}

#[pyfunction]
pub fn cli_inst_read_der_element(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    offset: usize,
) -> PyResult<Py<PyAny>> {
    let raw = extract_bytes_like(data)?;
    let (tag, off, body, end) = read_der_tlv(&raw, offset).map_err(PyValueError::new_err)?;
    Ok((tag, off, PyBytes::new(py, body).unbind(), end)
        .into_pyobject(py)?
        .into_any()
        .unbind())
}

#[pyfunction]
pub fn cli_inst_extract_spki_der(py: Python<'_>, cert_der: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    let raw = extract_bytes_like(cert_der)?;
    let spki = extract_spki_bytes(&raw).map_err(PyValueError::new_err)?;
    Ok(PyBytes::new(py, spki).unbind())
}

#[pyfunction]
pub fn cli_inst_spki_pin_from_cert_bytes(raw: &Bound<'_, PyAny>) -> PyResult<String> {
    let bytes = extract_bytes_like(raw)?;
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let der_owned: Option<Vec<u8>> = if let Some(start) = bytes.windows(BEGIN.len()).position(|w| w == BEGIN) {
        let rest_start = start + BEGIN.len();
        let after_begin = &bytes[rest_start..];
        let has_ws_before = after_begin.first().is_some_and(|b| b.is_ascii_whitespace());
        let end_rel = after_begin.windows(END.len()).position(|w| w == END);
        if let (true, Some(e_idx)) = (has_ws_before, end_rel) {
            let chunk = &after_begin[..e_idx];
            if !chunk.last().is_some_and(|b| b.is_ascii_whitespace()) {
                return Err(PyValueError::new_err("Tệp PEM không chứa khối CERTIFICATE hợp lệ."));
            }
            let b64: Vec<u8> = chunk.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
            Some(
                STANDARD
                    .decode(&b64)
                    .map_err(|e| PyValueError::new_err(format!("Invalid base64 PEM: {e}")))?,
            )
        } else {
            return Err(PyValueError::new_err("Tệp PEM không chứa khối CERTIFICATE hợp lệ."));
        }
    } else if bytes.windows(b"-----BEGIN ".len()).any(|w| w == b"-----BEGIN ") {
        return Err(PyValueError::new_err("Tệp PEM không chứa khối CERTIFICATE hợp lệ."));
    } else {
        None
    };
    let cert_der = der_owned.as_deref().unwrap_or(&bytes);
    let spki = extract_spki_bytes(cert_der).map_err(PyValueError::new_err)?;
    Ok(STANDARD.encode(sha256_bytes(spki)))
}

#[pyfunction]
pub fn cli_inst_spki_pin_from_cert_file(py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<String> {
    let p_obj = py.import("pathlib")?.getattr("Path")?.call1((path,))?;
    let raw = p_obj.call_method0("read_bytes")?;
    let bytes = extract_bytes_like(&raw)?;
    if bytes.is_empty() {
        return Err(PyValueError::new_err(format!("Tệp chứng chỉ rỗng: {}", p_obj.str()?)));
    }
    cli_inst_spki_pin_from_cert_bytes(&raw)
}

#[pyfunction]
pub fn cli_inst_validate_origin(py: Python<'_>, origin: &str) -> PyResult<String> {
    let cleaned = origin.trim().trim_end_matches('/');
    let urlsplit = py.import("urllib.parse")?.getattr("urlsplit")?;
    let parsed = urlsplit.call1((cleaned,))?;
    let scheme: String = parsed.getattr("scheme")?.extract()?;
    let hostname: Option<String> = parsed.getattr("hostname")?.extract()?;
    let user: Option<String> = parsed.getattr("username")?.extract()?;
    let pw: Option<String> = parsed.getattr("password")?.extract()?;
    let ok_re = cleaned.starts_with("https://")
        && cleaned.len() > 8
        && !cleaned[8..].chars().any(|c| matches!(c, '/' | '?' | '#'));
    if scheme != "https" || hostname.as_ref().is_none_or(|h| h.is_empty()) || user.is_some() || pw.is_some() || !ok_re {
        return Err(PyValueError::new_err(
            "Origin phải có dạng HTTPS trần, ví dụ: https://ogk-lab.local:8443",
        ));
    }
    let port: Option<i64> = parsed
        .getattr("port")
        .map_err(|_| PyValueError::new_err("Cổng trong Origin không hợp lệ."))?
        .extract()?;
    if port == Some(0) {
        return Err(PyValueError::new_err("Cổng trong Origin không được bằng 0."));
    }
    Ok(cleaned.to_string())
}

#[pyfunction]
pub fn cli_inst_validate_pin(pin: &str) -> PyResult<String> {
    let cleaned = pin.trim();
    let valid_chars = cleaned.len() == 44
        && cleaned.ends_with('=')
        && cleaned[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if !valid_chars {
        return Err(PyValueError::new_err(
            "SPKI pin phải gồm 44 ký tự base64 (SHA-256) kết thúc bằng '='.",
        ));
    }
    let engine = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let decoded = engine
        .decode(cleaned)
        .map_err(|_| PyValueError::new_err("SPKI pin không đúng định dạng base64."))?;
    if decoded.len() != 32 {
        return Err(PyValueError::new_err(
            "SPKI pin phải giải mã thành đúng 32 byte SHA-256.",
        ));
    }
    Ok(cleaned.to_string())
}

#[pyfunction]
pub fn cli_inst_validate_pins(py: Python<'_>, pins: &Bound<'_, PyAny>) -> PyResult<Py<PyTuple>> {
    let mut unique: Vec<String> = Vec::new();
    for item_r in pins.try_iter()? {
        let item = item_r?;
        if !item.is_truthy()? {
            continue;
        }
        let s: String = item.extract()?;
        if s.trim().is_empty() {
            continue;
        }
        let v = cli_inst_validate_pin(&s)?;
        if !unique.contains(&v) {
            unique.push(v);
        }
    }
    if !(1..=2).contains(&unique.len()) {
        return Err(PyValueError::new_err("Cần nhập 1 hoặc 2 mã SPKI pin hợp lệ."));
    }
    Ok(PyTuple::new(py, &unique)?.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, origin, pins, child_account, python_exe, uv_exe, ca_pem=None))]
pub fn cli_inst_validate_install_config(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    origin: &str,
    pins: &Bound<'_, PyAny>,
    child_account: &str,
    python_exe: &Bound<'_, PyAny>,
    uv_exe: &Bound<'_, PyAny>,
    ca_pem: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let valid_origin = mod_obj.call_method1("validate_origin", (origin,))?;
    let valid_pins = mod_obj.call_method1("validate_pins", (pins,))?;
    let account = child_account.trim().to_string();
    if account.is_empty() {
        return Err(PyValueError::new_err(
            "Hãy nhập hoặc chọn tài khoản Standard User của trẻ trên máy này.",
        ));
    }
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let py_s: String = python_exe.str()?.extract()?;
    let py_t = py_s.trim();
    let py_path = path_cls.call1((py_t,))?;
    if py_t.is_empty() || !py_path.call_method0("is_file")?.is_truthy()? {
        return Err(PyValueError::new_err(
            "Không tìm thấy tệp python.exe (bản cài cho mọi người dùng trong Program Files).",
        ));
    }
    let uv_s: String = uv_exe.str()?.extract()?;
    let uv_t = uv_s.trim();
    let uv_path = path_cls.call1((uv_t,))?;
    if uv_t.is_empty() || !uv_path.call_method0("is_file")?.is_truthy()? {
        return Err(PyValueError::new_err("Không tìm thấy tệp uv.exe."));
    }
    let ca_path: Py<PyAny> = match ca_pem {
        Some(ca) if !ca.is_none() && !ca.str()?.extract::<String>()?.trim().is_empty() => {
            let ca_s: String = ca.str()?.extract()?;
            let cp = path_cls.call1((ca_s.trim(),))?;
            if !cp.call_method0("is_file")?.is_truthy()? {
                return Err(PyValueError::new_err(format!("Không tìm thấy tệp chứng chỉ CA: {cp}")));
            }
            cp.unbind()
        }
        _ => py.None(),
    };
    let kw = PyDict::new(py);
    kw.set_item("origin", valid_origin)?;
    kw.set_item("pins", valid_pins)?;
    kw.set_item("child_account", account)?;
    kw.set_item("python_exe", py_path)?;
    kw.set_item("uv_exe", uv_path)?;
    kw.set_item("ca_pem", ca_path)?;
    Ok(mod_obj.getattr("InstallConfig")?.call((), Some(&kw))?.unbind())
}

#[pyfunction]
pub fn cli_inst_quote_ps_literal(value: &Bound<'_, PyAny>) -> PyResult<String> {
    let s: String = value.str()?.extract()?;
    Ok(format!("'{}'", s.replace('\'', "''")))
}

#[pyfunction]
pub fn cli_inst_encode_ps_command(script: &str) -> String {
    encode_ps16(script)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, action, origin="", pins=None, child_account="", ca_pem=None, python_exe=None, uv_exe=None, offline_admin_recovery=false, apply=false, script_path=None))]
pub fn cli_inst_build_install_ps_script(
    _py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    action: &str,
    origin: &str,
    pins: Option<&Bound<'_, PyAny>>,
    child_account: &str,
    ca_pem: Option<&Bound<'_, PyAny>>,
    python_exe: Option<&Bound<'_, PyAny>>,
    uv_exe: Option<&Bound<'_, PyAny>>,
    offline_admin_recovery: bool,
    apply: bool,
    script_path: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    if !matches!(action, "Install" | "UpdateTrust" | "RemoveService") {
        return Err(PyValueError::new_err(format!("Hành động không hợp lệ: {action}")));
    }
    let sp = match script_path {
        Some(p) if !p.is_none() => p.clone(),
        _ => mod_obj.getattr("INSTALL_PS1")?,
    };
    let q = |v: &Bound<'_, PyAny>| -> PyResult<String> { cli_inst_quote_ps_literal(v) };
    let q_str = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut parts = vec![format!("& {}", q(&sp)?), "-Action".to_string(), q_str(action)];
    if !origin.is_empty() {
        parts.push("-Origin".to_string());
        parts.push(q_str(origin));
    }
    if let Some(p_iter) = pins {
        if !p_iter.is_none() && p_iter.is_truthy()? {
            let mut items: Vec<String> = Vec::new();
            for p_r in p_iter.try_iter()? {
                items.push(q(&p_r?)?);
            }
            if !items.is_empty() {
                parts.push("-Pins".to_string());
                parts.push(format!("@({})", items.join(", ")));
            }
        }
    }
    if !child_account.is_empty() {
        parts.push("-ChildAccount".to_string());
        parts.push(q_str(child_account));
    }
    if let Some(ca) = ca_pem {
        if !ca.is_none() {
            parts.push("-CaPem".to_string());
            parts.push(q(ca)?);
        }
    }
    if let Some(pe) = python_exe {
        if !pe.is_none() {
            parts.push("-PythonExe".to_string());
            parts.push(q(pe)?);
        }
    }
    if let Some(ue) = uv_exe {
        if !ue.is_none() {
            parts.push("-UvExe".to_string());
            parts.push(q(ue)?);
        }
    }
    if offline_admin_recovery {
        parts.push("-OfflineAdminRecovery".to_string());
    }
    if apply {
        parts.push("-Apply".to_string());
    }
    Ok(parts.join(" "))
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, stage, child_account="", script_path=None))]
pub fn cli_inst_build_test_ps_script(
    mod_obj: &Bound<'_, PyAny>,
    stage: &str,
    child_account: &str,
    script_path: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    if !matches!(stage, "CheckService" | "CheckChild" | "CheckCleanup") {
        return Err(PyValueError::new_err(format!("Stage không hợp lệ: {stage}")));
    }
    let sp = match script_path {
        Some(p) if !p.is_none() => p.clone(),
        _ => mod_obj.getattr("TEST_VM_PS1")?,
    };
    let q_str = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut parts = vec![
        format!("& {}", cli_inst_quote_ps_literal(&sp)?),
        "-Stage".to_string(),
        q_str(stage),
    ];
    if !child_account.is_empty() {
        parts.push("-ChildAccount".to_string());
        parts.push(q_str(child_account));
    }
    Ok(parts.join(" "))
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, action, interface_alias="", upstream="", upstream_port=53, manage_browser_dns=false, allow_additional_adapters=false, apply=false, script_path=None))]
pub fn cli_inst_build_f2_network_ps_script(
    mod_obj: &Bound<'_, PyAny>,
    action: &str,
    interface_alias: &str,
    upstream: &str,
    upstream_port: i64,
    manage_browser_dns: bool,
    allow_additional_adapters: bool,
    apply: bool,
    script_path: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    if !matches!(action, "Enable" | "Restore" | "Auto" | "AutoOff") {
        return Err(PyValueError::new_err(format!("Hành động DNS không hợp lệ: {action}")));
    }
    let sp = match script_path {
        Some(p) if !p.is_none() => p.clone(),
        _ => mod_obj.getattr("F2_NET_PS1")?,
    };
    let q_str = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut parts = vec![
        format!("& {}", cli_inst_quote_ps_literal(&sp)?),
        "-Action".to_string(),
        q_str(action),
    ];
    if matches!(action, "Enable" | "Auto") {
        if interface_alias.trim().is_empty() || upstream.trim().is_empty() {
            return Err(PyValueError::new_err(
                "Cần tên card mạng (InterfaceAlias) và IP resolver (Upstream).",
            ));
        }
        let resolver: IpAddr = upstream
            .trim()
            .parse()
            .map_err(|_| PyValueError::new_err(format!("IP resolver không hợp lệ: {}", upstream.trim())))?;
        if resolver.is_unspecified() || (resolver.is_loopback() && upstream_port == 53) {
            return Err(PyValueError::new_err(
                "Upstream phải là resolver thật (không dùng 0.0.0.0 hay 127.0.0.1:53 của Agent).",
            ));
        }
        parts.push("-InterfaceAlias".to_string());
        parts.push(q_str(interface_alias.trim()));
        parts.push("-Upstream".to_string());
        parts.push(q_str(&resolver.to_string()));
        parts.push("-UpstreamPort".to_string());
        parts.push(upstream_port.to_string());
        if manage_browser_dns {
            parts.push("-ManageBrowserDns".to_string());
        }
        if allow_additional_adapters {
            parts.push("-AllowAdditionalAdapters".to_string());
        }
    }
    if apply {
        parts.push("-Apply".to_string());
    }
    Ok(parts.join(" "))
}

#[pyfunction]
pub fn cli_inst_is_virtual_adapter(row: &Bound<'_, PyAny>) -> PyResult<bool> {
    let n: String = row.call_method1("get", ("name", ""))?.extract()?;
    let d: String = row.call_method1("get", ("description", ""))?.extract()?;
    let text = format!("{n} {d}").to_lowercase();
    Ok(VIRTUAL_ADAPTER_TAGS.iter().any(|tag| text.contains(tag)))
}

#[pyfunction]
pub fn cli_inst_usable_resolver(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if value.is_none() {
        return Ok(String::new());
    }
    let s: String = value.str()?.extract()?;
    let Ok(addr) = s.trim().parse::<IpAddr>() else {
        return Ok(String::new());
    };
    match addr {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() => {
            Ok(v4.to_string())
        }
        _ => Ok(String::new()),
    }
}

#[pyfunction]
pub fn cli_inst_choose_web_filter_defaults(
    py: Python<'_>,
    rows: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let mut row_vec: Vec<Bound<'_, PyAny>> = Vec::new();
    for item_r in rows.try_iter()? {
        row_vec.push(item_r?);
    }
    let mut candidates: Vec<(i64, Bound<'_, PyAny>)> = Vec::new();
    for row in &row_vec {
        if !row.is_instance_of::<PyDict>() {
            continue;
        }
        let name: String = row.call_method1("get", ("name", ""))?.str()?.extract()?;
        let gw_any = row.call_method1("get", ("gateway",))?;
        let usable_gw = !cli_inst_usable_resolver(&gw_any)?.is_empty();
        if !name.trim().is_empty() && usable_gw && !cli_inst_is_virtual_adapter(row)? {
            let m_any = row.call_method1("get", ("metric",))?;
            let metric: i64 = if !m_any.is_instance_of::<pyo3::types::PyBool>() {
                m_any.extract::<i64>().unwrap_or(1 << 30)
            } else {
                1 << 30
            };
            candidates.push((metric, row.clone()));
        }
    }
    if candidates.is_empty() {
        return Ok(py.None());
    }
    candidates.sort_by_key(|(m, _)| *m);
    let chosen = &candidates[0].1;
    let chosen_name: String = chosen.get_item("name")?.str()?.extract()?;
    let mut upstream = String::new();
    let mut source = "gateway";
    let dns_any = chosen.call_method1("get", ("dns",))?;
    if !dns_any.is_none() && dns_any.is_truthy()? {
        for item_r in dns_any.try_iter()? {
            let cand = cli_inst_usable_resolver(&item_r?)?;
            if !cand.is_empty() {
                upstream = cand;
                source = "dns";
                break;
            }
        }
    }
    if upstream.is_empty() {
        upstream = cli_inst_usable_resolver(&chosen.call_method1("get", ("gateway",))?)?;
    }
    let mut others: Vec<String> = Vec::new();
    for row in &row_vec {
        if row.is_instance_of::<PyDict>() {
            let n_any = row.call_method1("get", ("name",))?;
            if !n_any.is_none() && n_any.is_truthy()? {
                let ns: String = n_any.str()?.extract()?;
                if ns != chosen_name {
                    others.push(ns);
                }
            }
        }
    }
    let out = PyDict::new(py);
    out.set_item("interface", chosen_name)?;
    out.set_item("upstream", upstream)?;
    out.set_item("source", source)?;
    out.set_item("others", others)?;
    Ok(out.into_any().unbind())
}

#[pyfunction]
pub fn cli_inst_detect_web_filter_defaults(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let plat: String = py.import("sys")?.getattr("platform")?.extract()?;
    if plat != "win32" {
        return Ok(py.None());
    }
    let script = concat!(
        "$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue); ",
        "$rows = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { ",
        "$a = $_; ",
        "$if = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue; ",
        "$r = $routes | Where-Object { $_.ifIndex -eq $a.ifIndex } | Sort-Object RouteMetric | Select-Object -First 1; ",
        "$dns = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses; ",
        "[pscustomobject]@{ name = $a.Name; description = $a.InterfaceDescription; ",
        "gateway = $(if ($r) { [string]$r.NextHop } else { '' }); ",
        "metric = $(if ($r -and $if) { [int]$r.RouteMetric + [int]$if.InterfaceMetric } else { $null }); ",
        "dns = @($dns) } }); ",
        "ConvertTo-Json -InputObject $rows -Compress -Depth 4"
    );
    let kw = PyDict::new(py);
    kw.set_item("timeout", 20)?;
    kw.set_item("stdout_only", true)?;
    let res = match mod_obj.getattr("run_ps_encoded")?.call((script,), Some(&kw)) {
        Ok(r) => r,
        Err(_) => return Ok(py.None()),
    };
    let code: i32 = res.get_item(0)?.extract()?;
    let out: String = res.get_item(1)?.extract()?;
    if code != 0 || out.is_empty() {
        return Ok(py.None());
    }
    let Some(last) = out.trim().lines().last() else {
        return Ok(py.None());
    };
    let last_s = last.to_string();
    let mut rows = match py.detach(move || parse_json_val_relaxed(last_s.as_bytes())) {
        Ok(v) => v.to_py(py)?.into_bound(py),
        Err(_) => return Ok(py.None()),
    };
    if rows.is_instance_of::<PyDict>() {
        rows = PyList::new(py, [rows])?.into_any();
    }
    if rows.is_instance_of::<PyList>() {
        for r_r in rows.try_iter()? {
            let r = r_r?;
            if r.is_instance_of::<PyDict>() {
                let d = r.call_method1("get", ("dns",))?;
                if d.is_instance_of::<pyo3::types::PyString>() {
                    r.set_item("dns", PyList::new(py, [d])?)?;
                }
            }
        }
        Ok(mod_obj
            .call_method1("choose_web_filter_defaults", (rows,))?
            .unbind())
    } else {
        Ok(mod_obj
            .call_method1("choose_web_filter_defaults", (PyList::empty(py),))?
            .unbind())
    }
}

#[pyfunction]
#[pyo3(signature = (mod_obj, data_dir=None))]
pub fn cli_inst_read_web_filter_status(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    data_dir: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let os = py.import("os")?;
    let dd = match data_dir {
        Some(d) if !d.is_none() => d.clone(),
        _ => {
            let pd: String = os.getattr("environ")?.call_method1("get", ("ProgramData", r"C:\ProgramData"))?.extract()?;
            let idir: String = mod_obj.getattr("INSTALL_DIR_NAME")?.extract()?;
            path_cls.call1((pd,))?.call_method1("joinpath", (idir,))?
        }
    };
    let status = PyDict::new(py);
    status.set_item("known", false)?;
    status.set_item("configured", false)?;
    status.set_item("active", false)?;
    status.set_item("interface", "")?;
    status.set_item("upstream", "")?;

    let dd_str: String = dd.str()?.extract()?;
    let read_res: Option<(bool, JsonVal)> = py.detach(move || {
        let base = PathBuf::from(dd_str);
        let raw = std::fs::read(base.join("config.json")).ok()?;
        let stripped = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
        let parsed = parse_json_val_relaxed(stripped).ok()?;
        let active = base.join("f2-network-backup.json").is_file();
        Some((active, parsed))
    });
    let Some((active, settings_jv)) = read_res else {
        return Ok(status.unbind());
    };
    status.set_item("known", true)?;
    status.set_item("active", active)?;
    if let Some(JsonVal::Object(auto)) = settings_jv.get("dns_auto") {
        status.set_item("configured", true)?;
        let iface = auto.get("interface").and_then(|v| v.as_str()).unwrap_or("");
        let up = auto.get("upstream").and_then(|v| v.as_str()).unwrap_or("");
        status.set_item("interface", iface)?;
        status.set_item("upstream", up)?;
    }
    Ok(status.unbind())
}

#[pyfunction]
pub fn cli_inst_describe_web_filter_status(status: &Bound<'_, PyAny>) -> PyResult<String> {
    if !status.call_method1("get", ("known",))?.is_truthy()? {
        return Ok("Lọc website: không rõ (cần quyền Admin)".to_string());
    }
    let cfg = status.call_method1("get", ("configured",))?.is_truthy()?;
    let act = status.call_method1("get", ("active",))?.is_truthy()?;
    if cfg && act {
        let iface: String = status.call_method1("get", ("interface",))?.str()?.extract()?;
        return Ok(format!("Lọc website: ĐANG BẬT ({iface})"));
    }
    if cfg {
        return Ok("Lọc website: đã bật, chờ trẻ đăng nhập".to_string());
    }
    if act {
        return Ok("Lọc website: DNS Lab thủ công".to_string());
    }
    Ok("Lọc website: tắt".to_string())
}

#[pyfunction]
pub fn cli_inst_is_windows_64bit(py: Python<'_>) -> PyResult<bool> {
    let plat: String = py.import("sys")?.getattr("platform")?.extract()?;
    if plat != "win32" {
        return Ok(false);
    }
    let ptr_sz: usize = py.import("struct")?.call_method1("calcsize", ("P",))?.extract()?;
    let pw64 = py
        .import("os")?
        .getattr("environ")?
        .call_method1("get", ("ProgramW6432",))?;
    Ok(ptr_sz == 8 || pw64.is_truthy()?)
}

#[pyfunction]
pub fn cli_inst_is_admin() -> bool {
    #[cfg(windows)]
    {
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[pyfunction]
pub fn cli_inst_powershell_exe(py: Python<'_>) -> PyResult<String> {
    let sys_root: String = py
        .import("os")?
        .getattr("environ")?
        .call_method1("get", ("SystemRoot", r"C:\Windows"))?
        .extract()?;
    let cand = PathBuf::from(sys_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    Ok(if cand.is_file() {
        cand.to_string_lossy().into_owned()
    } else {
        "powershell.exe".to_string()
    })
}

#[pyfunction]
pub fn cli_inst_clean_ps_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut clean = Vec::new();
    let mut in_xml = false;
    for raw in text.lines() {
        let stripped = raw.trim();
        if stripped.is_empty() || stripped.starts_with("#< CLIXML") {
            continue;
        }
        if stripped.starts_with("<Objs") {
            if !stripped.contains("</Objs>") {
                in_xml = true;
            }
            continue;
        }
        if in_xml {
            if stripped.contains("</Objs>") {
                in_xml = false;
            }
            continue;
        }
        if stripped.starts_with("</Objs") {
            continue;
        }
        clean.push(stripped.to_string());
    }
    clean
}

#[pyfunction]
pub fn cli_inst_utf8_subprocess_env(py: Python<'_>) -> PyResult<Py<PyDict>> {
    utf8_env(py)
}

#[pyfunction]
pub fn cli_inst_nowin_creationflags(py: Python<'_>) -> PyResult<u32> {
    nowin_flags(py)
}

#[pyfunction]
pub fn cli_inst_configure_utf8_console(py: Python<'_>) -> PyResult<()> {
    let sys_mod = py.import("sys")?;
    let plat: String = sys_mod.getattr("platform")?.extract()?;
    if plat == "win32" {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
            for (name, cp_fn) in [
                ("stdout", SetConsoleOutputCP as unsafe extern "system" fn(u32) -> i32),
                ("stdin", SetConsoleCP as unsafe extern "system" fn(u32) -> i32),
            ] {
                if let Ok(stream) = sys_mod.getattr(name) {
                    if !stream.is_none() {
                        if let Ok(is_tty) = stream.call_method0("isatty") {
                            if is_tty.is_truthy().unwrap_or(false) {
                                cp_fn(65001);
                            }
                        }
                    }
                }
            }
        }
    }
    for name in ["stdout", "stderr"] {
        let stream = sys_mod.getattr(name)?;
        if stream.is_none() || !py.import("builtins")?.call_method1("hasattr", (&stream, "reconfigure"))?.is_truthy()? {
            continue;
        }
        let enc: String = stream
            .getattr("encoding")
            .ok()
            .and_then(|v| v.extract::<Option<String>>().ok().flatten())
            .unwrap_or_default()
            .to_lowercase();
        if enc != "utf-8" && enc != "utf8" {
            let kw = PyDict::new(py);
            kw.set_item("encoding", "utf-8")?;
            kw.set_item("errors", "replace")?;
            let _ = stream.getattr("reconfigure")?.call((), Some(&kw));
        }
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, script, *, cwd=None, timeout=None, stdout_only=false))]
pub fn cli_inst_run_ps_encoded(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    script: &str,
    cwd: Option<&Bound<'_, PyAny>>,
    timeout: Option<&Bound<'_, PyAny>>,
    stdout_only: bool,
) -> PyResult<Py<PyAny>> {
    let cwd_obj = match cwd {
        Some(c) if !c.is_none() => c.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let ps = mod_obj.call_method0("_powershell_exe")?.extract::<String>()?;
    let lit = cli_inst_quote_ps_literal(&cwd_obj)?;
    let full = format!(
        "$ProgressPreference = 'SilentlyContinue'; \
        $__ogkUtf8 = New-Object System.Text.UTF8Encoding($false); \
        try {{ [Console]::InputEncoding = $__ogkUtf8; [Console]::OutputEncoding = $__ogkUtf8 }} catch {{}}; \
        $OutputEncoding = $__ogkUtf8; \
        $ErrorActionPreference = 'Stop'; Set-Location -LiteralPath {lit}; {script}"
    );
    let enc = mod_obj.call_method1("encode_ps_command", (&full,))?.extract::<String>()?;
    let sub = mod_obj.getattr("subprocess")?;
    let kw = PyDict::new(py);
    kw.set_item("cwd", cwd_obj.str()?)?;
    kw.set_item("env", mod_obj.call_method0("utf8_subprocess_env")?)?;
    kw.set_item("capture_output", true)?;
    kw.set_item("text", true)?;
    kw.set_item("encoding", "utf-8")?;
    kw.set_item("errors", "replace")?;
    if let Some(t) = timeout {
        kw.set_item("timeout", t)?;
    }
    kw.set_item("creationflags", mod_obj.call_method0("nowin_creationflags")?)?;
    let completed = sub.getattr("run")?.call(
        ([ps.as_str(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc.as_str()],),
        Some(&kw),
    )?;
    let stdout_s: Option<String> = completed.getattr("stdout")?.extract()?;
    let stderr_s: Option<String> = completed.getattr("stderr")?.extract()?;
    let parts: Vec<Option<String>> = if stdout_only { vec![stdout_s] } else { vec![stdout_s, stderr_s] };
    let mut cleaned_parts: Vec<String> = Vec::new();
    for part in parts.into_iter().flatten() {
        if !part.trim().is_empty() {
            let lines = cli_inst_clean_ps_lines(&part);
            let joined = lines.join("\n");
            if !joined.is_empty() {
                cleaned_parts.push(joined);
            }
        }
    }
    let rc: i32 = completed.getattr("returncode")?.extract()?;
    Ok((rc, cleaned_parts.join("\n")).into_pyobject(py)?.into_any().unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, script, *, cwd=None, new_window=false))]
pub fn cli_inst_run_ps_interactive_console(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    script: &str,
    cwd: Option<&Bound<'_, PyAny>>,
    new_window: bool,
) -> PyResult<i32> {
    let cwd_obj = match cwd {
        Some(c) if !c.is_none() => c.clone(),
        _ => mod_obj.getattr("ROOT")?,
    };
    let ps = mod_obj.call_method0("_powershell_exe")?.extract::<String>()?;
    let lit = cli_inst_quote_ps_literal(&cwd_obj)?;
    let full = format!(
        "$__ogkUtf8 = New-Object System.Text.UTF8Encoding($false); \
        try {{ [Console]::InputEncoding = $__ogkUtf8; [Console]::OutputEncoding = $__ogkUtf8 }} catch {{}}; \
        $OutputEncoding = $__ogkUtf8; Set-Location -LiteralPath {lit}; {script}"
    );
    let encoded = mod_obj.call_method1("encode_ps_command", (&full,))?.extract::<String>()?;
    let sub = mod_obj.getattr("subprocess")?;
    let plat: String = py.import("sys")?.getattr("platform")?.extract()?;
    if new_window && plat == "win32" {
        let wrapped = format!(
            "chcp 65001 >nul 2>nul & \"{ps}\" -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded} & echo. & pause"
        );
        let kw = PyDict::new(py);
        kw.set_item("cwd", cwd_obj.str()?)?;
        kw.set_item("env", mod_obj.call_method0("utf8_subprocess_env")?)?;
        kw.set_item("creationflags", sub.getattr("CREATE_NEW_CONSOLE")?)?;
        sub.getattr("Popen")?.call((["cmd.exe", "/c", wrapped.as_str()],), Some(&kw))?;
        return Ok(0);
    }
    let kw = PyDict::new(py);
    kw.set_item("cwd", cwd_obj.str()?)?;
    kw.set_item("env", mod_obj.call_method0("utf8_subprocess_env")?)?;
    let completed = sub.getattr("run")?.call(
        ([ps.as_str(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded.as_str()],),
        Some(&kw),
    )?;
    completed.getattr("returncode")?.extract()
}

#[pyfunction]
#[pyo3(signature = (mod_obj, extra_args=None))]
pub fn cli_inst_relaunch_as_admin(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    extra_args: Option<Vec<String>>,
) -> PyResult<bool> {
    let sys_mod = py.import("sys")?;
    let plat: String = sys_mod.getattr("platform")?.extract()?;
    if plat != "win32" {
        return Ok(false);
    }
    let file_p = mod_obj.getattr("__file__")?;
    let resolved: String = py
        .import("pathlib")?
        .getattr("Path")?
        .call1((file_p,))?
        .call_method0("resolve")?
        .str()?
        .extract()?;
    let mut args = vec![resolved];
    if let Some(ex) = extra_args {
        args.extend(ex);
    }
    let cmdline: String = mod_obj
        .getattr("subprocess")?
        .call_method1("list2cmdline", (args,))?
        .extract()?;
    let sys_exe: String = sys_mod.getattr("executable")?.extract()?;
    let root_s: String = mod_obj.getattr("ROOT")?.str()?.extract()?;
    let rc: i64 = py
        .import("ctypes")?
        .getattr("windll")?
        .getattr("shell32")?
        .call_method1("ShellExecuteW", (py.None(), "runas", sys_exe, cmdline, root_s, 1))?
        .extract()?;
    Ok(rc > 32)
}

#[pyfunction]
pub fn cli_inst_probe_python_executable(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    python_path: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let p_obj = path_cls.call1((python_path,))?;
    if !p_obj.call_method0("is_file")?.is_truthy()? {
        return Ok(py.None());
    }
    let resolved: String = p_obj.call_method0("resolve")?.str()?.extract()?;
    let pf64: Option<String> = py
        .import("os")?
        .getattr("environ")?
        .call_method1("get", ("ProgramW6432",))?
        .extract()?;
    let in_pf = pf64
        .as_ref()
        .is_some_and(|p| resolved.to_lowercase().starts_with(&(p.trim_end_matches('\\').to_lowercase() + "\\")));
    let sub = mod_obj.getattr("subprocess")?;
    let kw = PyDict::new(py);
    kw.set_item("capture_output", true)?;
    kw.set_item("text", true)?;
    kw.set_item("timeout", 10)?;
    let proc = match sub.getattr("run")?.call(
        ([
            resolved.as_str(),
            "-I",
            "-c",
            "import json,struct,sys,tkinter; print(json.dumps({'ver': list(sys.version_info[:3]), 'bits': struct.calcsize('P')*8}))",
        ],),
        Some(&kw),
    ) {
        Ok(p) => p,
        Err(_) => return Ok(py.None()),
    };
    if proc.getattr("returncode")?.extract::<i32>()? != 0 {
        return Ok(py.None());
    }
    let out_s: String = proc.getattr("stdout")?.extract()?;
    let trimmed = out_s.trim().to_string();
    let info_jv = match py.detach(move || parse_json_val_relaxed(trimmed.as_bytes())) {
        Ok(v) => v,
        Err(_) => return Ok(py.None()),
    };
    let ver_list: Vec<u32> = info_jv
        .get("ver")
        .and_then(|v| match v {
            JsonVal::Array(a) => Some(
                a.iter()
                    .map(|x| x.as_i64().unwrap_or(0).max(0) as u32)
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_else(|| vec![0, 0, 0]);
    let bits: i32 = info_jv.get("bits").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
    let vt = (
        *ver_list.first().unwrap_or(&0),
        *ver_list.get(1).unwrap_or(&0),
        *ver_list.get(2).unwrap_or(&0),
    );
    if (vt.0, vt.1) < (3, 11) || bits != 64 {
        return Ok(py.None());
    }
    let ver_str = ver_list.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(".");
    let out = PyDict::new(py);
    out.set_item("path", resolved)?;
    out.set_item("version", ver_str)?;
    out.set_item("version_tuple", vt)?;
    out.set_item("bits", bits)?;
    out.set_item("in_program_files", in_pf)?;
    out.set_item("tk_ok", true)?;
    Ok(out.into_any().unbind())
}

#[pyfunction]
pub fn cli_inst_find_all_users_pythons(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Vec<Py<PyAny>>> {
    let sys_mod = py.import("sys")?;
    if sys_mod.getattr("platform")?.extract::<String>()? != "win32" {
        return Ok(Vec::new());
    }
    let pf64: Option<String> = py
        .import("os")?
        .getattr("environ")?
        .call_method1("get", ("ProgramW6432",))?
        .extract()?;
    let Some(pf) = pf64.filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let base = path_cls.call1((&pf,))?;
    let mut cands: Vec<Bound<'_, PyAny>> = Vec::new();
    for pat in ["Python3*/python.exe", "Python/*/python.exe"] {
        for item_r in base.call_method1("glob", (pat,))?.try_iter()? {
            cands.push(item_r?);
        }
    }
    let cur = path_cls.call1((sys_mod.getattr("executable")?,))?;
    let cur_s: String = cur.str()?.extract()?;
    if cur_s.to_lowercase().starts_with(&(pf.trim_end_matches('\\').to_lowercase() + "\\")) {
        cands.push(cur);
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut res: Vec<((u32, u32, u32), Py<PyAny>)> = Vec::new();
    for cand in cands {
        let key: String = cand.str()?.extract::<String>()?.to_lowercase();
        if !seen.insert(key) {
            continue;
        }
        let probed = mod_obj.call_method1("probe_python_executable", (cand,))?;
        if !probed.is_none() && probed.get_item("in_program_files")?.is_truthy()? {
            let vt: (u32, u32, u32) = probed.get_item("version_tuple")?.extract()?;
            res.push((vt, probed.unbind()));
        }
    }
    res.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(res.into_iter().map(|(_, v)| v).collect())
}

#[pyfunction]
#[pyo3(signature = (pythons=None))]
pub fn cli_inst_find_uv_exe(
    py: Python<'_>,
    pythons: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let os = py.import("os")?;
    let sys_mod = py.import("sys")?;
    let mut cands: Vec<Bound<'_, PyAny>> = Vec::new();
    let which = py.import("shutil")?.call_method1("which", ("uv",))?;
    if !which.is_none() {
        cands.push(path_cls.call1((which,))?);
    }
    let home = path_cls.call_method0("home")?;
    cands.push(home.call_method1("joinpath", (".local", "bin", "uv.exe"))?);
    cands.push(home.call_method1("joinpath", (".cargo", "bin", "uv.exe"))?);
    let pf: String = os.getattr("environ")?.call_method1("get", ("ProgramFiles", r"C:\Program Files"))?.extract()?;
    cands.push(path_cls.call1((pf,))?.call_method1("joinpath", ("uv", "uv.exe"))?);
    if let Some(pys) = pythons {
        if !pys.is_none() {
            for item_r in pys.try_iter()? {
                let item = item_r?;
                let p = path_cls.call1((item.get_item("path")?,))?.getattr("parent")?.call_method1("joinpath", ("Scripts", "uv.exe"))?;
                cands.push(p);
            }
        }
    }
    cands.push(path_cls.call1((sys_mod.getattr("executable")?,))?.getattr("parent")?.call_method1("joinpath", ("uv.exe",))?);
    for cand in cands {
        if cand.call_method0("is_file")?.is_truthy()?
            && cand.getattr("name")?.extract::<String>()?.to_lowercase() == "uv.exe"
        {
            return Ok(cand.unbind());
        }
    }
    Ok(py.None())
}

#[pyfunction]
pub fn cli_inst_install_uv_with_python(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    python_exe: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py_s: String = python_exe.str()?.extract()?;
    let sub = mod_obj.getattr("subprocess")?;
    let kw = PyDict::new(py);
    kw.set_item("env", mod_obj.call_method0("utf8_subprocess_env")?)?;
    kw.set_item("capture_output", true)?;
    kw.set_item("text", true)?;
    kw.set_item("encoding", "utf-8")?;
    kw.set_item("errors", "replace")?;
    kw.set_item("creationflags", mod_obj.call_method0("nowin_creationflags")?)?;
    let proc = sub.getattr("run")?.call(([py_s.as_str(), "-m", "pip", "install", "uv"],), Some(&kw))?;
    let stdout_s: Option<String> = proc.getattr("stdout")?.extract()?;
    let stderr_s: Option<String> = proc.getattr("stderr")?.extract()?;
    let out = [stdout_s, stderr_s]
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let rc: i32 = proc.getattr("returncode")?.extract()?;
    Ok((rc, out).into_pyobject(py)?.into_any().unbind())
}

#[pyfunction]
pub fn cli_inst_list_standard_user_accounts(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Vec<String>> {
    if py.import("sys")?.getattr("platform")?.extract::<String>()? != "win32" {
        return Ok(Vec::new());
    }
    let ps_script = concat!(
        "$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'); ",
        "$admins = @(Get-LocalGroupMember -SID $adminSid -ErrorAction SilentlyContinue | ",
        "ForEach-Object { $_.SID.Value }); ",
        "Get-LocalUser | Where-Object { ",
        "$_.Enabled -and $_.SID.Value -match '^S-1-5-21-' -and ",
        "!$_.SID.Value.EndsWith('-500') -and !$_.SID.Value.EndsWith('-501') -and ",
        "!$_.SID.Value.EndsWith('-503') -and !$_.SID.Value.EndsWith('-504') -and ",
        "($admins -notcontains $_.SID.Value) } | Select-Object -ExpandProperty Name"
    );
    let kw = PyDict::new(py);
    kw.set_item("timeout", 10)?;
    kw.set_item("stdout_only", true)?;
    let res = mod_obj.getattr("run_ps_encoded")?.call((ps_script,), Some(&kw))?;
    let code: i32 = res.get_item(0)?.extract()?;
    let out: String = res.get_item(1)?.extract()?;
    if code != 0 || out.is_empty() {
        return Ok(Vec::new());
    }
    Ok(cli_inst_clean_ps_lines(&out))
}

#[pyfunction]
pub fn cli_inst_list_active_network_adapters(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Vec<String>> {
    if py.import("sys")?.getattr("platform")?.extract::<String>()? != "win32" {
        return Ok(Vec::new());
    }
    let kw = PyDict::new(py);
    kw.set_item("timeout", 10)?;
    kw.set_item("stdout_only", true)?;
    let res = mod_obj.getattr("run_ps_encoded")?.call(
        ("Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name",),
        Some(&kw),
    )?;
    let code: i32 = res.get_item(0)?.extract()?;
    let out: String = res.get_item(1)?.extract()?;
    if code != 0 || out.is_empty() {
        return Ok(Vec::new());
    }
    Ok(cli_inst_clean_ps_lines(&out))
}

#[pyfunction]
pub fn cli_inst_inspect_agent_status(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Py<PyDict>> {
    let os_env = py.import("os")?.getattr("environ")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let pf: String = os_env.call_method1("get", ("ProgramFiles", r"C:\Program Files"))?.extract()?;
    let pd: String = os_env.call_method1("get", ("ProgramData", r"C:\ProgramData"))?.extract()?;
    let dir_name: String = mod_obj.getattr("INSTALL_DIR_NAME")?.extract()?;
    let svc_name: String = mod_obj.getattr("SERVICE_NAME")?.extract()?;
    let install_dir = path_cls.call1((pf,))?.call_method1("joinpath", (&dir_name,))?;
    let data_dir = path_cls.call1((pd,))?.call_method1("joinpath", (&dir_name,))?;
    let install_exists = install_dir.call_method0("exists")?.is_truthy()?;
    let (data_exists, data_note) = match data_dir.call_method0("exists") {
        Ok(v) => {
            let ex = v.is_truthy()?;
            (ex, if ex { "Đã tồn tại" } else { "Chưa tồn tại" })
        }
        Err(_) => (true, "Đã tồn tại (bị khóa quyền đọc cho tài khoản thường)"),
    };
    let mut service_state = "Chưa cài đặt".to_string();
    let mut service_account = String::new();
    if py.import("sys")?.getattr("platform")?.extract::<String>()? == "win32" {
        let script = format!(
            "$s = Get-CimInstance Win32_Service -Filter \"Name='{svc_name}'\" -ErrorAction SilentlyContinue; \
            if ($s) {{ \"$($s.State)|$($s.StartName)|$($s.ProcessId)\" }}"
        );
        let kw = PyDict::new(py);
        kw.set_item("timeout", 10)?;
        kw.set_item("stdout_only", true)?;
        let res = mod_obj.getattr("run_ps_encoded")?.call((script,), Some(&kw))?;
        let code: i32 = res.get_item(0)?.extract()?;
        let out: String = res.get_item(1)?.extract()?;
        if code == 0 && !out.is_empty() {
            let lines = cli_inst_clean_ps_lines(&out);
            if let Some(last) = lines.last() {
                let parts: Vec<&str> = last.split('|').collect();
                if parts.len() >= 2 {
                    service_state = parts[0].to_string();
                    service_account = parts[1].to_string();
                }
            }
        }
    }
    let out = PyDict::new(py);
    out.set_item("install_dir", install_dir.str()?)?;
    out.set_item("install_exists", install_exists)?;
    out.set_item("data_dir", data_dir.str()?)?;
    out.set_item("data_exists", data_exists)?;
    out.set_item("data_note", data_note)?;
    out.set_item("service_state", service_state)?;
    out.set_item("service_account", service_account)?;
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, root=None))]
pub fn cli_inst_detect_local_defaults(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    root: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let root_p = match root {
        Some(r) if !r.is_none() => path_cls.call1((r,))?,
        _ => mod_obj.getattr("ROOT")?,
    };
    let setup_name: String = mod_obj.getattr("SETUP_CONFIG_NAME")?.extract()?;
    let defaults = PyDict::new(py);
    defaults.set_item("origin", "")?;
    let pins_l = PyList::empty(py);
    defaults.set_item("pins", &pins_l)?;
    defaults.set_item("ca_pem", "")?;
    defaults.set_item("cert_pem", "")?;

    let setup_file = root_p.call_method1("joinpath", (setup_name,))?;
    if setup_file.call_method0("is_file")?.is_truthy()? {
        let sf_str: String = setup_file.str()?.extract()?;
        let loaded_opt: Option<JsonVal> = py.detach(move || {
            let raw = std::fs::read(&sf_str).ok()?;
            let stripped = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
            parse_json_val_relaxed(stripped).ok()
        });
        if let Some(jv) = loaded_opt {
            if let Ok(py_obj) = jv.to_py(py) {
                let loaded = py_obj.bind(py);
                if loaded.is_instance_of::<PyDict>() {
                    let orig = loaded.call_method1("get", ("origin",))?;
                    if orig.is_instance_of::<pyo3::types::PyString>() {
                        defaults.set_item("origin", orig.extract::<String>()?.trim())?;
                    }
                    let ps = loaded.call_method1("get", ("pins",))?;
                    if ps.is_instance_of::<PyList>() {
                        let clean_p = PyList::empty(py);
                        for p_r in ps.try_iter()? {
                            let p = p_r?;
                            if p.is_instance_of::<pyo3::types::PyString>() {
                                let s = p.extract::<String>()?.trim().to_string();
                                if !s.is_empty() {
                                    clean_p.append(s)?;
                                }
                            }
                        }
                        defaults.set_item("pins", clean_p)?;
                    }
                    let ca_rel = loaded.call_method1("get", ("ca_pem",))?;
                    if ca_rel.is_instance_of::<pyo3::types::PyString>() {
                        let cs = ca_rel.extract::<String>()?.trim().to_string();
                        if !cs.is_empty() {
                            let cp = path_cls.call1((&cs,))?;
                            let cand = if cp.call_method0("is_absolute")?.is_truthy()? {
                                cp
                            } else {
                                root_p.call_method1("joinpath", (&cs,))?
                            };
                            if cand.call_method0("is_file")?.is_truthy()? {
                                defaults.set_item("ca_pem", cand.str()?)?;
                            }
                        }
                    }
                }
            }
        }
    }
    for cand in [
        root_p.call_method1("joinpath", ("lab-ca.pem",))?,
        root_p.call_method1("joinpath", ("data", "lab-ca.pem"))?,
    ] {
        let cur_ca: String = defaults.get_item("ca_pem")?.unwrap().extract()?;
        if cur_ca.is_empty() && cand.call_method0("is_file")?.is_truthy()? {
            defaults.set_item("ca_pem", cand.str()?)?;
            break;
        }
    }
    for cand in [
        root_p.call_method1("joinpath", ("lab-cert.pem",))?,
        root_p.call_method1("joinpath", ("data", "lab-cert.pem"))?,
    ] {
        if cand.call_method0("is_file")?.is_truthy()? {
            defaults.set_item("cert_pem", cand.str()?)?;
            if defaults.get_item("pins")?.unwrap().len()? == 0 {
                if let Ok(pin) = mod_obj.call_method1("spki_pin_from_cert_file", (cand,)) {
                    defaults.set_item("pins", PyList::new(py, [pin])?)?;
                }
            }
            break;
        }
    }
    Ok(defaults.unbind())
}

#[pyfunction]
#[pyo3(signature = (address, timeout=5.0))]
pub fn cli_inst_fast_create_connection(
    py: Python<'_>,
    address: &Bound<'_, PyAny>,
    timeout: f64,
) -> PyResult<Py<PyAny>> {
    let sock_mod = py.import("socket")?;
    let select_mod = py.import("select")?;
    let time_mod = py.import("time")?;
    let errno_mod = py.import("errno")?;
    let os_mod = py.import("os")?;

    let host = address.get_item(0)?;
    let port = address.get_item(1)?;
    let addrs_any = sock_mod.call_method1("getaddrinfo", (&host, &port, 0, sock_mod.getattr("SOCK_STREAM")?))?;
    let addrs: Vec<Bound<'_, PyAny>> = addrs_any.try_iter()?.collect::<PyResult<_>>()?;
    if addrs.is_empty() {
        return Err(PyOSError::new_err("getaddrinfo returns an empty list"));
    }
    if addrs.len() == 1 {
        let kw = PyDict::new(py);
        kw.set_item("timeout", timeout)?;
        return Ok(sock_mod.getattr("create_connection")?.call((address,), Some(&kw))?.unbind());
    }
    let deadline: f64 = time_mod.call_method0("monotonic")?.extract::<f64>()? + timeout.max(0.05);
    let mut in_flight: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut idx: usize = 0;
    let mut last_err: Option<PyErr> = None;
    let mut next_start: f64 = 0.0;
    let pending_codes: [i64; 5] = [
        errno_mod.getattr("EINPROGRESS")?.extract().unwrap_or(115),
        errno_mod.getattr("EALREADY")?.extract().unwrap_or(114),
        errno_mod.getattr("EWOULDBLOCK")?.extract().unwrap_or(10035),
        10035,
        10036,
    ];
    let has_strerror = py.import("builtins")?.call_method1("hasattr", (&os_mod, "strerror"))?.is_truthy()?;
    let make_os_err = |code: i64| -> PyErr {
        let msg: String = if has_strerror {
            os_mod.call_method1("strerror", (code,)).and_then(|v| v.extract()).unwrap_or_else(|_| "connect failed".to_string())
        } else {
            "connect failed".to_string()
        };
        PyOSError::new_err((code, msg))
    };

    let close_all = |socks: Vec<Bound<'_, PyAny>>| {
        for s in socks {
            let _ = s.call_method0("close");
        }
    };

    loop {
        if !(idx < addrs.len() || !in_flight.is_empty()) {
            break;
        }
        let now: f64 = time_mod.call_method0("monotonic")?.extract()?;
        if idx < addrs.len() && (in_flight.is_empty() || now >= next_start) {
            let addr = &addrs[idx];
            idx += 1;
            next_start = now + 0.05;
            let s = sock_mod.call_method1(
                "socket",
                (addr.get_item(0)?, addr.get_item(1)?, addr.get_item(2)?),
            )?;
            s.call_method1("setblocking", (false,))?;
            let err_code: i64 = s.call_method1("connect_ex", (addr.get_item(4)?,))?.extract()?;
            if err_code == 0 {
                s.call_method1("setblocking", (true,))?;
                s.call_method1("settimeout", (timeout,))?;
                close_all(in_flight);
                return Ok(s.unbind());
            }
            if pending_codes.contains(&err_code) {
                in_flight.push(s);
            } else {
                last_err = Some(make_os_err(err_code));
                let _ = s.call_method0("close");
            }
            continue;
        }
        if in_flight.is_empty() {
            break;
        }
        let rem = deadline - now;
        if rem <= 0.0 {
            last_err = Some(PyTimeoutError::new_err("timed out"));
            break;
        }
        let wait = rem.min(if idx < addrs.len() { (next_start - now).max(0.001) } else { 1.0 });
        let flight_list = PyList::new(py, &in_flight)?;
        let sel = select_mod.call_method1("select", (PyList::empty(py), &flight_list, &flight_list, wait))?;
        let writable = sel.get_item(1)?;
        let exceptional = sel.get_item(2)?;
        let mut ready: Vec<Bound<'_, PyAny>> = Vec::new();
        for seq in [writable, exceptional] {
            for item_r in seq.try_iter()? {
                let s = item_r?;
                let mut seen = false;
                for r in &ready {
                    if r.is(&s) {
                        seen = true;
                        break;
                    }
                }
                if !seen {
                    ready.push(s);
                }
            }
        }
        for s in ready {
            in_flight.retain(|x| !x.is(&s));
            let so_err: i64 = s
                .call_method1("getsockopt", (sock_mod.getattr("SOL_SOCKET")?, sock_mod.getattr("SO_ERROR")?))?
                .extract()?;
            if so_err == 0 {
                s.call_method1("setblocking", (true,))?;
                s.call_method1("settimeout", (timeout,))?;
                close_all(in_flight);
                return Ok(s.unbind());
            }
            last_err = Some(make_os_err(so_err));
            let _ = s.call_method0("close");
        }
    }
    close_all(in_flight);
    if let Some(e) = last_err {
        Err(e)
    } else {
        Err(PyOSError::new_err("failed to connect"))
    }
}

#[pyfunction]
#[pyo3(signature = (mod_obj, origin, pins, ca_pem=None))]
pub fn cli_inst_check_server_connection(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    origin: &str,
    pins: &Bound<'_, PyAny>,
    ca_pem: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyDict>> {
    let valid_origin: String = mod_obj.call_method1("validate_origin", (origin,))?.extract()?;
    let valid_pins: Vec<String> = mod_obj.call_method1("validate_pins", (pins,))?.extract()?;
    if let Some(ca) = ca_pem {
        if !ca.is_none() && !ca.call_method0("is_file")?.is_truthy()? {
            return Err(PyValueError::new_err(format!("Không tìm thấy tệp CA: {ca}")));
        }
    }
    let url = py.import("urllib.parse")?.call_method1("urlsplit", (&valid_origin,))?;
    let host: String = url.getattr("hostname")?.extract()?;
    let port: i64 = url.getattr("port")?.extract::<Option<i64>>()?.unwrap_or(443);

    let ssl_mod = py.import("ssl")?;
    let ctx = ssl_mod.call_method1("SSLContext", (ssl_mod.getattr("PROTOCOL_TLS_CLIENT")?,))?;
    ctx.setattr("minimum_version", ssl_mod.getattr("TLSVersion")?.getattr("TLSv1_2")?)?;
    ctx.call_method0("load_default_certs")?;
    if let Some(ca) = ca_pem {
        if !ca.is_none() {
            let kw = PyDict::new(py);
            kw.set_item("cafile", ca.str()?)?;
            ctx.getattr("load_verify_locations")?.call((), Some(&kw))?;
        }
    }
    let hc_mod = py.import("http.client")?;
    let ckw = PyDict::new(py);
    ckw.set_item("timeout", 5)?;
    ckw.set_item("context", &ctx)?;
    let conn = hc_mod.getattr("HTTPSConnection")?.call((&host, port), Some(&ckw))?;

    let verify_cls = ssl_mod.getattr("SSLCertVerificationError")?;
    let run_res = (|| -> PyResult<Py<PyDict>> {
        let raw_sock = mod_obj.call_method1("_fast_create_connection", ((&host, port), 5))?;
        let wkw = PyDict::new(py);
        wkw.set_item("server_hostname", &host)?;
        let tls_sock = match ctx.getattr("wrap_socket")?.call((&raw_sock,), Some(&wkw)) {
            Ok(s) => s,
            Err(err) => {
                let _ = raw_sock.call_method0("close");
                return Err(err);
            }
        };
        conn.setattr("sock", &tls_sock)?;
        let inner = (|| -> PyResult<Py<PyDict>> {
            let bkw = PyDict::new(py);
            bkw.set_item("binary_form", true)?;
            let peer = tls_sock.getattr("getpeercert")?.call((), Some(&bkw))?;
            let actual_pin: String = mod_obj.call_method1("spki_pin_from_cert_bytes", (peer,))?.extract()?;
            if !valid_pins.iter().any(|exp| ct_eq_bytes(actual_pin.as_bytes(), exp.as_bytes())) {
                let d = PyDict::new(py);
                d.set_item("ok", false)?;
                d.set_item("actual_pin", &actual_pin)?;
                d.set_item(
                    "message",
                    format!(
                        "SPKI pin không khớp! Pin của máy chủ là {actual_pin}. Hãy kiểm tra lại chứng chỉ qua kênh tin cậy trước khi cập nhật."
                    ),
                )?;
                return Ok(d.unbind());
            }
            let rkw = PyDict::new(py);
            let hdr = PyDict::new(py);
            hdr.set_item("Accept", "application/json")?;
            rkw.set_item("headers", hdr)?;
            conn.getattr("request")?.call(("GET", "/api/v1/auth/csrf"), Some(&rkw))?;
            let resp = conn.call_method0("getresponse")?;
            resp.call_method1("read", (4096,))?;
            let status: i32 = resp.getattr("status")?.extract()?;
            let d = PyDict::new(py);
            d.set_item("status", status)?;
            d.set_item("actual_pin", &actual_pin)?;
            if (200..300).contains(&status) {
                d.set_item("ok", true)?;
                d.set_item(
                    "message",
                    format!("Kết nối thành công tới {valid_origin} (HTTP {status}, TLS + SPKI pin khớp)."),
                )?;
            } else {
                d.set_item("ok", false)?;
                d.set_item(
                    "message",
                    format!("TLS + SPKI pin khớp nhưng server trả HTTP {status}."),
                )?;
            }
            Ok(d.unbind())
        })();
        let _ = conn.call_method0("close");
        inner
    })();
    match run_res {
        Ok(d) => Ok(d),
        Err(err) if err.is_instance(py, &verify_cls) => {
            let d = PyDict::new(py);
            d.set_item("ok", false)?;
            d.set_item("message", format!("Lỗi xác minh chứng chỉ TLS/CA/tên miền: {}", err.value(py)))?;
            Ok(d.unbind())
        }
        Err(err) if err.is_instance_of::<PyOSError>(py) => {
            let d = PyDict::new(py);
            d.set_item("ok", false)?;
            d.set_item("message", format!("Không kết nối được tới {valid_origin}: {}", err.value(py)))?;
            Ok(d.unbind())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub fn cli_inst_copy_filtered_tree(
    py: Python<'_>,
    src_dir: &Bound<'_, PyAny>,
    dst_dir: &Bound<'_, PyAny>,
    allowed_names_or_exts: &Bound<'_, PyAny>,
) -> PyResult<usize> {
    let mkw = PyDict::new(py);
    mkw.set_item("parents", true)?;
    mkw.set_item("exist_ok", true)?;
    dst_dir.getattr("mkdir")?.call((), Some(&mkw))?;
    let shutil = py.import("shutil")?;
    let allowed: HashSet<String> = allowed_names_or_exts
        .try_iter()?
        .map(|r| r?.extract::<String>())
        .collect::<PyResult<_>>()?;
    let mut count = 0usize;
    for item_r in src_dir.call_method0("iterdir")?.try_iter()? {
        let item = item_r?;
        if !item.call_method0("is_file")?.is_truthy()? {
            continue;
        }
        let sfx: String = item.getattr("suffix")?.extract()?;
        let name: String = item.getattr("name")?.extract()?;
        if sfx == ".py" || allowed.contains(&name) {
            shutil.call_method1("copy2", (&item, dst_dir.call_method1("joinpath", (&name,))?))?;
            count += 1;
        }
    }
    Ok(count)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, dest_dir, *, origin="", pins=None, ca_pem=None, cert_pem=None, source_root=None, overwrite=false, launcher_filename="install_child_agent.bat", launcher_content=None))]
pub fn cli_inst_export_child_bundle(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    dest_dir: &Bound<'_, PyAny>,
    origin: &str,
    pins: Option<&Bound<'_, PyAny>>,
    ca_pem: Option<&Bound<'_, PyAny>>,
    cert_pem: Option<&Bound<'_, PyAny>>,
    source_root: Option<&Bound<'_, PyAny>>,
    overwrite: bool,
    launcher_filename: &str,
    launcher_content: Option<String>,
) -> PyResult<Py<PyDict>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let shutil = py.import("shutil")?;
    let dest = path_cls.call1((dest_dir,))?;
    let sroot = match source_root {
        Some(sr) if !sr.is_none() => path_cls.call1((sr,))?,
        _ => path_cls.call1((mod_obj.getattr("ROOT")?,))?,
    };
    if dest.call_method0("resolve")?.eq(sroot.call_method0("resolve")?)? {
        return Err(PyValueError::new_err(
            "Thư mục đích không được trùng với thư mục mã nguồn hiện tại.",
        ));
    }
    if dest.call_method0("exists")?.is_truthy()? {
        let has_items = dest.call_method0("iterdir")?.try_iter()?.next().is_some();
        if has_items && !overwrite {
            return Err(PyValueError::new_err(format!(
                "Thư mục đích đã có dữ liệu: {dest}. Hãy chọn thư mục trống hoặc bật ghi đè."
            )));
        }
    }
    let mkw = PyDict::new(py);
    mkw.set_item("parents", true)?;
    mkw.set_item("exist_ok", true)?;
    dest.getattr("mkdir")?.call((), Some(&mkw))?;

    let valid_origin: String = if !origin.trim().is_empty() {
        mod_obj.call_method1("validate_origin", (origin,))?.extract()?
    } else {
        String::new()
    };
    let mut computed_pins: Vec<String> = match pins {
        Some(p) if !p.is_none() && p.is_truthy()? => mod_obj.call_method1("validate_pins", (p,))?.extract()?,
        _ => Vec::new(),
    };
    let forbidden: HashSet<String> = mod_obj
        .getattr("FORBIDDEN_BUNDLE_NAMES")?
        .try_iter()?
        .map(|r| r?.extract::<String>())
        .collect::<PyResult<_>>()?;

    let mut copied_files: usize = 0;
    if let Some(cp) = cert_pem {
        if !cp.is_none() {
            let cert_p = path_cls.call1((cp,))?;
            let cname: String = cert_p.getattr("name")?.extract::<String>()?.to_lowercase();
            let csfx: String = cert_p.getattr("suffix")?.extract::<String>()?.to_lowercase();
            if !cert_p.call_method0("is_file")?.is_truthy()? || forbidden.contains(&cname) || csfx == ".key" {
                return Err(PyValueError::new_err(
                    "Tệp chứng chỉ máy chủ không hợp lệ hoặc là khóa bí mật.",
                ));
            }
            shutil.call_method1("copy2", (&cert_p, dest.call_method1("joinpath", ("lab-cert.pem",))?))?;
            if computed_pins.is_empty() {
                computed_pins = vec![mod_obj.call_method1("spki_pin_from_cert_file", (cert_p,))?.extract()?];
            }
        }
    }
    let mut ca_rel: Option<String> = None;
    if let Some(ca) = ca_pem {
        if !ca.is_none() {
            let ca_p = path_cls.call1((ca,))?;
            let cname: String = ca_p.getattr("name")?.extract::<String>()?.to_lowercase();
            let csfx: String = ca_p.getattr("suffix")?.extract::<String>()?.to_lowercase();
            if !ca_p.call_method0("is_file")?.is_truthy()? || forbidden.contains(&cname) || csfx == ".key" {
                return Err(PyValueError::new_err(
                    "Tệp chứng chỉ CA không hợp lệ hoặc là khóa bí mật.",
                ));
            }
            shutil.call_method1("copy2", (&ca_p, dest.call_method1("joinpath", ("lab-ca.pem",))?))?;
            ca_rel = Some("lab-ca.pem".to_string());
        }
    }

    for fname_r in mod_obj.getattr("BUNDLE_ROOT_FILES")?.try_iter()? {
        let filename: String = fname_r?.extract()?;
        let src = sroot.call_method1("joinpath", (&filename,))?;
        if !src.call_method0("is_file")?.is_truthy()? {
            return Err(PyFileNotFoundError::new_err(format!("Thiếu tệp nguồn bắt buộc: {src}")));
        }
        shutil.call_method1("copy2", (&src, dest.call_method1("joinpath", (&filename,))?))?;
        copied_files += 1;
    }

    // Also include compiled _ogk_rust.pyd if present in source_root so standalone `python -I -S` bundles run natively
    let pyd_src = sroot.call_method1("joinpath", ("_ogk_rust.pyd",))?;
    if pyd_src.call_method0("is_file")?.is_truthy()? {
        shutil.call_method1("copy2", (&pyd_src, dest.call_method1("joinpath", ("_ogk_rust.pyd",))?))?;
        copied_files += 1;
    }

    let bat_body: String = match launcher_content {
        Some(b) => b,
        None => mod_obj.getattr("CHILD_LAUNCHER_BAT")?.extract()?,
    };
    let wkw = PyDict::new(py);
    wkw.set_item("encoding", "utf-8")?;
    wkw.set_item("newline", "\r\n")?;
    dest.call_method1("joinpath", (launcher_filename,))?
        .getattr("write_text")?
        .call((bat_body,), Some(&wkw))?;
    copied_files += 1;

    copied_files += mod_obj
        .call_method1(
            "_copy_filtered_tree",
            (
                sroot.call_method1("joinpath", ("agent",))?,
                dest.call_method1("joinpath", ("agent",))?,
                ("domain_catalog.csv",),
            ),
        )?
        .extract::<usize>()?;
    let ext_src = sroot.call_method1("joinpath", ("agent", "study_extension"))?;
    let ext_dst = dest.call_method1("joinpath", ("agent", "study_extension"))?;
    if ext_dst.call_method0("exists")?.is_truthy()? {
        shutil.call_method1("rmtree", (&ext_dst,))?;
    }
    shutil.call_method1("copytree", (&ext_src, &ext_dst))?;
    for p_r in ext_dst.call_method1("rglob", ("*",))?.try_iter()? {
        if p_r?.call_method0("is_file")?.is_truthy()? {
            copied_files += 1;
        }
    }

    let srv_dst = dest.call_method1("joinpath", ("server",))?;
    srv_dst.getattr("mkdir")?.call((), Some(&mkw))?;
    shutil.call_method1(
        "copy2",
        (
            sroot.call_method1("joinpath", ("server", "__init__.py"))?,
            srv_dst.call_method1("joinpath", ("__init__.py",))?,
        ),
    )?;
    copied_files += 1;
    copied_files += mod_obj
        .call_method1(
            "_copy_filtered_tree",
            (
                sroot.call_method1("joinpath", ("server", "app"))?,
                srv_dst.call_method1("joinpath", ("app",))?,
                PyTuple::empty(py),
            ),
        )?
        .extract::<usize>()?;

    let scr_dst = dest.call_method1("joinpath", ("scripts",))?;
    scr_dst.getattr("mkdir")?.call((), Some(&mkw))?;
    for sname_r in mod_obj.getattr("BUNDLE_SCRIPTS")?.try_iter()? {
        let sname: String = sname_r?.extract()?;
        shutil.call_method1(
            "copy2",
            (
                sroot.call_method1("joinpath", ("scripts", &sname))?,
                scr_dst.call_method1("joinpath", (&sname,))?,
            ),
        )?;
        copied_files += 1;
    }

    if !valid_origin.is_empty() || !computed_pins.is_empty() || ca_rel.is_some() {
        let setup_p = PyDict::new(py);
        setup_p.set_item("origin", &valid_origin)?;
        setup_p.set_item("pins", &computed_pins)?;
        match ca_rel {
            Some(c) => setup_p.set_item("ca_pem", c)?,
            None => setup_p.set_item("ca_pem", py.None())?,
        }
        let jv = JsonVal::from_py(setup_p.as_any())?;
        let jtxt = py.detach(|| jv.to_json_pretty_string(2));
        let w2 = PyDict::new(py);
        w2.set_item("encoding", "utf-8")?;
        let setup_name: String = mod_obj.getattr("SETUP_CONFIG_NAME")?.extract()?;
        dest.call_method1("joinpath", (setup_name,))?
            .getattr("write_text")?
            .call((format!("{jtxt}\n"),), Some(&w2))?;
    }

    let out = PyDict::new(py);
    out.set_item("destination", dest.str()?)?;
    out.set_item("files", copied_files)?;
    out.set_item("origin", valid_origin)?;
    out.set_item("pins", computed_pins)?;
    Ok(out.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, zip_path=None, *, origin="", pins=None, ca_pem=None, cert_pem=None, source_root=None, overwrite=true))]
pub fn cli_inst_export_child_zip(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    zip_path: Option<&Bound<'_, PyAny>>,
    origin: &str,
    pins: Option<&Bound<'_, PyAny>>,
    ca_pem: Option<&Bound<'_, PyAny>>,
    cert_pem: Option<&Bound<'_, PyAny>>,
    source_root: Option<&Bound<'_, PyAny>>,
    overwrite: bool,
) -> PyResult<Py<PyDict>> {
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let target = match zip_path {
        Some(z) if !z.is_none() => path_cls.call1((z,))?,
        _ => mod_obj
            .getattr("ROOT")?
            .call_method1("joinpath", (mod_obj.getattr("DEFAULT_CHILD_ZIP_NAME")?,))?,
    };
    if target.call_method0("exists")?.is_truthy()? && !overwrite {
        return Err(PyValueError::new_err(format!("Tệp .zip đã tồn tại: {target}")));
    }
    let mkw = PyDict::new(py);
    mkw.set_item("parents", true)?;
    mkw.set_item("exist_ok", true)?;
    target.getattr("parent")?.getattr("mkdir")?.call((), Some(&mkw))?;

    let td_mod = py.import("tempfile")?;
    let td_kw = PyDict::new(py);
    td_kw.set_item("prefix", "ogk_child_zip_")?;
    let cm = td_mod.getattr("TemporaryDirectory")?.call((), Some(&td_kw))?;
    let tmp_dir = cm.call_method0("__enter__")?;
    let res = (|| -> PyResult<Py<PyDict>> {
        let stage_dir = path_cls.call1((tmp_dir,))?.call_method1("joinpath", ("stage",))?;
        let bkw = PyDict::new(py);
        bkw.set_item("origin", origin)?;
        bkw.set_item("pins", pins.map(|p| p.clone()).unwrap_or_else(|| PyTuple::empty(py).into_any()))?;
        bkw.set_item("ca_pem", ca_pem.map(|p| p.clone()).unwrap_or_else(|| py.None().into_bound(py)))?;
        bkw.set_item("cert_pem", cert_pem.map(|p| p.clone()).unwrap_or_else(|| py.None().into_bound(py)))?;
        bkw.set_item("source_root", source_root.map(|p| p.clone()).unwrap_or_else(|| mod_obj.getattr("ROOT").unwrap()))?;
        bkw.set_item("overwrite", true)?;
        bkw.set_item("launcher_filename", "Chay_May_Con.bat")?;
        bkw.set_item("launcher_content", mod_obj.getattr("CHAY_MAY_CON_BAT")?)?;
        let binfo = mod_obj.getattr("export_child_bundle")?.call((&stage_dir,), Some(&bkw))?;

        let tmp_zip = target.call_method1("with_suffix", (".zip.tmp",))?;
        let zip_mod = py.import("zipfile")?;
        let zkw = PyDict::new(py);
        zkw.set_item("compression", zip_mod.getattr("ZIP_DEFLATED")?)?;
        let zf = zip_mod.getattr("ZipFile")?.call((&tmp_zip, "w"), Some(&zkw))?;
        let zcm = zf.call_method0("__enter__")?;
        let forbidden: HashSet<String> = mod_obj
            .getattr("FORBIDDEN_BUNDLE_NAMES")?
            .try_iter()?
            .map(|r| r?.extract::<String>())
            .collect::<PyResult<_>>()?;
        let mut archived: Vec<String> = Vec::new();
        let z_res = (|| -> PyResult<()> {
            let items = py.import("builtins")?.call_method1("sorted", (stage_dir.call_method1("rglob", ("*",))?,))?;
            for it_r in items.try_iter()? {
                let it = it_r?;
                if !it.call_method0("is_file")?.is_truthy()? {
                    continue;
                }
                let rel: String = it.call_method1("relative_to", (&stage_dir,))?.call_method0("as_posix")?.extract()?;
                let nm: String = it.getattr("name")?.extract::<String>()?.to_lowercase();
                let sx: String = it.getattr("suffix")?.extract::<String>()?.to_lowercase();
                if forbidden.contains(&nm) || matches!(sx.as_str(), ".key" | ".sqlite3" | ".sqlite3-shm" | ".sqlite3-wal" | ".db" | ".pyc") {
                    return Err(PyValueError::new_err(format!("Phát hiện tệp cấm trong gói xuất: {rel}")));
                }
                let akw = PyDict::new(py);
                akw.set_item("arcname", &rel)?;
                zcm.getattr("write")?.call((&it,), Some(&akw))?;
                archived.push(rel);
            }
            Ok(())
        })();
        let _ = zf.call_method1("__exit__", (py.None(), py.None(), py.None()));
        z_res?;
        tmp_zip.call_method1("replace", (&target,))?;

        let size_bytes: u64 = target.call_method0("stat")?.getattr("st_size")?.extract()?;
        let out = PyDict::new(py);
        out.set_item("zip_path", target.str()?)?;
        out.set_item("files", archived.len())?;
        out.set_item("size_bytes", size_bytes)?;
        out.set_item("origin", binfo.get_item("origin")?)?;
        out.set_item("pins", binfo.get_item("pins")?)?;
        out.set_item("entries", archived)?;
        Ok(out.unbind())
    })();
    let _ = cm.call_method1("__exit__", (py.None(), py.None(), py.None()));
    res
}

#[pyfunction]
#[pyo3(signature = (child_account="<tai_khoan_tre>"))]
pub fn cli_inst_pairing_instructions(child_account: &str) -> String {
    format!(
        "Các bước tiếp theo trên máy của trẻ để ghép đôi:\n\
        1. Đăng nhập trực tiếp (console, không dùng RDP) bằng tài khoản Standard User '{child_account}'.\n\
        2. Đợi cửa sổ chào và biểu tượng chiếc khiên OpenGuard Kids xuất hiện ở khay hệ thống (có thể nằm trong mũi tên ^ ở Taskbar).\n\
        3. Trên Web Dashboard của phụ huynh: chọn hồ sơ trẻ -> tạo mã ghép đôi 8 ký tự (hiệu lực 10 phút).\n\
        4. Trên Tray ở máy trẻ: bấm 'Ghép đôi với phụ huynh' và nhập mã 8 ký tự."
    )
}

#[pyfunction]
pub fn cli_inst_study_extension_path(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let os_env = py.import("os")?.getattr("environ")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let pf: String = os_env.call_method1("get", ("ProgramFiles", r"C:\Program Files"))?.extract()?;
    let dir_n: String = mod_obj.getattr("INSTALL_DIR_NAME")?.extract()?;
    let installed = path_cls.call1((pf,))?.call_method1("joinpath", (dir_n, "agent", "study_extension"))?;
    if installed.call_method0("is_dir")?.is_truthy()? {
        Ok(installed.unbind())
    } else {
        Ok(mod_obj
            .getattr("ROOT")?
            .call_method1("joinpath", ("agent", "study_extension"))?
            .unbind())
    }
}

// ============================================================================
// GUI & CLI implementation for install_child_agent.py
// ============================================================================

fn inst_gui_set_log_visible(ctx: &Bound<'_, PyAny>, show: bool) -> PyResult<()> {
    let st = ctx.get_item("state")?;
    if st.get_item("closing")?.is_truthy()? || st.get_item("log_visible")?.is_truthy()? == show {
        return Ok(());
    }
    st.set_item("log_visible", show)?;
    let log_box = ctx.get_item("log_box")?;
    let btn_t = ctx.get_item("btn_toggle_log")?;
    let root = ctx.get_item("root")?;
    if show {
        let pkw = PyDict::new(ctx.py());
        pkw.set_item("fill", "both")?;
        pkw.set_item("expand", true)?;
        pkw.set_item("pady", (4, 4))?;
        log_box.getattr("pack")?.call((), Some(&pkw))?;
        let ckw = PyDict::new(ctx.py());
        ckw.set_item("text", "Ẩn nhật ký")?;
        btn_t.getattr("configure")?.call((), Some(&ckw))?;
        let sh: i64 = root.call_method0("winfo_screenheight")?.extract()?;
        let max_h = 560i64.max(620i64.min(sh - 80));
        let ch: i64 = root.call_method0("winfo_height")?.extract()?;
        if ch < max_h {
            let cw: i64 = root.call_method0("winfo_width")?.extract()?;
            root.call_method1("geometry", (format!("{}x{max_h}", cw.max(640)),))?;
        }
    } else {
        log_box.call_method0("pack_forget")?;
        let ckw = PyDict::new(ctx.py());
        ckw.set_item("text", "Xem nhật ký")?;
        btn_t.getattr("configure")?.call((), Some(&ckw))?;
        let cw: i64 = root.call_method0("winfo_width")?.extract()?;
        root.call_method1("geometry", (format!("{}x480", cw.max(640)),))?;
    }
    Ok(())
}

fn inst_gui_log(ctx: &Bound<'_, PyAny>, msg: &str) -> PyResult<()> {
    if ctx.get_item("state")?.get_item("closing")?.is_truthy()? {
        return Ok(());
    }
    let lt = ctx.get_item("log_text")?;
    let kw_n = PyDict::new(ctx.py());
    kw_n.set_item("state", "normal")?;
    lt.getattr("configure")?.call((), Some(&kw_n))?;
    lt.call_method1("insert", ("end", format!("{}\n", msg.trim_end())))?;
    lt.call_method1("see", ("end",))?;
    let kw_d = PyDict::new(ctx.py());
    kw_d.set_item("state", "disabled")?;
    lt.getattr("configure")?.call((), Some(&kw_d))?;
    Ok(())
}

fn inst_gui_sync_ca_row(ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let ca_s: String = ctx.get_item("ca_var")?.call_method0("get")?.extract()?;
    let p1_s: String = ctx.get_item("pin1_var")?.call_method0("get")?.extract()?;
    let ca_lbl = ctx.get_item("ca_lbl")?;
    let ca_entry = ctx.get_item("ca_entry")?;
    let ca_btn = ctx.get_item("ca_btn")?;
    if !ca_s.trim().is_empty() || !p1_s.trim().is_empty() {
        ca_lbl.call_method0("grid_forget")?;
        ca_entry.call_method0("grid_forget")?;
        ca_btn.call_method0("grid_forget")?;
    } else {
        let py = ctx.py();
        let k1 = PyDict::new(py);
        k1.set_item("row", 3)?; k1.set_item("column", 0)?; k1.set_item("sticky", "w")?; k1.set_item("pady", 3)?;
        ca_lbl.getattr("grid")?.call((), Some(&k1))?;
        let k2 = PyDict::new(py);
        k2.set_item("row", 3)?; k2.set_item("column", 1)?; k2.set_item("sticky", "ew")?; k2.set_item("padx", (8, 6))?; k2.set_item("pady", 3)?;
        ca_entry.getattr("grid")?.call((), Some(&k2))?;
        let k3 = PyDict::new(py);
        k3.set_item("row", 3)?; k3.set_item("column", 2)?; k3.set_item("pady", 3)?;
        ca_btn.getattr("grid")?.call((), Some(&k3))?;
    }
    Ok(())
}

fn inst_gui_refresh_env(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let st = ctx.get_item("state")?;
    if st.get_item("closing")?.is_truthy()? {
        return Ok(());
    }
    let mod_obj = ctx.get_item("mod")?;
    let svc = mod_obj.call_method0("inspect_agent_status")?;
    let svc_st: String = svc.get_item("service_state")?.extract()?;
    let svc_acc: String = svc.get_item("service_account")?.extract()?;
    let installed = svc.get_item("install_exists")?.is_truthy()? || svc_st != "Chưa cài đặt";
    st.set_item("service_installed", installed)?;
    let rkw = PyDict::new(py);
    rkw.set_item("state", if installed { "normal" } else { "disabled" })?;
    ctx.get_item("btn_remove")?.getattr("configure")?.call((), Some(&rkw))?;
    let svc_name: String = mod_obj.getattr("SERVICE_NAME")?.extract()?;
    let mut svc_line = format!("Service '{svc_name}': {svc_st}");
    if !svc_acc.is_empty() {
        svc_line.push_str(&format!(" ({svc_acc})"));
    }
    if installed {
        let wf = mod_obj.call_method0("read_web_filter_status")?;
        let desc: String = mod_obj.call_method1("describe_web_filter_status", (wf,))?.extract()?;
        svc_line.push_str(&format!(" · {desc}"));
    }
    ctx.get_item("svc_summary_var")?.call_method1("set", (svc_line,))?;

    let pythons = mod_obj.call_method0("find_all_users_pythons")?;
    let mut py_paths: Vec<String> = Vec::new();
    let mut first_ver = String::new();
    for item_r in pythons.try_iter()? {
        let item = item_r?;
        if first_ver.is_empty() {
            first_ver = item.get_item("version")?.extract()?;
        }
        py_paths.push(item.get_item("path")?.extract()?);
    }
    st.set_item("py_paths", &py_paths)?;
    let python_var = ctx.get_item("python_var")?;
    let cur_py: String = python_var.call_method0("get")?.extract()?;
    if !py_paths.is_empty() && cur_py.trim().is_empty() {
        python_var.call_method1("set", (&py_paths[0],))?;
    }

    let uv_found = mod_obj.call_method1("find_uv_exe", (&pythons,))?;
    let uv_var = ctx.get_item("uv_var")?;
    let cur_uv: String = uv_var.call_method0("get")?.extract()?;
    if !uv_found.is_none() && cur_uv.trim().is_empty() {
        uv_var.call_method1("set", (uv_found.str()?,))?;
    }

    let users: Vec<String> = mod_obj.call_method0("list_standard_user_accounts")?.extract()?;
    ctx.get_item("child_combo")?.set_item("values", &users)?;
    let child_var = ctx.get_item("child_var")?;
    let cur_child: String = child_var.call_method0("get")?.extract()?;
    if !users.is_empty() && cur_child.trim().is_empty() {
        child_var.call_method1("set", (&users[0],))?;
    }

    let adapters: Vec<String> = mod_obj.call_method0("list_active_network_adapters")?.extract()?;
    st.set_item("adapters", &adapters)?;
    let iface_var = ctx.get_item("iface_var")?;
    let upstream_var = ctx.get_item("upstream_var")?;
    if !st.get_item("web_detected")?.is_truthy()? {
        st.set_item("web_detected", true)?;
        let web = mod_obj.call_method0("detect_web_filter_defaults")?;
        st.set_item("web_defaults", &web)?;
        let wf_hint = ctx.get_item("web_filter_hint_var")?;
        if !web.is_none() {
            let w_iface: String = web.get_item("interface")?.extract()?;
            let w_up: String = web.get_item("upstream")?.extract()?;
            let w_src: String = web.get_item("source")?.extract()?;
            let w_oth: Vec<String> = web.get_item("others")?.extract()?;
            iface_var.call_method1("set", (&w_iface,))?;
            upstream_var.call_method1("set", (&w_up,))?;
            let orig_lbl = if w_src == "dns" { "DNS hiện tại" } else { "gateway" };
            let mut hint = format!("Card mạng: {w_iface} · upstream ({orig_lbl}): {w_up}");
            if !w_oth.is_empty() {
                hint.push_str(&format!(" · Card khác không được lọc: {}", w_oth.join(", ")));
            }
            wf_hint.call_method1("set", (hint,))?;
        } else {
            wf_hint.call_method1(
                "set",
                ("Không tự nhận được card mạng thật; chỉnh trong 'Nâng cao...' trước khi bật.",),
            )?;
        }
    }
    let cur_iface: String = iface_var.call_method0("get")?.extract()?;
    if !adapters.is_empty() && cur_iface.trim().is_empty() {
        iface_var.call_method1("set", (&adapters[0],))?;
    }

    let plat: String = py.import("sys")?.getattr("platform")?.extract()?;
    let admin_ok = ctx.get_item("admin_ok")?.is_truthy()?;
    let has_py = !py_paths.is_empty() || !python_var.call_method0("get")?.extract::<String>()?.trim().is_empty();
    let has_uv = !uv_found.is_none() || !uv_var.call_method0("get")?.extract::<String>()?.trim().is_empty();
    let mut missing: Vec<&str> = Vec::new();
    if plat == "win32" && !mod_obj.call_method0("is_windows_64bit")?.is_truthy()? {
        missing.push("Yêu cầu Windows 10/11 64-bit.");
    }
    if plat == "win32" && !admin_ok {
        missing.push("Chưa có quyền Administrator để cài/gỡ Windows Service.");
    }
    if !has_py {
        missing.push("Thiếu Python x64 >= 3.11 (Install Python for all users trong Program Files).");
    }
    if !has_uv {
        missing.push("Thiếu uv.exe.");
    }
    if users.is_empty() {
        missing.push("Chưa phát hiện tài khoản Standard User cục bộ (hãy nhập tay nếu dùng tài khoản domain).");
    }

    let bfa = ctx.get_item("btn_fix_admin")?;
    let bfu = ctx.get_item("btn_fix_uv")?;
    bfa.call_method0("pack_forget")?;
    bfu.call_method0("pack_forget")?;
    if plat == "win32" && !admin_ok {
        let pk = PyDict::new(py);
        pk.set_item("side", "left")?;
        pk.set_item("padx", (0, 4))?;
        bfa.getattr("pack")?.call((), Some(&pk))?;
    }
    if has_py && !has_uv {
        let pk = PyDict::new(py);
        pk.set_item("side", "left")?;
        bfu.getattr("pack")?.call((), Some(&pk))?;
    }

    let ok_bg: String = ctx.get_item("OK_BG")?.extract()?;
    let ok_fg: String = ctx.get_item("OK_FG")?.extract()?;
    let warn_bg: String = ctx.get_item("WARN_BG")?.extract()?;
    let warn_fg: String = ctx.get_item("WARN_FG")?.extract()?;
    let ready_lbl = ctx.get_item("ready_lbl")?;
    let ready_detail_lbl = ctx.get_item("ready_detail_lbl")?;
    let bg = if missing.is_empty() {
        let pv = if first_ver.is_empty() { "tùy chỉnh" } else { &first_ver };
        ctx.get_item("ready_title_var")?.call_method1("set", (format!("✓ Sẵn sàng cài đặt · Admin · Python {pv} · uv.exe đã sẵn sàng"),))?;
        let kw = PyDict::new(py);
        kw.set_item("bg", &ok_bg)?;
        kw.set_item("fg", &ok_fg)?;
        ready_lbl.getattr("configure")?.call((), Some(&kw))?;
        ready_detail_lbl.call_method0("pack_forget")?;
        &ok_bg
    } else {
        ctx.get_item("ready_title_var")?.call_method1("set", ("⚠ Cần chuẩn bị trước khi cài đặt lên máy trẻ",))?;
        let kw = PyDict::new(py);
        kw.set_item("bg", &warn_bg)?;
        kw.set_item("fg", &warn_fg)?;
        ready_lbl.getattr("configure")?.call((), Some(&kw))?;
        ctx.get_item("ready_detail_var")?.call_method1("set", (missing.join(" "),))?;
        ready_detail_lbl.getattr("configure")?.call((), Some(&kw))?;
        let pkw = PyDict::new(py);
        pkw.set_item("fill", "x")?;
        pkw.set_item("pady", (4, 0))?;
        ready_detail_lbl.getattr("pack")?.call((), Some(&pkw))?;
        &warn_bg
    };
    for name in ["ready_box", "ready_top", "quick_fix_frame"] {
        let ckw = PyDict::new(py);
        ckw.set_item("bg", bg)?;
        ctx.get_item(name)?.getattr("configure")?.call((), Some(&ckw))?;
    }
    inst_gui_sync_ca_row(ctx)
}

fn inst_gui_on_elevate(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let mut extra = vec!["--gui".to_string()];
    for (var, flag) in [
        ("origin_var", "--origin"),
        ("child_var", "--child-account"),
        ("ca_var", "--ca"),
        ("pin1_var", "--pin"),
        ("pin2_var", "--pin"),
    ] {
        let v: String = ctx.get_item(var)?.call_method0("get")?.extract()?;
        if !v.trim().is_empty() {
            extra.push(flag.to_string());
            extra.push(v.trim().to_string());
        }
    }
    if ctx.get_item("mod")?.call_method1("relaunch_as_admin", (extra,))?.is_truthy()? {
        ctx.get_item("state")?.set_item("closing", true)?;
        ctx.get_item("root")?.call_method0("destroy")?;
    } else {
        let kw = PyDict::new(py);
        kw.set_item("parent", ctx.get_item("root")?)?;
        ctx.get_item("messagebox")?.getattr("showerror")?.call(
            ("OpenGuard Kids", "Không thể yêu cầu quyền Administrator (UAC bị hủy hoặc lỗi hệ thống)."),
            Some(&kw),
        )?;
    }
    Ok(())
}

fn inst_gui_on_install_uv(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let py_str: String = ctx.get_item("python_var")?.call_method0("get")?.extract::<String>()?.trim().to_string();
    let root = ctx.get_item("root")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    if py_str.is_empty() || !path_cls.call1((&py_str,))?.call_method0("is_file")?.is_truthy()? {
        let kw = PyDict::new(py);
        kw.set_item("parent", &root)?;
        ctx.get_item("messagebox")?.getattr("showerror")?.call(
            ("OpenGuard Kids", "Chưa tìm thấy Python trong Program Files để cài uv."),
            Some(&kw),
        )?;
        return Ok(());
    }
    inst_gui_set_log_visible(ctx, true)?;
    inst_gui_log(ctx, &format!("> Đang cài uv bằng {py_str} -m pip install uv ..."))?;
    let wp = PyDict::new(py);
    wp.set_item("ctx", ctx)?;
    wp.set_item("py_str", py_str)?;
    let w_cb = Py::new(py, InstCmd { kind: "uv_worker".to_string(), payload: wp.into_any().unbind() })?;
    let tkw = PyDict::new(py);
    tkw.set_item("target", w_cb)?;
    tkw.set_item("daemon", true)?;
    py.import("threading")?.getattr("Thread")?.call((), Some(&tkw))?.call_method0("start")?;
    Ok(())
}

fn inst_gui_collect_pins(ctx: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let mut out = Vec::new();
    for k in ["pin1_var", "pin2_var"] {
        let v: String = ctx.get_item(k)?.call_method0("get")?.extract()?;
        if !v.trim().is_empty() {
            out.push(v.trim().to_string());
        }
    }
    Ok(out)
}

fn inst_gui_run_ps_bg(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    title: &str,
    script: &str,
    on_success: Option<Py<PyAny>>,
) -> PyResult<()> {
    inst_gui_set_log_visible(ctx, true)?;
    inst_gui_log(ctx, &format!("\n=== {title} ==="))?;
    let wp = PyDict::new(py);
    wp.set_item("ctx", ctx)?;
    wp.set_item("title", title)?;
    wp.set_item("script", script)?;
    wp.set_item("on_success", on_success.unwrap_or_else(|| py.None()))?;
    let cb = Py::new(py, InstCmd { kind: "ps_worker".to_string(), payload: wp.into_any().unbind() })?;
    let tkw = PyDict::new(py);
    tkw.set_item("target", cb)?;
    tkw.set_item("daemon", true)?;
    py.import("threading")?.getattr("Thread")?.call((), Some(&tkw))?.call_method0("start")?;
    Ok(())
}

fn inst_gui_require_admin_prompt(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<bool> {
    if ctx.get_item("admin_ok")?.is_truthy()? {
        return Ok(true);
    }
    let kw = PyDict::new(py);
    kw.set_item("parent", ctx.get_item("root")?)?;
    if ctx
        .get_item("messagebox")?
        .getattr("askyesno")?
        .call(
            ("OpenGuard Kids", "Thao tác này cần quyền Administrator.\nBạn có muốn mở lại trình cài đặt với quyền Administrator (UAC) không?"),
            Some(&kw),
        )?
        .is_truthy()?
    {
        inst_gui_on_elevate(py, ctx)?;
    }
    Ok(false)
}

fn inst_gui_web_filter_script(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<String> {
    let mod_obj = ctx.get_item("mod")?;
    let st = ctx.get_item("state")?;
    let kw = PyDict::new(py);
    kw.set_item("action", "Auto")?;
    kw.set_item("interface_alias", ctx.get_item("iface_var")?.call_method0("get")?)?;
    kw.set_item("upstream", ctx.get_item("upstream_var")?.call_method0("get")?)?;
    kw.set_item("manage_browser_dns", ctx.get_item("manage_doh_var")?.call_method0("get")?)?;
    kw.set_item("allow_additional_adapters", st.get_item("adapters")?.len()? > 1)?;
    kw.set_item("apply", true)?;
    mod_obj.getattr("build_f2_network_ps_script")?.call((), Some(&kw))?.extract()
}

fn inst_gui_enable_web_filter(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    parent: Option<Bound<'_, PyAny>>,
    confirm: bool,
) -> PyResult<()> {
    if !inst_gui_require_admin_prompt(py, ctx)? {
        return Ok(());
    }
    let par = parent.unwrap_or_else(|| ctx.get_item("root").unwrap());
    let mb = ctx.get_item("messagebox")?;
    let kw = PyDict::new(py);
    kw.set_item("parent", &par)?;
    let script = match inst_gui_web_filter_script(py, ctx) {
        Ok(s) => s,
        Err(err) => {
            mb.getattr("showerror")?.call(
                ("OpenGuard Kids", format!("{}\n(Chỉnh card mạng / upstream trong 'Nâng cao...')", err.value(py))),
                Some(&kw),
            )?;
            return Ok(());
        }
    };
    if confirm {
        let iface: String = ctx.get_item("iface_var")?.call_method0("get")?.extract()?;
        let up: String = ctx.get_item("upstream_var")?.call_method0("get")?.extract()?;
        let doh = ctx.get_item("manage_doh_var")?.call_method0("get")?.is_truthy()?;
        let msg = format!(
            "Khi tài khoản trẻ đăng nhập, DNS của card '{iface}' sẽ chuyển sang Agent (127.0.0.1), truy vấn được phép chuyển tiếp tới {up}.\n{}Service tự khôi phục DNS gốc khi dừng.\n\nTiếp tục?",
            if doh { "Chrome/Edge sẽ tắt Secure DNS (DoH). " } else { "" }
        );
        if !mb.getattr("askyesno")?.call(("Bật lọc website", msg), Some(&kw))?.is_truthy()? {
            return Ok(());
        }
    }
    let ok_cb = Py::new(py, InstCmd { kind: "log_wf_note".to_string(), payload: ctx.clone().unbind() })?;
    inst_gui_run_ps_bg(py, ctx, "Bật lọc website", &script, Some(ok_cb.into_any()))
}

fn inst_gui_disable_web_filter(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    parent: Option<Bound<'_, PyAny>>,
) -> PyResult<()> {
    if !inst_gui_require_admin_prompt(py, ctx)? {
        return Ok(());
    }
    let par = parent.unwrap_or_else(|| ctx.get_item("root").unwrap());
    let kw = PyDict::new(py);
    kw.set_item("parent", par)?;
    if !ctx
        .get_item("messagebox")?
        .getattr("askyesno")?
        .call(("Tắt lọc website", "Tắt lọc website và khôi phục DNS gốc của máy?"), Some(&kw))?
        .is_truthy()?
    {
        return Ok(());
    }
    let fkw = PyDict::new(py);
    fkw.set_item("action", "AutoOff")?;
    fkw.set_item("apply", true)?;
    let script: String = ctx
        .get_item("mod")?
        .getattr("build_f2_network_ps_script")?
        .call((), Some(&fkw))?
        .extract()?;
    inst_gui_run_ps_bg(py, ctx, "Tắt lọc website", &script, None)
}

fn inst_gui_on_check_server(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let mod_obj = ctx.get_item("mod")?;
    let ca_s: String = ctx.get_item("ca_var")?.call_method0("get")?.extract()?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let ca_path = if ca_s.trim().is_empty() {
        py.None()
    } else {
        path_cls.call1((ca_s.trim(),))?.unbind()
    };
    let pins = inst_gui_collect_pins(ctx)?;
    let orig_in: String = ctx.get_item("origin_var")?.call_method0("get")?.extract()?;
    let origin = match (|| -> PyResult<String> {
        let o: String = mod_obj.call_method1("validate_origin", (orig_in,))?.extract()?;
        mod_obj.call_method1("validate_pins", (&pins,))?;
        Ok(o)
    })() {
        Ok(o) => o,
        Err(err) => {
            let kw = PyDict::new(py);
            kw.set_item("parent", ctx.get_item("root")?)?;
            ctx.get_item("messagebox")?.getattr("showerror")?.call(
                ("OpenGuard Kids", format!("{}\n(Có thể chọn chứng chỉ hoặc nhập SPKI Pin trong 'Nâng cao...')", err.value(py))),
                Some(&kw),
            )?;
            return Ok(());
        }
    };
    inst_gui_log(ctx, &format!("\n> Đang kiểm tra kết nối TLS + SPKI pin tới {origin} ..."))?;
    let wp = PyDict::new(py);
    wp.set_item("ctx", ctx)?;
    wp.set_item("origin", origin)?;
    wp.set_item("pins", pins)?;
    wp.set_item("ca_path", ca_path)?;
    let wcb = Py::new(py, InstCmd { kind: "check_worker".to_string(), payload: wp.into_any().unbind() })?;
    let tkw = PyDict::new(py);
    tkw.set_item("target", wcb)?;
    tkw.set_item("daemon", true)?;
    py.import("threading")?.getattr("Thread")?.call((), Some(&tkw))?.call_method0("start")?;
    Ok(())
}

fn inst_gui_on_install(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    if !inst_gui_require_admin_prompt(py, ctx)? {
        return Ok(());
    }
    let mod_obj = ctx.get_item("mod")?;
    let root = ctx.get_item("root")?;
    let mb = ctx.get_item("messagebox")?;
    let err_kw = PyDict::new(py);
    err_kw.set_item("parent", &root)?;
    let vkw = PyDict::new(py);
    vkw.set_item("origin", ctx.get_item("origin_var")?.call_method0("get")?)?;
    vkw.set_item("pins", inst_gui_collect_pins(ctx)?)?;
    vkw.set_item("child_account", ctx.get_item("child_var")?.call_method0("get")?)?;
    vkw.set_item("python_exe", ctx.get_item("python_var")?.call_method0("get")?)?;
    vkw.set_item("uv_exe", ctx.get_item("uv_var")?.call_method0("get")?)?;
    vkw.set_item("ca_pem", ctx.get_item("ca_var")?.call_method0("get")?)?;
    let cfg = match mod_obj.getattr("validate_install_config")?.call((), Some(&vkw)) {
        Ok(c) => c,
        Err(err) => {
            mb.getattr("showerror")?.call(
                ("OpenGuard Kids", format!("{}\n(Kiểm tra lại thông số trong 'Nâng cao...' nếu gói chưa kèm child-setup.json)", err.value(py))),
                Some(&err_kw),
            )?;
            return Ok(());
        }
    };
    let want_wf = ctx.get_item("web_filter_var")?.call_method0("get")?.is_truthy()?;
    let web_script = if want_wf {
        match inst_gui_web_filter_script(py, ctx) {
            Ok(s) => s,
            Err(err) => {
                mb.getattr("showerror")?.call(
                    ("OpenGuard Kids", format!("Lọc website: {}\n(Chỉnh card mạng / upstream trong 'Nâng cao...' hoặc bỏ tick)", err.value(py))),
                    Some(&err_kw),
                )?;
                return Ok(());
            }
        }
    } else {
        String::new()
    };
    let ca_p = cfg.getattr("ca_pem")?;
    let ca_label: String = if !ca_p.is_none() { ca_p.getattr("name")?.extract()? } else { "(hệ thống)".to_string() };
    let wf_line = if want_wf {
        let iface: String = ctx.get_item("iface_var")?.call_method0("get")?.extract()?;
        let up: String = ctx.get_item("upstream_var")?.call_method0("get")?.extract()?;
        format!("BẬT — card {iface}, upstream {up}")
    } else {
        "tắt".to_string()
    };
    let c_orig: String = cfg.getattr("origin")?.extract()?;
    let c_acc: String = cfg.getattr("child_account")?.extract()?;
    let summary = format!(
        "Xác nhận cài đặt OpenGuard Kids lên máy trẻ?\n\n\
        - Máy Mẹ: {c_orig}\n\
        - Tài khoản trẻ: {c_acc}\n\
        - Chứng chỉ CA: {ca_label}\n\
        - Lọc website: {wf_line}\n\n\
        Trình cài đặt sẽ cấu hình Windows Service OpenGuardKids (LocalSystem), đồng bộ uv.lock và khởi động dịch vụ."
    );
    if !mb.getattr("askyesno")?.call(("Xác nhận cài đặt", summary), Some(&err_kw))?.is_truthy()? {
        return Ok(());
    }
    let ikw = PyDict::new(py);
    ikw.set_item("action", "Install")?;
    ikw.set_item("origin", cfg.getattr("origin")?)?;
    ikw.set_item("pins", cfg.getattr("pins")?)?;
    ikw.set_item("child_account", &c_acc)?;
    ikw.set_item("ca_pem", ca_p)?;
    ikw.set_item("python_exe", cfg.getattr("python_exe")?)?;
    ikw.set_item("uv_exe", cfg.getattr("uv_exe")?)?;
    ikw.set_item("apply", true)?;
    let script: String = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?.extract()?;
    ctx.set_item("_inst_child", c_acc)?;
    ctx.set_item("_inst_wf", want_wf)?;
    ctx.set_item("_inst_wscript", web_script)?;
    let after_cb = Py::new(py, InstCmd { kind: "after_install".to_string(), payload: ctx.clone().unbind() })?;
    inst_gui_run_ps_bg(py, ctx, "Cài đặt OpenGuard Kids Agent", &script, Some(after_cb.into_any()))
}

fn inst_gui_on_remove(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    if !inst_gui_require_admin_prompt(py, ctx)? {
        return Ok(());
    }
    let mb = ctx.get_item("messagebox")?;
    let kw = PyDict::new(py);
    kw.set_item("parent", ctx.get_item("root")?)?;
    let choice = mb.getattr("askyesnocancel")?.call(
        (
            "Gỡ cài đặt OpenGuard Kids",
            "Chọn phương thức gỡ cài đặt:\n\n- YES: Gỡ chuẩn có xác thực phụ huynh trên máy chủ.\n- NO: Gỡ khẩn cấp ngoại tuyến (-OfflineAdminRecovery).\n- CANCEL: Hủy.",
        ),
        Some(&kw),
    )?;
    if choice.is_none() {
        return Ok(());
    }
    let offline = !choice.is_truthy()?;
    if offline
        && !mb
            .getattr("askyesno")?
            .call(
                ("Cảnh báo gỡ ngoại tuyến", "Gỡ ngoại tuyến KHÔNG thu hồi thiết bị trên server. Phụ huynh cần thu hồi trong Dashboard sau khi có mạng.\nTiếp tục?"),
                Some(&kw),
            )?
            .is_truthy()?
    {
        return Ok(());
    }
    let mod_obj = ctx.get_item("mod")?;
    let ikw = PyDict::new(py);
    ikw.set_item("action", "RemoveService")?;
    ikw.set_item("offline_admin_recovery", offline)?;
    ikw.set_item("apply", true)?;
    let script = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?;
    inst_gui_set_log_visible(ctx, true)?;
    inst_gui_log(ctx, &format!("\n> Đang mở PowerShell tương tác để gỡ cài đặt (offline={offline})..."))?;
    let rkw = PyDict::new(py);
    rkw.set_item("cwd", mod_obj.getattr("ROOT")?)?;
    rkw.set_item("new_window", true)?;
    mod_obj.getattr("run_ps_interactive_console")?.call((script,), Some(&rkw))?;
    Ok(())
}

fn inst_gui_browse(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    target_var: &Bound<'_, PyAny>,
    filetypes: &[(&str, &str)],
) -> PyResult<()> {
    let kw = PyDict::new(py);
    kw.set_item("parent", ctx.get_item("root")?)?;
    kw.set_item("initialdir", ctx.get_item("mod")?.getattr("ROOT")?.str()?)?;
    kw.set_item("filetypes", PyList::new(py, filetypes.to_vec())?)?;
    let chosen = ctx.get_item("filedialog")?.getattr("askopenfilename")?.call((), Some(&kw))?;
    if chosen.is_truthy()? {
        target_var.call_method1("set", (chosen,))?;
    }
    Ok(())
}

fn inst_gui_on_open_advanced(py: Python<'_>, ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let st = ctx.get_item("state")?;
    let existing = st.call_method1("get", ("adv_win",))?;
    if !existing.is_none() && existing.call_method0("winfo_exists")?.is_truthy()? {
        existing.call_method0("lift")?;
        existing.call_method0("focus_force")?;
        return Ok(());
    }
    let tk = ctx.get_item("tk")?;
    let ttk = ctx.get_item("ttk")?;
    let root = ctx.get_item("root")?;
    let canvas = ctx.get_item("CANVAS")?;
    let surface = ctx.get_item("SURFACE")?;
    let ink = ctx.get_item("INK")?;
    let muted = ctx.get_item("MUTED")?;
    let header = ctx.get_item("HEADER")?;

    let adv = tk.call_method1("Toplevel", (&root,))?;
    adv.call_method1("title", ("OpenGuard Kids – Tùy Chọn Kỹ Thuật & Nâng Cao",))?;
    adv.call_method1("geometry", ("700x560",))?;
    adv.call_method1("minsize", (620, 480))?;
    let bg_kw = PyDict::new(py);
    bg_kw.set_item("background", &canvas)?;
    adv.getattr("configure")?.call((), Some(&bg_kw))?;
    adv.call_method1("transient", (&root,))?;
    st.set_item("adv_win", &adv)?;

    let adv_ctx = PyDict::new(py);
    adv_ctx.set_item("ctx", ctx)?;
    adv_ctx.set_item("adv", &adv)?;
    let ac = adv_ctx.into_any().unbind();

    let lfk = PyDict::new(py);
    lfk.set_item("text", " Đường dẫn Python / uv & Tin cậy TLS/SPKI ")?;
    lfk.set_item("bg", &surface)?;
    lfk.set_item("fg", &header)?;
    lfk.set_item("font", ("Segoe UI", 10, "bold"))?;
    lfk.set_item("padx", 12)?;
    lfk.set_item("pady", 8)?;
    let cfg_card = tk.getattr("LabelFrame")?.call((&adv,), Some(&lfk))?;
    let p_cfg = PyDict::new(py);
    p_cfg.set_item("fill", "x")?;
    p_cfg.set_item("padx", 12)?;
    p_cfg.set_item("pady", (10, 6))?;
    cfg_card.getattr("pack")?.call((), Some(&p_cfg))?;
    let ckw = PyDict::new(py);
    ckw.set_item("weight", 1)?;
    cfg_card.getattr("columnconfigure")?.call((1,), Some(&ckw))?;

    let make_lbl = |txt: &str, r: i32| -> PyResult<()> {
        let lk = PyDict::new(py);
        lk.set_item("text", txt)?;
        lk.set_item("bg", &surface)?;
        lk.set_item("fg", &ink)?;
        let gk = PyDict::new(py);
        gk.set_item("row", r)?; gk.set_item("column", 0)?; gk.set_item("sticky", "w")?; gk.set_item("pady", 3)?;
        tk.getattr("Label")?.call((&cfg_card,), Some(&lk))?.getattr("grid")?.call((), Some(&gk))?;
        Ok(())
    };
    make_lbl("Python x64:", 0)?;
    let pyc_k = PyDict::new(py);
    pyc_k.set_item("textvariable", ctx.get_item("python_var")?)?;
    pyc_k.set_item("values", st.get_item("py_paths")?)?;
    let gk01 = PyDict::new(py);
    gk01.set_item("row", 0)?; gk01.set_item("column", 1)?; gk01.set_item("sticky", "ew")?; gk01.set_item("padx", 6)?; gk01.set_item("pady", 3)?;
    ttk.getattr("Combobox")?.call((&cfg_card,), Some(&pyc_k))?.getattr("grid")?.call((), Some(&gk01))?;
    let bpk = PyDict::new(py);
    bpk.set_item("text", "Chọn...")?; bpk.set_item("style", "Compact.TButton")?;
    bpk.set_item("command", Py::new(py, InstCmd { kind: "browse_py".to_string(), payload: ctx.clone().unbind() })?)?;
    let gk02 = PyDict::new(py);
    gk02.set_item("row", 0)?; gk02.set_item("column", 2)?; gk02.set_item("pady", 3)?;
    ttk.getattr("Button")?.call((&cfg_card,), Some(&bpk))?.getattr("grid")?.call((), Some(&gk02))?;

    make_lbl("uv.exe:", 1)?;
    let e1k = PyDict::new(py);
    e1k.set_item("textvariable", ctx.get_item("uv_var")?)?;
    let gk11 = PyDict::new(py);
    gk11.set_item("row", 1)?; gk11.set_item("column", 1)?; gk11.set_item("sticky", "ew")?; gk11.set_item("padx", 6)?; gk11.set_item("pady", 3)?;
    ttk.getattr("Entry")?.call((&cfg_card,), Some(&e1k))?.getattr("grid")?.call((), Some(&gk11))?;
    let fk1 = PyDict::new(py);
    fk1.set_item("bg", &surface)?;
    let uv_row_btns = tk.getattr("Frame")?.call((&cfg_card,), Some(&fk1))?;
    let gk12 = PyDict::new(py);
    gk12.set_item("row", 1)?; gk12.set_item("column", 2)?; gk12.set_item("pady", 3)?;
    uv_row_btns.getattr("grid")?.call((), Some(&gk12))?;
    let bu1k = PyDict::new(py);
    bu1k.set_item("text", "Chọn...")?; bu1k.set_item("style", "Compact.TButton")?;
    bu1k.set_item("command", Py::new(py, InstCmd { kind: "browse_uv".to_string(), payload: ctx.clone().unbind() })?)?;
    let plk = PyDict::new(py);
    plk.set_item("side", "left")?; plk.set_item("padx", (0, 4))?;
    ttk.getattr("Button")?.call((&uv_row_btns,), Some(&bu1k))?.getattr("pack")?.call((), Some(&plk))?;
    let bu2k = PyDict::new(py);
    bu2k.set_item("text", "Cài uv")?; bu2k.set_item("style", "Compact.TButton")?;
    bu2k.set_item("command", Py::new(py, InstCmd { kind: "on_install_uv".to_string(), payload: ctx.clone().unbind() })?)?;
    let pl2 = PyDict::new(py); pl2.set_item("side", "left")?;
    ttk.getattr("Button")?.call((&uv_row_btns,), Some(&bu2k))?.getattr("pack")?.call((), Some(&pl2))?;

    make_lbl("Chứng chỉ CA (.pem):", 2)?;
    let e2k = PyDict::new(py);
    e2k.set_item("textvariable", ctx.get_item("ca_var")?)?;
    let gk21 = PyDict::new(py);
    gk21.set_item("row", 2)?; gk21.set_item("column", 1)?; gk21.set_item("sticky", "ew")?; gk21.set_item("padx", 6)?; gk21.set_item("pady", 3)?;
    ttk.getattr("Entry")?.call((&cfg_card,), Some(&e2k))?.getattr("grid")?.call((), Some(&gk21))?;
    let bck = PyDict::new(py);
    bck.set_item("text", "Chọn...")?; bck.set_item("style", "Compact.TButton")?;
    bck.set_item("command", Py::new(py, InstCmd { kind: "browse_ca".to_string(), payload: ctx.clone().unbind() })?)?;
    let gk22 = PyDict::new(py);
    gk22.set_item("row", 2)?; gk22.set_item("column", 2)?; gk22.set_item("pady", 3)?;
    ttk.getattr("Button")?.call((&cfg_card,), Some(&bck))?.getattr("grid")?.call((), Some(&gk22))?;

    make_lbl("SPKI Pin chính:", 3)?;
    let e3k = PyDict::new(py);
    e3k.set_item("textvariable", ctx.get_item("pin1_var")?)?;
    let gk31 = PyDict::new(py);
    gk31.set_item("row", 3)?; gk31.set_item("column", 1)?; gk31.set_item("sticky", "ew")?; gk31.set_item("padx", 6)?; gk31.set_item("pady", 3)?;
    ttk.getattr("Entry")?.call((&cfg_card,), Some(&e3k))?.getattr("grid")?.call((), Some(&gk31))?;
    let bp1k = PyDict::new(py);
    bp1k.set_item("text", "Tính từ cert...")?; bp1k.set_item("style", "Compact.TButton")?;
    bp1k.set_item("command", Py::new(py, InstCmd { kind: "adv_pick_cert_pin".to_string(), payload: ac.clone_ref(py) })?)?;
    let gk32 = PyDict::new(py);
    gk32.set_item("row", 3)?; gk32.set_item("column", 2)?; gk32.set_item("pady", 3)?;
    ttk.getattr("Button")?.call((&cfg_card,), Some(&bp1k))?.getattr("grid")?.call((), Some(&gk32))?;

    make_lbl("SPKI Pin phụ:", 4)?;
    let e4k = PyDict::new(py);
    e4k.set_item("textvariable", ctx.get_item("pin2_var")?)?;
    let gk41 = PyDict::new(py);
    gk41.set_item("row", 4)?; gk41.set_item("column", 1)?; gk41.set_item("sticky", "ew")?; gk41.set_item("padx", 6)?; gk41.set_item("pady", 3)?;
    ttk.getattr("Entry")?.call((&cfg_card,), Some(&e4k))?.getattr("grid")?.call((), Some(&gk41))?;
    let brk = PyDict::new(py);
    brk.set_item("text", "Quét lại môi trường")?; brk.set_item("style", "Compact.TButton")?;
    brk.set_item("command", Py::new(py, InstCmd { kind: "adv_refresh_env".to_string(), payload: ac.clone_ref(py) })?)?;
    let gk42 = PyDict::new(py);
    gk42.set_item("row", 4)?; gk42.set_item("column", 2)?; gk42.set_item("pady", 3)?;
    ttk.getattr("Button")?.call((&cfg_card,), Some(&brk))?.getattr("grid")?.call((), Some(&gk42))?;

    let ldk = PyDict::new(py);
    ldk.set_item("text", " Kiểm tra kỹ thuật & Cập nhật Pin/CA ")?;
    ldk.set_item("bg", &surface)?; ldk.set_item("fg", &header)?;
    ldk.set_item("font", ("Segoe UI", 10, "bold"))?;
    ldk.set_item("padx", 12)?; ldk.set_item("pady", 8)?;
    let diag_card = tk.getattr("LabelFrame")?.call((&adv,), Some(&ldk))?;
    let p_dk = PyDict::new(py);
    p_dk.set_item("fill", "x")?; p_dk.set_item("padx", 12)?; p_dk.set_item("pady", 6)?;
    diag_card.getattr("pack")?.call((), Some(&p_dk))?;

    let dr_f = PyDict::new(py); dr_f.set_item("bg", &surface)?;
    let d_row = tk.getattr("Frame")?.call((&diag_card,), Some(&dr_f))?;
    let pd_r = PyDict::new(py); pd_r.set_item("fill", "x")?; pd_r.set_item("pady", 2)?;
    d_row.getattr("pack")?.call((), Some(&pd_r))?;
    for (idx, (lbl, act)) in [
        ("Xem trước Dry-run", "adv_do_plan"),
        ("Cập nhật Pin / CA", "adv_do_update_trust"),
        ("CheckService", "adv_check_svc"),
        ("CheckChild", "adv_do_check_child"),
    ].into_iter().enumerate() {
        let bk = PyDict::new(py);
        bk.set_item("text", lbl)?; bk.set_item("style", "Compact.TButton")?;
        bk.set_item("command", Py::new(py, InstCmd { kind: act.to_string(), payload: ac.clone_ref(py) })?)?;
        let pk = PyDict::new(py);
        pk.set_item("side", "left")?;
        if idx < 3 { pk.set_item("padx", (0, 6))?; }
        ttk.getattr("Button")?.call((&d_row,), Some(&bk))?.getattr("pack")?.call((), Some(&pk))?;
    }

    let lek = PyDict::new(py);
    lek.set_item("text", " Xuất gói, Tiện ích Giờ học & DNS Lab F2 ")?;
    lek.set_item("bg", &surface)?; lek.set_item("fg", &header)?;
    lek.set_item("font", ("Segoe UI", 10, "bold"))?;
    lek.set_item("padx", 12)?; lek.set_item("pady", 8)?;
    let extra_card = tk.getattr("LabelFrame")?.call((&adv,), Some(&lek))?;
    let p_ex = PyDict::new(py);
    p_ex.set_item("fill", "x")?; p_ex.set_item("padx", 12)?; p_ex.set_item("pady", (6, 10))?;
    extra_card.getattr("pack")?.call((), Some(&p_ex))?;

    let ex1_f = tk.getattr("Frame")?.call((&extra_card,), Some(&dr_f))?;
    let p_ex1 = PyDict::new(py); p_ex1.set_item("fill", "x")?; p_ex1.set_item("pady", 3)?;
    ex1_f.getattr("pack")?.call((), Some(&p_ex1))?;
    for (idx, (lbl, act)) in [
        ("Tạo gói cài đặt sạch...", "adv_do_export_bundle"),
        ("Chép đường dẫn Tiện ích Giờ học", "adv_do_copy_ext"),
        ("Khôi phục DNS gốc", "adv_do_dns_restore"),
    ].into_iter().enumerate() {
        let bk = PyDict::new(py);
        bk.set_item("text", lbl)?; bk.set_item("style", "Compact.TButton")?;
        bk.set_item("command", Py::new(py, InstCmd { kind: act.to_string(), payload: ac.clone_ref(py) })?)?;
        let pk = PyDict::new(py);
        pk.set_item("side", "left")?;
        if idx < 2 { pk.set_item("padx", (0, 6))?; }
        ttk.getattr("Button")?.call((&ex1_f,), Some(&bk))?.getattr("pack")?.call((), Some(&pk))?;
    }

    let dns_r = tk.getattr("Frame")?.call((&extra_card,), Some(&dr_f))?;
    let p_dr = PyDict::new(py); p_dr.set_item("fill", "x")?; p_dr.set_item("pady", (6, 0))?;
    dns_r.getattr("pack")?.call((), Some(&p_dr))?;
    let p_s4 = PyDict::new(py); p_s4.set_item("side", "left")?; p_s4.set_item("padx", 4)?;
    let p_sl = PyDict::new(py); p_sl.set_item("side", "left")?;
    let l_if = PyDict::new(py); l_if.set_item("text", "Card mạng:")?; l_if.set_item("bg", &surface)?; l_if.set_item("fg", &ink)?;
    tk.getattr("Label")?.call((&dns_r,), Some(&l_if))?.getattr("pack")?.call((), Some(&p_sl))?;
    let cb_k = PyDict::new(py); cb_k.set_item("textvariable", ctx.get_item("iface_var")?)?; cb_k.set_item("values", st.get_item("adapters")?)?; cb_k.set_item("width", 15)?;
    ttk.getattr("Combobox")?.call((&dns_r,), Some(&cb_k))?.getattr("pack")?.call((), Some(&p_s4))?;
    let l_up = PyDict::new(py); l_up.set_item("text", "Upstream:")?; l_up.set_item("bg", &surface)?; l_up.set_item("fg", &ink)?;
    tk.getattr("Label")?.call((&dns_r,), Some(&l_up))?.getattr("pack")?.call((), Some(&p_sl))?;
    let eu_k = PyDict::new(py); eu_k.set_item("textvariable", ctx.get_item("upstream_var")?)?; eu_k.set_item("width", 14)?;
    ttk.getattr("Entry")?.call((&dns_r,), Some(&eu_k))?.getattr("pack")?.call((), Some(&p_s4))?;
    let cd_k = PyDict::new(py); cd_k.set_item("text", "Tắt DoH")?; cd_k.set_item("variable", ctx.get_item("manage_doh_var")?)?;
    ttk.getattr("Checkbutton")?.call((&dns_r,), Some(&cd_k))?.getattr("pack")?.call((), Some(&p_s4))?;
    let bd_k = PyDict::new(py); bd_k.set_item("text", "Bật DNS Lab ngay")?; bd_k.set_item("style", "Compact.TButton")?;
    bd_k.set_item("command", Py::new(py, InstCmd { kind: "adv_do_dns_enable".to_string(), payload: ac.clone_ref(py) })?)?;
    ttk.getattr("Button")?.call((&dns_r,), Some(&bd_k))?.getattr("pack")?.call((), Some(&p_s4))?;

    let web_r = tk.getattr("Frame")?.call((&extra_card,), Some(&dr_f))?;
    web_r.getattr("pack")?.call((), Some(&p_dr))?;
    for (lbl, act) in [("Bật lọc website (tự động)", "adv_enable_wf"), ("Tắt lọc website", "adv_disable_wf")] {
        let bk = PyDict::new(py);
        bk.set_item("text", lbl)?; bk.set_item("style", "Compact.TButton")?;
        bk.set_item("command", Py::new(py, InstCmd { kind: act.to_string(), payload: ac.clone_ref(py) })?)?;
        let pk = PyDict::new(py); pk.set_item("side", "left")?; pk.set_item("padx", (0, 6))?;
        ttk.getattr("Button")?.call((&web_r,), Some(&bk))?.getattr("pack")?.call((), Some(&pk))?;
    }
    let wl = PyDict::new(py);
    wl.set_item("text", "Tự động: Service bật DNS khi trẻ đăng nhập, khôi phục khi dừng.")?;
    wl.set_item("bg", &surface)?; wl.set_item("fg", &muted)?; wl.set_item("font", ("Segoe UI", 8))?;
    tk.getattr("Label")?.call((&web_r,), Some(&wl))?.getattr("pack")?.call((), Some(&p_sl))?;
    Ok(())
}

fn inst_gui_adv_pick_cert_pin(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    let adv = adv_ctx.get_item("adv")?;
    let mod_obj = c.get_item("mod")?;
    let kw = PyDict::new(py);
    kw.set_item("parent", &adv)?;
    kw.set_item("initialdir", mod_obj.getattr("ROOT")?.str()?)?;
    kw.set_item("title", "Chọn chứng chỉ máy chủ (.pem/.crt/.cer)")?;
    kw.set_item("filetypes", [("Chứng chỉ PEM/CRT/CER", "*.pem *.crt *.cer *.der"), ("Tất cả tệp", "*.*")])?;
    let chosen: String = c.get_item("filedialog")?.getattr("askopenfilename")?.call((), Some(&kw))?.extract()?;
    if chosen.is_empty() {
        return Ok(());
    }
    let p_obj = py.import("pathlib")?.getattr("Path")?.call1((&chosen,))?;
    match mod_obj.call_method1("spki_pin_from_cert_file", (p_obj,)) {
        Ok(pin) => {
            c.get_item("pin1_var")?.call_method1("set", (&pin,))?;
            inst_gui_sync_ca_row(&c)?;
            inst_gui_log(&c, &format!("[OK] Đã tính SPKI pin từ {chosen}: {pin}"))?;
        }
        Err(err) => {
            let ek = PyDict::new(py);
            ek.set_item("parent", &adv)?;
            c.get_item("messagebox")?.getattr("showerror")?.call(("OpenGuard Kids", format!("Không đọc được SPKI pin: {}", err.value(py))), Some(&ek))?;
        }
    }
    Ok(())
}

fn inst_gui_adv_do_plan(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    let adv = adv_ctx.get_item("adv")?;
    let mod_obj = c.get_item("mod")?;
    let vkw = PyDict::new(py);
    vkw.set_item("origin", c.get_item("origin_var")?.call_method0("get")?)?;
    vkw.set_item("pins", inst_gui_collect_pins(&c)?)?;
    vkw.set_item("child_account", c.get_item("child_var")?.call_method0("get")?)?;
    vkw.set_item("python_exe", c.get_item("python_var")?.call_method0("get")?)?;
    vkw.set_item("uv_exe", c.get_item("uv_var")?.call_method0("get")?)?;
    vkw.set_item("ca_pem", c.get_item("ca_var")?.call_method0("get")?)?;
    let cfg = match mod_obj.getattr("validate_install_config")?.call((), Some(&vkw)) {
        Ok(cfg) => cfg,
        Err(err) => {
            let ek = PyDict::new(py); ek.set_item("parent", adv)?;
            c.get_item("messagebox")?.getattr("showerror")?.call(("OpenGuard Kids", err.value(py).str()?), Some(&ek))?;
            return Ok(());
        }
    };
    let ikw = PyDict::new(py);
    ikw.set_item("action", "Install")?;
    ikw.set_item("origin", cfg.getattr("origin")?)?;
    ikw.set_item("pins", cfg.getattr("pins")?)?;
    ikw.set_item("child_account", cfg.getattr("child_account")?)?;
    ikw.set_item("ca_pem", cfg.getattr("ca_pem")?)?;
    ikw.set_item("python_exe", cfg.getattr("python_exe")?)?;
    ikw.set_item("uv_exe", cfg.getattr("uv_exe")?)?;
    ikw.set_item("apply", false)?;
    let script: String = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?.extract()?;
    inst_gui_log(&c, &format!("Kế hoạch lệnh (Dry-run):\n{script} -Apply"))?;
    inst_gui_run_ps_bg(py, &c, "Xem trước kế hoạch (Dry-run)", &script, None)
}

fn inst_gui_adv_do_update_trust(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    if !inst_gui_require_admin_prompt(py, &c)? {
        return Ok(());
    }
    let adv = adv_ctx.get_item("adv")?;
    let mod_obj = c.get_item("mod")?;
    let mb = c.get_item("messagebox")?;
    let ek = PyDict::new(py); ek.set_item("parent", &adv)?;
    let ca_s: String = c.get_item("ca_var")?.call_method0("get")?.extract()?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let orig_in: String = c.get_item("origin_var")?.call_method0("get")?.extract()?;
    let pins_in = inst_gui_collect_pins(&c)?;
    let check_res = (|| -> PyResult<(String, Py<PyAny>, Py<PyAny>)> {
        let orig: String = mod_obj.call_method1("validate_origin", (orig_in,))?.extract()?;
        let vp = mod_obj.call_method1("validate_pins", (pins_in,))?.unbind();
        let cp = if ca_s.trim().is_empty() {
            py.None()
        } else {
            let p = path_cls.call1((ca_s.trim(),))?;
            if !p.call_method0("is_file")?.is_truthy()? {
                return Err(PyValueError::new_err(format!("Không tìm thấy tệp CA: {p}")));
            }
            p.unbind()
        };
        Ok((orig, vp, cp))
    })();
    let (origin, pins, ca_path) = match check_res {
        Ok(t) => t,
        Err(err) => {
            mb.getattr("showerror")?.call(("OpenGuard Kids", err.value(py).str()?), Some(&ek))?;
            return Ok(());
        }
    };
    if !mb.getattr("askyesno")?.call(("Xác nhận cập nhật Pin / CA", format!("Cập nhật trust cho {origin}?")), Some(&ek))?.is_truthy()? {
        return Ok(());
    }
    let ikw = PyDict::new(py);
    ikw.set_item("action", "UpdateTrust")?;
    ikw.set_item("origin", origin)?;
    ikw.set_item("pins", pins)?;
    ikw.set_item("ca_pem", ca_path)?;
    ikw.set_item("apply", true)?;
    let script: String = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?.extract()?;
    inst_gui_run_ps_bg(py, &c, "Cập nhật Trust (UpdateTrust)", &script, None)
}

fn inst_gui_adv_do_check_child(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    let adv = adv_ctx.get_item("adv")?;
    let acc: String = c.get_item("child_var")?.call_method0("get")?.extract::<String>()?.trim().to_string();
    if acc.is_empty() {
        let kw = PyDict::new(py); kw.set_item("parent", adv)?;
        c.get_item("messagebox")?.getattr("showerror")?.call(("OpenGuard Kids", "Hãy nhập tên tài khoản trẻ (-ChildAccount)."), Some(&kw))?;
        return Ok(());
    }
    let tkw = PyDict::new(py);
    tkw.set_item("stage", "CheckChild")?;
    tkw.set_item("child_account", acc)?;
    let script: String = c.get_item("mod")?.getattr("build_test_ps_script")?.call((), Some(&tkw))?.extract()?;
    inst_gui_run_ps_bg(py, &c, "Kiểm tra phiên trẻ (CheckChild)", &script, None)
}

fn inst_gui_adv_do_export_bundle(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    let adv = adv_ctx.get_item("adv")?;
    let mod_obj = c.get_item("mod")?;
    let dk = PyDict::new(py);
    dk.set_item("parent", &adv)?;
    dk.set_item("title", "Chọn thư mục đích để xuất gói cài đặt máy trẻ")?;
    let dest: String = c.get_item("filedialog")?.getattr("askdirectory")?.call((), Some(&dk))?.extract()?;
    if dest.is_empty() {
        return Ok(());
    }
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let ca_s: String = c.get_item("ca_var")?.call_method0("get")?.extract()?;
    let ca_p = if ca_s.trim().is_empty() { py.None() } else { path_cls.call1((ca_s.trim(),))?.unbind() };
    let defs = c.get_item("defaults")?;
    let dc_s: Option<String> = defs.call_method1("get", ("cert_pem",))?.extract()?;
    let cert_p = match dc_s {
        Some(ref s) if !s.is_empty() && path_cls.call1((s,))?.call_method0("is_file")?.is_truthy()? => {
            path_cls.call1((s,))?.unbind()
        }
        _ => py.None(),
    };
    let ekw = PyDict::new(py);
    ekw.set_item("origin", c.get_item("origin_var")?.call_method0("get")?.extract::<String>()?.trim())?;
    ekw.set_item("pins", inst_gui_collect_pins(&c)?)?;
    ekw.set_item("ca_pem", ca_p)?;
    ekw.set_item("cert_pem", cert_p)?;
    ekw.set_item("source_root", mod_obj.getattr("ROOT")?)?;
    let ek = PyDict::new(py); ek.set_item("parent", &adv)?;
    match mod_obj.getattr("export_child_bundle")?.call((path_cls.call1((dest,))?,), Some(&ekw)) {
        Ok(res) => {
            let dst_s: String = res.get_item("destination")?.extract()?;
            let nf: usize = res.get_item("files")?.extract()?;
            let msg = format!("Đã tạo gói cài đặt sạch tại:\n{dst_s}\n({nf} tệp; không chứa khóa bí mật hay SQLite server).");
            inst_gui_set_log_visible(&c, true)?;
            inst_gui_log(&c, &format!("\n[OK] {}", msg.replace('\n', " ")))?;
            c.get_item("messagebox")?.getattr("showinfo")?.call(("OpenGuard Kids", msg), Some(&ek))?;
        }
        Err(err) => {
            c.get_item("messagebox")?.getattr("showerror")?.call(("OpenGuard Kids", format!("Không thể tạo gói cài đặt: {}", err.value(py))), Some(&ek))?;
        }
    }
    Ok(())
}

fn inst_gui_adv_do_copy_ext(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    let adv = adv_ctx.get_item("adv")?;
    let root = c.get_item("root")?;
    let ext_path: String = c.get_item("mod")?.call_method0("study_extension_path")?.str()?.extract()?;
    root.call_method0("clipboard_clear")?;
    root.call_method1("clipboard_append", (&ext_path,))?;
    let msg = format!(
        "Đã sao chép đường dẫn tiện ích:\n{ext_path}\n\nChrome/Edge -> chrome://extensions -> bật Chế độ nhà phát triển -> Tải tiện ích đã giải nén."
    );
    inst_gui_set_log_visible(&c, true)?;
    inst_gui_log(&c, &format!("\n{msg}"))?;
    let ik = PyDict::new(py); ik.set_item("parent", adv)?;
    c.get_item("messagebox")?.getattr("showinfo")?.call(("Tiện ích Giờ học", msg), Some(&ik))?;
    Ok(())
}

fn inst_gui_adv_do_dns_enable(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    if !inst_gui_require_admin_prompt(py, &c)? {
        return Ok(());
    }
    let adv = adv_ctx.get_item("adv")?;
    let mb = c.get_item("messagebox")?;
    let kw = PyDict::new(py); kw.set_item("parent", &adv)?;
    let iface: String = c.get_item("iface_var")?.call_method0("get")?.extract()?;
    let up: String = c.get_item("upstream_var")?.call_method0("get")?.extract()?;
    let fkw = PyDict::new(py);
    fkw.set_item("action", "Enable")?;
    fkw.set_item("interface_alias", &iface)?;
    fkw.set_item("upstream", &up)?;
    fkw.set_item("manage_browser_dns", c.get_item("manage_doh_var")?.call_method0("get")?)?;
    fkw.set_item("allow_additional_adapters", c.get_item("state")?.get_item("adapters")?.len()? > 1)?;
    fkw.set_item("apply", true)?;
    let script: String = match c.get_item("mod")?.getattr("build_f2_network_ps_script")?.call((), Some(&fkw)) {
        Ok(s) => s.extract()?,
        Err(err) => {
            mb.getattr("showerror")?.call(("OpenGuard Kids", err.value(py).str()?), Some(&kw))?;
            return Ok(());
        }
    };
    if !mb.getattr("askyesno")?.call(("Xác nhận đổi DNS Lab F2", format!("Đổi DNS của card '{iface}' về 127.0.0.1 (upstream {up})?")), Some(&kw))?.is_truthy()? {
        return Ok(());
    }
    inst_gui_run_ps_bg(py, &c, "Bật DNS Lab F2", &script, None)
}

fn inst_gui_adv_do_dns_restore(py: Python<'_>, adv_ctx: &Bound<'_, PyAny>) -> PyResult<()> {
    let c = adv_ctx.get_item("ctx")?;
    if !inst_gui_require_admin_prompt(py, &c)? {
        return Ok(());
    }
    let adv = adv_ctx.get_item("adv")?;
    let kw = PyDict::new(py); kw.set_item("parent", adv)?;
    if !c.get_item("messagebox")?.getattr("askyesno")?.call(("Khôi phục DNS gốc", "Khôi phục cấu hình DNS/DoH từ bản sao lưu F2?"), Some(&kw))?.is_truthy()? {
        return Ok(());
    }
    let fkw = PyDict::new(py);
    fkw.set_item("action", "Restore")?;
    fkw.set_item("apply", true)?;
    let script: String = c.get_item("mod")?.getattr("build_f2_network_ps_script")?.call((), Some(&fkw))?.extract()?;
    inst_gui_run_ps_bg(py, &c, "Khôi phục DNS gốc", &script, None)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, initial_args=None))]
pub fn cli_inst_launch_gui(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    initial_args: Option<&Bound<'_, PyAny>>,
) -> PyResult<i32> {
    let tk = py.import("tkinter")?;
    let fd = py.import("tkinter.filedialog")?;
    let mb = py.import("tkinter.messagebox")?;
    let ttk = py.import("tkinter.ttk")?;

    let (canvas, surface, ink, muted) = ("#f8f9fc", "#ffffff", "#293042", "#5f687a");
    let (header, lavender, warn_bg, ok_bg) = ("#3c344f", "#eceaf5", "#fff3dc", "#e8f6ee");
    let (ok_fg, warn_fg) = ("#116329", "#8a3c00");

    let root = tk.call_method0("Tk")?;
    root.call_method1("title", ("OpenGuard Kids – Trình Cài Đặt Máy Trẻ",))?;
    root.call_method1("geometry", ("640x480",))?;
    root.call_method1("minsize", (580, 450))?;
    let rk = PyDict::new(py); rk.set_item("background", canvas)?;
    root.getattr("configure")?.call((), Some(&rk))?;

    let style = ttk.call_method1("Style", (&root,))?;
    for (sname, font, pad) in [
        ("Primary.TButton", ("Segoe UI", 10, "bold"), (14, 8)),
        ("Action.TButton", ("Segoe UI", 10, "normal"), (10, 7)),
        ("Compact.TButton", ("Segoe UI", 9, "normal"), (8, 4)),
    ] {
        let sk = PyDict::new(py);
        if sname == "Primary.TButton" {
            sk.set_item("font", font)?;
        } else {
            sk.set_item("font", (font.0, font.1))?;
        }
        sk.set_item("padding", pad)?;
        style.getattr("configure")?.call((sname,), Some(&sk))?;
    }

    let hk = PyDict::new(py); hk.set_item("bg", header)?; hk.set_item("padx", 14)?; hk.set_item("pady", 8)?;
    let hdr = tk.getattr("Frame")?.call((&root,), Some(&hk))?;
    let phk = PyDict::new(py); phk.set_item("fill", "x")?; phk.set_item("padx", 12)?; phk.set_item("pady", (8, 4))?;
    hdr.getattr("pack")?.call((), Some(&phk))?;
    let hl1 = PyDict::new(py);
    hl1.set_item("text", "OpenGuard Kids – Cài Đặt Trên Máy Của Trẻ")?; hl1.set_item("bg", header)?; hl1.set_item("fg", surface)?;
    hl1.set_item("font", ("Segoe UI", 13, "bold"))?; hl1.set_item("anchor", "w")?;
    let px = PyDict::new(py); px.set_item("fill", "x")?;
    tk.getattr("Label")?.call((&hdr,), Some(&hl1))?.getattr("pack")?.call((), Some(&px))?;
    let hl2 = PyDict::new(py);
    hl2.set_item("text", "Tự kiểm tra môi trường, xác minh kết nối Máy Mẹ và cài Windows Service minh bạch")?;
    hl2.set_item("bg", header)?; hl2.set_item("fg", lavender)?; hl2.set_item("font", ("Segoe UI", 9))?; hl2.set_item("anchor", "w")?;
    let px2 = PyDict::new(py); px2.set_item("fill", "x")?; px2.set_item("pady", (2, 0))?;
    tk.getattr("Label")?.call((&hdr,), Some(&hl2))?.getattr("pack")?.call((), Some(&px2))?;

    let defaults = mod_obj.call_method1("detect_local_defaults", (mod_obj.getattr("ROOT")?,))?;
    let getattr = py.import("builtins")?.getattr("getattr")?;
    let arg_or = |name: &str| -> PyResult<Option<Bound<'_, PyAny>>> {
        match initial_args {
            Some(a) if !a.is_none() => {
                let v = getattr.call1((a, name, py.None()))?;
                if v.is_none() { Ok(None) } else { Ok(Some(v)) }
            }
            _ => Ok(None),
        }
    };
    let init_pins: Vec<String> = match arg_or("pin")? {
        Some(v) => v.extract()?,
        None => defaults.get_item("pins")?.extract()?,
    };
    let init_origin: String = match arg_or("origin")? {
        Some(v) => v.extract()?,
        None => {
            let s: String = defaults.get_item("origin")?.extract()?;
            if s.is_empty() { "https://ogk-lab.local:8443".to_string() } else { s }
        }
    };
    let sv = |val: &str| -> PyResult<Bound<'_, PyAny>> {
        let kw = PyDict::new(py); kw.set_item("value", val)?;
        tk.getattr("StringVar")?.call((), Some(&kw))
    };
    let origin_var = sv(&init_origin)?;
    let pin1_var = sv(init_pins.first().map(|s| s.as_str()).unwrap_or(""))?;
    let pin2_var = sv(init_pins.get(1).map(|s| s.as_str()).unwrap_or(""))?;
    let ca_val: String = match arg_or("ca")? { Some(v) => v.extract()?, None => defaults.get_item("ca_pem")?.extract()? };
    let ca_var = sv(&ca_val)?;
    let child_val: String = match arg_or("child_account")? { Some(v) => v.extract()?, None => String::new() };
    let child_var = sv(&child_val)?;
    let py_val: String = match arg_or("python_exe")? { Some(v) => v.extract()?, None => String::new() };
    let python_var = sv(&py_val)?;
    let uv_val: String = match arg_or("uv_exe")? { Some(v) => v.extract()?, None => String::new() };
    let uv_var = sv(&uv_val)?;
    let ready_title_var = sv("Đang kiểm tra môi trường trên máy...")?;
    let ready_detail_var = tk.call_method0("StringVar")?;
    let svc_summary_var = sv("Service: Đang kiểm tra...")?;
    let iface_var = tk.call_method0("StringVar")?;
    let upstream_var = tk.call_method0("StringVar")?;
    let wf_hint_var = sv("Đang dò card mạng...")?;
    let bv = |v: bool| -> PyResult<Bound<'_, PyAny>> {
        let kw = PyDict::new(py); kw.set_item("value", v)?;
        tk.getattr("BooleanVar")?.call((), Some(&kw))
    };
    let manage_doh_var = bv(true)?;
    let init_wf = arg_or("web_filter")?.is_some_and(|v| v.is_truthy().unwrap_or(false));
    let web_filter_var = bv(init_wf)?;

    let state = PyDict::new(py);
    state.set_item("closing", false)?;
    state.set_item("log_visible", false)?;
    state.set_item("adv_win", py.None())?;
    state.set_item("py_paths", PyList::empty(py))?;
    state.set_item("adapters", PyList::empty(py))?;
    state.set_item("service_installed", false)?;
    state.set_item("web_defaults", py.None())?;
    state.set_item("web_detected", false)?;

    let mk = PyDict::new(py); mk.set_item("bg", canvas)?;
    let main_area = tk.getattr("Frame")?.call((&root,), Some(&mk))?;
    let p_ma = PyDict::new(py); p_ma.set_item("fill", "both")?; p_ma.set_item("expand", true)?; p_ma.set_item("padx", 12)?; p_ma.set_item("pady", 2)?;
    main_area.getattr("pack")?.call((), Some(&p_ma))?;

    let admin_ok = mod_obj.call_method0("is_admin")?.is_truthy()?;
    let rbk = PyDict::new(py);
    rbk.set_item("bg", ok_bg)?; rbk.set_item("padx", 12)?; rbk.set_item("pady", 6)?; rbk.set_item("relief", "groove")?; rbk.set_item("bd", 1)?;
    let ready_box = tk.getattr("Frame")?.call((&main_area,), Some(&rbk))?;
    let p_rb = PyDict::new(py); p_rb.set_item("fill", "x")?; p_rb.set_item("pady", (2, 6))?;
    ready_box.getattr("pack")?.call((), Some(&p_rb))?;

    let okk = PyDict::new(py); okk.set_item("bg", ok_bg)?;
    let ready_top = tk.getattr("Frame")?.call((&ready_box,), Some(&okk))?;
    ready_top.getattr("pack")?.call((), Some(&px))?;
    let rlk = PyDict::new(py);
    rlk.set_item("textvariable", &ready_title_var)?; rlk.set_item("bg", ok_bg)?; rlk.set_item("fg", ok_fg)?;
    rlk.set_item("font", ("Segoe UI", 10, "bold"))?; rlk.set_item("anchor", "w")?;
    let ready_lbl = tk.getattr("Label")?.call((&ready_top,), Some(&rlk))?;
    let p_rl = PyDict::new(py); p_rl.set_item("side", "left")?; p_rl.set_item("fill", "x")?; p_rl.set_item("expand", true)?;
    ready_lbl.getattr("pack")?.call((), Some(&p_rl))?;
    let quick_fix_frame = tk.getattr("Frame")?.call((&ready_top,), Some(&okk))?;
    let p_qf = PyDict::new(py); p_qf.set_item("side", "right")?;
    quick_fix_frame.getattr("pack")?.call((), Some(&p_qf))?;

    let ctx = PyDict::new(py);
    ctx.set_item("mod", mod_obj)?;
    ctx.set_item("tk", &tk)?; ctx.set_item("ttk", &ttk)?; ctx.set_item("filedialog", &fd)?; ctx.set_item("messagebox", &mb)?;
    ctx.set_item("root", &root)?; ctx.set_item("state", &state)?; ctx.set_item("defaults", &defaults)?;
    ctx.set_item("admin_ok", admin_ok)?;
    ctx.set_item("CANVAS", canvas)?; ctx.set_item("SURFACE", surface)?; ctx.set_item("INK", ink)?; ctx.set_item("MUTED", muted)?;
    ctx.set_item("HEADER", header)?; ctx.set_item("WARN_BG", warn_bg)?; ctx.set_item("OK_BG", ok_bg)?;
    ctx.set_item("OK_FG", ok_fg)?; ctx.set_item("WARN_FG", warn_fg)?;
    ctx.set_item("origin_var", &origin_var)?; ctx.set_item("pin1_var", &pin1_var)?; ctx.set_item("pin2_var", &pin2_var)?;
    ctx.set_item("ca_var", &ca_var)?; ctx.set_item("child_var", &child_var)?; ctx.set_item("python_var", &python_var)?; ctx.set_item("uv_var", &uv_var)?;
    ctx.set_item("ready_title_var", &ready_title_var)?; ctx.set_item("ready_detail_var", &ready_detail_var)?; ctx.set_item("svc_summary_var", &svc_summary_var)?;
    ctx.set_item("iface_var", &iface_var)?; ctx.set_item("upstream_var", &upstream_var)?; ctx.set_item("manage_doh_var", &manage_doh_var)?;
    ctx.set_item("web_filter_var", &web_filter_var)?; ctx.set_item("web_filter_hint_var", &wf_hint_var)?;
    ctx.set_item("ready_box", &ready_box)?; ctx.set_item("ready_top", &ready_top)?; ctx.set_item("ready_lbl", &ready_lbl)?;
    ctx.set_item("quick_fix_frame", &quick_fix_frame)?;
    let ctx_py = ctx.clone().into_any().unbind();

    let bfak = PyDict::new(py);
    bfak.set_item("text", "Mở quyền Admin")?; bfak.set_item("style", "Compact.TButton")?;
    bfak.set_item("command", Py::new(py, InstCmd { kind: "on_elevate".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    let btn_fix_admin = ttk.getattr("Button")?.call((&quick_fix_frame,), Some(&bfak))?;
    let bfuk = PyDict::new(py);
    bfuk.set_item("text", "Cài uv")?; bfuk.set_item("style", "Compact.TButton")?;
    bfuk.set_item("command", Py::new(py, InstCmd { kind: "on_install_uv".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    let btn_fix_uv = ttk.getattr("Button")?.call((&quick_fix_frame,), Some(&bfuk))?;
    ctx.set_item("btn_fix_admin", &btn_fix_admin)?;
    ctx.set_item("btn_fix_uv", &btn_fix_uv)?;

    let rdlk = PyDict::new(py);
    rdlk.set_item("textvariable", &ready_detail_var)?; rdlk.set_item("bg", ok_bg)?; rdlk.set_item("fg", warn_fg)?;
    rdlk.set_item("font", ("Segoe UI", 9))?; rdlk.set_item("anchor", "w")?; rdlk.set_item("justify", "left")?; rdlk.set_item("wraplength", 580)?;
    ctx.set_item("ready_detail_lbl", tk.getattr("Label")?.call((&ready_box,), Some(&rdlk))?)?;

    let fck = PyDict::new(py);
    fck.set_item("text", " Thông tin kết nối & tài khoản Windows trên máy trẻ ")?;
    fck.set_item("bg", surface)?; fck.set_item("fg", header)?; fck.set_item("font", ("Segoe UI", 10, "bold"))?;
    fck.set_item("padx", 12)?; fck.set_item("pady", 5)?;
    let form_card = tk.getattr("LabelFrame")?.call((&main_area,), Some(&fck))?;
    let p_fc = PyDict::new(py); p_fc.set_item("fill", "x")?; p_fc.set_item("pady", (0, 5))?;
    form_card.getattr("pack")?.call((), Some(&p_fc))?;
    let fc_c = PyDict::new(py); fc_c.set_item("weight", 1)?;
    form_card.getattr("columnconfigure")?.call((1,), Some(&fc_c))?;

    let l_o = PyDict::new(py); l_o.set_item("text", "Địa chỉ Máy Mẹ (HTTPS):")?; l_o.set_item("bg", surface)?; l_o.set_item("fg", ink)?; l_o.set_item("font", ("Segoe UI", 10))?;
    let g00 = PyDict::new(py); g00.set_item("row", 0)?; g00.set_item("column", 0)?; g00.set_item("sticky", "w")?; g00.set_item("pady", 2)?;
    tk.getattr("Label")?.call((&form_card,), Some(&l_o))?.getattr("grid")?.call((), Some(&g00))?;
    let eo = PyDict::new(py); eo.set_item("textvariable", &origin_var)?; eo.set_item("font", ("Segoe UI", 10))?;
    let g01 = PyDict::new(py); g01.set_item("row", 0)?; g01.set_item("column", 1)?; g01.set_item("columnspan", 2)?; g01.set_item("sticky", "ew")?; g01.set_item("padx", (8, 0))?; g01.set_item("pady", 2)?;
    ttk.getattr("Entry")?.call((&form_card,), Some(&eo))?.getattr("grid")?.call((), Some(&g01))?;

    let l_u = PyDict::new(py); l_u.set_item("text", "Tài khoản Windows (Standard User):")?; l_u.set_item("bg", surface)?; l_u.set_item("fg", ink)?; l_u.set_item("font", ("Segoe UI", 10))?;
    let g10 = PyDict::new(py); g10.set_item("row", 1)?; g10.set_item("column", 0)?; g10.set_item("sticky", "w")?; g10.set_item("pady", 2)?;
    tk.getattr("Label")?.call((&form_card,), Some(&l_u))?.getattr("grid")?.call((), Some(&g10))?;
    let cc = PyDict::new(py); cc.set_item("textvariable", &child_var)?; cc.set_item("font", ("Segoe UI", 10))?;
    let child_combo = ttk.getattr("Combobox")?.call((&form_card,), Some(&cc))?;
    let g11 = PyDict::new(py); g11.set_item("row", 1)?; g11.set_item("column", 1)?; g11.set_item("columnspan", 2)?; g11.set_item("sticky", "ew")?; g11.set_item("padx", (8, 0))?; g11.set_item("pady", 2)?;
    child_combo.getattr("grid")?.call((), Some(&g11))?;
    ctx.set_item("child_combo", &child_combo)?;

    let l_n = PyDict::new(py);
    l_n.set_item("text", "Tài khoản đăng nhập Windows trên máy trẻ (khác với tên hồ sơ tạo trên Web)")?;
    l_n.set_item("bg", surface)?; l_n.set_item("fg", muted)?; l_n.set_item("font", ("Segoe UI", 8))?; l_n.set_item("anchor", "w")?;
    let g2 = PyDict::new(py); g2.set_item("row", 2)?; g2.set_item("column", 0)?; g2.set_item("columnspan", 3)?; g2.set_item("sticky", "w")?; g2.set_item("pady", (0, 2))?;
    tk.getattr("Label")?.call((&form_card,), Some(&l_n))?.getattr("grid")?.call((), Some(&g2))?;

    let wchk = PyDict::new(py);
    wchk.set_item("text", "Bật lọc website (khi trẻ đăng nhập, đổi DNS máy này sang Agent; tự khôi phục khi dừng)")?;
    wchk.set_item("variable", &web_filter_var)?;
    let g4 = PyDict::new(py); g4.set_item("row", 4)?; g4.set_item("column", 0)?; g4.set_item("columnspan", 3)?; g4.set_item("sticky", "w")?; g4.set_item("pady", (4, 0))?;
    ttk.getattr("Checkbutton")?.call((&form_card,), Some(&wchk))?.getattr("grid")?.call((), Some(&g4))?;

    let whl = PyDict::new(py);
    whl.set_item("textvariable", &wf_hint_var)?; whl.set_item("bg", surface)?; whl.set_item("fg", muted)?;
    whl.set_item("font", ("Segoe UI", 8))?; whl.set_item("anchor", "w")?; whl.set_item("justify", "left")?; whl.set_item("wraplength", 560)?;
    let g5 = PyDict::new(py); g5.set_item("row", 5)?; g5.set_item("column", 0)?; g5.set_item("columnspan", 3)?; g5.set_item("sticky", "w")?;
    tk.getattr("Label")?.call((&form_card,), Some(&whl))?.getattr("grid")?.call((), Some(&g5))?;

    let cl_k = PyDict::new(py); cl_k.set_item("text", "Chứng chỉ CA (.pem):")?; cl_k.set_item("bg", surface)?; cl_k.set_item("fg", ink)?; cl_k.set_item("font", ("Segoe UI", 10))?;
    ctx.set_item("ca_lbl", tk.getattr("Label")?.call((&form_card,), Some(&cl_k))?)?;
    let ce_k = PyDict::new(py); ce_k.set_item("textvariable", &ca_var)?; ce_k.set_item("font", ("Segoe UI", 10))?;
    ctx.set_item("ca_entry", ttk.getattr("Entry")?.call((&form_card,), Some(&ce_k))?)?;
    let cb_k = PyDict::new(py);
    cb_k.set_item("text", "Chọn tệp...")?; cb_k.set_item("style", "Compact.TButton")?;
    cb_k.set_item("command", Py::new(py, InstCmd { kind: "browse_ca".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    ctx.set_item("ca_btn", ttk.getattr("Button")?.call((&form_card,), Some(&cb_k))?)?;

    let ark = PyDict::new(py); ark.set_item("bg", canvas)?;
    let act_row = tk.getattr("Frame")?.call((&main_area,), Some(&ark))?;
    let p_ar = PyDict::new(py); p_ar.set_item("fill", "x")?; p_ar.set_item("pady", (0, 6))?;
    act_row.getattr("pack")?.call((), Some(&p_ar))?;

    let bik = PyDict::new(py); bik.set_item("text", "Cài đặt lên máy trẻ")?; bik.set_item("style", "Primary.TButton")?;
    bik.set_item("command", Py::new(py, InstCmd { kind: "on_install".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    let btn_install = ttk.getattr("Button")?.call((&act_row,), Some(&bik))?;
    let p_l8 = PyDict::new(py); p_l8.set_item("side", "left")?; p_l8.set_item("padx", (0, 8))?;
    btn_install.getattr("pack")?.call((), Some(&p_l8))?;

    let bchk = PyDict::new(py); bchk.set_item("text", "Kiểm tra kết nối")?; bchk.set_item("style", "Action.TButton")?;
    bchk.set_item("command", Py::new(py, InstCmd { kind: "on_check_server".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    let btn_check = ttk.getattr("Button")?.call((&act_row,), Some(&bchk))?;
    btn_check.getattr("pack")?.call((), Some(&p_l8))?;

    let brmk = PyDict::new(py); brmk.set_item("text", "Gỡ cài đặt")?; brmk.set_item("style", "Action.TButton")?; brmk.set_item("state", "disabled")?;
    brmk.set_item("command", Py::new(py, InstCmd { kind: "on_remove".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    let btn_remove = ttk.getattr("Button")?.call((&act_row,), Some(&brmk))?;
    let p_l0 = PyDict::new(py); p_l0.set_item("side", "left")?;
    btn_remove.getattr("pack")?.call((), Some(&p_l0))?;
    ctx.set_item("btn_remove", &btn_remove)?;

    let bbk = PyDict::new(py); bbk.set_item("bg", lavender)?; bbk.set_item("padx", 12)?; bbk.set_item("pady", 7)?;
    let bottom_bar = tk.getattr("Frame")?.call((&main_area,), Some(&bbk))?;
    let p_bb = PyDict::new(py); p_bb.set_item("fill", "x")?; p_bb.set_item("pady", (0, 4))?;
    bottom_bar.getattr("pack")?.call((), Some(&p_bb))?;
    let ssk = PyDict::new(py);
    ssk.set_item("textvariable", &svc_summary_var)?; ssk.set_item("bg", lavender)?; ssk.set_item("fg", ink)?;
    ssk.set_item("font", ("Segoe UI", 9, "bold"))?; ssk.set_item("anchor", "w")?;
    tk.getattr("Label")?.call((&bottom_bar,), Some(&ssk))?.getattr("pack")?.call((), Some(&p_rl))?;

    let adv_k = PyDict::new(py); adv_k.set_item("text", "Nâng cao...")?; adv_k.set_item("style", "Compact.TButton")?;
    adv_k.set_item("command", Py::new(py, InstCmd { kind: "on_open_advanced".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    let p_r6 = PyDict::new(py); p_r6.set_item("side", "right")?; p_r6.set_item("padx", (6, 0))?;
    ttk.getattr("Button")?.call((&bottom_bar,), Some(&adv_k))?.getattr("pack")?.call((), Some(&p_r6))?;

    let tlk = PyDict::new(py); tlk.set_item("text", "Xem nhật ký")?; tlk.set_item("style", "Compact.TButton")?;
    tlk.set_item("command", Py::new(py, InstCmd { kind: "toggle_log".to_string(), payload: ctx_py.clone_ref(py) })?)?;
    let p_rt = PyDict::new(py); p_rt.set_item("side", "right")?;
    let btn_toggle_log = ttk.getattr("Button")?.call((&bottom_bar,), Some(&tlk))?;
    btn_toggle_log.getattr("pack")?.call((), Some(&p_rt))?;
    ctx.set_item("btn_toggle_log", &btn_toggle_log)?;

    let lbk = PyDict::new(py);
    lbk.set_item("text", " Nhật ký cài đặt & hướng dẫn ")?; lbk.set_item("bg", surface)?; lbk.set_item("fg", header)?;
    lbk.set_item("font", ("Segoe UI", 9, "bold"))?; lbk.set_item("padx", 8)?; lbk.set_item("pady", 6)?;
    let log_box = tk.getattr("LabelFrame")?.call((&main_area,), Some(&lbk))?;
    let skw = PyDict::new(py); skw.set_item("orient", "vertical")?;
    let log_scroll = ttk.getattr("Scrollbar")?.call((&log_box,), Some(&skw))?;
    let ltk = PyDict::new(py);
    ltk.set_item("height", 8)?; ltk.set_item("wrap", "word")?; ltk.set_item("bg", "#1f2430")?; ltk.set_item("fg", "#e6edf3")?;
    ltk.set_item("font", ("Consolas", 9))?; ltk.set_item("yscrollcommand", log_scroll.getattr("set")?)?;
    let log_text = tk.getattr("Text")?.call((&log_box,), Some(&ltk))?;
    let sck = PyDict::new(py); sck.set_item("command", log_text.getattr("yview")?)?;
    log_scroll.getattr("config")?.call((), Some(&sck))?;
    let p_ls = PyDict::new(py); p_ls.set_item("side", "right")?; p_ls.set_item("fill", "y")?;
    log_scroll.getattr("pack")?.call((), Some(&p_ls))?;
    let p_be = PyDict::new(py); p_be.set_item("fill", "both")?; p_be.set_item("expand", true)?;
    log_text.getattr("pack")?.call((), Some(&p_be))?;
    let kw_dis = PyDict::new(py); kw_dis.set_item("state", "disabled")?;
    log_text.getattr("configure")?.call((), Some(&kw_dis))?;
    ctx.set_item("log_box", &log_box)?;
    ctx.set_item("log_text", &log_text)?;

    root.call_method1(
        "protocol",
        ("WM_DELETE_WINDOW", Py::new(py, InstCmd { kind: "on_close".to_string(), payload: ctx_py.clone_ref(py) })?),
    )?;

    inst_gui_refresh_env(py, &ctx)?;
    let cv_get: String = child_var.call_method0("get")?.extract()?;
    let pi: String = mod_obj
        .call_method1("pairing_instructions", (if cv_get.is_empty() { "<tai_khoan_tre>" } else { &cv_get },))?
        .extract()?;
    inst_gui_log(&ctx, &pi)?;
    root.call_method0("mainloop")?;
    Ok(0)
}

#[pyfunction]
#[pyo3(signature = (mod_obj, *, enable, apply, interface=None, upstream=None, manage_browser_dns=true))]
pub fn cli_inst_run_web_filter_command(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    enable: bool,
    apply: bool,
    interface: Option<String>,
    upstream: Option<String>,
    manage_browser_dns: bool,
) -> PyResult<i32> {
    let mod_root = mod_obj.getattr("ROOT")?;
    if !enable {
        let fkw = PyDict::new(py);
        fkw.set_item("action", "AutoOff")?;
        fkw.set_item("apply", apply)?;
        let script = mod_obj.getattr("build_f2_network_ps_script")?.call((), Some(&fkw))?;
        let rkw = PyDict::new(py);
        rkw.set_item("cwd", &mod_root)?;
        let res = mod_obj.getattr("run_ps_encoded")?.call((script,), Some(&rkw))?;
        let out: String = res.get_item(1)?.extract()?;
        if !out.is_empty() {
            py_print(py, &out)?;
        }
        return res.get_item(0)?.extract();
    }
    let has_both = interface.as_ref().is_some_and(|s| !s.is_empty())
        && upstream.as_ref().is_some_and(|s| !s.is_empty());
    let detected = if !has_both {
        mod_obj.call_method0("detect_web_filter_defaults")?
    } else {
        py.None().into_bound(py)
    };
    let iface = match interface.filter(|s| !s.is_empty()) {
        Some(v) => v,
        None if !detected.is_none() => detected.call_method1("get", ("interface", ""))?.extract()?,
        _ => String::new(),
    };
    let up = match upstream.filter(|s| !s.is_empty()) {
        Some(v) => v,
        None if !detected.is_none() => detected.call_method1("get", ("upstream", ""))?.extract()?,
        _ => String::new(),
    };
    let others: Vec<String> = if !detected.is_none() && detected.call_method1("get", ("others",))?.is_truthy()? {
        detected.get_item("others")?.extract()?
    } else {
        mod_obj
            .call_method0("list_active_network_adapters")?
            .extract::<Vec<String>>()?
            .into_iter()
            .filter(|n| n != &iface)
            .collect()
    };
    let fkw = PyDict::new(py);
    fkw.set_item("action", "Auto")?;
    fkw.set_item("interface_alias", &iface)?;
    fkw.set_item("upstream", &up)?;
    fkw.set_item("manage_browser_dns", manage_browser_dns)?;
    fkw.set_item("allow_additional_adapters", !others.is_empty())?;
    fkw.set_item("apply", apply)?;
    let script = match mod_obj.getattr("build_f2_network_ps_script")?.call((), Some(&fkw)) {
        Ok(s) => s,
        Err(err) => {
            py_print(py, format!("[LOI] {} Hãy truyền --interface và --upstream.", err.value(py)))?;
            return Ok(2);
        }
    };
    let suffix = if others.is_empty() {
        String::new()
    } else {
        format!("; card khác không được lọc: {}", others.join(", "))
    };
    py_print(py, format!("Lọc website: card '{iface}', upstream {up}{suffix}"))?;
    let rkw = PyDict::new(py);
    rkw.set_item("cwd", &mod_root)?;
    let res = mod_obj.getattr("run_ps_encoded")?.call((script,), Some(&rkw))?;
    let code: i32 = res.get_item(0)?.extract()?;
    let out: String = res.get_item(1)?.extract()?;
    if !out.is_empty() {
        py_print(py, &out)?;
    }
    if code == 0 && apply {
        py_print(py, mod_obj.getattr("WEB_FILTER_NOTE")?.extract::<String>()?)?;
    }
    Ok(code)
}

#[pyfunction]
#[pyo3(signature = (label, default=""))]
pub fn cli_inst_prompt_with_default(py: Python<'_>, label: &str, default: &str) -> PyResult<String> {
    let suffix = if default.is_empty() {
        String::new()
    } else {
        format!(" [{default}]")
    };
    let raw: String = py
        .import("builtins")?
        .getattr("input")?
        .call1((format!("{label}{suffix}: "),))?
        .extract()?;
    let t = raw.trim();
    Ok(if t.is_empty() {
        default.to_string()
    } else {
        t.to_string()
    })
}

#[pyfunction]
pub fn cli_inst_run_cli_menu(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<i32> {
    let root = mod_obj.getattr("ROOT")?;
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let defaults = mod_obj.call_method1("detect_local_defaults", (&root,))?;
    let input_fn = py.import("builtins")?.getattr("input")?;
    let prompt = |lbl: &str, def: &str| -> PyResult<String> {
        mod_obj.call_method1("_prompt_with_default", (lbl, def))?.extract()
    };

    loop {
        let pythons = mod_obj.call_method0("find_all_users_pythons")?;
        let py_vec: Vec<Bound<'_, PyAny>> = pythons.try_iter()?.collect::<PyResult<_>>()?;
        let uv_exe = mod_obj.call_method1("find_uv_exe", (&pythons,))?;
        let users: Vec<String> = mod_obj.call_method0("list_standard_user_accounts")?.extract()?;
        let svc = mod_obj.call_method0("inspect_agent_status")?;
        let is_adm = mod_obj.call_method0("is_admin")?.is_truthy()?;

        py_print(py, "\n====================================================")?;
        py_print(py, "   OPENGUARD KIDS - TRÌNH CÀI ĐẶT TRÊN MÁY CỦA TRẺ  ")?;
        py_print(py, "====================================================")?;
        py_print(py, format!("Quyền hiện tại : {}", if is_adm { "Administrator" } else { "Standard User (chưa nâng quyền)" }))?;
        py_print(py, format!("Service        : {} ({})", svc.get_item("service_state")?, svc.get_item("data_note")?))?;
        let py_desc = if py_vec.is_empty() {
            "Chưa thấy trong Program Files".to_string()
        } else {
            py_vec[0].get_item("path")?.extract()?
        };
        py_print(py, format!("Python PF x64  : {py_desc}"))?;
        let uv_desc = if uv_exe.is_none() { "Chưa thấy".to_string() } else { uv_exe.str()?.extract()? };
        py_print(py, format!("uv.exe         : {uv_desc}"))?;
        let usr_desc = if users.is_empty() { "(chưa phát hiện / nhập tay)".to_string() } else { users.join(", ") };
        py_print(py, format!("Standard Users : {usr_desc}"))?;
        py_print(py, "----------------------------------------------------")?;
        py_print(py, "1. Tính SPKI pin từ tệp chứng chỉ (vd lab-cert.pem)")?;
        py_print(py, "2. Kiểm tra kết nối TLS + SPKI pin tới Server")?;
        py_print(py, "3. Cài đặt Agent lên máy trẻ (Install-WindowsAgent.ps1)")?;
        py_print(py, "4. Kiểm tra Service / Phiên trẻ (Test-WindowsAgentVm.ps1)")?;
        py_print(py, "5. Gỡ cài đặt Agent (RemoveService)")?;
        py_print(py, "6. Tạo gói cài đặt sạch để chép sang máy trẻ")?;
        py_print(py, "7. Hiển thị hướng dẫn ghép đôi & Tiện ích Giờ học")?;
        py_print(py, "0. Thoát")?;

        let choice: String = input_fn.call1(("\nChọn chức năng (0-7): ",))?.extract::<String>()?.trim().to_string();
        match choice.as_str() {
            "0" => return Ok(0),
            "1" => {
                let def_c: Option<String> = defaults.call_method1("get", ("cert_pem",))?.extract()?;
                let d_cert = match def_c.filter(|s| !s.is_empty()) {
                    Some(c) => c,
                    None if root.call_method1("joinpath", ("lab-cert.pem",))?.call_method0("is_file")?.is_truthy()? => "lab-cert.pem".to_string(),
                    None if root.call_method1("joinpath", ("data", "lab-cert.pem"))?.call_method0("is_file")?.is_truthy()? => "data/lab-cert.pem".to_string(),
                    None => "lab-cert.pem".to_string(),
                };
                let ps = prompt("Đường dẫn tệp chứng chỉ", &d_cert)?;
                match mod_obj.call_method1("spki_pin_from_cert_file", (path_cls.call1((ps,))?,)) {
                    Ok(pin) => {
                        defaults.set_item("pins", PyList::new(py, [&pin])?)?;
                        py_print(py, format!("[OK] SPKI Pin: {pin}"))?;
                    }
                    Err(e) => py_print(py, format!("[LOI] {}", e.value(py)))?,
                }
            }
            "2" => {
                let d_orig = defaults.call_method1("get", ("origin",))?.extract::<Option<String>>()?.filter(|s| !s.is_empty()).unwrap_or_else(|| "https://ogk-lab.local:8443".to_string());
                let dp: Vec<String> = defaults.call_method1("get", ("pins",))?.extract::<Option<Vec<String>>>()?.unwrap_or_default();
                let d_pin = dp.first().map(|s| s.as_str()).unwrap_or("");
                let d_ca = defaults.call_method1("get", ("ca_pem",))?.extract::<Option<String>>()?.unwrap_or_default();
                let o = prompt("Server Origin", &d_orig)?;
                let p = prompt("SPKI Pin", d_pin)?;
                let c = prompt("CA PEM (bỏ trống nếu dùng CA hệ thống)", &d_ca)?;
                let ca_arg = if c.is_empty() { py.None() } else { path_cls.call1((c,))?.unbind() };
                match mod_obj.call_method1("check_server_connection", (o, vec![p], ca_arg)) {
                    Ok(r) => py_print(py, r.get_item("message")?.str()?.extract::<String>()?)?,
                    Err(e) => py_print(py, format!("[LOI] {}", e.value(py)))?,
                }
            }
            "3" => {
                if !is_adm {
                    py_print(py, "[CẢNH BÁO] Cần chạy bằng Windows PowerShell / CMD với quyền Administrator để cài Service.")?;
                    continue;
                }
                let d_orig = defaults.call_method1("get", ("origin",))?.extract::<Option<String>>()?.filter(|s| !s.is_empty()).unwrap_or_else(|| "https://ogk-lab.local:8443".to_string());
                let dp: Vec<String> = defaults.call_method1("get", ("pins",))?.extract::<Option<Vec<String>>>()?.unwrap_or_default();
                let d_pin = dp.first().map(|s| s.as_str()).unwrap_or("");
                let d_ca = defaults.call_method1("get", ("ca_pem",))?.extract::<Option<String>>()?.unwrap_or_default();
                let o = prompt("Server Origin", &d_orig)?;
                let p = prompt("SPKI Pin", d_pin)?;
                let c = prompt("CA PEM (bỏ trống nếu dùng CA hệ thống)", &d_ca)?;
                let child_acc = prompt("Tài khoản Standard User của trẻ", users.first().map(|s| s.as_str()).unwrap_or(""))?;
                let py_exe = prompt("Python x64 trong Program Files", if py_vec.is_empty() { String::new() } else { py_vec[0].get_item("path")?.extract()? }.as_str())?;
                let uv_p = prompt("Đường dẫn uv.exe", if uv_exe.is_none() { "" } else { &uv_desc })?;
                let vkw = PyDict::new(py);
                vkw.set_item("origin", o)?;
                vkw.set_item("pins", vec![p])?;
                vkw.set_item("child_account", child_acc)?;
                vkw.set_item("python_exe", py_exe)?;
                vkw.set_item("uv_exe", uv_p)?;
                vkw.set_item("ca_pem", if c.is_empty() { py.None() } else { c.into_pyobject(py)?.into_any().unbind() })?;
                let cfg = match mod_obj.getattr("validate_install_config")?.call((), Some(&vkw)) {
                    Ok(v) => v,
                    Err(e) => {
                        py_print(py, format!("[LOI] {}", e.value(py)))?;
                        continue;
                    }
                };
                let ikw = PyDict::new(py);
                ikw.set_item("action", "Install")?;
                ikw.set_item("origin", cfg.getattr("origin")?)?;
                ikw.set_item("pins", cfg.getattr("pins")?)?;
                ikw.set_item("child_account", cfg.getattr("child_account")?)?;
                ikw.set_item("ca_pem", cfg.getattr("ca_pem")?)?;
                ikw.set_item("python_exe", cfg.getattr("python_exe")?)?;
                ikw.set_item("uv_exe", cfg.getattr("uv_exe")?)?;
                ikw.set_item("apply", false)?;
                let dry = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?;
                let rkw = PyDict::new(py); rkw.set_item("cwd", &root)?;
                let d_res = mod_obj.getattr("run_ps_encoded")?.call((dry,), Some(&rkw))?;
                py_print(py, d_res.get_item(1)?.str()?.extract::<String>()?)?;
                if d_res.get_item(0)?.extract::<i32>()? != 0 {
                    continue;
                }
                let conf: String = input_fn.call1(("Xác nhận chạy cài đặt thật (-Apply)? Nhập YES để tiếp tục: ",))?.extract()?;
                if conf.trim() != "YES" {
                    py_print(py, "Đã hủy cài đặt.")?;
                    continue;
                }
                ikw.set_item("apply", true)?;
                let real_s = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?;
                let r_res = mod_obj.getattr("run_ps_encoded")?.call((real_s,), Some(&rkw))?;
                py_print(py, r_res.get_item(1)?.str()?.extract::<String>()?)?;
                if r_res.get_item(0)?.extract::<i32>()? == 0 {
                    let tkw = PyDict::new(py); tkw.set_item("stage", "CheckService")?;
                    let ts = mod_obj.getattr("build_test_ps_script")?.call((), Some(&tkw))?;
                    let c_res = mod_obj.getattr("run_ps_encoded")?.call((ts,), Some(&rkw))?;
                    py_print(py, c_res.get_item(1)?.str()?.extract::<String>()?)?;
                    let pi: String = mod_obj.call_method1("pairing_instructions", (cfg.getattr("child_account")?,))?.extract()?;
                    py_print(py, format!("\n{pi}"))?;
                }
            }
            "4" => {
                let stage = prompt("Stage (CheckService / CheckChild / CheckCleanup)", "CheckService")?;
                let acc = if stage == "CheckChild" {
                    prompt("Tài khoản trẻ (-ChildAccount)", users.first().map(|s| s.as_str()).unwrap_or(""))?
                } else {
                    String::new()
                };
                let tkw = PyDict::new(py);
                tkw.set_item("stage", stage)?;
                tkw.set_item("child_account", acc)?;
                match (|| -> PyResult<()> {
                    let ts = mod_obj.getattr("build_test_ps_script")?.call((), Some(&tkw))?;
                    let rkw = PyDict::new(py); rkw.set_item("cwd", &root)?;
                    let r = mod_obj.getattr("run_ps_encoded")?.call((ts,), Some(&rkw))?;
                    let out: String = r.get_item(1)?.extract()?;
                    let code: i32 = r.get_item(0)?.extract()?;
                    py_print(py, if out.is_empty() { format!("Exit code: {code}") } else { out })?;
                    Ok(())
                })() {
                    Ok(()) => {}
                    Err(e) => py_print(py, format!("[LOI] {}", e.value(py)))?,
                }
            }
            "5" => {
                if !is_adm {
                    py_print(py, "[CẢNH BÁO] Cần quyền Administrator để gỡ Service.")?;
                    continue;
                }
                let mode = prompt("Gỡ chuẩn (1) hay gỡ khẩn cấp offline (2)?", "1")?;
                let offline = mode == "2";
                let conf: String = input_fn.call1(("Xác nhận gỡ OpenGuard Kids? Nhập YES để tiếp tục: ",))?.extract()?;
                if conf.trim() != "YES" {
                    continue;
                }
                let ikw = PyDict::new(py);
                ikw.set_item("action", "RemoveService")?;
                ikw.set_item("offline_admin_recovery", offline)?;
                ikw.set_item("apply", true)?;
                let script = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?;
                let rkw = PyDict::new(py); rkw.set_item("cwd", &root)?; rkw.set_item("new_window", false)?;
                mod_obj.getattr("run_ps_interactive_console")?.call((script,), Some(&rkw))?;
            }
            "6" => {
                let d_dest: String = root.getattr("parent")?.call_method1("joinpath", ("OpenGuardKids-ChildInstaller",))?.str()?.extract()?;
                let d_orig = defaults.call_method1("get", ("origin",))?.extract::<Option<String>>()?.filter(|s| !s.is_empty()).unwrap_or_else(|| "https://ogk-lab.local:8443".to_string());
                let d_ca = defaults.call_method1("get", ("ca_pem",))?.extract::<Option<String>>()?.unwrap_or_default();
                let d_cert = defaults.call_method1("get", ("cert_pem",))?.extract::<Option<String>>()?.unwrap_or_default();
                let dp: Vec<String> = defaults.call_method1("get", ("pins",))?.extract::<Option<Vec<String>>>()?.unwrap_or_default();
                let d_pin = dp.first().map(|s| s.as_str()).unwrap_or("");
                let dest = prompt("Thư mục đích chứa gói cài đặt sạch", &d_dest)?;
                let o = prompt("Server Origin", &d_orig)?;
                let ca = prompt("Đường dẫn CA PEM (tùy chọn)", &d_ca)?;
                let cert = prompt("Đường dẫn cert PEM để tính pin (tùy chọn)", &d_cert)?;
                let pin = prompt("SPKI Pin (bỏ trống nếu tính từ cert PEM)", d_pin)?;
                let ekw = PyDict::new(py);
                ekw.set_item("origin", o)?;
                if !pin.is_empty() { ekw.set_item("pins", vec![pin])?; } else { ekw.set_item("pins", PyTuple::empty(py))?; }
                ekw.set_item("ca_pem", if ca.is_empty() { py.None() } else { path_cls.call1((ca,))?.unbind() })?;
                ekw.set_item("cert_pem", if cert.is_empty() { py.None() } else { path_cls.call1((cert,))?.unbind() })?;
                match mod_obj.getattr("export_child_bundle")?.call((path_cls.call1((dest,))?,), Some(&ekw)) {
                    Ok(res) => py_print(py, format!("[OK] Đã xuất {} tệp vào {}", res.get_item("files")?, res.get_item("destination")?))?,
                    Err(e) => py_print(py, format!("[LOI] {}", e.value(py)))?,
                }
            }
            "7" => {
                let pi: String = mod_obj.call_method0("pairing_instructions")?.extract()?;
                let ep: String = mod_obj.call_method0("study_extension_path")?.str()?.extract()?;
                py_print(py, format!("\n{pi}"))?;
                py_print(py, format!("\nĐường dẫn Tiện ích Giờ học: {ep}"))?;
            }
            _ => py_print(py, "Lựa chọn không hợp lệ.")?,
        }
    }
}

#[pyfunction]
pub fn cli_inst_build_arg_parser(py: Python<'_>, mod_obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let ap = py.import("argparse")?;
    let kw = PyDict::new(py);
    kw.set_item("description", "Trình cài đặt OpenGuard Kids dành riêng cho máy của trẻ.")?;
    let parser = ap.getattr("ArgumentParser")?.call((), Some(&kw))?;
    let add = parser.getattr("add_argument")?;
    for (flag, help) in [
        ("--gui", "Mở giao diện đồ họa Tkinter (mặc định)."),
        ("--cli", "Mở menu dòng lệnh tương tác."),
        ("--web-filter", "Tick sẵn ô 'Bật lọc website' trong giao diện."),
    ] {
        let k = PyDict::new(py); k.set_item("action", "store_true")?; k.set_item("help", help)?;
        add.call((flag,), Some(&k))?;
    }
    for (flag, help) in [
        ("--origin", "URL HTTPS trần của server phụ huynh."),
        ("--ca", "Đường dẫn tệp CA PEM."),
        ("--child-account", "Tên tài khoản Windows Standard User của trẻ."),
        ("--python-exe", "Đường dẫn python.exe x64 trong Program Files."),
        ("--uv-exe", "Đường dẫn uv.exe."),
    ] {
        let k = PyDict::new(py); k.set_item("help", help)?;
        add.call((flag,), Some(&k))?;
    }
    let kp = PyDict::new(py); kp.set_item("action", "append")?; kp.set_item("help", "SPKI SHA-256 pin base64 (có thể lặp tối đa 2 lần).")?;
    add.call(("--pin",), Some(&kp))?;

    let sk = PyDict::new(py); sk.set_item("dest", "command")?;
    let sub = parser.getattr("add_subparsers")?.call((), Some(&sk))?;
    let subs = sub.getattr("add_parser")?;

    let p_pin = subs.call(("pin",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Tính SPKI pin từ tệp chứng chỉ .pem/.crt.")?; k }))?;
    p_pin.getattr("add_argument")?.call(("--cert",), Some(&{ let k = PyDict::new(py); k.set_item("required", true)?; k.set_item("help", "Tệp chứng chỉ.")?; k }))?;

    let p_chk = subs.call(("check-server",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Kiểm tra TLS + SPKI pin tới server.")?; k }))?;
    p_chk.getattr("add_argument")?.call(("--origin",), Some(&{ let k = PyDict::new(py); k.set_item("required", true)?; k }))?;
    p_chk.getattr("add_argument")?.call(("--pin",), Some(&{ let k = PyDict::new(py); k.set_item("action", "append")?; k.set_item("required", true)?; k }))?;
    p_chk.getattr("add_argument")?.call1(("--ca",))?;

    let p_plan = subs.call(("plan",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Kiểm tra tham số và xem trước kế hoạch cài đặt.")?; k }))?;
    let p_inst = subs.call(("install",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Cài đặt Agent lên máy trẻ (cần --apply để thực thi).")?; k }))?;
    for p in [&p_plan, &p_inst] {
        let pa = p.getattr("add_argument")?;
        pa.call(("--origin",), Some(&{ let k = PyDict::new(py); k.set_item("required", true)?; k }))?;
        pa.call(("--pin",), Some(&{ let k = PyDict::new(py); k.set_item("action", "append")?; k.set_item("required", true)?; k }))?;
        pa.call(("--child-account",), Some(&{ let k = PyDict::new(py); k.set_item("required", true)?; k }))?;
        pa.call1(("--python-exe",))?;
        pa.call1(("--uv-exe",))?;
        pa.call1(("--ca",))?;
    }
    p_inst.getattr("add_argument")?.call(("--web-filter",), Some(&{ let k = PyDict::new(py); k.set_item("action", "store_true")?; k.set_item("help", "Bật lọc website tự động sau khi cài.")?; k }))?;
    p_inst.getattr("add_argument")?.call(("--apply",), Some(&{ let k = PyDict::new(py); k.set_item("action", "store_true")?; k }))?;

    let p_web = subs.call(("web-filter",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Bật/tắt lọc website tự động (cần --apply để thực thi).")?; k }))?;
    let p_wm = p_web.getattr("add_mutually_exclusive_group")?.call((), Some(&{ let k = PyDict::new(py); k.set_item("required", true)?; k }))?;
    for fl in ["--enable", "--disable", "--status"] {
        p_wm.getattr("add_argument")?.call((fl,), Some(&{ let k = PyDict::new(py); k.set_item("action", "store_true")?; k }))?;
    }
    let pwa = p_web.getattr("add_argument")?;
    pwa.call(("--interface",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Tên card mạng (mặc định: tự nhận card có default route).")?; k }))?;
    pwa.call(("--upstream",), Some(&{ let k = PyDict::new(py); k.set_item("help", "IP resolver gốc (mặc định: DNS hiện tại của card).")?; k }))?;
    pwa.call(("--keep-browser-doh",), Some(&{ let k = PyDict::new(py); k.set_item("action", "store_true")?; k.set_item("help", "Không đặt chính sách tắt DoH cho Chrome/Edge.")?; k }))?;
    pwa.call(("--apply",), Some(&{ let k = PyDict::new(py); k.set_item("action", "store_true")?; k }))?;

    let p_ver = subs.call(("verify",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Chạy Test-WindowsAgentVm.ps1.")?; k }))?;
    p_ver.getattr("add_argument")?.call(("--stage",), Some(&{ let k = PyDict::new(py); k.set_item("choices", ("CheckService", "CheckChild", "CheckCleanup"))?; k.set_item("default", "CheckService")?; k }))?;
    p_ver.getattr("add_argument")?.call(("--child-account",), Some(&{ let k = PyDict::new(py); k.set_item("default", "")?; k }))?;

    let p_rem = subs.call(("remove",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Gỡ cài đặt Agent (cần --apply để thực thi).")?; k }))?;
    for fl in ["--offline-recovery", "--apply"] {
        p_rem.getattr("add_argument")?.call((fl,), Some(&{ let k = PyDict::new(py); k.set_item("action", "store_true")?; k }))?;
    }

    let p_exp = subs.call(("export-bundle",), Some(&{ let k = PyDict::new(py); k.set_item("help", "Xuất thư mục cài đặt sạch cho máy trẻ.")?; k }))?;
    p_exp.getattr("add_argument")?.call(("--dest",), Some(&{ let k = PyDict::new(py); k.set_item("required", true)?; k }))?;
    let p_zip = subs.call(("export-zip",), Some(&{
        let k = PyDict::new(py);
        k.set_item("help", "Đóng gói sạch Máy Con thành 1 tệp .zip (OpenGuardKids-ChildPC.zip).")?;
        k
    }))?;
    let def_zip: String = mod_obj
        .getattr("ROOT")?
        .call_method1("joinpath", (mod_obj.getattr("DEFAULT_CHILD_ZIP_NAME")?,))?
        .str()?
        .extract()?;
    p_zip.getattr("add_argument")?.call(("--dest",), Some(&{ let k = PyDict::new(py); k.set_item("default", def_zip)?; k }))?;

    for p in [&p_exp, &p_zip] {
        let pa = p.getattr("add_argument")?;
        pa.call(("--origin",), Some(&{ let k = PyDict::new(py); k.set_item("default", "")?; k }))?;
        pa.call(("--pin",), Some(&{ let k = PyDict::new(py); k.set_item("action", "append")?; k.set_item("default", PyList::empty(py))?; k }))?;
        pa.call1(("--ca",))?;
        pa.call1(("--cert",))?;
        pa.call(("--overwrite",), Some(&{ let k = PyDict::new(py); k.set_item("action", "store_true")?; k }))?;
    }
    Ok(parser.unbind())
}

#[pyfunction]
#[pyo3(signature = (mod_obj, argv=None))]
pub fn cli_inst_main(
    py: Python<'_>,
    mod_obj: &Bound<'_, PyAny>,
    argv: Option<&Bound<'_, PyAny>>,
) -> PyResult<i32> {
    mod_obj.call_method0("configure_utf8_console")?;
    let parser = mod_obj.call_method0("build_arg_parser")?;
    let args = match argv {
        Some(v) => parser.call_method1("parse_args", (v,))?,
        None => parser.call_method1("parse_args", (py.None(),))?,
    };
    let path_cls = py.import("pathlib")?.getattr("Path")?;
    let root = mod_obj.getattr("ROOT")?;
    let cmd: Option<String> = args.getattr("command")?.extract()?;

    match cmd.as_deref() {
        Some("pin") => {
            let pin = mod_obj.call_method1("spki_pin_from_cert_file", (path_cls.call1((args.getattr("cert")?,))?,))?;
            py_print(py, pin.str()?.extract::<String>()?)?;
            Ok(0)
        }
        Some("check-server") => {
            let ca_a = args.getattr("ca")?;
            let ca = if ca_a.is_none() { py.None() } else { path_cls.call1((ca_a,))?.unbind() };
            let res = mod_obj.call_method1("check_server_connection", (args.getattr("origin")?, args.getattr("pin")?, ca))?;
            py_print(py, res.get_item("message")?.str()?.extract::<String>()?)?;
            Ok(if res.get_item("ok")?.is_truthy()? { 0 } else { 1 })
        }
        Some(c @ ("plan" | "install")) => {
            let pythons = mod_obj.call_method0("find_all_users_pythons")?;
            let py_arg: Option<String> = args.getattr("python_exe")?.extract()?;
            let py_exe = match py_arg.filter(|s| !s.is_empty()) {
                Some(s) => s,
                None => {
                    let pv: Vec<Bound<'_, PyAny>> = pythons.try_iter()?.collect::<PyResult<_>>()?;
                    if pv.is_empty() { String::new() } else { pv[0].get_item("path")?.extract()? }
                }
            };
            let uv_arg: Option<String> = args.getattr("uv_exe")?.extract()?;
            let uv_exe = match uv_arg.filter(|s| !s.is_empty()) {
                Some(s) => s,
                None => {
                    let uv = mod_obj.call_method1("find_uv_exe", (&pythons,))?;
                    if uv.is_none() { String::new() } else { uv.str()?.extract()? }
                }
            };
            let vkw = PyDict::new(py);
            vkw.set_item("origin", args.getattr("origin")?)?;
            vkw.set_item("pins", args.getattr("pin")?)?;
            vkw.set_item("child_account", args.getattr("child_account")?)?;
            vkw.set_item("python_exe", py_exe)?;
            vkw.set_item("uv_exe", uv_exe)?;
            vkw.set_item("ca_pem", args.getattr("ca")?)?;
            let cfg = mod_obj.getattr("validate_install_config")?.call((), Some(&vkw))?;
            let apply = c == "install" && args.getattr("apply")?.is_truthy()?;
            let ikw = PyDict::new(py);
            ikw.set_item("action", "Install")?;
            ikw.set_item("origin", cfg.getattr("origin")?)?;
            ikw.set_item("pins", cfg.getattr("pins")?)?;
            ikw.set_item("child_account", cfg.getattr("child_account")?)?;
            ikw.set_item("ca_pem", cfg.getattr("ca_pem")?)?;
            ikw.set_item("python_exe", cfg.getattr("python_exe")?)?;
            ikw.set_item("uv_exe", cfg.getattr("uv_exe")?)?;
            ikw.set_item("apply", apply)?;
            let script = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?;
            let rkw = PyDict::new(py); rkw.set_item("cwd", &root)?;
            let res = mod_obj.getattr("run_ps_encoded")?.call((script,), Some(&rkw))?;
            let code: i32 = res.get_item(0)?.extract()?;
            let out: String = res.get_item(1)?.extract()?;
            if !out.is_empty() { py_print(py, &out)?; }
            if code == 0 && apply {
                let tkw = PyDict::new(py); tkw.set_item("stage", "CheckService")?;
                let ts = mod_obj.getattr("build_test_ps_script")?.call((), Some(&tkw))?;
                let vr = mod_obj.getattr("run_ps_encoded")?.call((ts,), Some(&rkw))?;
                let vcode: i32 = vr.get_item(0)?.extract()?;
                let vout: String = vr.get_item(1)?.extract()?;
                if !vout.is_empty() { py_print(py, &vout)?; }
                py_print(py, format!("\n{}", mod_obj.call_method1("pairing_instructions", (cfg.getattr("child_account")?,))?))?;
                if vcode == 0 && c == "install" && args.getattr("web_filter")?.is_truthy()? {
                    let wkw = PyDict::new(py); wkw.set_item("enable", true)?; wkw.set_item("apply", true)?;
                    return mod_obj.getattr("run_web_filter_command")?.call((), Some(&wkw))?.extract();
                }
                return Ok(vcode);
            }
            Ok(code)
        }
        Some("web-filter") => {
            if args.getattr("status")?.is_truthy()? {
                let status = mod_obj.call_method0("read_web_filter_status")?;
                py_print(py, mod_obj.call_method1("describe_web_filter_status", (&status,))?.extract::<String>()?)?;
                return Ok(if status.get_item("known")?.is_truthy()? { 0 } else { 1 });
            }
            let wkw = PyDict::new(py);
            wkw.set_item("enable", args.getattr("enable")?)?;
            wkw.set_item("apply", args.getattr("apply")?)?;
            wkw.set_item("interface", args.getattr("interface")?)?;
            wkw.set_item("upstream", args.getattr("upstream")?)?;
            wkw.set_item("manage_browser_dns", !args.getattr("keep_browser_doh")?.is_truthy()?)?;
            mod_obj.getattr("run_web_filter_command")?.call((), Some(&wkw))?.extract()
        }
        Some("verify") => {
            let tkw = PyDict::new(py);
            tkw.set_item("stage", args.getattr("stage")?)?;
            tkw.set_item("child_account", args.getattr("child_account")?)?;
            let script = mod_obj.getattr("build_test_ps_script")?.call((), Some(&tkw))?;
            let rkw = PyDict::new(py); rkw.set_item("cwd", &root)?;
            let res = mod_obj.getattr("run_ps_encoded")?.call((script,), Some(&rkw))?;
            let out: String = res.get_item(1)?.extract()?;
            if !out.is_empty() { py_print(py, &out)?; }
            res.get_item(0)?.extract()
        }
        Some("remove") => {
            let apply = args.getattr("apply")?.is_truthy()?;
            let ikw = PyDict::new(py);
            ikw.set_item("action", "RemoveService")?;
            ikw.set_item("offline_admin_recovery", args.getattr("offline_recovery")?)?;
            ikw.set_item("apply", apply)?;
            let script = mod_obj.getattr("build_install_ps_script")?.call((), Some(&ikw))?;
            if !apply {
                let rkw = PyDict::new(py); rkw.set_item("cwd", &root)?;
                let res = mod_obj.getattr("run_ps_encoded")?.call((script,), Some(&rkw))?;
                let out: String = res.get_item(1)?.extract()?;
                if !out.is_empty() { py_print(py, &out)?; }
                return res.get_item(0)?.extract();
            }
            let rkw = PyDict::new(py); rkw.set_item("cwd", &root)?; rkw.set_item("new_window", false)?;
            mod_obj.getattr("run_ps_interactive_console")?.call((script,), Some(&rkw))?.extract()
        }
        Some("export-bundle") => {
            let ca_a = args.getattr("ca")?;
            let cert_a = args.getattr("cert")?;
            let ekw = PyDict::new(py);
            ekw.set_item("origin", args.getattr("origin")?)?;
            ekw.set_item("pins", args.getattr("pin")?)?;
            ekw.set_item("ca_pem", if ca_a.is_none() { py.None() } else { path_cls.call1((ca_a,))?.unbind() })?;
            ekw.set_item("cert_pem", if cert_a.is_none() { py.None() } else { path_cls.call1((cert_a,))?.unbind() })?;
            ekw.set_item("overwrite", args.getattr("overwrite")?)?;
            let res = mod_obj.getattr("export_child_bundle")?.call((path_cls.call1((args.getattr("dest")?,))?,), Some(&ekw))?;
            let jv = JsonVal::from_py(&res)?;
            let txt = py.detach(|| jv.to_json_pretty_string(2));
            py_print(py, txt)?;
            Ok(0)
        }
        Some("export-zip") => {
            let ca_a = args.getattr("ca")?;
            let cert_a = args.getattr("cert")?;
            let dest_p = path_cls.call1((args.getattr("dest")?,))?;
            let ow = args.getattr("overwrite")?.is_truthy()? || dest_p.getattr("name")?.eq(mod_obj.getattr("DEFAULT_CHILD_ZIP_NAME")?)?;
            let ekw = PyDict::new(py);
            ekw.set_item("origin", args.getattr("origin")?)?;
            ekw.set_item("pins", args.getattr("pin")?)?;
            ekw.set_item("ca_pem", if ca_a.is_none() { py.None() } else { path_cls.call1((ca_a,))?.unbind() })?;
            ekw.set_item("cert_pem", if cert_a.is_none() { py.None() } else { path_cls.call1((cert_a,))?.unbind() })?;
            ekw.set_item("overwrite", ow)?;
            let res = mod_obj.getattr("export_child_zip")?.call((dest_p,), Some(&ekw))?;
            let summary = PyDict::new(py);
            for p_r in res.call_method0("items")?.try_iter()? {
                let kv = p_r?;
                if kv.get_item(0)?.extract::<String>()? != "entries" {
                    summary.set_item(kv.get_item(0)?, kv.get_item(1)?)?;
                }
            }
            let jv = JsonVal::from_py(summary.as_any())?;
            let txt = py.detach(|| jv.to_json_pretty_string(2));
            py_print(py, txt)?;
            Ok(0)
        }
        _ => {
            if args.getattr("cli")?.is_truthy()? {
                return mod_obj.call_method0("run_cli_menu")?.extract();
            }
            match mod_obj.call_method1("launch_gui", (&args,)) {
                Ok(v) => v.extract(),
                Err(err) => {
                    if args.getattr("gui")?.is_truthy()? {
                        return Err(err);
                    }
                    py_print(py, format!("[THÔNG BÁO] Không mở được giao diện đồ họa ({}); chuyển sang chế độ dòng lệnh.", err.value(py)))?;
                    mod_obj.call_method0("run_cli_menu")?.extract()
                }
            }
        }
    }
}
