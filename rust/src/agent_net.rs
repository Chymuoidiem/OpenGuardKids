use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pyo3::exceptions::{PyOSError, PyPermissionError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict, PyList, PyTuple};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use crate::dns_wire::{
    build_safesearch_rewrite, is_reverse_ptr, make_formerr_short, make_response_base,
    normalize_domain_fast_ascii, parse_packet, serialize_packet, DnsPacket, NativeDnsListeners,
    NativeResolver, ResolverCore, CLASS_IN, FLAG_RA, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP,
    RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TIMED_TTL as WIRE_TIMED_TTL, TYPE_SRV,
};
use crate::json_jcs::{extract_bytes_like, parse_json_bytes, JsonVal};
use crate::security::{ct_eq_bytes, sha256_bytes};
use crate::server_core::normalize_domain_uts46;
use crate::x509::extract_spki_der_bytes;

static CACHED_MONOTONIC: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_DNS_FROM_WIRE: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_DNS_EXC: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_TRANS_CONN_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_TRANS_HTTP_ERR_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static CACHED_URLSPLIT: OnceLock<Py<PyAny>> = OnceLock::new();

fn cached_monotonic<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_MONOTONIC.get() {
        return Ok(c.bind(py).clone());
    }
    let f = py.import("time")?.getattr("monotonic")?;
    let _ = CACHED_MONOTONIC.set(f.clone().unbind());
    Ok(f)
}

fn cached_dns_from_wire<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_DNS_FROM_WIRE.get() {
        return Ok(c.bind(py).clone());
    }
    let f = py.import("dns.message")?.getattr("from_wire")?;
    let _ = CACHED_DNS_FROM_WIRE.set(f.clone().unbind());
    Ok(f)
}

fn cached_dns_exc<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = CACHED_DNS_EXC.get() {
        return Ok(c.bind(py).clone());
    }
    let f = py.import("dns.exception")?.getattr("DNSException")?;
    let _ = CACHED_DNS_EXC.set(f.clone().unbind());
    Ok(f)
}

const TRANSPORT_API: &str = "/api/v1";
const TRANSPORT_TIMEOUT: f64 = 4.0;
const MAX_RESPONSE: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// transport.py
// ---------------------------------------------------------------------------

pub fn is_valid_spki_pin_b64(pin: &str) -> bool {
    let b = pin.as_bytes();
    b.len() == 44
        && b[43] == b'='
        && b[..43]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

#[pyfunction]
pub fn trans_spki_pin(der: &Bound<'_, PyAny>) -> PyResult<String> {
    let raw = extract_bytes_like(der)?;
    let spki = extract_spki_der_bytes(&raw).map_err(PyValueError::new_err)?;
    Ok(STANDARD.encode(sha256_bytes(spki)))
}

#[pyfunction]
#[pyo3(signature = (slf, pins, ca_file=None))]
pub fn trans_pinned_tls_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    pins: &Bound<'_, PyAny>,
    ca_file: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    if !pins.is_instance_of::<PyList>() {
        return Err(PyValueError::new_err(
            "Configure one or two trusted base64 SHA-256 SPKI pins",
        ));
    }
    let mut validated = Vec::new();
    for item in pins.try_iter()? {
        let p: String = match item?.extract() {
            Ok(s) => s,
            Err(_) => {
                return Err(PyValueError::new_err(
                    "Configure one or two trusted base64 SHA-256 SPKI pins",
                ))
            }
        };
        if !is_valid_spki_pin_b64(&p) {
            return Err(PyValueError::new_err(
                "Configure one or two trusted base64 SHA-256 SPKI pins",
            ));
        }
        validated.push(p);
    }
    if !(1..=2).contains(&validated.len()) {
        return Err(PyValueError::new_err(
            "Configure one or two trusted base64 SHA-256 SPKI pins",
        ));
    }
    slf.setattr("pins", PyTuple::new(py, &validated)?)?;
    let ssl_mod = py.import("ssl")?;
    slf.setattr(
        "minimum_version",
        ssl_mod.getattr("TLSVersion")?.getattr("TLSv1_2")?,
    )?;
    slf.call_method0("load_default_certs")?;
    if let Some(ca) = ca_file {
        if !ca.is_none() && ca.is_truthy()? {
            let kw = PyDict::new(py);
            kw.set_item("cafile", ca)?;
            slf.call_method("load_verify_locations", (), Some(&kw))?;
        }
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, args, kwargs=None))]
pub fn trans_pinned_tls_wrap_socket(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    args: &Bound<'_, PyTuple>,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    if let Some(kw) = kwargs {
        if let Some(do_hs) = kw.get_item("do_handshake_on_connect")? {
            if !do_hs.eq(true)? {
                return Err(PyValueError::new_err(
                    "Pin validation requires an immediate TLS handshake",
                ));
            }
        }
    }
    let ssl_mod = py.import("ssl")?;
    let tls_cls = py.import("agent.transport")?.getattr("PinnedTLS")?;
    let sup = py.import("builtins")?.getattr("super")?.call1((tls_cls, slf))?;
    let wrap_fn = sup.getattr("wrap_socket")?;
    let sock = match kwargs {
        Some(kw) => wrap_fn.call(args, Some(kw))?,
        None => wrap_fn.call(args, None)?,
    };

    let check = (|| -> PyResult<()> {
        let kw_bin = PyDict::new(py);
        kw_bin.set_item("binary_form", true)?;
        let cert_der = sock.call_method("getpeercert", (), Some(&kw_bin))?;
        let pin = trans_spki_pin(&cert_der)?;
        let pins = slf.getattr("pins")?;
        let mut matched = false;
        for expected in pins.try_iter()? {
            let exp_str: String = expected?.extract()?;
            if ct_eq_bytes(pin.as_bytes(), exp_str.as_bytes()) {
                matched = true;
                break;
            }
        }
        if !matched {
            let exc_cls = ssl_mod.getattr("SSLCertVerificationError")?;
            let inst = exc_cls.call1(("OpenGuard Kids SPKI pin mismatch",))?;
            return Err(PyErr::from_value(inst));
        }
        Ok(())
    })();

    if let Err(e) = check {
        let _ = sock.call_method0("close");
        return Err(e);
    }
    Ok(sock.unbind())
}

#[pyfunction]
#[pyo3(signature = (address, timeout=None, source_address=None))]
pub fn trans_fast_create_connection(
    py: Python<'_>,
    address: &Bound<'_, PyAny>,
    timeout: Option<&Bound<'_, PyAny>>,
    source_address: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let sock_mod = py.import("socket")?;
    let select_mod = py.import("select")?;
    let time_mod = py.import("time")?;
    let os_mod = py.import("os")?;
    let errno_mod = py.import("errno")?;

    let host = address.get_item(0)?;
    let port = address.get_item(1)?;
    let addrs: Vec<Bound<'_, PyAny>> = sock_mod
        .call_method1(
            "getaddrinfo",
            (&host, &port, 0i64, sock_mod.getattr("SOCK_STREAM")?),
        )?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    if addrs.is_empty() {
        return Err(PyOSError::new_err("getaddrinfo returns an empty list"));
    }

    let global_def = sock_mod.getattr("_GLOBAL_DEFAULT_TIMEOUT")?;
    let t_opt: Option<f64> = match timeout {
        None => Some(TRANSPORT_TIMEOUT),
        Some(t_any) => {
            if t_any.is(&global_def) {
                Some(TRANSPORT_TIMEOUT)
            } else if t_any.is_none() {
                None
            } else {
                Some(t_any.extract::<f64>()?)
            }
        }
    };

    if addrs.len() == 1 {
        let kw = PyDict::new(py);
        match t_opt {
            Some(tv) => kw.set_item("timeout", tv)?,
            None => kw.set_item("timeout", py.None())?,
        }
        if let Some(sa) = source_address {
            kw.set_item("source_address", sa)?;
        }
        return Ok(sock_mod
            .getattr("create_connection")?
            .call((address,), Some(&kw))?
            .unbind());
    }

    let mono_fn = time_mod.getattr("monotonic")?;
    let deadline = t_opt.map(|tv| mono_fn.call0().and_then(|v| v.extract::<f64>()).map(|n| n + tv.max(0.05))).transpose()?;
    let in_progress_codes: TransientErrnos = [
        errno_mod.getattr("EINPROGRESS")?.extract::<i32>()?,
        errno_mod.getattr("EALREADY")?.extract::<i32>()?,
        errno_mod.getattr("EWOULDBLOCK")?.extract::<i32>()?,
        10035,
        10036,
    ];

    let mut in_flight: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut idx = 0usize;
    let mut last_err: Option<PyErr> = None;
    let mut next_start = 0.0f64;

    let close_all = |sockets: Vec<Bound<'_, PyAny>>| {
        for s in sockets {
            let _ = s.call_method0("close");
        }
    };

    while idx < addrs.len() || !in_flight.is_empty() {
        let now: f64 = mono_fn.call0()?.extract()?;
        if idx < addrs.len() && (in_flight.is_empty() || now >= next_start) {
            let entry = &addrs[idx];
            idx += 1;
            next_start = now + 0.02;
            let af = entry.get_item(0)?;
            let socktype = entry.get_item(1)?;
            let proto = entry.get_item(2)?;
            let sa = entry.get_item(4)?;
            let sock = sock_mod.call_method1("socket", (af, socktype, proto))?;
            let attempt = (|| -> PyResult<Option<Bound<'_, PyAny>>> {
                if let Some(src) = source_address {
                    if !src.is_none() {
                        sock.call_method1("bind", (src,))?;
                    }
                }
                sock.call_method1("setblocking", (false,))?;
                let err_code: i32 = sock.call_method1("connect_ex", (sa,))?.extract()?;
                if err_code == 0 {
                    sock.call_method1("setblocking", (true,))?;
                    match t_opt {
                        Some(tv) => sock.call_method1("settimeout", (tv,))?,
                        None => sock.call_method1("settimeout", (py.None(),))?,
                    };
                    return Ok(Some(sock.clone()));
                }
                if in_progress_codes.contains(&err_code) {
                    in_flight.push(sock.clone());
                } else {
                    let msg: String = if let Ok(st) = os_mod.getattr("strerror") {
                        st.call1((err_code,))
                            .and_then(|v| v.extract())
                            .unwrap_or_else(|_| "connect failed".to_string())
                    } else {
                        "connect failed".to_string()
                    };
                    last_err = Some(PyOSError::new_err((err_code, msg)));
                    let _ = sock.call_method0("close");
                }
                Ok(None)
            })();
            match attempt {
                Ok(Some(connected)) => {
                    close_all(in_flight);
                    return Ok(connected.unbind());
                }
                Ok(None) => continue,
                Err(e) => {
                    let _ = sock.call_method0("close");
                    close_all(in_flight);
                    return Err(e);
                }
            }
        }
        if in_flight.is_empty() {
            break;
        }
        let rem = match deadline {
            None => 1.0,
            Some(dl) => dl - now,
        };
        if rem <= 0.0 {
            last_err = Some(PyTimeoutError::new_err("timed out"));
            break;
        }
        let wait = rem.min(if idx < addrs.len() {
            (next_start - now).max(0.001)
        } else {
            1.0
        });
        let py_if = PyList::new(py, &in_flight)?;
        let sel = select_mod.call_method1(
            "select",
            (PyList::empty(py), &py_if, &py_if, wait),
        )?;
        let writable = sel.get_item(1)?;
        let exceptional = sel.get_item(2)?;
        let mut ready: Vec<Bound<'_, PyAny>> = Vec::new();
        for seq in [writable, exceptional] {
            for item in seq.try_iter()? {
                let s = item?;
                if !ready.iter().any(|r| r.is(&s)) {
                    ready.push(s);
                }
            }
        }
        for s in ready {
            in_flight.retain(|x| !x.is(&s));
            let so_err: i32 = s
                .call_method1(
                    "getsockopt",
                    (sock_mod.getattr("SOL_SOCKET")?, sock_mod.getattr("SO_ERROR")?),
                )?
                .extract()?;
            if so_err == 0 {
                s.call_method1("setblocking", (true,))?;
                match t_opt {
                    Some(tv) => s.call_method1("settimeout", (tv,))?,
                    None => s.call_method1("settimeout", (py.None(),))?,
                };
                close_all(in_flight);
                return Ok(s.unbind());
            }
            let msg: String = if let Ok(st) = os_mod.getattr("strerror") {
                st.call1((so_err,))
                    .and_then(|v| v.extract())
                    .unwrap_or_else(|_| "connect failed".to_string())
            } else {
                "connect failed".to_string()
            };
            last_err = Some(PyOSError::new_err((so_err, msg)));
            let _ = s.call_method0("close");
        }
    }
    close_all(in_flight);
    if let Some(err) = last_err {
        return Err(err);
    }
    Err(PyOSError::new_err("failed to connect"))
}

type TransientErrnos = [i32; 5];

#[pyfunction]
#[pyo3(signature = (slf, origin, pins, ca_file=None))]
pub fn trans_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    origin: &str,
    pins: &Bound<'_, PyAny>,
    ca_file: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let urlsplit = match CACHED_URLSPLIT.get() {
        Some(f) => f.bind(py).clone(),
        None => {
            let f = py.import("urllib.parse")?.getattr("urlsplit")?;
            let _ = CACHED_URLSPLIT.set(f.clone().unbind());
            f
        }
    };
    let url = urlsplit.call1((origin,))?;
    let scheme: String = url.getattr("scheme")?.extract()?;
    let hostname: Option<String> = url.getattr("hostname")?.extract()?;
    let username = url.getattr("username")?;
    let netloc: String = url.getattr("netloc")?.extract()?;
    let port: Option<i64> = url.getattr("port")?.extract()?;

    if scheme != "https"
        || hostname.as_deref().is_none_or(|h| h.is_empty())
        || !username.is_none()
        || origin != format!("https://{netloc}")
        || port == Some(0)
    {
        return Err(PyValueError::new_err("Configure a bare HTTPS origin"));
    }
    let tls_cls = py.import("agent.transport")?.getattr("PinnedTLS")?;
    let tls = tls_cls.call1((pins, ca_file))?;
    slf.setattr("origin", origin)?;
    slf.setattr("url", url)?;
    slf.setattr("tls", tls)?;
    slf.setattr("timeout", TRANSPORT_TIMEOUT)?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, method, path, *, body=None, token=None))]
pub fn trans_http(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    method: &str,
    path: &str,
    body: Option<&Bound<'_, PyAny>>,
    token: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let conn_cls = match CACHED_TRANS_CONN_CLS.get() {
        Some(c) => c.bind(py).clone(),
        None => {
            let c = py.import("agent.transport")?.getattr("_PinnedHTTPSConnection")?;
            let _ = CACHED_TRANS_CONN_CLS.set(c.clone().unbind());
            c
        }
    };
    let http_err_cls = match CACHED_TRANS_HTTP_ERR_CLS.get() {
        Some(c) => c.bind(py).clone(),
        None => {
            let c = py.import("agent.transport")?.getattr("HTTPError")?;
            let _ = CACHED_TRANS_HTTP_ERR_CLS.set(c.clone().unbind());
            c
        }
    };

    let headers = PyDict::new(py);
    headers.set_item("Accept", "application/json")?;
    let body_bytes = match body {
        Some(b) if !b.is_none() => {
            let jval = JsonVal::from_py(b)?;
            let raw_json = py.detach(|| jval.to_json_bytes());
            headers.set_item("Content-Type", "application/json")?;
            Some(pyo3::types::PyBytes::new(py, &raw_json).unbind())
        }
        _ => None,
    };
    if let Some(tok) = token {
        if !tok.is_empty() {
            headers.set_item("Authorization", format!("Bearer {tok}"))?;
        }
    }

    let url = slf.getattr("url")?;
    let ckw = PyDict::new(py);
    ckw.set_item("timeout", slf.getattr("timeout")?)?;
    ckw.set_item("context", slf.getattr("tls")?)?;
    let conn = conn_cls.call(
        (url.getattr("hostname")?, url.getattr("port")?),
        Some(&ckw),
    )?;
    let full_path = format!("{TRANSPORT_API}{path}");

    let run = (|| -> PyResult<Py<PyAny>> {
        let rkw = PyDict::new(py);
        match &body_bytes {
            Some(b) => rkw.set_item("body", b.bind(py))?,
            None => rkw.set_item("body", py.None())?,
        }
        rkw.set_item("headers", headers)?;
        conn.call_method("request", (method, full_path), Some(&rkw))?;
        let response = conn.call_method0("getresponse")?;
        let status: u16 = response.getattr("status")?.extract()?;
        let raw_obj = response.call_method1("read", ((MAX_RESPONSE + 1) as i64,))?;
        let raw = extract_bytes_like(&raw_obj)?;
        if !(200..300).contains(&status) {
            let detail = match parse_json_bytes(py, &raw, MAX_RESPONSE) {
                Ok(v) => v,
                Err(err) if err.is_instance_of::<PyValueError>(py) => {
                    PyDict::new(py).into_any().unbind()
                }
                Err(err) => return Err(err),
            };
            let inst = http_err_cls.call1((status, detail.bind(py)))?;
            return Err(PyErr::from_value(inst));
        }
        if raw.is_empty() {
            Ok(py.None())
        } else {
            parse_json_bytes(py, &raw, MAX_RESPONSE)
        }
    })();

    let _ = conn.call_method0("close");
    run
}

#[pyfunction]
pub fn trans_socket(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    device_id: &str,
    token: &str,
) -> PyResult<Py<PyAny>> {
    let url = slf.getattr("url")?;
    let host = url.getattr("hostname")?;
    let port_any = url.getattr("port")?;
    let port: u16 = if port_any.is_none() || !port_any.is_truthy()? {
        443
    } else {
        port_any.extract()?
    };
    let netloc: String = url.getattr("netloc")?.extract()?;
    let timeout = slf.getattr("timeout")?;
    let sock_obj = trans_fast_create_connection(
        py,
        PyTuple::new(py, [host.unbind(), port.into_pyobject(py)?.into_any().unbind()])?.as_any(),
        Some(&timeout),
        None,
    )?;
    let sock = sock_obj.bind(py);
    let connect_fn = py.import("websockets.sync.client")?.getattr("connect")?;
    let uri = format!("wss://{netloc}{TRANSPORT_API}/ws/device/{device_id}");
    let add_hdrs = PyDict::new(py);
    add_hdrs.set_item("Authorization", format!("Bearer {token}"))?;
    let kw = PyDict::new(py);
    kw.set_item("sock", sock)?;
    kw.set_item("ssl", slf.getattr("tls")?)?;
    kw.set_item("proxy", py.None())?;
    kw.set_item("additional_headers", add_hdrs)?;
    kw.set_item("open_timeout", &timeout)?;
    kw.set_item("close_timeout", 1i64)?;
    kw.set_item("max_size", 4096i64)?;
    kw.set_item("max_queue", 4i64)?;
    match connect_fn.call((uri,), Some(&kw)) {
        Ok(ws) => Ok(ws.unbind()),
        Err(err) => {
            let _ = sock.call_method0("close");
            Err(err)
        }
    }
}

// ---------------------------------------------------------------------------
// dns_proxy.py
// ---------------------------------------------------------------------------

#[pyfunction]
#[pyo3(signature = (slf, address, port=53, *, timeout=2.0, capacity=512, clock=None))]
pub fn dns_resolver_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    address: &str,
    port: u16,
    timeout: f64,
    capacity: usize,
    clock: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let parsed: IpAddr = address
        .parse()
        .map_err(|_| PyValueError::new_err(format!("'{address}' does not appear to be an IPv4 or IPv6 address")))?;
    if parsed.is_loopback() && port == 53 {
        return Err(PyValueError::new_err(
            "Configure an upstream resolver separate from the loopback DNS listener",
        ));
    }
    slf.setattr("address", parsed.to_string())?;
    slf.setattr("port", port)?;
    slf.setattr("timeout", timeout)?;
    slf.setattr("capacity", capacity)?;
    let default_mono = cached_monotonic(py)?;
    let (clk_obj, custom_clock) = match clock {
        Some(c) if !c.is_none() => {
            let is_default = c.is(&default_mono);
            (
                c.clone().unbind(),
                if is_default { None } else { Some(c.clone().unbind()) },
            )
        }
        _ => (default_mono.clone().unbind(), None),
    };
    slf.setattr("clock", clk_obj)?;
    let native = Py::new(
        py,
        NativeResolver {
            core: Arc::new(ResolverCore::new(parsed, port, timeout, capacity)),
            custom_clock,
        },
    )?;
    slf.setattr("_native_resolver", native)?;
    slf.setattr("cache", py.import("collections")?.getattr("OrderedDict")?.call0()?)?;
    slf.setattr("guard", py.import("threading")?.getattr("Lock")?.call0()?)?;
    Ok(())
}

#[pyfunction]
pub fn dns_resolver_resolve(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    if let Ok(nat_any) = slf.getattr("_native_resolver") {
        if let Ok(nat) = nat_any.cast::<NativeResolver>() {
            let wire_obj = request.call_method0("to_wire")?;
            let req_wire = extract_bytes_like(&wire_obj)?;
            let pkt = parse_packet(&req_wire).map_err(PyValueError::new_err)?;
            if pkt.questions.is_empty() {
                return Err(PyValueError::new_err("DNS query missing question"));
            }
            let q = &pkt.questions[0];
            let nat_ref = nat.borrow();
            let now_override = nat_ref.read_now(py)?;
            let core = Arc::clone(&nat_ref.core);
            drop(nat_ref);
            let resp_pkt = py
                .detach(|| {
                    core.resolve_question(
                        &q.qname_canon,
                        q.qtype,
                        q.qclass,
                        pkt.flags,
                        pkt.want_dnssec,
                        now_override,
                    )
                })
                .map_err(PyOSError::new_err)?;
            let resp_wire = serialize_packet(&resp_pkt, 65535);
            let from_wire = cached_dns_from_wire(py)?;
            return Ok(from_wire.call1((PyBytes::new(py, &resp_wire),))?.unbind());
        }
    }
    Err(PyOSError::new_err("Resolver is not initialized"))
}

#[pyfunction]
pub fn dns_clamp_ttl<'py>(
    response: &Bound<'py, PyAny>,
    limit: i64,
) -> PyResult<Py<PyAny>> {
    for sec in [
        response.getattr("answer")?,
        response.getattr("authority")?,
        response.getattr("additional")?,
    ] {
        for rrset in sec.try_iter()? {
            let rs = rrset?;
            let cur: i64 = rs.getattr("ttl")?.extract()?;
            rs.setattr("ttl", cur.min(limit))?;
        }
    }
    Ok(response.clone().unbind())
}

#[pyfunction]
pub fn dns_proxy_error(
    py: Python<'_>,
    request: &Bound<'_, PyAny>,
    code: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let dns_msg = py.import("dns.message")?;
    let kw = PyDict::new(py);
    kw.set_item("recursion_available", true)?;
    let result = dns_msg.getattr("make_response")?.call((request,), Some(&kw))?;
    result.call_method1("set_rcode", (code,))?;
    Ok(result.unbind())
}

#[pyfunction]
pub fn dns_proxy_rewrite(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    response: &Bound<'_, PyAny>,
    target: &str,
) -> PyResult<Py<PyAny>> {
    let dns_name = py.import("dns.name")?;
    let dns_msg = py.import("dns.message")?;
    let dns_rdatatype = py.import("dns.rdatatype")?;
    let dns_rrset = py.import("dns.rrset")?;
    let dns_rcode = py.import("dns.rcode")?;

    let q = request.getattr("question")?.get_item(0)?;
    let q_rdtype = q.getattr("rdtype")?;
    let t_a = dns_rdatatype.getattr("A")?;
    let t_aaaa = dns_rdatatype.getattr("AAAA")?;
    let t_cname = dns_rdatatype.getattr("CNAME")?;

    if !q_rdtype.eq(&t_a)? && !q_rdtype.eq(&t_aaaa)? && !q_rdtype.eq(&t_cname)? {
        return Ok(response.clone().unbind());
    }
    let target_name = dns_name.call_method1("from_text", (target,))?;
    let target_txt: String = target_name.call_method0("to_text")?.extract()?;
    if q_rdtype.eq(&t_cname)? {
        let rr = dns_rrset.call_method1(
            "from_text",
            (q.getattr("name")?, 30i64, "IN", "CNAME", target_txt),
        )?;
        response.getattr("answer")?.call_method1("append", (rr,))?;
        return Ok(response.clone().unbind());
    }
    let lookup = dns_msg.call_method1("make_query", (&target_name, &q_rdtype))?;
    let mapped = slf.getattr("upstream")?.call_method1("resolve", (lookup,))?;
    let m_rcode = mapped.call_method0("rcode")?;
    response.call_method1("set_rcode", (&m_rcode,))?;
    if m_rcode.eq(dns_rcode.getattr("NOERROR")?)? {
        let rr = dns_rrset.call_method1(
            "from_text",
            (q.getattr("name")?, 30i64, "IN", "CNAME", target_txt),
        )?;
        let ans = response.getattr("answer")?;
        ans.call_method1("append", (rr,))?;
        ans.call_method1("extend", (mapped.getattr("answer")?,))?;
    }
    Ok(response.clone().unbind())
}

fn resolve_via_upstream(
    py: Python<'_>,
    upstream: &Bound<'_, PyAny>,
    req: &DnsPacket,
    raw_wire: &[u8],
) -> PyResult<DnsPacket> {
    if upstream.is_none() {
        return Err(PyOSError::new_err("Upstream resolver not configured"));
    }
    // Pure-Rust zero-GIL fast path when upstream is a `Resolver`
    if let Ok(nat_any) = upstream.getattr("_native_resolver") {
        if let Ok(nat) = nat_any.cast::<NativeResolver>() {
            let nat_ref = nat.borrow();
            let now_override = nat_ref.read_now(py)?;
            let core = Arc::clone(&nat_ref.core);
            drop(nat_ref);
            let q = &req.questions[0];
            return py
                .detach(|| {
                    core.resolve_question(
                        &q.qname_canon,
                        q.qtype,
                        q.qclass,
                        req.flags,
                        req.want_dnssec,
                        now_override,
                    )
                })
                .map_err(PyOSError::new_err);
        }
    }
    // Compatibility fallback for mock Python upstream objects (e.g. DummyUp)
    let from_wire = cached_dns_from_wire(py)?;
    let py_req = from_wire.call1((PyBytes::new(py, raw_wire),))?;
    let py_up = upstream.call_method1("resolve", (py_req,))?;
    let up_wire_obj = py_up.call_method0("to_wire")?;
    let up_wire = extract_bytes_like(&up_wire_obj)?;
    parse_packet(&up_wire).map_err(PyValueError::new_err)
}

pub fn dns_proxy_answer_bytes(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    raw: &[u8],
    tcp: bool,
) -> PyResult<Vec<u8>> {
    let req = match parse_packet(raw) {
        Ok(p) => p,
        Err(_) => {
            if raw.len() < 2 {
                return Ok(Vec::new());
            }
            let qid = u16::from_be_bytes([raw[0], raw[1]]);
            return Ok(make_formerr_short(qid));
        }
    };
    if req.is_response() {
        return Ok(Vec::new());
    }

    let mut resp = make_response_base(&req, RCODE_NOERROR);
    if req.opcode() != 0 {
        resp.set_rcode(RCODE_NOTIMP);
    } else if req.questions.len() != 1 {
        resp.set_rcode(RCODE_FORMERR);
    } else if req.questions[0].qclass != CLASS_IN {
        resp.set_rcode(RCODE_REFUSED);
    } else {
        let q = &req.questions[0];
        let run = (|| -> PyResult<()> {
            let domain = match normalize_domain_fast_ascii(&q.qname_canon) {
                Ok(Some(d)) => Some(d),
                Ok(None) => normalize_domain_uts46(py, &q.qname_canon).ok(),
                Err(()) => None,
            };
            let reverse = is_reverse_ptr(q);
            if domain.is_none() || reverse {
                if reverse || q.qtype == TYPE_SRV {
                    let upstream = slf.getattr("upstream")?;
                    let up = resolve_via_upstream(py, &upstream, &req, raw)?;
                    resp.set_rcode(up.rcode());
                    resp.answers = up.answers;
                    resp.authorities = up.authorities;
                    resp.additionals = up.additionals;
                } else {
                    resp.set_rcode(RCODE_NXDOMAIN);
                }
                return Ok(());
            }

            let dom = domain.unwrap();
            let decision = slf.getattr("decide")?.call1((&dom,))?;
            let queried = slf.getattr("queried")?;
            if !decision.is_none() && !queried.is_none() && queried.is_truthy()? {
                queried.call1((&dom,))?;
            }
            let d_action: Option<String> = if decision.is_none() {
                None
            } else {
                Some(decision.getattr("action")?.extract()?)
            };

            if d_action.as_deref() == Some("block") {
                resp.set_rcode(RCODE_NXDOMAIN);
                slf.getattr("blocked")?.call1((&dom, &decision))?;
            } else if d_action.as_deref() == Some("rewrite") {
                let target: String = decision.getattr("target")?.extract()?;
                let upstream = slf.getattr("upstream")?;
                if let Ok(nat_any) = upstream.getattr("_native_resolver") {
                    if let Ok(nat) = nat_any.cast::<NativeResolver>() {
                        let nat_ref = nat.borrow();
                        let now_override = nat_ref.read_now(py)?;
                        let core = Arc::clone(&nat_ref.core);
                        drop(nat_ref);
                        resp = py
                            .detach(|| build_safesearch_rewrite(&req, &target, &core, now_override))
                            .map_err(PyOSError::new_err)?;
                    } else {
                        let from_wire = cached_dns_from_wire(py)?;
                        let py_req = from_wire.call1((PyBytes::new(py, raw),))?;
                        let py_base = dns_proxy_error(py, &py_req, &0i64.into_pyobject(py)?.into_any())?;
                        let rw = dns_proxy_rewrite(py, slf, &py_req, py_base.bind(py), &target)?;
                        let rw_wire = extract_bytes_like(&rw.bind(py).call_method0("to_wire")?)?;
                        resp = parse_packet(&rw_wire).map_err(PyValueError::new_err)?;
                    }
                } else {
                    let from_wire = cached_dns_from_wire(py)?;
                    let py_req = from_wire.call1((PyBytes::new(py, raw),))?;
                    let py_base = dns_proxy_error(py, &py_req, &0i64.into_pyobject(py)?.into_any())?;
                    let rw = dns_proxy_rewrite(py, slf, &py_req, py_base.bind(py), &target)?;
                    let rw_wire = extract_bytes_like(&rw.bind(py).call_method0("to_wire")?)?;
                    resp = parse_packet(&rw_wire).map_err(PyValueError::new_err)?;
                }
            } else {
                let upstream = slf.getattr("upstream")?;
                let up = resolve_via_upstream(py, &upstream, &req, raw)?;
                resp.set_rcode(up.rcode());
                resp.flags |= up.flags & FLAG_RA;
                resp.answers = up.answers;
                resp.authorities = up.authorities;
                resp.additionals = up.additionals;
            }

            if !decision.is_none() && d_action.as_deref() != Some("block") {
                let timed = decision.getattr("timed")?.is_truthy()?;
                let cat: String = decision.getattr("category")?.extract()?;
                if timed || cat == "entertainment" || cat == "games" {
                    resp.clamp_ttls(WIRE_TIMED_TTL);
                }
            }
            Ok(())
        })();

        if let Err(err) = run {
            let is_dns_err = cached_dns_exc(py)
                .map(|c| err.is_instance(py, &c))
                .unwrap_or(false);
            if err.is_instance_of::<PyOSError>(py)
                || err.is_instance_of::<pyo3::exceptions::PyEOFError>(py)
                || err.is_instance_of::<PyValueError>(py)
                || is_dns_err
            {
                resp = make_response_base(&req, RCODE_SERVFAIL);
            } else {
                return Err(err);
            }
        }
    }

    let limit = if tcp {
        65535usize
    } else {
        (req.edns_payload as usize).clamp(512, 1232)
    };
    Ok(serialize_packet(&resp, limit))
}

#[pyfunction]
#[pyo3(signature = (slf, wire, *, tcp=false))]
pub fn dns_proxy_answer<'py>(
    py: Python<'py>,
    slf: &Bound<'py, PyAny>,
    wire: &Bound<'py, PyAny>,
    tcp: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let raw = extract_bytes_like(wire)?;
    let out = dns_proxy_answer_bytes(py, slf, &raw, tcp)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
pub fn dns_bounded_server_activate(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    slf.setattr("slots", py.import("threading")?.getattr("BoundedSemaphore")?.call1((32i64,))?)?;
    let bounded_cls = py.import("agent.dns_proxy")?.getattr("BoundedServer")?;
    py.import("builtins")?
        .getattr("super")?
        .call1((bounded_cls, slf))?
        .call_method0("server_activate")?;
    Ok(())
}

#[pyfunction]
pub fn dns_bounded_process_request(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    address: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let kw = PyDict::new(py);
    kw.set_item("blocking", false)?;
    let slots = slf.getattr("slots")?;
    if !slots.call_method("acquire", (), Some(&kw))?.is_truthy()? {
        slf.call_method1("shutdown_request", (request,))?;
        return Ok(());
    }
    let bounded_cls = py.import("agent.dns_proxy")?.getattr("BoundedServer")?;
    let sup = py.import("builtins")?.getattr("super")?.call1((bounded_cls, slf))?;
    match sup.call_method1("process_request", (request, address)) {
        Ok(_) => Ok(()),
        Err(err) => {
            let _ = slots.call_method0("release");
            Err(err)
        }
    }
}

#[pyfunction]
pub fn dns_bounded_process_request_thread(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
    address: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let bounded_cls = py.import("agent.dns_proxy")?.getattr("BoundedServer")?;
    let sup = py.import("builtins")?.getattr("super")?.call1((bounded_cls, slf))?;
    let res = sup.call_method1("process_request_thread", (request, address));
    let _ = slf.getattr("slots")?.call_method0("release");
    res?;
    Ok(())
}

#[pyfunction]
pub fn dns_udp_handler_handle(slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let req = slf.getattr("request")?;
    let wire = req.get_item(0)?;
    let sock = req.get_item(1)?;
    let resp = slf.getattr("server")?.getattr("proxy")?.call_method1("answer", (wire,))?;
    if resp.is_truthy()? {
        sock.call_method1("sendto", (resp, slf.getattr("client_address")?))?;
    }
    Ok(())
}

#[pyfunction]
pub fn dns_tcp_handler_handle(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let rfile = slf.getattr("rfile")?;
    let wfile = slf.getattr("wfile")?;
    let proxy = slf.getattr("server")?.getattr("proxy")?;
    let kw = PyDict::new(py);
    kw.set_item("tcp", true)?;

    for _ in 0..32 {
        let size_obj = rfile.call_method1("read", (2i64,))?;
        let size_b = extract_bytes_like(&size_obj)?;
        if size_b.len() != 2 {
            return Ok(());
        }
        let len = u16::from_be_bytes([size_b[0], size_b[1]]) as i64;
        let wire_obj = rfile.call_method1("read", (len,))?;
        let wire_b = extract_bytes_like(&wire_obj)?;
        if wire_b.len() != len as usize {
            return Ok(());
        }
        let resp = proxy.call_method("answer", (PyBytes::new(py, &wire_b),), Some(&kw))?;
        let resp_b = extract_bytes_like(&resp)?;
        if resp_b.is_empty() {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(2 + resp_b.len());
        frame.extend_from_slice(&(resp_b.len() as u16).to_be_bytes());
        frame.extend_from_slice(&resp_b);
        wfile.call_method1("write", (PyBytes::new(py, &frame),))?;
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, proxy, port=53))]
pub fn dns_listeners_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    proxy: &Bound<'_, PyAny>,
    port: u16,
) -> PyResult<()> {
    let dns_mod = py.import("agent.dns_proxy")?;
    let udp_srv_cls = dns_mod.getattr("UDPServer")?;
    let tcp_srv_cls = dns_mod.getattr("TCPServer")?;
    let sample_fn = dns_mod.getattr("sample")?;

    // Pure-Rust UDP/TCP listener fast path whenever UDPServer/TCPServer/sample are not monkeypatched
    let use_native = dns_mod
        .getattr("_ORIG_UDP_SERVER")
        .ok()
        .is_some_and(|o| udp_srv_cls.is(&o))
        && dns_mod
            .getattr("_ORIG_TCP_SERVER")
            .ok()
            .is_some_and(|o| tcp_srv_cls.is(&o))
        && dns_mod
            .getattr("_ORIG_SAMPLE")
            .ok()
            .is_some_and(|o| sample_fn.is(&o));

    if use_native {
        let proxy_owned = proxy.clone().unbind();
        let native = py
            .detach(move || NativeDnsListeners::bind_and_start(port, proxy_owned))
            .map_err(|(code, msg)| {
                if matches!(code, Some(10013 | 13)) {
                    PyPermissionError::new_err(msg)
                } else {
                    PyOSError::new_err(msg)
                }
            })?;
        let selected_port = native.port;
        slf.setattr("port", selected_port)?;
        slf.setattr("servers", PyList::empty(py))?;
        slf.setattr("threads", PyList::empty(py))?;
        slf.setattr("_native_listeners", Py::new(py, native)?)?;
        return Ok(());
    }

    let udp_h_cls = dns_mod.getattr("UDPHandler")?;
    let tcp_h_cls = dns_mod.getattr("TCPHandler")?;
    let errno_mod = py.import("errno")?;
    let eacces: i32 = errno_mod.getattr("EACCES")?.extract()?;
    let eaddrinuse: i32 = errno_mod.getattr("EADDRINUSE")?.extract()?;

    let servers = PyList::empty(py);
    let threads = PyList::empty(py);
    slf.setattr("servers", &servers)?;
    slf.setattr("threads", &threads)?;
    slf.setattr("_native_listeners", py.None())?;

    let candidates: Vec<u16> = if port != 0 {
        vec![port]
    } else {
        let range_obj = py.import("builtins")?.getattr("range")?.call1((49152i64, 65536i64))?;
        let sampled: Vec<u16> = sample_fn.call1((range_obj, 15i64))?.extract()?;
        let mut v = Vec::with_capacity(1 + sampled.len());
        v.push(0);
        v.extend(sampled);
        v
    };

    for (attempt, &candidate) in candidates.iter().enumerate() {
        let bind_attempt = (|| -> PyResult<()> {
            let udp = udp_srv_cls.call1((("127.0.0.1", candidate), &udp_h_cls))?;
            servers.append(&udp)?;
            let selected: u16 = udp.getattr("server_address")?.get_item(1)?.extract()?;
            let tcp = tcp_srv_cls.call1((("127.0.0.1", selected), &tcp_h_cls))?;
            servers.append(&tcp)?;
            slf.setattr("port", selected)?;
            Ok(())
        })();
        match bind_attempt {
            Ok(()) => break,
            Err(err) => {
                if !err.is_instance_of::<PyOSError>(py) {
                    return Err(err);
                }
                for srv in servers.iter() {
                    let _ = srv.call_method0("server_close");
                }
                servers.call_method0("clear")?;
                let val = err.value(py);
                let err_no: Option<i32> = val.getattr("errno").and_then(|v| v.extract()).unwrap_or(None);
                let win_err: Option<i32> = val.getattr("winerror").and_then(|v| v.extract()).unwrap_or(None);
                let conflict = matches!(err_no, Some(e) if e == eacces || e == eaddrinuse)
                    || matches!(win_err, Some(10013 | 10048));
                if !conflict || attempt + 1 == candidates.len() {
                    return Err(err);
                }
            }
        }
    }

    let thread_cls = py.import("threading")?.getattr("Thread")?;
    for srv in servers.iter() {
        srv.setattr("proxy", proxy)?;
        let kw = PyDict::new(py);
        kw.set_item("target", srv.getattr("serve_forever")?)?;
        let poll_kw = PyDict::new(py);
        poll_kw.set_item("poll_interval", 0.1f64)?;
        kw.set_item("kwargs", poll_kw)?;
        kw.set_item("daemon", true)?;
        kw.set_item("name", "ogk-dns")?;
        let t = thread_cls.call((), Some(&kw))?;
        t.call_method0("start")?;
        threads.append(t)?;
    }
    Ok(())
}

#[pyfunction]
pub fn dns_listeners_close(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    if let Ok(nat_any) = slf.getattr("_native_listeners") {
        if let Ok(nat) = nat_any.cast::<NativeDnsListeners>() {
            let nat_py = nat.clone().unbind();
            py.detach(|| {
                let nat_ref = nat_py.get();
                nat_ref.shutdown_sync();
            });
            return Ok(());
        }
    }
    let servers: Vec<Bound<'_, PyAny>> = slf.getattr("servers")?.try_iter()?.collect::<PyResult<_>>()?;
    let threads: Vec<Bound<'_, PyAny>> = slf.getattr("threads")?.try_iter()?.collect::<PyResult<_>>()?;
    for (srv, thr) in servers.iter().zip(threads.iter()) {
        srv.call_method0("shutdown")?;
        thr.call_method0("join")?;
    }
    for srv in servers {
        srv.call_method0("server_close")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// lab_https.py
// ---------------------------------------------------------------------------

#[pyfunction]
pub fn lab_origin_connect(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let create_conn = py.import("socket")?.getattr("create_connection")?;
    let addr = (slf.getattr("address")?, slf.getattr("origin_port")?);
    let ctx_raw = create_conn.call1((addr, slf.getattr("timeout")?))?;
    let raw = ctx_raw.call_method0("__enter__")?;
    let kw = PyDict::new(py);
    kw.set_item("server_hostname", slf.getattr("host")?)?;
    let wrap_res = slf.getattr("context")?.call_method("wrap_socket", (&raw,), Some(&kw));
    let none = py.None().into_bound(py);
    match wrap_res {
        Ok(wrapped) => {
            slf.setattr("sock", wrapped)?;
            ctx_raw.call_method1("__exit__", (&none, &none, &none))?;
            Ok(())
        }
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            let _ = ctx_raw.call_method1("__exit__", (&ty, &val, &none));
            Err(err)
        }
    }
}

#[pyfunction]
pub fn lab_request_serve_path(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let proxy = slf.getattr("server")?.getattr("proxy")?;
    let domain: String = proxy.getattr("domain")?.extract()?;
    let hosts: Vec<String> = slf.getattr("headers")?.call_method1("get_all", ("Host",))?.extract()?;
    if hosts != [domain.clone()] && hosts != [format!("{domain}:443")] {
        slf.call_method1("send_error", (421i64,))?;
        return Ok(());
    }
    let path: String = slf.getattr("path")?.extract()?;
    let urlsplit = py.import("urllib.parse")?.getattr("urlsplit")?;
    let parsed = match urlsplit.call1((&path,)) {
        Ok(p) => p,
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            slf.call_method1("send_error", (400i64,))?;
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let p_scheme: String = parsed.getattr("scheme")?.extract()?;
    let p_netloc: String = parsed.getattr("netloc")?.extract()?;
    let p_path: String = parsed.getattr("path")?.extract()?;
    if !p_scheme.is_empty() || !p_netloc.is_empty() || (p_path != "/allowed" && p_path != "/blocked") {
        slf.call_method1("send_error", (404i64,))?;
        return Ok(());
    }

    let command: String = slf.getattr("command")?.extract()?;
    if p_path == "/blocked" && proxy.getattr("active")?.call0()?.is_truthy()? {
        let dec_cls = py.import("agent.filter_policy")?.getattr("Decision")?;
        let decision = dec_cls.call1((
            "block",
            "Đường dẫn này bị chặn trong lab.",
            "Quy tắc HTTPS lab",
        ))?;
        proxy.getattr("blocked")?.call1((&domain, &decision))?;
        let escape_fn = py.import("html")?.getattr("escape")?;
        let esc_dom: String = escape_fn.call1((&domain,))?.extract()?;
        let reason: String = decision.getattr("reason")?.extract()?;
        let rule: String = decision.getattr("rule")?.extract()?;
        let actor: String = decision.getattr("actor")?.extract()?;
        let html = format!(
            "<!doctype html><html lang=vi><meta charset=utf-8><title>OpenGuard Kids</title><h1>{esc_dom} đã bị chặn</h1><p>{reason}</p><p>{rule} · {actor}</p><p>Trong khay OpenGuard Kids, chọn “Em nghĩ trang này bị chặn nhầm”.</p>"
        );
        let content = html.into_bytes();
        slf.call_method1("send_response", (403i64,))?;
        slf.call_method1("send_header", ("Content-Type", "text/html; charset=utf-8"))?;
        slf.call_method1("send_header", ("Cache-Control", "no-store"))?;
        slf.call_method1("send_header", ("Content-Length", content.len().to_string()))?;
        slf.call_method0("end_headers")?;
        if command != "HEAD" {
            slf.getattr("wfile")?
                .call_method1("write", (PyBytes::new(py, &content),))?;
        }
        return Ok(());
    }

    let lab_mod = py.import("agent.lab_https")?;
    let origin = lab_mod.getattr("LabOrigin")?.call1((
        &domain,
        proxy.getattr("address")?,
        proxy.getattr("origin_port")?,
        proxy.getattr("upstream_tls")?,
    ))?;
    let http_exc = py.import("http.client")?.getattr("HTTPException")?;
    let response = match origin
        .call_method1("request", (&command, &p_path))
        .and_then(|_| origin.call_method0("getresponse"))
    {
        Ok(r) => r,
        Err(err) => {
            let _ = origin.call_method0("close");
            if err.is_instance_of::<PyOSError>(py)
                || err.is_instance(py, &http_exc)
                || err.is_instance_of::<PyValueError>(py)
            {
                slf.call_method1("send_error", (502i64,))?;
                return Ok(());
            }
            return Err(err);
        }
    };

    let send_res = (|| -> PyResult<()> {
        slf.call_method1("send_response", (response.getattr("status")?,))?;
        for header in ["Content-Type", "Content-Length"] {
            let hv = response.call_method1("getheader", (header,))?;
            if !hv.is_none() && hv.is_truthy()? {
                slf.call_method1("send_header", (header, hv))?;
            }
        }
        slf.call_method1("send_header", ("Cache-Control", "no-store"))?;
        slf.call_method0("end_headers")?;
        if command != "HEAD" {
            let wfile = slf.getattr("wfile")?;
            loop {
                let chunk = response.call_method1("read", (65536i64,))?;
                if !chunk.is_truthy()? {
                    break;
                }
                wfile.call_method1("write", (chunk,))?;
            }
        }
        Ok(())
    })();
    let _ = origin.call_method0("close");
    send_res
}

#[pyfunction]
pub fn lab_tunnel_do_connect(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let proxy = slf.getattr("server")?.getattr("proxy")?;
    let domain: String = proxy.getattr("domain")?.extract()?;
    let path: String = slf.getattr("path")?.extract()?;
    if path.to_ascii_lowercase() != format!("{domain}:443") {
        slf.call_method1("send_error", (403i64,))?;
        return Ok(());
    }
    if !proxy.getattr("active")?.call0()?.is_truthy()? {
        slf.call_method1("send_error", (503i64,))?;
        return Ok(());
    }
    slf.call_method1("send_response", (200i64,))?;
    slf.call_method0("end_headers")?;

    let lab_req = py.import("agent.lab_https")?.getattr("LabRequest")?;
    let kw = PyDict::new(py);
    kw.set_item("server_side", true)?;
    let wrap_res = proxy
        .getattr("browser_tls")?
        .call_method("wrap_socket", (slf.getattr("connection")?,), Some(&kw));
    let ctx = match wrap_res {
        Ok(c) => c,
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance_of::<PyValueError>(py) => {
            return Ok(())
        }
        Err(err) => return Err(err),
    };
    let tunnel = ctx.call_method0("__enter__")?;
    let call_res = lab_req.call1((tunnel, slf.getattr("client_address")?, slf.getattr("server")?));
    let none = py.None().into_bound(py);
    let _ = ctx.call_method1("__exit__", (&none, &none, &none));
    match call_res {
        Ok(_) => Ok(()),
        Err(err) if err.is_instance_of::<PyOSError>(py) || err.is_instance_of::<PyValueError>(py) => {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[pyclass]
struct LabServerNameCheck(String);

#[pymethods]
impl LabServerNameCheck {
    fn __call__(&self, py: Python<'_>, _sock: &Bound<'_, PyAny>, name: Option<&str>, _ctx: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        if name == Some(self.0.as_str()) {
            Ok(py.None())
        } else {
            Ok(py
                .import("ssl")?
                .getattr("ALERT_DESCRIPTION_UNRECOGNIZED_NAME")?
                .unbind())
        }
    }
}

#[pyfunction]
#[pyo3(signature = (slf, domain, address, origin_port, cert, key, origin_ca, active, blocked, port=8443))]
pub fn lab_https_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    domain: &str,
    address: &str,
    origin_port: u16,
    cert: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    origin_ca: &Bound<'_, PyAny>,
    active: &Bound<'_, PyAny>,
    blocked: &Bound<'_, PyAny>,
    port: u16,
) -> PyResult<()> {
    let norm_dom = normalize_domain_uts46(py, domain)?;
    let parsed_ip: IpAddr = address
        .parse()
        .map_err(|_| PyValueError::new_err(format!("Invalid IP address: {address}")))?;
    slf.setattr("domain", &norm_dom)?;
    slf.setattr("address", parsed_ip.to_string())?;
    slf.setattr("origin_port", origin_port)?;
    slf.setattr("active", active)?;
    slf.setattr("blocked", blocked)?;

    let ssl_mod = py.import("ssl")?;
    let tls_v12 = ssl_mod.getattr("TLSVersion")?.getattr("TLSv1_2")?;
    let b_tls = ssl_mod
        .getattr("SSLContext")?
        .call1((ssl_mod.getattr("PROTOCOL_TLS_SERVER")?,))?;
    b_tls.setattr("minimum_version", &tls_v12)?;
    b_tls.call_method1("load_cert_chain", (cert, key))?;
    let sni_cb = Py::new(py, LabServerNameCheck(norm_dom))?;
    b_tls.call_method1("set_servername_callback", (sni_cb,))?;
    slf.setattr("browser_tls", b_tls)?;

    let ckw = PyDict::new(py);
    ckw.set_item("cafile", origin_ca)?;
    let u_tls = ssl_mod.getattr("create_default_context")?.call((), Some(&ckw))?;
    u_tls.setattr("minimum_version", tls_v12)?;
    slf.setattr("upstream_tls", u_tls)?;

    let lab_mod = py.import("agent.lab_https")?;
    let tcp_srv = py
        .import("agent.dns_proxy")?
        .getattr("TCPServer")?
        .call1((("127.0.0.1", port), lab_mod.getattr("Tunnel")?))?;
    tcp_srv.setattr("proxy", slf)?;
    slf.setattr("port", tcp_srv.getattr("server_address")?.get_item(1)?)?;
    slf.setattr("server", &tcp_srv)?;

    let tk_kw = PyDict::new(py);
    tk_kw.set_item("target", tcp_srv.getattr("serve_forever")?)?;
    let p_kw = PyDict::new(py);
    p_kw.set_item("poll_interval", 0.1f64)?;
    tk_kw.set_item("kwargs", p_kw)?;
    tk_kw.set_item("daemon", true)?;
    tk_kw.set_item("name", "ogk-https-lab")?;
    let thr = py.import("threading")?.getattr("Thread")?.call((), Some(&tk_kw))?;
    thr.call_method0("start")?;
    slf.setattr("thread", thr)?;
    Ok(())
}

#[pyfunction]
pub fn lab_https_close(slf: &Bound<'_, PyAny>) -> PyResult<()> {
    let srv = slf.getattr("server")?;
    srv.call_method0("shutdown")?;
    srv.call_method0("server_close")?;
    slf.getattr("thread")?.call_method0("join")?;
    Ok(())
}

#[pyfunction]
pub fn lab_origin_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    domain: &Bound<'_, PyAny>,
    address: &Bound<'_, PyAny>,
    port: &Bound<'_, PyAny>,
    context: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let http_conn = py.import("http.client")?.getattr("HTTPConnection")?;
    let kw = PyDict::new(py);
    kw.set_item("timeout", 3i64)?;
    http_conn.getattr("__init__")?.call((slf, domain, 443i64), Some(&kw))?;
    slf.setattr("address", address)?;
    slf.setattr("origin_port", port)?;
    slf.setattr("context", context)?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (slf, status, detail=None))]
pub fn trans_http_error_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    status: i64,
    detail: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    slf.setattr("status", status)?;
    let det = match detail {
        Some(d) if !d.is_none() && d.is_truthy()? => d.clone(),
        _ => PyDict::new(py).into_any(),
    };
    slf.setattr("detail", det)?;
    py.import("builtins")?
        .getattr("OSError")?
        .getattr("__init__")?
        .call1((slf, format!("HTTP {status}")))?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (cls, _pins=None, _ca_file=None))]
pub fn trans_pinned_tls_new(
    py: Python<'_>,
    cls: &Bound<'_, PyAny>,
    _pins: Option<&Bound<'_, PyAny>>,
    _ca_file: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let ssl_mod = py.import("ssl")?;
    let proto = ssl_mod.getattr("PROTOCOL_TLS_CLIENT")?;
    Ok(ssl_mod
        .getattr("SSLContext")?
        .call_method1("__new__", (cls, proto))?
        .unbind())
}

#[pyfunction]
#[pyo3(signature = (slf, args, kwargs=None))]
pub fn trans_pinned_conn_init(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    args: &Bound<'_, PyTuple>,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<()> {
    let https_conn = py.import("http.client")?.getattr("HTTPSConnection")?;
    let mut full_args = vec![slf.clone()];
    full_args.extend(args.iter());
    https_conn.getattr("__init__")?.call(PyTuple::new(py, full_args)?, kwargs)?;
    let fast_conn = py.import("agent.transport")?.getattr("_fast_create_connection")?;
    slf.setattr("_create_connection", fast_conn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_pin_b64_format() {
        assert!(is_valid_spki_pin_b64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!(!is_valid_spki_pin_b64("short="));
        assert!(!is_valid_spki_pin_b64("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    }
}
