use pyo3::exceptions::{PyStopAsyncIteration, PyStopIteration};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyType};
use std::sync::OnceLock;

use crate::security::new_uuid_v4;
use crate::server_db::{cached_api_error_cls, native_rep_live_snapshot_val};
use crate::server_http_auth::{
    api_mw_check_request, api_mw_is_api_http, api_mw_prepare_headers, api_mw_too_large_error,
    api_mw_validate_body, http_error_response, http_peer, http_rate,
};
use crate::server_routes::ac_hint;

static AC_BASE_EXC: OnceLock<Py<PyAny>> = OnceLock::new();
static AC_REQ_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static AC_MAX_JSON_BYTES: OnceLock<usize> = OnceLock::new();
static AC_RUN_TP: OnceLock<Py<PyAny>> = OnceLock::new();
static AC_ASYNCIO: OnceLock<Py<PyAny>> = OnceLock::new();
static AC_WS_DISC: OnceLock<Py<PyAny>> = OnceLock::new();
static AC_TIMEOUT_ERR: OnceLock<Py<PyAny>> = OnceLock::new();
static AC_CANCELLED_ERR: OnceLock<Py<PyAny>> = OnceLock::new();
static AC_STREAMING_RESP: OnceLock<Py<PyAny>> = OnceLock::new();

fn ac_base_exc<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_BASE_EXC.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("builtins")?.getattr("BaseException")?;
    let _ = AC_BASE_EXC.set(c.clone().unbind());
    Ok(c)
}

fn ac_req_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_REQ_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("server.app.http")?.getattr("Request")?;
    let _ = AC_REQ_CLS.set(c.clone().unbind());
    Ok(c)
}

fn ac_max_json_bytes(py: Python<'_>) -> PyResult<usize> {
    if let Some(&v) = AC_MAX_JSON_BYTES.get() {
        return Ok(v);
    }
    let v: usize = py.import("server.app.http")?.getattr("MAX_JSON_BYTES")?.extract()?;
    let _ = AC_MAX_JSON_BYTES.set(v);
    Ok(v)
}

fn ac_run_tp<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_RUN_TP.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("starlette.concurrency")?.getattr("run_in_threadpool")?;
    let _ = AC_RUN_TP.set(c.clone().unbind());
    Ok(c)
}

fn ac_asyncio<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_ASYNCIO.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("asyncio")?.into_any();
    let _ = AC_ASYNCIO.set(c.clone().unbind());
    Ok(c)
}

fn ac_ws_disc<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_WS_DISC.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("fastapi")?.getattr("WebSocketDisconnect")?;
    let _ = AC_WS_DISC.set(c.clone().unbind());
    Ok(c)
}

fn ac_timeout_err<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_TIMEOUT_ERR.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("builtins")?.getattr("TimeoutError")?;
    let _ = AC_TIMEOUT_ERR.set(c.clone().unbind());
    Ok(c)
}

fn ac_cancelled_err<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_CANCELLED_ERR.get() {
        return Ok(c.bind(py).clone());
    }
    let c = ac_asyncio(py)?.getattr("CancelledError")?;
    let _ = AC_CANCELLED_ERR.set(c.clone().unbind());
    Ok(c)
}

fn ac_streaming_resp<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = AC_STREAMING_RESP.get() {
        return Ok(c.bind(py).clone());
    }
    let c = py.import("fastapi.responses")?.getattr("StreamingResponse")?;
    let _ = AC_STREAMING_RESP.set(c.clone().unbind());
    Ok(c)
}

enum StepResult {
    Await(Py<PyAny>),
    Return(Py<PyAny>),
}

fn await_iter(awaitable: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    Ok(awaitable.call_method0("__await__")?.unbind())
}

fn start_or_resume_iter(iter_obj: &Bound<'_, PyAny>, val: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    if let Ok(send_fn) = iter_obj.getattr("send") {
        if send_fn.is_callable() {
            return Ok(send_fn.call1((val,))?.unbind());
        }
    }
    if val.is_none() {
        Ok(iter_obj.call_method0("__next__")?.unbind())
    } else {
        Ok(iter_obj.call_method1("send", (val,))?.unbind())
    }
}

fn extract_stop_value(py: Python<'_>, err: &PyErr) -> Py<PyAny> {
    err.value(py)
        .getattr("value")
        .map(|v| v.unbind())
        .unwrap_or_else(|_| py.None())
}

trait CoroStateMachine {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult>;
    fn is_done(&self) -> bool;
    fn mark_done(&mut self);
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>>;
    fn on_close(&mut self, _py: Python<'_>) {}
}

fn drive_send<M: CoroStateMachine>(
    m: &mut M,
    py: Python<'_>,
    arg: Py<PyAny>,
) -> PyResult<Py<PyAny>> {
    if m.is_done() {
        return Err(PyStopIteration::new_err((py.None(),)));
    }
    let mut next_input: PyResult<Py<PyAny>> = Ok(arg);
    loop {
        if let Some(inner) = m.inner_mut().take() {
            let bound = inner.bind(py);
            let res = match next_input {
                Ok(v) => start_or_resume_iter(bound, v.bind(py)),
                Err(e) => {
                    m.inner_mut().replace(inner);
                    // Wait: error should not normally be in next_input when resuming inner via send
                    return Err(e);
                }
            };
            match res {
                Ok(yielded) => {
                    *m.inner_mut() = Some(inner);
                    return Ok(yielded);
                }
                Err(err) if err.is_instance_of::<PyStopIteration>(py) => {
                    next_input = Ok(extract_stop_value(py, &err));
                }
                Err(err) => {
                    next_input = Err(err);
                }
            }
        }

        match m.step(py, next_input) {
            Ok(StepResult::Await(awaitable)) => {
                let iter_py = match await_iter(awaitable.bind(py)) {
                    Ok(it) => it,
                    Err(err) => {
                        next_input = Err(err);
                        continue;
                    }
                };
                *m.inner_mut() = Some(iter_py);
                next_input = Ok(py.None());
            }
            Ok(StepResult::Return(val)) => {
                m.mark_done();
                return Err(PyStopIteration::new_err((val,)));
            }
            Err(err) => {
                m.mark_done();
                return Err(err);
            }
        }
    }
}

fn build_throw_err<'py>(
    py: Python<'py>,
    typ: &Bound<'py, PyAny>,
    val: Option<&Bound<'py, PyAny>>,
) -> PyErr {
    match val {
        None => {
            if let Ok(base_exc) = ac_base_exc(py) {
                if typ.is_instance(&base_exc).unwrap_or(false) {
                    return PyErr::from_value(typ.clone());
                }
            }
            if let Ok(tp) = typ.cast::<PyType>() {
                return PyErr::from_type(tp.clone(), py.None());
            }
            PyErr::from_value(typ.clone())
        }
        Some(v) if v.is_none() => {
            if let Ok(base_exc) = ac_base_exc(py) {
                if typ.is_instance(&base_exc).unwrap_or(false) {
                    return PyErr::from_value(typ.clone());
                }
            }
            if let Ok(tp) = typ.cast::<PyType>() {
                return PyErr::from_type(tp.clone(), py.None());
            }
            PyErr::from_value(typ.clone())
        }
        Some(v) => {
            if let Ok(base_exc) = ac_base_exc(py) {
                if v.is_instance(&base_exc).unwrap_or(false) {
                    return PyErr::from_value(v.clone());
                }
            }
            if let Ok(tp) = typ.cast::<PyType>() {
                return PyErr::from_type(tp.clone(), v.clone().unbind());
            }
            PyErr::from_value(v.clone())
        }
    }
}

fn drive_throw<M: CoroStateMachine>(
    m: &mut M,
    py: Python<'_>,
    typ: &Bound<'_, PyAny>,
    val: Option<&Bound<'_, PyAny>>,
    tb: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    if m.is_done() {
        return Err(build_throw_err(py, typ, val));
    }
    let mut next_input: PyResult<Py<PyAny>> = if let Some(inner) = m.inner_mut().take() {
        let bound = inner.bind(py);
        let res = if let Some(t) = tb.filter(|x| !x.is_none()) {
            bound.call_method1("throw", (typ, val.unwrap_or(&py.None().into_bound(py)), t))
        } else if let Some(v) = val.filter(|x| !x.is_none()) {
            bound.call_method1("throw", (typ, v))
        } else {
            bound.call_method1("throw", (typ,))
        };
        match res {
            Ok(yielded) => {
                *m.inner_mut() = Some(inner);
                return Ok(yielded.unbind());
            }
            Err(err) if err.is_instance_of::<PyStopIteration>(py) => Ok(extract_stop_value(py, &err)),
            Err(err) => Err(err),
        }
    } else {
        Err(build_throw_err(py, typ, val))
    };

    loop {
        if let Some(inner) = m.inner_mut().take() {
            let bound = inner.bind(py);
            let res = match next_input {
                Ok(v) => start_or_resume_iter(bound, v.bind(py)),
                Err(e) => return Err(e),
            };
            match res {
                Ok(yielded) => {
                    *m.inner_mut() = Some(inner);
                    return Ok(yielded);
                }
                Err(err) if err.is_instance_of::<PyStopIteration>(py) => {
                    next_input = Ok(extract_stop_value(py, &err));
                }
                Err(err) => {
                    next_input = Err(err);
                }
            }
        }
        match m.step(py, next_input) {
            Ok(StepResult::Await(awaitable)) => {
                let iter_py = match await_iter(awaitable.bind(py)) {
                    Ok(it) => it,
                    Err(err) => {
                        next_input = Err(err);
                        continue;
                    }
                };
                *m.inner_mut() = Some(iter_py);
                next_input = Ok(py.None());
            }
            Ok(StepResult::Return(ret)) => {
                m.mark_done();
                return Err(PyStopIteration::new_err((ret,)));
            }
            Err(err) => {
                m.mark_done();
                return Err(err);
            }
        }
    }
}

fn drive_close<M: CoroStateMachine>(m: &mut M, py: Python<'_>) {
    if let Some(inner) = m.inner_mut().take() {
        let _ = inner.bind(py).call_method0("close");
    }
    if !m.is_done() {
        m.mark_done();
        m.on_close(py);
    }
}

#[pyclass]
pub struct ImmediateCoro {
    val: Option<Py<PyAny>>,
}

#[pymethods]
impl ImmediateCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let v = self.val.take().unwrap_or_else(|| py.None());
        Err(PyStopIteration::new_err((v,)))
    }
    #[pyo3(signature = (_val=None))]
    fn send(&mut self, py: Python<'_>, _val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        self.__next__(py)
    }
    #[pyo3(signature = (typ, val=None, _tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        _tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        self.val = None;
        Err(build_throw_err(py, typ, val))
    }
    fn close(&mut self) {
        self.val = None;
    }
}

#[pyfunction]
pub fn async_noop_coro(py: Python<'_>) -> PyResult<Py<ImmediateCoro>> {
    Py::new(py, ImmediateCoro { val: Some(py.None()) })
}

// ============================================================================
// 1. ApiMiddleware (__call__, with_headers, replay)
// ============================================================================

#[pyclass]
pub struct ApiMwHeadersCb {
    request_id: String,
    send: Py<PyAny>,
}

#[pymethods]
impl ApiMwHeadersCb {
    fn __call__(&self, py: Python<'_>, message: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        api_mw_prepare_headers(py, message, &self.request_id)?;
        Ok(self.send.bind(py).call1((message,))?.unbind())
    }
}

#[pyclass]
pub struct ApiMwReplayCb {
    chunks: Py<PyAny>,
    receive: Py<PyAny>,
    delivered: bool,
}

#[pymethods]
impl ApiMwReplayCb {
    fn __call__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        if self.delivered {
            return Ok(self.receive.bind(py).call0()?.unbind());
        }
        self.delivered = true;
        let d = PyDict::new(py);
        d.set_item("type", "http.request")?;
        d.set_item("body", PyBytes::new(py, self.chunks.bind(py).cast::<PyByteArray>()?.to_vec().as_slice()))?;
        d.set_item("more_body", false)?;
        let c = Py::new(py, ImmediateCoro { val: Some(d.into_any().unbind()) })?;
        Ok(c.into_any())
    }
}

#[derive(Clone, Copy)]
enum ApiMwState {
    Start,
    ReadChunk,
    AwaitDone,
}

#[pyclass]
pub struct ApiMwCallCoro {
    app: Py<PyAny>,
    scope: Py<PyAny>,
    receive: Py<PyAny>,
    send: Py<PyAny>,
    request: Option<Py<PyAny>>,
    with_headers: Option<Py<PyAny>>,
    chunks: Option<Py<PyAny>>,
    state: ApiMwState,
    inner: Option<Py<PyAny>>,
    done: bool,
}

impl CoroStateMachine for ApiMwCallCoro {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult> {
        let api_err_cls = cached_api_error_cls(py)?;
        let req_cls = ac_req_cls(py)?;
        let max_bytes = ac_max_json_bytes(py)?;

        match self.state {
            ApiMwState::Start => {
                input?;
                let scope_b = self.scope.bind(py);
                if !api_mw_is_api_http(scope_b)? {
                    self.state = ApiMwState::AwaitDone;
                    let aw = self.app.bind(py).call1((scope_b, self.receive.bind(py), self.send.bind(py)))?;
                    return Ok(StepResult::Await(aw.unbind()));
                }
                let request = req_cls.call1((scope_b,))?;
                let req_id = new_uuid_v4()?;
                request.getattr("state")?.setattr("request_id", &req_id)?;
                let wh = Py::new(py, ApiMwHeadersCb {
                    request_id: req_id,
                    send: self.send.clone_ref(py),
                })?.into_any();
                self.request = Some(request.clone().unbind());
                self.with_headers = Some(wh.clone_ref(py));

                let has_body = match api_mw_check_request(py, scope_b, &request) {
                    Ok((_, hb)) => hb,
                    Err(err) if err.is_instance(py, &api_err_cls) => {
                        let resp_app = http_error_response(py, &request, err.value(py), None)?;
                        self.state = ApiMwState::AwaitDone;
                        let aw = resp_app.bind(py).call1((scope_b, self.receive.bind(py), wh.bind(py)))?;
                        return Ok(StepResult::Await(aw.unbind()));
                    }
                    Err(err) => return Err(err),
                };

                if !has_body {
                    self.state = ApiMwState::AwaitDone;
                    let aw = self.app.bind(py).call1((scope_b, self.receive.bind(py), wh.bind(py)))?;
                    return Ok(StepResult::Await(aw.unbind()));
                }
                let ba = PyByteArray::new(py, b"");
                self.chunks = Some(ba.into_any().unbind());
                self.state = ApiMwState::ReadChunk;
                let aw = self.receive.bind(py).call0()?;
                Ok(StepResult::Await(aw.unbind()))
            }
            ApiMwState::ReadChunk => {
                let msg_obj = input?;
                let msg = msg_obj.bind(py);
                if msg.get_item("type")?.extract::<String>()? == "http.disconnect" {
                    return Ok(StepResult::Return(py.None()));
                }
                let chunks_py = self.chunks.as_ref().unwrap().bind(py);
                let body_part = msg.call_method1("get", ("body", PyBytes::new(py, b"")))?;
                chunks_py.call_method1("extend", (body_part,))?;
                let cur_len = chunks_py.len()?;
                let req_b = self.request.as_ref().unwrap().bind(py);
                let wh_b = self.with_headers.as_ref().unwrap().bind(py);
                let scope_b = self.scope.bind(py);

                if cur_len > max_bytes {
                    let err = api_mw_too_large_error(py);
                    let resp_app = http_error_response(py, req_b, err.value(py), None)?;
                    self.state = ApiMwState::AwaitDone;
                    let aw = resp_app.bind(py).call1((scope_b, self.receive.bind(py), wh_b))?;
                    return Ok(StepResult::Await(aw.unbind()));
                }
                if msg.call_method1("get", ("more_body",))?.is_truthy()? {
                    self.state = ApiMwState::ReadChunk;
                    let aw = self.receive.bind(py).call0()?;
                    return Ok(StepResult::Await(aw.unbind()));
                }
                match api_mw_validate_body(py, req_b, chunks_py) {
                    Ok(()) => {}
                    Err(err) if err.is_instance(py, &api_err_cls) => {
                        let resp_app = http_error_response(py, req_b, err.value(py), None)?;
                        self.state = ApiMwState::AwaitDone;
                        let aw = resp_app.bind(py).call1((scope_b, self.receive.bind(py), wh_b))?;
                        return Ok(StepResult::Await(aw.unbind()));
                    }
                    Err(err) => return Err(err),
                }
                let replay = Py::new(py, ApiMwReplayCb {
                    chunks: self.chunks.as_ref().unwrap().clone_ref(py),
                    receive: self.receive.clone_ref(py),
                    delivered: false,
                })?;
                self.state = ApiMwState::AwaitDone;
                let aw = self.app.bind(py).call1((scope_b, replay, wh_b))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            ApiMwState::AwaitDone => {
                input?;
                Ok(StepResult::Return(py.None()))
            }
        }
    }

    fn is_done(&self) -> bool { self.done }
    fn mark_done(&mut self) { self.done = true; }
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>> { &mut self.inner }
}

#[pymethods]
impl ApiMwCallCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, py.None())
    }
    #[pyo3(signature = (val=None))]
    fn send(&mut self, py: Python<'_>, val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, val.map(|v| v.clone().unbind()).unwrap_or_else(|| py.None()))
    }
    #[pyo3(signature = (typ, val=None, tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        drive_throw(self, py, typ, val, tb)
    }
    fn close(&mut self, py: Python<'_>) {
        drive_close(self, py);
    }
}

#[pyfunction]
pub fn api_mw_call(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    scope: &Bound<'_, PyAny>,
    receive: &Bound<'_, PyAny>,
    send: &Bound<'_, PyAny>,
) -> PyResult<Py<ApiMwCallCoro>> {
    Py::new(
        py,
        ApiMwCallCoro {
            app: slf.getattr("app")?.unbind(),
            scope: scope.clone().unbind(),
            receive: receive.clone().unbind(),
            send: send.clone().unbind(),
            request: None,
            with_headers: None,
            chunks: None,
            state: ApiMwState::Start,
            inner: None,
            done: false,
        },
    )
}

// ============================================================================
// 2. agent_control.device_socket
// ============================================================================

#[derive(Clone, Copy)]
enum WsState {
    Init,
    AfterRate,
    AfterHint1,
    AfterAccept,
    LoopStart,
    AfterReceive,
    AfterHintLoop,
    Closing1008,
}

#[pyclass]
pub struct AcDeviceSocketCoro {
    websocket: Py<PyAny>,
    device_id: Py<PyAny>,
    current: Option<Py<PyAny>>,
    idle: i64,
    state: WsState,
    inner: Option<Py<PyAny>>,
    done: bool,
}

impl AcDeviceSocketCoro {
    fn handle_ws_err(&mut self, py: Python<'_>, err: PyErr) -> PyResult<Option<StepResult>> {
        let api_err_cls = cached_api_error_cls(py)?;
        let ws_disc_cls = ac_ws_disc(py)?;
        if err.is_instance(py, &api_err_cls) {
            self.state = WsState::Closing1008;
            let kw = PyDict::new(py);
            kw.set_item("code", 1008i64)?;
            let aw = self.websocket.bind(py).getattr("close")?.call((), Some(&kw))?;
            Ok(Some(StepResult::Await(aw.unbind())))
        } else if err.is_instance(py, &ws_disc_cls) {
            Ok(Some(StepResult::Return(py.None())))
        } else {
            Err(err)
        }
    }
}

#[pyclass]
struct WsThreadCb {
    kind: u8, // 0 = rate, 1 = hint
    websocket: Py<PyAny>,
    device_id: Option<Py<PyAny>>,
    peer_ip: Option<String>,
}

#[pymethods]
impl WsThreadCb {
    fn __call__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let ws = self.websocket.bind(py);
        if self.kind == 0 {
            let p = self.peer_ip.as_deref().unwrap_or("");
            http_rate(py, ws, "agent-ws-ip", p, 60, 60)?;
            Ok(py.None())
        } else {
            let did = self.device_id.as_ref().unwrap().bind(py);
            let tup = ac_hint(py, ws, did)?;
            Ok(tup.into_pyobject(py)?.into_any().unbind())
        }
    }
}

impl CoroStateMachine for AcDeviceSocketCoro {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult> {
        let ws = self.websocket.bind(py);
        let run_tp = ac_run_tp(py)?;
        match self.state {
            WsState::Init => {
                input?;
                let scope = ws.getattr("scope")?;
                let scheme: Option<String> = scope.call_method1("get", ("scheme",))?.extract()?;
                let headers = ws.getattr("headers")?;
                if scheme.as_deref() != Some("wss") || headers.contains("origin")? {
                    self.state = WsState::Closing1008;
                    let kw = PyDict::new(py);
                    kw.set_item("code", 1008i64)?;
                    let aw = ws.getattr("close")?.call((), Some(&kw))?;
                    return Ok(StepResult::Await(aw.unbind()));
                }
                let p = http_peer(ws)?;
                let cb = Py::new(py, WsThreadCb {
                    kind: 0,
                    websocket: self.websocket.clone_ref(py),
                    device_id: None,
                    peer_ip: Some(p),
                })?;
                self.state = WsState::AfterRate;
                let aw = run_tp.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            WsState::AfterRate => {
                if let Err(err) = input {
                    return match self.handle_ws_err(py, err)? {
                        Some(step) => Ok(step),
                        None => unreachable!(),
                    };
                }
                let cb = Py::new(py, WsThreadCb {
                    kind: 1,
                    websocket: self.websocket.clone_ref(py),
                    device_id: Some(self.device_id.clone_ref(py)),
                    peer_ip: None,
                })?;
                self.state = WsState::AfterHint1;
                let aw = run_tp.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            WsState::AfterHint1 => {
                let res = match input {
                    Ok(v) => v,
                    Err(err) => return Ok(self.handle_ws_err(py, err)?.unwrap()),
                };
                self.current = Some(res);
                self.state = WsState::AfterAccept;
                let aw = ws.call_method0("accept")?;
                Ok(StepResult::Await(aw.unbind()))
            }
            WsState::AfterAccept => {
                if let Err(err) = input {
                    return Ok(self.handle_ws_err(py, err)?.unwrap());
                }
                self.idle = 0;
                self.state = WsState::LoopStart;
                let msg = PyDict::new(py);
                msg.set_item("type", "control_changed")?;
                let aw = ws.call_method1("send_json", (msg,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            WsState::LoopStart => {
                if let Err(err) = input {
                    return Ok(self.handle_ws_err(py, err)?.unwrap());
                }
                self.state = WsState::AfterReceive;
                let recv = ws.call_method0("receive")?;
                let kw = PyDict::new(py);
                kw.set_item("timeout", 0.5f64)?;
                let aw = ac_asyncio(py)?.getattr("wait_for")?.call((recv,), Some(&kw))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            WsState::AfterReceive => {
                let timeout_cls = ac_timeout_err(py)?;
                let message: Option<Py<PyAny>> = match input {
                    Ok(v) => Some(v),
                    Err(err) if err.is_instance(py, &timeout_cls) => None,
                    Err(err) => return Ok(self.handle_ws_err(py, err)?.unwrap()),
                };
                if let Some(m_obj) = message {
                    let m = m_obj.bind(py);
                    if !m.is_none() {
                        if m.get_item("type")?.extract::<String>()? != "websocket.disconnect" {
                            self.state = WsState::Closing1008;
                            let kw = PyDict::new(py);
                            kw.set_item("code", 1008i64)?;
                            let aw = ws.getattr("close")?.call((), Some(&kw))?;
                            return Ok(StepResult::Await(aw.unbind()));
                        }
                        return Ok(StepResult::Return(py.None()));
                    }
                }
                let cb = Py::new(py, WsThreadCb {
                    kind: 1,
                    websocket: self.websocket.clone_ref(py),
                    device_id: Some(self.device_id.clone_ref(py)),
                    peer_ip: None,
                })?;
                self.state = WsState::AfterHintLoop;
                let aw = run_tp.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            WsState::AfterHintLoop => {
                let latest = match input {
                    Ok(v) => v,
                    Err(err) => return Ok(self.handle_ws_err(py, err)?.unwrap()),
                };
                self.idle += 1;
                let cur_b = self.current.as_ref().unwrap().bind(py);
                let changed = !latest.bind(py).eq(cur_b)?;
                if changed || self.idle >= 40 {
                    self.current = Some(latest);
                    self.idle = 0;
                    self.state = WsState::LoopStart;
                    let msg = PyDict::new(py);
                    msg.set_item("type", "control_changed")?;
                    let aw = ws.call_method1("send_json", (msg,))?;
                    return Ok(StepResult::Await(aw.unbind()));
                }
                self.state = WsState::AfterReceive;
                let recv = ws.call_method0("receive")?;
                let kw = PyDict::new(py);
                kw.set_item("timeout", 0.5f64)?;
                let aw = ac_asyncio(py)?.getattr("wait_for")?.call((recv,), Some(&kw))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            WsState::Closing1008 => {
                match input {
                    Ok(_) => Ok(StepResult::Return(py.None())),
                    Err(err) => {
                        let ws_disc_cls = ac_ws_disc(py)?;
                        if err.is_instance(py, &ws_disc_cls) {
                            Ok(StepResult::Return(py.None()))
                        } else {
                            Err(err)
                        }
                    }
                }
            }
        }
    }

    fn is_done(&self) -> bool { self.done }
    fn mark_done(&mut self) { self.done = true; }
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>> { &mut self.inner }
}

#[pymethods]
impl AcDeviceSocketCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, py.None())
    }
    #[pyo3(signature = (val=None))]
    fn send(&mut self, py: Python<'_>, val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, val.map(|v| v.clone().unbind()).unwrap_or_else(|| py.None()))
    }
    #[pyo3(signature = (typ, val=None, tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        drive_throw(self, py, typ, val, tb)
    }
    fn close(&mut self, py: Python<'_>) {
        drive_close(self, py);
    }
}

#[pyfunction]
pub fn ac_device_socket(
    py: Python<'_>,
    websocket: &Bound<'_, PyAny>,
    device_id: &Bound<'_, PyAny>,
) -> PyResult<Py<AcDeviceSocketCoro>> {
    Py::new(
        py,
        AcDeviceSocketCoro {
            websocket: websocket.clone().unbind(),
            device_id: device_id.clone().unbind(),
            current: None,
            idle: 0,
            state: WsState::Init,
            inner: None,
            done: false,
        },
    )
}

// ============================================================================
// 3. reports.stream_report & event_stream
// ============================================================================

#[pyclass]
struct SnapshotThreadCb {
    request: Py<PyAny>,
    child_id: Py<PyAny>,
}

#[pymethods]
impl SnapshotThreadCb {
    fn __call__(&self, py: Python<'_>) -> PyResult<String> {
        let cid = self.child_id.bind(py).str()?.extract::<String>()?;
        let val = native_rep_live_snapshot_val(py, self.request.bind(py), &cid)?;
        Ok(py.detach(|| val.to_json_string()))
    }
}

#[pyclass]
pub struct ReportEventStream {
    request: Py<PyAny>,
    child_id: Py<PyAny>,
    target_id: String,
    hub: Py<PyAny>,
    shutdown: Py<PyAny>,
    ver_before: i64,
    initial: Py<PyAny>,
    subscribed: bool,
    loop_obj: Option<Py<PyAny>>,
    wakeup: Option<Py<PyAny>>,
    last_sent: String,
    idle_ticks: i64,
    sent_initial: bool,
    finished: bool,
}

impl ReportEventStream {
    fn ensure_init(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.wakeup.is_some() {
            return Ok(());
        }
        let asyncio = ac_asyncio(py)?;
        let loop_obj = asyncio.call_method0("get_running_loop")?;
        let wakeup = asyncio.call_method0("Event")?;
        let hub_b = self.hub.bind(py);
        let subscribed = if !hub_b.is_none() {
            let sub = hub_b
                .call_method1("subscribe", (&self.target_id, &loop_obj, &wakeup))?
                .is_truthy()?;
            if sub {
                let ver_now: i64 = hub_b.call_method1("version", (&self.target_id,))?.extract()?;
                if ver_now != self.ver_before {
                    wakeup.call_method0("set")?;
                }
            }
            sub
        } else {
            false
        };
        self.subscribed = subscribed;
        self.loop_obj = Some(loop_obj.unbind());
        self.wakeup = Some(wakeup.unbind());
        Ok(())
    }

    fn unsubscribe(&mut self, py: Python<'_>) {
        if self.subscribed {
            self.subscribed = false;
            let hub_b = self.hub.bind(py);
            if !hub_b.is_none() {
                if let (Some(lp), Some(wk)) = (&self.loop_obj, &self.wakeup) {
                    let _ = hub_b.call_method1("unsubscribe", (&self.target_id, lp.bind(py), wk.bind(py)));
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RepNextState {
    Start,
    AfterDisc1,
    AfterWait,
    AfterDisc2,
    AfterSnapshot,
}

#[pyclass]
pub struct ReportNextCoro {
    stream: Py<ReportEventStream>,
    state: RepNextState,
    inner: Option<Py<PyAny>>,
    done: bool,
}

impl CoroStateMachine for ReportNextCoro {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult> {
        let mut s = self.stream.bind(py).borrow_mut();
        s.ensure_init(py)?;
        let asyncio = ac_asyncio(py)?;
        let cancelled_cls = ac_cancelled_err(py)?;
        let timeout_cls = ac_timeout_err(py)?;
        let api_err_cls = cached_api_error_cls(py)?;
        let run_tp = ac_run_tp(py)?;

        let encode_snap = |val: &Bound<'_, PyAny>| -> PyResult<String> {
            val.extract::<String>()
        };

        let begin_loop = |s: &mut PyRefMut<'_, ReportEventStream>, st: &mut RepNextState| -> PyResult<StepResult> {
            let sd = s.shutdown.bind(py);
            if !sd.is_none() && sd.is_truthy()? && sd.call_method0("is_set")?.is_truthy()? {
                s.finished = true;
                s.unsubscribe(py);
                return Err(PyStopAsyncIteration::new_err(()));
            }
            *st = RepNextState::AfterDisc1;
            let aw = s.request.bind(py).call_method0("is_disconnected")?;
            Ok(StepResult::Await(aw.unbind()))
        };

        match self.state {
            RepNextState::Start => {
                input?;
                if s.finished {
                    s.unsubscribe(py);
                    return Err(PyStopAsyncIteration::new_err(()));
                }
                if !s.sent_initial {
                    let encoded = encode_snap(s.initial.bind(py))?;
                    s.last_sent = encoded.clone();
                    s.sent_initial = true;
                    let chunk = format!("event: snapshot\ndata: {encoded}\n\n");
                    return Ok(StepResult::Return(chunk.into_pyobject(py)?.into_any().unbind()));
                }
                begin_loop(&mut s, &mut self.state)
            }
            RepNextState::AfterDisc1 => {
                let disc = match input {
                    Ok(v) => v.bind(py).is_truthy()?,
                    Err(e) if e.is_instance(py, &cancelled_cls) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(PyStopAsyncIteration::new_err(()));
                    }
                    Err(e) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(e);
                    }
                };
                if disc {
                    s.finished = true;
                    s.unsubscribe(py);
                    return Err(PyStopAsyncIteration::new_err(()));
                }
                let wk = s.wakeup.as_ref().unwrap().bind(py);
                if !wk.call_method0("is_set")?.is_truthy()? {
                    self.state = RepNextState::AfterWait;
                    let kw = PyDict::new(py);
                    kw.set_item("timeout", 1.0f64)?;
                    let aw = asyncio.getattr("wait_for")?.call((wk.call_method0("wait")?,), Some(&kw))?;
                    return Ok(StepResult::Await(aw.unbind()));
                }
                let sd = s.shutdown.bind(py);
                if !sd.is_none() && sd.is_truthy()? && sd.call_method0("is_set")?.is_truthy()? {
                    s.finished = true;
                    s.unsubscribe(py);
                    return Err(PyStopAsyncIteration::new_err(()));
                }
                wk.call_method0("clear")?;
                let cb = Py::new(py, SnapshotThreadCb {
                    request: s.request.clone_ref(py),
                    child_id: s.child_id.clone_ref(py),
                })?;
                self.state = RepNextState::AfterSnapshot;
                let aw = run_tp.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            RepNextState::AfterWait => {
                match input {
                    Ok(_) => {}
                    Err(e) if e.is_instance(py, &timeout_cls) => {}
                    Err(e) if e.is_instance(py, &cancelled_cls) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(PyStopAsyncIteration::new_err(()));
                    }
                    Err(e) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(e);
                    }
                }
                let sd = s.shutdown.bind(py);
                if !sd.is_none() && sd.is_truthy()? && sd.call_method0("is_set")?.is_truthy()? {
                    s.finished = true;
                    s.unsubscribe(py);
                    return Err(PyStopAsyncIteration::new_err(()));
                }
                self.state = RepNextState::AfterDisc2;
                let aw = s.request.bind(py).call_method0("is_disconnected")?;
                Ok(StepResult::Await(aw.unbind()))
            }
            RepNextState::AfterDisc2 => {
                let disc = match input {
                    Ok(v) => v.bind(py).is_truthy()?,
                    Err(e) if e.is_instance(py, &cancelled_cls) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(PyStopAsyncIteration::new_err(()));
                    }
                    Err(e) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(e);
                    }
                };
                if disc {
                    s.finished = true;
                    s.unsubscribe(py);
                    return Err(PyStopAsyncIteration::new_err(()));
                }
                s.wakeup.as_ref().unwrap().bind(py).call_method0("clear")?;
                let cb = Py::new(py, SnapshotThreadCb {
                    request: s.request.clone_ref(py),
                    child_id: s.child_id.clone_ref(py),
                })?;
                self.state = RepNextState::AfterSnapshot;
                let aw = run_tp.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            RepNextState::AfterSnapshot => {
                let snap_obj = match input {
                    Ok(v) => v,
                    Err(e) if e.is_instance(py, &api_err_cls) => {
                        let status: i64 = e.value(py).getattr("status")?.extract()?;
                        let ev = if status == 401 || status == 403 { "unauthorized" } else { "close" };
                        s.finished = true;
                        s.unsubscribe(py);
                        let chunk = format!("event: {ev}\ndata: {{}}\n\n");
                        return Ok(StepResult::Return(chunk.into_pyobject(py)?.into_any().unbind()));
                    }
                    Err(e) if e.is_instance(py, &cancelled_cls) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(PyStopAsyncIteration::new_err(()));
                    }
                    Err(e) => {
                        s.finished = true;
                        s.unsubscribe(py);
                        return Err(e);
                    }
                };
                let encoded = encode_snap(snap_obj.bind(py))?;
                if encoded != s.last_sent {
                    s.last_sent = encoded.clone();
                    s.idle_ticks = 0;
                    let chunk = format!("event: snapshot\ndata: {encoded}\n\n");
                    return Ok(StepResult::Return(chunk.into_pyobject(py)?.into_any().unbind()));
                }
                s.idle_ticks += 1;
                if s.idle_ticks >= 15 {
                    s.idle_ticks = 0;
                    return Ok(StepResult::Return(": keepalive\n\n".into_pyobject(py)?.into_any().unbind()));
                }
                begin_loop(&mut s, &mut self.state)
            }
        }
    }

    fn is_done(&self) -> bool { self.done }
    fn mark_done(&mut self) { self.done = true; }
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>> { &mut self.inner }
    fn on_close(&mut self, py: Python<'_>) {
        if let Ok(mut s) = self.stream.bind(py).try_borrow_mut() {
            s.finished = true;
            s.unsubscribe(py);
        }
    }
}

#[pymethods]
impl ReportNextCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, py.None())
    }
    #[pyo3(signature = (val=None))]
    fn send(&mut self, py: Python<'_>, val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, val.map(|v| v.clone().unbind()).unwrap_or_else(|| py.None()))
    }
    #[pyo3(signature = (typ, val=None, tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        drive_throw(self, py, typ, val, tb)
    }
    fn close(&mut self, py: Python<'_>) {
        drive_close(self, py);
    }
}

#[pymethods]
impl ReportEventStream {
    fn __aiter__(slf: Py<Self>, py: Python<'_>) -> PyResult<Py<Self>> {
        slf.bind(py).borrow_mut().ensure_init(py)?;
        Ok(slf)
    }

    fn __anext__(slf: Py<Self>, py: Python<'_>) -> PyResult<Py<ReportNextCoro>> {
        Py::new(
            py,
            ReportNextCoro {
                stream: slf,
                state: RepNextState::Start,
                inner: None,
                done: false,
            },
        )
    }

    fn aclose(slf: Py<Self>, py: Python<'_>) -> PyResult<Py<ImmediateCoro>> {
        {
            let mut s = slf.bind(py).borrow_mut();
            s.finished = true;
            s.unsubscribe(py);
        }
        Py::new(py, ImmediateCoro { val: Some(py.None()) })
    }
}

#[derive(Clone, Copy)]
enum RepStreamCoroState {
    FetchInitial,
    ReturnResp,
}

#[pyclass]
pub struct ReportStreamCoro {
    child_id: Py<PyAny>,
    request: Py<PyAny>,
    target_id: String,
    hub: Py<PyAny>,
    shutdown: Py<PyAny>,
    ver_before: i64,
    state: RepStreamCoroState,
    inner: Option<Py<PyAny>>,
    done: bool,
}

impl CoroStateMachine for ReportStreamCoro {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult> {
        match self.state {
            RepStreamCoroState::FetchInitial => {
                input?;
                let cb = Py::new(py, SnapshotThreadCb {
                    request: self.request.clone_ref(py),
                    child_id: self.child_id.clone_ref(py),
                })?;
                self.state = RepStreamCoroState::ReturnResp;
                let aw = ac_run_tp(py)?.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            RepStreamCoroState::ReturnResp => {
                let initial = input?;
                let stream = Py::new(
                    py,
                    ReportEventStream {
                        request: self.request.clone_ref(py),
                        child_id: self.child_id.clone_ref(py),
                        target_id: self.target_id.clone(),
                        hub: self.hub.clone_ref(py),
                        shutdown: self.shutdown.clone_ref(py),
                        ver_before: self.ver_before,
                        initial,
                        subscribed: false,
                        loop_obj: None,
                        wakeup: None,
                        last_sent: String::new(),
                        idle_ticks: 0,
                        sent_initial: false,
                        finished: false,
                    },
                )?;
                let sr = ac_streaming_resp(py)?;
                let hdrs = PyDict::new(py);
                hdrs.set_item("X-Accel-Buffering", "no")?;
                let kw = PyDict::new(py);
                kw.set_item("media_type", "text/event-stream")?;
                kw.set_item("headers", hdrs)?;
                let resp = sr.call((stream,), Some(&kw))?;
                Ok(StepResult::Return(resp.unbind()))
            }
        }
    }

    fn is_done(&self) -> bool { self.done }
    fn mark_done(&mut self) { self.done = true; }
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>> { &mut self.inner }
}

#[pymethods]
impl ReportStreamCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, py.None())
    }
    #[pyo3(signature = (val=None))]
    fn send(&mut self, py: Python<'_>, val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, val.map(|v| v.clone().unbind()).unwrap_or_else(|| py.None()))
    }
    #[pyo3(signature = (typ, val=None, tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        drive_throw(self, py, typ, val, tb)
    }
    fn close(&mut self, py: Python<'_>) {
        drive_close(self, py);
    }
}

#[pyfunction]
pub fn rep_stream_report(
    py: Python<'_>,
    child_id: &Bound<'_, PyAny>,
    request: &Bound<'_, PyAny>,
) -> PyResult<Py<ReportStreamCoro>> {
    let target_id: String = child_id.str()?.extract()?;
    let st = request.getattr("app")?.getattr("state")?;
    let hub = st
        .getattr("live")
        .unwrap_or_else(|_| py.None().into_bound(py));
    let shutdown = st
        .getattr("shutdown")
        .unwrap_or_else(|_| py.None().into_bound(py));
    let ver_before = if !hub.is_none() {
        hub.call_method1("version", (&target_id,))?.extract()?
    } else {
        0
    };
    Py::new(
        py,
        ReportStreamCoro {
            child_id: child_id.clone().unbind(),
            request: request.clone().unbind(),
            target_id,
            hub: hub.unbind(),
            shutdown: shutdown.unbind(),
            ver_before,
            state: RepStreamCoroState::FetchInitial,
            inner: None,
            done: false,
        },
    )
}

// ============================================================================
// 4. main.py (maintenance + lifespan)
// ============================================================================

#[pyclass]
struct PrivacyThreadCb {
    kind: u8, // 0 = reapply_deletions, 1 = clean_expired
    database: Py<PyAny>,
    journal_path: Py<PyAny>,
    app: Option<Py<PyAny>>,
}

#[pymethods]
impl PrivacyThreadCb {
    fn __call__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let privacy = py.import("server.app.privacy")?;
        if self.kind == 0 {
            privacy.call_method1("reapply_deletions", (self.database.bind(py), self.journal_path.bind(py)))?;
        } else {
            let stamp: i64 = self
                .app
                .as_ref()
                .unwrap()
                .bind(py)
                .getattr("state")?
                .getattr("clock")?
                .call0()?
                .extract::<f64>()? as i64;
            privacy.call_method1(
                "clean_expired",
                (self.database.bind(py), stamp, self.journal_path.bind(py)),
            )?;
        }
        Ok(py.None())
    }
}

#[derive(Clone, Copy)]
enum MaintState {
    CheckLoop,
    AfterClean,
    AfterWait,
}

#[pyclass]
pub struct MainMaintenanceCoro {
    stop: Py<PyAny>,
    app: Py<PyAny>,
    database: Py<PyAny>,
    journal_path: Py<PyAny>,
    state: MaintState,
    inner: Option<Py<PyAny>>,
    done: bool,
}

impl CoroStateMachine for MainMaintenanceCoro {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult> {
        let stop_b = self.stop.bind(py);
        let op_err_cls = py.import("sqlalchemy.exc")?.getattr("OperationalError")?;
        let timeout_cls = py.import("builtins")?.getattr("TimeoutError")?;
        let asyncio = py.import("asyncio")?;
        let run_tp = py.import("starlette.concurrency")?.getattr("run_in_threadpool")?;

        match self.state {
            MaintState::CheckLoop => {
                input?;
                if stop_b.call_method0("is_set")?.is_truthy()? {
                    return Ok(StepResult::Return(py.None()));
                }
                let cb = Py::new(py, PrivacyThreadCb {
                    kind: 1,
                    database: self.database.clone_ref(py),
                    journal_path: self.journal_path.clone_ref(py),
                    app: Some(self.app.clone_ref(py)),
                })?;
                self.state = MaintState::AfterClean;
                let aw = run_tp.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            MaintState::AfterClean => {
                match input {
                    Ok(_) => {}
                    Err(err) if err.is_instance(py, &op_err_cls) => {
                        let _ = py
                            .import("logging")?
                            .call_method1("getLogger", ("server.app.main",))?
                            .call_method1("exception", ("Privacy maintenance failed",));
                    }
                    Err(err) => return Err(err),
                }
                self.state = MaintState::AfterWait;
                let kw = PyDict::new(py);
                kw.set_item("timeout", 900i64)?;
                let aw = asyncio.getattr("wait_for")?.call((stop_b.call_method0("wait")?,), Some(&kw))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            MaintState::AfterWait => {
                match input {
                    Ok(_) => {}
                    Err(err) if err.is_instance(py, &timeout_cls) => {}
                    Err(err) => return Err(err),
                }
                if stop_b.call_method0("is_set")?.is_truthy()? {
                    return Ok(StepResult::Return(py.None()));
                }
                let cb = Py::new(py, PrivacyThreadCb {
                    kind: 1,
                    database: self.database.clone_ref(py),
                    journal_path: self.journal_path.clone_ref(py),
                    app: Some(self.app.clone_ref(py)),
                })?;
                self.state = MaintState::AfterClean;
                let aw = run_tp.call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
        }
    }

    fn is_done(&self) -> bool { self.done }
    fn mark_done(&mut self) { self.done = true; }
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>> { &mut self.inner }
}

#[pymethods]
impl MainMaintenanceCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, py.None())
    }
    #[pyo3(signature = (val=None))]
    fn send(&mut self, py: Python<'_>, val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, val.map(|v| v.clone().unbind()).unwrap_or_else(|| py.None()))
    }
    #[pyo3(signature = (typ, val=None, tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        drive_throw(self, py, typ, val, tb)
    }
    fn close(&mut self, py: Python<'_>) {
        drive_close(self, py);
    }
}

#[derive(Clone, Copy)]
enum EnterState {
    Start,
    AfterReapply,
}

#[pyclass]
pub struct MainLifespanEnterCoro {
    cm: Py<MainLifespanCm>,
    state: EnterState,
    inner: Option<Py<PyAny>>,
    done: bool,
}

impl CoroStateMachine for MainLifespanEnterCoro {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult> {
        let mut cm = self.cm.bind(py).borrow_mut();
        match self.state {
            EnterState::Start => {
                input?;
                let cb = Py::new(py, PrivacyThreadCb {
                    kind: 0,
                    database: cm.database.clone_ref(py),
                    journal_path: cm.journal_path.clone_ref(py),
                    app: None,
                })?;
                self.state = EnterState::AfterReapply;
                let aw = py
                    .import("starlette.concurrency")?
                    .getattr("run_in_threadpool")?
                    .call1((cb,))?;
                Ok(StepResult::Await(aw.unbind()))
            }
            EnterState::AfterReapply => {
                input?;
                let asyncio = py.import("asyncio")?;
                let stop = asyncio.call_method0("Event")?;
                cm.app.bind(py).getattr("state")?.setattr("shutdown", &stop)?;
                let maint = Py::new(py, MainMaintenanceCoro {
                    stop: stop.clone().unbind(),
                    app: cm.app.clone_ref(py),
                    database: cm.database.clone_ref(py),
                    journal_path: cm.journal_path.clone_ref(py),
                    state: MaintState::CheckLoop,
                    inner: None,
                    done: false,
                })?;
                let task = asyncio.call_method1("create_task", (maint,))?;
                cm.stop = Some(stop.unbind());
                cm.cleanup = Some(task.unbind());
                Ok(StepResult::Return(py.None()))
            }
        }
    }

    fn is_done(&self) -> bool { self.done }
    fn mark_done(&mut self) { self.done = true; }
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>> { &mut self.inner }
}

#[pymethods]
impl MainLifespanEnterCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, py.None())
    }
    #[pyo3(signature = (val=None))]
    fn send(&mut self, py: Python<'_>, val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, val.map(|v| v.clone().unbind()).unwrap_or_else(|| py.None()))
    }
    #[pyo3(signature = (typ, val=None, tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        drive_throw(self, py, typ, val, tb)
    }
    fn close(&mut self, py: Python<'_>) {
        drive_close(self, py);
    }
}

#[derive(Clone, Copy)]
enum ExitState {
    Start,
    AfterCleanup,
}

#[pyclass]
pub struct MainLifespanExitCoro {
    cm: Py<MainLifespanCm>,
    state: ExitState,
    inner: Option<Py<PyAny>>,
    done: bool,
}

impl CoroStateMachine for MainLifespanExitCoro {
    fn step(&mut self, py: Python<'_>, input: PyResult<Py<PyAny>>) -> PyResult<StepResult> {
        let mut cm = self.cm.bind(py).borrow_mut();
        match self.state {
            ExitState::Start => {
                input?;
                if let Some(stop) = cm.stop.take() {
                    let _ = stop.bind(py).call_method0("set");
                }
                let _ = cm.app.bind(py).getattr("state")?.getattr("live")?.call_method0("close");
                if let Some(task) = cm.cleanup.take() {
                    self.state = ExitState::AfterCleanup;
                    return Ok(StepResult::Await(task));
                }
                let _ = cm.database.bind(py).call_method0("dispose");
                if let Ok(ndb) = cm.app.bind(py).getattr("state").and_then(|s| s.getattr("native_db")) {
                    let _ = ndb.call_method0("close");
                }
                Ok(StepResult::Return(false.into_pyobject(py)?.to_owned().into_any().unbind()))
            }
            ExitState::AfterCleanup => {
                let _ = cm.database.bind(py).call_method0("dispose");
                if let Ok(ndb) = cm.app.bind(py).getattr("state").and_then(|s| s.getattr("native_db")) {
                    let _ = ndb.call_method0("close");
                }
                input?;
                Ok(StepResult::Return(false.into_pyobject(py)?.to_owned().into_any().unbind()))
            }
        }
    }

    fn is_done(&self) -> bool { self.done }
    fn mark_done(&mut self) { self.done = true; }
    fn inner_mut(&mut self) -> &mut Option<Py<PyAny>> { &mut self.inner }
}

#[pymethods]
impl MainLifespanExitCoro {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, py.None())
    }
    #[pyo3(signature = (val=None))]
    fn send(&mut self, py: Python<'_>, val: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        drive_send(self, py, val.map(|v| v.clone().unbind()).unwrap_or_else(|| py.None()))
    }
    #[pyo3(signature = (typ, val=None, tb=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        val: Option<&Bound<'_, PyAny>>,
        tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        drive_throw(self, py, typ, val, tb)
    }
    fn close(&mut self, py: Python<'_>) {
        drive_close(self, py);
    }
}

#[pyclass]
pub struct MainLifespanCm {
    app: Py<PyAny>,
    database: Py<PyAny>,
    journal_path: Py<PyAny>,
    stop: Option<Py<PyAny>>,
    cleanup: Option<Py<PyAny>>,
}

#[pymethods]
impl MainLifespanCm {
    fn __aenter__(slf: Py<Self>, py: Python<'_>) -> PyResult<Py<MainLifespanEnterCoro>> {
        Py::new(
            py,
            MainLifespanEnterCoro {
                cm: slf,
                state: EnterState::Start,
                inner: None,
                done: false,
            },
        )
    }

    #[pyo3(signature = (_typ=None, _val=None, _tb=None))]
    fn __aexit__(
        slf: Py<Self>,
        py: Python<'_>,
        _typ: Option<&Bound<'_, PyAny>>,
        _val: Option<&Bound<'_, PyAny>>,
        _tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<MainLifespanExitCoro>> {
        Py::new(
            py,
            MainLifespanExitCoro {
                cm: slf,
                state: ExitState::Start,
                inner: None,
                done: false,
            },
        )
    }
}

#[pyclass]
pub struct MainLifespanFactory {
    database: Py<PyAny>,
    journal_path: Py<PyAny>,
}

#[pymethods]
impl MainLifespanFactory {
    fn __call__(&self, py: Python<'_>, app: &Bound<'_, PyAny>) -> PyResult<Py<MainLifespanCm>> {
        Py::new(
            py,
            MainLifespanCm {
                app: app.clone().unbind(),
                database: self.database.clone_ref(py),
                journal_path: self.journal_path.clone_ref(py),
                stop: None,
                cleanup: None,
            },
        )
    }
}

#[pyfunction]
pub fn main_lifespan_factory(
    py: Python<'_>,
    database: &Bound<'_, PyAny>,
    journal_path: &Bound<'_, PyAny>,
) -> PyResult<Py<MainLifespanFactory>> {
    Py::new(
        py,
        MainLifespanFactory {
            database: database.clone().unbind(),
            journal_path: journal_path.clone().unbind(),
        },
    )
}
