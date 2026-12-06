use pyo3::prelude::*;
use pyo3::types::PyAny;

#[inline]
pub fn eq<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__eq__", (rhs,))
}

#[inline]
pub fn ne<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__ne__", (rhs,))
}

#[inline]
pub fn lt<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__lt__", (rhs,))
}

#[inline]
pub fn le<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__le__", (rhs,))
}

#[inline]
pub fn gt<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__gt__", (rhs,))
}

#[inline]
pub fn ge<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__ge__", (rhs,))
}

#[inline]
pub fn and_<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__and__", (rhs,))
}

#[inline]
pub fn or_<'py, R: IntoPyObject<'py>>(lhs: &Bound<'py, PyAny>, rhs: R) -> PyResult<Bound<'py, PyAny>> {
    lhs.call_method1("__or__", (rhs,))
}
