use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyAny;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static DT_DATE_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static DT_DATETIME_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static DT_TIMEDELTA_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static DT_UTC_OBJ: OnceLock<Py<PyAny>> = OnceLock::new();
static ZONEINFO_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static ZONEINFO_CACHE: OnceLock<Mutex<HashMap<String, Py<PyAny>>>> = OnceLock::new();

fn cached_date_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = DT_DATE_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let cls = py.import("datetime")?.getattr("date")?;
    let _ = DT_DATE_CLS.set(cls.clone().unbind());
    Ok(cls)
}

fn cached_datetime_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = DT_DATETIME_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let cls = py.import("datetime")?.getattr("datetime")?;
    let _ = DT_DATETIME_CLS.set(cls.clone().unbind());
    Ok(cls)
}

fn cached_timedelta_cls<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = DT_TIMEDELTA_CLS.get() {
        return Ok(c.bind(py).clone());
    }
    let cls = py.import("datetime")?.getattr("timedelta")?;
    let _ = DT_TIMEDELTA_CLS.set(cls.clone().unbind());
    Ok(cls)
}

fn cached_utc_obj<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if let Some(c) = DT_UTC_OBJ.get() {
        return Ok(c.bind(py).clone());
    }
    let obj = py.import("datetime")?.getattr("timezone")?.getattr("utc")?;
    let _ = DT_UTC_OBJ.set(obj.clone().unbind());
    Ok(obj)
}

/// Pure-Rust GIL-free local time breakdown for fixed-offset timezones (`Asia/Ho_Chi_Minh`, `UTC`, ...).
#[inline]
pub fn local_parts_fixed(ts: i64, tz_name: &str) -> Option<(i64, u32, u32, u32, u32, u32, u32)> {
    let off = fixed_tz_offset_secs(tz_name)?;
    let local_ts = ts + off;
    let days = local_ts.div_euclid(86400);
    let weekday = weekday_from_days(days);
    let (y, m, d, hh, mm, ss) = utc_parts_from_unix_secs(local_ts);
    Some((y, m, d, hh, mm, ss, weekday))
}

/// Pure-Rust GIL-free day bounds for fixed-offset timezones.
#[inline]
pub fn day_bounds_fixed(y: i64, m: u32, d: u32, tz_name: &str) -> Option<(i64, i64)> {
    let off = fixed_tz_offset_secs(tz_name)?;
    let start = unix_secs_from_utc_parts(y, m, d, 0, 0, 0) - off;
    Some((start, start + 86400))
}

pub fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days since 1970-01-01 UTC (Howard Hinnant's civil-from-days / days-from-civil algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_i = m as i64;
    let d_i = d as i64;
    let doy = (153 * (m_i + if m_i > 2 { -3 } else { 9 }) + 2) / 5 + d_i - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Convert days since 1970-01-01 to `(year, month 1..=12, day 1..=31)`.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Python `date.weekday()`: Monday = 0 .. Sunday = 6 (1970-01-01 was Thursday = 3).
pub fn weekday_from_days(days_since_epoch: i64) -> u32 {
    (days_since_epoch + 3).rem_euclid(7) as u32
}

pub fn unix_secs_from_utc_parts(y: i64, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> i64 {
    let days = days_from_civil(y, m, d);
    days * 86400 + (hh as i64) * 3600 + (mm as i64) * 60 + (ss as i64)
}

pub fn utc_parts_from_unix_secs(ts: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = ts.div_euclid(86400);
    let rem = ts.rem_euclid(86400) as u32;
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    (y, m, d, hh, mm, ss)
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn fixed_tz_offset_secs(tz_name: &str) -> Option<i64> {
    match tz_name {
        "UTC" | "Etc/UTC" | "GMT" => Some(0),
        "Asia/Ho_Chi_Minh" | "Asia/Saigon" | "Asia/Bangkok" => Some(7 * 3600),
        _ => None,
    }
}

pub fn format_ymd(y: i64, m: u32, d: u32) -> String {
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn parse_ymd(text: &str) -> Result<(i64, u32, u32), String> {
    let s = text.trim();
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(format!("Invalid YYYY-MM-DD date: {text}"));
    }
    let y: i64 = s[0..4].parse().map_err(|_| format!("Invalid year in date: {text}"))?;
    let m: u32 = s[5..7].parse().map_err(|_| format!("Invalid month in date: {text}"))?;
    let d: u32 = s[8..10].parse().map_err(|_| format!("Invalid day in date: {text}"))?;
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return Err(format!("Calendar date out of range: {text}"));
    }
    Ok((y, m, d))
}

fn zoneinfo_obj<'py>(py: Python<'py>, tz_name: &str) -> PyResult<Bound<'py, PyAny>> {
    let cleaned = tz_name.trim();
    if cleaned.is_empty() {
        return Err(PyValueError::new_err("Invalid timezone"));
    }
    let cache = ZONEINFO_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(cleaned) {
            return Ok(hit.bind(py).clone());
        }
    }
    let zi_cls = match ZONEINFO_CLS.get() {
        Some(c) => c.bind(py).clone(),
        None => {
            let cls = py.import("zoneinfo")?.getattr("ZoneInfo")?;
            let _ = ZONEINFO_CLS.set(cls.clone().unbind());
            cls
        }
    };
    match zi_cls.call1((cleaned,)) {
        Ok(obj) => {
            if let Ok(mut guard) = cache.lock() {
                guard.insert(cleaned.to_string(), obj.clone().unbind());
            }
            Ok(obj)
        }
        Err(err) => Err(PyValueError::new_err(format!("Invalid timezone '{cleaned}': {err}"))),
    }
}

pub fn utc_text_from_ts(ts: i64) -> String {
    let (y, m, d, hh, mm, ss) = utc_parts_from_unix_secs(ts);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

#[pyfunction]
pub fn valid_timezone(py: Python<'_>, value: &str) -> PyResult<String> {
    if value.is_empty() {
        return Err(PyValueError::new_err("Invalid IANA timezone"));
    }
    if fixed_tz_offset_secs(value).is_some() {
        return Ok(value.to_string());
    }
    let _ = zoneinfo_obj(py, value).map_err(|_| PyValueError::new_err("Invalid IANA timezone"))?;
    Ok(value.to_string())
}

#[pyfunction]
pub fn utc_text(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    if value.is_none() {
        return Ok(None);
    }
    if let Ok(ts) = value.extract::<i64>() {
        return Ok(Some(utc_text_from_ts(ts)));
    }
    if let Ok(tsf) = value.extract::<f64>() {
        return Ok(Some(utc_text_from_ts(tsf.floor() as i64)));
    }
    if let Ok(s) = value.extract::<String>() {
        return Ok(Some(s));
    }
    let dt_cls = cached_datetime_cls(py)?;
    if value.is_instance(&dt_cls)? {
        let tzinfo = value.getattr("tzinfo")?;
        let utc_attr = cached_utc_obj(py)?;
        let utc_dt = if tzinfo.is_none() {
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("tzinfo", utc_attr)?;
            value.call_method("replace", (), Some(&kwargs))?
        } else {
            value.call_method1("astimezone", (utc_attr,))?
        };
        let y: i64 = utc_dt.getattr("year")?.extract()?;
        let m: u32 = utc_dt.getattr("month")?.extract()?;
        let d: u32 = utc_dt.getattr("day")?.extract()?;
        let hh: u32 = utc_dt.getattr("hour")?.extract()?;
        let mm: u32 = utc_dt.getattr("minute")?.extract()?;
        let ss: u32 = utc_dt.getattr("second")?.extract()?;
        return Ok(Some(format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")));
    }
    Ok(Some(value.str()?.extract::<String>()?))
}

fn extract_tz_name(policy_or_tz: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(s) = policy_or_tz.extract::<String>() {
        return Ok(s);
    }
    if let Ok(item) = policy_or_tz.get_item("timezone") {
        if let Ok(s) = item.extract::<String>() {
            return Ok(s);
        }
    }
    if let Ok(attr) = policy_or_tz.getattr("timezone") {
        if let Ok(s) = attr.extract::<String>() {
            return Ok(s);
        }
    }
    Ok("Asia/Ho_Chi_Minh".to_string())
}

pub fn extract_unix_secs(moment: &Bound<'_, PyAny>) -> PyResult<i64> {
    if let Ok(ts) = moment.extract::<i64>() {
        return Ok(ts);
    }
    if let Ok(tsf) = moment.extract::<f64>() {
        return Ok(tsf.floor() as i64);
    }
    if let Ok(ts_method) = moment.getattr("timestamp") {
        let tsf: f64 = ts_method.call0()?.extract()?;
        return Ok(tsf.floor() as i64);
    }
    Err(PyValueError::new_err("Expected unix timestamp or datetime"))
}

pub fn local_parts_for_ts(
    py: Python<'_>,
    ts: i64,
    tz_name: &str,
) -> PyResult<(i64, u32, u32, u32, u32, u32, u32)> {
    if let Some(parts) = local_parts_fixed(ts, tz_name) {
        return Ok(parts);
    }
    let dt_cls = cached_datetime_cls(py)?;
    let zi = zoneinfo_obj(py, tz_name)?;
    let local_dt = dt_cls.call_method1("fromtimestamp", (ts as f64, zi))?;
    let y: i64 = local_dt.getattr("year")?.extract()?;
    let m: u32 = local_dt.getattr("month")?.extract()?;
    let d: u32 = local_dt.getattr("day")?.extract()?;
    let hh: u32 = local_dt.getattr("hour")?.extract()?;
    let mm: u32 = local_dt.getattr("minute")?.extract()?;
    let ss: u32 = local_dt.getattr("second")?.extract()?;
    let weekday: u32 = local_dt.call_method0("weekday")?.extract()?;
    Ok((y, m, d, hh, mm, ss, weekday))
}

#[pyfunction]
pub fn local_day(
    py: Python<'_>,
    moment: &Bound<'_, PyAny>,
    policy_or_tz: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ts = extract_unix_secs(moment)?;
    let tz_name = extract_tz_name(policy_or_tz)?;
    let (y, m, d, _, _, _, _) = local_parts_for_ts(py, ts, &tz_name)?;
    let date_cls = cached_date_cls(py)?;
    Ok(date_cls.call1((y, m, d))?.unbind())
}

#[pyfunction]
pub fn day_bounds(
    py: Python<'_>,
    day_val: &Bound<'_, PyAny>,
    tz_name: &str,
) -> PyResult<(i64, i64)> {
    let (y, m, d) = if let Ok(s) = day_val.extract::<String>() {
        parse_ymd(&s).map_err(PyValueError::new_err)?
    } else {
        let y: i64 = day_val.getattr("year")?.extract()?;
        let m: u32 = day_val.getattr("month")?.extract()?;
        let d: u32 = day_val.getattr("day")?.extract()?;
        (y, m, d)
    };
    if let Some(bounds) = day_bounds_fixed(y, m, d, tz_name) {
        return Ok(bounds);
    }
    let dt_cls = cached_datetime_cls(py)?;
    let td_cls = cached_timedelta_cls(py)?;
    let date_cls = cached_date_cls(py)?;
    let zi = zoneinfo_obj(py, tz_name)?;
    let kwargs = pyo3::types::PyDict::new(py);
    kwargs.set_item("tzinfo", zi)?;
    let start_dt = dt_cls.call((y, m, d, 0, 0, 0), Some(&kwargs))?;
    let next_date = date_cls.call1((y, m, d))?.call_method1("__add__", (td_cls.call1((1,))?,))?;
    let ny: i64 = next_date.getattr("year")?.extract()?;
    let nm: u32 = next_date.getattr("month")?.extract()?;
    let nd: u32 = next_date.getattr("day")?.extract()?;
    let end_dt = dt_cls.call((ny, nm, nd, 0, 0, 0), Some(&kwargs))?;
    let start_ts: f64 = start_dt.call_method0("timestamp")?.extract()?;
    let end_ts: f64 = end_dt.call_method0("timestamp")?.extract()?;
    Ok((start_ts.floor() as i64, end_ts.floor() as i64))
}

#[pyfunction]
pub fn local_weekday_slot_day(
    py: Python<'_>,
    moment: &Bound<'_, PyAny>,
    tz_name: &str,
) -> PyResult<(u32, usize, String)> {
    let ts = extract_unix_secs(moment)?;
    let (y, m, d, hh, mm, _, weekday) = local_parts_for_ts(py, ts, tz_name)?;
    let slot = ((hh * 60 + mm) / 30) as usize;
    Ok((weekday, slot, format_ymd(y, m, d)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_and_weekday_accuracy() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(weekday_from_days(0), 3); // Thursday

        // 2026-11-13 23:59:58 in Asia/Ho_Chi_Minh (+07:00) == 2026-11-13 16:59:58 UTC
        let off = fixed_tz_offset_secs("Asia/Ho_Chi_Minh").unwrap();
        let utc_ts = unix_secs_from_utc_parts(2026, 11, 13, 16, 59, 58);
        let (y, m, d, hh, mm, ss) = utc_parts_from_unix_secs(utc_ts + off);
        assert_eq!((y, m, d, hh, mm, ss), (2026, 11, 13, 23, 59, 58));

        // 2 seconds later -> 2026-11-14 00:00:00 local (Saturday = 5)
        let (y2, m2, d2, hh2, mm2, ss2) = utc_parts_from_unix_secs(utc_ts + 2 + off);
        assert_eq!((y2, m2, d2, hh2, mm2, ss2), (2026, 11, 14, 0, 0, 0));
        let days = days_from_civil(y2, m2, d2);
        assert_eq!(weekday_from_days(days), 5);
    }
}
