use hmac_sha256::Hash;
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict, PyList, PyTuple};
use std::collections::HashSet;
use std::path::PathBuf;

use crate::domain::{normalize_domain, psl_privatesuffix};
use crate::json_jcs::{extract_bytes_like, parse_json_bytes};
use crate::security::{bytes_to_hex, new_uuid_v4};
use crate::server_core::{normalize_domain_uts46, study_setting};
use crate::time_tz::local_parts_for_ts;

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
    let cls = py.import("agent.filter_policy")?.getattr("Decision")?;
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
    let acc_opt = policy.call_method1("get", ("access",))?;
    if !acc_opt.is_none() && acc_opt.is_truthy()? {
        let enabled = acc_opt.call_method1("get", ("category_filter_enabled", true))?;
        if !enabled.is_truthy()? {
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
    if !acc_opt.is_none() && acc_opt.is_truthy()? {
        let cat_acts = acc_opt.call_method1("get", ("category_actions",))?;
        if !cat_acts.is_none() {
            if let Ok(Some(act)) = cat_acts.call_method1("get", (category,))?.extract::<Option<String>>() {
                return Ok(act);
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
    let acc_opt = policy.call_method1("get", ("access",))?;
    if !acc_opt.is_none() && acc_opt.is_truthy()? {
        let preset: Option<String> = acc_opt.call_method1("get", ("preset",))?.extract()?;
        if category == "games" && preset.as_deref() == Some("balanced") && weekday < 5 {
            return Ok(false);
        }
        let cws = acc_opt.call_method1("get", ("category_windows",))?;
        if !cws.is_none() {
            let win = cws.call_method1("get", (category,))?;
            if !win.is_none() {
                let s_slot: usize = win.get_item("start_slot")?.extract()?;
                let e_slot: usize = win.get_item("end_slot")?.extract()?;
                if !(slot >= s_slot && slot < e_slot) {
                    return Ok(false);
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
    let acc_opt = policy.call_method1("get", ("access",))?;
    if !acc_opt.is_none() && acc_opt.is_truthy()? {
        let enabled = acc_opt.call_method1("get", ("category_filter_enabled", true))?;
        if !enabled.is_truthy()? {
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
        if !acc_opt.is_none() && acc_opt.is_truthy()? {
            let preset: Option<String> = acc_opt.call_method1("get", ("preset",))?.extract()?;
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

#[pyfunction]
pub fn fp_domain_filter_decide(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    policy: &Bound<'_, PyAny>,
    domain: &str,
    stamp: i64,
    quota: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let parent_strs = fp_suffixes(domain);
    let parents_tuple = PyTuple::new(py, &parent_strs)?;
    let svc_dom: Option<String> = slf.getattr("service_domain")?.extract()?;
    if svc_dom.as_deref() == Some(domain)
        || fp_school_or_safety(policy, parents_tuple.as_any())?
    {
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

    let f2_any = policy.call_method1("get", ("f2",))?;
    let f2 = if f2_any.is_none() { None } else { Some(&f2_any) };
    let block_doh = match f2 {
        Some(f) => f.call_method1("get", ("block_doh", true))?.is_truthy()?,
        None => true,
    };
    if block_doh {
        let mut custom_doh = HashSet::new();
        if let Some(f) = f2 {
            let de = f.call_method1("get", ("doh_endpoints",))?;
            if !de.is_none() {
                for item in de.try_iter()? {
                    custom_doh.insert(item?.extract::<String>()?);
                }
            }
        }
        let is_doh = domain == "use-application-dns.net"
            || parent_strs
                .iter()
                .any(|c| is_doh_endpoint(c) || custom_doh.contains(c));
        if is_doh {
            let parent_custom = parent_strs.iter().any(|c| custom_doh.contains(c));
            let actor = if !custom_doh.is_empty() && parent_custom {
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

    let rules_dict = PyDict::new(py);
    for r in policy.get_item("domain_rules")?.try_iter()? {
        let rule = r?;
        rules_dict.set_item(rule.get_item("domain")?, &rule)?;
    }
    let catalog_any = slf.getattr("catalog")?;
    let catalog = catalog_any.cast::<PyDict>()?;
    let mut category = fp_catalog_category(catalog, parents_tuple.as_any())?;
    let mut explicit: Option<Py<PyAny>> = None;

    let rule_obj = fp_match_domain_rule(py, &rules_dict, parents_tuple.as_any())?;
    let rule = rule_obj.bind(py);
    if !rule.is_none() {
        let r_act: String = rule.get_item("action")?.extract()?;
        if r_act == "category" {
            category = rule.get_item("category")?.extract()?;
        } else {
            let r_dom: String = rule.get_item("domain")?.extract()?;
            let r_cat: String = rule.get_item("category")?.extract()?;
            let exp = fp_parent_rule(py, rule, &format!("Quy tắc tên miền {r_dom}"), &r_cat)?;
            if exp.bind(py).getattr("action")?.extract::<String>()? == "block" {
                return Ok(exp);
            }
            explicit = Some(exp);
        }
    }

    let acc_any = policy.call_method1("get", ("access",))?;
    let preset: Option<String> = if !acc_any.is_none() && acc_any.is_truthy()? {
        acc_any.call_method1("get", ("preset",))?.extract()?
    } else {
        None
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
        let res = win32_dpapi::protect(&raw, Some(&ent), 1).map_err(|code| {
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
        let res = win32_dpapi::unprotect(&raw, Some(&ent), 1).map_err(|code| {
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

fn with_store_db<F, R>(py: Python<'_>, slf: &Bound<'_, PyAny>, f: F) -> PyResult<R>
where
    F: FnOnce(&Bound<'_, PyAny>) -> PyResult<R>,
{
    let db = slf.call_method0("connection")?;
    let ctx = db.clone();
    let entered = ctx.call_method0("__enter__")?;
    let _ = entered;
    let res = f(&db);
    let none = py.None().into_bound(py);
    let exit_res = match &res {
        Ok(_) => ctx.call_method1("__exit__", (&none, &none, &none)),
        Err(err) => {
            let ty = err.get_type(py).into_any();
            let val = err.value(py).clone().into_any();
            ctx.call_method1("__exit__", (&ty, &val, &none))
        }
    };
    let _ = db.call_method0("close");
    let _ = exit_res;
    res
}

fn with_store_db_readonly<F, R>(_py: Python<'_>, slf: &Bound<'_, PyAny>, f: F) -> PyResult<R>
where
    F: FnOnce(&Bound<'_, PyAny>) -> PyResult<R>,
{
    let db = slf.call_method0("connection")?;
    let res = f(&db);
    let _ = db.call_method0("close");
    res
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
    slf.setattr("path", directory)?;
    slf.setattr("protector", protector)?;
    slf.setattr("publish_removal_proof", publish_removal_proof)?;
    with_store_db(py, slf, |db| {
        db.call_method1("execute", ("PRAGMA journal_mode=WAL",))?;
        db.call_method1(
            "execute",
            ("CREATE TABLE IF NOT EXISTS agent_state (\n                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), blob BLOB NOT NULL)",),
        )?;
        db.call_method1(
            "execute",
            ("CREATE TABLE IF NOT EXISTS queued (\n                id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,\n                batch_id TEXT, blob BLOB NOT NULL)",),
        )?;
        db.call_method1(
            "execute",
            ("CREATE TABLE IF NOT EXISTS quota_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), blob BLOB NOT NULL)",),
        )?;
        Ok(())
    })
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
    let json_mod = py.import("json")?;
    let kw = PyDict::new(py);
    kw.set_item("ensure_ascii", false)?;
    kw.set_item("allow_nan", false)?;
    let dumped: String = json_mod.getattr("dumps")?.call((data,), Some(&kw))?.extract()?;
    let raw = PyBytes::new(py, dumped.as_bytes());
    Ok(slf.getattr("protector")?.call_method1("protect", (raw,))?.unbind())
}

#[pyfunction]
pub fn store_unseal(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    raw: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let plain_obj = slf.getattr("protector")?.call_method1("unprotect", (raw,))?;
    let bytes = extract_bytes_like(&plain_obj)?;
    parse_json_bytes(py, &bytes, 16 * 1024 * 1024)
}

#[pyfunction]
pub fn store_read(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    with_store_db_readonly(py, slf, |db| {
        let row = db
            .call_method1("execute", ("SELECT blob FROM agent_state WHERE singleton=1",))?
            .call_method0("fetchone")?;
        if row.is_none() {
            Ok(PyDict::new(py).into_any().unbind())
        } else {
            let blob = row.get_item(0)?;
            store_unseal(py, slf, &blob)
        }
    })
}

#[pyfunction]
pub fn store_installation_proof(
    py: Python<'_>,
    directory: &Bound<'_, PyAny>,
) -> PyResult<Option<String>> {
    let dir_str = directory.str()?.extract::<String>()?;
    let path = PathBuf::from(dir_str).join("removal-proof.dpapi");
    if !path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read(&path)
        .map_err(|e| PyOSError::new_err(format!("Cannot read removal proof: {e}")))?;
    #[cfg(windows)]
    {
        let _ = py;
        let plain = win32_dpapi::unprotect(&raw, None, 1)
            .map_err(|code| PyOSError::new_err(format!("CryptUnprotectData failed: {code}")))?;
        let s = String::from_utf8(plain)
            .map_err(|_| PyValueError::new_err("Invalid UTF-8 proof"))?;
        Ok(Some(s))
    }
    #[cfg(not(windows))]
    {
        let _ = raw;
        let _ = py;
        Err(PyOSError::new_err("DPAPI is only supported on Windows"))
    }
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
    let dir = slf.getattr("path")?;
    let dir_str = dir.str()?.extract::<String>()?;
    let dir_pb = PathBuf::from(dir_str);
    let path = dir_pb.join("removal-proof.dpapi");
    if path.exists() {
        if let Some(existing) = store_installation_proof(py, &dir)? {
            if existing == p {
                return Ok(());
            }
        }
    }
    #[cfg(windows)]
    {
        let protected = win32_dpapi::protect(p.as_bytes(), None, 5)
            .map_err(|code| PyOSError::new_err(format!("CryptProtectData failed: {code}")))?;
        let pending = dir_pb.join("removal-proof.pending");
        std::fs::write(&pending, &protected)
            .map_err(|e| PyOSError::new_err(format!("Write proof failed: {e}")))?;
        std::fs::rename(&pending, &path)
            .map_err(|e| PyOSError::new_err(format!("Replace proof failed: {e}")))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        Err(PyOSError::new_err("DPAPI is only supported on Windows"))
    }
}

#[pyfunction]
pub fn store_write(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let proof: Option<String> = data.call_method1("get", ("proof",))?.extract()?;
    store_write_removal_proof(py, slf, proof.as_deref())?;
    let sealed = store_seal(py, slf, data)?;
    with_store_db(py, slf, |db| {
        db.call_method1(
            "execute",
            (
                "INSERT INTO agent_state(singleton, blob) VALUES(1, ?)\n                          ON CONFLICT(singleton) DO UPDATE SET blob=excluded.blob",
                (sealed.bind(py),),
            ),
        )?;
        Ok(())
    })
}

#[pyfunction]
pub fn store_add_event(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let proto = py.import("agent.protocol")?;
    let ev_cls = proto.getattr("Event")?;
    let st_mod = py.import("agent.storage")?;
    let max_events: i64 = st_mod.getattr("MAX_EVENTS")?.extract()?;
    let dns_limit: i64 = st_mod.getattr("DNS_QUERY_LIMIT")?.extract()?;

    let event = ev_cls.call_method1("model_validate", (value,))?;
    let etype: String = event.getattr("type")?.extract()?;
    let ets: i64 = event.getattr("ts")?.extract()?;
    let limit = if etype == "domain_query" { dns_limit } else { max_events };

    let dk = PyDict::new(py);
    dk.set_item("mode", "json")?;
    let dumped = event.call_method("model_dump", (), Some(&dk))?;
    let sealed = store_seal(py, slf, &dumped)?;

    with_store_db(py, slf, |db| {
        let cnt: i64 = db
            .call_method1("execute", ("SELECT count(*) FROM queued",))?
            .call_method0("fetchone")?
            .get_item(0)?
            .extract()?;
        if cnt >= limit {
            return Ok(false);
        }
        db.call_method1(
            "execute",
            (
                "INSERT INTO queued(ts, blob) VALUES (?, ?)",
                (ets, sealed.bind(py)),
            ),
        )?;
        Ok(true)
    })
}

#[pyfunction]
pub fn store_count(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<i64> {
    with_store_db_readonly(py, slf, |db| {
        db.call_method1("execute", ("SELECT count(*) FROM queued",))?
            .call_method0("fetchone")?
            .get_item(0)?
            .extract()
    })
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
    with_store_db(py, slf, |db| store_prune_sql(db, stamp))
}

#[pyfunction]
pub fn store_batch(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    trusted_now: i64,
) -> PyResult<Py<PyAny>> {
    let proto = py.import("agent.protocol")?;
    let ev_cls = proto.getattr("Event")?;
    with_store_db(py, slf, |db| {
        store_prune_sql(db, trusted_now)?;
        let head = db
            .call_method1("execute", ("SELECT batch_id FROM queued ORDER BY id LIMIT 1",))?
            .call_method0("fetchone")?;
        if head.is_none() {
            return Ok(py.None());
        }
        let bid_any = head.get_item(0)?;
        if bid_any.is_none() {
            let batch_id = new_uuid_v4()?;
            let rows = db
                .call_method1(
                    "execute",
                    ("SELECT id, blob FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100",),
                )?
                .call_method0("fetchall")?;
            let events_py = PyList::empty(py);
            for r in rows.try_iter()? {
                let row = r?;
                let ident: i64 = row.get_item(0)?.extract()?;
                let blob = row.get_item(1)?;
                let val_obj = store_unseal(py, slf, &blob)?;
                let val = val_obj.bind(py);
                let subj: String = val.get_item("subject")?.extract()?;
                if is_legacy_subject(&subj) {
                    val.set_item("subject", AGENT_APP_NAME)?;
                    let validated = ev_cls.call_method1("model_validate", (val,))?;
                    let dk = PyDict::new(py);
                    dk.set_item("mode", "json")?;
                    let dumped = validated.call_method("model_dump", (), Some(&dk))?;
                    let new_blob = store_seal(py, slf, &dumped)?;
                    db.call_method1(
                        "execute",
                        ("UPDATE queued SET blob=? WHERE id=?", (new_blob.bind(py), ident)),
                    )?;
                }
                events_py.append(val)?;
            }
            db.call_method1(
                "execute",
                (
                    "UPDATE queued SET batch_id=? WHERE id IN\n                              (SELECT id FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100)",
                    (&batch_id,),
                ),
            )?;
            let out = PyDict::new(py);
            out.set_item("batch_id", batch_id)?;
            out.set_item("events", events_py)?;
            Ok(out.into_any().unbind())
        } else {
            let bid: String = bid_any.extract()?;
            let rows = db
                .call_method1(
                    "execute",
                    ("SELECT blob FROM queued WHERE batch_id=? ORDER BY id", (&bid,)),
                )?
                .call_method0("fetchall")?;
            let events_py = PyList::empty(py);
            for r in rows.try_iter()? {
                let row = r?;
                events_py.append(store_unseal(py, slf, &row.get_item(0)?)?)?;
            }
            let out = PyDict::new(py);
            out.set_item("batch_id", bid)?;
            out.set_item("events", events_py)?;
            Ok(out.into_any().unbind())
        }
    })
}

#[pyfunction]
pub fn store_ack(py: Python<'_>, slf: &Bound<'_, PyAny>, batch_id: &str) -> PyResult<()> {
    with_store_db(py, slf, |db| {
        db.call_method1("execute", ("DELETE FROM queued WHERE batch_id=?", (batch_id,)))?;
        Ok(())
    })
}

#[pyfunction]
#[pyo3(signature = (slf, pending=None))]
pub fn store_clear(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    pending: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let pend_opt = pending.filter(|p| !p.is_none() && p.is_truthy().unwrap_or(false));
    with_store_db(py, slf, |db| {
        db.call_method1("execute", ("DELETE FROM queued",))?;
        db.call_method1("execute", ("DELETE FROM agent_state",))?;
        db.call_method1("execute", ("DELETE FROM quota_state",))?;
        if let Some(p) = pend_opt {
            let sealed = store_seal(py, slf, p)?;
            db.call_method1(
                "execute",
                ("INSERT INTO agent_state VALUES (1, ?)", (sealed.bind(py),)),
            )?;
        }
        Ok(())
    })?;
    if slf.getattr("publish_removal_proof")?.is_truthy()? {
        let keep_proof = match pend_opt {
            Some(p) => p
                .call_method1("get", ("retired_proof",))?
                .is_truthy()
                .unwrap_or(false),
            None => false,
        };
        if !keep_proof {
            let dir_str = slf.getattr("path")?.str()?.extract::<String>()?;
            let dir_pb = PathBuf::from(dir_str);
            for name in ["removal-proof.dpapi", "removal-proof.pending"] {
                let _ = std::fs::remove_file(dir_pb.join(name));
            }
        }
    }
    with_store_db_readonly(py, slf, |db| {
        db.call_method1("execute", ("PRAGMA wal_checkpoint(TRUNCATE)",))?;
        Ok(())
    })
}

#[pyfunction]
pub fn store_read_quota(py: Python<'_>, slf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    with_store_db_readonly(py, slf, |db| {
        let row = db
            .call_method1("execute", ("SELECT blob FROM quota_state WHERE singleton=1",))?
            .call_method0("fetchone")?;
        if row.is_none() {
            Ok(PyDict::new(py).into_any().unbind())
        } else {
            store_unseal(py, slf, &row.get_item(0)?)
        }
    })
}

#[pyfunction]
pub fn store_write_quota(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let sealed = store_seal(py, slf, value)?;
    with_store_db(py, slf, |db| {
        db.call_method1(
            "execute",
            (
                "INSERT INTO quota_state VALUES (1, ?) ON CONFLICT(singleton) DO UPDATE SET blob=excluded.blob",
                (sealed.bind(py),),
            ),
        )?;
        Ok(())
    })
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
    slf.setattr("service_domain", service_domain.map(|s| s.clone().unbind()).unwrap_or_else(|| py.None()))?;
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
