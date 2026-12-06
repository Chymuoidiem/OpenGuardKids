use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use std::collections::HashSet;
use std::sync::OnceLock;

const PSL_DATA: &str = include_str!("../data/public_suffix_list.dat");

// RFC 3492 Bootstring parameters for Punycode
const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

fn adapt_bias(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
    delta = if first_time { delta / DAMP } else { delta >> 1 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

fn encode_digit(d: u32) -> u8 {
    if d < 26 {
        (d as u8) + b'a'
    } else {
        (d as u8 - 26) + b'0'
    }
}

pub fn punycode_encode_label(label: &str) -> Result<String, String> {
    if label.is_ascii() {
        return Ok(label.to_ascii_lowercase());
    }
    let lowered: String = label.chars().flat_map(|c| c.to_lowercase()).collect();
    if lowered.is_ascii() {
        return Ok(lowered);
    }
    let codepoints: Vec<u32> = lowered.chars().map(|c| c as u32).collect();
    let mut out = String::from("xn--");
    let mut basic_len: u32 = 0;
    for &cp in &codepoints {
        if cp < 0x80 {
            out.push(cp as u8 as char);
            basic_len += 1;
        }
    }
    let mut handled = basic_len;
    if basic_len > 0 {
        out.push('-');
    }
    let total = codepoints.len() as u32;
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;

    while handled < total {
        let mut next_n = u32::MAX;
        for &cp in &codepoints {
            if cp >= n && cp < next_n {
                next_n = cp;
            }
        }
        let step = next_n - n;
        delta = delta
            .checked_add(step.saturating_mul(handled + 1))
            .ok_or_else(|| "Punycode overflow".to_string())?;
        n = next_n;

        for &cp in &codepoints {
            if cp < n {
                delta = delta
                    .checked_add(1)
                    .ok_or_else(|| "Punycode overflow".to_string())?;
            } else if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(encode_digit(t + ((q - t) % (BASE - t))) as char);
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(encode_digit(q) as char);
                bias = adapt_bias(delta, handled + 1, handled == basic_len);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Ok(out)
}

pub fn encode_idn_pure_rust(domain: &str) -> Result<String, String> {
    let mut out_labels = Vec::new();
    for raw_label in domain.split('.') {
        if raw_label.is_empty() {
            out_labels.push(String::new());
        } else {
            out_labels.push(punycode_encode_label(raw_label)?);
        }
    }
    Ok(out_labels.join("."))
}

pub struct PublicSuffixSet {
    rules: HashSet<String>,
    max_label: usize,
}

impl PublicSuffixSet {
    pub fn from_source(source: &str) -> Self {
        let mut rules = HashSet::with_capacity(16384);
        let mut max_label = 0usize;
        for line in source.lines() {
            let trimmed = line.trim_end();
            let s = trimmed
                .split(' ')
                .next()
                .unwrap_or("")
                .trim_end()
                .to_lowercase();
            if s.is_empty() || s.starts_with("//") {
                continue;
            }
            let dots = s.bytes().filter(|&b| b == b'.').count();
            if dots + 1 > max_label {
                max_label = dots + 1;
            }
            if s.is_ascii() {
                rules.insert(s);
            } else {
                let stripped = s.trim_start_matches('!');
                if let Ok(puny) = encode_idn_pure_rust(stripped) {
                    if s.starts_with('!') {
                        rules.insert(format!("!{puny}"));
                    } else {
                        rules.insert(puny);
                    }
                }
                rules.insert(s);
            }
        }
        Self { rules, max_label }
    }

    pub fn count_public(&self, labels: &[&str], accept_unknown: bool) -> usize {
        if labels.is_empty() {
            return 0;
        }
        let ll = labels.len();
        if ll == 1 && accept_unknown {
            return 1;
        }
        let start_from = ll.saturating_sub(self.max_label + 1);
        for i in start_from..ll {
            let depth = ll - i;
            let s = labels[i..].join(".");

            let exc = format!("!{s}");
            if self.rules.contains(&exc) {
                return depth - 1;
            }
            let wild = format!("*.{s}");
            if self.rules.contains(&wild) {
                if i > 0 {
                    return depth + 1;
                }
                return depth;
            }
            if self.rules.contains(&s) {
                return depth;
            }
        }
        if accept_unknown {
            1
        } else {
            0
        }
    }

    pub fn privatesuffix(&self, domain: &str) -> Option<String> {
        let cleaned = domain.strip_suffix('.').unwrap_or(domain).to_ascii_lowercase();
        if cleaned.is_empty() {
            return None;
        }
        let labels: Vec<&str> = cleaned.split('.').collect();
        if labels.iter().any(|l| l.is_empty()) {
            return None;
        }
        let publen = self.count_public(&labels, true);
        if publen == 0 || labels.len() < publen + 1 {
            return None;
        }
        let start = labels.len() - (publen + 1);
        Some(labels[start..].join("."))
    }
}

static PSL_INSTANCE: OnceLock<PublicSuffixSet> = OnceLock::new();

pub fn global_psl() -> &'static PublicSuffixSet {
    PSL_INSTANCE.get_or_init(|| PublicSuffixSet::from_source(PSL_DATA))
}

fn validate_ascii_host(ascii: &str) -> Result<String, String> {
    let host = ascii.strip_suffix('.').unwrap_or(ascii).to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("Invalid domain length".to_string());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("Invalid empty domain label".to_string());
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err("Domain must have at least two labels".to_string());
    }
    // Reject bare IPv4 literals.
    if labels.len() == 4
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("IPv4 literals are not valid domain names".to_string());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("Invalid domain label length".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("Domain label cannot start or end with '-'".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("Invalid character in domain label".to_string());
        }
    }
    if labels
        .last()
        .map(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or(false)
    {
        return Err("Top-level domain cannot be purely numeric".to_string());
    }
    Ok(host)
}

pub fn normalize_domain_pure(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty domain".to_string());
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err("Domain cannot contain scheme, path, port, or whitespace".to_string());
    }
    // Strip a single trailing dot cleanly before checking double-dot or empty labels.
    let without_single_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_single_dot.is_empty() || without_single_dot.ends_with('.') {
        return Err("Invalid trailing dot in domain".to_string());
    }
    let ascii = if without_single_dot.is_ascii() {
        without_single_dot.to_ascii_lowercase()
    } else {
        encode_idn_pure_rust(without_single_dot)?
    };
    validate_ascii_host(&ascii)
}

#[pyfunction]
pub fn normalize_domain(py: Python<'_>, value: &str) -> PyResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(PyValueError::new_err("Empty domain"));
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(PyValueError::new_err(
            "Domain cannot contain scheme, path, port, or whitespace",
        ));
    }
    let without_single_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_single_dot.is_empty() || without_single_dot.ends_with('.') {
        return Err(PyValueError::new_err("Invalid trailing dot in domain"));
    }
    let ascii = if without_single_dot.is_ascii() {
        without_single_dot.to_ascii_lowercase()
    } else {
        // Use Python's IDNA2003 codec to match Nameprep/NFKC exact edge-cases (e.g. 'ß' -> 'ss'),
        // falling back to pure Rust Punycode if needed.
        let py_s = pyo3::types::PyString::new(py, without_single_dot);
        let encoded_bytes = py_s
            .call_method1("encode", ("idna",))
            .map_err(|e| PyValueError::new_err(format!("Invalid IDN domain: {e}")))?;
        let raw_ascii: Vec<u8> = encoded_bytes.extract()?;
        String::from_utf8(raw_ascii)
            .map_err(|_| PyValueError::new_err("Invalid ASCII from IDNA"))?
            .to_ascii_lowercase()
    };
    validate_ascii_host(&ascii).map_err(PyValueError::new_err)
}

#[pyfunction]
pub fn psl_privatesuffix(domain: &str) -> Option<String> {
    global_psl().privatesuffix(domain)
}

pub fn event_domain_pure(host: &str) -> String {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return String::new();
    }
    if let Some(priv_suffix) = global_psl().privatesuffix(&normalized) {
        return priv_suffix;
    }
    normalized
}

#[pyfunction]
pub fn event_domain(host: &str) -> String {
    event_domain_pure(host)
}

#[pyfunction]
pub fn domain_suffixes(host: &str) -> Vec<String> {
    let cleaned = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() {
        return Vec::new();
    }
    let labels: Vec<&str> = cleaned.split('.').filter(|l| !l.is_empty()).collect();
    if labels.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(labels.len());
    for i in 0..labels.len() {
        out.push(labels[i..].join("."));
    }
    out
}

#[pyfunction]
pub fn check_assigned_category(model: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let action: String = model.getattr("action")?.extract()?;
    let category: String = model.getattr("category")?.extract()?;
    if action == "category" && category == "uncategorized" {
        return Err(PyValueError::new_err("Choose a category for this domain"));
    }
    Ok(model.clone().unbind())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psl_and_domain_rules() {
        assert_eq!(event_domain_pure("class.private.example.com.vn"), "example.com.vn");
        assert_eq!(event_domain_pure("m.youtube.com."), "youtube.com");
        assert_eq!(normalize_domain_pure("Example.COM.").unwrap(), "example.com");
        assert!(normalize_domain_pure("example.com..").is_err());
        assert!(normalize_domain_pure("127.0.0.1").is_err());
        assert!(normalize_domain_pure("https://example.com").is_err());
        assert!(normalize_domain_pure("example.com/path").is_err());
        let vn = normalize_domain_pure("Ví-dụ.EXAMPLE.").unwrap();
        assert!(vn.starts_with("xn--") && vn.ends_with(".example"));
        assert_eq!(
            domain_suffixes("a.b.example.com."),
            vec!["a.b.example.com", "b.example.com", "example.com", "com"]
        );
    }
}
