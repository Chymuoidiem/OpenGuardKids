use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyTuple};

use crate::json_jcs::extract_bytes_like;
use crate::security::sha256_bytes;

pub fn read_der_element(data: &[u8], offset: usize) -> Result<(u8, usize, usize), String> {
    if offset >= data.len() {
        return Err("Truncated DER element".to_string());
    }
    let tag = data[offset];
    if offset + 1 >= data.len() {
        return Err("Truncated DER length".to_string());
    }
    let length_byte = data[offset + 1];
    let (value_offset, length) = if (length_byte & 0x80) == 0 {
        (offset + 2, length_byte as usize)
    } else {
        let count = (length_byte & 0x7f) as usize;
        if count == 0 || count > 8 || offset + 2 + count > data.len() {
            return Err("Invalid DER length".to_string());
        }
        let mut len: usize = 0;
        for &b in &data[offset + 2..offset + 2 + count] {
            len = (len << 8) | (b as usize);
        }
        (offset + 2 + count, len)
    };
    let end_offset = value_offset
        .checked_add(length)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end_offset > data.len() {
        return Err("DER element exceeds input bounds".to_string());
    }
    Ok((tag, value_offset, end_offset))
}

pub fn extract_spki_der_bytes(cert_der: &[u8]) -> Result<&[u8], String> {
    let (cert_tag, cert_val, _) = read_der_element(cert_der, 0)?;
    if cert_tag != 0x30 {
        return Err("Expected X.509 Certificate SEQUENCE".to_string());
    }
    let (tbs_tag, tbs_val, tbs_end) = read_der_element(cert_der, cert_val)?;
    if tbs_tag != 0x30 {
        return Err("Expected TBSCertificate SEQUENCE".to_string());
    }

    let mut cursor = tbs_val;
    let (first_tag, _, first_end) = read_der_element(cert_der, cursor)?;
    if first_tag == 0xA0 {
        // Explicit [0] Version field is optional in X.509 DER.
        cursor = first_end;
    }

    // Skip serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        let (_, _, next_off) = read_der_element(cert_der, cursor)?;
        cursor = next_off;
    }

    let (spki_tag, _, spki_end) = read_der_element(cert_der, cursor)?;
    if spki_tag != 0x30 || spki_end > tbs_end {
        return Err("Expected SubjectPublicKeyInfo SEQUENCE".to_string());
    }
    Ok(&cert_der[cursor..spki_end])
}

pub fn extract_pem_certificate_der(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let Some(start_idx) = raw.windows(BEGIN.len()).position(|w| w == BEGIN) else {
        return Ok(None);
    };
    let after_begin = start_idx + BEGIN.len();
    let Some(end_rel) = raw[after_begin..].windows(END.len()).position(|w| w == END) else {
        return Err("Unterminated PEM CERTIFICATE block".to_string());
    };
    let body = &raw[after_begin..after_begin + end_rel];
    let mut b64 = Vec::with_capacity(body.len());
    for &b in body {
        if !b.is_ascii_whitespace() {
            b64.push(b);
        }
    }
    let der = STANDARD
        .decode(&b64)
        .map_err(|e| format!("Invalid PEM base64: {e}"))?;
    Ok(Some(der))
}

pub fn compute_spki_pin_from_cert_bytes(raw: &[u8]) -> Result<String, String> {
    let der_owned = extract_pem_certificate_der(raw)?;
    let der = der_owned.as_deref().unwrap_or(raw);
    let spki = extract_spki_der_bytes(der)?;
    let digest = sha256_bytes(spki);
    Ok(format!("sha256/{}", STANDARD.encode(digest)))
}

#[pyfunction]
pub fn _read_der_element(data: &Bound<'_, PyAny>, offset: usize) -> PyResult<Py<PyTuple>> {
    let py = data.py();
    let raw = extract_bytes_like(data)?;
    let (tag, val_off, end_off) = read_der_element(&raw, offset).map_err(PyValueError::new_err)?;
    Ok(PyTuple::new(py, [tag as usize, val_off, end_off])?.unbind())
}

#[pyfunction]
pub fn extract_spki_der_from_cert_der<'py>(
    py: Python<'py>,
    cert_der: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
    let raw = extract_bytes_like(cert_der)?;
    let spki = extract_spki_der_bytes(&raw).map_err(PyValueError::new_err)?;
    Ok(pyo3::types::PyBytes::new(py, spki))
}

#[pyfunction]
pub fn spki_pin_from_cert_bytes(cert_bytes: &Bound<'_, PyAny>) -> PyResult<String> {
    let raw = extract_bytes_like(cert_bytes)?;
    compute_spki_pin_from_cert_bytes(&raw).map_err(PyValueError::new_err)
}

#[pyfunction]
pub fn spki_pin(cert_path: &Bound<'_, PyAny>) -> PyResult<String> {
    let path_str: String = if let Ok(s) = cert_path.extract::<String>() {
        s
    } else {
        cert_path.str()?.extract::<String>()?
    };
    let raw = std::fs::read(&path_str)
        .map_err(|e| PyOSError::new_err(format!("Cannot read certificate file '{path_str}': {e}")))?;
    compute_spki_pin_from_cert_bytes(&raw).map_err(PyValueError::new_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_and_spki_roundtrip() {
        // Minimal synthetic X.509 Certificate DER with optional version [0], 5 dummy fields, and SPKI SEQUENCE.
        let spki = [0x30u8, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03];
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]); // v3
        for _ in 0..5 {
            tbs.extend_from_slice(&[0x05, 0x00]); // NULL placeholder field
        }
        tbs.extend_from_slice(&spki);

        let mut tbs_tlv = vec![0x30, tbs.len() as u8];
        tbs_tlv.extend_from_slice(&tbs);

        let mut cert_tlv = vec![0x30, tbs_tlv.len() as u8];
        cert_tlv.extend_from_slice(&tbs_tlv);

        let extracted = extract_spki_der_bytes(&cert_tlv).unwrap();
        assert_eq!(extracted, &spki);

        let b64 = STANDARD.encode(&cert_tlv);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        let pin_der = compute_spki_pin_from_cert_bytes(&cert_tlv).unwrap();
        let pin_pem = compute_spki_pin_from_cert_bytes(pem.as_bytes()).unwrap();
        assert!(pin_der.starts_with("sha256/"));
        assert_eq!(pin_der, pin_pem);
    }
}
