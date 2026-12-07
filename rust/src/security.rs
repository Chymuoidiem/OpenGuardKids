use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac_sha256::{Hash, HMAC};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes};
use std::sync::OnceLock;

use crate::json_jcs::extract_bytes_like;

pub fn random_bytes(len: usize) -> PyResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf)
        .map_err(|e| PyValueError::new_err(format!("CSPRNG failed: {e}")))?;
    Ok(buf)
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Hash::hash(data)
}

pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha256_bytes(data))
}

pub fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    HMAC::mac(data, key)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn new_uuid_v4() -> PyResult<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|e| PyValueError::new_err(format!("CSPRNG failed: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

#[pyfunction]
pub fn new_id() -> PyResult<String> {
    new_uuid_v4()
}

#[pyfunction]
pub fn token() -> PyResult<String> {
    let raw = random_bytes(32)?;
    Ok(URL_SAFE_NO_PAD.encode(&raw))
}

#[pyfunction]
pub fn encode(raw: &Bound<'_, PyAny>) -> PyResult<String> {
    let bytes = extract_bytes_like(raw)?;
    Ok(URL_SAFE_NO_PAD.encode(&bytes))
}

#[pyfunction]
pub fn b64_std_encode(raw: &Bound<'_, PyAny>) -> PyResult<String> {
    let bytes = extract_bytes_like(raw)?;
    Ok(STANDARD.encode(&bytes))
}

#[pyfunction]
pub fn digest(raw: &Bound<'_, PyAny>) -> PyResult<String> {
    let bytes = extract_bytes_like(raw)?;
    Ok(sha256_hex(&bytes))
}

#[pyfunction]
pub fn secret_hash(secret: &str) -> String {
    sha256_hex(secret.as_bytes())
}

#[pyfunction]
pub fn keyed_hash(key: &Bound<'_, PyAny>, purpose: &str, value: &str) -> PyResult<String> {
    let key_bytes = extract_bytes_like(key)?;
    let mut msg = Vec::with_capacity(8 + purpose.len() + value.len());
    msg.extend_from_slice(b"OGK:");
    msg.extend_from_slice(purpose.as_bytes());
    msg.extend_from_slice(b":v1\0");
    msg.extend_from_slice(value.as_bytes());
    Ok(bytes_to_hex(&hmac_sha256_bytes(&key_bytes, &msg)))
}

#[pyfunction]
pub fn ct_eq(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}

#[cfg(windows)]
mod cng_aes {
    use std::ptr;
    use std::sync::OnceLock;
    use pyo3::exceptions::PyValueError;
    use pyo3::PyResult;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptDecrypt, BCryptDestroyKey, BCryptEncrypt, BCryptGenerateSymmetricKey,
        BCryptOpenAlgorithmProvider, BCryptSetProperty, BCRYPT_ALG_HANDLE,
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        BCRYPT_KEY_HANDLE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct SharedAlg(BCRYPT_ALG_HANDLE);
    // Process-wide read-only AES-GCM algorithm provider handle (thread-safe in Windows CNG).
    unsafe impl Send for SharedAlg {}
    unsafe impl Sync for SharedAlg {}

    static AES_GCM_ALG: OnceLock<Result<SharedAlg, String>> = OnceLock::new();

    fn get_gcm_alg() -> PyResult<BCRYPT_ALG_HANDLE> {
        let entry = AES_GCM_ALG.get_or_init(|| {
            let alg_name = wide("AES");
            let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
            let st = unsafe { BCryptOpenAlgorithmProvider(&mut alg, alg_name.as_ptr(), ptr::null(), 0) };
            if st != 0 {
                return Err(format!("BCryptOpenAlgorithmProvider failed: 0x{st:08x}"));
            }
            let prop_name = wide("ChainingMode");
            let prop_val = wide("ChainingModeGCM");
            let st = unsafe {
                BCryptSetProperty(
                    alg,
                    prop_name.as_ptr(),
                    prop_val.as_ptr() as *const u8,
                    (prop_val.len() * 2) as u32,
                    0,
                )
            };
            if st != 0 {
                return Err(format!("BCryptSetProperty GCM failed: 0x{st:08x}"));
            }
            Ok(SharedAlg(alg))
        });
        match entry {
            Ok(shared) => Ok(shared.0),
            Err(msg) => Err(PyValueError::new_err(msg.clone())),
        }
    }

    struct KeyGuard(BCRYPT_KEY_HANDLE);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    BCryptDestroyKey(self.0);
                }
            }
        }
    }

    fn open_gcm_key(key: &[u8]) -> PyResult<KeyGuard> {
        if key.len() != 32 {
            return Err(PyValueError::new_err("AESGCM key must be 32 bytes"));
        }
        let alg = get_gcm_alg()?;
        let mut key_handle: BCRYPT_KEY_HANDLE = ptr::null_mut();
        let st = unsafe {
            BCryptGenerateSymmetricKey(
                alg,
                &mut key_handle,
                ptr::null_mut(),
                0,
                key.as_ptr(),
                key.len() as u32,
                0,
            )
        };
        if st != 0 {
            return Err(PyValueError::new_err(format!("BCryptGenerateSymmetricKey failed: 0x{st:08x}")));
        }
        Ok(KeyGuard(key_handle))
    }

    pub fn encrypt_gcm(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> PyResult<Vec<u8>> {
        let key_guard = open_gcm_key(key)?;
        let mut tag = [0u8; 16];
        let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            pbNonce: nonce.as_ptr() as *mut u8,
            cbNonce: nonce.len() as u32,
            pbAuthData: if aad.is_empty() { ptr::null_mut() } else { aad.as_ptr() as *mut u8 },
            cbAuthData: aad.len() as u32,
            pbTag: tag.as_mut_ptr(),
            cbTag: tag.len() as u32,
            pbMacContext: ptr::null_mut(),
            cbMacContext: 0,
            cbAAD: 0,
            cbData: 0,
            dwFlags: 0,
        };
        let mut cipher = vec![0u8; plaintext.len()];
        let mut written: u32 = 0;
        let st = unsafe {
            BCryptEncrypt(
                key_guard.0,
                if plaintext.is_empty() { ptr::null() } else { plaintext.as_ptr() },
                plaintext.len() as u32,
                &mut auth_info as *mut _ as *const _,
                ptr::null_mut(),
                0,
                if cipher.is_empty() { ptr::null_mut() } else { cipher.as_mut_ptr() },
                cipher.len() as u32,
                &mut written,
                0,
            )
        };
        if st != 0 {
            return Err(PyValueError::new_err(format!("BCryptEncrypt failed: 0x{st:08x}")));
        }
        cipher.truncate(written as usize);
        let mut out = Vec::with_capacity(nonce.len() + cipher.len() + 16);
        out.extend_from_slice(nonce);
        out.extend_from_slice(&cipher);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    pub fn decrypt_gcm(key: &[u8], aad: &[u8], payload: &[u8]) -> Result<Vec<u8>, (bool, String)> {
        let key_guard = open_gcm_key(key).map_err(|e| (false, e.to_string()))?;
        if payload.len() < 12 + 16 {
            return Err((true, "Invalid ciphertext length".to_string()));
        }
        let nonce = &payload[..12];
        let cipher = &payload[12..payload.len() - 16];
        let tag = &payload[payload.len() - 16..];
        let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            pbNonce: nonce.as_ptr() as *mut u8,
            cbNonce: nonce.len() as u32,
            pbAuthData: if aad.is_empty() { ptr::null_mut() } else { aad.as_ptr() as *mut u8 },
            cbAuthData: aad.len() as u32,
            pbTag: tag.as_ptr() as *mut u8,
            cbTag: tag.len() as u32,
            pbMacContext: ptr::null_mut(),
            cbMacContext: 0,
            cbAAD: 0,
            cbData: 0,
            dwFlags: 0,
        };
        let mut plain = vec![0u8; cipher.len()];
        let mut written: u32 = 0;
        let st = unsafe {
            BCryptDecrypt(
                key_guard.0,
                if cipher.is_empty() { ptr::null() } else { cipher.as_ptr() },
                cipher.len() as u32,
                &mut auth_info as *mut _ as *const _,
                ptr::null_mut(),
                0,
                if plain.is_empty() { ptr::null_mut() } else { plain.as_mut_ptr() },
                plain.len() as u32,
                &mut written,
                0,
            )
        };
        if st != 0 {
            return Err((true, "AES-GCM authentication failed".to_string()));
        }
        plain.truncate(written as usize);
        Ok(plain)
    }
}

static INVALID_TAG_CLS: OnceLock<Py<PyAny>> = OnceLock::new();
static VERIFY_MISMATCH_CLS: OnceLock<Py<PyAny>> = OnceLock::new();

fn invalid_tag_err(py: Python<'_>, msg: &str) -> PyErr {
    let cls = INVALID_TAG_CLS.get_or_init(|| {
        py.import("cryptography.exceptions")
            .and_then(|m| m.getattr("InvalidTag"))
            .map(|c| c.unbind())
            .unwrap_or_else(|_| py.None())
    });
    if !cls.is_none(py) {
        if let Ok(inst) = cls.bind(py).call1((msg,)) {
            return PyErr::from_value(inst);
        }
    }
    PyValueError::new_err(msg.to_string())
}

/// Pure-Rust GIL-free AES-GCM encrypt (Windows CNG).
#[cfg(windows)]
pub fn encrypt_aead_native(key: &[u8], aad: &[u8], value: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| format!("CSPRNG failed: {e}"))?;
    cng_aes::encrypt_gcm(key, &nonce, aad, value).map_err(|e| e.to_string())
}

/// Pure-Rust GIL-free AES-GCM decrypt (Windows CNG).
#[cfg(windows)]
pub fn decrypt_aead_native(key: &[u8], aad: &[u8], value: &[u8]) -> Result<Vec<u8>, (bool, String)> {
    cng_aes::decrypt_gcm(key, aad, value)
}

pub fn encrypt_aead(py: Python<'_>, key: &[u8], aad: &[u8], value: &[u8]) -> PyResult<Vec<u8>> {
    let nonce = random_bytes(12)?;
    #[cfg(windows)]
    {
        return py.detach(|| cng_aes::encrypt_gcm(key, &nonce, aad, value));
    }
    #[cfg(not(windows))]
    {
        let mod_aead = py.import("cryptography.hazmat.primitives.ciphers.aead")?;
        let aes = mod_aead.getattr("AESGCM")?.call1((PyBytes::new(py, key),))?;
        let aad_obj = if aad.is_empty() { py.None() } else { PyBytes::new(py, aad).into_any().unbind() };
        let ct: Vec<u8> = aes
            .call_method1("encrypt", (PyBytes::new(py, &nonce), PyBytes::new(py, value), aad_obj))?
            .extract()?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

pub fn decrypt_aead(py: Python<'_>, key: &[u8], aad: &[u8], value: &[u8]) -> PyResult<Vec<u8>> {
    #[cfg(windows)]
    {
        return py.detach(|| cng_aes::decrypt_gcm(key, aad, value)).map_err(|(is_tag, msg)| {
            if is_tag {
                invalid_tag_err(py, &msg)
            } else {
                PyValueError::new_err(msg)
            }
        });
    }
    #[cfg(not(windows))]
    {
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(PyValueError::new_err("AESGCM key must be 128, 192, or 256 bits."));
        }
        if value.len() < 28 {
            return Err(invalid_tag_err(py, "Invalid ciphertext length"));
        }
        let mod_aead = py.import("cryptography.hazmat.primitives.ciphers.aead")?;
        let aes = mod_aead.getattr("AESGCM")?.call1((PyBytes::new(py, key),))?;
        let aad_obj = if aad.is_empty() { py.None() } else { PyBytes::new(py, aad).into_any().unbind() };
        let plain: Vec<u8> = aes
            .call_method1(
                "decrypt",
                (PyBytes::new(py, &value[..12]), PyBytes::new(py, &value[12..]), aad_obj),
            )?
            .extract()?;
        Ok(plain)
    }
}

#[pyfunction]
pub fn encrypt<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    purpose: &str,
    value: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key_bytes = extract_bytes_like(key)?;
    let val_bytes = extract_bytes_like(value)?;
    let out = encrypt_aead(py, &key_bytes, purpose.as_bytes(), &val_bytes)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
pub fn decrypt<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    purpose: &str,
    value: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key_bytes = extract_bytes_like(key)?;
    let val_bytes = extract_bytes_like(value)?;
    let out = decrypt_aead(py, &key_bytes, purpose.as_bytes(), &val_bytes)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
pub fn password_ok(py: Python<'_>, passwords: &Bound<'_, PyAny>, encoded: &str, candidate: &str) -> PyResult<bool> {
    let mismatch = VERIFY_MISMATCH_CLS.get_or_init(|| {
        py.import("argon2.exceptions")
            .and_then(|m| m.getattr("VerifyMismatchError"))
            .map(|c| c.unbind())
            .unwrap_or_else(|_| py.None())
    });
    match passwords.call_method1("verify", (encoded, candidate)) {
        Ok(res) => res.extract::<bool>(),
        Err(err) => {
            if !mismatch.is_none(py) && err.is_instance(py, mismatch.bind(py)) {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
}
