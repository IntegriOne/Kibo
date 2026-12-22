//! Authenticated encryption helpers for sensitive project files and secrets.
//!
//! Uses `ChaCha20-Poly1305` with CSPRNG nonces (`getrandom`) and PBKDF2-HMAC-SHA256
//! key derivation (zeroized in memory via `Zeroizing`).

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

const KEY_MAGIC: &[u8; 8] = b"KIBOKAE1";
const PASS_MAGIC: &[u8; 8] = b"KIBOPAE1";
const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 100_000;
const MIN_PBKDF2_ITERATIONS: u32 = 1_000;
const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;

type HmacSha256 = Hmac<Sha256>;

/// Derive a 32-byte key from `passphrase` and `salt` using PBKDF2-HMAC-SHA256.
///
/// The returned buffer is zeroized automatically when dropped.
pub fn derive_key_pbkdf2(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err("CRYPTO_PARAMS: PBKDF2 iteration count out of safe bounds".into());
    }
    let mut prf = HmacSha256::new_from_slice(passphrase.as_bytes())
        .map_err(|_| "CRYPTO_INIT: failed to initialize HMAC-SHA256".to_string())?;
    prf.update(salt);
    prf.update(&1u32.to_be_bytes());
    let mut u = prf.finalize().into_bytes();
    let mut derived = Zeroizing::new([0u8; 32]);
    derived.copy_from_slice(&u);

    for _ in 1..iterations {
        let mut step = HmacSha256::new_from_slice(passphrase.as_bytes())
            .map_err(|_| "CRYPTO_INIT: failed to initialize HMAC-SHA256".to_string())?;
        step.update(&u);
        u = step.finalize().into_bytes();
        for (dst, byte) in derived.iter_mut().zip(u.iter()) {
            *dst ^= *byte;
        }
    }
    Ok(derived)
}

/// Encrypt `plaintext` using a pre-derived 32-byte key and a fresh CSPRNG nonce.
///
/// Wire format: `[magic 8][nonce 12][ciphertext + tag]`.
pub fn seal_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| "CRYPTO_RNG: OS CSPRNG unavailable".to_string())?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt((&nonce_bytes).into(), plaintext)
        .map_err(|_| "CRYPTO_SEAL: encryption failed".to_string())?;
    let mut out = Vec::with_capacity(KEY_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(KEY_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a blob previously produced by [`seal_bytes`].
pub fn open_bytes(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, String> {
    let header_len = KEY_MAGIC.len() + NONCE_LEN;
    if blob.len() < header_len || &blob[..KEY_MAGIC.len()] != KEY_MAGIC {
        return Err("CRYPTO_OPEN: invalid encrypted header".into());
    }
    let nonce = Nonce::try_from(&blob[KEY_MAGIC.len()..header_len])
        .map_err(|_| "CRYPTO_OPEN: malformed nonce field".to_string())?;
    let ciphertext = &blob[header_len..];
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| "CRYPTO_OPEN: authentication failed or key is wrong".to_string())
}

/// Encrypt `plaintext` under a passphrase using PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305.
///
/// Wire format: `[magic 8][iterations u32 LE][salt 16][nonce 12][ciphertext + tag]`.
pub fn seal_with_passphrase(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    seal_with_passphrase_iterations(passphrase, plaintext, DEFAULT_PBKDF2_ITERATIONS)
}

pub fn seal_with_passphrase_iterations(
    passphrase: &str,
    plaintext: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| "CRYPTO_RNG: OS CSPRNG unavailable".to_string())?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| "CRYPTO_RNG: OS CSPRNG unavailable".to_string())?;
    let key = derive_key_pbkdf2(passphrase, &salt, iterations)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt((&nonce_bytes).into(), plaintext)
        .map_err(|_| "CRYPTO_SEAL: encryption failed".to_string())?;
    let mut out =
        Vec::with_capacity(PASS_MAGIC.len() + 4 + SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(PASS_MAGIC);
    out.extend_from_slice(&iterations.to_le_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a blob previously produced by [`seal_with_passphrase`].
pub fn open_with_passphrase(passphrase: &str, blob: &[u8]) -> Result<Vec<u8>, String> {
    let header_len = PASS_MAGIC.len() + 4 + SALT_LEN + NONCE_LEN;
    if blob.len() < header_len || &blob[..PASS_MAGIC.len()] != PASS_MAGIC {
        return Err("CRYPTO_OPEN: invalid encrypted project header".into());
    }
    let iter_start = PASS_MAGIC.len();
    let iterations = u32::from_le_bytes(
        blob[iter_start..iter_start + 4]
            .try_into()
            .map_err(|_| "CRYPTO_OPEN: malformed iteration field".to_string())?,
    );
    let salt_start = iter_start + 4;
    let salt: [u8; SALT_LEN] = blob[salt_start..salt_start + SALT_LEN]
        .try_into()
        .map_err(|_| "CRYPTO_OPEN: malformed salt field".to_string())?;
    let nonce_start = salt_start + SALT_LEN;
    let nonce = Nonce::try_from(&blob[nonce_start..nonce_start + NONCE_LEN])
        .map_err(|_| "CRYPTO_OPEN: malformed nonce field".to_string())?;
    let ciphertext = &blob[header_len..];
    let key = derive_key_pbkdf2(passphrase, &salt, iterations)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| "CRYPTO_OPEN: wrong passphrase or corrupted data".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_seal_open_round_trip_and_tamper_rejected() {
        let key = [0x42u8; 32];
        let pt = b"sensitive-kibo-project-payload";
        let ct = seal_bytes(&key, pt).expect("seal must succeed");
        assert_ne!(&ct, pt);
        assert_eq!(open_bytes(&key, &ct).expect("open must succeed"), pt);

        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(open_bytes(&key, &tampered).is_err());

        let wrong_key = [0x99u8; 32];
        assert!(open_bytes(&wrong_key, &ct).is_err());
    }

    #[test]
    fn passphrase_round_trip_and_wrong_passphrase_rejected() {
        let pt = b"{\"project\":\"secret-audit\"}";
        let blob = seal_with_passphrase_iterations("correct-horse-battery", pt, 2_000)
            .expect("seal must succeed");
        assert!(!blob.windows(pt.len()).any(|w| w == pt));
        assert_eq!(
            open_with_passphrase("correct-horse-battery", &blob).expect("open must succeed"),
            pt
        );
        assert!(open_with_passphrase("wrong-passphrase", &blob).is_err());
    }
}
