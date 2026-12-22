//! Encrypted provider secret storage for AI Agents.
//!
//! API keys are sealed with `ChaCha20-Poly1305` under a per-install 32-byte
//! master key stored via `core::private_files` (owner-only DACL / `0600`),
//! and returned wrapped in `Zeroizing<String>`.

use crate::core::{
    private_files,
    project_crypto::{open_bytes, seal_bytes},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{fs, path::Path};
use zeroize::Zeroizing;

const MASTER_KEY_FILE: &str = "vault.key";
const SEALED_PREFIX: &str = "kibo-vault-v1:";

/// A secret wrapper whose `Debug` output never reveals key material.
#[derive(Clone)]
pub struct RedactedSecret(Zeroizing<String>);

impl RedactedSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedactedSecret([REDACTED])")
    }
}

fn load_or_create_master_key(dir: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    private_files::ensure_directory(dir).map_err(|e| e.to_string())?;
    let key_path = dir.join(MASTER_KEY_FILE);
    if key_path.exists() {
        let raw = fs::read(&key_path).map_err(|e| e.to_string())?;
        if raw.len() != 32 {
            return Err("AGENT_VAULT: master key file has invalid length".into());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| "AGENT_VAULT: OS CSPRNG unavailable".to_string())?;
    private_files::write_bytes(&key_path, key.as_ref()).map_err(|e| e.to_string())?;
    Ok(key)
}

/// Seal a provider API key into a self-identifying string suitable for JSON storage.
pub fn save_provider_secret(vault_dir: &Path, secret: &str) -> Result<String, String> {
    if secret.is_empty() {
        return Ok(String::new());
    }
    let key = load_or_create_master_key(vault_dir)?;
    let sealed = seal_bytes(&key, secret.as_bytes())?;
    Ok(format!("{SEALED_PREFIX}{}", STANDARD.encode(sealed)))
}

/// Open a stored provider secret. Legacy plaintext values (without the
/// `kibo-vault-v1:` prefix) are returned as-is for one-way migration.
pub fn load_provider_secret(vault_dir: &Path, stored: &str) -> Result<Zeroizing<String>, String> {
    if stored.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }
    let Some(b64) = stored.strip_prefix(SEALED_PREFIX) else {
        return Ok(Zeroizing::new(stored.to_owned()));
    };
    let raw = STANDARD
        .decode(b64)
        .map_err(|_| "AGENT_VAULT: malformed base64 secret".to_string())?;
    let key = load_or_create_master_key(vault_dir)?;
    let plain = open_bytes(&key, &raw)?;
    let text = String::from_utf8(plain)
        .map_err(|_| "AGENT_VAULT: decrypted secret is not valid UTF-8".to_string())?;
    Ok(Zeroizing::new(text))
}

/// Returns `true` when `stored` uses the encrypted vault format.
pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(SEALED_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_api_key_is_never_stored_in_plaintext_and_redacts_on_debug() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = "sk-test-secret-12345";
        let sealed = save_provider_secret(dir.path(), secret).expect("seal secret");
        assert!(is_sealed(&sealed));
        assert!(!sealed.contains(secret));

        let record_path = dir.path().join("provider.json");
        let json = serde_json::json!({ "provider": "openai", "key": sealed }).to_string();
        fs::write(&record_path, &json).expect("write json");
        let disk = fs::read_to_string(&record_path).expect("read json");
        assert!(!disk.contains(secret));

        let loaded = load_provider_secret(dir.path(), &sealed).expect("open secret");
        assert_eq!(loaded.as_str(), secret);

        let redacted = RedactedSecret::new(secret);
        let dbg = format!("{redacted:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn legacy_plaintext_value_migrates_cleanly_on_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let legacy = "legacy-plain-key";
        let loaded = load_provider_secret(dir.path(), legacy).expect("read legacy");
        assert_eq!(loaded.as_str(), legacy);
        let resealed = save_provider_secret(dir.path(), &loaded).expect("reseal");
        assert!(is_sealed(&resealed));
        assert_eq!(
            load_provider_secret(dir.path(), &resealed).expect("reopen").as_str(),
            legacy
        );
    }
}
