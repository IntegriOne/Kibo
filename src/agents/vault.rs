//! Encrypted provider secret storage for AI Agents.
//!
//! API keys are sealed with `ChaCha20-Poly1305` under a per-install 32-byte
//! master key stored in the OS keyring (`keyring` crate: Windows Credential
//! Manager / macOS Keychain / Linux Secret Service), falling back to an
//! owner-only `vault.key` file (`core::private_files`) when the OS keyring is
//! unavailable. Decrypted keys are returned wrapped in `Zeroizing<String>`.

use crate::core::{
    private_files,
    project_crypto::{open_bytes, seal_bytes},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};
use zeroize::Zeroizing;

const MASTER_KEY_FILE: &str = "vault.key";
const SEALED_PREFIX: &str = "kibo-vault-v1:";
const KEYRING_SERVICE: &str = "com.kibo.app";
const KEYRING_ACCOUNT: &str = "vault_master_key";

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

trait KeyringBackend {
    fn get(&self) -> Result<Option<Zeroizing<String>>, String>;
    fn set(&self, secret: &str) -> Result<(), String>;
}

#[cfg_attr(test, allow(dead_code))]
struct OsKeyring;

impl KeyringBackend for OsKeyring {
    fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
            .map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(Zeroizing::new(pw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn set(&self, secret: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
            .map_err(|e| e.to_string())?;
        entry.set_password(secret).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
struct UnavailableKeyring;

#[cfg(test)]
impl KeyringBackend for UnavailableKeyring {
    fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
        Err("test keyring disabled".into())
    }

    fn set(&self, _secret: &str) -> Result<(), String> {
        Err("test keyring disabled".into())
    }
}

fn decode_master_key(encoded: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = Zeroizing::new(
        STANDARD
            .decode(encoded.trim().as_bytes())
            .map_err(|_| "AGENT_VAULT: malformed keyring master key".to_string())?,
    );
    if raw.len() != 32 {
        return Err("AGENT_VAULT: keyring master key has invalid length".into());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    Ok(key)
}

fn read_disk_master_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = Zeroizing::new(fs::read(key_path).map_err(|e| e.to_string())?);
    if raw.len() != 32 {
        return Err("AGENT_VAULT: master key file has invalid length".into());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    Ok(key)
}

fn load_or_create_master_key_with(
    dir: &Path,
    keyring: &dyn KeyringBackend,
) -> Result<Zeroizing<[u8; 32]>, String> {
    private_files::ensure_directory(dir).map_err(|e| e.to_string())?;
    let key_path = dir.join(MASTER_KEY_FILE);

    match keyring.get() {
        Ok(Some(encoded)) => {
            let key = decode_master_key(&encoded)?;
            if key_path.exists() {
                let _ = fs::remove_file(&key_path);
            }
            return Ok(key);
        }
        Ok(None) => {
            let key = if key_path.exists() {
                read_disk_master_key(&key_path)?
            } else {
                let mut fresh = Zeroizing::new([0u8; 32]);
                getrandom::fill(fresh.as_mut())
                    .map_err(|_| "AGENT_VAULT: OS CSPRNG unavailable".to_string())?;
                fresh
            };
            let encoded = Zeroizing::new(STANDARD.encode(key.as_ref()));
            if keyring.set(&encoded).is_ok() {
                if key_path.exists() {
                    let _ = fs::remove_file(&key_path);
                }
                return Ok(key);
            }
            if !key_path.exists() {
                private_files::write_bytes(&key_path, key.as_ref()).map_err(|e| e.to_string())?;
            }
            return Ok(key);
        }
        Err(_) => {}
    }

    if key_path.exists() {
        return read_disk_master_key(&key_path);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| "AGENT_VAULT: OS CSPRNG unavailable".to_string())?;
    private_files::write_bytes(&key_path, key.as_ref()).map_err(|e| e.to_string())?;
    Ok(key)
}

fn load_or_create_master_key(dir: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    if cfg!(test) {
        #[cfg(test)]
        return load_or_create_master_key_with(dir, &UnavailableKeyring);
    }
    static KEY_CACHE: OnceLock<Mutex<HashMap<PathBuf, Zeroizing<[u8; 32]>>>> = OnceLock::new();
    let cache = KEY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(dir)
    {
        return Ok(cached.clone());
    }
    let key = load_or_create_master_key_with(dir, &OsKeyring)?;
    if let Ok(mut guard) = cache.lock() {
        guard.insert(dir.to_path_buf(), key.clone());
    }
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

    struct MockKeyring {
        slot: Mutex<Option<String>>,
    }

    impl MockKeyring {
        fn new() -> Self {
            Self {
                slot: Mutex::new(None),
            }
        }
    }

    impl KeyringBackend for MockKeyring {
        fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
            Ok(self
                .slot
                .lock()
                .expect("lock mock keyring")
                .clone()
                .map(Zeroizing::new))
        }

        fn set(&self, secret: &str) -> Result<(), String> {
            *self.slot.lock().expect("lock mock keyring") = Some(secret.to_owned());
            Ok(())
        }
    }

    #[test]
    fn keyring_stores_master_key_without_writing_vault_key_to_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let keyring = MockKeyring::new();
        let k1 = load_or_create_master_key_with(dir.path(), &keyring).expect("create key");
        assert!(!dir.path().join(MASTER_KEY_FILE).exists());
        assert!(keyring.slot.lock().unwrap().is_some());

        let k2 = load_or_create_master_key_with(dir.path(), &keyring).expect("reload key");
        assert_eq!(k1.as_ref(), k2.as_ref());
    }

    #[test]
    fn existing_disk_vault_key_migrates_into_keyring_and_removes_disk_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let disk_key = load_or_create_master_key_with(dir.path(), &UnavailableKeyring)
            .expect("create fallback key");
        let key_path = dir.path().join(MASTER_KEY_FILE);
        assert!(key_path.exists());

        let keyring = MockKeyring::new();
        let migrated = load_or_create_master_key_with(dir.path(), &keyring).expect("migrate key");
        assert_eq!(disk_key.as_ref(), migrated.as_ref());
        assert!(!key_path.exists());
        assert!(keyring.slot.lock().unwrap().is_some());
    }
}
