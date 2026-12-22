//! User-owned application profiles for LoginStore.
//! The Rust library is separate from legacy properties files. The host
//! supplies the profile key and never stores it in this directory.
use crate::core::private_files;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAGIC: &[u8] = b"OSL1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_FILE: usize = 64 << 20;

/// Deliberately omit Debug and Clone for fields that may contain private data.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Profile {
    Credentials {
        label: String,
        username: String,
        password: String,
    },
    Recorded {
        label: String,
        script: String,
        #[serde(rename = "statusUrl")]
        status_url: String,
        #[serde(rename = "confirmationText")]
        confirmation_text: String,
    },
}

impl Profile {
    pub fn label(&self) -> &str {
        match self {
            Self::Credentials { label, .. } | Self::Recorded { label, .. } => label,
        }
    }
}

pub struct LoginStore {
    directory: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Cannot verify the saved application profile",
    )
}

impl LoginStore {
    pub fn for_home(home: &Path, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            directory: home.join(".kibo").join("library").join("login-rust"),
            key,
        }
    }

    fn path(&self, label: &str) -> io::Result<PathBuf> {
        if label.trim().is_empty() || label.len() > 120 || label.chars().any(char::is_control) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid profile label",
            ));
        }
        // Reversible filenames avoid collisions between punctuation, different
        // Unicode labels and case variants on case-insensitive filesystems.
        Ok(self
            .directory
            .join(format!("{}.osl", hex::encode(label.as_bytes()))))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.key).into())
    }

    pub fn save(&mut self, profile: &Profile) -> io::Result<()> {
        let label = profile.label();
        let path = self.path(label)?;
        let plain = Zeroizing::new(serde_json::to_vec(profile).map_err(|_| invalid())?);
        if plain.len() > MAX_FILE - MAGIC.len() - NONCE_LEN - TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Profile exceeds 64 MiB",
            ));
        }
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce)
            .map_err(|_| io::Error::other("Profile randomness unavailable"))?;
        let encrypted = self
            .cipher()
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain.as_slice(),
                    aad: label.as_bytes(),
                },
            )
            .map_err(|_| invalid())?;
        let mut output = Vec::with_capacity(MAGIC.len() + NONCE_LEN + encrypted.len());
        output.extend_from_slice(MAGIC);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&encrypted);
        private_files::ensure_directory(&self.directory)?;
        private_files::write_bytes(&path, &output)
    }

    fn present(&self) -> io::Result<bool> {
        match fs::symlink_metadata(&self.directory) {
            Ok(meta) if meta.is_dir() => Ok(true),
            Ok(_) => Err(invalid()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Labels are visible in the directory index. No decryption is required to list them.
    pub fn names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        if !self.present()? {
            return Ok(names);
        }
        for item in fs::read_dir(&self.directory)? {
            let item = item?;
            if !item.file_type()?.is_file() {
                continue;
            }
            let name = item.file_name();
            let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".osl")) else {
                continue;
            };
            let Some(label) = hex::decode(stem)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
            else {
                continue;
            };
            if self.path(&label).is_ok_and(|path| path == item.path()) {
                names.push(label);
            }
        }
        names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        Ok(names)
    }

    pub fn load(&self, label: &str) -> io::Result<Option<Profile>> {
        let path = self.path(label)?;
        if !self.present()? {
            return Ok(None);
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() <= MAX_FILE as u64 => {}
            Ok(_) => return Err(invalid()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
        let mut bytes = Vec::new();
        fs::File::open(path)?
            .take(MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE {
            return Err(invalid());
        }
        let data = bytes.strip_prefix(MAGIC).ok_or_else(invalid)?;
        if data.len() < NONCE_LEN + TAG_LEN {
            return Err(invalid());
        }
        let (nonce, encrypted) = data.split_at(NONCE_LEN);
        let nonce = XNonce::try_from(nonce).map_err(|_| invalid())?;
        let plain = Zeroizing::new(
            self.cipher()
                .decrypt(
                    &nonce,
                    Payload {
                        msg: encrypted,
                        aad: label.as_bytes(),
                    },
                )
                .map_err(|_| invalid())?,
        );
        let profile: Profile = serde_json::from_slice(&plain).map_err(|_| invalid())?;
        if profile.label() != label {
            return Err(invalid());
        }
        Ok(Some(profile))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_store_roundtrips_synthetic_unicode_profiles_and_rejects_tampered_envelopes() {
        let dir = tempfile::tempdir().unwrap();
        let key = Zeroizing::new([0x42u8; 32]);
        let mut store = LoginStore::for_home(dir.path(), key.clone());

        // Missing profile returns Ok(None)
        assert!(store.load("missing").unwrap().is_none());

        // Case/Unicode collision safety + roundtrip
        let p1 = Profile::Credentials {
            label: "App-Alpha".into(),
            username: "u1".into(),
            password: "synthetic-pw-1".into(),
        };
        let p2 = Profile::Credentials {
            label: "app-alpha".into(),
            username: "u2".into(),
            password: "synthetic-pw-2".into(),
        };
        store.save(&p1).unwrap();
        store.save(&p2).unwrap();
        match store.load("App-Alpha").unwrap().unwrap() {
            Profile::Credentials { ref username, .. } => assert_eq!(username, "u1"),
            _ => panic!("unexpected variant"),
        }
        match store.load("app-alpha").unwrap().unwrap() {
            Profile::Credentials { ref username, .. } => assert_eq!(username, "u2"),
            _ => panic!("unexpected variant"),
        }

        // Control chars or >120 bytes rejected
        assert!(store.load("bad\nlabel").is_err());
        assert!(store.load(&"a".repeat(121)).is_err());

        // Malformed envelope rejected
        let p_path = store.path("App-Alpha").unwrap();
        fs::write(&p_path, b"BADMAGIC").unwrap();
        assert!(store.load("App-Alpha").is_err());
    }
}
