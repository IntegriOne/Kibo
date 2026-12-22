//! Proxy CA management, leaf cache bounds and PKCS#12 metadata from proxy.CertificateAuthority.
//!
//! Keeps disk layout (`ca.p12`, legacy fallback rename, restricted permissions),
//! bounded leaf-context caching (`MAX_CACHED_CONTEXTS = 512`), PEM export, and
//! SPKI SHA-256 fingerprint computation in pure Rust while delegating RSA X.509
//! key generation and PKCS#12 encoding/decoding to [`CaCryptoBackend`].

use super::proxy_listener::{Cert, ProxyListener};
use crate::core::private_files;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_CACHED_CONTEXTS: usize = 4096;
pub const PASSWORD: &str = "opensuite";
pub const OLD_PASSWORD: &str = "opentrap";
pub const CA_SUBJECT: &str = "CN=Kibo Proxy CA, O=Kibo, OU=Certificate Authority";

#[derive(Clone, Debug)]
pub struct CaPair {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub subject: String,
    pub store_p12: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct MintedContext {
    pub key: String,
    pub cert_der: Vec<u8>,
}

pub trait CaCryptoBackend: Send + Sync {
    fn generate_ca(&self, password: &str) -> io::Result<CaPair>;
    fn read_files(&self, cert_path: &Path, key_path: &Path) -> io::Result<CaPair>;
    fn read_pkcs12(&self, store_path: &Path, password: &str) -> io::Result<CaPair>;
    fn encode_pkcs12(&self, pair: &CaPair, password: &str) -> io::Result<Vec<u8>>;
    fn mint_leaf(&self, ca: &CaPair, host: &str, mode: &ProxyListener) -> io::Result<Vec<u8>>;
}

#[derive(Default)]
pub struct NoopCaBackend;

impl CaCryptoBackend for NoopCaBackend {
    fn generate_ca(&self, _password: &str) -> io::Result<CaPair> {
        Ok(CaPair {
            cert_der: Vec::new(),
            key_der: Vec::new(),
            spki_der: Vec::new(),
            subject: CA_SUBJECT.to_string(),
            store_p12: Vec::new(),
        })
    }

    fn read_files(&self, cert_path: &Path, key_path: &Path) -> io::Result<CaPair> {
        let cert_der = fs::read(cert_path)?;
        let key_der = fs::read(key_path)?;
        Ok(CaPair {
            spki_der: cert_der.clone(),
            cert_der,
            key_der,
            subject: CA_SUBJECT.to_string(),
            store_p12: Vec::new(),
        })
    }

    fn read_pkcs12(&self, store_path: &Path, _password: &str) -> io::Result<CaPair> {
        let store_p12 = fs::read(store_path)?;
        Ok(CaPair {
            cert_der: store_p12.clone(),
            key_der: Vec::new(),
            spki_der: store_p12.clone(),
            subject: CA_SUBJECT.to_string(),
            store_p12,
        })
    }

    fn encode_pkcs12(&self, pair: &CaPair, _password: &str) -> io::Result<Vec<u8>> {
        if !pair.store_p12.is_empty() {
            Ok(pair.store_p12.clone())
        } else {
            Ok(pair.cert_der.clone())
        }
    }

    fn mint_leaf(&self, _ca: &CaPair, _host: &str, _mode: &ProxyListener) -> io::Result<Vec<u8>> {
        Ok(Vec::new())
    }
}

/// Real X.509/PKCS#12 CA crypto backend powered by `rcgen`, `p12-keystore`, and `x509-parser`.
#[derive(Default)]
pub struct RcgenCaBackend;

impl RcgenCaBackend {
    fn parse_cert_meta(cert_der: &[u8]) -> io::Result<(Vec<u8>, String)> {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert_der)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok((
            parsed.public_key().raw.to_vec(),
            parsed.subject().to_string(),
        ))
    }

    fn verify_ca_pair(cert_der: &[u8], key_der: &[u8]) -> io::Result<(Vec<u8>, String)> {
        let (rest, parsed) = x509_parser::parse_x509_certificate(cert_der)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if !rest.is_empty() || !parsed.is_ca() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "The certificate is not a CA certificate.",
            ));
        }
        let signing_key = rcgen::KeyPair::try_from(key_der)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if parsed.public_key().subject_public_key.data.as_ref() != signing_key.public_key_raw() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "The private key does not belong to the certificate.",
            ));
        }
        Self::parse_cert_meta(cert_der)
    }

    fn decode_pem_or_der(raw: &[u8], expected_label: &str) -> io::Result<Vec<u8>> {
        if raw.starts_with(b"-----BEGIN") {
            let (_, pem) = x509_parser::pem::parse_x509_pem(raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if !expected_label.is_empty() && !pem.label.contains(expected_label) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected PEM label {}", pem.label),
                ));
            }
            Ok(pem.contents)
        } else {
            Ok(raw.to_vec())
        }
    }
}

impl CaCryptoBackend for RcgenCaBackend {
    fn generate_ca(&self, password: &str) -> io::Result<CaPair> {
        let now = time::OffsetDateTime::now_utc();
        let mut root = rcgen::CertificateParams::default();
        root.distinguished_name = rcgen::DistinguishedName::new();
        root.distinguished_name
            .push(rcgen::DnType::CommonName, "Kibo Proxy CA");
        root.distinguished_name
            .push(rcgen::DnType::OrganizationName, "Kibo");
        root.distinguished_name.push(
            rcgen::DnType::OrganizationalUnitName,
            "Certificate Authority",
        );
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        root.not_before = now - time::Duration::minutes(5);
        root.not_after = now + time::Duration::days(3650);
        let key = rcgen::KeyPair::generate()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        let cert = root
            .self_signed(&key)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        let cert_der = cert.der().to_vec();
        let key_der = key.serialize_der();
        let (spki_der, subject) = Self::parse_cert_meta(&cert_der)?;
        let mut pair = CaPair {
            cert_der,
            key_der,
            spki_der,
            subject,
            store_p12: Vec::new(),
        };
        pair.store_p12 = self.encode_pkcs12(&pair, password)?;
        Ok(pair)
    }

    fn read_files(&self, cert_path: &Path, key_path: &Path) -> io::Result<CaPair> {
        let cert_der = Self::decode_pem_or_der(&fs::read(cert_path)?, "CERTIFICATE")?;
        let key_der = Self::decode_pem_or_der(&fs::read(key_path)?, "PRIVATE KEY")?;
        let (spki_der, subject) = Self::verify_ca_pair(&cert_der, &key_der)?;
        Ok(CaPair {
            cert_der,
            key_der,
            spki_der,
            subject,
            store_p12: Vec::new(),
        })
    }

    fn read_pkcs12(&self, store_path: &Path, password: &str) -> io::Result<CaPair> {
        let store_p12 = fs::read(store_path)?;
        let ks = p12_keystore::KeyStore::from_pkcs12(
            &store_p12,
            password,
            p12_keystore::Pkcs12ImportPolicy::Strict,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let chain = ks
            .entries()
            .find_map(|(_, entry)| match entry {
                p12_keystore::KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
                _ => None,
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CA key chain"))?;
        let cert = chain
            .certs()
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CA certificate"))?;
        let cert_der = cert.as_der().to_vec();
        let key_der = chain.key().as_der().to_vec();
        let (spki_der, subject) = Self::verify_ca_pair(&cert_der, &key_der)?;
        Ok(CaPair {
            cert_der,
            key_der,
            spki_der,
            subject,
            store_p12,
        })
    }

    fn encode_pkcs12(&self, pair: &CaPair, password: &str) -> io::Result<Vec<u8>> {
        let mut store = p12_keystore::KeyStore::new();
        store.add_entry(
            "opensuite-ca",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(p12_keystore::PrivateKeyChain::new(
                "opensuite-ca",
                p12_keystore::PrivateKey::from_der(&pair.key_der)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
                [p12_keystore::Certificate::from_der(&pair.cert_der)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?],
            )),
        );
        store
            .writer(password)
            .write()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }

    fn mint_leaf(&self, ca: &CaPair, host: &str, mode: &ProxyListener) -> io::Result<Vec<u8>> {
        let target = match mode.cert {
            Cert::SpecificHostname if !mode.cert_hostname.trim().is_empty() => {
                mode.cert_hostname.trim()
            }
            _ => host.trim().trim_start_matches('[').trim_end_matches(']'),
        };
        let target = if target.is_empty() {
            "localhost"
        } else {
            target
        };
        let mut params = rcgen::CertificateParams::new(vec![target.to_string()])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let now = time::OffsetDateTime::now_utc();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, target);
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(365);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = rcgen::KeyPair::generate()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        let leaf = if mode.cert == Cert::SelfSigned {
            params
                .self_signed(&leaf_key)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        } else {
            let ca_key = rcgen::KeyPair::try_from(ca.key_der.as_slice())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let issuer = super::local_listener::issuer_from_ca_der(&ca.cert_der, ca_key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            params
                .signed_by(&leaf_key, &issuer)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        };
        Ok(leaf.der().to_vec())
    }
}

pub struct CertificateAuthority {
    store_path: PathBuf,
    store_secret: zeroize::Zeroizing<String>,
    set_aside: Option<PathBuf>,
    backend: Arc<dyn CaCryptoBackend>,
    state: Mutex<AuthorityState>,
}

struct AuthorityState {
    pair: CaPair,
    cache: HashMap<String, Vec<u8>>,
    cache_order: VecDeque<String>,
}

impl CertificateAuthority {
    pub fn open(dir: &Path, backend: Arc<dyn CaCryptoBackend>) -> io::Result<Self> {
        private_files::ensure_directory(dir)?;
        let store_path = dir.join("ca.p12");
        let store_secret = load_or_create_store_secret(dir)?;
        let mut set_aside = None;

        let pair = if !store_path.exists() {
            let created = backend.generate_ca(&store_secret)?;
            write_private_store(&store_path, &created.store_p12)?;
            created
        } else {
            match load_existing(&store_path, &store_secret, &*backend) {
                Ok((loaded, used_legacy_password)) => {
                    if used_legacy_password {
                        let rewrapped = backend.encode_pkcs12(&loaded, &store_secret)?;
                        write_private_store(&store_path, &rewrapped)?;
                    } else {
                        private_files::restrict_file(&store_path)?;
                    }
                    loaded
                }
                Err(_) => {
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis();
                    let aside = store_path.with_file_name(format!("ca.p12.unreadable-{now_ms}"));
                    fs::rename(&store_path, &aside)?;
                    set_aside = Some(aside);
                    let created = backend.generate_ca(&store_secret)?;
                    write_private_store(&store_path, &created.store_p12)?;
                    created
                }
            }
        };

        Ok(Self {
            store_path,
            store_secret,
            set_aside,
            backend,
            state: Mutex::new(AuthorityState {
                pair,
                cache: HashMap::new(),
                cache_order: VecDeque::new(),
            }),
        })
    }

    pub fn offline(dir: impl Into<PathBuf>, backend: Arc<dyn CaCryptoBackend>) -> Self {
        Self {
            store_path: dir.into().join("ca.p12"),
            store_secret: zeroize::Zeroizing::new(PASSWORD.to_owned()),
            set_aside: None,
            backend,
            state: Mutex::new(AuthorityState {
                pair: CaPair {
                    cert_der: Vec::new(),
                    key_der: Vec::new(),
                    spki_der: Vec::new(),
                    subject: CA_SUBJECT.to_string(),
                    store_p12: Vec::new(),
                },
                cache: HashMap::new(),
                cache_order: VecDeque::new(),
            }),
        }
    }

    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    pub fn set_aside(&self) -> Option<&Path> {
        self.set_aside.as_deref()
    }

    pub fn adopt(&self, pair: CaPair) -> io::Result<()> {
        let store_bytes = self.backend.encode_pkcs12(&pair, &self.store_secret)?;
        write_private_store(&self.store_path, &store_bytes)?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.pair = CaPair {
            store_p12: store_bytes,
            ..pair
        };
        guard.cache.clear();
        guard.cache_order.clear();
        Ok(())
    }

    pub fn ca_certificate_der(&self) -> Vec<u8> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pair
            .cert_der
            .clone()
    }

    pub fn ca_key_der(&self) -> Vec<u8> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pair
            .key_der
            .clone()
    }

    pub fn store_bytes(&self, password: &str) -> io::Result<Vec<u8>> {
        let pair = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pair
            .clone();
        self.backend.encode_pkcs12(&pair, password)
    }

    pub fn spki_fingerprint(&self) -> String {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let hash = Sha256::digest(&guard.pair.spki_der);
        STANDARD.encode(hash)
    }

    pub fn ca_certificate_pem(&self) -> String {
        let der = self.ca_certificate_der();
        let b64 = STANDARD.encode(der);
        let wrapped: String = b64
            .as_bytes()
            .chunks(64)
            .filter_map(|c| std::str::from_utf8(c).ok())
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----\n")
    }

    pub fn context_for(&self, host: &str, listener: Option<&ProxyListener>) -> io::Result<Vec<u8>> {
        let key = cache_key(host, listener);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.cache.get(&key) {
            return Ok(cached.clone());
        }
        let default_cfg = ProxyListener::default();
        let cfg = listener.unwrap_or(&default_cfg);
        let minted = self.backend.mint_leaf(&guard.pair, host, cfg)?;
        guard.cache.insert(key.clone(), minted.clone());
        guard.cache_order.push_back(key);
        while guard.cache_order.len() > MAX_CACHED_CONTEXTS {
            if let Some(evicted) = guard.cache_order.pop_front() {
                guard.cache.remove(&evicted);
            }
        }
        Ok(minted)
    }
}

pub fn cache_key(host: &str, cfg: Option<&ProxyListener>) -> String {
    let Some(cfg) = cfg else {
        return format!("per-host\0{host}");
    };
    match cfg.cert {
        Cert::SelfSigned => "self-signed".to_string(),
        Cert::SpecificHostname => {
            if cfg.cert_hostname.trim().is_empty() {
                format!("specific\0{host}")
            } else {
                format!("specific\0{}", cfg.cert_hostname)
            }
        }
        Cert::Custom => format!("custom\0{}", cfg.cert_file),
        Cert::PerHost => format!("per-host\0{host}"),
    }
}

fn load_or_create_store_secret(dir: &Path) -> io::Result<zeroize::Zeroizing<String>> {
    let secret_path = dir.join("ca.secret");
    if secret_path.exists() {
        private_files::restrict_file(&secret_path)?;
        let raw = fs::read_to_string(&secret_path)?;
        let trimmed = raw.trim();
        if trimmed.len() >= 32 {
            return Ok(zeroize::Zeroizing::new(trimmed.to_owned()));
        }
    }
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy)
        .map_err(|err| io::Error::new(io::ErrorKind::Other, format!("OS CSPRNG unavailable: {err}")))?;
    let secret = zeroize::Zeroizing::new(hex::encode(entropy));
    private_files::write_bytes(&secret_path, secret.as_bytes())?;
    Ok(secret)
}

fn load_existing(
    path: &Path,
    store_secret: &str,
    backend: &dyn CaCryptoBackend,
) -> io::Result<(CaPair, bool)> {
    if let Ok(pair) = backend.read_pkcs12(path, store_secret) {
        return Ok((pair, false));
    }
    for legacy_password in [PASSWORD, OLD_PASSWORD] {
        if let Ok(legacy) = backend.read_pkcs12(path, legacy_password) {
            return Ok((legacy, true));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "could not decrypt CA keystore with install secret or legacy passwords",
    ))
}

fn write_private_store(path: &Path, data: &[u8]) -> io::Result<()> {
    let fresh = path.with_file_name("ca.p12.new");
    private_files::write_bytes(&fresh, data)?;
    fs::rename(&fresh, path)?;
    private_files::restrict_file(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_isolation_recovery_legacy_migration_and_import_validation() {
        let backend = Arc::new(RcgenCaBackend);
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();

        // Two fresh installations never share a CA key.
        let ca_a = CertificateAuthority::open(dir_a.path(), backend.clone()).unwrap();
        let ca_b = CertificateAuthority::open(dir_b.path(), backend.clone()).unwrap();
        assert_ne!(ca_a.spki_fingerprint(), ca_b.spki_fingerprint());
        assert_ne!(ca_a.ca_key_der(), ca_b.ca_key_der());
        // Fresh stores must never be decryptable with legacy static passwords.
        assert!(backend.read_pkcs12(ca_a.store_path(), PASSWORD).is_err());
        assert!(backend.read_pkcs12(ca_a.store_path(), OLD_PASSWORD).is_err());

        // Existing authority is reused, not replaced.
        let reopened = CertificateAuthority::open(dir_a.path(), backend.clone()).unwrap();
        assert_eq!(reopened.spki_fingerprint(), ca_a.spki_fingerprint());

        // Legacy opentrap-protected keystore opens and re-locks under per-install secret.
        let dir_legacy = tempfile::tempdir().unwrap();
        let legacy_ca = CertificateAuthority::open(dir_legacy.path(), backend.clone()).unwrap();
        let legacy_fp = legacy_ca.spki_fingerprint();
        let legacy_store = legacy_ca.store_bytes(OLD_PASSWORD).unwrap();
        write_private_store(legacy_ca.store_path(), &legacy_store).unwrap();
        let migrated = CertificateAuthority::open(dir_legacy.path(), backend.clone()).unwrap();
        assert_eq!(migrated.spki_fingerprint(), legacy_fp);
        let install_secret = fs::read_to_string(dir_legacy.path().join("ca.secret")).unwrap();
        assert!(backend.read_pkcs12(migrated.store_path(), install_secret.trim()).is_ok());
        assert!(backend.read_pkcs12(migrated.store_path(), PASSWORD).is_err());
        assert!(backend.read_pkcs12(migrated.store_path(), OLD_PASSWORD).is_err());

        // Unreadable store is set aside cleanly and replaced with a usable CA.
        fs::write(
            dir_legacy.path().join("ca.p12"),
            legacy_ca.ca_certificate_der(),
        )
        .unwrap();
        let recovered = CertificateAuthority::open(dir_legacy.path(), backend.clone()).unwrap();
        assert!(recovered.set_aside().is_some_and(|p| p.exists()));
        assert_ne!(recovered.spki_fingerprint(), legacy_fp);
        let steady = CertificateAuthority::open(dir_legacy.path(), backend.clone()).unwrap();
        assert!(steady.set_aside().is_none());
        assert_eq!(steady.spki_fingerprint(), recovered.spki_fingerprint());

        // Wrong imports are refused and previous authority stays intact.
        let cert_path = dir_a.path().join("c.der");
        let key_path = dir_a.path().join("k.der");
        let wrong_key = dir_a.path().join("wrong.der");
        let p12_path = dir_a.path().join("s.p12");
        fs::write(&cert_path, ca_b.ca_certificate_der()).unwrap();
        fs::write(&key_path, ca_b.ca_key_der()).unwrap();
        fs::write(&wrong_key, ca_a.ca_key_der()).unwrap();
        fs::write(&p12_path, ca_b.store_bytes("secret").unwrap()).unwrap();

        assert!(backend.read_pkcs12(&cert_path, "x").is_err());
        assert!(backend.read_files(&cert_path, &wrong_key).is_err());
        assert!(backend.read_pkcs12(&p12_path, "wrong").is_err());
        assert!(backend.read_files(&key_path, &cert_path).is_err());
        let leaf_only = backend
            .mint_leaf(
                &CaPair {
                    cert_der: ca_b.ca_certificate_der(),
                    key_der: ca_b.ca_key_der(),
                    spki_der: Vec::new(),
                    subject: CA_SUBJECT.to_string(),
                    store_p12: Vec::new(),
                },
                "leaf.test",
                &ProxyListener::default(),
            )
            .unwrap();
        let leaf_path = dir_a.path().join("leaf.der");
        fs::write(&leaf_path, leaf_only).unwrap();
        assert!(backend.read_files(&leaf_path, &key_path).is_err());
        assert_eq!(
            CertificateAuthority::open(dir_a.path(), backend.clone())
                .unwrap()
                .spki_fingerprint(),
            ca_a.spki_fingerprint()
        );

        // Cache key reflects certificate mode as well as host.
        let per_host = ProxyListener::default();
        let self_signed = ProxyListener {
            cert: Cert::SelfSigned,
            ..ProxyListener::default()
        };
        assert_ne!(
            cache_key("example.com", Some(&per_host)),
            cache_key("example.com", Some(&self_signed))
        );
    }
}
