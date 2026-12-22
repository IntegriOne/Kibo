//! Certificate authority and dynamic per-host leaf certificate minting for proxy TLS interception.
use super::{Cert, ProxyListener, Result};
use crate::core::private_files;
use base64::{Engine, engine::general_purpose::STANDARD};
use p12_keystore::{
    Certificate as P12Cert, KeyStore, KeyStoreEntry, Pkcs12ImportPolicy, PrivateKey,
    PrivateKeyChain,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
    version,
};
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};
use zeroize::Zeroizing;

pub const CA_PASSWORD: &str = "opensuite";
pub const LEGACY_CA_PASSWORD: &str = "opentrap";
const MAX_CACHED_CERTS: usize = 4096;

struct LeafCache {
    certs: HashMap<String, (Arc<rcgen::Certificate>, Arc<CertifiedKey>)>,
    order: VecDeque<String>,
}

impl Default for LeafCache {
    fn default() -> Self {
        Self {
            certs: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

#[derive(Clone)]
pub struct Identity(Arc<IdentityInner>);

struct IdentityInner {
    ca_der: Vec<u8>,
    ca_pem: String,
    ca_key_der: Zeroizing<Vec<u8>>,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    leaf_key_der: Zeroizing<Vec<u8>>,
    local: Endpoint,
    dns: Endpoint,
    ip: Endpoint,
    ipv6: Endpoint,
    independent: Arc<Endpoint>,
    cache: Mutex<LeafCache>,
}

struct Endpoint {
    certificate: Arc<rcgen::Certificate>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl Endpoint {
    fn new(names: &[&str], issuer: Option<&Issuer<'_, KeyPair>>) -> Result<Self> {
        let key = KeyPair::generate()?;
        Self::with_key(names, &key, issuer)
    }

    fn with_key(
        names: &[&str],
        key: &KeyPair,
        issuer: Option<&Issuer<'_, KeyPair>>,
    ) -> Result<Self> {
        let now = OffsetDateTime::now_utc();
        let mut params =
            CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, names[0]);
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(365);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = match issuer {
            Some(issuer) => params.signed_by(key, issuer)?,
            None => params.self_signed(key)?,
        };
        Ok(Self {
            certificate: Arc::new(certificate),
            key: key.serialize_der().into(),
        })
    }
}

pub(super) fn fingerprint(der: &[u8]) -> String {
    hex::encode_upper(Sha256::digest(der))
}

pub fn spki_fingerprint_der(der: &[u8]) -> Result<String> {
    let (_, cert) = parse_x509_certificate(der)?;
    Ok(STANDARD.encode(Sha256::digest(cert.public_key().raw)))
}

pub fn default_ca_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".kibo").join("ca")
}

fn clean_host(raw: &str) -> String {
    let h = raw.trim();
    if let Some(stripped) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        stripped.to_string()
    } else {
        h.to_string()
    }
}

pub(crate) fn issuer_from_ca_der(
    ca_der: &[u8],
    signing_key: KeyPair,
) -> std::result::Result<Issuer<'static, KeyPair>, String> {
    use x509_parser::extensions::ParsedExtension;
    let (_, x509) = parse_x509_certificate(ca_der)
        .map_err(|e| format!("failed to parse CA certificate: {e}"))?;
    let mut dn = DistinguishedName::new();
    for rdn in x509.subject().iter() {
        for attr in rdn.iter() {
            let Ok(value) = attr.as_str() else {
                continue;
            };
            let oid: Vec<u64> = attr
                .attr_type()
                .iter()
                .map(|it| it.collect())
                .unwrap_or_default();
            let dn_type = match oid.as_slice() {
                [2, 5, 4, 3] => DnType::CommonName,
                [2, 5, 4, 6] => DnType::CountryName,
                [2, 5, 4, 7] => DnType::LocalityName,
                [2, 5, 4, 8] => DnType::StateOrProvinceName,
                [2, 5, 4, 10] => DnType::OrganizationName,
                [2, 5, 4, 11] => DnType::OrganizationalUnitName,
                _ => DnType::CustomDnType(oid),
            };
            dn.push(dn_type, value);
        }
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    for ext in x509.extensions() {
        if let ParsedExtension::SubjectKeyIdentifier(ski) = ext.parsed_extension() {
            params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(ski.0.to_vec());
            break;
        }
    }
    Ok(Issuer::new(params, signing_key))
}

fn encode_ca_p12(cert_der: &[u8], key_der: &[u8], password: &str) -> Result<Vec<u8>> {
    let mut store = KeyStore::new();
    store.add_entry(
        "opensuite-ca",
        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
            "opensuite-ca",
            PrivateKey::from_der(key_der).map_err(|e| format!("invalid CA key: {e}"))?,
            [P12Cert::from_der(cert_der).map_err(|e| format!("invalid CA cert: {e}"))?],
        )),
    );
    store
        .writer(password)
        .write()
        .map_err(|e| format!("failed to encode CA PKCS#12: {e}").into())
}

fn encode_cert_pem(ca_der: &[u8]) -> String {
    let b64 = STANDARD.encode(ca_der);
    let wrapped = b64
        .as_bytes()
        .chunks(64)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----\n")
}

pub(super) fn parse_tls_protocols(
    raw: &str,
) -> Result<&'static [&'static tokio_rustls::rustls::SupportedProtocolVersion]> {
    static TLS_BOTH: &[&tokio_rustls::rustls::SupportedProtocolVersion] =
        &[&version::TLS13, &version::TLS12];
    static TLS_13: &[&tokio_rustls::rustls::SupportedProtocolVersion] = &[&version::TLS13];
    static TLS_12: &[&tokio_rustls::rustls::SupportedProtocolVersion] = &[&version::TLS12];

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(TLS_BOTH);
    }
    let mut tls12 = false;
    let mut tls13 = false;
    for part in trimmed.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            return Err("Select a supported TLS protocol".into());
        }
        match token.as_str() {
            "tls 1.2" | "tlsv1.2" | "tls1.2" => tls12 = true,
            "tls 1.3" | "tlsv1.3" | "tls1.3" => tls13 = true,
            _ => {
                let words: Vec<&str> = token.split_ascii_whitespace().collect();
                if words.len() < 2 {
                    return Err("Select a supported TLS protocol".into());
                }
                for word in words {
                    match word {
                        "tlsv1.2" | "tls1.2" => tls12 = true,
                        "tlsv1.3" | "tls1.3" => tls13 = true,
                        _ => return Err("Select a supported TLS protocol".into()),
                    }
                }
            }
        }
    }
    match (tls13, tls12) {
        (true, true) => Ok(TLS_BOTH),
        (true, false) => Ok(TLS_13),
        (false, true) => Ok(TLS_12),
        (false, false) => Err("Select a supported TLS protocol".into()),
    }
}

fn write_private_ca(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        private_files::ensure_directory(parent)?;
    }
    let stem = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ca.p12");
    let fresh = path.with_file_name(format!("{stem}.new.{}", std::process::id()));
    private_files::write_bytes(&fresh, bytes)?;
    fs::rename(&fresh, path)?;
    private_files::restrict_file(path)?;
    Ok(())
}

impl Identity {
    /// Generate an ephemeral in-memory CA and leaf signing material.
    pub fn generate() -> Result<Self> {
        Self::with_fresh_ca(Arc::new(Endpoint::new(
            &["localhost", "127.0.0.1", "::1"],
            None,
        )?))
    }

    /// Load `~/.kibo/ca/ca.p12` (or custom directory), generating and persisting one on first run.
    pub fn open_or_generate(dir: &Path) -> Result<Self> {
        private_files::ensure_directory(dir)?;
        let store_path = dir.join("ca.p12");
        if store_path.try_exists()? {
            let raw = fs::read(&store_path)?;
            if let Ok(loaded) = Self::from_pkcs12(&raw, CA_PASSWORD) {
                let _ = private_files::restrict_file(&store_path);
                return Ok(loaded);
            }
            if let Ok(loaded) = Self::from_pkcs12(&raw, LEGACY_CA_PASSWORD) {
                let rewrapped = loaded.export_pkcs12(CA_PASSWORD)?;
                write_private_ca(&store_path, &rewrapped)?;
                return Ok(loaded);
            }
            // A browser may already trust this CA. Only an explicit import
            // or regeneration should replace its key.
            return Err("Cannot load ca.p12. The original CA was left unchanged.".into());
        }
        let created = Self::generate()?;
        created.persist_to(dir)?;
        Ok(created)
    }

    /// Import an existing CA certificate + private key from a PKCS#12 file.
    pub fn from_pkcs12(bytes: &[u8], password: &str) -> Result<Self> {
        if bytes.len() > 4 * 1024 * 1024 {
            return Err("CA PKCS#12 file exceeds 4 MiB.".into());
        }
        let store = KeyStore::from_pkcs12(bytes, password, Pkcs12ImportPolicy::Strict)
            .map_err(|_| "Could not open CA PKCS#12 file. Check the file and password.")?;
        let chain = store
            .entries()
            .find_map(|(_, entry)| match entry {
                KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
                _ => None,
            })
            .ok_or("No CA certificate and private key found in PKCS#12.")?;
        let ca_cert = chain.certs().first().ok_or("Missing CA certificate.")?;
        let ca_der = ca_cert.as_der().to_vec();
        let (rest, parsed) = parse_x509_certificate(&ca_der)?;
        if !rest.is_empty() || !parsed.is_ca() {
            return Err("Selected PKCS#12 certificate is not a CA certificate.".into());
        }
        let ca_key_der = Zeroizing::new(chain.key().as_der().to_vec());
        let signing_key = KeyPair::try_from(ca_key_der.as_slice())
            .map_err(|e| format!("Unsupported CA private key: {e}"))?;
        if parsed.public_key().subject_public_key.data.as_ref() != signing_key.public_key_raw() {
            return Err("The CA certificate does not match the signing key.".into());
        }
        let issuer = issuer_from_ca_der(&ca_der, signing_key)
            .map_err(|e| format!("Could not initialize CA issuer: {e}"))?;
        let ca_pem = encode_cert_pem(&ca_der);
        let independent = Arc::new(Endpoint::new(&["localhost", "127.0.0.1", "::1"], None)?);
        Self::finish(ca_der, ca_pem, ca_key_der, issuer, independent)
    }

    /// Import an existing CA certificate (DER or PEM) and private key (DER or PEM PKCS#8).
    pub fn from_cert_and_key_bytes(cert_bytes: &[u8], key_bytes: &[u8]) -> Result<Self> {
        if cert_bytes.len() > 1024 * 1024 || key_bytes.len() > 1024 * 1024 {
            return Err("CA certificate or private key file exceeds 1 MiB.".into());
        }
        let cert_trimmed = cert_bytes.trim_ascii_start();
        let ca_der = if cert_trimmed.starts_with(b"-----BEGIN") {
            let (rest, parsed) =
                parse_x509_pem(cert_trimmed).map_err(|_| "Invalid PEM CA certificate.")?;
            if parsed.label != "CERTIFICATE" || !rest.trim_ascii().is_empty() {
                return Err("Select a single PEM CA certificate.".into());
            }
            parsed.contents
        } else {
            cert_bytes.to_vec()
        };
        let (rest, parsed) =
            parse_x509_certificate(&ca_der).map_err(|_| "Invalid DER CA certificate.")?;
        if !rest.is_empty() || !parsed.is_ca() {
            return Err("Selected certificate is not a CA certificate.".into());
        }
        let key_trimmed = key_bytes.trim_ascii_start();
        let signing_key = if key_trimmed.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(key_trimmed).map_err(|_| "Invalid PEM private key.")?;
            KeyPair::from_pem(text).map_err(|e| format!("Unsupported PEM CA private key: {e}"))?
        } else {
            KeyPair::try_from(key_bytes)
                .map_err(|e| format!("Unsupported DER CA private key: {e}"))?
        };
        if parsed.public_key().subject_public_key.data.as_ref() != signing_key.public_key_raw() {
            return Err("The CA certificate does not match the private key.".into());
        }
        let ca_key_der = Zeroizing::new(signing_key.serialize_der());
        let issuer = issuer_from_ca_der(&ca_der, signing_key)
            .map_err(|e| format!("Could not initialize CA issuer: {e}"))?;
        let ca_pem = encode_cert_pem(&ca_der);
        let independent = Arc::new(Endpoint::new(&["localhost", "127.0.0.1", "::1"], None)?);
        Self::finish(ca_der, ca_pem, ca_key_der, issuer, independent)
    }

    pub fn persist_to(&self, dir: &Path) -> Result<()> {
        let store_path = dir.join("ca.p12");
        let p12 = self.export_pkcs12(CA_PASSWORD)?;
        write_private_ca(&store_path, &p12)
    }

    pub fn export_pkcs12(&self, password: &str) -> Result<Vec<u8>> {
        encode_ca_p12(&self.0.ca_der, &self.0.ca_key_der, password)
    }

    pub(super) fn rotate_ca(&self) -> Result<Self> {
        Self::with_fresh_ca(self.0.independent.clone())
    }

    fn with_fresh_ca(independent: Arc<Endpoint>) -> Result<Self> {
        let now = OffsetDateTime::now_utc();
        let mut root = CertificateParams::default();
        root.distinguished_name = DistinguishedName::new();
        root.distinguished_name
            .push(DnType::CommonName, "Kibo Proxy CA");
        root.distinguished_name
            .push(DnType::OrganizationName, "Kibo");
        root.distinguished_name
            .push(DnType::OrganizationalUnitName, "Certificate Authority");
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        root.not_before = now - Duration::minutes(5);
        root.not_after = now + Duration::days(3650);
        let signing_key = KeyPair::generate()?;
        let ca_key_der = Zeroizing::new(signing_key.serialize_der());
        let ca = root.self_signed(&signing_key)?;
        let ca_der = ca.der().to_vec();
        let ca_pem = ca.pem();
        let issuer = Issuer::new(root, signing_key);
        Self::finish(ca_der, ca_pem, ca_key_der, issuer, independent)
    }

    fn finish(
        ca_der: Vec<u8>,
        ca_pem: String,
        ca_key_der: Zeroizing<Vec<u8>>,
        issuer: Issuer<'static, KeyPair>,
        independent: Arc<Endpoint>,
    ) -> Result<Self> {
        let leaf_key = KeyPair::generate()?;
        let leaf_key_der = Zeroizing::new(leaf_key.serialize_der());
        let local =
            Endpoint::with_key(&["localhost", "127.0.0.1", "::1"], &leaf_key, Some(&issuer))?;
        let dns = Endpoint::with_key(&["localhost"], &leaf_key, Some(&issuer))?;
        let ip = Endpoint::with_key(&["127.0.0.1"], &leaf_key, Some(&issuer))?;
        let ipv6 = Endpoint::with_key(&["::1"], &leaf_key, Some(&issuer))?;
        Ok(Self(Arc::new(IdentityInner {
            ca_der,
            ca_pem,
            ca_key_der,
            issuer,
            leaf_key,
            leaf_key_der,
            local,
            dns,
            ip,
            ipv6,
            independent,
            cache: Mutex::new(LeafCache::default()),
        })))
    }

    fn endpoint(&self, mode: Cert, hostname: &str) -> Result<Option<&Endpoint>> {
        match mode {
            Cert::SelfSigned => Ok(Some(&self.0.independent)),
            Cert::PerHost => Ok(Some(&self.0.local)),
            Cert::SpecificHostname if hostname == "localhost" => Ok(Some(&self.0.dns)),
            Cert::SpecificHostname if hostname == "127.0.0.1" => Ok(Some(&self.0.ip)),
            Cert::SpecificHostname if hostname == "::1" => Ok(Some(&self.0.ipv6)),
            Cert::SpecificHostname if !hostname.trim().is_empty() => Ok(None),
            _ => Err("Select a supported server certificate.".into()),
        }
    }

    pub fn server_certificate(
        &self,
        mode: Cert,
        hostname: &str,
    ) -> Result<Arc<rcgen::Certificate>> {
        if let Some(ep) = self.endpoint(mode, hostname)? {
            return Ok(Arc::clone(&ep.certificate));
        }
        Ok(self.mint_leaf_entry(hostname, false)?.0)
    }

    pub fn der(&self) -> &[u8] {
        &self.0.ca_der
    }

    pub fn ca_key_der(&self) -> &[u8] {
        &self.0.ca_key_der
    }

    /// Export the active CA private key in PKCS#8 DER format with owner-only file permissions.
    pub fn export_ca_key_der(&self, path: &Path) -> Result<()> {
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("der"))
        {
            return Err("Choose a file with the .der extension.".into());
        }
        private_files::write_bytes(path, &self.0.ca_key_der)?;
        Ok(())
    }

    /// Export only the active public CA. Never replace the signing bundle
    /// or leave a partially written certificate at the selected destination.
    pub fn export_ca_der(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("der"))
        {
            return Err("Choose a file with the .der extension.".into());
        }
        let der = self.der();
        let (rest, cert) = parse_x509_certificate(der)?;
        if !rest.is_empty()
            || !cert.is_ca()
            || !cert.validity().is_valid()
            || cert
                .key_usage()?
                .is_some_and(|ku| !ku.value.key_cert_sign())
        {
            return Err(
                "The active certificate is not a valid signing CA. Check the CA and system time."
                    .into(),
            );
        }
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(der)?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    }
    pub fn pem(&self) -> String {
        self.0.ca_pem.clone()
    }
    pub fn fingerprint(&self) -> String {
        fingerprint(self.der())
    }
    pub fn spki_fingerprint(&self) -> String {
        spki_fingerprint_der(self.der()).unwrap_or_default()
    }

    fn mint_certified_key(&self, host: &str, self_signed: bool) -> Result<Arc<CertifiedKey>> {
        Ok(self.mint_leaf_entry(host, self_signed)?.1)
    }

    fn mint_leaf_entry(
        &self,
        host: &str,
        self_signed: bool,
    ) -> Result<(Arc<rcgen::Certificate>, Arc<CertifiedKey>)> {
        let target = clean_host(host);
        let cache_key = if self_signed {
            format!("self\0{}", target.to_ascii_lowercase())
        } else {
            format!("ca\0{}", target.to_ascii_lowercase())
        };
        {
            let guard = self.0.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cert, key)) = guard.certs.get(&cache_key) {
                return Ok((Arc::clone(cert), Arc::clone(key)));
            }
        }
        let now = OffsetDateTime::now_utc();
        let mut names = vec![target.clone()];
        if target.parse::<IpAddr>().is_err() && !target.is_empty() {
            // Add bare hostname SAN; rcgen parses both DNS and IP strings.
        } else if names[0].is_empty() {
            names[0] = "localhost".to_string();
        }
        let mut params = CertificateParams::new(names)?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(
            DnType::CommonName,
            if target.is_empty() {
                "localhost"
            } else {
                &target
            },
        );
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(365);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_cert = Arc::new(if self_signed {
            params.self_signed(&self.0.leaf_key)?
        } else {
            params.signed_by(&self.0.leaf_key, &self.0.issuer)?
        });
        let mut chain = vec![leaf_cert.der().clone()];
        if !self_signed {
            chain.push(CertificateDer::from(self.0.ca_der.clone()));
        }
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.0.leaf_key_der.to_vec()));
        let certified = Arc::new(
            CertifiedKey::from_der(
                chain,
                key_der,
                &tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
            )
            .map_err(|_| "Failed to assemble minted TLS key pair")?,
        );
        let mut guard = self.0.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.certs.insert(
            cache_key.clone(),
            (Arc::clone(&leaf_cert), Arc::clone(&certified)),
        );
        guard.order.push_back(cache_key);
        while guard.order.len() > MAX_CACHED_CERTS {
            if let Some(evicted) = guard.order.pop_front() {
                guard.certs.remove(&evicted);
            }
        }
        Ok((leaf_cert, certified))
    }

    fn server_config_with_key(
        certified: Arc<CertifiedKey>,
        cfg: &ProxyListener,
        allow_h2: bool,
    ) -> Result<Arc<ServerConfig>> {
        let versions = parse_tls_protocols(&cfg.tls_protocols)?;
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        if allow_h2 && cfg.http2 {
            config.alpn_protocols.push(b"h2".to_vec());
        }
        config.alpn_protocols.push(b"http/1.1".to_vec());
        Ok(Arc::new(config))
    }

    /// Server TLS config for direct HTTPS listeners (`force_tls`).
    pub(super) fn tls(&self, cfg: &ProxyListener) -> Result<Arc<ServerConfig>> {
        let versions = parse_tls_protocols(&cfg.tls_protocols)?;
        let builder = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)?
        .with_no_client_auth();
        let mut config = if cfg.cert == Cert::Custom {
            let custom = cfg
                .custom
                .as_ref()
                .ok_or("Load the PKCS#12 file for this session under Edit → Certificate.")?;
            builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(custom.key.clone())))
        } else if let Some(endpoint) = self.endpoint(cfg.cert, &cfg.cert_hostname)? {
            builder.with_single_cert(
                vec![endpoint.certificate.der().clone()],
                endpoint.key.clone_key().into(),
            )?
        } else {
            let certified = self.mint_certified_key(&cfg.cert_hostname, false)?;
            builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)))
        };
        if cfg.http2 {
            config.alpn_protocols.push(b"h2".to_vec());
        }
        config.alpn_protocols.push(b"http/1.1".to_vec());
        Ok(Arc::new(config))
    }

    /// Dynamic per-host TLS server config used when terminating a `CONNECT` MITM tunnel.
    pub fn tls_for_host(&self, host: &str, cfg: &ProxyListener) -> Result<Arc<ServerConfig>> {
        match cfg.cert {
            Cert::Custom => {
                let custom = cfg
                    .custom
                    .as_ref()
                    .ok_or("Load the PKCS#12 file for this session under Edit → Certificate.")?;
                Self::server_config_with_key(Arc::clone(&custom.key), cfg, true)
            }
            Cert::SelfSigned => {
                let certified = self.mint_certified_key(host, true)?;
                Self::server_config_with_key(certified, cfg, true)
            }
            Cert::SpecificHostname => {
                let name = if cfg.cert_hostname.trim().is_empty() {
                    host
                } else {
                    cfg.cert_hostname.trim()
                };
                let certified = self.mint_certified_key(name, false)?;
                Self::server_config_with_key(certified, cfg, true)
            }
            Cert::PerHost => {
                let certified = self.mint_certified_key(host, false)?;
                Self::server_config_with_key(certified, cfg, true)
            }
        }
    }
}

/// One explicitly selected public CA, scoped to one local service.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ServiceCa(pub(super) Vec<u8>);

impl ServiceCa {
    pub fn parse(input: &[u8]) -> Result<Self> {
        Ok(Self(read_ca(input)?.1))
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.0)
    }
}

impl TryFrom<String> for ServiceCa {
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn try_from(value: String) -> Result<Self> {
        if value.len() > 2 * 1024 * 1024 {
            return Err("Service CA is too large.".into());
        }
        Self::parse(&STANDARD.decode(value)?)
    }
}

impl From<ServiceCa> for String {
    fn from(value: ServiceCa) -> Self {
        STANDARD.encode(value.0)
    }
}

/// Inspect a public CA for comparison, without changing the OS trust store.
pub fn inspect_ca(input: &[u8]) -> Result<(String, String)> {
    let (name, der) = read_ca(input)?;
    Ok((name, fingerprint(&der)))
}

fn read_ca(input: &[u8]) -> Result<(String, Vec<u8>)> {
    if input.len() > 1024 * 1024 {
        return Err("Certificate exceeds 1 MiB".into());
    }
    let pem;
    let trimmed = input.trim_ascii_start();
    let der = if trimmed.starts_with(b"-----BEGIN") {
        let (rest, parsed) = parse_x509_pem(trimmed).map_err(|_| "Invalid PEM certificate")?;
        if parsed.label != "CERTIFICATE" || !rest.trim_ascii().is_empty() {
            return Err("Select a single public PEM certificate".into());
        }
        pem = parsed;
        &pem.contents[..]
    } else {
        input
    };
    let (rest, cert) = parse_x509_certificate(der).map_err(|_| "Invalid DER certificate")?;
    if !rest.is_empty() || !cert.is_ca() {
        return Err("Select a single CA certificate".into());
    }
    Ok((cert.subject().to_string(), der.to_vec()))
}
