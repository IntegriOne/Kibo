//! Session-only TLS server identity loaded from a local PKCS#12 file.
use super::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use std::{fmt, fs::File, io::Read, path::Path, sync::Arc};
use tokio_rustls::rustls::{
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use zeroize::Zeroizing;

const MAX_BUNDLE: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct CustomCertificate {
    pub(super) key: Arc<CertifiedKey>,
    dns: bool,
    ipv4: bool,
    ipv6: bool,
}

impl fmt::Debug for CustomCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomCertificate")
            .field("localhost", &self.dns)
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .finish_non_exhaustive()
    }
}

impl PartialEq for CustomCertificate {
    fn eq(&self, other: &Self) -> bool {
        self.key.cert == other.key.cert
    }
}

impl Eq for CustomCertificate {}

impl CustomCertificate {
    pub fn load(path: &Path, password: &str) -> Result<Self> {
        let mut bytes = Zeroizing::new(Vec::new());
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err("Choose a PKCS#12 file.".into());
        }
        file.take(MAX_BUNDLE as u64 + 1).read_to_end(&mut bytes)?;
        Self::parse(&bytes, password)
    }

    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        hex::encode_upper(Sha256::digest(self.der()))
    }

    pub fn parse(bytes: &[u8], password: &str) -> Result<Self> {
        if bytes.len() > MAX_BUNDLE {
            return Err("PKCS#12 file exceeds 4 MiB.".into());
        }
        let store = KeyStore::from_pkcs12(bytes, password, Pkcs12ImportPolicy::Strict)
            .map_err(|_| "Could not open PKCS#12. Check the file and password.")?;
        let mut chains = store.entries().filter_map(|(_, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
            _ => None,
        });
        let chain = chains
            .next()
            .ok_or("No server certificate and key found in PKCS#12.")?;
        if chains.next().is_some() {
            return Err("Choose a PKCS#12 file with one server identity.".into());
        }
        let certs: Vec<_> = chain
            .certs()
            .iter()
            .map(|c| CertificateDer::from(c.as_der().to_vec()))
            .collect();
        let leaf = certs.first().ok_or("Missing server certificate.")?;
        let (_, cert) = parse_x509_certificate(leaf)?;
        if cert.is_ca() || !cert.validity().is_valid() {
            return Err("Select an unexpired TLS server certificate valid today.".into());
        }
        if let Some(usage) = cert.extended_key_usage()?
            && !usage.value.server_auth
            && !usage.value.any
        {
            return Err("Certificate does not allow TLS server authentication.".into());
        }
        let mut dns = false;
        let mut ipv4 = false;
        let mut ipv6 = false;
        let mut has_san = false;
        if let Some(names) = cert.subject_alternative_name()? {
            for name in &names.value.general_names {
                match name {
                    GeneralName::DNSName(name) => {
                        has_san = true;
                        if name.eq_ignore_ascii_case("localhost") {
                            dns = true;
                        }
                    }
                    GeneralName::IPAddress(addr) => {
                        has_san = true;
                        if *addr == [127, 0, 0, 1] {
                            ipv4 = true;
                        } else if *addr == std::net::Ipv6Addr::LOCALHOST.octets() {
                            ipv6 = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !has_san && cert.subject().iter_common_name().next().is_none() {
            return Err("Certificate needs a subject alternative name or common name.".into());
        }
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(chain.key().as_der().to_vec()));
        let pair = CertifiedKey::from_der(certs, key, &aws_lc_rs::default_provider())
            .map_err(|_| "Unsupported server key or certificate and key do not match.")?;
        pair.keys_match()
            .map_err(|_| "Cannot verify the server key and certificate pair.")?;
        Ok(Self {
            key: Arc::new(pair),
            dns,
            ipv4,
            ipv6,
        })
    }

    pub(super) fn covers(&self, _v6: bool) -> bool {
        true
    }

    pub(super) fn use_dns(&self, v6: bool) -> bool {
        self.dns && !(if v6 { self.ipv6 } else { self.ipv4 })
    }

    pub fn der(&self) -> &[u8] {
        self.key.cert[0].as_ref()
    }

    pub fn pem(&self) -> String {
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in STANDARD.encode(self.der()).as_bytes().chunks(64) {
            if let Ok(text) = std::str::from_utf8(line) {
                pem.push_str(text);
                pem.push('\n');
            }
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }
}
