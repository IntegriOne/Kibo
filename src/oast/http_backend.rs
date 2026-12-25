//! Live HTTPS transport and crypto backend for the Interactsh client
//! (parity with `oast.Interactsh` using the original implementation's HttpClient and JCE).
//!
//! The RSA key pair, OAEP-SHA256 decryption and AES-CTR decryption mirror the
//! original client exactly: RSA-2048, OAEP with SHA-256 for both the digest and the
//! MGF1 mask, and AES-CTR with the 16-byte IV carried in front of the data.
//! HTTP requests go through rustls with the OS certificate store, the same
//! trust chain the original HttpClient uses.

use super::interactsh::OastBackend;
use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use http_body_util::{BodyExt, Full, Limited};
use rsa::{Oaep, PrivateKey, pkcs8::EncodePublicKey};
use sha2::Sha256;
use std::{sync::Arc, time::Duration};

type RequestBody = Full<hyper::body::Bytes>;

/// Drives one AES-CTR record decrypt with the cipher selected by key length.
fn aes_ctr_run<C: KeyIvInit + StreamCipher>(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let mut cipher = C::new_from_slices(key, iv)
        .map_err(|err| format!("collaborator AES key or IV length is invalid: {err}"))?;
    let mut plaintext = ciphertext.to_vec();
    cipher.apply_keystream(&mut plaintext);
    Ok(plaintext)
}

/// How long a server is given to connect and answer, matching the legacy client's
/// connect timeout of 8 seconds and its 15-second poll timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OAST_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const USER_AGENT: &str = "Kibo-Collaborator/0.1";

/// The Interactsh session key pair and record crypto: RSA-2048, OAEP with
/// SHA-256 for both the digest and the MGF1 mask, and AES-CTR with the 16-byte
/// IV carried in front of the data (JCE parity).
pub struct SessionCrypto {
    key_pair: PrivateKey,
}

impl SessionCrypto {
    /// Generates the RSA-2048 session key pair.
    ///
    /// # Errors
    ///
    /// Returns `Err` when key generation fails.
    pub fn new() -> Result<Self, String> {
        let mut rng = getrandom::SysRng;
        let key_pair = PrivateKey::new(&mut rng, 2048)
            .map_err(|err| format!("could not generate collaborator RSA key: {err}"))?;
        Ok(Self { key_pair })
    }

    /// The SPKI public key PEM the server expects at registration.
    pub fn public_key_pem(&self) -> Result<String, String> {
        self.key_pair
            .to_public_key()
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|err| format!("could not encode collaborator public key: {err}"))
    }

    /// Decrypts the server's per-poll AES key (RSA-OAEP-SHA256 + MGF1-SHA256).
    pub fn rsa_oaep_sha256_decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let padding = Oaep::<Sha256>::new();
        self.key_pair
            .decrypt(padding, ciphertext)
            .map_err(|err| format!("collaborator AES key decryption failed: {err}"))
    }

    /// Decrypts one record: 16-byte IV prefix, then AES-CTR ciphertext. The
    /// server picks the AES key size (Interactsh 1.3 wraps 32-byte AES-256
    /// keys, older servers 16-byte AES-128), so the variant follows the
    /// decrypted key's length as the original client's `aes.NewCipher` does.
    pub fn aes_ctr_decrypt(&self, key: &[u8], iv_and_ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        if iv_and_ciphertext.len() < 16 {
            return Err("collaborator record is shorter than its IV".to_string());
        }
        let (iv, ciphertext) = iv_and_ciphertext.split_at(16);
        match key.len() {
            16 => aes_ctr_run::<ctr::Ctr128BE<Aes128>>(key, iv, ciphertext),
            24 => aes_ctr_run::<ctr::Ctr128BE<aes::Aes192>>(key, iv, ciphertext),
            32 => aes_ctr_run::<ctr::Ctr128BE<aes::Aes256>>(key, iv, ciphertext),
            other => Err(format!(
                "collaborator AES key must be 16, 24 or 32 bytes, got {other}"
            )),
        }
    }
}

/// A real network and crypto backend so the Collaborator can talk to a public
/// or self-hosted interactsh server without test doubles.
pub struct HttpOastBackend {
    runtime: Arc<tokio::runtime::Runtime>,
    crypto: SessionCrypto,
    tls_config: Arc<tokio_rustls::rustls::ClientConfig>,
}

impl HttpOastBackend {
    /// Generates the RSA-2048 session key pair and prepares the HTTP runtime
    /// and reusable platform TLS client configuration.
    ///
    /// # Errors
    ///
    /// Returns `Err` when key generation, TLS setup, or runtime creation fails.
    pub fn new() -> Result<Self, String> {
        let crypto = SessionCrypto::new()?;
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
            .map_err(|err| format!("TLS verifier error: {err}"))?;
        let tls_config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("TLS config error: {err}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let runtime = crate::core::resource_pool::shared_io_runtime()
            .map_err(|err| format!("could not start collaborator HTTP runtime: {err}"))?;
        Ok(Self {
            runtime,
            crypto,
            tls_config: Arc::new(tls_config),
        })
    }
}

impl OastBackend for HttpOastBackend {
    fn public_key_pem(&self) -> Result<String, String> {
        self.crypto.public_key_pem()
    }

    fn rsa_oaep_sha256_decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        self.crypto.rsa_oaep_sha256_decrypt(ciphertext)
    }

    fn aes_ctr_decrypt(&self, key: &[u8], iv_and_ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        self.crypto.aes_ctr_decrypt(key, iv_and_ciphertext)
    }

    fn http_post_json(
        &self,
        url: &str,
        auth_token: &str,
        body: &str,
    ) -> Result<(u16, String), String> {
        let tls_config = Arc::clone(&self.tls_config);
        self.runtime
            .block_on(async { http(url, "POST", Some(body), auth_token, &tls_config).await })
    }

    fn http_get(&self, url: &str, auth_token: &str) -> Result<(u16, String), String> {
        let tls_config = Arc::clone(&self.tls_config);
        self.runtime
            .block_on(async { http(url, "GET", None, auth_token, &tls_config).await })
    }
}

/// One blocking HTTPS/HTTP request with the shared trust chain and timeouts.
async fn http(
    raw_url: &str,
    method: &str,
    body: Option<&str>,
    auth_token: &str,
    tls_config: &Arc<tokio_rustls::rustls::ClientConfig>,
) -> Result<(u16, String), String> {
    let url = url::Url::parse(raw_url).map_err(|err| format!("invalid collaborator URL: {err}"))?;
    let secure = url.scheme() == "https";
    let host = url
        .host_str()
        .ok_or_else(|| format!("collaborator URL has no host: {raw_url}"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = url
        .port_or_known_default()
        .unwrap_or(if secure { 443 } else { 80 });

    let connect = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| "collaborator server connection timed out".to_string())?
    .map_err(|err| format!("could not connect to the collaborator server: {err}"))?;

    let path_and_query = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(hyper::header::HOST, host_header(&host, port, secure))
        .header(hyper::header::USER_AGENT, USER_AGENT);
    if !auth_token.trim().is_empty() {
        request = request.header(hyper::header::AUTHORIZATION, auth_token.trim());
    }
    if body.is_some() {
        request = request.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let request = request
        .body(Full::new(hyper::body::Bytes::from(
            body.unwrap_or_default().to_owned(),
        )))
        .map_err(|err| format!("collaborator request could not be built: {err}"))?;

    let response = if secure {
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|err| format!("invalid collaborator TLS host: {err}"))?;
        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_rustls::TlsConnector::from(Arc::clone(tls_config)).connect(server_name, connect),
        )
        .await
        .map_err(|_| "TLS handshake with the collaborator server timed out".to_string())?
        .map_err(|err| format!("TLS handshake with the collaborator server failed: {err}"))?;
        exchange(request, tls).await?
    } else {
        exchange(request, connect).await?
    };

    let status = response.status().as_u16();
    let body = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(response.into_body(), MAX_OAST_RESPONSE_BYTES).collect(),
    )
    .await
    .map_err(|_| "collaborator response body timed out".to_string())?
    .map_err(|err| format!("could not read the collaborator response: {err}"))?
    .to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// Drives one request/response exchange over the established connection.
async fn exchange(
    request: hyper::Request<RequestBody>,
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> Result<hyper::Response<hyper::body::Incoming>, String> {
    let (mut sender, connection) = tokio::time::timeout(
        REQUEST_TIMEOUT,
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)),
    )
    .await
    .map_err(|_| "collaborator HTTP handshake timed out".to_string())?
    .map_err(|err| format!("collaborator HTTP handshake failed: {err}"))?;
    crate::core::resource_pool::spawn_async_managed(async move {
        let _ = connection.await;
    });
    tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| "collaborator server response timed out".to_string())?
        .map_err(|err| format!("collaborator request failed: {err}"))
}

/// Host header with an explicit port only when it differs from the scheme default.
fn host_header(host: &str, port: u16, secure: bool) -> String {
    let default = (secure && port == 443) || (!secure && port == 80);
    if default {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    }
}
