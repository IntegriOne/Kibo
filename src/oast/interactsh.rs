//! Interactsh OAST protocol client (from `oast.Interactsh`).

use crate::oast::interaction::Interaction;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CORRELATION_LEN: usize = 20;
pub const NONCE_LEN: usize = 13;
const ALPHANUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Public Interactsh servers tried in this order when no server of the tester's
/// own is set, mirroring the legacy client's `PUBLIC_SERVERS`.
pub const PUBLIC_SERVERS: &[&str] = &[
    "https://oast.pro",
    "https://oast.live",
    "https://oast.fun",
    "https://oast.site",
    "https://oast.me",
];

/// Cryptographic + HTTP transport backend required for live Interactsh registration and polling.
pub trait OastBackend: Send + Sync {
    fn public_key_pem(&self) -> Result<String, String>;
    fn rsa_oaep_sha256_decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String>;
    fn aes_ctr_decrypt(&self, key: &[u8], iv_and_ciphertext: &[u8]) -> Result<Vec<u8>, String>;
    fn http_post_json(
        &self,
        url: &str,
        auth_token: &str,
        body: &str,
    ) -> Result<(u16, String), String>;
    fn http_get(&self, url: &str, auth_token: &str) -> Result<(u16, String), String>;
}

/// Interactsh client session state.
pub struct Interactsh {
    server_url: String,
    server_host: String,
    token: String,
    correlation_id: String,
    secret: String,
    registered: bool,
    /// Where interactions are polled from when not the server itself, and
    /// whether that endpoint is fetched over plain HTTP (`pollAt`).
    poll_location: String,
    poll_plain_http: bool,
    backend: Box<dyn OastBackend>,
}

impl std::fmt::Debug for Interactsh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interactsh")
            .field("server_url", &self.server_url)
            .field("server_host", &self.server_host)
            .field("correlation_id", &self.correlation_id)
            .field("registered", &self.registered)
            .finish()
    }
}

impl Interactsh {
    /// Creates a new unregistered Interactsh client targeting `server_url`.
    pub fn new(
        server_url: &str,
        token: &str,
        backend: Box<dyn OastBackend>,
    ) -> Result<Self, String> {
        let normalized = normalize_server_url(server_url)?;
        let parsed = url::Url::parse(&normalized)
            .map_err(|err| format!("invalid interactsh URL `{normalized}`: {err}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| format!("missing host in interactsh URL `{normalized}`"))?
            .to_string();

        Ok(Self {
            server_url: normalized,
            server_host: host,
            token: token.trim().to_string(),
            correlation_id: random_label(CORRELATION_LEN),
            secret: random_uuid(),
            registered: false,
            poll_location: String::new(),
            poll_plain_http: false,
            backend,
        })
    }

    /// Polls somewhere other than the server's own address (empty for the
    /// server itself), and over plain HTTP when asked: for a private server
    /// whose polling endpoint sits on another host or has no certificate
    /// (`pollAt`).
    pub fn poll_at(&mut self, location: &str, plain_http: bool) {
        self.poll_location = location.trim().to_string();
        self.poll_plain_http = plain_http;
    }

    /// Where interactions are fetched from (`pollBase`).
    pub fn poll_base(&self) -> String {
        let mut base = if self.poll_location.is_empty() {
            self.server_url.clone()
        } else {
            self.poll_location.clone()
        };
        if !base.contains("://") {
            base = format!("https://{base}");
        }
        while base.ends_with('/') {
            base.pop();
        }
        if self.poll_plain_http
            && let Some(rest) = base.strip_prefix("https://")
        {
            base = format!("http://{rest}");
        }
        base
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    pub fn server_host(&self) -> &str {
        &self.server_host
    }

    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }

    pub fn is_registered(&self) -> bool {
        self.registered
    }

    /// Registers the client's RSA public key with the Interactsh server.
    pub fn register(&mut self) -> Result<(), String> {
        let pub_pem = self.backend.public_key_pem()?;
        let pub_b64 = BASE64.encode(pub_pem.as_bytes());
        let body = serde_json::json!({
            "public-key": pub_b64,
            "secret-key": self.secret,
            "correlation-id": self.correlation_id,
        })
        .to_string();

        let url = format!("{}/register", self.server_url);
        let (status, resp_body) = self.backend.http_post_json(&url, &self.token, &body)?;
        if status != 200 {
            return Err(format!("registration failed: HTTP {status} {resp_body}"));
        }
        self.registered = true;
        Ok(())
    }

    /// Generates a fresh payload hostname, optionally embedding a DNS-label-safe `custom_data` tag.
    pub fn new_payload_host(&self, custom_data: Option<&str>) -> Result<String, String> {
        let mut nonce = random_label(NONCE_LEN);

        if let Some(custom) = custom_data.filter(|s| !s.is_empty()) {
            if !is_valid_dns_label(custom, 29) {
                return Err("Custom data must be a DNS label of at most 29 characters.".to_string());
            }
            nonce.push('-');
            nonce.push_str(&custom.to_ascii_lowercase());
        }

        Ok(format!(
            "{}{}.{}",
            self.correlation_id, nonce, self.server_host
        ))
    }

    /// Convenience HTTP URL for a fresh payload host.
    pub fn new_payload_url(&self, custom_data: Option<&str>) -> Result<String, String> {
        let host = self.new_payload_host(custom_data)?;
        Ok(format!("http://{host}/"))
    }

    /// Polls the Interactsh server and decrypts all valid interaction records.
    pub fn poll(&self) -> Result<Vec<Interaction>, String> {
        if !self.registered {
            return Ok(Vec::new());
        }
        let url = format!(
            "{}/poll?id={}&secret={}",
            self.poll_base(),
            self.correlation_id,
            self.secret
        );
        let (status, body) = self.backend.http_get(&url, &self.token)?;
        if status != 200 {
            return Ok(Vec::new());
        }

        let root: Value =
            serde_json::from_str(&body).map_err(|err| format!("invalid poll JSON: {err}"))?;
        let Some(items) = root.get("data").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let Some(aes_key_b64) = root
            .get("aes_key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty())
        else {
            return Ok(Vec::new());
        };

        let encrypted_key = BASE64
            .decode(aes_key_b64)
            .map_err(|err| format!("invalid base64 aes_key: {err}"))?;
        let aes_key = self.backend.rsa_oaep_sha256_decrypt(&encrypted_key)?;

        let mut out = Vec::new();
        for item in items {
            let Some(item_b64) = item.as_str() else {
                continue;
            };
            let Ok(blob) = BASE64.decode(item_b64) else {
                continue;
            };
            let Ok(plaintext) = self.backend.aes_ctr_decrypt(&aes_key, &blob) else {
                continue;
            };
            let json_str = String::from_utf8_lossy(&plaintext);
            if let Some(interaction) = parse_interaction(&json_str) {
                out.push(interaction);
            }
        }
        Ok(out)
    }
}

fn normalize_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("empty interactsh server URL".to_string());
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("https://{trimmed}"))
    }
}

fn parse_interaction(json: &str) -> Option<Interaction> {
    let v: Value = serde_json::from_str(json).ok()?;
    let obj = v.as_object()?;
    let get_str = |k: &str| {
        obj.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let full_id = {
        let f = get_str("full-id");
        if f.is_empty() {
            get_str("unique-id")
        } else {
            f
        }
    };
    Some(Interaction::new(
        &get_str("protocol"),
        &full_id,
        &get_str("remote-address"),
        &get_str("timestamp"),
        &get_str("raw-request"),
        &get_str("raw-response"),
        &get_str("q-type"),
    ))
}

fn is_valid_dns_label(s: &str, max_len: usize) -> bool {
    if s.is_empty() || s.len() > max_len {
        return false;
    }
    let bytes = s.as_bytes();
    let is_alnum = |b: u8| b.is_ascii_alphanumeric();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

/// Random label over the legacy client's character set, first character a letter
/// so the label is always a valid hostname (`Interactsh::random`).
fn random_label(len: usize) -> String {
    let bytes = random_bytes(len);
    let mut out = String::with_capacity(len);
    for (idx, byte) in bytes.iter().enumerate() {
        let ch = if idx == 0 {
            ALPHANUM[usize::from(*byte) % 26]
        } else {
            ALPHANUM[usize::from(*byte) % ALPHANUM.len()]
        };
        out.push(ch as char);
    }
    out
}

/// Random secret in the legacy client's `UUID.randomUUID()` shape.
fn random_uuid() -> String {
    let bytes = random_bytes(16);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    if getrandom::fill(&mut bytes).is_err() {
        // The OS entropy source failed, which is practically unrecoverable;
        // degrade to time-derived bytes so a payload can still be minted.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for (idx, byte) in bytes.iter_mut().enumerate() {
            *byte = ((nanos >> (idx % 16 * 8)) & 0xff) as u8;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oast::http_backend::SessionCrypto;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use rsa::{Oaep, PublicKey, pkcs8::DecodePublicKey};
    use sha2::Sha256;
    use std::sync::Mutex;

    type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

    /// An interact.sh-protocol server in miniature: it stores the registered
    /// public key and answers polls with an encrypted interaction envelope
    /// exactly as the real server does — the per-poll AES-128 key wrapped with
    /// RSA-OAEP-SHA256 + MGF1-SHA256, and each record as a 16-byte IV prefix
    /// followed by AES-CTR ciphertext.
    struct MockServer {
        crypto: SessionCrypto,
        registration: Mutex<Option<(String, String, String)>>, // pem, secret, correlation id
        wrong_secret: bool,
    }

    impl MockServer {
        fn new(wrong_secret: bool) -> Self {
            Self {
                crypto: SessionCrypto::new().expect("session key pair"),
                registration: Mutex::new(None),
                wrong_secret,
            }
        }
    }

    impl OastBackend for MockServer {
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
            _auth_token: &str,
            body: &str,
        ) -> Result<(u16, String), String> {
            assert!(
                url.ends_with("/register"),
                "register posts to /register: {url}"
            );
            let v: Value = serde_json::from_str(body).expect("register body is JSON");
            // The client base64-encodes the PEM; the server decodes it first.
            let pem = String::from_utf8(
                BASE64
                    .decode(v["public-key"].as_str().expect("public key"))
                    .expect("public key is base64"),
            )
            .expect("PEM is UTF-8");
            // The server must be able to read what we registered.
            PublicKey::from_public_key_pem(&pem).expect("SPKI PEM parses");
            *self.registration.lock().unwrap() = Some((
                pem,
                v["secret-key"].as_str().expect("secret").to_owned(),
                v["correlation-id"]
                    .as_str()
                    .expect("correlation id")
                    .to_owned(),
            ));
            Ok((200, String::new()))
        }

        fn http_get(&self, url: &str, _auth_token: &str) -> Result<(u16, String), String> {
            let registration = self.registration.lock().unwrap().clone();
            let Some((pem, secret, correlation)) = registration else {
                panic!("poll before register");
            };
            assert!(
                url.contains(&format!("id={correlation}")),
                "poll carries the correlation id: {url}"
            );
            if self.wrong_secret || !url.contains(&format!("secret={secret}")) {
                return Ok((401, String::new()));
            }
            let public = PublicKey::from_public_key_pem(&pem).expect("stored PEM parses");
            let mut rng = getrandom::SysRng;
            // The live server wraps a 32-byte AES-256 key (Interactsh 1.3);
            // the mock mirrors that so the round trip reflects reality.
            let aes_key: [u8; 32] = {
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).expect("OS CSPRNG");
                key
            };
            let encrypted_key = public
                .encrypt(&mut rng, Oaep::<Sha256>::new(), &aes_key)
                .expect("server-side AES key wrap");

            let record = format!(
                r#"{{"protocol":"dns","full-id":"{correlation}abc123defgh.oast.pro","remote-address":"1.2.3.4","timestamp":"2026-12-18 10:00:00","raw-request":"version.bind. 0 IN CH TXT","q-type":"A"}}"#
            );
            let mut iv_and_ciphertext: Vec<u8> = (0..16u8).collect();
            let mut ciphertext = record.as_bytes().to_vec();
            {
                let mut cipher = Aes256Ctr::new_from_slices(&aes_key, &iv_and_ciphertext)
                    .expect("AES-CTR setup");
                cipher.apply_keystream(&mut ciphertext);
            }
            iv_and_ciphertext.extend_from_slice(&ciphertext);
            Ok((
                200,
                serde_json::json!({
                    "aes_key": BASE64.encode(encrypted_key),
                    "data": [BASE64.encode(&iv_and_ciphertext)],
                })
                .to_string(),
            ))
        }
    }

    #[test]
    fn round_trip_registers_mints_and_decrypts_server_records() {
        let server = MockServer::new(false);
        let mut client = Interactsh::new("https://oast.pro", "", Box::new(server)).expect("client");
        assert!(!client.is_registered());

        client.register().expect("registration");
        assert!(client.is_registered());

        let payload = client.new_payload_host(None).expect("payload");
        let correlation = client.correlation_id().to_owned();
        assert!(
            payload.starts_with(&correlation),
            "{payload} carries the correlation id"
        );
        assert!(payload.ends_with(".oast.pro"));
        // Each call mints a fresh nonce, so the URL form is asserted by shape.
        let url = client.new_payload_url(None).expect("payload url");
        assert!(url.starts_with("http://") && url.ends_with("/") && url.contains(&correlation));

        let interactions = client.poll().expect("poll succeeds");
        assert_eq!(
            interactions.len(),
            1,
            "the encrypted record must survive the round trip"
        );
        let interaction = &interactions[0];
        assert!(interaction.is_dns());
        assert_eq!(
            interaction.full_id,
            format!("{correlation}abc123defgh.oast.pro")
        );
        assert_eq!(interaction.remote_address, "1.2.3.4");
        assert_eq!(interaction.query_type, "A");
        assert_eq!(interaction.nonce(Some(&correlation)), "abc123defgh");
    }

    #[test]
    fn wrong_secret_or_unregistered_polls_return_nothing() {
        let server = MockServer::new(true);
        let mut client = Interactsh::new("oast.pro", "", Box::new(server)).expect("client");
        assert_eq!(client.server_host(), "oast.pro");
        client.register().expect("registration");
        assert!(client.poll().expect("non-200 poll is quiet").is_empty());

        let unregistered =
            Interactsh::new("oast.pro", "", Box::new(MockServer::new(false))).expect("client");
        assert!(
            unregistered
                .poll()
                .expect("quiet when unregistered")
                .is_empty()
        );
    }

    #[test]
    fn payload_host_enforces_dns_label_custom_data() {
        let client = Interactsh::new("https://oast.pro", "", Box::new(MockServer::new(false)))
            .expect("client");
        let custom = client
            .new_payload_host(Some("Log4Shell-Probe"))
            .expect("dns-safe custom data");
        assert!(custom.contains("-log4shell-probe."));
        assert!(client.new_payload_host(Some(&"x".repeat(30))).is_err());
        assert!(client.new_payload_host(Some("bad space")).is_err());
    }

    #[test]
    fn poll_base_moves_to_the_polling_endpoint_and_plain_http() {
        let client = Interactsh::new("https://oast.pro", "", Box::new(MockServer::new(false)))
            .expect("client");
        assert_eq!(client.poll_base(), "https://oast.pro");

        let mut redirected =
            Interactsh::new("https://oast.pro", "", Box::new(MockServer::new(false)))
                .expect("client");
        redirected.poll_at("collab.internal/", true);
        assert_eq!(redirected.poll_base(), "http://collab.internal");
    }
}

#[cfg(test)]
mod live {
    use super::*;
    use crate::oast::http_backend::HttpOastBackend;

    /// Live diagnostic against the real public server. Run explicitly:
    /// `cargo test --lib oast -- --ignored --nocapture`
    #[test]
    #[ignore = "live network diagnostic"]
    fn live_registration_and_poll_against_oast_pro() {
        let backend = HttpOastBackend::new().expect("live backend");
        let mut client =
            Interactsh::new("https://oast.pro", "", Box::new(backend)).expect("client");
        client.register().expect("LIVE registration must succeed");
        assert!(client.is_registered());
        let payload = client.new_payload_host(None).expect("live payload");
        println!("live payload: {payload}");
        println!("poll url: {}", client.poll_base());
        let interactions = client.poll().expect("LIVE poll must succeed");
        println!("interactions on a fresh session: {}", interactions.len());
        assert!(!client.correlation_id().is_empty());
    }
}

#[cfg(test)]
mod live_coordinator {
    use super::*;
    use crate::oast::collaborator::{Collaborator, CollaboratorOptions};
    use crate::oast::http_backend::HttpOastBackend;
    use std::time::Duration;

    /// Live end-to-end through the coordinator: register against the public
    /// server, trigger a real DNS lookup of the payload (what a browser hit
    /// does), and confirm the poller delivers the interaction.
    /// Run explicitly: `cargo test --lib oast -- --ignored --nocapture`
    #[test]
    #[ignore = "live network diagnostic"]
    fn coordinator_receives_a_real_dns_interaction() {
        let session = Collaborator::default();
        let options = CollaboratorOptions::default();
        session
            .start(&options, || {
                HttpOastBackend::new().map(|backend| Box::new(backend) as Box<dyn OastBackend>)
            })
            .expect("live registration through the coordinator");
        assert!(session.is_running());
        let payload = session
            .payload_host(None)
            .expect("payload after registration");
        println!("live coordinator payload: {payload}");

        // What a browser visit does first: resolve the payload hostname.
        let host = format!("{payload}:80");
        let resolved = std::net::ToSocketAddrs::to_socket_addrs(&host)
            .expect("payload must resolve through the collaborator DNS")
            .next();
        println!("resolved: {resolved:?}");

        // The 5-second poller must pick the DNS interaction up on its own.
        for _ in 0..10 {
            std::thread::sleep(Duration::from_secs(2));
            let interactions = session.interactions();
            println!("polled so far: {} interaction(s)", interactions.len());
            if !interactions.is_empty() {
                for item in &interactions {
                    println!(
                        "  -> {} from {} ({})",
                        item.protocol, item.remote_address, item.full_id
                    );
                }
                return;
            }
        }
        // Poll now must also work while running.
        session.poll_now_and_wait().expect("manual poll");
        let interactions = session.interactions();
        assert!(
            !interactions.is_empty(),
            "the real DNS interaction never arrived through the coordinator"
        );
    }
}
