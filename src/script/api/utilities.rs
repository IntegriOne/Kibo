//! Local helpers and bounded output from script.api.Utilities.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::{
    fmt::Display,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub const MAX_LINES: usize = 1000;
pub const MAX_CHARS: usize = 64 * 1024;

#[derive(Default)]
struct Output {
    lines: Vec<String>,
    units: usize,
    cut: bool,
}

#[derive(Clone)]
pub struct Utilities {
    clipboard: Arc<dyn Fn(&str) + Send + Sync>,
    output: Arc<Mutex<Output>>,
    cancelled: Arc<AtomicBool>,
}

impl Utilities {
    pub fn new(clipboard: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self {
            clipboard: Arc::new(clipboard),
            output: Arc::default(),
            cancelled: Arc::default(),
        }
    }
    pub fn with_cancellation(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancelled = cancelled;
        self
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
    pub fn find<'a>(&self, pattern: &str, text: &'a str) -> Result<Option<&'a str>, String> {
        if self.is_cancelled() {
            return Err("interrupted".into());
        }
        let regex = regex::Regex::new(pattern).map_err(|e| e.to_string())?;
        let found = regex.find(text).map(|m| m.as_str());
        if self.is_cancelled() {
            return Err("interrupted".into());
        }
        Ok(found)
    }
    pub fn log(&self, value: impl Display) {
        let mut line = value.to_string();
        let mut out = self.output.lock().unwrap_or_else(|e| e.into_inner());
        if out.cut || out.lines.len() >= MAX_LINES {
            out.cut = true;
            return;
        }
        let mut end = line.len();
        for (i, c) in line.char_indices() {
            if out.units + c.len_utf16() > MAX_CHARS {
                end = i;
                out.cut = true;
                break;
            }
            out.units += c.len_utf16();
        }
        line.truncate(end);
        out.lines.push(line);
    }
    pub fn log_lines(&self) -> Vec<String> {
        self.output
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lines
            .clone()
    }
    pub fn log_cut(&self) -> bool {
        self.output.lock().unwrap_or_else(|e| e.into_inner()).cut
    }
    pub fn clipboard(&self, text: &str) {
        if !self.is_cancelled() {
            (self.clipboard)(text);
        }
    }
    pub fn bytes(&self, text: &str) -> Vec<u8> {
        text.as_bytes().to_vec()
    }
    pub fn concat(&self, parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }
    pub fn hex(&self, data: &[u8]) -> String {
        hex::encode(data)
    }
    pub fn base64_encode(&self, data: &[u8]) -> String {
        STANDARD.encode(data)
    }
    pub fn base64_decode(&self, text: &str) -> Result<Vec<u8>, base64::DecodeError> {
        let s = text.trim();
        if s.ends_with('=') {
            STANDARD.decode(s)
        } else {
            STANDARD_NO_PAD.decode(s)
        }
    }
    pub fn url_encode(&self, text: &str) -> String {
        url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
    }
    pub fn url_decode(&self, text: &str) -> Result<String, &'static str> {
        let data = text.as_bytes();
        for (i, &byte) in data.iter().enumerate() {
            if byte == b'%'
                && !data
                    .get(i + 1..i + 3)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
            {
                return Err("invalid percent escape");
            }
        }
        Ok(
            percent_encoding::percent_decode_str(&text.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned(),
        )
    }
    pub fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
    pub fn md5(&self, data: &[u8]) -> [u8; 16] {
        Md5::digest(data).into()
    }
    pub fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32], &'static str> {
        if key.is_empty() {
            return Err("empty key");
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid key")?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }
}
