//! Local configuration library and properties file compatibility from ScanConfigStore.
use super::scan_config::{Properties, ScanConfig};
use crate::core::{bytes::latin1, private_files};
use std::{
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const EXT: &str = ".properties";
const MAX_BYTES: usize = 64 << 20;

fn damaged(reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Damaged saved configuration ({reason})"),
    )
}
fn whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{c}')
}

/// Properties.load(InputStream) interprets bytes as Latin-1. Escaped Unicode
/// is a sequence of UTF-16 code units and may contain surrogate pairs.
fn unescape(text: &str) -> io::Result<String> {
    if !text.contains('\\') {
        return Ok(text.into());
    }
    let mut utf16 = Vec::with_capacity(text.len());
    let mut units = text.encode_utf16();
    while let Some(ch) = units.next() {
        if ch != b'\\' as u16 {
            utf16.push(ch);
            continue;
        }
        let Some(escaped) = units.next() else { break };
        let decoded = match char::from_u32(escaped.into()) {
            Some('t') => b'\t' as u16,
            Some('n') => b'\n' as u16,
            Some('r') => b'\r' as u16,
            Some('f') => 12,
            Some('u') => {
                let mut value = 0u16;
                for _ in 0..4 {
                    let digit = units
                        .next()
                        .and_then(|u| char::from_u32(u.into()))
                        .and_then(|c| c.to_digit(16))
                        .ok_or_else(|| damaged("invalid Unicode escape"))?;
                    value = (value << 4) | digit as u16;
                }
                value
            }
            _ => escaped,
        };
        utf16.push(decoded);
    }
    String::from_utf16(&utf16).map_err(|_| damaged("unpaired UTF-16 surrogate"))
}
fn pair(line: &str) -> io::Result<(String, String)> {
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if matches!(ch, ':' | '=') || whitespace(ch) {
            let rest = line[index..].trim_start_matches(whitespace);
            let value = rest
                .strip_prefix(':')
                .or_else(|| rest.strip_prefix('='))
                .unwrap_or(rest)
                .trim_start_matches(whitespace);
            return Ok((unescape(&line[..index])?, unescape(value)?));
        }
    }
    Ok((unescape(line)?, String::new()))
}
pub fn parse_properties(bytes: &[u8]) -> io::Result<Properties> {
    if bytes.len() > MAX_BYTES {
        return Err(damaged("file exceeds 64 MiB"));
    }
    let text = latin1(bytes);
    let mut fields = Properties::new();
    let mut remaining = text.as_str();
    let mut line = String::new();
    let mut continued = false;
    while !remaining.is_empty() {
        let end = remaining.find(['\r', '\n']).unwrap_or(remaining.len());
        let (raw, separator) = remaining.split_at(end);
        remaining = separator
            .strip_prefix("\r\n")
            .or_else(|| separator.get(1..))
            .unwrap_or_default();
        let raw = raw.trim_start_matches(whitespace);
        if !continued && (raw.is_empty() || raw.starts_with(['#', '!'])) {
            continue;
        }
        line.push_str(raw);
        continued = raw.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1;
        if continued {
            line.pop();
            if !remaining.is_empty() {
                continue;
            }
        }
        if !line.is_empty() {
            let (key, value) = pair(&line)?;
            fields.insert(key, value);
            line.clear();
        }
    }
    Ok(fields)
}
fn escape(out: &mut String, text: &str, key: bool) {
    for (i, ch) in text.chars().enumerate() {
        match ch {
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            '\u{c}' => out.push_str(r"\f"),
            ' ' if key || i == 0 => out.push_str(r"\ "),
            '\\' | '=' | ':' | '#' | '!' => {
                out.push('\\');
                out.push(ch);
            }
            ' '..='~' => out.push(ch),
            _ => {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    let _ = write!(out, "\\u{unit:04X}");
                }
            }
        }
    }
}
pub fn encode_properties(fields: &Properties) -> String {
    let mut out = String::from("#Kibo scan configuration\n");
    for (key, value) in fields {
        escape(&mut out, key, true);
        out.push('=');
        escape(&mut out, value, false);
        out.push('\n');
    }
    out
}

pub fn file_name(name: &str) -> String {
    let mut stem: String = name
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    stem.push_str(EXT);
    stem
}

pub struct ScanConfigStore {
    directory: PathBuf,
}
impl ScanConfigStore {
    pub fn for_home(home: &Path) -> Self {
        Self::new(home.join(".kibo").join("scan-configs"))
    }
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }
    fn path(&self, name: &str) -> io::Result<PathBuf> {
        let filename = file_name(name);
        if filename == EXT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Missing configuration name.",
            ));
        }
        Ok(self.directory.join(filename))
    }
    fn has_directory(&self) -> io::Result<bool> {
        match fs::symlink_metadata(&self.directory) {
            Ok(metadata) if metadata.is_dir() => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a library directory.",
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    pub fn names(&self) -> io::Result<Vec<String>> {
        if !self.has_directory()? {
            return Ok(Vec::new());
        }
        let entries = match fs::read_dir(&self.directory) {
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if let Some(stem) = name.strip_suffix(EXT) {
                if !stem.is_empty() && file_name(stem) == name {
                    out.push(stem.to_owned());
                }
            }
        }
        out.sort_by_cached_key(|name| name.to_lowercase());
        Ok(out)
    }
    pub fn exists(&self, name: &str) -> bool {
        self.has_directory().unwrap_or(false)
            && self
                .path(name)
                .and_then(fs::symlink_metadata)
                .is_ok_and(|m| m.is_file())
    }
    pub fn load(&self, name: &str) -> io::Result<ScanConfig> {
        let path = self.path(name)?;
        if !self.has_directory()? {
            return Err(io::ErrorKind::NotFound.into());
        }
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() {
            return Err(damaged("expected a regular file"));
        }
        let mut bytes = Vec::new();
        fs::File::open(path)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let fields = parse_properties(&bytes)?;
        Ok(ScanConfig::from_properties(name, fields))
    }
    pub fn save(&self, name: &str, config: &ScanConfig) -> io::Result<()> {
        let path = self.path(name)?;
        let text = encode_properties(&config.properties(name));
        if text.len() > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Configuration exceeds 64 MiB.",
            ));
        }
        private_files::ensure_directory(&self.directory)?;
        private_files::write_bytes(&path, text.as_bytes())
    }
    pub fn delete(&self, name: &str) -> io::Result<bool> {
        let path = self.path(name)?;
        if !self.has_directory()? {
            return Ok(false);
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Expected a configuration file.",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}
