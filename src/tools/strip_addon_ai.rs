//! Defensive add-on AI-stripper utility ported from `StripAddonAi`.
//!
//! Removes AI-assisted login/OpenAPI packages (`authhelper/llm`, `openapi/llm`),
//! dialogs (`AiAssisted*`, `AuthTestDialog*`), help pages (`/resources/help`),
//! `<extension>` / `<changes>` blocks in `ZapAddOn.xml`, and matching lines in
//! `Messages*.properties`, then verifies no AI marker remains in any
//! `org/zaproxy/` or root entry before replacing the archive.
//!
//! Note: `Cargo.toml` does not yet include a ZIP crate, so reading and atomic
//! archive replacement are delegated to [`AddonArchiveBackend`]. Wire a concrete
//! `zip` crate backend at integration before invoking CLI execution.

use std::{
    fmt, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddonEntry {
    pub name: String,
    pub time_millis: Option<i64>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripReport {
    pub file: PathBuf,
    pub dropped_files: usize,
    pub total_output_entries: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StripError {
    Io(String),
    RemainingAiReferences { file: PathBuf, entries: Vec<String> },
}

impl fmt::Display for StripError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "{msg}"),
            Self::RemainingAiReferences { file, entries } => {
                let name = file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| file.display().to_string());
                write!(
                    f,
                    "An AI-assisted part is still referenced in {name}: {entries:?}"
                )
            }
        }
    }
}

impl From<io::Error> for StripError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

pub trait AddonArchiveBackend {
    fn read_entries(&self, path: &Path) -> io::Result<Vec<AddonEntry>>;
    fn write_entries_atomic(&self, target: &Path, entries: &[AddonEntry]) -> io::Result<()>;
}

/// Equivalent to `Pattern.compile("authhelper/llm|openapi/llm|addon/llm|AiAssist|AiAuth|[Ll]lm\\b|LLM|\\bAI\\b")`.
pub fn has_ai_marker(input: &str) -> bool {
    if input.contains("authhelper/llm")
        || input.contains("openapi/llm")
        || input.contains("addon/llm")
        || input.contains("AiAssist")
        || input.contains("AiAuth")
        || input.contains("LLM")
    {
        return true;
    }

    let bytes = input.as_bytes();
    for i in 0..bytes.len() {
        // `[Ll]lm\b`: lowercase or uppercase 'L' followed by "lm" and a non-word (or EOF) char.
        if (bytes[i] == b'L' || bytes[i] == b'l')
            && bytes.get(i + 1..i + 3) == Some(b"lm")
            && !bytes.get(i + 3).copied().is_some_and(is_regex_word_byte)
        {
            return true;
        }
        // `\bAI\b`
        if bytes.get(i..i + 2) == Some(b"AI")
            && !i
                .checked_sub(1)
                .and_then(|prev| bytes.get(prev).copied())
                .is_some_and(is_regex_word_byte)
            && !bytes.get(i + 2).copied().is_some_and(is_regex_word_byte)
        {
            return true;
        }
    }
    false
}

fn is_regex_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn should_drop_entry(name: &str) -> bool {
    let base = match name.rfind('/') {
        Some(pos) => &name[pos + 1..],
        None => name,
    };
    name.contains("/authhelper/llm/")
        || name.contains("/openapi/llm/")
        || base.starts_with("AiAssisted")
        || base.starts_with("AuthTestDialog")
        || name.contains("/resources/help")
}

pub fn strip_manifest(xml: &str) -> String {
    let mut updated = xml.to_string();
    if let Some(c0) = updated.find("<changes>") {
        let content_start = c0 + "<changes>".len();
        if let Some(rel_end) = updated[content_start..].find("</changes>") {
            updated.replace_range(content_start..content_start + rel_end, "");
        }
    }

    let at = updated
        .find("authhelper.llm.ExtensionAuthhelperLlm")
        .or_else(|| updated.find("openapi.llm.ExtensionOpenApiLlm"));
    let Some(at) = at else {
        return updated;
    };

    let Some(start) = updated[..at].rfind("<extension") else {
        return updated;
    };
    let Some(rel_end) = updated[at..].find("</extension>") else {
        return updated;
    };
    let end = at + rel_end + "</extension>".len();
    updated.replace_range(start..end, "");
    updated
}

pub fn strip_messages(data: &[u8]) -> Vec<u8> {
    let text = latin1_to_string(data);
    let mut out = String::new();
    let mut first = true;
    for line in text.split('\n') {
        let key = line.split_once('=').map(|(k, _)| k).unwrap_or(line);
        let skip = key.contains(".ai.")
            || key.contains(".llm.")
            || key.trim().ends_with(".ai")
            || has_ai_marker(line);
        if skip {
            continue;
        }
        if !first {
            out.push('\n');
        }
        first = false;
        out.push_str(line);
    }
    string_to_latin1(&out)
}

pub fn strip_entries(
    entries: Vec<AddonEntry>,
    file: &Path,
) -> Result<(Vec<AddonEntry>, usize), StripError> {
    let mut dropped = 0usize;
    let mut cleaned = Vec::with_capacity(entries.len());

    for entry in entries {
        if should_drop_entry(&entry.name) {
            dropped += 1;
            continue;
        }
        let data = if entry.name == "ZapAddOn.xml" {
            let xml = String::from_utf8_lossy(&entry.data);
            strip_manifest(&xml).into_bytes()
        } else if entry.name.contains("/Messages") && entry.name.ends_with(".properties") {
            strip_messages(&entry.data)
        } else {
            entry.data
        };
        cleaned.push(AddonEntry {
            name: entry.name,
            time_millis: entry.time_millis,
            data,
        });
    }

    let mut left = Vec::new();
    for entry in &cleaned {
        // Only inspect add-on's own files: bundled third-party deps may carry "AI" as a country code.
        if entry.name.contains('/') && !entry.name.starts_with("org/zaproxy/") {
            continue;
        }
        let text = latin1_to_string(&entry.data);
        if has_ai_marker(&entry.name) || has_ai_marker(&text) {
            left.push(entry.name.clone());
        }
    }

    if !left.is_empty() {
        return Err(StripError::RemainingAiReferences {
            file: file.to_path_buf(),
            entries: left,
        });
    }

    Ok((cleaned, dropped))
}

pub fn strip_addon_file(
    backend: &dyn AddonArchiveBackend,
    file: &Path,
) -> Result<StripReport, StripError> {
    let entries = backend.read_entries(file)?;
    let (cleaned, dropped_files) = strip_entries(entries, file)?;
    let total_output_entries = cleaned.len();
    backend.write_entries_atomic(file, &cleaned)?;
    Ok(StripReport {
        file: file.to_path_buf(),
        dropped_files,
        total_output_entries,
    })
}

fn latin1_to_string(data: &[u8]) -> String {
    data.iter().map(|&b| char::from(b)).collect()
}

fn string_to_latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|ch| u8::try_from(u32::from(ch)).unwrap_or(b'?'))
        .collect()
}
