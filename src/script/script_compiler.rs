//! Source identities, diagnostics and callback caching from ScriptCompiler.
//! Built-in templates resolve to native callbacks. Arbitrary legacy source needs
//! an explicitly supplied compiler backend and is never executed by this module.
use super::{
    check_fn::CheckFn,
    compiled::Compiled,
    custom_action_fn::CustomActionFn,
    filter_fn::FilterFn,
    samples::{CUSTOM_ACTIONS, SCAN_CHECKS},
    script_engine::ActionCompiler,
    script_kind::ScriptKind,
    table_column_fn::TableColumnFn,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, OnceLock},
};

pub const HEADER_LINES: usize = 7;
pub const CACHE_SIZE: usize = 32;
const PACKAGE: &str = "opensuite.script.gen";
pub const NO_COMPILER: &str = "this runtime supports built-in script templates only";
pub const EXIT_MESSAGE: &str = "a script may not exit Kibo (System.exit / Runtime.halt)";
pub const STRUCTURE_MESSAGE: &str =
    "a script is the body of one method: it cannot add fields, methods or initialisers";

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn script_line_count(text: &str) -> usize {
    normalize_newlines(text).lines().count().max(1)
}

pub fn sha256(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

pub fn user_line(generated: usize, lines: usize) -> usize {
    generated
        .saturating_sub(HEADER_LINES)
        .clamp(1, lines.max(1))
}

/// Map a generated class 1-based line number back to the 1-based line in `body`,
/// accounting for CRLF and standalone CR line endings.
pub fn editor_line(body: &str, generated: usize) -> usize {
    user_line(generated, script_line_count(body))
}

/// Return the UTF-16 character range `[start, end)` in `body` (with CRLF/CR normalized
/// to LF as editors expect) for a 1-based line number.
pub fn line_utf16_span(body: &str, one_based_line: usize) -> (usize, usize) {
    let normalized = normalize_newlines(body);
    let target = one_based_line.saturating_sub(1);
    let mut current_line = 0usize;
    let mut utf16_pos = 0usize;
    let mut start = None;
    for ch in normalized.chars() {
        if current_line == target && start.is_none() {
            start = Some(utf16_pos);
        }
        if ch == '\n' {
            if current_line == target {
                let s = start.unwrap_or(utf16_pos);
                return (s, utf16_pos);
            }
            current_line += 1;
        }
        utf16_pos += ch.len_utf16();
    }
    let s = start.unwrap_or(utf16_pos);
    (s, utf16_pos)
}

pub fn script_line(class_name: &str, trace: &[(&str, i32)]) -> Option<usize> {
    if class_name.is_empty() {
        return None;
    }
    trace.iter().find_map(|&(class, line)| {
        let suffix = class.strip_prefix(class_name)?;
        (line > 0 && (suffix.is_empty() || suffix.starts_with('$')))
            .then(|| (line as usize).saturating_sub(HEADER_LINES).max(1))
    })
}

fn summary(message: &str) -> String {
    let normalized = normalize_newlines(message);
    let first = normalized.split('\n').next().unwrap_or_default().trim();
    let first = if first.is_empty() { "error" } else { first };
    if let Some(symbol) = normalized
        .split('\n')
        .find_map(|line| line.trim().strip_prefix("symbol:"))
    {
        format!("{first} ({})", symbol.trim().replace("java.lang.", ""))
    } else {
        first.to_owned()
    }
}

#[derive(Clone)]
pub enum Callback {
    Action(Arc<dyn CustomActionFn>),
    Check(Arc<dyn CheckFn>),
    Filter(Arc<dyn FilterFn>),
    Column(Arc<dyn TableColumnFn>),
}
impl Callback {
    fn kind(&self) -> ScriptKind {
        match self {
            Self::Action(_) => ScriptKind::CustomAction,
            Self::Check(_) => ScriptKind::ScanCheck,
            Self::Filter(_) => ScriptKind::Filter,
            Self::Column(_) => ScriptKind::TableColumn,
        }
    }
}

pub struct Source<'a> {
    pub kind: ScriptKind,
    pub class_name: String,
    pub body: &'a str,
}

impl Source<'_> {
    pub fn wrapped(&self) -> String {
        let interface = self.kind.interface();
        let class = self.class_name.rsplit('.').next().unwrap_or_default();
        let signature = self.kind.signature();
        let body = normalize_newlines(self.body);
        format!(
            "package {PACKAGE};\nimport opensuite.script.api.*;\nimport opensuite.script.{interface};\nimport java.util.*;\nimport java.nio.charset.*;\npublic final class {class} implements {interface} {{\npublic {signature} throws Exception {{\n{body}\n}}}}\n"
        )
    }

    fn errors(&self, diagnostics: Vec<Diagnostic>) -> Vec<String> {
        let lines = script_line_count(self.body);
        let mut unique = HashSet::new();
        let mut messages = Vec::new();
        for diagnostic in diagnostics {
            let (line, reason) = match diagnostic {
                Diagnostic::Error(line, text) => (line, summary(&text)),
                Diagnostic::ExtraMember(line) => (line, STRUCTURE_MESSAGE.to_owned()),
                Diagnostic::ProcessExit(line) => (line, EXIT_MESSAGE.to_owned()),
                Diagnostic::Load(text) => (1, format!("the script could not be loaded: {text}")),
            };
            let message = format!("line {}: {reason}", user_line(line, lines));
            if unique.insert(message.clone()) {
                messages.push(message);
            }
        }
        if messages.is_empty() {
            messages.push("line 1: the script did not compile".into());
        }
        messages
    }
}

pub enum Diagnostic {
    Error(usize, String),
    ExtraMember(usize),
    ProcessExit(usize),
    Load(String),
}

/// Only a trusted host can provide this backend. It must reject extra members
/// and process exit calls before returning any callback.
pub trait Backend: Send + Sync {
    fn compile(&self, source: &Source<'_>) -> Result<Callback, Vec<Diagnostic>>;
}

type Cache = VecDeque<(String, Compiled<Callback>)>;

#[derive(Default)]
pub struct ScriptCompiler {
    backend: Option<Arc<dyn Backend>>,
    cache: Mutex<Cache>,
}

impl ScriptCompiler {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self {
            backend: Some(backend),
            cache: Mutex::default(),
        }
    }

    pub fn shared() -> &'static Self {
        static SHARED: OnceLock<ScriptCompiler> = OnceLock::new();
        SHARED.get_or_init(Self::default)
    }

    pub fn available(&self) -> bool {
        self.backend.is_some()
    }

    pub fn cache_len(&self) -> usize {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn cache_contains(&self, kind: ScriptKind, body: &str) -> bool {
        let key = format!("{}{}", kind.prefix(), sha256(body));
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(id, _)| *id == key)
    }

    fn built_in(kind: ScriptKind, source: &str) -> Option<Callback> {
        let normalized = normalize_newlines(source);
        let same = |sample: &str| normalize_newlines(sample).lines().eq(normalized.lines());
        match kind {
            ScriptKind::CustomAction => CUSTOM_ACTIONS
                .into_iter()
                .find(|(_, s, _)| same(s))
                .map(|(_, _, action)| Callback::Action(Arc::new(action))),
            ScriptKind::ScanCheck => SCAN_CHECKS
                .into_iter()
                .find(|(_, s, _)| same(s))
                .map(|(_, _, check)| Callback::Check(Arc::new(check))),
            _ => None,
        }
    }

    pub fn compile(&self, kind: ScriptKind, body: &str) -> Compiled<Callback> {
        let hash = sha256(body);
        let key = format!("{}{hash}", kind.prefix());
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(index) = cache.iter().position(|(id, _)| *id == key) {
                if let Some((id, compiled)) = cache.remove(index) {
                    cache.push_back((id, compiled.clone()));
                    return compiled;
                }
            }
        }
        let source = Source {
            kind,
            class_name: format!("{PACKAGE}.{}{}", kind.prefix(), &hash[..16]),
            body,
        };
        // Do not keep the cache lock while the host produces a callback.
        let result = if let Some(builtin) = Self::built_in(kind, body) {
            Ok(builtin)
        } else if let Some(backend) = self.backend.as_ref() {
            match backend.compile(&source) {
                Ok(callback) if callback.kind() == kind => Ok(callback),
                Ok(_) => Err(vec![
                    "line 1: callback type does not match the script kind".into(),
                ]),
                Err(errors) => Err(source.errors(errors)),
            }
        } else {
            Err(vec![NO_COMPILER.to_owned()])
        };
        let class_name = if result.is_ok() {
            source.class_name
        } else {
            String::new()
        };
        let compiled = Compiled { class_name, result };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|(id, _)| *id != key);
        if cache.len() >= CACHE_SIZE {
            cache.pop_front();
        }
        cache.push_back((key, compiled.clone()));
        compiled
    }

    fn typed<T>(
        &self,
        kind: ScriptKind,
        text: &str,
        select: impl FnOnce(Callback) -> Option<T>,
    ) -> Compiled<T> {
        let compiled = self.compile(kind, text);
        Compiled {
            class_name: compiled.class_name,
            result: compiled.result.and_then(|value| {
                select(value).ok_or_else(|| vec!["line 1: incompatible callback".into()])
            }),
        }
    }

    pub fn compile_custom_action(&self, text: &str) -> Compiled<Arc<dyn CustomActionFn>> {
        self.typed(ScriptKind::CustomAction, text, |c| match c {
            Callback::Action(f) => Some(f),
            _ => None,
        })
    }
    pub fn compile_check(&self, text: &str) -> Compiled<Arc<dyn CheckFn>> {
        self.typed(ScriptKind::ScanCheck, text, |c| match c {
            Callback::Check(f) => Some(f),
            _ => None,
        })
    }
    pub fn compile_filter(&self, text: &str) -> Compiled<Arc<dyn FilterFn>> {
        self.typed(ScriptKind::Filter, text, |c| match c {
            Callback::Filter(f) => Some(f),
            _ => None,
        })
    }
    pub fn compile_column(&self, text: &str) -> Compiled<Arc<dyn TableColumnFn>> {
        self.typed(ScriptKind::TableColumn, text, |c| match c {
            Callback::Column(f) => Some(f),
            _ => None,
        })
    }
}

impl ActionCompiler for ScriptCompiler {
    fn available(&self) -> bool {
        ScriptCompiler::available(self)
    }
    fn compile_action(&self, source: &str) -> Compiled<Arc<dyn CustomActionFn>> {
        self.compile_custom_action(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_compiler_maps_lines_utf16_spans_and_rejects_unbacked_source() {
        assert_eq!(editor_line("a\r\nb\rc", HEADER_LINES + 2), 2);
        assert_eq!(line_utf16_span("hi\r\nworld", 2), (3, 8));
        assert_eq!(
            script_line(
                "opensuite.script.gen.S1",
                &[("opensuite.script.gen.S1$1", (HEADER_LINES + 4) as i32)]
            ),
            Some(4)
        );

        let compiler = ScriptCompiler::default();
        let compiled = compiler.compile_check("return;");
        assert!(!compiled.errors().is_empty());
    }
}
