//! Read-only subset of the legacy HTTP history filter language.
//! Translate the original guard clauses into the existing history predicates.
//! No user code, subprocess or external compiler is invoked.
use super::{ContentSearch, Entry, HistoryFilter, Mime, Status, extensions};
use crate::proxy::history_filter as rust_filter;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const TYPES: [Mime; 8] = [
    Mime::Html,
    Mime::Script,
    Mime::Xml,
    Mime::Json,
    Mime::Css,
    Mime::Image,
    Mime::Text,
    Mime::Binary,
];
const BANDS: [Status; 5] = [
    Status::Informational,
    Status::Success,
    Status::Redirect,
    Status::ClientError,
    Status::ServerError,
];

#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct FilterScript {
    source: String,
    #[serde(skip)]
    program: Arc<Result<Program, String>>,
}

impl PartialEq for FilterScript {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}
impl Default for FilterScript {
    fn default() -> Self {
        Self::new(rust_filter::DEFAULT_SCRIPT.into())
    }
}
impl<'de> Deserialize<'de> for FilterScript {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::new(String::deserialize(deserializer)?))
    }
}
impl FilterScript {
    pub fn new(source: String) -> Self {
        Self {
            program: Arc::new(Program::parse(&source)),
            source,
        }
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn error(&self) -> Option<&str> {
        self.program.as_ref().as_ref().err().map(String::as_str)
    }
    pub fn matches(&self, entry: &Entry) -> bool {
        // Unknown scripts from another installation remain editable and inactive.
        let Ok(p) = self.program.as_ref() else {
            return true;
        };
        p.filter.matches(entry) && p.tail.matches(entry)
    }
}

impl HistoryFilter {
    pub fn to_script(&self, scope: bool) -> String {
        let mut out = rust_filter::HistoryFilter::everything();
        let status = |s| {
            (self.status == Status::Any || self.status == s) && !self.hidden_status.contains(&s)
        };
        let mime = |m| (self.mime == Mime::Any || self.mime == m) && !self.hidden_mime.contains(&m);
        out.in_scope_only = scope;
        out.notes_only = self.notes_only;
        out.highlighted_only = self.highlighted_only;
        out.hide_without_responses = !status(Status::NoResponse) || self.mime != Mime::Any;
        out.hide_not_found = self.hide_not_found;
        out.parameterised_only = self.parameterised_only;
        out.show_status = std::array::from_fn(|i| status(BANDS[i + 1]));
        out.show_mime = TYPES.map(mime);
        let list = |text: &str| {
            extensions(text)
                .map(|e| e.strip_prefix('.').unwrap_or(e))
                .collect::<Vec<_>>()
                .join(",")
        };
        out.ext_show_only = list(&self.include_extensions);
        out.ext_show_only_on = !out.ext_show_only.is_empty();
        out.ext_hide = list(&self.exclude_extensions);
        out.ext_hide_on = !out.ext_hide.is_empty();
        if let Some(term) = &self.content {
            let (text, regex, case, negative) = term.options();
            out.search_term = text.into();
            out.search_regex = regex;
            out.search_case_sensitive = case;
            out.search_negative = negative;
        }
        let source = out.to_script();
        let mut source = source
            .strip_suffix("return true;\n")
            .unwrap_or(&source)
            .to_owned();
        // Iced also distinguishes informational responses, media and missing MIME.
        if !status(Status::Informational) {
            source.push_str("if (response != null && response.statusCode() >= 100 && response.statusCode() < 200) return false;\n");
        }
        for (kind, name) in [(Mime::Media, "media"), (Mime::Unknown, "unknown")] {
            if !mime(kind) {
                source.push_str(&format!("if (response != null && Set.of(\"{name}\").contains(response.mimeType())) return false;\n"));
            }
        }
        source.push_str("return true;\n");
        source
    }
}

#[derive(Debug)]
struct Program {
    filter: HistoryFilter,
    tail: Predicate,
}

#[derive(Debug)]
enum Predicate {
    Always(bool),
    HasResponse(bool),
    Parameters(bool),
    Status(&'static str, u16),
    Method(String),
    Path(String),
    Url(String),
}

fn quoted(value: &str) -> Result<String, String> {
    serde_json::from_str(value.trim()).map_err(|_| "Expected a quoted string.".into())
}

impl Predicate {
    fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        match input {
            "true" => return Ok(Self::Always(true)),
            "false" => return Ok(Self::Always(false)),
            "requestResponse.hasResponse()" | "response != null" => {
                return Ok(Self::HasResponse(true));
            }
            "!requestResponse.hasResponse()" | "response == null" => {
                return Ok(Self::HasResponse(false));
            }
            _ => {}
        }
        let input = if let Some(rest) = input.strip_prefix("requestResponse.hasResponse() && ") {
            if !rest.starts_with("requestResponse.response().statusCode()") {
                return Err("Expected a status comparison.".into());
            }
            rest
        } else {
            input
        };
        let input = input.strip_prefix("requestResponse.").unwrap_or(input);
        if let Some(test) = input
            .strip_prefix("response().statusCode()")
            .or_else(|| input.strip_prefix("status"))
        {
            for op in ["<=", ">=", "==", "!=", "<", ">"] {
                if let Some(rhs) = test.trim().strip_prefix(op) {
                    let n = rhs
                        .trim()
                        .parse()
                        .map_err(|_| "Expected an HTTP status number.")?;
                    return Ok(Self::Status(op, n));
                }
            }
        }
        let field = input.strip_prefix("request().").unwrap_or(input);
        if field == "parameters().isEmpty()" {
            return Ok(Self::Parameters(false));
        }
        if input == "!requestResponse.request().parameters().isEmpty()" {
            return Ok(Self::Parameters(true));
        }
        let call = |prefix| field.strip_prefix(prefix).and_then(|s| s.strip_suffix(')'));
        if let Some(v) = call("method().equals(") {
            return Ok(Self::Method(quoted(v)?));
        }
        if let Some(v) = call("path().startsWith(") {
            return Ok(Self::Path(quoted(v)?));
        }
        if let Some(v) = call("url().contains(") {
            return Ok(Self::Url(quoted(v)?));
        }
        Err("Unsupported return expression. Choose an example or convert the settings.".into())
    }
    fn matches(&self, e: &Entry) -> bool {
        match self {
            Self::Always(v) => *v,
            Self::HasResponse(v) => (e.status != 0) == *v,
            Self::Parameters(v) => e.has_parameters() == *v,
            Self::Method(method) => e.method == *method,
            Self::Path(path) => e.url.path().starts_with(path),
            Self::Url(text) => e.url.as_str().contains(text),
            Self::Status(op, n) => {
                e.status != 0
                    && match *op {
                        "<" => e.status < *n,
                        "<=" => e.status <= *n,
                        ">" => e.status > *n,
                        ">=" => e.status >= *n,
                        "==" => e.status == *n,
                        _ => e.status != *n,
                    }
            }
        }
    }
}

fn strings(list: &str) -> Result<Vec<String>, String> {
    serde_json::from_str(&format!("[{list}]"))
        .map_err(|_| "Expected a list of quoted strings.".into())
}

fn search(expr: &str, negative: bool) -> Result<ContentSearch, String> {
    let (term, regex, case) = if let Some(pattern) = expr
        .strip_prefix("java.util.regex.Pattern.compile(")
        .and_then(|v| v.strip_suffix(").matcher(text).find()"))
    {
        let plain = pattern.strip_suffix(", java.util.regex.Pattern.CASE_INSENSITIVE");
        (quoted(plain.unwrap_or(pattern))?, true, plain.is_none())
    } else if let Some(v) = expr
        .strip_prefix("text.toLowerCase().contains(")
        .and_then(|v| v.strip_suffix(')'))
    {
        (quoted(v)?, false, false)
    } else if let Some(v) = expr
        .strip_prefix("text.contains(")
        .and_then(|v| v.strip_suffix(')'))
    {
        (quoted(v)?, false, true)
    } else {
        return Err("Unsupported search expression.".into());
    };
    ContentSearch::new(&term, regex, case, negative).map_err(|e| {
        e.to_string()
            .lines()
            .last()
            .unwrap_or("Invalid regex.")
            .into()
    })
}

impl Program {
    fn parse(source: &str) -> Result<Self, String> {
        if source.len() > 64 * 1024 {
            return Err("Filter exceeds 64 KiB.".into());
        }
        let mut filter = HistoryFilter::default();
        let mut found = None;
        let mut tail = None;
        for (i, line) in source.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let err = |reason: &str| format!("Line {}. {reason}", i + 1);
            if tail.is_some() {
                return Err(err("Unexpected statement after return."));
            }
            if let Some(test) = line
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
            {
                tail = Some(Predicate::parse(test).map_err(|e| err(&e))?);
                continue;
            }
            match line {
                "HttpRequest request = requestResponse.request();"
                | "HttpResponse response = requestResponse.hasResponse() ? requestResponse.response() : null;"
                | "int status = response == null ? 0 : response.statusCode();"
                | "String path = request.path();"
                | "int slash = path.lastIndexOf('/'), dot = path.lastIndexOf('.');"
                | "String extension = dot > slash ? path.substring(dot + 1).toLowerCase() : \"\";"
                | "String text = request.text() + \"\\n\" + (response == null ? \"\" : response.text());" =>
                {
                    continue;
                }
                "if (response == null) return false;" => {
                    filter.hidden_status.push(Status::NoResponse)
                }
                "if (request.parameters().isEmpty()) return false;" => {
                    filter.parameterised_only = true
                }
                "if (status == 404) return false;" => filter.hide_not_found = true,
                "if (response != null && response.statusCode() >= 100 && response.statusCode() < 200) return false;" => {
                    filter.hidden_status.push(Status::Informational)
                }
                "if (found) return false;" | "if (!found) return false;" => {
                    let expr = found.take().ok_or_else(|| err("Define found first."))?;
                    filter.content =
                        Some(search(expr, line.starts_with("if (found")).map_err(|e| err(&e))?);
                }
                _ => {
                    if let Some(expr) = line
                        .strip_prefix("boolean found = ")
                        .and_then(|v| v.strip_suffix(';'))
                    {
                        if filter.content.is_some() || found.is_some() {
                            return Err(err("Use one search condition."));
                        }
                        found = Some(expr);
                    } else if let Some(args) = line
                        .strip_prefix("if (response != null && Set.of(")
                        .and_then(|v| {
                            v.strip_suffix(").contains(response.mimeType())) return false;")
                        })
                    {
                        for name in strings(args).map_err(|e| err(&e))? {
                            let mime = match name.as_str() {
                                "media" => Mime::Media,
                                "unknown" => Mime::Unknown,
                                _ => {
                                    TYPES[rust_filter::MIME
                                        .iter()
                                        .position(|&v| v == name)
                                        .ok_or_else(|| err("Unknown MIME group."))?]
                                }
                            };
                            filter.hidden_mime.push(mime);
                        }
                    } else if let Some(args) =
                        line.strip_suffix(").contains(extension)) return false;")
                    {
                        let (dest, args) = if let Some(args) = args.strip_prefix("if (!Set.of(") {
                            (&mut filter.include_extensions, args)
                        } else {
                            (
                                &mut filter.exclude_extensions,
                                args.strip_prefix("if (Set.of(")
                                    .ok_or_else(|| err("Invalid extension list."))?,
                            )
                        };
                        let values = strings(args).map_err(|e| err(&e))?;
                        if !dest.is_empty()
                            || values.is_empty()
                            || values.iter().any(|v| {
                                v.is_empty() || v.contains(',') || v.contains(char::is_whitespace)
                            })
                        {
                            return Err(err("Use one nonempty list per extension rule."));
                        }
                        *dest = values.join(",");
                    } else if let Some(i) = (1..=5).find(|i| {
                        line == format!(
                            "if (status >= {i}00 && status < {}00) return false;",
                            i + 1
                        )
                    }) {
                        filter.hidden_status.push(BANDS[i - 1]);
                    } else {
                        return Err(err("Unsupported filter statement."));
                    }
                }
            }
        }
        if found.is_some() {
            return Err("Missing condition for found.".into());
        }
        Ok(Self {
            filter,
            tail: tail.ok_or("End the filter with a return statement.")?,
        })
    }
}
