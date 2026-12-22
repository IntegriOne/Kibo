//! View filters over recorded exchanges; they do not change the workspace.

mod script;
pub use script::FilterScript;

use super::{Entry, http_text::response_parts};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum Status {
    #[default]
    Any,
    NoResponse,
    Informational,
    Success,
    Redirect,
    ClientError,
    ServerError,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum Mime {
    #[default]
    Any,
    Html,
    Script,
    Xml,
    Json,
    Css,
    Image,
    Media,
    Text,
    Binary,
    Unknown,
}

/// Compiled once when the user applies a view filter.
#[derive(Clone, Debug, Serialize)]
pub struct ContentSearch {
    term: String,
    regex: bool,
    case: bool,
    negative: bool,
    #[serde(skip)]
    pattern: regex::Regex,
}

impl<'de> Deserialize<'de> for ContentSearch {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Options {
            term: String,
            regex: bool,
            case: bool,
            negative: bool,
        }
        let opts = Options::deserialize(de)?;
        Self::new(&opts.term, opts.regex, opts.case, opts.negative)
            .map_err(serde::de::Error::custom)
    }
}

impl PartialEq for ContentSearch {
    fn eq(&self, other: &Self) -> bool {
        self.options() == other.options()
    }
}

impl ContentSearch {
    pub fn new(term: &str, regex: bool, case: bool, negative: bool) -> Result<Self, regex::Error> {
        let expr = if regex {
            term.to_owned()
        } else {
            regex::escape(term)
        };
        let pattern = regex::RegexBuilder::new(&expr)
            .case_insensitive(!case)
            .build()?;
        Ok(Self {
            term: term.into(),
            regex,
            case,
            negative,
            pattern,
        })
    }

    pub fn options(&self) -> (&str, bool, bool, bool) {
        (&self.term, self.regex, self.case, self.negative)
    }

    fn matches(&self, entry: &Entry) -> bool {
        let found = if self.regex || self.term.contains('\n') {
            self.pattern
                .is_match(&format!("{}\n{}", entry.request, entry.response))
        } else {
            self.pattern.is_match(&entry.request) || self.pattern.is_match(&entry.response)
        };
        found != self.negative
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyLogging {
    #[default]
    All,
    InScope,
    Off,
}

impl std::fmt::Display for ProxyLogging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::All => "All local requests",
            Self::InScope => "In target scope only",
            Self::Off => "Off",
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebSocketHistory {
    pub hide_out: bool,
    pub hide_in: bool,
    pub notes: bool,
    pub highlighted: bool,
    pub scope: bool,
    pub term: String,
    pub regex: bool,
    pub case: bool,
    pub negative: bool,
    pub opcode: Option<u8>,
    /// Destination port in older Rust projects.
    pub port: String,
    pub listener_port: String,
}

pub const STATIC_EXTENSIONS: &str = "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyHistory {
    pub filter: HistoryFilter,
    pub script_mode: bool,
    pub script: FilterScript,
    pub off: bool,
    pub scope_only: bool,
}

impl Default for ProxyHistory {
    fn default() -> Self {
        Self {
            filter: HistoryFilter {
                hidden_mime: vec![Mime::Css, Mime::Image],
                exclude_extensions: STATIC_EXTENSIONS.into(),
                ..Default::default()
            },
            script_mode: false,
            script: FilterScript::default(),
            off: false,
            scope_only: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryFilter {
    pub status: Status,
    pub hidden_status: Vec<Status>,
    pub hidden_mime: Vec<Mime>,
    pub parameterised_only: bool,
    pub content: Option<ContentSearch>,
    pub mime: Mime,
    pub hide_not_found: bool,
    pub notes_only: bool,
    pub highlighted_only: bool,
    pub include_extensions: String,
    pub exclude_extensions: String,
}

impl HistoryFilter {
    pub fn matches(&self, entry: &Entry) -> bool {
        let status = match entry.status {
            0 => Status::NoResponse,
            100..=199 => Status::Informational,
            200..=299 => Status::Success,
            300..=399 => Status::Redirect,
            400..=499 => Status::ClientError,
            500..=599 => Status::ServerError,
            _ => Status::Any,
        };
        if (self.status != Status::Any && self.status != status)
            || self.hidden_status.contains(&status)
            || (self.hide_not_found && entry.status == 404)
        {
            return false;
        }
        if self.highlighted_only && entry.highlight.is_none() {
            return false;
        }
        if self.notes_only
            && !entry
                .annotation
                .as_ref()
                .is_some_and(|a| !a.notes.trim().is_empty())
        {
            return false;
        }
        if !self.include_extensions.is_empty() || !self.exclude_extensions.is_empty() {
            let ext = file_extension(entry.url.path());
            let matches = |token: &str| {
                !ext.is_empty()
                    && token
                        .strip_prefix('.')
                        .unwrap_or(token)
                        .eq_ignore_ascii_case(ext)
            };
            let mut include = extensions(&self.include_extensions).peekable();
            if (include.peek().is_some() && !include.any(matches))
                || extensions(&self.exclude_extensions).any(matches)
            {
                return false;
            }
        }
        if self.mime != Mime::Any || !self.hidden_mime.is_empty() {
            if entry.status == 0 {
                if self.mime != Mime::Any {
                    return false;
                }
            } else {
                let mime = response_mime(&entry.response);
                if (self.mime != Mime::Any && self.mime != mime) || self.hidden_mime.contains(&mime)
                {
                    return false;
                }
            }
        }
        (!self.parameterised_only || entry.has_parameters())
            && self.content.as_ref().is_none_or(|q| q.matches(entry))
    }
}

fn extensions(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|token| !token.is_empty())
}

fn file_extension(path: &str) -> &str {
    path.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext)
        .filter(|ext| ext.len() <= 8 && ext.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or_default()
}

impl Entry {
    pub fn file_extension(&self) -> &str {
        file_extension(self.url.path())
    }

    pub fn has_parameters(&self) -> bool {
        self.url.query().is_some_and(|q| !q.is_empty())
            || super::http_message::HttpMessage::new(self.request.as_bytes().to_vec())
                .has_parameters()
    }

    /// The unambiguous recorded Content-Type, without parameters.
    pub fn response_media_type(&self) -> Option<&str> {
        response_media_type(&self.response)
    }
}

fn response_media_type(response: &str) -> Option<&str> {
    let (headers, _) = response_parts(response);
    let mut values = headers.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("Content-Type").then_some(value)
    });
    let raw = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let media = raw.split(';').next()?.trim();
    let (kind, subtype) = media.split_once('/')?;
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    };
    (token(kind) && token(subtype)).then_some(media)
}

fn response_mime(response: &str) -> Mime {
    let Some(media) = response_media_type(response) else {
        return Mime::Unknown;
    };
    let media = media.to_ascii_lowercase();
    let (kind, subtype) = media.split_once('/').expect("validated media type");
    match (kind, subtype) {
        ("text", "html") | ("application", "xhtml+xml") => Mime::Html,
        (_, "javascript" | "ecmascript" | "x-javascript") => Mime::Script,
        ("text", "css") => Mime::Css,
        ("image", _) => Mime::Image,
        ("audio" | "video", _) => Mime::Media,
        (_, s) if s == "json" || s.ends_with("+json") => Mime::Json,
        (_, s) if s == "xml" || s.ends_with("+xml") => Mime::Xml,
        ("text", _) => Mime::Text,
        _ => Mime::Binary,
    }
}
