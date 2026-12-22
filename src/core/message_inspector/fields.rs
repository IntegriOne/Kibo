//! Change one occurrence in an editor copy, keeping other bytes and line endings intact.
use super::{HttpMessage, ParamType};
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Attributes,
    Query,
    Form,
    Structured,
    Cookies,
    Headers,
}

pub enum Change<'a> {
    Add(&'a str, &'a str),
    Update(usize, &'a str, &'a str),
    Delete(usize),
    Move(usize, bool),
}

type Result<T> = std::result::Result<T, &'static str>;
const STALE: &str = "Select the field again.";
const INVALID: &str = "Check the HTTP message in Raw view.";

// URLDecoder leaves the original value in the detail view on malformed escapes.
pub fn decoded_value(value: &str) -> String {
    if value.match_indices('%').any(|(i, _)| {
        !value
            .as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    }) {
        return value.to_owned();
    }
    percent_encoding::percent_decode_str(&value.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned()
}

fn replace(raw: &str, range: Range<usize>, value: &str) -> Result<String> {
    raw.get(range.clone()).ok_or(INVALID)?;
    let mut out = raw.to_owned();
    out.replace_range(range, value);
    Ok(out)
}

fn target(raw: &str) -> Result<Range<usize>> {
    let line = raw.lines().next().ok_or(INVALID)?;
    let start = line.find(' ').ok_or(INVALID)? + 1;
    let end = line.rfind(' ').ok_or(INVALID)?;
    if start >= end || !line[end + 1..].starts_with("HTTP/") {
        return Err(INVALID);
    }
    Ok(start..end)
}

pub fn set_protocol(raw: &str, http2: bool) -> Result<String> {
    let start = target(raw)?.end + 1;
    let end = raw.lines().next().ok_or(INVALID)?.len();
    replace(raw, start..end, if http2 { "HTTP/2" } else { "HTTP/1.1" })
}

fn attribute(raw: &str, index: usize, value: &str) -> Result<String> {
    if value.is_empty() || value.contains(char::is_whitespace) {
        return Err("Enter a value without spaces.");
    }
    let range = target(raw)?;
    match index {
        0 if token(value) => replace(raw, 0..range.start - 1, value),
        1 if !value.contains(['?', '#']) => {
            let path = raw[range.clone()].split('?').next().ok_or(INVALID)?;
            let mut start = range.start;
            if let Some((scheme, authority)) = path.split_once("://")
                && matches!(scheme, "http" | "https")
            {
                if !value.starts_with('/') {
                    return Err("Start the path with /.");
                }
                start += scheme.len() + 3 + authority.find('/').unwrap_or(authority.len());
            }
            replace(raw, start..range.start + path.len(), value)
        }
        _ => Err("Check the method or path. Edit query parameters separately."),
    }
}

fn token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn header_ranges(raw: &str) -> Vec<Range<usize>> {
    let mut lines = raw.split_inclusive('\n');
    let mut offset = lines.next().map_or(0, str::len);
    let mut ranges = Vec::new();
    for line in lines {
        let text = line.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            break;
        }
        ranges.push(offset..offset + text.len());
        offset += line.len();
    }
    ranges
}

fn add_header(raw: &str, header: &str) -> Result<String> {
    let at = raw.find('\n').ok_or(INVALID)? + 1;
    let eol = if raw[..at].ends_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    replace(raw, at..at, &format!("{header}{eol}"))
}

// Structured values have exact source offsets, but their names and separators
// belong to the enclosing document. Never reserialize sibling fields.
fn update_scalar(raw: &str, index: usize, value: &str) -> Result<String> {
    let message = HttpMessage::new(raw.as_bytes().to_vec());
    let field = message
        .parameters()
        .into_iter()
        .filter(|p| {
            matches!(
                p.kind,
                ParamType::Json | ParamType::Xml | ParamType::Multipart
            )
        })
        .nth(index)
        .ok_or(STALE)?;
    let r = field.value_range;
    let old = raw.get(r.clone()).ok_or(INVALID)?;
    if old.contains(['\r', '\n']) || value.contains(char::is_control) {
        return Err("Edit multiline values in Raw view.");
    }
    let before = raw[..r.start].chars().next_back();
    match field.kind {
        ParamType::Json => {
            let quoted = before == Some('"') && raw[r.end..].starts_with('"');
            let valid = if quoted {
                serde_json::from_str::<String>(&format!("\"{value}\"")).is_ok()
            } else {
                matches!(
                    serde_json::from_str(value),
                    Ok(serde_json::Value::Bool(_)
                        | serde_json::Value::Number(_)
                        | serde_json::Value::Null)
                )
            };
            if !valid {
                return Err("Enter a valid JSON value using the existing quoting.");
            }
        }
        ParamType::Xml => {
            if value.contains('<')
                || value.contains("]]>")
                || before.is_some_and(|q| matches!(q, '\'' | '"') && value.contains(q))
                || quick_xml::escape::unescape(value).is_err()
            {
                return Err("Escape special characters in XML values.");
            }
        }
        ParamType::Multipart => {
            if value.starts_with("--") {
                return Err("Edit boundary-like lines in Raw view.");
            }
        }
        _ => return Err(STALE),
    }
    replace(raw, r, value)
}

impl Group {
    pub fn supports_rows(self) -> bool {
        !matches!(self, Self::Attributes | Self::Structured)
    }

    fn row(self, name: &str, value: &str) -> Result<String> {
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_control) || value.contains(['\r', '\n', '\0'])
        {
            return Err("Enter a field name and a single-line value.");
        }
        match self {
            Self::Headers if token(name) => Ok(format!("{name}: {value}")),
            Self::Cookies if token(name) && !value.contains(';') => Ok(format!("{name}={value}")),
            Self::Query | Self::Form
                if !name.contains(['&', '='])
                    && !value.contains('&')
                    && (self == Self::Form
                        || !(name.contains([' ', '#']) || value.contains([' ', '#']))) =>
            {
                Ok(format!("{name}={value}"))
            }
            Self::Headers => Err("Enter a valid header name."),
            Self::Cookies => Err("Check the cookie name and remove semicolons from the value."),
            _ => Err("URL-encode separators and spaces before applying."),
        }
    }

    pub fn change(self, raw: &str, change: Change<'_>) -> Result<String> {
        if self == Self::Structured {
            return match change {
                Change::Update(index, _, value) => update_scalar(raw, index, value),
                _ => Err("Edit this document's structure in Raw view."),
            };
        }
        if self == Self::Attributes {
            return match change {
                Change::Update(index, _, value) if !value.contains(char::is_control) => {
                    attribute(raw, index, value)
                }
                _ => Err("Edit the method or path in place."),
            };
        }
        let ranges: Vec<Range<usize>> = if self == Self::Headers {
            header_ranges(raw)
        } else {
            let m = HttpMessage::new(raw.as_bytes().to_vec());
            let kind = match self {
                Self::Query => ParamType::Url,
                Self::Cookies => ParamType::Cookie,
                Self::Form => ParamType::Body,
                _ => unreachable!(),
            };
            let params = m.parameters();
            if self == Self::Form
                && !params.iter().any(|p| p.kind == kind)
                && !m.header("Content-Type").is_some_and(|v| {
                    v.split(';').next().is_some_and(|t| {
                        t.trim()
                            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                    })
                })
            {
                return Err("Edit this body in Raw view.");
            }
            params
                .into_iter()
                .filter(|p| p.kind == kind)
                .map(|p| p.name_range.start..p.value_range.end)
                .collect()
        };
        let range = |i| ranges.get(i).cloned().ok_or(STALE);
        match change {
            Change::Add(name, value) => {
                let row = self.row(name, value)?;
                match self {
                    Self::Headers => add_header(raw, &row),
                    Self::Query => {
                        let r = target(raw)?;
                        let sep = match raw[r.clone()].split_once('?') {
                            None => "?",
                            Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
                            Some(_) => "&",
                        };
                        replace(raw, r.end..r.end, &format!("{sep}{row}"))
                    }
                    Self::Cookies => {
                        if let Some(r) = header_ranges(raw).into_iter().find(|r| {
                            raw[r.clone()]
                                .split_once(':')
                                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("cookie"))
                        }) {
                            let sep = if ranges.is_empty() { " " } else { "; " };
                            replace(raw, r.end..r.end, &format!("{sep}{row}"))
                        } else {
                            add_header(raw, &format!("Cookie: {row}"))
                        }
                    }
                    Self::Form => {
                        if !raw.contains("\r\n\r\n") && !raw.contains("\n\n") {
                            return Err(INVALID);
                        }
                        let sep = if ranges.is_empty() || raw.ends_with('&') {
                            ""
                        } else {
                            "&"
                        };
                        Ok(format!("{raw}{sep}{row}"))
                    }
                    Self::Attributes | Self::Structured => unreachable!(),
                }
            }
            Change::Update(i, name, value) => replace(raw, range(i)?, &self.row(name, value)?),
            Change::Move(i, down) => {
                let j = if down {
                    i.checked_add(1)
                } else {
                    i.checked_sub(1)
                }
                .ok_or(STALE)?;
                let a = range(i.min(j))?;
                let b = range(i.max(j))?;
                let mut out = replace(raw, b.clone(), raw.get(a.clone()).ok_or(INVALID)?)?;
                out.replace_range(a, raw.get(b).ok_or(INVALID)?);
                Ok(out)
            }
            Change::Delete(i) => {
                let mut r = range(i)?;
                if self == Self::Headers {
                    let rest = &raw[r.end..];
                    r.end += if rest.starts_with("\r\n") {
                        2
                    } else {
                        usize::from(rest.starts_with('\n'))
                    };
                } else if let Some(next) = ranges.get(i + 1) {
                    r.end = next.start;
                } else if i > 0 {
                    r.start = ranges[i - 1].end;
                } else if self == Self::Query && raw[..r.start].ends_with('?') {
                    r.start -= 1;
                } else if self == Self::Cookies {
                    let index = header_ranges(raw)
                        .iter()
                        .position(|h| h.contains(&r.start))
                        .ok_or(INVALID)?;
                    return Self::Headers.change(raw, Change::Delete(index));
                }
                replace(raw, r, "")
            }
        }
    }
}
