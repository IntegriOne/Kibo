//! Recognize a single read-only return expression, without invoking a compiler.
use kibo::{Entry, core::http_message::HttpMessage};

pub(super) const EXAMPLES: &[(&str, &str)] = &[
    (
        "Status code",
        r#"return requestResponse.response() == null ? "" : requestResponse.response().statusCode();"#,
    ),
    (
        "Response header",
        r#"return requestResponse.response().header("Content-Type");"#,
    ),
    (
        "Request header",
        r#"return requestResponse.request().header("Accept");"#,
    ),
    (
        "Request method",
        "return requestResponse.request().method();",
    ),
    ("Path", "return requestResponse.request().path();"),
    ("Query", "return requestResponse.request().query();"),
    ("URL", "return requestResponse.request().url();"),
    ("MIME type", "return requestResponse.response().mimeType();"),
    (
        "Response body length",
        "return requestResponse.response().body().length;",
    ),
    (
        "Request body length",
        "return requestResponse.request().body().length;",
    ),
    (
        "Parameter count",
        "return requestResponse.request().parameters().size();",
    ),
    ("Has response", "return requestResponse.hasResponse();"),
];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::traffic::table) enum Value {
    Empty,
    Number(i64),
    Text(String),
}

impl Value {
    pub(in crate::traffic::table) fn display(self) -> String {
        match self {
            Self::Empty => String::new(),
            Self::Number(n) => n.to_string(),
            Self::Text(s) => s,
        }
    }
}

#[derive(Clone, PartialEq)]
pub(in crate::traffic::table) enum Expression {
    Status { zero_if_missing: bool },
    HasResponse,
    Header { response: bool, name: String },
    BodyLength { response: bool },
    Method,
    Path,
    Query,
    Url,
    Mime,
    Parameters,
    Number(i64),
    Text(String),
}

impl Expression {
    pub(super) fn parse(source: &str) -> Result<Self, &'static str> {
        let body = source
            .trim()
            .strip_prefix("return")
            .filter(|v| v.starts_with(char::is_whitespace))
            .and_then(|s| s.trim().strip_suffix(';'))
            .ok_or("Use a single return expression ending in a semicolon.")?
            .trim();
        if let Ok(n) = body.parse::<i64>() {
            return Ok(Self::Number(n));
        }
        if let Ok(text) = serde_json::from_str::<String>(body) {
            return Ok(Self::Text(text));
        }
        let compact = body.split_whitespace().collect::<String>();
        let expr = match compact.as_str() {
            "requestResponse.response().statusCode()"
            | r#"requestResponse.response()==null?"":requestResponse.response().statusCode()"# => {
                Self::Status {
                    zero_if_missing: false,
                }
            }
            "requestResponse.response()==null?0:requestResponse.response().statusCode()" => {
                Self::Status {
                    zero_if_missing: true,
                }
            }
            "requestResponse.hasResponse()" => Self::HasResponse,
            "requestResponse.request().method()" => Self::Method,
            "requestResponse.request().url()" => Self::Url,
            "requestResponse.request().path()" => Self::Path,
            "requestResponse.request().query()" => Self::Query,
            "requestResponse.request().parameters().size()" => Self::Parameters,
            "requestResponse.response().mimeType()" => Self::Mime,
            "requestResponse.request().body().length" => Self::BodyLength { response: false },
            "requestResponse.response().body().length" => Self::BodyLength { response: true },
            _ => {
                for (prefix, response) in [
                    ("requestResponse.request().header(", false),
                    ("requestResponse.response().header(", true),
                ] {
                    if let Some(arg) = body.strip_prefix(prefix).and_then(|s| s.strip_suffix(')')) {
                        let name = serde_json::from_str::<String>(arg.trim())
                            .ok()
                            .filter(|s| {
                                !s.is_empty()
                                    && s.bytes().all(|b| b.is_ascii_graphic() && b != b':')
                            })
                            .ok_or("Enter a quoted HTTP header name.")?;
                        return Ok(Self::Header { response, name });
                    }
                }
                return Err(
                    "Unsupported expression. Choose an example and edit the field or header name.",
                );
            }
        };
        Ok(expr)
    }

    pub(in crate::traffic::table) fn read(&self, e: &Entry) -> Value {
        use Value::*;
        let response = e.status != 0;
        let message = |is_response| {
            if is_response {
                e.response.as_str()
            } else {
                e.request.as_str()
            }
        };
        match self {
            Self::Status { zero_if_missing } if response || *zero_if_missing => {
                Number(e.status.into())
            }
            Self::HasResponse => Text(response.to_string()),
            Self::Method => Text(e.method.clone()),
            Self::Path => Text(e.url.path().into()),
            Self::Query => Text(e.url.query().unwrap_or_default().into()),
            Self::Url => Text(e.url.to_string()),
            Self::Mime if response => Text(super::super::Field::Mime.display(0, e)),
            Self::Parameters => Number(
                HttpMessage::new(e.request.as_bytes().to_vec())
                    .parameters()
                    .len() as i64,
            ),
            Self::BodyLength { response: r } if !*r || response => {
                let raw = message(*r);
                let body = raw
                    .split_once("\r\n\r\n")
                    .or_else(|| raw.split_once("\n\n"));
                Number(body.map_or(0, |(_, s)| s.len() as i64))
            }
            Self::Header { response: r, name } if !*r || response => message(*r)
                .lines()
                .skip(1)
                .take_while(|line| !line.is_empty())
                .find_map(|line| {
                    let (field, v) = line.split_once(':')?;
                    field
                        .eq_ignore_ascii_case(name)
                        .then(|| Text(v.trim().into()))
                })
                .unwrap_or(Empty),
            Self::Text(s) => Text(s.clone()),
            Self::Number(n) => Number(*n),
            _ => Empty,
        }
    }
}
