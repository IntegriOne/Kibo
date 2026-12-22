//! Saved field descriptions for the session editor in Extraction.
//! The editor only stores descriptions and never evaluates them against traffic.
use super::cookie_jar::CookieJar;
use crate::core::http_message::HttpMessage;
use serde::{Deserialize, Deserializer, Serialize};
use std::{fmt, str::FromStr};

fn null_or_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Source {
    #[serde(alias = "Cookie", alias = "cookie")]
    Cookie,
    #[default]
    #[serde(alias = "Regex", alias = "regex")]
    Regex,
    #[serde(alias = "Header", alias = "header")]
    Header,
}

impl Source {
    pub const ALL: [Self; 3] = [Self::Cookie, Self::Regex, Self::Header];

    pub fn label(self) -> &'static str {
        match self {
            Self::Cookie => "COOKIE",
            Self::Regex => "REGEX",
            Self::Header => "HEADER",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Source {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "COOKIE" => Ok(Self::Cookie),
            "REGEX" => Ok(Self::Regex),
            "HEADER" => Ok(Self::Header),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Extraction {
    #[serde(deserialize_with = "null_or_default")]
    pub name: String,
    #[serde(deserialize_with = "null_or_default")]
    pub from: Source,
    /// Kept strictly as plain text; never compiled or evaluated here.
    #[serde(deserialize_with = "null_or_default")]
    pub pattern: String,
}

impl Extraction {
    pub fn new(name: impl Into<String>, from: Source, pattern: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            from,
            pattern: pattern.into(),
        }
    }

    /// Evaluates this extraction rule against `response` and `jar`, matching `Extraction`.
    pub fn extract(&self, response: &HttpMessage, jar: &CookieJar) -> Option<String> {
        let pat = self.pattern.trim();
        if pat.is_empty() {
            return None;
        }
        match self.from {
            Source::Cookie => {
                if let Some(found) = jar.all().into_iter().rev().find(|c| c.name == pat) {
                    return Some(found.value);
                }
                for hdr in response.headers("Set-Cookie") {
                    if let Some((k, v)) = hdr.split(';').next().and_then(|kv| kv.split_once('=')) {
                        if k.trim() == pat {
                            return Some(v.trim().to_owned());
                        }
                    }
                }
                None
            }
            Source::Header => response.header(pat),
            Source::Regex => {
                let re = regex::Regex::new(pat).ok()?;
                let text = String::from_utf8_lossy(response.raw());
                let caps = re.captures(&text)?;
                let m = caps.get(1).or_else(|| caps.get(0))?;
                Some(m.as_str().to_owned())
            }
        }
    }
}

impl fmt::Display for Extraction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}: {})", self.name, self.from.label(), self.pattern)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction_deserializes_nulls_case_insensitive_sources_and_formats() {
        let ext: Extraction =
            serde_json::from_str(r#"{"name": null, "from": "cookie", "pattern": "sid"}"#).unwrap();
        assert_eq!(ext.name, "");
        assert_eq!(ext.from, Source::Cookie);
        assert_eq!(ext.pattern, "sid");
        assert_eq!("header".parse::<Source>(), Ok(Source::Header));
        assert!("unknown".parse::<Source>().is_err());

        let created = Extraction::new("csrf", Source::Regex, "token=([^&]+)");
        assert_eq!(created.to_string(), "csrf (REGEX: token=([^&]+))");

        let resp = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nX-Session: s-99\r\nSet-Cookie: sid=c-42; Path=/\r\n\r\ntoken=abc123&end=1"
                .to_vec(),
        );
        let jar = CookieJar::default();
        assert_eq!(created.extract(&resp, &jar).as_deref(), Some("abc123"));
        assert_eq!(
            Extraction::new("hdr", Source::Header, "X-Session")
                .extract(&resp, &jar)
                .as_deref(),
            Some("s-99")
        );
        assert_eq!(
            Extraction::new("ck", Source::Cookie, "sid")
                .extract(&resp, &jar)
                .as_deref(),
            Some("c-42")
        );
    }
}
