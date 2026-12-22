//! Local inspection of platform authentication preferences and saved challenges.
//! The inspector retains only profile metadata. It never constructs a credential header.
use super::{http_message::HttpMessage, network_config::host_matches, settings::Settings};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
};

pub const ON: &str = "auth.platform";
pub const ROWS: &str = "auth.platform.rows";
pub const PROMPT: &str = "auth.prompt";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Ntlm,
    Digest,
    Basic,
}
impl Scheme {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ntlm => "ntlm",
            Self::Digest => "digest",
            Self::Basic => "basic",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Ntlm => "NTLMv2",
            Self::Digest => "Digest",
            Self::Basic => "Basic",
        }
    }
}
pub fn offered(response: &HttpMessage) -> Vec<String> {
    let mut result = Vec::new();
    for header in response.headers("WWW-Authenticate") {
        if let Some(scheme) = header.split_ascii_whitespace().next() {
            let normalized = scheme.to_ascii_lowercase();
            if !result.contains(&normalized) {
                result.push(normalized);
            }
        }
    }
    result
}
pub fn choose(wanted: &str, available: &[String]) -> Option<Scheme> {
    let wanted = wanted.trim().to_ascii_lowercase();
    let mut candidates = [Scheme::Ntlm, Scheme::Digest, Scheme::Basic]
        .into_iter()
        .filter(|scheme| available.iter().any(|name| name == scheme.label()));
    candidates
        .clone()
        .find(|scheme| wanted.starts_with(scheme.label()))
        .or_else(|| candidates.next())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub row: usize,
    pub host_pattern: String,
    pub preference: String,
    pub has_domain: bool,
    pub has_workstation: bool,
}
impl Profile {
    /// Non-secret metadata summary for UI inspection (never retains or prints usernames/passwords).
    pub fn preview(&self) -> String {
        let mut out = String::new();
        let pref = if self.preference.is_empty() {
            "Auto"
        } else {
            self.preference.as_str()
        };
        if write!(out, "{} ({pref})", self.host_pattern).is_err() {}
        if self.has_domain {
            out.push_str(", domain");
        }
        if self.has_workstation {
            out.push_str(", workstation");
        }
        out
    }
}
/// The legacy settings table uses tab-delimited columns. Only keep the source
/// row and display metadata. User names and passwords stay out of the view.
pub fn profiles(rows: &str) -> Vec<Profile> {
    rows.lines()
        .enumerate()
        .filter_map(|(row, line)| {
            let mut cells = line.split('\t');
            if cells.next()?.trim().eq_ignore_ascii_case("false") {
                return None;
            }
            let host_pattern = cells.next()?.trim().to_string();
            if host_pattern.is_empty() {
                return None;
            }
            let preference = cells.next()?.trim().to_owned();
            // Username must be present; password slot must exist (even if empty), never retained.
            if cells.next()?.is_empty() {
                return None;
            }
            cells.next()?;
            Some(Profile {
                row,
                host_pattern,
                preference,
                has_domain: cells.next().is_some_and(|v| !v.trim().is_empty()),
                has_workstation: cells.next().is_some_and(|v| !v.trim().is_empty()),
            })
        })
        .collect()
}
#[derive(Debug, PartialEq, Eq)]
pub struct Challenge {
    pub offered: Vec<String>,
    pub profile_row: Option<usize>,
    pub scheme: Option<Scheme>,
    pub prompt: bool,
}

#[derive(Default)]
pub struct PlatformAuth {
    rows: Vec<Profile>,
    enabled: bool,
    ask: bool,
    declined: HashSet<String>,
    preferences: HashMap<String, Scheme>,
}
impl PlatformAuth {
    pub fn bind(&mut self, enabled: bool, ask: bool, rows: &str) {
        self.enabled = enabled;
        self.ask = ask;
        self.rows = profiles(rows);
        self.clear_prompt_decisions();
    }
    pub fn bind_settings(&mut self, settings: &Settings) {
        self.bind(
            settings.get_bool(ON, true),
            settings.get_bool(PROMPT, false),
            &settings.get(ROWS, ""),
        );
    }
    pub fn clear_prompt_decisions(&mut self) {
        self.declined.clear();
        self.preferences.clear();
    }
    pub fn profiles(&self) -> &[Profile] {
        &self.rows
    }
    pub fn profile_for(&self, host: &str) -> Option<&Profile> {
        self.rows
            .iter()
            .find(|p| host_matches(&p.host_pattern, host))
    }
    pub fn record_choice(&mut self, host: &str, scheme: Option<Scheme>) {
        let host = host.to_ascii_lowercase();
        if let Some(scheme) = scheme {
            self.declined.remove(&host);
            self.preferences.insert(host, scheme);
        } else {
            self.preferences.remove(&host);
            self.declined.insert(host);
        }
    }
    pub fn clear_choice(&mut self, host: &str) {
        let host = host.to_ascii_lowercase();
        self.preferences.remove(&host);
        self.declined.remove(&host);
    }
    pub fn inspect(&self, host: &str, response: &HttpMessage) -> Option<Challenge> {
        if !self.enabled || response.status_code() != 401 {
            return None;
        }
        let schemes = offered(response);
        if schemes.is_empty() {
            return None;
        }
        let profile = self.profile_for(host);
        let key = host.to_ascii_lowercase();
        let choice = profile
            .map(|row| row.preference.as_str())
            .or_else(|| self.preferences.get(&key).copied().map(Scheme::label));
        Some(Challenge {
            profile_row: profile.map(|row| row.row),
            scheme: choice.and_then(|wanted| choose(wanted, &schemes)),
            prompt: choice.is_none() && self.ask && !self.declined.contains(&key),
            offered: schemes,
        })
    }
}

/// Builds an HTTP Basic `Authorization` header value for runtime authentication.
pub fn basic_authorization_header(username: &str, password: &str) -> String {
    use base64::Engine as _;
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    format!("Basic {token}")
}

/// Builds an RFC 2617 MD5 Digest `Authorization` header value from a `WWW-Authenticate` challenge.
pub fn digest_authorization_header(
    challenge: &str,
    method: &str,
    uri: &str,
    username: &str,
    password: &str,
    nc: &str,
    cnonce: &str,
) -> Option<String> {
    use md5::{Digest as _, Md5};
    let param = |key: &str| -> Option<String> {
        let lower = challenge.to_ascii_lowercase();
        let needle = format!("{}=", key.to_ascii_lowercase());
        let idx = lower.find(&needle)?;
        let rest = &challenge[idx + needle.len()..];
        if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted.find('"')?;
            Some(quoted[..end].to_owned())
        } else {
            let end = rest.find([',', ' ', '\t']).unwrap_or(rest.len());
            Some(rest[..end].to_owned())
        }
    };
    let realm = param("realm")?;
    let nonce = param("nonce")?;
    let qop = param("qop");
    let opaque = param("opaque");

    let md5_hex = |s: &str| hex::encode(Md5::digest(s.as_bytes()));
    let ha1 = md5_hex(&format!("{username}:{realm}:{password}"));
    let ha2 = md5_hex(&format!("{}:{uri}", method.to_ascii_uppercase()));
    let response = if qop.as_deref().is_some_and(|q| q.contains("auth")) {
        md5_hex(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"))
    } else {
        md5_hex(&format!("{ha1}:{nonce}:{ha2}"))
    };

    let mut hdr = format!(
        "Digest username=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{response}\""
    );
    if qop.as_deref().is_some_and(|q| q.contains("auth")) {
        hdr.push_str(&format!(", qop=auth, nc={nc}, cnonce=\"{cnonce}\""));
    }
    if let Some(op) = opaque {
        hdr.push_str(&format!(", opaque=\"{op}\""));
    }
    Some(hdr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_auth_inspects_401_challenges_and_builds_basic_and_digest_headers() {
        let mut auth = PlatformAuth::default();
        auth.bind(
            true,
            true,
            "true\t*.example.test\tDigest\talice\tsecret\tCORP\tWS01\nfalse\tdisabled.test\tBasic\tbob\tpw\t\t",
        );
        assert_eq!(auth.profiles().len(), 1);
        assert!(auth.profiles()[0].preview().contains("*.example.test"));

        let resp = HttpMessage::new(
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"app\"\r\nWWW-Authenticate: Digest realm=\"app\", nonce=\"n1\", qop=\"auth\"\r\n\r\n"
                .to_vec(),
        );
        let challenge = auth.inspect("api.example.test", &resp).unwrap();
        assert_eq!(challenge.scheme, Some(Scheme::Digest));
        assert_eq!(challenge.profile_row, Some(0));
        assert!(!challenge.prompt);

        assert_eq!(
            basic_authorization_header("alice", "pw"),
            "Basic YWxpY2U6cHc="
        );
        let digest = digest_authorization_header(
            "Digest realm=\"app\", nonce=\"n1\", qop=\"auth\"",
            "GET",
            "/secret",
            "alice",
            "pw",
            "00000001",
            "abcdef",
        )
        .unwrap();
        assert!(digest.starts_with("Digest username=\"alice\""));
        assert!(digest.contains("qop=auth"));
    }
}
