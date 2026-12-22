//! Local exclusion previews and recorded session status from SessionGuard.
use super::{
    loop_check::LoopCheck,
    scan_auth::{State, Verdict},
};
use std::collections::HashSet;

pub const WHY_LOGOUT: &str = "log out link";
pub const WHY_LISTED: &str = "out of scope for this scan";
pub const WHY_TRACE: &str = "stack trace reference";
pub const WHY_LOOP: &str = "crawl loop";
pub const SOURCE_POSITION: &str =
    r"(?i)https?://[^/?#]+/[^?#]*\.[a-z][a-z0-9]{0,5}:\d+(?::\d+)?\)?";

fn starred(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '*' {
            escaped.push_str(".*");
            continue;
        }
        if !c.is_alphanumeric() && !matches!(c, '/' | ':' | '-' | '_') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

fn authority(value: &str) -> Option<&str> {
    let (scheme, rest) = value.split_once("://")?;
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")).then_some(rest)
}

pub fn either_scheme(address: &str) -> String {
    let address = address.trim();
    let Some(rest) = authority(address) else {
        return format!("(?i){}", starred(address));
    };
    let (host, suffix) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let host = host
        .rsplit_once(':')
        .filter(|(host, port)| {
            !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        })
        .map_or(host, |(host, _)| host);
    let name = if host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "[::1]") {
        r"(localhost|127\.0\.0\.1|\[::1\])".to_owned()
    } else {
        starred(host)
    };
    format!(r"(?i)https?://{name}(:\d+)?{}", starred(suffix))
}

pub fn logout_guess(site: &str) -> String {
    format!(
        r"{}/[^?#]*(log[-_]?out|sign[-_]?out|log[-_]?off|sign[-_]?off)[^?#]*(\?.*)?",
        either_scheme(site)
    )
}

pub fn avoid_patterns(typed: &str, sites: &[String]) -> Vec<String> {
    let text = typed.trim();
    if text.is_empty() {
        return Vec::new();
    }
    let tail = if text.contains('?') { "" } else { r"(\?.*)?" };
    if authority(text).is_some() {
        return vec![format!("{}{tail}", either_scheme(text))];
    }
    let prefix = if text.starts_with('/') { "" } else { "/.*" };
    let literal = starred(text);
    let mut seen = HashSet::new();
    sites
        .iter()
        .map(|site| format!("{}{prefix}{literal}{tail}", either_scheme(site)))
        .filter(|s| seen.insert(s.clone()))
        .collect()
}

pub struct Exclusion {
    pub pattern: String,
    pub reason: &'static str,
}

pub struct SessionGuard {
    pub sites: Vec<String>,
    pub avoid: Vec<String>,
    pub has_login: bool,
    pub skip_logout: bool,
    pub skip_loops: bool,
    pub waiting_for_login: bool,
}

impl Default for SessionGuard {
    fn default() -> Self {
        Self {
            sites: Vec::new(),
            avoid: Vec::new(),
            has_login: false,
            skip_logout: true,
            skip_loops: true,
            waiting_for_login: false,
        }
    }
}

impl SessionGuard {
    pub fn skip_rules(&self) -> Vec<Exclusion> {
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        let mut push = |pattern: String, reason: &'static str| {
            if seen.insert(pattern.clone()) {
                rows.push(Exclusion { pattern, reason });
            }
        };
        for typed in &self.avoid {
            for pattern in avoid_patterns(typed, &self.sites) {
                push(pattern, WHY_LISTED);
            }
        }
        if self.has_login && self.skip_logout {
            for site in &self.sites {
                push(logout_guess(site), WHY_LOGOUT);
            }
        }
        if self.skip_loops {
            push(SOURCE_POSITION.into(), WHY_TRACE);
        }
        rows
    }

    pub fn logout_patterns(&self) -> Vec<String> {
        self.skip_rules()
            .into_iter()
            .map(|row| row.pattern)
            .collect()
    }
    pub fn loop_check(&self) -> Option<LoopCheck> {
        self.skip_loops.then(LoopCheck::default)
    }

    /// The first explicit sign-out wins, then the last inconclusive result,
    /// then the last positive result. Preserve the index for the detail panel.
    pub fn verdict(results: &[Verdict]) -> Option<(usize, &Verdict)> {
        let mut unknown = None;
        let mut inside = None;
        for (index, result) in results.iter().enumerate() {
            let value = Some((index, result));
            match result.state {
                State::Out => return value,
                State::Unknown => unknown = value,
                State::In => inside = value,
            }
        }
        unknown.or(inside)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_guard_handles_loopback_wildcards_dedup_and_verdict_precedence() {
        let local_re = either_scheme("http://localhost:8080/api/*.json");
        assert!(local_re.contains(r"(localhost|127\.0\.0\.1|\[::1\])"));
        assert!(local_re.contains(r".*\.json"));

        let guard = SessionGuard {
            sites: vec![
                "http://localhost:8080".into(),
                "http://localhost:8080".into(),
            ],
            avoid: vec!["/logout".into(), "/logout".into()],
            has_login: true,
            skip_logout: true,
            skip_loops: true,
            waiting_for_login: false,
        };
        let rules = guard.skip_rules();
        let unique: HashSet<_> = rules.iter().map(|r| r.pattern.as_str()).collect();
        assert_eq!(unique.len(), rules.len());
        assert!(rules.iter().any(|r| r.reason == WHY_TRACE));
        assert!(rules.iter().any(|r| r.reason == WHY_LOGOUT));
        assert!(rules.iter().any(|r| r.reason == WHY_LISTED));

        assert_eq!(
            SessionGuard::verdict(&[
                Verdict {
                    state: State::In,
                    status: 200,
                    explanation: "ok".into(),
                },
                Verdict {
                    state: State::Unknown,
                    status: 200,
                    explanation: "unclear".into(),
                },
            ])
            .unwrap()
            .0,
            1
        );
        assert_eq!(
            SessionGuard::verdict(&[
                Verdict {
                    state: State::In,
                    status: 200,
                    explanation: "ok".into(),
                },
                Verdict {
                    state: State::Out,
                    status: 302,
                    explanation: "signed out".into(),
                },
                Verdict {
                    state: State::Unknown,
                    status: 200,
                    explanation: "unclear".into(),
                },
            ])
            .unwrap()
            .0,
            1
        );
    }
}
