//! Match and replace over stored project data. Never modifies a live connection.
use crate::proxy::match_replace_rule::{self as types, MatchReplaceRule as Rule, MatchRules};
use crate::{Entry, Project, core::bytes::PayloadEncoding, websocket::Direction};
use regex::{Regex, RegexBuilder};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Http,
    WebSocket,
}

impl Kind {
    pub fn types(self) -> &'static [&'static str] {
        match self {
            Self::Http => types::TYPES,
            Self::WebSocket => types::WS_TYPES,
        }
    }
    pub fn list(self, cfg: &MatchRules) -> &[Rule] {
        match self {
            Self::Http => &cfg.http,
            Self::WebSocket => &cfg.websocket,
        }
    }
    pub fn scoped(self, cfg: &MatchRules) -> bool {
        match self {
            Self::Http => cfg.http_in_scope,
            Self::WebSocket => cfg.websocket_in_scope,
        }
    }
}

pub fn pattern(r: &Rule) -> Result<Regex, String> {
    let expr = if r.literal {
        regex::escape(&r.match_expr)
    } else {
        r.match_expr.clone()
    };
    RegexBuilder::new(&expr)
        .case_insensitive(true)
        .build()
        .map_err(|e| {
            format!(
                "Invalid match expression. {}",
                e.to_string().lines().last().unwrap_or("Check the regex.")
            )
        })
}

// A short expression can expand into a very large string after several rules.
const LIMIT: usize = 16 * 1024 * 1024;
fn replace(text: &str, re: &Regex, value: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut start = 0;
    for m in re.find_iter(text) {
        if out.len() + m.start() - start + value.len() > LIMIT {
            return Err("Replacement exceeds the 16 MiB preview limit.".into());
        }
        out.push_str(&text[start..m.start()]);
        out.push_str(value);
        start = m.end();
    }
    out.push_str(&text[start..]);
    Ok(out)
}

fn http(text: &str, r: &Rule, re: &Regex, encoding: PayloadEncoding) -> Result<String, String> {
    let nl = if text
        .split_once('\n')
        .is_some_and(|(line, _)| line.ends_with('\r'))
    {
        "\r\n"
    } else {
        "\n"
    };
    let sep = format!("{nl}{nl}");
    let (head, body) = text.split_once(&sep).unwrap_or((text, ""));
    let (first, headers) = head.split_once(nl).unwrap_or((head, ""));
    let mut out = match r.rule_type.as_str() {
        types::REQ_FIRST_LINE => format!(
            "{}{}",
            replace(first, re, &r.replace)?,
            &head[first.len()..]
        ),
        types::REQ_BODY | types::RESP_BODY => {
            if !text.contains(&sep) {
                return Ok(text.into());
            }
            let edited = replace(body, re, &r.replace)?;
            // Preserve the archive's line endings and avoid inventing a wire size for encoded bodies.
            let encoded =
                headers
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .any(|(name, _)| {
                        name.eq_ignore_ascii_case("transfer-encoding")
                            || name.eq_ignore_ascii_case("content-encoding")
                    });
            let length = encoding.byte_len(&edited);
            if encoded || length == encoding.byte_len(body) {
                return Ok(format!("{head}{sep}{edited}"));
            }
            let mut out = first.to_owned();
            for line in headers.lines() {
                out.push_str(nl);
                if let Some((name, _)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    out.push_str(&format!("{name}: {length}"));
                } else {
                    out.push_str(line);
                }
            }
            out.push_str(&sep);
            out.push_str(&edited);
            return Ok(out);
        }
        _ => {
            let mut out = first.to_owned();
            for line in headers.split(nl).filter(|l| !l.is_empty()) {
                let line = if r.match_expr.trim().is_empty() {
                    line.into()
                } else {
                    replace(line, re, &r.replace)?
                };
                if !line.is_empty() {
                    out.push_str(nl);
                    out.push_str(&line)
                }
                if out.len() > LIMIT {
                    return Err("Headers exceed the preview limit.".into());
                }
            }
            if r.match_expr.trim().is_empty() {
                out.push_str(nl);
                out.push_str(r.replace.trim_end_matches(['\r', '\n']))
            }
            out
        }
    };
    out.push_str(&text[head.len()..]);
    Ok(out)
}

#[derive(Clone, Copy)]
enum Part {
    Request,
    Response,
    Frame(usize),
}

#[derive(Clone, Copy)]
struct Target {
    row: usize,
    part: Part,
    encoding: PayloadEncoding,
}

impl Target {
    fn read(self, project: &Project) -> Option<(&str, bool)> {
        let entry = project.entries.get(self.row)?;
        match self.part {
            Part::Request => (!entry.request.is_empty() && entry.http_encoding[0] == self.encoding)
                .then_some((&entry.request, true)),
            Part::Response => (!entry.response.is_empty()
                && entry.http_encoding[1] == self.encoding)
                .then_some((&entry.response, false)),
            Part::Frame(i) => {
                let frame = entry.frames.get(i)?;
                if frame.opcode != 1 || !frame.has_payload() || frame.encoding != self.encoding {
                    return None;
                }
                match Direction::from_capture(&frame.direction) {
                    Direction::Outgoing => Some((&frame.data, true)),
                    Direction::Incoming => Some((&frame.data, false)),
                    Direction::Other => None,
                }
            }
        }
    }

    fn describe(self, outgoing: bool) -> String {
        let number = self.row + 1;
        match self.part {
            Part::Request => format!("HTTP #{number} · Request"),
            Part::Response => format!("HTTP #{number} · Response"),
            Part::Frame(i) => format!(
                "WebSocket #{number} · Message {} · {}",
                i + 1,
                if outgoing {
                    "Client to server"
                } else {
                    "Server to client"
                }
            ),
        }
    }
}

/// Keep only the row references and one pair of messages, even for a large archive.
pub struct Review {
    kind: Kind,
    rules: Vec<(usize, Rule, Regex)>,
    changes: Vec<Target>,
    index: usize,
    pub checked: usize,
    pub skipped: usize,
    pub description: String,
    pub before: String,
    pub after: String,
    pub applied: Vec<usize>,
}

impl Review {
    pub fn position(&self) -> usize {
        self.index + 1
    }
    pub fn count(&self) -> usize {
        self.changes.len()
    }

    fn process(
        &self,
        text: &str,
        outgoing: bool,
        encoding: PayloadEncoding,
    ) -> Result<(String, Vec<usize>), String> {
        let mut result = text.to_owned();
        let mut applied = Vec::new();
        for (number, rule, re) in &self.rules {
            let next = match self.kind {
                Kind::Http if outgoing == rule.applies_to_request() => {
                    http(&result, rule, re, encoding)?
                }
                Kind::WebSocket
                    if rule.rule_type == types::WS_BOTH
                        || (rule.rule_type == types::WS_TO_SERVER) == outgoing =>
                {
                    replace(&result, re, &rule.replace)?
                }
                _ => continue,
            };
            if next.len() > LIMIT {
                return Err(format!("Rule {number} exceeds the 16 MiB preview limit."));
            }
            if result != next {
                applied.push(*number);
                result = next;
            }
        }
        Ok((result, applied))
    }

    fn show(
        &mut self,
        target: Target,
        text: &str,
        outgoing: bool,
        after: String,
        applied: Vec<usize>,
    ) {
        self.description = target.describe(outgoing);
        self.before = text.to_owned();
        self.after = after;
        self.applied = applied;
    }

    fn check(&mut self, project: &Project, target: Target) -> Result<(), String> {
        let Some((text, outgoing)) = target.read(project) else {
            return Ok(());
        };
        if text.len() > LIMIT {
            self.skipped += 1;
            return Ok(());
        }
        self.checked += 1;
        let (after, applied) = self.process(text, outgoing, target.encoding)?;
        if after != text {
            if self.changes.is_empty() {
                self.show(target, text, outgoing, after, applied);
            }
            self.changes.push(target);
        }
        Ok(())
    }

    pub fn step(&mut self, project: &Project, next: bool) -> Result<(), String> {
        let index = self.index.saturating_add_signed(if next { 1 } else { -1 });
        let Some(&target) = self.changes.get(index) else {
            return Ok(());
        };
        let (text, outgoing) = target.read(project).ok_or(STALE)?;
        if text.len() > LIMIT {
            return Err(STALE.into());
        }
        let (after, applied) = self.process(text, outgoing, target.encoding)?;
        if after == text {
            return Err(STALE.into());
        }
        self.show(target, text, outgoing, after, applied);
        self.index = index;
        Ok(())
    }

    /// Make just the displayed edit. Other WebSocket messages are never duplicated.
    pub fn edited_copy(&self, project: &Project) -> Result<Entry, String> {
        let target = self.changes[self.index];
        let (text, outgoing) = target.read(project).ok_or(STALE)?;
        let source = &project.entries[target.row];
        if text != self.before
            || self.description != target.describe(outgoing)
            || (self.kind.scoped(&project.match_rules) && !project.scope.contains(&source.url))
        {
            return Err(STALE.into());
        }
        let mut entry = source.http_copy();
        match target.part {
            Part::Request => {
                entry.replace_recorded_http(false, self.after.clone(), source.http_encoding[0]);
                let mut line = self
                    .after
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .split_ascii_whitespace();
                let method = line.next().ok_or("Missing request method.")?;
                let path = line.next().ok_or("Missing request target.")?;
                entry.method = method.to_owned();
                if path.starts_with('/')
                    || path.starts_with("http://")
                    || path.starts_with("https://")
                {
                    entry.url = source
                        .url
                        .join(path)
                        .map_err(|_| "Invalid edited request URL.")?;
                    if entry.url.origin() != source.url.origin() {
                        entry.server_ip = None;
                    }
                }
            }
            Part::Response => {
                entry.replace_recorded_http(true, self.after.clone(), source.http_encoding[1]);
            }
            Part::Frame(i) => {
                entry.edited = Some(true);
                let mut frame = source.frames[i].clone();
                frame.data.clone_from(&self.after);
                frame.payload_bytes = None;
                frame.edited = Some(true);
                entry.frames.push(frame);
            }
        }
        Ok(entry)
    }
}

const STALE: &str = "History changed. Test the rules again.";

pub fn test(project: &Project, kind: Kind) -> Result<Review, String> {
    let cfg = &project.match_rules;
    let mut rules = Vec::new();
    for (i, rule) in kind.list(cfg).iter().enumerate() {
        if !rule.enabled
            || !kind.types().contains(&rule.rule_type.as_str())
            || (rule.match_expr.trim().is_empty()
                && (!rule.is_header_rule() || rule.replace.trim().is_empty()))
        {
            continue;
        }
        rules.push((i + 1, rule.clone(), pattern(rule)?));
    }
    if rules.is_empty() {
        return Err("Enable a rule before testing this list.".into());
    }
    let mut review = Review {
        kind,
        rules,
        changes: Vec::new(),
        index: 0,
        checked: 0,
        skipped: 0,
        description: String::new(),
        before: String::new(),
        after: String::new(),
        applied: Vec::new(),
    };
    for (row, entry) in project.entries.iter().enumerate() {
        if kind.scoped(cfg) && !project.scope.contains(&entry.url) {
            continue;
        }
        match kind {
            Kind::Http => {
                for (part, encoding) in [Part::Request, Part::Response]
                    .into_iter()
                    .zip(entry.http_encoding)
                {
                    review.check(
                        project,
                        Target {
                            row,
                            part,
                            encoding,
                        },
                    )?;
                }
            }
            Kind::WebSocket => {
                for (i, frame) in entry.frames.iter().enumerate() {
                    review.check(
                        project,
                        Target {
                            row,
                            part: Part::Frame(i),
                            encoding: frame.encoding,
                        },
                    )?;
                }
            }
        }
    }
    if review.changes.is_empty() {
        return Err(format!(
            "No changes in {} eligible messages. Skipped {} over 16 MiB.",
            review.checked, review.skipped
        ));
    }
    Ok(review)
}
