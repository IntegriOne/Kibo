//! Table and import filters for archived results from AttackFilter.
use regex::{Regex, RegexBuilder};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttackFilter {
    pub term: String,
    pub regex: bool,
    pub case_sensitive: bool,
    pub negative: bool,
    pub status_classes: [bool; 4],
    pub notes_only: bool,
    pub highlighted_only: bool,
    pub discard_unanswered: bool,
}
impl Default for AttackFilter {
    fn default() -> Self {
        Self {
            term: String::new(),
            regex: false,
            case_sensitive: false,
            negative: false,
            status_classes: [true; 4],
            notes_only: false,
            highlighted_only: false,
            discard_unanswered: false,
        }
    }
}

pub struct ArchivedRow<'a> {
    pub status: i32,
    pub payload: Option<&'a str>,
    pub request: Option<&'a [u8]>,
    pub response: Option<&'a [u8]>,
    pub comment: Option<&'a str>,
    pub highlighted: bool,
}

pub(crate) enum Search {
    Any,
    Literal(String),
    Regex(Result<Regex, regex::Error>),
}

pub struct PreparedFilter<'a> {
    pub(crate) filter: &'a AttackFilter,
    pub(crate) search: Search,
}

impl AttackFilter {
    pub fn all(&self) -> bool {
        self.term.is_empty()
            && self.status_classes == [true; 4]
            && !self.notes_only
            && !self.highlighted_only
            && !self.discard_unanswered
    }
    /// Prepare once per filter change, outside the archive row loop.
    pub fn prepare(&self) -> PreparedFilter<'_> {
        let search = if self.term.is_empty() {
            Search::Any
        } else if self.regex {
            Search::Regex(
                RegexBuilder::new(&self.term)
                    .case_insensitive(!self.case_sensitive)
                    .build(),
            )
        } else if self.case_sensitive {
            Search::Literal(self.term.clone())
        } else {
            Search::Literal(self.term.to_lowercase())
        };
        PreparedFilter {
            filter: self,
            search,
        }
    }
    pub fn summary(&self, nothing: &str) -> String {
        if self.all() {
            return nothing.into();
        }
        let mut parts = Vec::new();
        if self.discard_unanswered {
            parts.push("discarding items without responses".to_owned());
        }
        if !self.term.is_empty() {
            let verb = if self.negative {
                "hiding"
            } else {
                "showing only"
            };
            parts.push(format!("{verb} items matching \"{}\"", self.term));
        }
        let hidden: Vec<_> = ["2xx", "3xx", "4xx", "5xx"]
            .into_iter()
            .zip(self.status_classes)
            .filter_map(|(label, visible)| (!visible).then_some(label))
            .collect();
        if let Some((last, rest)) = hidden.split_last() {
            let statuses = if rest.is_empty() {
                last.to_string()
            } else {
                format!("{} and {last}", rest.join(", "))
            };
            parts.push(format!("hiding {statuses} responses"));
        }
        if self.notes_only {
            parts.push("showing only items with notes".into());
        }
        if self.highlighted_only {
            parts.push("showing only highlighted items".into());
        }
        let mut summary = parts.join("; ");
        if let Some(initial) = summary.get_mut(..1) {
            initial.make_ascii_uppercase();
        }
        summary
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

impl PreparedFilter<'_> {
    /// Whether a Latin-1 haystack matches this filter's search term; true when
    /// no term is set, so the caller only consults this when one is.
    pub fn matches_text(&self, text: &str) -> bool {
        match &self.search {
            Search::Any => true,
            Search::Regex(Err(_)) => self.filter.negative,
            Search::Regex(Ok(regex)) => regex.is_match(text),
            Search::Literal(term) if self.filter.case_sensitive => text.contains(term.as_str()),
            Search::Literal(term) if text.is_ascii() && term.is_ascii() => {
                contains_ascii_ci(text.as_bytes(), term.as_bytes())
            }
            Search::Literal(term) => text.to_lowercase().contains(term.as_str()),
        }
    }
    pub fn error(&self) -> Option<&regex::Error> {
        match &self.search {
            Search::Regex(Err(error)) => Some(error),
            _ => None,
        }
    }
    pub fn accepts(&self, row: &ArchivedRow<'_>) -> bool {
        let f = self.filter;
        let no_response = row.response.is_none_or(|r| r.is_empty() && row.status == 0);
        if (f.discard_unanswered && no_response)
            || (f.notes_only && row.comment.unwrap_or_default().trim().is_empty())
            || (f.highlighted_only && !row.highlighted)
        {
            return false;
        }
        let class = row.status / 100;
        if (2..=5).contains(&class) && !f.status_classes[(class - 2) as usize] {
            return false;
        }
        match &self.search {
            Search::Any => return true,
            Search::Regex(Err(_)) => return f.negative,
            _ => {}
        }
        let mut text = String::new();
        if let Some(payload) = row.payload {
            text.push_str(payload);
            text.push('\n');
        }
        // Each byte maps to its ISO-8859-1 code point, including malformed UTF-8.
        if let Some(request) = row.request {
            text.extend(request.iter().copied().map(char::from));
            text.push('\n');
        }
        if let Some(response) = row.response {
            text.extend(response.iter().copied().map(char::from));
        }
        let found = match &self.search {
            Search::Regex(Ok(regex)) => regex.is_match(&text),
            Search::Literal(term) if f.case_sensitive => text.contains(term.as_str()),
            Search::Literal(term) if text.is_ascii() && term.is_ascii() => {
                contains_ascii_ci(text.as_bytes(), term.as_bytes())
            }
            Search::Literal(term) => text.to_lowercase().contains(term.as_str()),
            _ => false,
        };
        found != f.negative
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row<'a>(status: i32, payload: Option<&'a str>, body: Option<&'a [u8]>) -> ArchivedRow<'a> {
        ArchivedRow {
            status,
            payload,
            request: None,
            response: body,
            comment: None,
            highlighted: false,
        }
    }

    #[test]
    fn attack_filter_handles_status_regex_negative_and_latin1_bytes() {
        let mut f = AttackFilter::default();
        assert!(f.all());

        f.term = "admin".into();
        f.negative = false;
        f.status_classes[3] = false; // hide 5xx
        let prep = f.prepare();
        assert!(prep.accepts(&row(200, Some("Admin"), None)));
        assert!(!prep.accepts(&row(500, Some("admin"), None)));

        // Non-UTF-8 bytes in response must still be searchable via ISO-8859-1 mapping
        let mut neg = AttackFilter {
            term: "secret".into(),
            negative: true,
            ..Default::default()
        };
        let neg_prep = neg.prepare();
        assert!(neg_prep.accepts(&row(200, Some("guest"), Some(b"\xff\xfeok"))));
        assert!(!neg_prep.accepts(&row(200, Some("guest"), Some(b"secret"))));

        // Invalid regex respects negative flag without panicking
        neg.regex = true;
        neg.term = "[unclosed".into();
        assert!(neg.prepare().accepts(&row(200, None, None)));
    }
}
