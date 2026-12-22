//! Saved-frame view filters from websocket.WsHistoryFilter.
use crate::core::{
    scope::Scope,
    web_socket_message::{Direction, WebSocketMessage},
};
use regex::RegexBuilder;
use url::Url;

#[derive(Clone, Default)]
pub struct WsHistoryFilter {
    pub in_scope_only: bool,
    pub hide_outgoing: bool,
    pub hide_incoming: bool,
    pub search_term: String,
    pub search_regex: bool,
    pub search_case_sensitive: bool,
    pub search_negative: bool,
    pub notes_only: bool,
    pub highlighted_only: bool,
    pub port: String,
    pub quick_search: String,
}

impl WsHistoryFilter {
    pub fn show_all(&mut self) {
        let quick_search = std::mem::take(&mut self.quick_search);
        *self = Self {
            quick_search,
            ..Default::default()
        };
    }
    /// Compile once per view refresh, then reuse for every frame in the window.
    pub fn predicate<'a>(
        &'a self,
        scope: Option<&'a Scope>,
    ) -> impl Fn(&WebSocketMessage) -> bool + 'a {
        let regex = if self.search_regex && !self.search_term.is_empty() {
            RegexBuilder::new(&self.search_term)
                .case_insensitive(!self.search_case_sensitive)
                .build()
                .ok()
        } else {
            None
        };
        let quick = self.quick_search.to_lowercase();
        let term = self.search_term.to_lowercase();
        move |message| {
            let meta = &message.meta;
            if (self.hide_outgoing && meta.direction == Direction::C2S)
                || (self.hide_incoming && meta.direction == Direction::S2C)
                || (self.notes_only && meta.notes.trim().is_empty())
                || (self.highlighted_only && meta.highlight.trim().is_empty())
                || (!self.port.trim().is_empty()
                    && self.port.trim() != meta.listener_port.to_string())
            {
                return false;
            }
            if self.in_scope_only
                && scope.is_some_and(|s| !Url::parse(&meta.url).is_ok_and(|u| s.contains(&u)))
            {
                return false;
            }
            let search = |text: &str| {
                if self.search_regex {
                    regex.as_ref().is_some_and(|r| r.is_match(text))
                } else if self.search_case_sensitive {
                    text.contains(&self.search_term)
                } else {
                    text.to_lowercase().contains(&term)
                }
            };
            let quick_ok = quick.trim().is_empty() || meta.url.to_lowercase().contains(&quick);
            let active = !self.search_term.is_empty();
            let url_match = active && search(&meta.url);
            if quick_ok && (!active || url_match) {
                return !active || !self.search_negative;
            }
            let data = message.payload().unwrap_or_default();
            let text = String::from_utf8_lossy(&data);
            (quick_ok || text.to_lowercase().contains(&quick))
                && (!active || (url_match || search(&text)) != self.search_negative)
        }
    }
    pub fn summary(&self) -> String {
        let mut parts = Vec::<String>::new();
        if self.in_scope_only {
            parts.push("hiding out of scope items".into());
        }
        if self.hide_outgoing {
            parts.push("hiding outgoing messages".into());
        }
        if self.hide_incoming {
            parts.push("hiding incoming messages".into());
        }
        if !self.search_term.is_empty() {
            let verb = if self.search_negative {
                "hiding"
            } else {
                "showing only"
            };
            parts.push(format!("{verb} items matching \"{}\"", self.search_term));
        }
        if self.notes_only {
            parts.push("showing only items with notes".into());
        }
        if self.highlighted_only {
            parts.push("showing only highlighted items".into());
        }
        if !self.port.trim().is_empty() {
            parts.push(format!("showing only port {}", self.port.trim()));
        }
        if parts.is_empty() {
            return "Showing all items".into();
        }
        let mut text = parts.join("; ");
        text[..1].make_ascii_uppercase();
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::web_socket_message::Op;

    fn msg(dir: Direction, text: &str, port: u16) -> WebSocketMessage {
        WebSocketMessage::new(
            1,
            "example.test",
            dir,
            Op::Text,
            text.as_bytes().to_vec(),
            false,
        )
        .with_connection("https://example.test/socket.io/", true, port)
    }

    #[test]
    fn filter_handles_direction_regex_case_negative_notes_highlight_and_port() {
        // Port of WebSocketsHistoryTest filter cases
        let mut f = WsHistoryFilter::default();
        assert_eq!(f.summary(), "Showing all items");
        assert!((f.predicate(None))(&msg(Direction::C2S, "2probe", 8080)));

        f.hide_outgoing = true;
        assert!(!(f.predicate(None))(&msg(Direction::C2S, "a", 8080)));
        assert!((f.predicate(None))(&msg(Direction::S2C, "a", 8080)));
        f.hide_outgoing = false;
        f.hide_incoming = true;
        assert!(!(f.predicate(None))(&msg(Direction::S2C, "a", 8080)));

        f.hide_incoming = false;
        f.search_term = "PROBE".into();
        assert!((f.predicate(None))(&msg(Direction::C2S, "2probe", 8080)));
        f.search_case_sensitive = true;
        assert!(!(f.predicate(None))(&msg(Direction::C2S, "2probe", 8080)));
        f.search_case_sensitive = false;
        f.search_regex = true;
        f.search_term = r"^\d+probe$".into();
        assert!((f.predicate(None))(&msg(Direction::C2S, "2probe", 8080)));
        f.search_negative = true;
        assert!(!(f.predicate(None))(&msg(Direction::C2S, "2probe", 8080)));

        let mut noted = msg(Direction::C2S, "x", 8081);
        let mut f2 = WsHistoryFilter {
            notes_only: true,
            ..Default::default()
        };
        assert!(!(f2.predicate(None))(&noted));
        noted.meta.notes = "look at this".into();
        assert!((f2.predicate(None))(&noted));
        f2.notes_only = false;
        f2.highlighted_only = true;
        assert!(!(f2.predicate(None))(&noted));
        noted.meta.highlight = "red".into();
        assert!((f2.predicate(None))(&noted));
        f2.highlighted_only = false;
        f2.port = "8080".into();
        assert!(!(f2.predicate(None))(&noted));
        f2.port = "8081".into();
        assert!((f2.predicate(None))(&noted));
    }
}
