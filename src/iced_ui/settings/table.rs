//! Keyboard navigation for the three Proxy tables and both match tables.
use super::*;
use iced::keyboard::{self, Key, key::Named};
use matching::{Action as Replace, Kind};
use proxy::Action as Proxy;

#[derive(Clone, Copy, Debug)]
pub enum Table {
    Listeners,
    Rules(usize),
    Match(Kind, bool),
}

impl Table {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Listeners => "proxy-listeners",
            Self::Rules(0) => "proxy-request",
            Self::Rules(_) => "proxy-response",
            Self::Match(Kind::Http, true) => "settings-http",
            Self::Match(Kind::WebSocket, true) => "settings-ws",
            Self::Match(Kind::Http, false) => "proxy-http",
            Self::Match(Kind::WebSocket, false) => "proxy-ws",
        }
    }
    fn select(self, index: usize) -> Event {
        match self {
            Self::Listeners => Event::Proxy(Proxy::Select(index)),
            Self::Rules(side) => Event::Proxy(Proxy::SelectRule(side, index)),
            Self::Match(k, settings) => Event::Replace(Replace::Select(k, index, settings)),
        }
    }
    fn edit(self, index: usize) -> Event {
        match self {
            Self::Listeners => Event::Proxy(Proxy::Listener(false)),
            Self::Rules(side) => Event::Proxy(Proxy::Rule(side, false)),
            Self::Match(k, settings) => Event::Replace(Replace::Open(k, Some(index), settings)),
        }
    }
}

impl App {
    pub(crate) fn proxy_table_key(
        &mut self,
        id: window::Id,
        event: &keyboard::Event,
    ) -> Option<Task<M>> {
        let s = &self.settings;
        let table = s.focused_table?;
        let in_settings = !matches!(table, Table::Match(_, false));
        if in_settings {
            if s.id != Some(id) || s.page != Page::Proxy || s.manage {
                return None;
            }
        } else if id != self.main_window
            || self.tab != Tab::Proxy
            || self.page() != 3
            || self.popup.is_some()
        {
            return None;
        }
        let keyboard::Event::KeyPressed { key, modifiers, .. } = event else {
            return None;
        };
        let cfg = &s.store.proxy;
        let (at, len) = match table {
            Table::Listeners => (s.proxy.selected, cfg.listeners.len()),
            Table::Rules(side) => (s.proxy.rule[side], cfg.rules[side].len()),
            Table::Match(k, _) => (
                s.matching.selected[k as usize],
                k.list(&self.project.match_rules).len(),
            ),
        };
        if at >= len {
            return None;
        }
        if modifiers.command()
            && !modifiers.alt()
            && !modifiers.shift()
            && key.as_ref() == Key::Character("c")
        {
            let text = match table {
                Table::Listeners => cfg.listeners[at].interface_label(),
                Table::Rules(side) => {
                    let r = &cfg.rules[side][at];
                    let op = if at == 0 { "" } else { &r.boolean_op };
                    format!(
                        "{}\t{op}\t{}\t{}\t{}",
                        r.enabled, r.match_item, r.relationship, r.condition
                    )
                }
                Table::Match(k, _) => {
                    let r = &k.list(&self.project.match_rules)[at];
                    let mut fields = vec![
                        r.enabled.to_string(),
                        kibo::proxy::match_replace_rule::MatchReplaceRule::shown(&r.rule_type),
                    ];
                    if k == Kind::Http {
                        fields.push(r.name.clone());
                    }
                    fields.extend([
                        r.match_expr.clone(),
                        r.replace.clone(),
                        (if r.literal { "Literal" } else { "Regex" }).into(),
                        r.comment.clone(),
                    ]);
                    fields.join("\t")
                }
            };
            return Some(iced::clipboard::write(text));
        }
        if !modifiers.is_empty() {
            return None;
        }
        let next = match key {
            Key::Named(Named::ArrowUp) => at.saturating_sub(1),
            Key::Named(Named::ArrowDown) => (at + 1).min(len - 1),
            Key::Named(Named::Home) => 0,
            Key::Named(Named::End) => len - 1,
            Key::Named(Named::Enter | Named::F2) => {
                return Some(self.settings_event(table.edit(at)));
            }
            _ => return None,
        };
        Some(Task::batch([
            self.settings_event(table.select(next)),
            operation::scroll_to(
                table.id(),
                operation::AbsoluteOffset {
                    x: 0.,
                    y: next.saturating_sub(2) as f32 * 20.,
                },
            ),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shortcuts::tests::press;
    use iced::keyboard::Modifiers;

    fn named(k: Named) -> keyboard::Event {
        let mut event = press("", Modifiers::empty());
        if let keyboard::Event::KeyPressed { key, modifiers, .. } = &mut event {
            *key = Key::Named(k);
            *modifiers = Modifiers::empty();
        }
        event
    }

    #[test]
    fn proxy_shortcuts_follow_the_selected_table_and_window() {
        let mut app = App::default();
        let _ = app.update(Page::Proxy.open());
        let id = app.settings.id.unwrap();
        let main = app.main_window;
        let copy = press("c", Modifiers::empty());
        assert!(app.proxy_table_key(id, &copy).is_none());
        for table in [Table::Listeners, Table::Rules(0), Table::Rules(1)] {
            let _ = app.settings_event(table.select(0));
            assert!(app.proxy_table_key(id, &copy).is_some());
            assert!(app.proxy_table_key(main, &copy).is_none());
            let _ = app.update(M::Key(id, named(Named::End)));
            if let Table::Rules(side) = table {
                assert_eq!(
                    app.settings.proxy.rule[side],
                    app.settings.store.proxy.rules[side].len() - 1
                );
                let _ = app.update(M::Key(id, named(Named::Home)));
                let _ = app.update(M::Key(id, named(Named::ArrowDown)));
                assert_eq!(app.settings.proxy.rule[side], 1);
                let _ = app.update(M::Key(id, named(Named::ArrowUp)));
                assert_eq!(app.settings.proxy.rule[side], 0);
            }
            let _ = app.update(M::Key(id, named(Named::Enter)));
            assert!(app.settings.proxy_dialog().is_some());
            assert!(app.proxy_table_key(id, &copy).is_none());
            let _ = app.update(M::Key(id, named(Named::Escape)));
            assert!(app.settings.proxy_dialog().is_none());
        }
        app.go(Tab::Proxy, 3);
        app.project.match_rules.websocket.push(Default::default());
        for kind in [Kind::Http, Kind::WebSocket] {
            for (here, there, settings) in [(id, main, true), (main, id, false)] {
                let _ = app.settings_event(Table::Match(kind, settings).select(0));
                assert!(app.proxy_table_key(here, &copy).is_some());
                assert!(app.proxy_table_key(there, &copy).is_none());
                let _ = app.update(M::Key(here, named(Named::F2)));
                assert!(app.settings.match_dialog(settings).is_some());
                let _ = app.update(M::Key(here, named(Named::Escape)));
                assert!(app.settings.match_dialog(settings).is_none());
            }
        }
        assert!(!app.dirty);
    }
}
