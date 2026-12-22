//! Match and replace is a project setting. Test against local copies only.
#[cfg(test)]
use kibo::proxy::match_replace_rule as types;
use kibo::proxy::match_replace_rule::archive as preview;
pub use preview::Kind;
#[cfg(test)]
mod tests;
mod view;

use super::*;
use Action as A;
use kibo::{
    Project,
    proxy::match_replace_rule::{MatchReplaceRule as Rule, MatchRules},
};

fn validate_rule(kind: Kind, rule: &Rule) -> Result<(), String> {
    if !kind.types().contains(&rule.rule_type.as_str()) {
        return Err("Unknown rule type.".into());
    }
    if rule.match_expr.trim().is_empty()
        && (!rule.is_header_rule() || rule.replace.trim().is_empty())
    {
        return Err("Enter text to match, or a header to add.".into());
    }
    preview::pattern(rule).map(|_| ())
}

pub(super) fn validate_rules(rules: &MatchRules) -> Result<(), String> {
    for (kind, name) in [(Kind::Http, "HTTP"), (Kind::WebSocket, "WebSocket")] {
        for (i, rule) in kind.list(rules).iter().enumerate() {
            validate_rule(kind, rule).map_err(|e| format!("{name} rule {}. {e}", i + 1))?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub enum Action {
    Expand(Kind),
    Select(Kind, usize, bool),
    Enabled(Kind, usize, bool),
    Scope(Kind, bool),
    Move(Kind, bool),
    Remove(Kind),
    Defaults(Kind, bool),
    Restore,
    Open(Kind, Option<usize>, bool),
    Test(Kind, bool),
    Step(bool),
    SaveCopy,
    Type(String),
    Name(String),
    Match(String),
    Replace(String),
    Comment(String),
    Regex(bool),
    ImportFile(std::path::PathBuf),
    ExportFile(std::path::PathBuf),
    ImportPrompt,
    ExportPrompt,
    Save,
    Close,
}

struct Editor {
    kind: Kind,
    index: Option<usize>,
    rule: Rule,
    error: String,
}

enum Dialog {
    Editor(Editor),
    Restore(Kind),
    Test(Result<preview::Review, String>),
}

#[derive(Default)]
pub(super) struct State {
    pub(super) selected: [usize; 2],
    expanded: [bool; 2],
    dialog: Option<Dialog>,
    in_settings: bool,
}

impl Settings {
    pub(crate) fn reset_match_view(&mut self) {
        self.matching = State::default();
    }
    pub(crate) fn handle_match_key(&mut self, event: &iced::keyboard::Event) -> bool {
        use iced::keyboard::{Event, Key, key::Named};
        if self.matching.dialog.is_none() || self.matching.in_settings {
            return false;
        }
        if matches!(
            event,
            Event::KeyPressed {
                key: Key::Named(Named::Escape),
                ..
            }
        ) {
            self.matching.dismiss(false);
        }
        true
    }
}

impl State {
    pub(super) fn dismiss(&mut self, settings: bool) -> bool {
        self.in_settings == settings && self.dialog.take().is_some()
    }

    pub(super) fn update(&mut self, project: &mut Project, action: Action) -> bool {
        if let A::Expand(k) = action {
            self.expanded[k as usize] ^= true;
            return false;
        }
        if let A::Step(next) = action {
            if let Some(Dialog::Test(Ok(review))) = &mut self.dialog
                && let Err(error) = review.step(project, next)
            {
                self.dialog = Some(Dialog::Test(Err(error)));
            }
            return false;
        }
        if matches!(action, A::SaveCopy) {
            let Some(Dialog::Test(Ok(review))) = &self.dialog else {
                return false;
            };
            match review.edited_copy(project) {
                Ok(copy) => {
                    project.entries.push(copy);
                    project.header_audit = None;
                    self.dialog = None;
                    return true;
                }
                Err(error) => self.dialog = Some(Dialog::Test(Err(error))),
            }
            return false;
        }
        let cfg = &mut project.match_rules;
        if let A::Test(kind, settings) = action {
            self.in_settings = settings;
            self.dialog = Some(Dialog::Test(preview::test(project, kind)));
            return false;
        }
        if let A::Open(kind, index, settings) = action {
            let rule = match index {
                Some(i) => {
                    let Some(rule) = kind.list(cfg).get(i) else {
                        return false;
                    };
                    rule.clone()
                }
                None => Rule {
                    rule_type: kind.types()[0].into(),
                    ..Rule::default()
                },
            };
            self.in_settings = settings;
            self.dialog = Some(Dialog::Editor(Editor {
                kind,
                index,
                rule,
                error: String::new(),
            }));
            return false;
        }
        if let A::Defaults(kind, settings) = action {
            self.in_settings = settings;
            self.dialog = Some(Dialog::Restore(kind));
            return false;
        }
        if matches!(action, A::Close) {
            self.dialog = None;
            return false;
        }
        // A change made through the other window can shift the edited row.
        if matches!(
            action,
            A::Remove(_) | A::Move(..) | A::Enabled(..) | A::Scope(..)
        ) {
            self.dialog = None;
        }
        if matches!(
            action,
            A::ImportPrompt | A::ExportPrompt | A::ImportFile(_) | A::ExportFile(_)
        ) {
            return false;
        }
        let kind = match &action {
            A::Scope(k, _)
            | A::Move(k, _)
            | A::Remove(k)
            | A::Enabled(k, ..)
            | A::Select(k, ..) => *k,
            A::Restore => match self.dialog {
                Some(Dialog::Restore(k)) => k,
                _ => return false,
            },
            _ => match &self.dialog {
                Some(Dialog::Editor(e)) => e.kind,
                _ => return false,
            },
        };
        let (rules, scoped) = match kind {
            Kind::Http => (&mut cfg.http, &mut cfg.http_in_scope),
            Kind::WebSocket => (&mut cfg.websocket, &mut cfg.websocket_in_scope),
        };
        let selected = &mut self.selected[kind as usize];
        match action {
            A::Select(_, i, _) => {
                *selected = i;
                return false;
            }
            A::Scope(_, v) => *scoped = v,
            A::Enabled(_, i, v) => {
                let Some(rule) = rules.get_mut(i) else {
                    return false;
                };
                rule.enabled = v;
                *selected = i
            }
            A::Remove(_) if *selected < rules.len() => {
                rules.remove(*selected);
                *selected = (*selected).min(rules.len().saturating_sub(1))
            }
            A::Move(_, up) if *selected < rules.len() => {
                let next = selected.saturating_add_signed(if up { -1 } else { 1 });
                if next == *selected || next >= rules.len() {
                    return false;
                }
                rules.swap(*selected, next);
                *selected = next;
            }
            A::Restore => {
                *rules = if kind == Kind::Http {
                    Rule::defaults()
                } else {
                    vec![]
                };
                *selected = 0;
                self.dialog = None;
            }
            _ => {
                let Some(Dialog::Editor(e)) = &mut self.dialog else {
                    return false;
                };
                let r = &mut e.rule;
                e.error.clear();
                match action {
                    A::Type(s) => r.rule_type = s,
                    A::Name(s) => r.name = s,
                    A::Match(s) => r.match_expr = s,
                    A::Replace(s) => r.replace = s,
                    A::Comment(s) => r.comment = s,
                    A::Regex(v) => r.literal = !v,
                    A::Save => {
                        if let Err(error) = validate_rule(kind, r) {
                            e.error = error;
                            return false;
                        }
                        *selected = e.index.unwrap_or(rules.len());
                        if let Some(i) = e.index {
                            let Some(current) = rules.get_mut(i) else {
                                return false;
                            };
                            *current = r.clone();
                        } else {
                            rules.push(r.clone())
                        }
                        self.dialog = None;
                        return true;
                    }
                    _ => {}
                }
                return false;
            }
        }
        true
    }
}
