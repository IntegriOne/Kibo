//! Persist only differences from the legacy defaults. An empty value disables a binding.
use crate::hotkey_actions::{ACTIONS, Action};
use iced::keyboard::{
    Event, Key, Modifiers,
    key::{Named, NativeCode, Physical},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Bindings(BTreeMap<String, String>);

impl Bindings {
    pub fn get(&self, action: &Action) -> &str {
        self.0
            .get(action.name)
            .map_or(action.default_binding, String::as_str)
    }
    pub fn bound(&self, key: &str) -> Option<&'static Action> {
        if key.is_empty() {
            return None;
        }
        ACTIONS.iter().find(|a| self.get(a) == key)
    }
    pub(crate) fn hint(&self, name: &str, caption: &str) -> String {
        let key = ACTIONS
            .iter()
            .find(|a| a.name == name)
            .map_or("", |a| self.get(a));
        if key.is_empty() {
            caption.to_owned()
        } else {
            format!("{caption}  ({})", crate::platform::shortcut(key))
        }
    }
    pub fn assign(&mut self, action: &Action, key: String) {
        if let Some(old) = self.bound(&key)
            && old.name != action.name
        {
            self.set(old, String::new());
        }
        self.set(action, key);
    }
    fn set(&mut self, action: &Action, key: String) {
        if key == action.default_binding {
            self.0.remove(action.name);
        } else {
            self.0.insert(action.name.into(), key);
        }
    }
    pub fn validate(&self) -> kibo::Result<()> {
        if self.0.len() > ACTIONS.len()
            || self
                .0
                .keys()
                .any(|name| !ACTIONS.iter().any(|a| a.name == name))
        {
            return Err("Unknown hotkey action".into());
        }
        let mut taken = HashSet::new();
        for action in ACTIONS {
            let key = self.get(action);
            if key.is_empty() {
                continue;
            }
            if !taken.insert(key) || parse(key).is_none() {
                return Err(format!("Invalid or duplicate hotkey for {}", action.name).into());
            }
        }
        Ok(())
    }

    /// Map the physical combination to the existing Iced command once.
    pub(super) fn route(&self, event: &Event, global_intercept: bool) -> Route {
        let Some(pressed) = combo(event) else {
            return Route::Original;
        };
        if self.0.is_empty()
            && !(global_intercept && matches!(pressed.as_str(), "Ctrl+T" | "Ctrl+F"))
        {
            return Route::Original;
        }
        match self.bound(&pressed) {
            // The original UI registers these on the root pane, independent of editor focus.
            Some(a) if global_intercept && a.category == "Intercept" => Route::Named(a.name),
            Some(a) if a.default_binding == pressed => Route::Original,
            Some(a) if a.default_binding.is_empty() => Route::Named(a.name),
            Some(a) => parse(a.default_binding).map_or(Route::Disabled, |(key, modifiers)| {
                let repeat = matches!(event, Event::KeyPressed { repeat: true, .. });
                Route::Remap(Event::KeyPressed {
                    modified_key: key.clone(),
                    key,
                    modifiers,
                    repeat,
                    physical_key: Physical::Unidentified(NativeCode::Unidentified),
                    location: iced::keyboard::Location::Standard,
                    text: None,
                })
            }),
            None if pressed == "Ctrl+Equals" => Route::Named("Increase text size"),
            None if pressed == "Ctrl+Minus" => Route::Named("Decrease text size"),
            None if ACTIONS.iter().any(|a| a.default_binding == pressed) => Route::Disabled,
            None => Route::Original,
        }
    }
}

pub(super) enum Route {
    Original,
    Disabled,
    Named(&'static str),
    Remap(Event),
}

const NAMED: &[(&str, Named)] = &[
    ("Left", Named::ArrowLeft),
    ("Right", Named::ArrowRight),
    ("Up", Named::ArrowUp),
    ("Down", Named::ArrowDown),
    ("Space", Named::Space),
    ("Backspace", Named::Backspace),
    ("Delete", Named::Delete),
    ("Insert", Named::Insert),
    ("Home", Named::Home),
    ("End", Named::End),
    ("Page_up", Named::PageUp),
    ("Page_down", Named::PageDown),
    ("F1", Named::F1),
    ("F2", Named::F2),
    ("F3", Named::F3),
    ("F4", Named::F4),
    ("F5", Named::F5),
    ("F6", Named::F6),
    ("F7", Named::F7),
    ("F8", Named::F8),
    ("F9", Named::F9),
    ("F10", Named::F10),
    ("F11", Named::F11),
    ("F12", Named::F12),
];
const SYMBOLS: &[(&str, &str)] = &[
    ("Equals", "="),
    ("Minus", "-"),
    ("Period", "."),
    ("Comma", ","),
    ("Slash", "/"),
    ("Back_slash", "\\"),
    ("Semicolon", ";"),
    ("Open_bracket", "["),
    ("Close_bracket", "]"),
    ("Quote", "'"),
    ("Back_quote", "`"),
];

pub(crate) fn combo(event: &Event) -> Option<String> {
    let Event::KeyPressed { key, modifiers, .. } = event else {
        return None;
    };
    if !modifiers.command() && !modifiers.control() {
        return None;
    }
    let name = match key.as_ref() {
        Key::Named(n) => NAMED.iter().find(|(_, v)| *v == n)?.0,
        Key::Character(c) if c.len() == 1 && c.as_bytes()[0].is_ascii_alphanumeric() => c,
        Key::Character(c) => SYMBOLS.iter().find(|(_, v)| *v == c)?.0,
        _ => return None,
    };
    let mut s = String::from("Ctrl+");
    if modifiers.shift() {
        s.push_str("Shift+");
    }
    if modifiers.alt() {
        s.push_str("Alt+");
    }
    if name.len() == 1 {
        s.push_str(&name.to_ascii_uppercase());
    } else {
        s.push_str(name);
    }
    Some(s)
}

fn parse(combo: &str) -> Option<(Key, Modifiers)> {
    let mut rest = combo.strip_prefix("Ctrl+")?;
    let mut mods = Modifiers::COMMAND;
    for (word, flag) in [("Shift+", Modifiers::SHIFT), ("Alt+", Modifiers::ALT)] {
        if let Some(s) = rest.strip_prefix(word) {
            rest = s;
            mods |= flag;
        }
    }
    let key = if rest.len() == 1
        && (rest.as_bytes()[0].is_ascii_uppercase() || rest.as_bytes()[0].is_ascii_digit())
    {
        Key::Character(rest.to_ascii_lowercase().into())
    } else if let Some((_, s)) = SYMBOLS.iter().find(|(name, _)| *name == rest) {
        Key::Character((*s).into())
    } else if cfg!(target_os = "macos") && rest == "Enter" {
        Key::Named(Named::Enter)
    } else {
        Key::Named(NAMED.iter().find(|(name, _)| *name == rest)?.1)
    };
    Some((key, mods))
}
