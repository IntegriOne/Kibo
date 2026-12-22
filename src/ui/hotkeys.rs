//! Action shortcut registry, key parsing, and dispatch from ui.Hotkeys.
use crate::core::settings::Settings;

#[path = "hotkey_actions.rs"]
mod actions;
pub use actions::{ACTIONS, Action};

pub fn key(action: &Action) -> String {
    format!("hotkey.{}", action.name)
}

pub fn binding(settings: Option<&Settings>, action: &Action) -> String {
    match settings {
        Some(s) => s.get(&key(action), action.default_binding),
        None => action.default_binding.to_owned(),
    }
}

pub fn binding_of(settings: Option<&Settings>, name: &str) -> String {
    ACTIONS
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(name))
        .map(|a| binding(settings, a))
        .unwrap_or_default()
}

pub fn bound(settings: Option<&Settings>, pressed: &str) -> Option<&'static Action> {
    if pressed.is_empty() {
        return None;
    }
    ACTIONS
        .iter()
        .find(|a| binding(settings, a).eq_ignore_ascii_case(pressed))
}

pub fn normalize_menu_label(label: &str) -> String {
    label
        .trim()
        .trim_end_matches(['.', '\u{2026}'])
        .trim()
        .to_ascii_lowercase()
}
