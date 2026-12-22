//! Presentation and local file conventions. Stored key bindings remain portable.
use std::borrow::Cow;
use std::path::{Path, PathBuf};

pub(crate) fn shortcut(text: &str) -> Cow<'_, str> {
    shortcut_for(text, cfg!(target_os = "macos"))
}

fn shortcut_for(text: &str, mac: bool) -> Cow<'_, str> {
    if mac && text.contains("Ctrl+") {
        Cow::Owned(text.replace("Ctrl+", "Cmd+").replace("Alt+", "Option+"))
    } else {
        Cow::Borrowed(text)
    }
}

/// Strip only the optional UTF-8 signature, leaving JSON escapes intact.
pub(crate) fn without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

/// Only for human-authored plain text. Preserve literal backslashes and escapes.
pub(crate) fn plain_text(text: &str) -> Cow<'_, str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.contains('\r') {
        Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

pub(crate) fn settings_path() -> Option<PathBuf> {
    let path = |key| std::env::var_os(key).map(PathBuf::from);
    let root = if cfg!(windows) {
        path("APPDATA").filter(|p| p.is_absolute())?
    } else {
        unix_config(
            path("XDG_CONFIG_HOME"),
            path("HOME").as_deref(),
            cfg!(target_os = "macos"),
            Path::exists,
        )?
    };
    Some(root.join("Kibo").join("iced-settings.json"))
}

fn unix_config(
    xdg: Option<PathBuf>,
    home: Option<&Path>,
    mac: bool,
    exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if let Some(dir) = xdg.filter(|p| p.is_absolute()) {
        return Some(dir);
    }
    let home = home.filter(|p| p.is_absolute())?;
    let config = home.join(".config");
    if !mac {
        return Some(config);
    }
    let support = home.join("Library").join("Application Support");
    // Keep existing settings and recent projects together on upgrades.
    let has_data = |root: &Path| {
        ["iced-settings.json", "iced-recent.json"]
            .iter()
            .any(|name| exists(&root.join("Kibo").join(name)))
    };
    if has_data(&config) && !has_data(&support) {
        Some(config)
    } else {
        Some(support)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_labels_are_platform_specific() {
        let stored = "Ctrl+Shift+Alt+F8";
        assert_eq!(shortcut_for(stored, false), stored);
        assert_eq!(shortcut_for(stored, true), "Cmd+Shift+Option+F8");
        assert_eq!(shortcut_for("Ctrl+. or Ctrl+,", true), "Cmd+. or Cmd+,");
        assert_eq!(shortcut_for("F1", true), "F1");
        assert_eq!(shortcut_for("", true), "");
    }

    #[test]
    fn plain_text_preserves_escapes_and_unicode() {
        let text = "\u{feff}Héllo\r\n猫\rnext\nC:\\temp\\new\\notes";
        assert_eq!(plain_text(text), "Héllo\n猫\nnext\nC:\\temp\\new\\notes");
        assert!(matches!(plain_text("one\ntwo"), Cow::Borrowed(_)));
        let json = br#"{"example":"a\nb"}"#;
        assert_eq!(without_bom(json), json);
        assert_eq!(without_bom(b"\xef\xbb\xbf{}"), b"{}");
    }

    #[test]
    fn config_locations_respect_absolute_overrides_and_existing_data() {
        let root = std::env::temp_dir().join("Kibo 日本");
        let home = Some(root.as_path());
        let legacy = root.join(".config");
        let support = root.join("Library/Application Support");
        let pick = |dir, mac| unix_config(dir, home, mac, |_| false).unwrap();
        assert_eq!(pick(None, false), legacy);
        assert_eq!(pick(Some("relative".into()), false), legacy);
        assert_eq!(pick(Some(PathBuf::new()), true), support);
        assert_eq!(pick(Some(root.clone()), true), root);
        for name in ["iced-settings.json", "iced-recent.json"] {
            let file = legacy.join("Kibo").join(name);
            assert_eq!(
                unix_config(None, home, true, |p| p == file).unwrap(),
                legacy
            );
        }
        assert_eq!(unix_config(None, home, true, |_| true).unwrap(), support);
        assert_eq!(unix_config(None, None, false, |_| false), None);
    }
}
