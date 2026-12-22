//! Linux desktop entry and icon generation for the isolated testing browser from proxy.BrowserDesktopEntry.
//!
//! Writes `.desktop` metadata and RGBA icon buffers under `~/.local/share`;
//! external desktop cache utilities (`update-desktop-database`, `kbuildsycoca`)
//! are delegated to [`DesktopCacheRefresher`].

use image::{ImageFormat, RgbaImage};
use std::{
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    process::Stdio,
};

pub const WM_CLASS: &str = "kibo-browser";
pub const ICON_SIZES: &[u32] = &[16, 22, 24, 32, 48, 64, 128, 256];

pub const DESKTOP_ENTRY_CONTENT: &str = "\
[Desktop Entry]
Type=Application
Version=1.0
Name=Kibo browser
Comment=The browser Kibo opens, routed through its proxy
Exec=true
Icon=kibo-browser
Terminal=false
NoDisplay=true
StartupWMClass=kibo-browser
Categories=Network;Security;
";

pub trait DesktopCacheRefresher: Send + Sync {
    fn refresh(&self, home: &Path);
}

#[derive(Default)]
pub struct NoopCacheRefresher;

impl DesktopCacheRefresher for NoopCacheRefresher {
    fn refresh(&self, _home: &Path) {}
}

/// Real OS refresher that asks freedesktop/KDE tools to reload `.desktop` and icon caches.
#[derive(Default)]
pub struct SystemDesktopCacheRefresher;

impl DesktopCacheRefresher for SystemDesktopCacheRefresher {
    fn refresh(&self, home: &Path) {
        let apps = home.join(".local/share/applications");
        let icons = home.join(".local/share/icons/hicolor");
        let spawn_quiet = |bin: &str, args: &[&std::ffi::OsStr]| {
            let _ = std::process::Command::new(bin)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        };
        spawn_quiet("update-desktop-database", &[apps.as_os_str()]);
        spawn_quiet(
            "gtk-update-icon-cache",
            &[
                std::ffi::OsStr::new("-q"),
                std::ffi::OsStr::new("-t"),
                std::ffi::OsStr::new("-f"),
                icons.as_os_str(),
            ],
        );
        spawn_quiet("xdg-icon-resource", &[std::ffi::OsStr::new("forceupdate")]);
        spawn_quiet("kbuildsycoca6", &[std::ffi::OsStr::new("--noincremental")]);
        spawn_quiet("kbuildsycoca5", &[std::ffi::OsStr::new("--noincremental")]);
    }
}

pub fn entry_path(home: &Path) -> PathBuf {
    home.join(".local/share/applications")
        .join(format!("{WM_CLASS}.desktop"))
}

pub fn icon_path(home: &Path, size: u32) -> PathBuf {
    home.join(format!(
        ".local/share/icons/hicolor/{size}x{size}/apps/{WM_CLASS}.png"
    ))
}

fn encode_globe_png(size: u32) -> std::io::Result<Vec<u8>> {
    let raw = render_globe_rgba(size);
    let img = RgbaImage::from_raw(size.max(1), size.max(1), raw)
        .ok_or_else(|| std::io::Error::other("invalid globe icon dimensions"))?;
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .map_err(|e| std::io::Error::other(format!("png encode failed: {e}")))?;
    Ok(out)
}

pub fn install(
    home: &Path,
    refresher: Option<&dyn DesktopCacheRefresher>,
) -> std::io::Result<bool> {
    let apps = home.join(".local/share/applications");
    let entry = apps.join(format!("{WM_CLASS}.desktop"));
    let mut changed = false;
    let needs_write = fs::read_to_string(&entry)
        .map(|cur| cur != DESKTOP_ENTRY_CONTENT)
        .unwrap_or(true);
    if needs_write {
        fs::create_dir_all(&apps)?;
        fs::write(&entry, DESKTOP_ENTRY_CONTENT)?;
        changed = true;
    }
    for &size in ICON_SIZES {
        let png_path = icon_path(home, size);
        let bytes = encode_globe_png(size)?;
        let matches = fs::read(&png_path).map(|cur| cur == bytes).unwrap_or(false);
        if !matches {
            if let Some(parent) = png_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&png_path, &bytes)?;
            changed = true;
        }
    }
    if changed {
        if let Some(refresher) = refresher {
            refresher.refresh(home);
        }
    }
    Ok(changed)
}

/// Return the Kibo icon at the requested desktop scale.
pub fn render_globe_rgba(size: u32) -> Vec<u8> {
    crate::app_icon::icon(size.max(1), [0, 0, 0]).rgba
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::tempdir;

    #[derive(Default)]
    struct CountingRefresher(AtomicUsize);

    impl DesktopCacheRefresher for CountingRefresher {
        fn refresh(&self, _home: &Path) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn install_writes_desktop_entry_and_icon_set_idempotently() {
        let home = tempdir().unwrap();
        let refresher = CountingRefresher::default();
        assert!(install(home.path(), Some(&refresher)).unwrap());
        assert_eq!(refresher.0.load(Ordering::Relaxed), 1);
        assert!(entry_path(home.path()).is_file());
        for &size in ICON_SIZES {
            assert!(icon_path(home.path(), size).is_file());
        }
        assert!(!install(home.path(), Some(&refresher)).unwrap());
        assert_eq!(refresher.0.load(Ordering::Relaxed), 1);
    }
}
