//! `_NET_WM_ICON` branding payload builder for X11 testing-browser windows from proxy.BrowserWindowIcon.
//!
//! Computes little-endian ARGB icon payloads for X11 property injection;
//! background Xlib helper execution is abstracted via [`WindowBrandWatcher`].

pub const SIZES: &[u32] = &[16, 24, 32, 48, 64, 128];

pub trait WindowBrandWatcher: Send + Sync {
    fn watch_pid(&self, pid: u32, icon_argb: &[u8]);
}

#[derive(Default)]
pub struct NoopWindowBrandWatcher;

impl WindowBrandWatcher for NoopWindowBrandWatcher {
    fn watch_pid(&self, _pid: u32, _icon_argb: &[u8]) {}
}

/// Encodes all [`SIZES`] as packed `(width, height, ARGB pixels...)` 32-bit LE words.
pub fn encode_net_wm_icon_argb() -> Vec<u8> {
    let mut out = Vec::new();
    for &size in SIZES {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        let icon = crate::app_icon::icon(size, [0, 0, 0]);
        for rgba in icon.rgba.chunks_exact(4) {
            out.extend_from_slice(&[rgba[2], rgba[1], rgba[0], rgba[3]]);
        }
    }
    out
}
