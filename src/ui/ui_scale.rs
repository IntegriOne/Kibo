//! Interface zoom, preferences and native relaunch from ui.UiScale.
use crate::core::{Result, settings::Settings};
use std::{
    env,
    ffi::OsString,
    io,
    process::{Child, Command},
};

const KEY: &str = "ui.scale";
pub const MIN: f32 = 0.75;
pub const MAX: f32 = 3.;
pub fn clamp(scale: f32) -> f32 {
    if scale.is_finite() {
        scale.clamp(MIN, MAX)
    } else {
        1.
    }
}
pub fn has_saved(local: &Settings) -> bool {
    local.keys().iter().any(|k| k == KEY)
}
pub fn chosen(flag: Option<&str>, local: &Settings) -> bool {
    flag.is_some() || has_saved(local)
}
pub fn desired(flag: Option<&str>, local: &Settings) -> f32 {
    let parse = |raw: &str| raw.trim().parse::<f32>().ok().filter(|s| s.is_finite());
    flag.and_then(parse)
        .or_else(|| parse(&local.get(KEY, "")))
        .map(clamp)
        .unwrap_or(1.)
}
pub fn clear_saved(local: &Settings) -> Result<()> {
    local.remove(KEY)
}

pub fn arguments_for<T: Clone + Eq>(given: &[T], launched: &[T], wanted: &[T]) -> Vec<T> {
    if given.is_empty() {
        return wanted.to_vec();
    }
    if let Some(prefix) = given.strip_suffix(launched) {
        [prefix, wanted].concat()
    } else {
        given.to_vec()
    }
}
/// Remove legacy wrapper flags only if the package's marker is present.
pub fn without_own_scale(options: Option<&str>) -> String {
    let options = options.unwrap_or_default();
    if !options.contains("-Dopensuite.scaled=") {
        return options.trim().into();
    }
    options
        .split_whitespace()
        .filter(|arg| {
            !arg.starts_with("-Dsun.java2d.uiScale=") && !arg.starts_with("-Dopensuite.scaled=")
        })
        .collect::<Vec<_>>()
        .join(" ")
}
fn app_image() -> Option<OsString> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = env::var_os("APPIMAGE")?;
        let info = std::fs::metadata(&path).ok()?;
        if info.is_file() && info.permissions().mode() & 0o111 != 0 {
            return Some(path);
        }
    }
    None
}
/// Only for changes that require a fresh process.
pub fn relaunch_with(scale: f32, launched: &[OsString], wanted: &[OsString]) -> io::Result<Child> {
    let app = app_image();
    let mut command = if let Some(image) = app {
        let mut cmd = Command::new(image);
        cmd.args(wanted);
        for key in ["APPDIR", "ARGV0", "OWD"] {
            cmd.env_remove(key);
        }
        if let Ok(options) = env::var("JAVA_TOOL_OPTIONS") {
            let cleaned = without_own_scale(Some(&options));
            if cleaned.is_empty() {
                cmd.env_remove("JAVA_TOOL_OPTIONS");
            } else {
                cmd.env("JAVA_TOOL_OPTIONS", cleaned);
            }
        }
        cmd
    } else {
        let mut cmd = Command::new(env::current_exe()?);
        let given: Vec<_> = env::args_os().skip(1).collect();
        cmd.args(arguments_for(&given, launched, wanted));
        cmd
    };
    command
        .env_remove("_JPACKAGE_LAUNCHER")
        .env(SCALE_ENV, clamp(scale).to_string())
        .spawn()
}
const SCALE_ENV: &str = "KIBO_SCALE";
