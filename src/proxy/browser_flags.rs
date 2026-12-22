//! Embedded Chromium profile and launch flag builders from proxy.BrowserFlags.

use crate::core::settings::Settings;
use std::path::PathBuf;

pub const STORE_DATA: &str = "browser.storeData";
pub const DATA_FOLDER: &str = "browser.dataFolder";
pub const NO_SANDBOX: &str = "browser.noSandbox";
pub const GPU: &str = "browser.gpu";
/// Backward-compatible alias for [`GPU`].
pub const NO_GPU: &str = GPU;
pub const LOG: &str = "browser.log";
pub const LOG_FOLDER: &str = "browser.logFolder";
pub const RELAX_KEY: &str = "browser.relaxSecurity";

const NAVIGATION_FEATURES: &[&str] = &[
    "HttpsUpgrades",
    "HttpsFirstModeV2",
    "HttpsFirstBalancedMode",
    "HttpsFirstBalancedModeAutoEnable",
    "Translate",
];

const BLOCKING_FEATURES: &[&str] = &[
    "BlockInsecurePrivateNetworkRequests",
    "PrivateNetworkAccessSendPreflights",
    "PrivateNetworkAccessRespectPreflightResults",
    "AutoupgradeMixedContent",
    "CrossOriginOpenerPolicy",
    "CrossOriginEmbedderPolicy",
];

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_data_dir() -> PathBuf {
    home_dir().join(".kibo").join("browser")
}

pub fn default_log_dir() -> PathBuf {
    home_dir().join(".kibo").join("logs").join("browser")
}

pub fn stores_data(settings: &Settings) -> bool {
    settings.get_bool(STORE_DATA, true)
}

pub fn data_folder(settings: &Settings) -> PathBuf {
    let custom = settings.get(DATA_FOLDER, "");
    let trimmed = custom.trim();
    if trimmed.is_empty() {
        default_data_dir()
    } else {
        PathBuf::from(trimmed)
    }
}

pub fn log_folder(settings: &Settings) -> PathBuf {
    let custom = settings.get(LOG_FOLDER, "");
    let trimmed = custom.trim();
    if trimmed.is_empty() {
        default_log_dir()
    } else {
        PathBuf::from(trimmed)
    }
}

pub fn for_testing(relax_security: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut disable_features: Vec<&str> = NAVIGATION_FEATURES.to_vec();
    if relax_security {
        out.push("--disable-web-security".to_string());
        out.push("--allow-running-insecure-content".to_string());
        out.push("--allow-insecure-localhost".to_string());
        out.push("--disable-popup-blocking".to_string());
        out.push("--disable-site-isolation-trials".to_string());
        disable_features.extend_from_slice(BLOCKING_FEATURES);
    }
    out.push(format!("--disable-features={}", disable_features.join(",")));
    out
}

pub fn from_settings(settings: &Settings, sandbox_works: bool) -> Vec<String> {
    let mut flags = Vec::new();
    if settings.get_bool(NO_SANDBOX, false) || !sandbox_works {
        flags.push("--no-sandbox".to_string());
        if !cfg!(windows) {
            flags.push("--disable-setuid-sandbox".to_string());
        }
    }
    if !settings.get_bool(GPU, true) {
        flags.push("--disable-gpu".to_string());
    }
    if settings.get_bool(LOG, false) {
        let folder = log_folder(settings);
        if folder.is_dir() || std::fs::create_dir_all(&folder).is_ok() {
            let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
            flags.push("--enable-logging".to_string());
            flags.push(format!(
                "--log-file={}",
                folder.join(format!("browser-{stamp}.log")).display()
            ));
            flags.push(format!(
                "--log-net-log={}",
                folder
                    .join(format!("browser-{stamp}-network.json"))
                    .display()
            ));
        }
    }
    flags
}

pub fn describe(relax_security: bool) -> &'static str {
    if relax_security {
        "browser security relaxed: cross-origin reads, mixed content and private network requests are allowed so the proxy can observe them"
    } else {
        "browser security at default settings"
    }
}
