//! Embedded Chromium discovery, installation paths and proxy flag construction from proxy.EmbeddedBrowser.
//!
//! Computes system/bundled binary and chromedriver lookup paths, builds
//! isolated proxy + SPKI command arguments, and delegates actual OS process
//! launching through [`BrowserLauncher`].

use super::{browser_desktop_entry::WM_CLASS, browser_flags};
use crate::core::settings::Settings;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    process::Child,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub const EARLY_EXIT_MS: u128 = 8000;
const MAX_FINISHED_SESSIONS: usize = 64;
const MAX_STDERR_READ_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileKind {
    Persistent,
    Temporary,
}

impl ProfileKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Persistent => "Persistent",
            Self::Temporary => "Temporary",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserSessionInfo {
    pub session_id: u64,
    pub profile_kind: ProfileKind,
    pub profile_dir: PathBuf,
    pub binary: PathBuf,
    pub proxy_port: u16,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub startup_error: Option<String>,
}

struct TrackedBrowser {
    session_id: u64,
    child: Option<Child>,
    profile_kind: ProfileKind,
    profile_dir: PathBuf,
    binary: PathBuf,
    proxy_port: u16,
    started_at: Instant,
    stderr_log: Option<PathBuf>,
    exit_code: Option<i32>,
    startup_error: Option<String>,
}

impl TrackedBrowser {
    fn snapshot(&self) -> BrowserSessionInfo {
        BrowserSessionInfo {
            session_id: self.session_id,
            profile_kind: self.profile_kind,
            profile_dir: self.profile_dir.clone(),
            binary: self.binary.clone(),
            proxy_port: self.proxy_port,
            running: self.child.is_some(),
            exit_code: self.exit_code,
            startup_error: self.startup_error.clone(),
        }
    }

    fn cleanup_ephemeral_resources(&mut self) {
        if let Some(log) = self.stderr_log.take() {
            let _ = std::fs::remove_file(log);
        }
        if self.profile_kind == ProfileKind::Temporary && self.profile_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.profile_dir);
        }
    }
}

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static TRACKED_BROWSERS: LazyLock<Mutex<Vec<TrackedBrowser>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

/// Remove cached responses inside a Chromium profile so every navigation reaches the proxy.
pub fn clear_cache(profile: &Path) {
    for rel in [
        "Default/Cache",
        "Default/Code Cache",
        "Default/GPUCache",
        "Default/Service Worker/CacheStorage",
        "Cache",
        "GPUCache",
    ] {
        let dir = profile.join(rel);
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Remove all stored profile data from `profile` (for Settings > Tools > Browser > Clear all).
pub fn clear_profile_data(profile: &Path) -> Result<(), String> {
    if !profile.exists() {
        return Ok(());
    }
    std::fs::remove_dir_all(profile)
        .map_err(|e| format!("Could not clear browser data at {}: {e}", profile.display()))
}

fn read_bounded_stderr(path: &Path) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let mut buf = vec![0u8; MAX_STDERR_READ_BYTES];
    let n = file.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn reap_finished_locked(entries: &mut Vec<TrackedBrowser>) {
    for entry in entries.iter_mut() {
        let Some(child) = entry.child.as_mut() else {
            continue;
        };
        if let Ok(Some(status)) = child.try_wait() {
            entry.child = None;
            let code = status.code().unwrap_or(-1);
            entry.exit_code = Some(code);
            if entry.started_at.elapsed().as_millis() < EARLY_EXIT_MS {
                let said = entry
                    .stderr_log
                    .as_deref()
                    .map(read_bounded_stderr)
                    .unwrap_or_default();
                entry.startup_error = start_failure(code, &said);
            }
            entry.cleanup_ephemeral_resources();
        }
    }
    // Keep all running entries plus at most MAX_FINISHED_SESSIONS recent exited ones.
    let finished_count = entries.iter().filter(|e| e.child.is_none()).count();
    if finished_count > MAX_FINISHED_SESSIONS {
        let mut drop_n = finished_count - MAX_FINISHED_SESSIONS;
        entries.retain(|e| {
            if e.child.is_none() && drop_n > 0 {
                drop_n -= 1;
                false
            } else {
                true
            }
        });
    }
}

/// Register an already-spawned OS browser process for lifecycle and profile cleanup tracking.
pub fn track_process(
    child: Child,
    profile_kind: ProfileKind,
    profile_dir: PathBuf,
    binary: PathBuf,
    proxy_port: u16,
    stderr_log: Option<PathBuf>,
) -> u64 {
    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let mut guard = TRACKED_BROWSERS.lock().unwrap_or_else(|e| e.into_inner());
    reap_finished_locked(&mut guard);
    guard.push(TrackedBrowser {
        session_id,
        child: Some(child),
        profile_kind,
        profile_dir,
        binary,
        proxy_port,
        started_at: Instant::now(),
        stderr_log,
        exit_code: None,
        startup_error: None,
    });
    session_id
}

/// Returns snapshots of running and recently exited tracked browser sessions.
pub fn sessions() -> Vec<BrowserSessionInfo> {
    let mut guard = TRACKED_BROWSERS.lock().unwrap_or_else(|e| e.into_inner());
    reap_finished_locked(&mut guard);
    guard.iter().map(TrackedBrowser::snapshot).collect()
}

/// Returns `true` if a tracked testing browser launched by Kibo is still alive.
pub fn is_running() -> bool {
    let mut guard = TRACKED_BROWSERS.lock().unwrap_or_else(|e| e.into_inner());
    reap_finished_locked(&mut guard);
    guard.iter().any(|entry| entry.child.is_some())
}

/// Close one tracked browser session by ID.
///
/// Only removes the session's profile directory when `profile_kind == ProfileKind::Temporary`;
/// persistent profile data is always preserved.
pub fn close_session(session_id: u64) -> Option<BrowserSessionInfo> {
    let mut removed = {
        let mut guard = TRACKED_BROWSERS.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_locked(&mut guard);
        let pos = guard.iter().position(|e| e.session_id == session_id)?;
        guard.remove(pos)
    };
    if let Some(mut child) = removed.child.take() {
        let _ = child.kill();
        if let Ok(status) = child.wait() {
            removed.exit_code = status.code();
        }
    }
    removed.cleanup_ephemeral_resources();
    Some(removed.snapshot())
}

/// Terminate all tracked testing browsers and remove ephemeral profiles on clean exit.
/// Persistent profile directories are preserved.
pub fn shutdown() {
    let mut tracked = {
        let mut guard = TRACKED_BROWSERS.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    };
    for mut entry in tracked.drain(..) {
        if let Some(mut child) = entry.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        entry.cleanup_ephemeral_resources();
    }
}

pub const OLD_ROOT: &str = "opensuite";
pub const NO_BROWSER: &str = "No browser is installed yet.";

const LINUX_BROWSERS: &[&str] = &[
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/brave-browser",
    "/usr/bin/microsoft-edge-stable",
    "/opt/google/chrome/chrome",
    "/opt/brave.com/brave/brave-browser",
    "/snap/bin/chromium",
];

fn mac_browsers(home: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for dir in [PathBuf::from("/Applications"), home.join("Applications")] {
        for name in [
            "Chromium",
            "Google Chrome",
            "Brave Browser",
            "Microsoft Edge",
            "Google Chrome for Testing",
        ] {
            paths.push(dir.join(format!("{name}.app/Contents/MacOS/{name}")));
        }
    }
    paths
}

fn linux_display(wayland: Option<&std::ffi::OsStr>, x11: Option<&std::ffi::OsStr>) -> &'static str {
    if wayland.is_some_and(|s| !s.is_empty()) {
        "wayland"
    } else if x11.is_some_and(|s| !s.is_empty()) {
        "x11"
    } else {
        "auto"
    }
}

#[derive(Clone, Debug)]
pub struct LaunchSpec {
    pub binary: PathBuf,
    pub profile: PathBuf,
    pub ephemeral_profile: bool,
    pub proxy_port: u16,
    pub args: Vec<String>,
}

pub trait BrowserLauncher: Send + Sync {
    fn launch(&self, spec: &LaunchSpec) -> Result<BrowserSessionInfo, String>;
}

#[derive(Default)]
pub struct OfflineBrowserLauncher;

impl BrowserLauncher for OfflineBrowserLauncher {
    fn launch(&self, spec: &LaunchSpec) -> Result<BrowserSessionInfo, String> {
        Err(format!(
            "launching browser {} is deferred to desktop process integration",
            spec.binary.display()
        ))
    }
}

/// Real OS process launcher for an isolated proxied Chromium/Chrome/Brave instance.
#[derive(Default)]
pub struct SystemBrowserLauncher;

impl BrowserLauncher for SystemBrowserLauncher {
    fn launch(&self, spec: &LaunchSpec) -> Result<BrowserSessionInfo, String> {
        if let Err(e) = std::fs::create_dir_all(&spec.profile) {
            return Err(format!(
                "Could not prepare browser profile directory {}: {e}",
                spec.profile.display()
            ));
        }
        clear_cache(&spec.profile);
        #[cfg(target_os = "linux")]
        {
            let _ = super::browser_desktop_entry::install(
                &home_dir(),
                Some(&super::browser_desktop_entry::SystemDesktopCacheRefresher),
            );
        }
        let log_seq = NEXT_SESSION_ID.load(Ordering::Relaxed);
        let stderr_log =
            std::env::temp_dir().join(format!("kibo-browser-{}-{log_seq}.log", std::process::id()));
        let stderr_cfg = File::create(&stderr_log)
            .map(std::process::Stdio::from)
            .unwrap_or_else(|_| std::process::Stdio::null());
        let log_path = stderr_log.exists().then_some(stderr_log);

        let child = std::process::Command::new(&spec.binary)
            .args(&spec.args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(stderr_cfg)
            .spawn()
            .map_err(|e| {
                if let Some(p) = &log_path {
                    let _ = std::fs::remove_file(p);
                }
                format!("Could not start browser {}: {e}", spec.binary.display())
            })?;
        let profile_kind = if spec.ephemeral_profile {
            ProfileKind::Temporary
        } else {
            ProfileKind::Persistent
        };
        let session_id = track_process(
            child,
            profile_kind,
            spec.profile.clone(),
            spec.binary.clone(),
            spec.proxy_port,
            log_path,
        );
        Ok(BrowserSessionInfo {
            session_id,
            profile_kind,
            profile_dir: spec.profile.clone(),
            binary: spec.binary.clone(),
            proxy_port: spec.proxy_port,
            running: true,
            exit_code: None,
            startup_error: None,
        })
    }
}

/// Discover a Chromium-based browser and launch it preconfigured for the running proxy listener.
pub fn launch_proxied_session(
    proxy_port: u16,
    spki_base64: &str,
    settings: &Settings,
    start_url: &str,
) -> Result<BrowserSessionInfo, String> {
    let home = home_dir();
    let binary = find_binary(&home).ok_or_else(|| NO_BROWSER.to_string())?;
    let ephemeral_profile = !browser_flags::stores_data(settings);
    let seq = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let profile = if ephemeral_profile {
        std::env::temp_dir().join(format!(
            "kibo-browser-{}-{seq}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
        ))
    } else {
        browser_flags::data_folder(settings)
    };
    let relax_security = settings.get_bool(browser_flags::RELAX_KEY, true);
    // Never auto-disable sandboxing after a failed probe or unsupported display.
    let args = build_launch_args(
        proxy_port,
        spki_base64,
        settings,
        &profile,
        start_url,
        relax_security,
        true,
    );
    let spec = LaunchSpec {
        binary,
        profile,
        ephemeral_profile,
        proxy_port,
        args,
    };
    SystemBrowserLauncher.launch(&spec)
}

/// Discover a Chromium-based browser and launch it preconfigured for the running proxy listener.
pub fn launch_proxied(
    proxy_port: u16,
    spki_base64: &str,
    settings: &Settings,
    start_url: &str,
) -> Result<PathBuf, String> {
    launch_proxied_session(proxy_port, spki_base64, settings, start_url).map(|info| info.binary)
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn fetched_root(home: &Path) -> PathBuf {
    home.join(".kibo").join("bundled")
}

/// Migrate legacy `~/opensuite/browser` into `~/.kibo/bundled/browser` once,
/// removing the empty `~/opensuite` directory if nothing else remains in it.
pub fn tidy_old_install(home: &Path) {
    let old = home.join(OLD_ROOT);
    let from = old.join("browser");
    let to = fetched_root(home).join("browser");
    if !from.is_dir() || to.exists() {
        return;
    }
    let looks_like_browser = from.join("chromedriver").exists()
        || from.join("chromedriver.exe").exists()
        || from.join("chrome-linux").is_dir()
        || from.join("chrome-linux64").is_dir()
        || from.join("chrome-mac").is_dir()
        || from.join("chrome-win").is_dir();
    if !looks_like_browser {
        return;
    }
    if let Some(parent) = to.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if std::fs::rename(&from, &to).is_err() {
        return;
    }
    if let Ok(mut entries) = std::fs::read_dir(&old)
        && entries.next().is_none()
    {
        let _ = std::fs::remove_dir(&old);
    }
}

pub fn install_dir(home: &Path) -> PathBuf {
    let old = home.join(OLD_ROOT);
    for root in product_dirs(home) {
        if !root.is_dir() || root == old {
            continue;
        }
        if !root.join("dist").is_dir() && !root.join("browser").is_dir() {
            continue;
        }
        let in_app_bundle = root.to_string_lossy().contains(".app/");
        let writable = std::fs::metadata(&root)
            .map(|m| !m.permissions().readonly())
            .unwrap_or(false);
        if writable && !in_app_bundle {
            return root.join("browser");
        }
    }
    fetched_root(home).join("browser")
}

pub fn system_browsers() -> Vec<PathBuf> {
    if cfg!(windows) {
        let mut out = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(var) {
                let root = PathBuf::from(base);
                out.push(root.join("Chromium\\Application\\chrome.exe"));
                out.push(root.join("Google\\Chrome\\Application\\chrome.exe"));
                out.push(root.join("BraveSoftware\\Brave-Browser\\Application\\brave.exe"));
            }
        }
        out
    } else if cfg!(target_os = "macos") {
        mac_browsers(&home_dir())
    } else {
        LINUX_BROWSERS.iter().map(PathBuf::from).collect()
    }
}

pub fn product_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if let Some(grand) = parent.parent() {
                dirs.push(grand.to_path_buf());
            }
            dirs.push(parent.to_path_buf());
        }
    }
    dirs.push(fetched_root(home));
    dirs.push(home.join(OLD_ROOT));
    dirs
}

pub fn is_runnable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var).filter(|dir| dir.is_absolute()) {
        for name in names {
            let candidate = dir.join(name);
            if is_runnable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn find_binary(home: &Path) -> Option<PathBuf> {
    for root in product_dirs(home) {
        for rel in [
            #[cfg(target_os = "linux")]
            "browser/chrome-linux/chrome",
            #[cfg(target_os = "linux")]
            "browser/chrome-linux64/chrome",
            #[cfg(target_os = "macos")]
            "browser/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            "browser/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
            "browser/chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            #[cfg(windows)]
            "browser/chrome-win/chrome.exe",
            "browser/chrome",
        ] {
            let candidate = root.join(rel);
            if is_runnable(&candidate) {
                return Some(candidate);
            }
        }
    }
    for cand in system_browsers() {
        if is_runnable(&cand) {
            return Some(cand);
        }
    }
    #[cfg(not(windows))]
    {
        return find_in_path(&[
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
            "brave-browser",
            "microsoft-edge",
        ]);
    }
    #[cfg(windows)]
    None
}

pub fn find_driver(home: &Path) -> Option<PathBuf> {
    for root in product_dirs(home) {
        for rel in [
            "browser/chromedriver",
            "browser/chromedriver.exe",
            "browser/chrome-linux/chromedriver",
            "browser/chrome-linux64/chromedriver",
            "browser/chrome-win/chromedriver.exe",
        ] {
            let candidate = root.join(rel);
            if is_runnable(&candidate) {
                return Some(candidate);
            }
        }
    }
    for sys in [
        "/usr/bin/chromedriver",
        "/usr/local/bin/chromedriver",
        "/opt/homebrew/bin/chromedriver",
        "/snap/bin/chromium.chromedriver",
    ] {
        let p = Path::new(sys);
        if is_runnable(p) {
            return Some(p.to_path_buf());
        }
    }
    #[cfg(not(windows))]
    {
        return find_in_path(&["chromedriver"]);
    }
    #[cfg(windows)]
    find_in_path(&["chromedriver.exe"])
}

pub fn available(home: &Path) -> bool {
    find_binary(home).is_some()
}

pub fn ready_for_scans(home: &Path) -> bool {
    find_binary(home).is_some() && find_driver(home).is_some()
}

/// Optional diagnostic. Use a private profile, never the user's default Chrome session.
pub fn sandbox_works(binary: Option<&Path>) -> bool {
    let Some(binary) = binary else { return false };
    let Ok(profile) = tempfile::tempdir() else {
        return false;
    };
    let Ok(mut child) = std::process::Command::new(binary)
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .args([
            "--headless=new",
            "--no-first-run",
            "--disable-gpu",
            "--dump-dom",
            "about:blank",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub fn refuses_sandbox(stderr_text: &str) -> bool {
    stderr_text.contains("No usable sandbox")
        || stderr_text.contains("setuid sandbox")
        || stderr_text.contains("namespace sandbox")
        || stderr_text.contains("Failed to move to new namespace")
        || stderr_text.contains("Running as root without --no-sandbox")
}

pub fn start_failure(exit_code: i32, stderr_text: &str) -> Option<String> {
    if exit_code == 0 {
        return None;
    }
    if refuses_sandbox(stderr_text) {
        return Some(
            "Kibo's browser could not start because the system does not permit its sandbox.\n\
             Some Linux systems restrict the feature that the sandbox requires.\n\n\
             To run the browser, enable \"Allow Kibo's browser to run without a sandbox\" \
             under Settings > Tools > Browser, or allow unprivileged user namespaces for it on this system."
                .to_string(),
        );
    }
    let first = stderr_text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            if line.chars().count() > 300 {
                line.chars().take(300).collect::<String>()
            } else {
                line.to_string()
            }
        });
    match first {
        Some(line) => Some(format!(
            "Kibo's browser exited during startup (exit code {exit_code}).\n\n{line}"
        )),
        None => Some(format!(
            "Kibo's browser exited during startup (exit code {exit_code})."
        )),
    }
}

pub fn build_launch_args(
    proxy_port: u16,
    spki_base64: &str,
    settings: &Settings,
    profile_dir: &Path,
    start_url: &str,
    relax_security: bool,
    sandbox_works: bool,
) -> Vec<String> {
    let mut cmd = vec![
        format!("--user-data-dir={}", profile_dir.display()),
        format!("--proxy-server=http://127.0.0.1:{proxy_port}"),
        "--proxy-bypass-list=<-loopback>".to_string(),
        format!("--ignore-certificate-errors-spki-list={spki_base64}"),
        "--test-type".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-sync".to_string(),
        "--disable-component-update".to_string(),
        "--disable-quic".to_string(),
        "--disk-cache-size=1".to_string(),
    ];
    // Only our disposable proxy profiles may participate in live preview.
    if !browser_flags::stores_data(settings) {
        cmd.push("--remote-debugging-address=127.0.0.1".into());
        cmd.push("--remote-debugging-port=0".into());
    }
    cmd.extend(browser_flags::for_testing(relax_security));
    cmd.extend(browser_flags::from_settings(settings, sandbox_works));
    if cfg!(target_os = "macos") {
        cmd.push("--use-mock-keychain".to_string());
    } else if cfg!(target_os = "linux") {
        cmd.push(format!("--class={WM_CLASS}"));
        let backend = linux_display(
            std::env::var_os("WAYLAND_DISPLAY").as_deref(),
            std::env::var_os("DISPLAY").as_deref(),
        );
        cmd.push(format!("--ozone-platform={backend}"));
    }
    cmd.push("--new-window".to_string());
    cmd.push(if start_url.trim().is_empty() {
        "http://opensuite/".to_string()
    } else {
        start_url.to_string()
    });
    cmd
}

/// Builds headless Chromium arguments with `--remote-debugging-port=0` for `CrawlWatch` CDP previews.
pub fn build_headless_crawl_args(
    proxy_port: Option<u16>,
    spki_base64: &str,
    profile_dir: &Path,
    start_url: &str,
    _sandbox_works: bool,
) -> Vec<String> {
    let mut cmd = vec![
        "--headless=new".to_string(),
        "--remote-debugging-address=127.0.0.1".to_string(),
        "--remote-debugging-port=0".to_string(),
        "--window-size=1366,768".to_string(),
        "--force-device-scale-factor=2".to_string(),
        format!("--user-data-dir={}", profile_dir.display()),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-sync".to_string(),
        "--disable-component-update".to_string(),
        "--disable-quic".to_string(),
        "--disk-cache-size=1".to_string(),
        "--disable-gpu".to_string(),
    ];
    if cfg!(target_os = "macos") {
        cmd.push("--use-mock-keychain".into());
    }
    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        cmd.push(format!("--proxy-server=http://127.0.0.1:{port}"));
        cmd.push("--proxy-bypass-list=<-loopback>".to_string());
        if !spki_base64.trim().is_empty() {
            cmd.push(format!(
                "--ignore-certificate-errors-spki-list={spki_base64}"
            ));
        }
    }
    cmd.push(if start_url.trim().is_empty() {
        "about:blank".to_string()
    } else {
        start_url.to_string()
    });
    cmd
}

/// Running headless Chromium process with a temporary profile and DevTools port, terminated on drop.
pub struct HeadlessCdpBrowser {
    child: Child,
    port: u16,
    profile_dir: tempfile::TempDir,
}

impl HeadlessCdpBrowser {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn profile_path(&self) -> &Path {
        self.profile_dir.path()
    }

    /// Launches a local headless Chromium instance with DevTools debugging enabled on loopback.
    pub fn launch(
        proxy_port: Option<u16>,
        spki_base64: &str,
        start_url: &str,
        wait_timeout: std::time::Duration,
    ) -> Result<Self, String> {
        let home = home_dir();
        let binary = find_binary(&home).ok_or_else(|| NO_BROWSER.to_string())?;
        // Snap has a private /tmp. Keep the browser and its port file in a directory both processes see.
        let profile_dir = if cfg!(target_os = "linux")
            && (binary.starts_with("/snap")
                || binary
                    .file_name()
                    .is_some_and(|name| name == "chromium-browser")
                    && Path::new("/snap/bin/chromium").exists())
        {
            tempfile::Builder::new()
                .prefix("Kibo-preview-")
                .tempdir_in(&home)
        } else {
            tempfile::tempdir()
        }
        .map_err(|e| format!("Could not create headless browser profile dir: {e}"))?;
        let diagnostics = profile_dir.path().join("preview-startup.log");
        let stderr = File::create(&diagnostics)
            .map_err(|e| format!("Could not prepare preview log: {e}"))?;
        let args =
            build_headless_crawl_args(proxy_port, spki_base64, profile_dir.path(), start_url, true);
        let mut child = std::process::Command::new(&binary)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(stderr)
            .spawn()
            .map_err(|e| {
                format!(
                    "Could not launch headless browser {}: {e}",
                    binary.display()
                )
            })?;

        let deadline = std::time::Instant::now() + wait_timeout;
        while std::time::Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                if refuses_sandbox(&read_bounded_stderr(&diagnostics)) {
                    return Err("Chromium sandbox unavailable for live preview".into());
                }
                return Err(format!("Headless browser exited during startup ({status})"));
            }
            if let Some(port) = crate::engine::crawl_watch::port_of_profile(profile_dir.path()) {
                return Ok(Self {
                    child,
                    port,
                    profile_dir,
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        Err("Timed out waiting for headless browser DevToolsActivePort".to_owned())
    }
}

impl Drop for HeadlessCdpBrowser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    static TRACKER_TEST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

    #[test]
    fn preview_uses_native_display_and_system_or_user_mac_bundles() {
        use std::ffi::OsStr;
        assert_eq!(
            linux_display(Some(OsStr::new("wayland-0")), Some(OsStr::new(":1"))),
            "wayland"
        );
        assert_eq!(
            linux_display(Some(OsStr::new("")), Some(OsStr::new(":1"))),
            "x11"
        );
        assert_eq!(linux_display(None, None), "auto");
        assert!(refuses_sandbox(
            "Failed to move to new namespace: Operation not permitted"
        ));
        let paths = mac_browsers(Path::new("/Users/test"));
        assert!(paths.contains(&PathBuf::from(
            "/Users/test/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        )));
        assert!(paths.contains(&PathBuf::from(
            "/Applications/Chromium.app/Contents/MacOS/Chromium"
        )));
    }

    fn spawn_sleep_child() -> Child {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn dummy wait child")
        }
        #[cfg(not(windows))]
        {
            std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn sleep child")
        }
    }

    #[test]
    fn closing_temporary_session_t_releases_only_t_and_preserves_permanent_profile_p() {
        let _guard = TRACKER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();

        // Permanent profile P with user data persisted on disk.
        let persistent_dir = dir.path().join("profile-P");
        fs::create_dir_all(persistent_dir.join("Default")).unwrap();
        let persistent_cookie_file = persistent_dir.join("Default").join("Cookies");
        fs::write(&persistent_cookie_file, b"session=keep-me").unwrap();

        // Temporary session T with its own throwaway directory and running process.
        let temp_dir = dir.path().join("profile-T");
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(temp_dir.join("Local State"), b"{}").unwrap();

        let id_p = track_process(
            spawn_sleep_child(),
            ProfileKind::Persistent,
            persistent_dir.clone(),
            PathBuf::from("chromium"),
            8080,
            None,
        );
        let id_t = track_process(
            spawn_sleep_child(),
            ProfileKind::Temporary,
            temp_dir.clone(),
            PathBuf::from("chromium"),
            8080,
            None,
        );
        assert!(is_running());

        // Action: close temporary session T.
        let closed_t = close_session(id_t).expect("session T was tracked");
        assert_eq!(closed_t.profile_kind, ProfileKind::Temporary);

        // Expected: only T's resources are released; P stays running & intact on disk.
        assert!(!temp_dir.exists(), "temporary profile T must be removed");
        assert!(
            persistent_cookie_file.is_file(),
            "permanent profile P data must stay intact"
        );
        assert_eq!(
            fs::read(&persistent_cookie_file).unwrap(),
            b"session=keep-me"
        );
        assert!(
            sessions().iter().any(|s| s.session_id == id_p && s.running),
            "persistent session P remains untouched"
        );

        // Clean up P process as well; persistent folder P must STILL remain on disk!
        let _ = close_session(id_p);
        assert!(
            persistent_cookie_file.is_file(),
            "closing a persistent session must keep profile P on disk"
        );
        shutdown();
    }

    #[test]
    fn tidy_old_install_migrates_browser_once_and_keeps_user_files() {
        let home = tempdir().unwrap();
        let old_linux = home.path().join("opensuite/browser/chrome-linux");
        fs::create_dir_all(&old_linux).unwrap();
        fs::write(old_linux.join("chrome"), b"x").unwrap();

        tidy_old_install(home.path());
        assert!(
            home.path()
                .join(".kibo/bundled/browser/chrome-linux/chrome")
                .is_file()
        );
        assert!(!home.path().join("opensuite").exists());
        tidy_old_install(home.path());
        assert!(
            home.path()
                .join(".kibo/bundled/browser/chrome-linux/chrome")
                .is_file()
        );

        // Keeps non-empty old folder containing unrelated notes.txt.
        let home2 = tempdir().unwrap();
        fs::create_dir_all(
            home2
                .path()
                .join("opensuite/browser/chrome-mac/Chromium.app/Contents/MacOS"),
        )
        .unwrap();
        fs::write(home2.path().join("opensuite/notes.txt"), b"mine").unwrap();
        tidy_old_install(home2.path());
        assert!(home2.path().join("opensuite/notes.txt").is_file());
        assert!(
            home2
                .path()
                .join(".kibo/bundled/browser/chrome-mac")
                .is_dir()
        );
    }

    #[test]
    fn start_failure_explains_sandbox_exit_and_quotes_stderr_first_line() {
        assert_eq!(start_failure(0, "anything"), None);
        let sandbox = start_failure(
            134,
            "[1:1:FATAL:zygote_host_impl_linux.cc:144] No usable sandbox! If you are running on Ubuntu 23.10+\n#0 0x1 base::debug",
        )
        .unwrap();
        assert!(sandbox.contains("without a sandbox"));
        assert!(sandbox.contains("Settings > Tools > Browser"));

        let other = start_failure(
            1,
            "\n#0 trace\nerror while loading shared libraries: libnss3.so\n",
        )
        .unwrap();
        assert!(other.contains("exit code 1"));
        assert!(other.contains("libnss3.so"));
        assert!(start_failure(2, "").is_some());
    }

    #[test]
    fn headless_crawl_args_include_devtools_port_and_viewport() {
        let dir = tempdir().unwrap();
        let args =
            build_headless_crawl_args(Some(8080), "spki", dir.path(), "https://app.test/", false);
        assert!(args.iter().any(|a| a == "--headless=new"));
        assert!(args.iter().any(|a| a == "--remote-debugging-port=0"));
        assert!(args.iter().any(|a| a == "--window-size=1366,768"));
        assert!(args.iter().any(|a| a == "--force-device-scale-factor=2"));
        assert!(
            args.iter()
                .any(|a| a == "--proxy-server=http://127.0.0.1:8080")
        );
        assert!(
            args.iter()
                .any(|a| a == "--ignore-certificate-errors-spki-list=spki")
        );
        for flags in [
            args,
            build_headless_crawl_args(None, "", dir.path(), "", true),
            build_headless_crawl_args(Some(8080), "", dir.path(), "", false),
        ] {
            assert!(
                !flags
                    .iter()
                    .any(|a| a == "--no-sandbox" || a == "--ignore-certificate-errors")
            );
            assert!(
                flags
                    .iter()
                    .any(|a| a == "--remote-debugging-address=127.0.0.1")
            );
        }
    }

    #[test]
    fn proxied_browser_preview_is_limited_to_temporary_profiles() {
        let dir = tempdir().unwrap();
        let settings = Settings::default();
        for persistent in [true, false] {
            settings
                .set_bool(browser_flags::STORE_DATA, persistent)
                .unwrap();
            let flags = build_launch_args(8080, "spki", &settings, dir.path(), "", false, true);
            assert_eq!(
                flags.iter().any(|flag| flag == "--remote-debugging-port=0"),
                !persistent
            );
            assert_eq!(
                flags
                    .iter()
                    .any(|flag| flag == "--remote-debugging-address=127.0.0.1"),
                !persistent
            );
        }
    }
}
