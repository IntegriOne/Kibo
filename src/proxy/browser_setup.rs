//! Testing browser readiness, download prompt and launch coordination from proxy.BrowserSetup.
//!
//! Avoids live binary downloads or process launches directly; delegates install
//! and launch actions to [`BrowserDownloadBackend`] and [`BrowserLauncher`].

use super::{
    browser_flags,
    browser_installer::{
        BrowserDownloadBackend, OfflineBrowserInstaller, PLATFORMS, SystemBrowserInstaller,
        current_build, supported,
    },
    embedded_browser::{
        BrowserLauncher, BrowserSessionInfo, LaunchSpec, OfflineBrowserLauncher,
        SystemBrowserLauncher, build_launch_args, find_binary, home_dir, install_dir,
        ready_for_scans,
    },
    proxy_server::ProxyServer,
};
use crate::core::suite_context::SuiteContext;
use std::{
    fs,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
};

static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DownloadPollResult {
    Idle,
    Running { step: String, fraction: u16 },
    Cancelled,
    Failed(String),
    Completed { should_retry_launch: bool },
}

pub struct BrowserSetup {
    installer: Arc<dyn BrowserDownloadBackend>,
    launcher: Arc<dyn BrowserLauncher>,
    confirm_title: String,
    confirm_question: String,
    confirm_open: bool,
    downloading: bool,
    progress_step: Arc<Mutex<String>>,
    progress_frac: Arc<Mutex<f32>>,
    cancelled: Arc<AtomicBool>,
    result_rx: Option<Receiver<Result<(), String>>>,
    notice: Option<(String, String)>,
    pending_retry_launch: bool,
    last_session: Option<BrowserSessionInfo>,
}

impl Default for BrowserSetup {
    fn default() -> Self {
        Self::new(
            Arc::new(OfflineBrowserInstaller),
            Arc::new(OfflineBrowserLauncher),
        )
    }
}

impl BrowserSetup {
    pub fn system() -> Self {
        Self::new(
            Arc::new(SystemBrowserInstaller::default()),
            Arc::new(SystemBrowserLauncher),
        )
    }

    pub fn new(
        installer: Arc<dyn BrowserDownloadBackend>,
        launcher: Arc<dyn BrowserLauncher>,
    ) -> Self {
        Self {
            installer,
            launcher,
            confirm_title: String::new(),
            confirm_question: String::new(),
            confirm_open: false,
            downloading: false,
            progress_step: Arc::new(Mutex::new("Starting".to_string())),
            progress_frac: Arc::new(Mutex::new(0.0)),
            cancelled: Arc::new(AtomicBool::new(false)),
            result_rx: None,
            notice: None,
            pending_retry_launch: false,
            last_session: None,
        }
    }

    pub fn confirm_open(&self) -> bool {
        self.confirm_open
    }

    pub fn confirm_title(&self) -> &str {
        &self.confirm_title
    }

    pub fn confirm_question(&self) -> &str {
        &self.confirm_question
    }

    pub fn is_downloading(&self) -> bool {
        self.downloading
    }

    pub fn progress_step(&self) -> String {
        self.progress_step
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn progress_fraction(&self) -> f32 {
        *self.progress_frac.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn notice(&self) -> Option<&(String, String)> {
        self.notice.as_ref()
    }

    pub fn take_notice(&mut self) -> Option<(String, String)> {
        self.notice.take()
    }

    pub fn last_session(&self) -> Option<&BrowserSessionInfo> {
        self.last_session.as_ref()
    }

    pub fn dismiss_confirm(&mut self) {
        self.confirm_open = false;
        self.pending_retry_launch = false;
    }

    pub fn accept_download(&mut self) {
        self.confirm_open = false;
        self.start_download();
    }

    pub fn cancel_download(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(mut g) = self.progress_step.lock() {
            *g = "Cancelling".to_string();
        }
    }

    pub fn poll_download(&mut self) -> DownloadPollResult {
        if !self.downloading {
            return DownloadPollResult::Idle;
        }
        let Some(rx) = &self.result_rx else {
            self.downloading = false;
            return DownloadPollResult::Idle;
        };
        match rx.try_recv() {
            Ok(Ok(())) => {
                self.downloading = false;
                self.result_rx = None;
                let retry = self.pending_retry_launch;
                self.pending_retry_launch = false;
                DownloadPollResult::Completed {
                    should_retry_launch: retry,
                }
            }
            Ok(Err(err)) => {
                self.downloading = false;
                self.result_rx = None;
                self.pending_retry_launch = false;
                if self.cancelled.load(Ordering::Acquire) {
                    DownloadPollResult::Cancelled
                } else {
                    self.notice = Some(("Download browser".to_string(), err.clone()));
                    DownloadPollResult::Failed(err)
                }
            }
            Err(TryRecvError::Disconnected) => {
                self.downloading = false;
                self.result_rx = None;
                self.pending_retry_launch = false;
                DownloadPollResult::Cancelled
            }
            Err(TryRecvError::Empty) => {
                let frac = self.progress_fraction();
                DownloadPollResult::Running {
                    step: self.progress_step(),
                    fraction: (frac.clamp(0.0, 1.0) * 1000.0) as u16,
                }
            }
        }
    }

    pub fn try_open(&mut self, ctx: &SuiteContext, server: &ProxyServer) {
        let home = home_dir();
        let relax = ctx.settings.get_bool(browser_flags::RELAX_KEY, true);
        let Some(binary) = find_binary(&home) else {
            if supported() {
                self.confirm_title = "Open browser".to_string();
                self.confirm_question =
                    "Kibo's browser is not installed.\nDownload it now? The download is about 250 MB and is required only once."
                        .to_string();
                self.confirm_open = true;
                self.pending_retry_launch = true;
            } else {
                self.notice = Some((
                    "Open browser".to_string(),
                    format!(
                        "No Chromium-based browser was found, and the bundled browser supports {PLATFORMS} only."
                    ),
                ));
            }
            return;
        };

        let Some(port) = server.first_running_port() else {
            self.notice = Some((
                "Open browser".to_string(),
                "No proxy listener is running. Enable one on the proxy options tab first."
                    .to_string(),
            ));
            return;
        };

        let spki = server.ca().spki_fingerprint();
        let keep = browser_flags::stores_data(&ctx.settings);
        let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let profile = if keep {
            browser_flags::data_folder(&ctx.settings)
        } else {
            std::env::temp_dir().join(format!(
                "kibo-browser-ephemeral-{}-{seq}",
                std::process::id()
            ))
        };
        if let Err(err) = fs::create_dir_all(&profile) {
            self.notice = Some((
                "Open browser".to_string(),
                format!("Could not create browser profile: {err}"),
            ));
            return;
        }
        let args = build_launch_args(port, &spki, &ctx.settings, &profile, "", relax, true);
        let spec = LaunchSpec {
            binary,
            profile,
            ephemeral_profile: !keep,
            proxy_port: port,
            args,
        };
        match self.launcher.launch(&spec) {
            Ok(info) => {
                self.last_session = Some(info);
                ctx.alert(
                    Some("proxy"),
                    &format!(
                        "launched browser through the proxy, {}",
                        browser_flags::describe(relax)
                    ),
                );
            }
            Err(err) => {
                self.notice = Some(("Open browser".to_string(), err));
            }
        }
    }

    pub fn ready_or_prompt_scan(&mut self) -> bool {
        let home = home_dir();
        if ready_for_scans(&home) {
            return true;
        }
        if !supported() {
            self.notice = Some((
                "New scan".to_string(),
                format!("The scan needs Kibo's browser, which supports {PLATFORMS} only."),
            ));
            return false;
        }
        self.confirm_title = "New scan".to_string();
        self.confirm_question =
            "The scan needs Kibo's browser, which is not installed.\nDownload it now? The download is about 250 MB and is required only once."
                .to_string();
        self.confirm_open = true;
        self.pending_retry_launch = false;
        false
    }

    pub fn start_download(&mut self) {
        self.start_download_to(install_dir(&home_dir()));
    }

    pub fn start_download_to(&mut self, target_dir: std::path::PathBuf) {
        let Some(build) = current_build() else {
            self.notice = Some((
                "Download browser".to_string(),
                format!("The bundled browser supports {PLATFORMS} only."),
            ));
            return;
        };
        let installer = Arc::clone(&self.installer);
        let step_cell = Arc::clone(&self.progress_step);
        let frac_cell = Arc::clone(&self.progress_frac);
        if let Ok(mut g) = step_cell.lock() {
            *g = "Starting".to_string();
        }
        if let Ok(mut f) = frac_cell.lock() {
            *f = 0.0;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancelled = Arc::clone(&cancel);
        let (tx, rx) = mpsc::sync_channel(1);
        self.result_rx = Some(rx);
        self.downloading = true;

        if crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Io,
            "browser-download",
            move || {
                let mut cb = |what: &str, done: i64, total: i64| {
                    if let Ok(mut g) = step_cell.lock() {
                        *g = if total > 0 {
                            format!("{what}: {} of {} MB", done / 1_000_000, total / 1_000_000)
                        } else {
                            what.to_string()
                        };
                    }
                    if total > 0
                        && let Ok(mut f) = frac_cell.lock()
                    {
                        *f = (done as f32 / total as f32).clamp(0.0, 1.0);
                    }
                };
                let res = installer
                    .install_to(&target_dir, build, &mut cb, &cancel)
                    .map_err(|e| {
                        if cancel.load(Ordering::Acquire) {
                            "Cancelled.".to_string()
                        } else {
                            format!("Could not download Kibo's browser:\n{e}")
                        }
                    });
                drop(tx.send(res));
            })
            .is_err()
        {
            self.downloading = false;
            self.result_rx = None;
            self.notice = Some((
                "Download browser".to_string(),
                "Could not start download thread.".to_string(),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::browser_installer::BrowserBuild;
    use std::{io, path::Path};
    use tempfile::tempdir;

    struct FakeDownloadBackend {
        fail_with: Option<String>,
    }

    impl BrowserDownloadBackend for FakeDownloadBackend {
        fn install_to(
            &self,
            _browser_dir: &Path,
            _build: BrowserBuild,
            progress: &mut dyn FnMut(&str, i64, i64),
            cancelled: &AtomicBool,
        ) -> io::Result<()> {
            progress("Downloading browser", 50_000_000, 100_000_000);
            if cancelled.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
            }
            if let Some(err) = &self.fail_with {
                return Err(io::Error::other(err.clone()));
            }
            progress("Downloading browser", 100_000_000, 100_000_000);
            Ok(())
        }
    }

    #[test]
    fn browser_setup_tracks_download_progress_and_completion() {
        let dir = tempdir().unwrap();
        let mut setup = BrowserSetup::new(
            Arc::new(FakeDownloadBackend { fail_with: None }),
            Arc::new(OfflineBrowserLauncher),
        );
        setup.start_download_to(dir.path().to_path_buf());
        if browser_installer_supported_for_host() {
            assert!(setup.is_downloading());
            for _ in 0..100 {
                match setup.poll_download() {
                    DownloadPollResult::Completed { .. } => return,
                    DownloadPollResult::Running { .. } => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    other => panic!("unexpected poll state: {other:?}"),
                }
            }
            panic!("download did not complete in time");
        }
    }

    fn browser_installer_supported_for_host() -> bool {
        supported()
    }
}
