//! Pinned browser snapshot coordinates, SHA-256 verification and extraction bounds from proxy.BrowserInstaller.
//!
//! No live network download runs here; HTTP retrieval is delegated to [`BrowserDownloadBackend`]
//! while SHA-256 verification and path-traversal checks operate locally.

use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Bytes};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, pki_types::ServerName},
};
use url::Url;

pub const REVISION: &str = "1739897";
pub const CHROME_SHA256: &str = "1e91cc79f03fdc3ee88ec41d83916363486f54196cf7d5dffedad4b6574537fa";
pub const DRIVER_SHA256: &str = "322d5da8574828f52e6f975ed20a5cb5d8835dcc4667207585f95a8e22525e5c";
pub const MAC_REVISION: &str = "1739876";
pub const MAC_CHROME_SHA256: &str =
    "7e3ba9bc8065d2f4616727fcacc47c6e48dea6f682cb9e6f62a655e826811880";
pub const MAC_DRIVER_SHA256: &str =
    "bb7594fe4904987d5216d3ffb184d18085d5815e1c7df8eb498b1fadb9778d7e";
pub const MAC_X64_REVISION: &str = "1739889";
pub const MAC_X64_CHROME_SHA256: &str =
    "66e2fc1327bebdfbfc2bb7e36387d708494c20308b3b12436a5ebba0aa4cab13";
pub const MAC_X64_DRIVER_SHA256: &str =
    "2a8cc1909ea17cdefb7703111d63d0421f23df923e55f993392a2494210af062";
pub const WIN_REVISION: &str = "1739871";
pub const WIN_CHROME_SHA256: &str =
    "1f64ba54679753406996d4f67de232fe9eb0f9ded142a172ed66791cdb37895e";
pub const WIN_DRIVER_SHA256: &str =
    "640c74be989045ffc147b029831890cc8c5078376d04be5243dbf4e72f897444";
pub const SNAPSHOTS_BASE: &str =
    "https://commondatastorage.googleapis.com/chromium-browser-snapshots/";
pub const PLATFORMS: &str = "64-bit Intel or AMD Linux, 64-bit Windows and Macs";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserBuild {
    pub platform: &'static str,
    pub revision: &'static str,
    pub archive_name: &'static str,
    pub chrome_sha256: &'static str,
    pub driver_name: &'static str,
    pub driver_sha256: &'static str,
    pub binary_relpath: &'static str,
}

pub const LINUX: BrowserBuild = BrowserBuild {
    platform: "Linux_x64",
    revision: REVISION,
    archive_name: "chrome-linux",
    chrome_sha256: CHROME_SHA256,
    driver_name: "chromedriver_linux64",
    driver_sha256: DRIVER_SHA256,
    binary_relpath: "chrome",
};

pub const MAC: BrowserBuild = BrowserBuild {
    platform: "Mac_Arm",
    revision: MAC_REVISION,
    archive_name: "chrome-mac",
    chrome_sha256: MAC_CHROME_SHA256,
    driver_name: "chromedriver_mac64",
    driver_sha256: MAC_DRIVER_SHA256,
    binary_relpath: "Chromium.app/Contents/MacOS/Chromium",
};

pub const MAC_X64: BrowserBuild = BrowserBuild {
    platform: "Mac",
    revision: MAC_X64_REVISION,
    archive_name: "chrome-mac",
    chrome_sha256: MAC_X64_CHROME_SHA256,
    driver_name: "chromedriver_mac64",
    driver_sha256: MAC_X64_DRIVER_SHA256,
    binary_relpath: "Chromium.app/Contents/MacOS/Chromium",
};

pub const WINDOWS: BrowserBuild = BrowserBuild {
    platform: "Win_x64",
    revision: WIN_REVISION,
    archive_name: "chrome-win",
    chrome_sha256: WIN_CHROME_SHA256,
    driver_name: "chromedriver_win32",
    driver_sha256: WIN_DRIVER_SHA256,
    binary_relpath: "chrome.exe",
};

pub const ALL_BUILDS: &[BrowserBuild] = &[LINUX, MAC, MAC_X64, WINDOWS];

pub fn current_build() -> Option<BrowserBuild> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some(LINUX),
        ("macos", "aarch64") => Some(MAC),
        ("macos", "x86_64") => Some(MAC_X64),
        ("windows", "x86_64") => Some(WINDOWS),
        _ => None,
    }
}

pub fn supported() -> bool {
    current_build().is_some()
}

pub trait BrowserDownloadBackend: Send + Sync {
    fn install_to(
        &self,
        browser_dir: &Path,
        build: BrowserBuild,
        progress: &mut dyn FnMut(&str, i64, i64),
        cancelled: &AtomicBool,
    ) -> io::Result<()>;
}

#[derive(Default)]
pub struct OfflineBrowserInstaller;

impl BrowserDownloadBackend for OfflineBrowserInstaller {
    fn install_to(
        &self,
        _browser_dir: &Path,
        build: BrowserBuild,
        progress: &mut dyn FnMut(&str, i64, i64),
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        if cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
        }
        progress("Waiting for network installer integration", -1, -1);
        Err(io::Error::other(format!(
            "automatic download of {} ({}) is deferred to network integration",
            build.platform, build.revision
        )))
    }
}

/// Real HTTP/HTTPS Chromium snapshot downloader with SHA-256 verification and ZIP unpacking.
#[derive(Clone, Debug)]
pub struct SystemBrowserInstaller {
    snapshots_base: String,
}

impl Default for SystemBrowserInstaller {
    fn default() -> Self {
        Self {
            snapshots_base: SNAPSHOTS_BASE.to_string(),
        }
    }
}

impl SystemBrowserInstaller {
    /// Creates an installer downloading archives from `snapshots_base` (used in tests with a local server).
    pub fn with_base_url(snapshots_base: impl Into<String>) -> Self {
        let mut base = snapshots_base.into();
        if !base.ends_with('/') {
            base.push('/');
        }
        Self {
            snapshots_base: base,
        }
    }
}

impl BrowserDownloadBackend for SystemBrowserInstaller {
    fn install_to(
        &self,
        browser_dir: &Path,
        build: BrowserBuild,
        progress: &mut dyn FnMut(&str, i64, i64),
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        install_from_base(
            browser_dir,
            &self.snapshots_base,
            build,
            progress,
            cancelled,
        )
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Download, verify SHA-256 checksums, and unpack Chromium + chromedriver from `base_url` into `browser_dir`.
pub fn install_from_base(
    browser_dir: &Path,
    base_url: &str,
    build: BrowserBuild,
    progress: &mut dyn FnMut(&str, i64, i64),
    cancelled: &AtomicBool,
) -> io::Result<()> {
    install_with_downloader(
        browser_dir,
        base_url,
        build,
        progress,
        cancelled,
        download_http_to_file,
    )
}

/// Generic install pipeline parameterized by an archive fetcher for offline/synthetic tests.
pub fn install_with_downloader<F>(
    browser_dir: &Path,
    base_url: &str,
    build: BrowserBuild,
    progress: &mut dyn FnMut(&str, i64, i64),
    cancelled: &AtomicBool,
    mut downloader: F,
) -> io::Result<()>
where
    F: FnMut(&str, &Path, &str, &mut dyn FnMut(&str, i64, i64), &AtomicBool) -> io::Result<()>,
{
    fs::create_dir_all(browser_dir)?;
    let tmp_dir = tempfile::Builder::new()
        .prefix(".fetch-")
        .tempdir_in(browser_dir)?
        .keep();
    let _guard = TempDirGuard(tmp_dir.clone());

    let trimmed_base = base_url.trim_end_matches('/');
    let prefix = format!("{trimmed_base}/{}/{}/", build.platform, build.revision);
    let chrome_zip = tmp_dir.join("chrome.zip");
    let driver_zip = tmp_dir.join("driver.zip");

    let chrome_url = format!("{prefix}{}.zip", build.archive_name);
    downloader(
        &chrome_url,
        &chrome_zip,
        "Downloading browser",
        progress,
        cancelled,
    )?;
    verify_sha256(&chrome_zip, build.chrome_sha256)?;

    let driver_url = format!("{prefix}{}.zip", build.driver_name);
    downloader(
        &driver_url,
        &driver_zip,
        "Downloading driver",
        progress,
        cancelled,
    )?;
    verify_sha256(&driver_zip, build.driver_sha256)?;

    progress("Unpacking", -1, -1);
    let unpacked = tmp_dir.join("out");
    unzip_archive(&chrome_zip, &unpacked, cancelled)?;
    unzip_archive(&driver_zip, &unpacked, cancelled)?;

    let chrome_src = unpacked.join(build.archive_name);
    if !chrome_src.join(build.binary_relpath).is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The download did not contain the browser.",
        ));
    }
    fs::write(chrome_src.join("REVISION"), format!("{}\n", build.revision))?;
    let unused_test = chrome_src.join("interactive_ui_tests.exe");
    if unused_test.exists() {
        let _ = fs::remove_file(unused_test);
    }

    let chrome_dest = browser_dir.join(build.archive_name);
    if chrome_dest.exists() {
        fs::remove_dir_all(&chrome_dest)?;
    }
    move_dir_or_copy(&chrome_src, &chrome_dest)?;

    let driver_file = if build.platform == "Win_x64" {
        "chromedriver.exe"
    } else {
        "chromedriver"
    };
    let driver_src = unpacked.join(build.driver_name).join(driver_file);
    if driver_src.is_file() {
        let driver_dest = browser_dir.join(driver_file);
        if driver_dest.exists() {
            let _ = fs::remove_file(&driver_dest);
        }
        if fs::rename(&driver_src, &driver_dest).is_err() {
            fs::copy(&driver_src, &driver_dest)?;
        }
    }
    Ok(())
}

fn move_dir_or_copy(src: &Path, dest: &Path) -> io::Result<()> {
    if fs::rename(src, dest).is_ok() {
        return Ok(());
    }
    copy_dir_recursive(src, dest)?;
    fs::remove_dir_all(src)
}

fn copy_dir_recursive(src: &Path, dest: &Path) -> io::Result<()> {
    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dest.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

fn download_http_to_file(
    url_str: &str,
    dest: &Path,
    step: &str,
    progress: &mut dyn FnMut(&str, i64, i64),
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let rt = crate::core::resource_pool::shared_io_runtime()?;
    rt.block_on(download_async(url_str, dest, step, progress, cancelled))
}

async fn download_async(
    url_str: &str,
    dest: &Path,
    step: &str,
    progress: &mut dyn FnMut(&str, i64, i64),
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let mut current = Url::parse(url_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL: {e}")))?;

    for _redirect in 0..5 {
        if cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
        }
        let scheme = current.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("Unsupported scheme: {scheme}"),
            ));
        }
        let host = current
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL missing host"))?
            .to_owned();
        let port = current
            .port_or_known_default()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL missing port"))?;
        let path_and_query = match current.query() {
            Some(q) => format!("{}?{q}", current.path()),
            None => current.path().to_string(),
        };
        let host_header = match current.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };

        let addr = format!("{host}:{port}");
        let tcp = tokio::time::timeout(Duration::from_secs(20), TcpStream::connect(&addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Connection timed out."))??;

        let req = Request::builder()
            .method("GET")
            .uri(&path_and_query)
            .header(hyper::header::HOST, host_header)
            .header(hyper::header::USER_AGENT, "OpenSuite/1.0")
            .body(Empty::<Bytes>::new())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let resp = if scheme == "https" {
            let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
            let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
                .map_err(|e| io::Error::other(format!("TLS verifier error: {e}")))?;
            let tls_cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| io::Error::other(format!("TLS config error: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let server_name = ServerName::try_from(host.clone()).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid host: {e}"))
            })?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| io::Error::other(format!("TLS handshake failed: {e}")))?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| io::Error::other(format!("HTTP handshake failed: {e}")))?;
            crate::core::resource_pool::spawn_async_managed(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| io::Error::other(format!("HTTP request failed: {e}")))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| io::Error::other(format!("HTTP handshake failed: {e}")))?;
            crate::core::resource_pool::spawn_async_managed(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| io::Error::other(format!("HTTP request failed: {e}")))?
        };

        if resp.status().is_redirection()
            && let Some(loc) = resp.headers().get(hyper::header::LOCATION)
            && let Ok(loc_str) = loc.to_str()
            && let Ok(next) = current.join(loc_str)
        {
            current = next;
            continue;
        }
        if resp.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "The download server returned HTTP {}.",
                resp.status().as_u16()
            )));
        }

        let total = resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(-1);

        let mut body = resp.into_body();
        let mut out = BufWriter::new(File::create(dest)?);
        let mut done = 0i64;
        while let Some(frame) = body.frame().await {
            if cancelled.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
            }
            let frame = frame.map_err(|e| io::Error::other(format!("Download failed: {e}")))?;
            if let Some(chunk) = frame.data_ref() {
                out.write_all(chunk)?;
                done += chunk.len() as i64;
                progress(step, done, total);
            }
        }
        out.flush()?;
        return Ok(());
    }

    Err(io::Error::other(
        "Too many redirects while downloading browser.",
    ))
}

pub fn verify_sha256(file: &Path, expected_hex: &str) -> io::Result<()> {
    let mut handle = File::open(file)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1 << 16];
    loop {
        let n = handle.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let got = hex::encode(hasher.finalize());
    if !got.eq_ignore_ascii_case(expected_hex) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The download failed checksum verification and was discarded.",
        ));
    }
    Ok(())
}

pub fn safe_extract_path(root: &Path, archive_entry_name: &str) -> io::Result<PathBuf> {
    let rel = Path::new(archive_entry_name);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "The archive contains a path outside the extraction directory: {archive_entry_name}"
            ),
        ));
    }
    Ok(root.join(rel))
}

pub fn is_runnable_header(head: &[u8]) -> bool {
    (head.len() >= 4 && head[..4] == *b"\x7fELF") || (head.len() >= 2 && head[..2] == *b"#!")
}

/// Unpack a ZIP archive safely under `dest_dir`, validating every entry against zip-slip
/// and stopping promptly when `cancelled` is set.
pub fn unzip_archive(zip_path: &Path, dest_dir: &Path, cancelled: &AtomicBool) -> io::Result<()> {
    fs::create_dir_all(dest_dir)?;
    let root = dest_dir
        .canonicalize()
        .unwrap_or_else(|_| dest_dir.to_path_buf());
    let file = File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid ZIP archive: {e}"),
        )
    })?;

    // Validate every path first before writing anything so partial escapes never hit disk.
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let entry_name = entry
            .name()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let _ = safe_extract_path(&root, &entry_name)?;
    }

    #[cfg(target_os = "macos")]
    {
        drop(archive);
        if cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
        }
        let out = std::process::Command::new("/usr/bin/ditto")
            .arg("-x")
            .arg("-k")
            .arg(zip_path)
            .arg(&root)
            .output()?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(io::Error::other(format!(
                "Could not unpack the download: {msg}"
            )));
        }
        return Ok(());
    }

    #[cfg(not(target_os = "macos"))]
    {
        for i in 0..archive.len() {
            if cancelled.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
            }
            let mut entry = archive
                .by_index(i)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let entry_name = entry
                .name()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let out_path = safe_extract_path(&root, &entry_name)?;
            if entry.is_dir() || entry_name.ends_with('/') {
                fs::create_dir_all(&out_path)?;
                continue;
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            {
                let mut dst = BufWriter::new(File::create(&out_path)?);
                io::copy(&mut entry, &mut dst)?;
                dst.flush()?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut head = [0u8; 4];
                if let Ok(mut f) = File::open(&out_path)
                    && let Ok(n) = f.read(&mut head)
                    && is_runnable_header(&head[..n])
                {
                    let mut perms = fs::metadata(&out_path)?.permissions();
                    perms.set_mode(perms.mode() | 0o111);
                    fs::set_permissions(&out_path, perms)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use zip::{ZipWriter, write::SimpleFileOptions};

    fn write_test_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let f = File::create(path).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        for (name, bytes) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(bytes).unwrap();
        }
        zw.finish().unwrap();
    }

    #[test]
    fn pinned_builds_match_tools_versions() {
        let versions_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/versions");
        let content = fs::read_to_string(&versions_path).unwrap();
        assert!(content.contains(&format!("CHROMIUM_REVISION={REVISION}")));
        assert!(content.contains(&format!("CHROMIUM_CHROME_SHA256={CHROME_SHA256}")));
        assert!(content.contains(&format!("CHROMIUM_DRIVER_SHA256={DRIVER_SHA256}")));
        assert!(content.contains(&format!("CHROMIUM_REVISION_MAC_ARM={MAC_REVISION}")));
        assert!(content.contains(&format!(
            "CHROMIUM_CHROME_SHA256_MAC_ARM={MAC_CHROME_SHA256}"
        )));
        assert!(content.contains(&format!(
            "CHROMIUM_DRIVER_SHA256_MAC_ARM={MAC_DRIVER_SHA256}"
        )));
        assert!(content.contains(&format!("CHROMIUM_REVISION_MAC_X64={MAC_X64_REVISION}")));
        assert!(content.contains(&format!(
            "CHROMIUM_CHROME_SHA256_MAC_X64={MAC_X64_CHROME_SHA256}"
        )));
        assert!(content.contains(&format!(
            "CHROMIUM_DRIVER_SHA256_MAC_X64={MAC_X64_DRIVER_SHA256}"
        )));
        assert!(content.contains(&format!("CHROMIUM_REVISION_WINDOWS={WIN_REVISION}")));
        assert!(content.contains(&format!(
            "CHROMIUM_CHROME_SHA256_WINDOWS={WIN_CHROME_SHA256}"
        )));
        assert!(content.contains(&format!(
            "CHROMIUM_DRIVER_SHA256_WINDOWS={WIN_DRIVER_SHA256}"
        )));
    }

    #[test]
    fn verify_sha256_accepts_valid_digest_and_rejects_mismatch() {
        let dir = tempdir().unwrap();
        let f = dir.path().join("payload");
        fs::write(&f, b"abc").unwrap();
        let abc_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_sha256(&f, abc_sha256).is_ok());
        assert!(
            verify_sha256(
                &f,
                "00ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015"
            )
            .is_err()
        );
    }

    #[test]
    fn unzip_archive_extracts_runnables_blocks_zip_slip_and_honors_cancel() {
        let dir = tempdir().unwrap();
        let good = dir.path().join("good.zip");
        write_test_zip(
            &good,
            &[
                ("app/chrome", b"\x7fELF\x01\x02\x03"),
                ("app/run.sh", b"#!/bin/sh\n"),
                ("app/data.pak", b"data"),
            ],
        );
        let out = dir.path().join("out");
        let cancel = AtomicBool::new(false);
        unzip_archive(&good, &out, &cancel).unwrap();
        assert!(out.join("app/chrome").is_file());
        assert!(out.join("app/run.sh").is_file());
        assert!(out.join("app/data.pak").is_file());

        let bad = dir.path().join("bad.zip");
        write_test_zip(&bad, &[("../escaped", b"x")]);
        assert!(unzip_archive(&bad, &dir.path().join("out2"), &cancel).is_err());
        assert!(!dir.path().join("escaped").exists());

        cancel.store(true, Ordering::Release);
        let err = unzip_archive(&good, &dir.path().join("out3"), &cancel).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn install_from_local_http_server_verifies_hashes_unpacks_and_removes_unused_test_exe() {
        let src_dir = tempdir().unwrap();
        let install_dir = tempdir().unwrap();

        let chrome_zip = src_dir.path().join("chrome.zip");
        let driver_zip = src_dir.path().join("driver.zip");
        write_test_zip(
            &chrome_zip,
            &[
                ("chrome-test/chrome.bin", b"\x7fELF\x01\x00"),
                ("chrome-test/interactive_ui_tests.exe", b"unused"),
            ],
        );
        write_test_zip(
            &driver_zip,
            &[("driver-test/chromedriver", b"\x7fELF\x02\x00")],
        );

        let chrome_bytes = fs::read(&chrome_zip).unwrap();
        let driver_bytes = fs::read(&driver_zip).unwrap();
        let chrome_sha: &'static str =
            Box::leak(hex::encode(Sha256::digest(&chrome_bytes)).into_boxed_str());
        let driver_sha: &'static str =
            Box::leak(hex::encode(Sha256::digest(&driver_bytes)).into_boxed_str());

        let build = BrowserBuild {
            platform: "TestOS_x64",
            revision: "999999",
            archive_name: "chrome-test",
            chrome_sha256: chrome_sha,
            driver_name: "driver-test",
            driver_sha256: driver_sha,
            binary_relpath: "chrome.bin",
        };

        // Spin up a minimal HTTP server serving the synthetic snapshots.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap();
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let payload: &[u8] = if req.contains("chrome-test.zip") {
                    &chrome_bytes
                } else {
                    &driver_bytes
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(payload).unwrap();
            }
        });

        let installer = SystemBrowserInstaller::with_base_url(format!("http://127.0.0.1:{port}/"));
        let mut steps = Vec::new();
        let cancel = AtomicBool::new(false);
        installer
            .install_to(
                install_dir.path(),
                build,
                &mut |step, done, total| steps.push((step.to_string(), done, total)),
                &cancel,
            )
            .unwrap();
        handle.join().unwrap();

        assert!(
            steps
                .iter()
                .any(|(s, d, t)| s == "Downloading browser" && *d > 0 && *d == *t),
            "expected browser download progress callbacks: {steps:?}"
        );
        assert!(steps.iter().any(|(s, _, _)| s == "Unpacking"));
        assert!(install_dir.path().join("chrome-test/chrome.bin").is_file());
        assert_eq!(
            fs::read_to_string(install_dir.path().join("chrome-test/REVISION")).unwrap(),
            "999999\n"
        );
        assert!(
            !install_dir
                .path()
                .join("chrome-test/interactive_ui_tests.exe")
                .exists()
        );
        assert!(install_dir.path().join("chromedriver").is_file());
    }
}
