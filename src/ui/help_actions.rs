//! Help menu diagnostics, browser health checks, and local data cleanup from ui.HelpActions.
use crate::core::{Result, settings::Settings, suite_context::SuiteContext};
use std::{
    env,
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Returns local system and runtime facts (without target or project secrets).
pub fn diagnostics(browser_available: bool, screen_size: Option<[u32; 2]>, scale: f32) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Kibo {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        out,
        "Operating system: {} ({})",
        env::consts::OS,
        env::consts::ARCH
    );
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let _ = writeln!(out, "Processors: {cpus}");
    if let Some([w, h]) = screen_size {
        let _ = writeln!(out, "Screen: {w} x {h}");
    }
    let _ = writeln!(out, "Display scale: {scale}");
    let _ = writeln!(out, "Temporary files: {}", env::temp_dir().display());
    let _ = writeln!(
        out,
        "Browser: {}",
        if browser_available {
            "found"
        } else {
            "not found"
        }
    );
    out
}

pub fn browser_health(
    binary: Option<&Path>,
    driver: Option<&Path>,
    listener_running: bool,
    ca_ready: bool,
) -> Vec<HealthCheck> {
    let found = binary.is_some();
    let runnable = binary.is_some_and(is_executable);
    vec![
        HealthCheck {
            name: "Browser found",
            ok: found,
            detail: binary.map_or_else(
                || {
                    "Browser not installed. Open browser sets up the Kibo browser on first use."
                        .into()
                },
                |p| p.display().to_string(),
            ),
        },
        HealthCheck {
            name: "Browser can be started",
            ok: runnable,
            detail: if runnable {
                "The binary is executable.".into()
            } else {
                "The browser file is missing or not executable.".into()
            },
        },
        HealthCheck {
            name: "Browser driver found",
            ok: driver.is_some(),
            detail: driver.map_or_else(
                || "Driver not found. The browser still opens without automation.".into(),
                |p| p.display().to_string(),
            ),
        },
        HealthCheck {
            name: "Proxy listener running",
            ok: listener_running,
            detail: if listener_running {
                "A proxy listener is available to receive browser traffic.".into()
            } else {
                "No listener is running. Start one in Settings > Tools > Proxy.".into()
            },
        },
        HealthCheck {
            name: "CA certificate ready",
            ok: ca_ready,
            detail: if ca_ready {
                "HTTPS traffic can be inspected.".into()
            } else {
                "The CA certificate could not be read.".into()
            },
        },
    ]
}

fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        return fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
    }
    #[cfg(not(unix))]
    true
}

/// Recursively deletes `root`, returning the count of removed files and directories.
pub fn delete_tree(root: &Path) -> io::Result<usize> {
    if !root.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            removed += delete_tree(&path)?;
        } else {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    fs::remove_dir(root)?;
    Ok(removed + 1)
}

/// Removes `~/.kibo` data and clears all preference keys when confirmed with `"CLEAN"`.
/// Project files saved elsewhere are never touched.
pub fn clean_from_computer(home: &Path, ctx: &SuiteContext, confirmation: &str) -> Result<bool> {
    if confirmation.trim() != "CLEAN" {
        return Ok(false);
    }
    let dir: PathBuf = home.join(".kibo");
    delete_tree(&dir)?;
    clear_settings(&ctx.settings)?;
    Ok(true)
}

fn clear_settings(settings: &Settings) -> Result<()> {
    for key in settings.keys() {
        settings.remove(&key)?;
    }
    Ok(())
}
