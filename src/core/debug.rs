//! Session diagnostics and bounded fallback error log from core.Debug.
use chrono::Local;
use std::{
    backtrace::Backtrace,
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, Once, OnceLock},
};

const ERRORS_MAX: u64 = 512 * 1024;
struct Session {
    output: Option<(PathBuf, Mutex<File>)>,
}
static SESSION: OnceLock<Session> = OnceLock::new();
static ERROR_DIR: OnceLock<Mutex<PathBuf>> = OnceLock::new();
static HOOK: Once = Once::new();

pub fn enabled() -> bool {
    SESSION.get().is_some()
}
pub fn log_file() -> Option<&'static Path> {
    SESSION.get()?.output.as_ref().map(|(p, _)| p.as_path())
}
fn directory(home: &Path) -> PathBuf {
    home.join(".kibo").join("logs")
}
fn output(path: &Path, append: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
pub fn enable(home: &Path, scale: f32) {
    let mut first = false;
    SESSION.get_or_init(|| {
        first = true;
        let dir = directory(home);
        let path = dir.join(format!("kibo-{}.log", Local::now().format("%Y%m%d-%H%M%S")));
        let output = match fs::create_dir_all(dir).and_then(|_| output(&path, true)) {
            Ok(file) => Some((path, Mutex::new(file))),
            Err(err) => {
                let _ = writeln!(io::stderr(), "[debug] could not open log file: {err}");
                None
            }
        };
        Session { output }
    });
    if first {
        log("debug logging enabled");
        if let Some(path) = log_file() {
            log(&format!("log file: {}", path.display()));
        }
        log(&format!(
            "Kibo {} | Rust | {} {} | scale {scale}",
            env!("CARGO_PKG_VERSION"),
            env::consts::OS,
            env::consts::ARCH
        ));
    }
}
pub fn keep_errors_on_disk(home: &Path) {
    ERROR_DIR.get_or_init(|| Mutex::new(directory(home)));
}
fn keep(line: &str) -> io::Result<()> {
    let Some(dir) = ERROR_DIR.get() else {
        return Ok(());
    };
    let dir = dir.lock().unwrap_or_else(|e| e.into_inner());
    fs::create_dir_all(&*dir)?;
    let path = dir.join("errors.log");
    let append = fs::metadata(&path).map_or(true, |m| m.len() <= ERRORS_MAX);
    writeln!(
        output(&path, append)?,
        "{} {line}",
        Local::now().date_naive()
    )
}
fn emit(message: &str, is_error: bool) {
    let line = format!("[{}] {message}", Local::now().format("%H:%M:%S%.3f"));
    let _ = writeln!(io::stderr(), "{line}");
    if let Some((_, file)) = SESSION.get().and_then(|s| s.output.as_ref()) {
        let mut guard = file.lock().unwrap_or_else(|e| e.into_inner());
        if writeln!(guard, "{line}").is_ok() {
            return;
        }
    }
    if is_error {
        let _ = keep(&line);
    }
}
pub fn log(message: &str) {
    if enabled() {
        emit(message, false);
    }
}
pub fn error(message: &str, cause: Option<&dyn std::error::Error>) {
    let mut text = format!("ERROR: {message}");
    if let Some(err) = cause {
        text.push_str(&format!("\n{err:?}\n{}", Backtrace::force_capture()));
    }
    emit(&text, true);
}
pub fn install_uncaught_handler() {
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread = std::thread::current();
            let name = thread.name().unwrap_or("unnamed");
            emit(
                &format!(
                    "ERROR: panic in thread '{name}': {info}\n{}",
                    Backtrace::force_capture()
                ),
                true,
            );
            previous(info);
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_and_keep_errors_respect_size_bound() {
        let dir = tempfile::tempdir().unwrap();
        let logs = directory(dir.path());
        assert!(logs.ends_with(Path::new(".kibo").join("logs")));

        let log_file = logs.join("errors.log");
        fs::create_dir_all(&logs).unwrap();
        let mut f = output(&log_file, true).unwrap();
        writeln!(f, "2026-12-15 [10:00:00.000] ERROR: sample").unwrap();
        assert!(fs::metadata(&log_file).unwrap().len() <= ERRORS_MAX);
        assert!(
            fs::read_to_string(&log_file)
                .unwrap()
                .contains("ERROR: sample")
        );
    }
}
