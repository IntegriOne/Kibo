//! Process lifetime management from EngineGuardian.
//! Cleanup only applies to processes spawned and explicitly registered by this application.
use std::{
    io::{self, Read},
    process::{Child, ExitStatus},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

const INTERVAL: Duration = Duration::from_millis(100);
const GRACE: Duration = Duration::from_secs(8);
pub const EXIT_USAGE: i32 = 2;

/// Read exactly one line, leaving subsequent pipe data available to the watcher.
pub fn first_line(input: &mut impl Read) -> io::Result<String> {
    let mut line = String::new();
    let mut byte = [0];
    loop {
        match input.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => match byte[0] {
                b'\n' => break,
                b'\r' => continue,
                ch => line.push(char::from(ch)),
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(line)
}

#[derive(Debug)]
pub enum Exit {
    ChildExited(ExitStatus),
    ParentDisconnected(ExitStatus),
}

impl Exit {
    /// Mirror `EngineGuardian` exit status rules: propagate the child's exit code on early
    /// child exit, or `0` after an orderly parent-disconnect shutdown.
    pub fn code(&self) -> i32 {
        match self {
            Self::ChildExited(status) => status.code().unwrap_or(1),
            Self::ParentDisconnected(_) => 0,
        }
    }
}

/// Owned handles for processes started directly by the application (e.g. engine-managed
/// browsers or OS process-group/job-object closers). Never scans system PIDs.
#[derive(Default)]
pub struct OwnedDescendants {
    children: Vec<Child>,
    hooks: Vec<Box<dyn FnMut() + Send>>,
}

impl OwnedDescendants {
    pub fn track_child(&mut self, child: Child) {
        self.children.push(child);
    }

    pub fn on_cleanup(&mut self, hook: impl FnMut() + Send + 'static) {
        self.hooks.push(Box::new(hook));
    }

    pub fn stop_all(&mut self) {
        for hook in &mut self.hooks {
            hook();
        }
        for child in &mut self.children {
            drop(stop(child));
        }
        self.children.clear();
    }
}

impl Drop for OwnedDescendants {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// No PID lookup. Cleanup only applies to the process handle we received.
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        drop(stop(&mut self.0));
    }
}
fn stop(child: &mut Child) -> io::Result<ExitStatus> {
    if let Some(status) = child.try_wait()? {
        return Ok(status);
    }
    if let Err(error) = child.kill() {
        // Handle an independent exit between the status check and kill.
        return child.try_wait()?.ok_or(error);
    }
    child.wait()
}

/// Run in a dedicated watchdog process. If the child exits first, returning
/// from that process also releases the thread blocked on the parent's pipe.
/// The caller consumes the first line before transferring the pipe here.
/// The shutdown callback must be nonblocking.
pub fn supervise(
    child: Child,
    pipe: impl Read + Send + 'static,
    request_shutdown: impl FnOnce(),
) -> io::Result<Exit> {
    supervise_with_descendants(child, pipe, OwnedDescendants::default(), request_shutdown)
}

pub fn supervise_with_descendants(
    child: Child,
    mut pipe: impl Read + Send + 'static,
    mut descendants: OwnedDescendants,
    request_shutdown: impl FnOnce(),
) -> io::Result<Exit> {
    let mut owned = OwnedChild(child);
    let child = &mut owned.0;
    let (lifetime, closed) = mpsc::channel::<()>();
    crate::core::resource_pool::spawn_managed(
        crate::core::resource_pool::ThreadClass::Service,
        "parent-pipe",
        move || {
            let mut buffer = [0u8; 256];
            loop {
                match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(lifetime);
        })?;
    loop {
        if let Some(status) = child.try_wait()? {
            descendants.stop_all();
            return Ok(Exit::ChildExited(status));
        }
        match closed.recv_timeout(INTERVAL) {
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) | Ok(()) => break,
        }
    }
    request_shutdown();
    let deadline = Instant::now() + GRACE;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break stop(child)?;
        }
        thread::sleep(left.min(INTERVAL));
    };
    descendants.stop_all();
    Ok(Exit::ParentDisconnected(status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn first_line_leaves_trailing_bytes_and_owned_descendants_runs_cleanup_hooks() {
        let mut cur = Cursor::new(b"ready\r\nsecond-line\n".as_slice());
        assert_eq!(first_line(&mut cur).unwrap(), "ready");
        let mut rest = String::new();
        cur.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "second-line\n");

        let count = Arc::new(AtomicUsize::new(0));
        {
            let mut owned = OwnedDescendants::default();
            let c = Arc::clone(&count);
            owned.on_cleanup(move || {
                c.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
}
