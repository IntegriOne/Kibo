//! Asynchronous supervisor for one extension worker subprocess.
//!
//! The UI only holds a `WorkerHandle` and awaits bounded operations through
//! `Task::perform`; no pipe I/O runs on the Iced thread.

use super::folder::FolderSnapshot;
use super::protocol::{self, Envelope, ErrorCode, HostFrame, LoadHeader, WorkerFrame};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

pub const MAX_ACTIVE_WORKERS: usize = 8;
pub const LOAD_TIMEOUT: Duration = Duration::from_secs(3);
pub const UPDATE_TIMEOUT: Duration = Duration::from_millis(500);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub load: Duration,
    pub update: Duration,
    pub shutdown: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            load: LOAD_TIMEOUT,
            update: UPDATE_TIMEOUT,
            shutdown: SHUTDOWN_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerErrorKind {
    Spawn,
    Protocol,
    Timeout,
    Exited,
    Io,
    Guest(ErrorCode),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerError {
    pub kind: WorkerErrorKind,
    pub message: String,
}

impl WorkerError {
    fn new(kind: WorkerErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    fn spawn(message: impl Into<String>) -> Self {
        Self::new(WorkerErrorKind::Spawn, message)
    }

    fn protocol(message: impl Into<String>) -> Self {
        Self::new(WorkerErrorKind::Protocol, message)
    }

    fn timeout(message: impl Into<String>) -> Self {
        Self::new(WorkerErrorKind::Timeout, message)
    }

    fn exited(message: impl Into<String>) -> Self {
        Self::new(WorkerErrorKind::Exited, message)
    }

    fn io(message: impl Into<String>) -> Self {
        Self::new(WorkerErrorKind::Io, message)
    }

    pub fn guest(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(WorkerErrorKind::Guest(code), message)
    }

    /// Guest-declared runtime errors that leave the worker usable for a retry.
    pub fn is_recoverable_guest(&self) -> bool {
        matches!(
            self.kind,
            WorkerErrorKind::Guest(
                ErrorCode::UnknownEvent
                    | ErrorCode::UpdateFailed
                    | ErrorCode::BadValue
                    | ErrorCode::Internal
            )
        )
    }

    pub fn error_code(&self) -> Option<ErrorCode> {
        match self.kind {
            WorkerErrorKind::Guest(code) => Some(code),
            _ => None,
        }
    }

    pub fn describe(&self) -> String {
        match self.kind {
            WorkerErrorKind::Guest(code) => format!("{}: {}", code.as_str(), self.message),
            WorkerErrorKind::Spawn => format!("worker could not start: {}", self.message),
            WorkerErrorKind::Protocol => format!("worker protocol error: {}", self.message),
            WorkerErrorKind::Timeout => self.message.clone(),
            WorkerErrorKind::Exited => format!("worker stopped unexpectedly: {}", self.message),
            WorkerErrorKind::Io => format!("worker pipe error: {}", self.message),
        }
    }
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

impl std::error::Error for WorkerError {}

struct Wire {
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
}

impl Wire {
    fn new<R, W>(reader: R, writer: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            reader: Box::new(reader),
            writer: Box::new(writer),
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), WorkerError> {
        self.writer
            .write_all(bytes)
            .await
            .map_err(|e| WorkerError::io(format!("cannot write to worker: {e}")))?;
        self.writer
            .flush()
            .await
            .map_err(|e| WorkerError::io(format!("cannot flush worker input: {e}")))
    }

    async fn read_frame(&mut self) -> Result<WorkerFrame, WorkerError> {
        let mut header = [0u8; 4];
        match self.reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(WorkerError::exited("worker closed its output"));
            }
            Err(e) => return Err(WorkerError::io(format!("cannot read worker output: {e}"))),
        }
        let len = protocol::decode_len(header).map_err(|e| WorkerError::protocol(e.to_string()))?;
        let mut payload = vec![0u8; len];
        self.reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    WorkerError::exited("worker output was truncated")
                } else {
                    WorkerError::io(format!("cannot read worker frame: {e}"))
                }
            })?;
        protocol::decode_worker(&payload).map_err(|e| WorkerError::protocol(e.to_string()))
    }
}

struct SessionCore {
    wire: Wire,
    id: String,
    generation: u64,
    next_request_id: u64,
    events: Vec<u8>,
}

impl SessionCore {
    async fn start(
        wire: Wire,
        id: String,
        generation: u64,
        events: Vec<u8>,
        api: &str,
        wasm: &[u8],
    ) -> Result<(Self, i32), WorkerError> {
        if api != super::manifest::NUMBER_PANEL_API {
            return Err(WorkerError::protocol("unsupported extension API"));
        }
        let mut core = Self {
            wire,
            id,
            generation,
            next_request_id: 1,
            events,
        };
        let hello_env = core.next_envelope()?;
        let hello = protocol::encode_host(&HostFrame::Hello(hello_env.clone()))
            .map_err(|e| WorkerError::protocol(e.to_string()))?;
        core.wire.send(&hello).await?;
        let reply = core.wire.read_frame().await?;
        match reply {
            WorkerFrame::HelloAck(env) if env == hello_env => {}
            WorkerFrame::Error {
                env,
                code,
                message,
            } if env == hello_env => {
                return Err(WorkerError::guest(code, message));
            }
            _ => return Err(WorkerError::protocol("expected HelloAck for the Hello request")),
        }

        let load_env = core.next_envelope()?;
        let header = LoadHeader::new(load_env.clone(), core.events.clone(), wasm)
            .map_err(|e| WorkerError::protocol(e.to_string()))?;
        let header_bytes = protocol::encode_host(&HostFrame::Load(header))
            .map_err(|e| WorkerError::protocol(e.to_string()))?;
        core.wire.send(&header_bytes).await?;
        core.wire.send(wasm).await?;
        let reply = core.wire.read_frame().await?;
        match reply {
            WorkerFrame::Ready { env, value } if env == load_env => Ok((core, value)),
            WorkerFrame::Error { env, code, message } if env == load_env => {
                Err(WorkerError::guest(code, message))
            }
            _ => Err(WorkerError::protocol("expected Ready for the Load request")),
        }
    }

    async fn update(&mut self, event: u8, current: i32) -> Result<i32, WorkerError> {
        if !self.events.contains(&event) {
            return Err(WorkerError::guest(
                ErrorCode::UnknownEvent,
                "event is not declared by this extension",
            ));
        }
        let env = self.next_envelope()?;
        let bytes = protocol::encode_host(&HostFrame::Update {
            env: env.clone(),
            event,
            current,
        })
        .map_err(|e| WorkerError::protocol(e.to_string()))?;
        self.wire.send(&bytes).await?;
        let reply = self.wire.read_frame().await?;
        match reply {
            WorkerFrame::Value { env: got, value } if got == env => Ok(value),
            WorkerFrame::Error {
                env: got,
                code,
                message,
            } if got == env => Err(WorkerError::guest(code, message)),
            _ => Err(WorkerError::protocol(
                "worker replied with a stale or unexpected frame",
            )),
        }
    }

    async fn shutdown(&mut self) -> Result<(), WorkerError> {
        let env = self.next_envelope()?;
        let bytes = protocol::encode_host(&HostFrame::Shutdown(env.clone()))
            .map_err(|e| WorkerError::protocol(e.to_string()))?;
        self.wire.send(&bytes).await?;
        match self.wire.read_frame().await? {
            WorkerFrame::Stopped(got) if got == env => Ok(()),
            WorkerFrame::Error {
                env: got,
                code,
                message,
            } if got == env => Err(WorkerError::guest(code, message)),
            _ => Err(WorkerError::protocol("expected Stopped for the Shutdown request")),
        }
    }

    fn next_envelope(&mut self) -> Result<Envelope, WorkerError> {
        let request_id = self.next_request_id;
        self.next_request_id = request_id
            .checked_add(1)
            .ok_or_else(|| WorkerError::protocol("request counter exhausted"))?;
        Envelope::new(self.id.clone(), self.generation, request_id)
            .map_err(|e| WorkerError::protocol(e.to_string()))
    }
}

struct ActiveWorker {
    child: Option<Child>,
    core: SessionCore,
    stderr_task: Option<JoinHandle<()>>,
}

struct Shared {
    id: String,
    generation: u64,
    program: PathBuf,
    timeouts: Timeouts,
    worker: Mutex<Option<ActiveWorker>>,
}

/// Cloneable handle to one supervised worker process.
#[derive(Clone)]
pub struct WorkerHandle {
    shared: std::sync::Arc<Shared>,
}

impl WorkerHandle {
    /// Start the installed Kibo executable with the fixed worker argument and
    /// complete Hello, Load and `kibo_init` within the load timeout. Returns the
    /// handle and the validated initial value from `Ready`.
    pub async fn launch(
        generation: u64,
        snapshot: &FolderSnapshot,
    ) -> Result<(Self, i32), WorkerError> {
        let program = std::env::current_exe()
            .map_err(|e| WorkerError::spawn(format!("cannot resolve Kibo executable: {e}")))?;
        Self::launch_with_program(&program, generation, snapshot).await
    }

    /// Same as [`WorkerHandle::launch`] with an explicit executable. Used by
    /// tests and embedding; production passes the current Kibo executable.
    #[doc(hidden)]
    pub async fn launch_with_program(
        program: &Path,
        generation: u64,
        snapshot: &FolderSnapshot,
    ) -> Result<(Self, i32), WorkerError> {
        Self::launch_inner(program, generation, snapshot, Timeouts::default()).await
    }

    async fn launch_inner(
        program: &Path,
        generation: u64,
        snapshot: &FolderSnapshot,
        timeouts: Timeouts,
    ) -> Result<(Self, i32), WorkerError> {
        let mut command = worker_command(program);
        let mut child = command
            .spawn()
            .map_err(|e| WorkerError::spawn(format!("{}: {e}", program.display())))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| WorkerError::spawn("worker stdin is unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerError::spawn("worker stdout is unavailable"))?;
        let mut stderr = child.stderr.take();
        let stderr_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            if let Some(stream) = stderr.as_mut() {
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            }
        });

        let events: Vec<u8> = snapshot
            .manifest
            .tab
            .actions
            .iter()
            .map(|action| action.event)
            .collect();
        let wire = Wire::new(stdout, stdin);
        let started = tokio::time::timeout(
            timeouts.load,
            SessionCore::start(
                wire,
                snapshot.manifest.id.clone(),
                generation,
                events,
                &snapshot.manifest.api,
                &snapshot.wasm,
            ),
        )
        .await;
        match started {
            Ok(Ok((core, initial_value))) => Ok((
                Self {
                    shared: std::sync::Arc::new(Shared {
                        id: snapshot.manifest.id.clone(),
                        generation,
                        program: program.to_path_buf(),
                        timeouts,
                        worker: Mutex::new(Some(ActiveWorker {
                            child: Some(child),
                            core,
                            stderr_task: Some(stderr_task),
                        })),
                    }),
                },
                initial_value,
            )),
            Ok(Err(err)) => {
                terminate(&mut child, stderr_task).await;
                Err(err)
            }
            Err(_) => {
                terminate(&mut child, stderr_task).await;
                Err(WorkerError::timeout(format!(
                    "worker did not become ready within {} ms",
                    timeouts.load.as_millis()
                )))
            }
        }
    }

    pub fn id(&self) -> &str {
        &self.shared.id
    }

    pub fn generation(&self) -> u64 {
        self.shared.generation
    }

    pub fn program(&self) -> &Path {
        &self.shared.program
    }

    pub async fn is_running(&self) -> bool {
        self.shared.worker.lock().await.is_some()
    }

    /// Send one declared event with the host-held current value. Returns the
    /// validated next value. Timeout or protocol failure stops the worker.
    pub async fn update(&self, event: u8, current: i32) -> Result<i32, WorkerError> {
        let mut guard = self.shared.worker.lock().await;
        let Some(active) = guard.as_mut() else {
            return Err(WorkerError::exited("worker is not running"));
        };
        let timeouts = self.shared.timeouts;
        match tokio::time::timeout(timeouts.update, active.core.update(event, current)).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) if err.is_recoverable_guest() => Err(err),
            Ok(Err(err)) => {
                retire(&mut guard).await;
                Err(err)
            }
            Err(_) => {
                retire(&mut guard).await;
                Err(WorkerError::timeout(format!(
                    "worker did not answer within {} ms",
                    timeouts.update.as_millis()
                )))
            }
        }
    }

    /// Ask the worker to stop, wait for its final status, and force-kill if it
    /// exceeds the shutdown timeout. Safe to call more than once.
    pub async fn shutdown(&self) -> Result<(), WorkerError> {
        let mut guard = self.shared.worker.lock().await;
        let Some(mut active) = guard.take() else {
            return Ok(());
        };
        let timeouts = self.shared.timeouts;
        let result = tokio::time::timeout(timeouts.shutdown, async {
            active.core.shutdown().await?;
            let Some(child) = active.child.as_mut() else {
                return Ok(());
            };
            let status = child
                .wait()
                .await
                .map_err(|e| WorkerError::io(format!("cannot wait for worker: {e}")))?;
            if status.success() {
                Ok(())
            } else {
                Err(WorkerError::exited(format!("worker exited with {status}")))
            }
        })
        .await;
        let outcome = match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                force_terminate(active.child.as_mut()).await;
                Err(err)
            }
            Err(_) => {
                force_terminate(active.child.as_mut()).await;
                Err(WorkerError::timeout(format!(
                    "worker did not stop within {} ms",
                    timeouts.shutdown.as_millis()
                )))
            }
        };
        if let Some(task) = active.stderr_task.take() {
            task.abort();
        }
        outcome
    }

    /// Stop without sending Shutdown. Used when the UI discards a loading or
    /// cancelled worker.
    pub async fn cancel(&self) {
        let mut guard = self.shared.worker.lock().await;
        retire(&mut guard).await;
    }
}

fn worker_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .arg("--extension-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .current_dir(std::env::temp_dir());
    command.env_clear();
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
    command
}

async fn retire(worker: &mut Option<ActiveWorker>) {
    if let Some(mut active) = worker.take() {
        if let Some(task) = active.stderr_task.take() {
            task.abort();
        }
        force_terminate(active.child.as_mut()).await;
    }
}

async fn terminate(child: &mut Child, stderr_task: JoinHandle<()>) {
    stderr_task.abort();
    force_terminate(Some(child)).await;
}

async fn force_terminate(child: Option<&mut Child>) {
    let Some(child) = child else {
        return;
    };
    match child.try_wait() {
        Ok(Some(_)) => return,
        Ok(None) | Err(_) => {}
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(CLEANUP_TIMEOUT, child.wait()).await;
}

#[cfg(test)]
impl WorkerHandle {
    fn from_test_core(core: SessionCore, timeouts: Timeouts) -> Self {
        Self {
            shared: std::sync::Arc::new(Shared {
                id: core.id.clone(),
                generation: core.generation,
                program: PathBuf::from("test-worker"),
                timeouts,
                worker: Mutex::new(Some(ActiveWorker {
                    child: None,
                    core,
                    stderr_task: None,
                })),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::folder::hex_bytes;
    use crate::extensions::manifest::NUMBER_PANEL_API;
    use tokio::io::DuplexStream;

    const ID: &str = "local.counter";
    const GENERATION: u64 = 7;
    const WASM: &[u8] = b"\0asm\x01\0\0\0";

    fn pair() -> (Wire, DuplexStream) {
        let (host, worker) = tokio::io::duplex(256 * 1024);
        let (reader, writer) = tokio::io::split(host);
        (Wire::new(reader, writer), worker)
    }

    async fn read_payload(stream: &mut DuplexStream) -> std::io::Result<Vec<u8>> {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await?;
        let len = u32::from_le_bytes(header) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        Ok(payload)
    }

    async fn expect_host(stream: &mut DuplexStream) -> HostFrame {
        let payload = read_payload(stream).await.unwrap();
        protocol::decode_host(&payload).unwrap()
    }

    async fn send_worker(stream: &mut DuplexStream, frame: &WorkerFrame) {
        let bytes = protocol::encode_worker(frame).unwrap();
        stream.write_all(&bytes).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn worker_handshake(stream: &mut DuplexStream, initial: i32) -> Envelope {
        let HostFrame::Hello(hello) = expect_host(stream).await else {
            panic!("expected Hello");
        };
        send_worker(stream, &WorkerFrame::HelloAck(hello)).await;
        let HostFrame::Load(header) = expect_host(stream).await else {
            panic!("expected Load");
        };
        let mut wasm = vec![0u8; header.wasm_len as usize];
        stream.read_exact(&mut wasm).await.unwrap();
        assert_eq!(wasm, WASM);
        assert_eq!(header.sha256, hex_bytes(&protocol::sha256(WASM)));
        send_worker(
            stream,
            &WorkerFrame::Ready {
                env: header.env.clone(),
                value: initial,
            },
        )
        .await;
        header.env
    }

    async fn start_core(wire: Wire) -> Result<(SessionCore, i32), WorkerError> {
        SessionCore::start(
            wire,
            ID.to_string(),
            GENERATION,
            vec![1, 2],
            NUMBER_PANEL_API,
            WASM,
        )
        .await
    }

    #[tokio::test]
    async fn session_core_handshake_updates_recoverable_errors_and_shutdown() {
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            let HostFrame::Hello(hello) = expect_host(&mut worker).await else {
                panic!("expected Hello");
            };
            assert_eq!(hello.request_id, 1);
            send_worker(&mut worker, &WorkerFrame::HelloAck(hello)).await;

            let HostFrame::Load(header) = expect_host(&mut worker).await else {
                panic!("expected Load");
            };
            assert_eq!(header.events, vec![1, 2]);
            let mut wasm = vec![0u8; header.wasm_len as usize];
            worker.read_exact(&mut wasm).await.unwrap();
            assert_eq!(wasm, WASM);
            assert_eq!(header.sha256, hex_bytes(&protocol::sha256(WASM)));
            send_worker(
                &mut worker,
                &WorkerFrame::Ready {
                    env: header.env.clone(),
                    value: 42,
                },
            )
            .await;

            let HostFrame::Update { env, event, current } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            assert_eq!((env.request_id, event, current), (3, 1, 5));
            send_worker(&mut worker, &WorkerFrame::Value { env, value: 6 }).await;

            let HostFrame::Update { env, event, current } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            assert_eq!((env.request_id, event, current), (4, 2, 6));
            send_worker(
                &mut worker,
                &WorkerFrame::error(env, ErrorCode::BadValue, "guest returned an invalid value"),
            )
            .await;

            let HostFrame::Update { env, event, current } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            assert_eq!((env.request_id, event, current), (5, 1, 6));
            send_worker(&mut worker, &WorkerFrame::Value { env, value: 7 }).await;

            let HostFrame::Shutdown(env) = expect_host(&mut worker).await else {
                panic!("expected Shutdown");
            };
            assert_eq!(env.request_id, 6);
            send_worker(&mut worker, &WorkerFrame::Stopped(env)).await;
        });

        let (mut core, initial) = start_core(wire).await.unwrap();
        assert_eq!(initial, 42);
        assert_eq!(core.update(1, 5).await.unwrap(), 6);
        let err = core.update(2, 6).await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Guest(ErrorCode::BadValue));
        assert!(err.is_recoverable_guest());
        assert_eq!(err.error_code(), Some(ErrorCode::BadValue));
        // Unknown events are rejected locally without consuming a request id.
        let err = core.update(9, 6).await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Guest(ErrorCode::UnknownEvent));
        assert_eq!(err.error_code(), Some(ErrorCode::UnknownEvent));
        assert!(err.is_recoverable_guest());
        assert_eq!(core.update(1, 6).await.unwrap(), 7);
        core.shutdown().await.unwrap();
        script.await.unwrap();
    }

    #[tokio::test]
    async fn start_rejects_stale_malformed_and_guest_error_replies() {
        // Stale HelloAck.
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            let HostFrame::Hello(hello) = expect_host(&mut worker).await else {
                panic!("expected Hello");
            };
            let wrong = Envelope::new(ID, GENERATION, hello.request_id + 1).unwrap();
            send_worker(&mut worker, &WorkerFrame::HelloAck(wrong)).await;
        });
        let err = start_core(wire).await.err().unwrap();
        assert_eq!(err.kind, WorkerErrorKind::Protocol);
        script.await.unwrap();

        // Zero length frame.
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            expect_host(&mut worker).await;
            worker.write_all(&[0u8; 4]).await.unwrap();
            worker.flush().await.unwrap();
        });
        let err = start_core(wire).await.err().unwrap();
        assert_eq!(err.kind, WorkerErrorKind::Protocol);
        script.await.unwrap();

        // Malformed JSON payload.
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            expect_host(&mut worker).await;
            worker.write_all(&1u32.to_le_bytes()).await.unwrap();
            worker.write_all(b"{").await.unwrap();
            worker.flush().await.unwrap();
        });
        let err = start_core(wire).await.err().unwrap();
        assert_eq!(err.kind, WorkerErrorKind::Protocol);
        script.await.unwrap();

        // EOF before reply.
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            expect_host(&mut worker).await;
            drop(worker);
        });
        let err = start_core(wire).await.err().unwrap();
        assert_eq!(err.kind, WorkerErrorKind::Exited);
        script.await.unwrap();

        // Truncated frame payload.
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            expect_host(&mut worker).await;
            worker.write_all(&2u32.to_le_bytes()).await.unwrap();
            worker.write_all(b"{").await.unwrap();
            worker.flush().await.unwrap();
        });
        let err = start_core(wire).await.err().unwrap();
        assert_eq!(err.kind, WorkerErrorKind::Exited);
        script.await.unwrap();

        // Worker-declared fatal ABI error keeps its code and is not recoverable.
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            let HostFrame::Hello(hello) = expect_host(&mut worker).await else {
                panic!("expected Hello");
            };
            send_worker(&mut worker, &WorkerFrame::HelloAck(hello)).await;
            let HostFrame::Load(header) = expect_host(&mut worker).await else {
                panic!("expected Load");
            };
            send_worker(
                &mut worker,
                &WorkerFrame::error(header.env, ErrorCode::Abi, "module does not match"),
            )
            .await;
        });
        let err = start_core(wire).await.err().unwrap();
        assert_eq!(err.kind, WorkerErrorKind::Guest(ErrorCode::Abi));
        assert_eq!(err.error_code(), Some(ErrorCode::Abi));
        assert!(!err.is_recoverable_guest());
        script.await.unwrap();
    }

    #[tokio::test]
    async fn stale_update_reply_is_a_protocol_error() {
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            worker_handshake(&mut worker, 0).await;
            let HostFrame::Update { env, .. } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            let stale = Envelope::new(ID, GENERATION, env.request_id - 1).unwrap();
            send_worker(&mut worker, &WorkerFrame::Value { env: stale, value: 1 }).await;
        });
        let (mut core, _) = start_core(wire).await.unwrap();
        let err = core.update(1, 0).await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Protocol);
        script.await.unwrap();
    }

    fn short_timeouts() -> Timeouts {
        Timeouts {
            load: Duration::from_millis(200),
            update: Duration::from_millis(50),
            shutdown: Duration::from_millis(50),
        }
    }

    #[tokio::test]
    async fn worker_handle_keeps_running_on_guest_error_and_retires_on_timeout() {
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            worker_handshake(&mut worker, 1).await;
            let HostFrame::Update { env, .. } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            send_worker(
                &mut worker,
                &WorkerFrame::error(env, ErrorCode::BadValue, "guest returned an invalid value"),
            )
            .await;
            let HostFrame::Update { env, .. } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            send_worker(&mut worker, &WorkerFrame::Value { env, value: 5 }).await;
            let HostFrame::Update { .. } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            // Keep the stream open without answering: the host must time out.
            let mut byte = [0u8; 1];
            let _ = worker.read(&mut byte).await;
        });
        let (core, initial) = start_core(wire).await.unwrap();
        assert_eq!(initial, 1);
        let handle = WorkerHandle::from_test_core(core, short_timeouts());
        let err = handle.update(1, 0).await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Guest(ErrorCode::BadValue));
        assert!(handle.is_running().await);
        assert_eq!(handle.update(1, 0).await.unwrap(), 5);
        assert!(handle.is_running().await);
        let err = handle.update(1, 5).await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Timeout);
        assert!(!handle.is_running().await);
        let err = handle.update(1, 5).await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Exited);
        handle.shutdown().await.unwrap();
        handle.shutdown().await.unwrap();
        script.await.unwrap();
    }

    #[tokio::test]
    async fn worker_handle_retires_on_protocol_error_and_cancel() {
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            worker_handshake(&mut worker, 0).await;
            let HostFrame::Update { env, .. } = expect_host(&mut worker).await else {
                panic!("expected Update");
            };
            let stale = Envelope::new(ID, GENERATION, env.request_id - 1).unwrap();
            send_worker(&mut worker, &WorkerFrame::Value { env: stale, value: 1 }).await;
        });
        let (core, _) = start_core(wire).await.unwrap();
        let handle = WorkerHandle::from_test_core(core, short_timeouts());
        let err = handle.update(1, 0).await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Protocol);
        assert!(!handle.is_running().await);
        handle.shutdown().await.unwrap();
        script.await.unwrap();

        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            worker_handshake(&mut worker, 0).await;
            let mut byte = [0u8; 1];
            let _ = worker.read(&mut byte).await;
        });
        let (core, _) = start_core(wire).await.unwrap();
        let handle = WorkerHandle::from_test_core(core, short_timeouts());
        handle.cancel().await;
        assert!(!handle.is_running().await);
        handle.cancel().await;
        script.await.unwrap();
    }

    #[tokio::test]
    async fn worker_handle_shutdown_succeeds_stops_and_times_out() {
        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            worker_handshake(&mut worker, 0).await;
            let HostFrame::Shutdown(env) = expect_host(&mut worker).await else {
                panic!("expected Shutdown");
            };
            send_worker(&mut worker, &WorkerFrame::Stopped(env)).await;
        });
        let (core, _) = start_core(wire).await.unwrap();
        let handle = WorkerHandle::from_test_core(core, short_timeouts());
        handle.shutdown().await.unwrap();
        assert!(!handle.is_running().await);
        handle.shutdown().await.unwrap();
        script.await.unwrap();

        let (wire, mut worker) = pair();
        let script = tokio::spawn(async move {
            worker_handshake(&mut worker, 0).await;
            let HostFrame::Shutdown(_) = expect_host(&mut worker).await else {
                panic!("expected Shutdown");
            };
            let mut byte = [0u8; 1];
            let _ = worker.read(&mut byte).await;
        });
        let (core, _) = start_core(wire).await.unwrap();
        let handle = WorkerHandle::from_test_core(core, short_timeouts());
        let err = handle.shutdown().await.unwrap_err();
        assert_eq!(err.kind, WorkerErrorKind::Timeout);
        assert!(!handle.is_running().await);
        handle.shutdown().await.unwrap();
        script.await.unwrap();
    }
}

