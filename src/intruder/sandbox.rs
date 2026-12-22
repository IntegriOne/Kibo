//! OS-isolated sandbox subprocess supervisor and worker host for Intruder attacks.
//!
//! Each live Intruder attack runs inside its own short-lived `kibo`
//! subprocess (`kibo --type=intruder-worker`, analogous to Chromium's
//! `--type=renderer` single-binary multi-process model) with dedicated worker
//! threads, bounded memory, no child-process creation, minimal inherited
//! handles, and OS-enforced write containment while retaining outbound
//! TCP/TLS/DNS access to target servers.

use crate::core::{
    http_client::{ScopedH2AttackTransport, ScopedHttp1AttackTransport},
    http_service::HttpService,
    scope::Scope,
};
use crate::intruder::{
    attack_engine::{AttackEngine, AttackOptions, AttackSink, AttackTransport},
    attack_file::SavedResult,
    attack_type::AttackType,
    intruder_tool::SharedSink,
    response_grep::{ResponseGrep, ResponseGrepSpec},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

/// CLI flag passed to `kibo` to launch in isolated Intruder worker mode
/// (single-binary self-reexec, analogous to Chromium `--type=renderer`).
pub const WORKER_ARG: &str = "--type=intruder-worker";

#[cfg(windows)]
const MAIN_BIN: &str = "kibo.exe";
#[cfg(not(windows))]
const MAIN_BIN: &str = "kibo";

const FRAME_MAGIC: &[u8; 8] = b"OSINT001";
const MAX_FRAME_BYTES: usize = 256 * 1024 * 1024;

#[cfg(windows)]
fn sandbox_memory_limit_bytes() -> usize {
    // Strictly 80% of the host machine's physical RAM (no hardcoded ceiling).
    usize::try_from(crate::proxy::memory_guard::ram_budget_bytes()).unwrap_or(usize::MAX)
}

/// Maximum worker threads permitted per Intruder sandbox subprocess (75% of CPU threads, min 1).
pub fn max_worker_threads() -> usize {
    crate::core::resource_pool::max_worker_threads()
}

/// Serializable job description sent from the UI supervisor to an Intruder sandbox subprocess.
#[derive(Clone, Serialize, Deserialize)]
pub struct AttackJobSpec {
    pub attack_number: usize,
    pub service: HttpService,
    pub marked_text: String,
    pub positions: usize,
    pub attack_type: AttackType,
    pub payloads_per_set: Vec<Vec<String>>,
    pub threads: usize,
    pub throttle_ms: u64,
    pub grep: ResponseGrepSpec,
    pub opts: AttackOptions,
    pub prefers_h2: bool,
    pub scope: Scope,
    pub start_paused: bool,
}

impl AttackJobSpec {
    pub fn effective_threads(&self) -> usize {
        self.threads.clamp(1, max_worker_threads())
    }

    pub fn build_engine(&self) -> AttackEngine {
        let engine = AttackEngine::new(
            self.service.clone(),
            self.marked_text.clone(),
            self.positions,
            self.attack_type,
            self.payloads_per_set.clone(),
            self.effective_threads(),
            self.throttle_ms,
            ResponseGrep::from_spec(self.grep.clone()),
            self.opts.clone(),
        );
        if self.start_paused {
            engine.set_paused(true);
        }
        engine
    }
}

/// Self-reported sandbox attestation emitted by the worker subprocess after OS containment succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxMeta {
    pub pid: u32,
    pub worker_threads: usize,
    pub platform: String,
    pub isolated: bool,
}

#[derive(Clone, Serialize, Deserialize)]
enum WorkerCommand {
    Start(Box<AttackJobSpec>),
    Pause(bool),
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WorkerEvent {
    Ready(SandboxMeta),
    Total(usize),
    Result(Box<SavedResult>),
    Completed,
    AutoPaused(i32),
    Finished,
    Error(String),
}

fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let payload =
        serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> io::Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid intruder sandbox frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    let value =
        serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(value))
}

/// Resolve the `kibo` executable used to self-reexec in `--type=intruder-worker` mode.
///
/// In production this returns the running `kibo` executable itself regardless
/// of filename (e.g. `kibo.exe` or `kibo`). When invoked from
/// a Cargo test harness inside `target/*/deps/`, resolves `CARGO_BIN_EXE_kibo`
/// or the sibling `kibo` binary in `target/*`.
pub fn resolve_host_binary() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("CARGO_BIN_EXE_kibo") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
    }
    let current =
        std::env::current_exe().map_err(|e| format!("unable to locate current executable: {e}"))?;
    let in_test_dir = current
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|n| n == "deps" || n == "out");
    if in_test_dir {
        let mut dir = current.parent();
        for _ in 0..6 {
            let Some(cur) = dir else { break };
            let candidate = cur.join(MAIN_BIN);
            if candidate.is_file() {
                return Ok(candidate);
            }
            dir = cur.parent();
        }
        return Err(format!(
            "intruder worker binary '{MAIN_BIN}' was not found beside test harness {}",
            current.display()
        ));
    }
    if current.is_file() {
        return Ok(current);
    }
    Err(format!(
        "current executable {} could not be resolved for intruder worker launch",
        current.display()
    ))
}

use platform::PlatformGuard;

/// Handle held by the parent `AttackRun` to control and terminate the sandbox subprocess.
pub struct SandboxHandle {
    pub pid: u32,
    writer: Mutex<Option<io::PipeWriter>>,
    stopped: AtomicBool,
    _cwd: tempfile::TempDir,
    guard: Mutex<Option<PlatformGuard>>,
}

impl SandboxHandle {
    pub fn set_paused(&self, paused: bool) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut guard) = self.writer.lock()
            && let Some(writer) = guard.as_mut()
            && write_frame(writer, &WorkerCommand::Pause(paused)).is_err()
        {
            *guard = None;
        }
    }

    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut guard) = self.writer.lock()
            && let Some(mut writer) = guard.take()
        {
            let _ = write_frame(&mut writer, &WorkerCommand::Stop);
        }
        if let Ok(mut guard) = self.guard.lock()
            && let Some(mut inner) = guard.take()
        {
            inner.terminate();
        }
    }
}

impl Drop for SandboxHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Launch `kibo --type=intruder-worker` in an isolated sandbox subprocess and stream live events into `sink`.
pub fn spawn_sandboxed_attack(
    spec: AttackJobSpec,
    sink: Arc<SharedSink>,
) -> Result<Arc<SandboxHandle>, String> {
    let host_exe = resolve_host_binary()?;
    let sandbox_cwd =
        tempfile::tempdir().map_err(|e| format!("failed creating sandbox work dir: {e}"))?;
    let mut launched = spawn_platform_process(&host_exe, sandbox_cwd.path())?;

    launched
        .writer
        .write_all(FRAME_MAGIC)
        .and_then(|_| write_frame(&mut launched.writer, &WorkerCommand::Start(Box::new(spec))))
        .map_err(|e| format!("failed sending attack job to sandbox: {e}"))?;

    let reader = launched.reader;
    let handle = Arc::new(SandboxHandle {
        pid: launched.pid,
        writer: Mutex::new(Some(launched.writer)),
        stopped: AtomicBool::new(false),
        _cwd: sandbox_cwd,
        guard: Mutex::new(Some(launched.guard)),
    });
    let io_handle = Arc::clone(&handle);
    if crate::core::resource_pool::spawn_managed(
        crate::core::resource_pool::ThreadClass::Service,
        format!("intruder-sandbox-io-{}", handle.pid),
        move || pump_worker_events(reader, &sink, &io_handle),
    )
    .is_err()
    {
        handle.stop();
        return Err("failed spawning intruder sandbox I/O reader thread".to_owned());
    }
    Ok(handle)
}

fn pump_worker_events(mut reader: io::PipeReader, sink: &SharedSink, handle: &SandboxHandle) {
    loop {
        match read_frame::<_, WorkerEvent>(&mut reader) {
            Ok(Some(WorkerEvent::Ready(meta))) => {
                sink.set_sandbox_meta(meta);
            }
            Ok(Some(WorkerEvent::Total(total))) => {
                sink.set_total(total);
            }
            Ok(Some(WorkerEvent::Result(result))) => {
                sink.add_result(*result);
            }
            Ok(Some(WorkerEvent::Completed)) => {
                sink.completed();
            }
            Ok(Some(WorkerEvent::AutoPaused(number))) => {
                sink.auto_paused(number);
            }
            Ok(Some(WorkerEvent::Finished)) => {
                sink.finished();
                break;
            }
            Ok(Some(WorkerEvent::Error(msg))) => {
                sink.set_sandbox_error(msg);
                sink.finished();
                break;
            }
            Ok(None) => {
                if !handle.stopped.load(Ordering::Acquire) {
                    sink.set_sandbox_error("Sandbox subprocess terminated unexpectedly".to_owned());
                }
                sink.finished();
                break;
            }
            Err(err) => {
                if !handle.stopped.load(Ordering::Acquire) {
                    sink.set_sandbox_error(format!("Sandbox IPC error: {err}"));
                }
                sink.finished();
                break;
            }
        }
    }
}

struct LaunchedProcess {
    pid: u32,
    writer: io::PipeWriter,
    reader: io::PipeReader,
    guard: PlatformGuard,
}

// ---------------------------------------------------------------------------
// Child worker runtime (`kibo --type=intruder-worker`)
// ---------------------------------------------------------------------------

/// Returns whether process arguments select isolated Intruder worker mode.
pub fn is_worker_args<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut iter = args.into_iter();
    let _exe = iter.next();
    iter.next().is_some_and(|arg| arg.as_ref() == WORKER_ARG)
}

/// Dispatches into the sandboxed Intruder worker runtime when launched with
/// [`WORKER_ARG`], before any GUI framework initialization happens.
pub fn maybe_run_worker_host() -> Option<i32> {
    is_worker_args(std::env::args_os()).then(run_worker_host)
}

/// Entry point executed inside the sandboxed `kibo --type=intruder-worker` subprocess.
pub fn run_worker_host() -> i32 {
    if !enforce_child_containment() {
        return 15;
    }
    let mut stdin = io::stdin().lock();
    let mut magic = [0u8; 8];
    if stdin.read_exact(&mut magic).is_err() || &magic != FRAME_MAGIC {
        return 16;
    }
    let job = match read_frame::<_, WorkerCommand>(&mut stdin) {
        Ok(Some(WorkerCommand::Start(spec))) => *spec,
        _ => return 17,
    };
    drop(stdin);

    let writer = Arc::new(Mutex::new(io::stdout()));
    let effective_threads = job.effective_threads();
    let engine = Arc::new(job.build_engine());
    let meta = SandboxMeta {
        pid: std::process::id(),
        worker_threads: effective_threads,
        platform: std::env::consts::OS.to_owned(),
        isolated: true,
    };
    if send_event(&writer, &WorkerEvent::Ready(meta)).is_err() {
        return 18;
    }

    // Dedicated control reader thread in the subprocess listens for live Pause / Resume / Stop.
    let ctrl_engine = Arc::clone(&engine);
    if crate::core::resource_pool::spawn_managed(
        crate::core::resource_pool::ThreadClass::Service,
        "intruder-worker-ctrl",
        move || {
            let mut reader = io::stdin().lock();
            while let Ok(Some(cmd)) = read_frame::<_, WorkerCommand>(&mut reader) {
                match cmd {
                    WorkerCommand::Pause(p) => ctrl_engine.set_paused(p),
                    WorkerCommand::Stop => {
                        ctrl_engine.stop();
                        break;
                    }
                    WorkerCommand::Start(_) => {}
                }
            }
            // Parent closed stdin unexpectedly: stop cleanly so workers drain and exit.
            ctrl_engine.stop();
        })
        .is_err()
    {
        return 19;
    }

    let scope = Some(Arc::new(job.scope));
    let transport: Arc<dyn AttackTransport> = if engine.service.is_secure() && job.prefers_h2 {
        Arc::new(ScopedH2AttackTransport::new(scope))
    } else {
        Arc::new(ScopedHttp1AttackTransport::new(scope))
    };

    let ipc_sink = IpcAttackSink {
        writer: Arc::clone(&writer),
        engine: Arc::clone(&engine),
    };
    engine.run(transport.as_ref(), &ipc_sink);
    0
}

fn send_event(writer: &Mutex<io::Stdout>, ev: &WorkerEvent) -> io::Result<()> {
    let mut guard = match writer.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    write_frame(&mut *guard, ev)
}

struct IpcAttackSink {
    writer: Arc<Mutex<io::Stdout>>,
    engine: Arc<AttackEngine>,
}

impl IpcAttackSink {
    fn emit(&self, ev: &WorkerEvent) {
        if send_event(&self.writer, ev).is_err() {
            // Broken IPC pipe: stop workers immediately instead of continuing to hit the target.
            self.engine.stop();
        }
    }
}

impl AttackSink for IpcAttackSink {
    fn set_total(&self, total: usize) {
        self.emit(&WorkerEvent::Total(total));
    }

    fn add_result(&self, result: SavedResult) {
        self.emit(&WorkerEvent::Result(Box::new(result)));
    }

    fn auto_paused(&self, request_number: i32) {
        self.emit(&WorkerEvent::AutoPaused(request_number));
    }

    fn completed(&self) {
        self.emit(&WorkerEvent::Completed);
    }

    fn finished(&self) {
        self.emit(&WorkerEvent::Finished);
    }
}

// ---------------------------------------------------------------------------
// Windows sandbox: Restricted Low-Integrity Token + Job Object + Handle List
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod platform {
    use super::{LaunchedProcess, WORKER_ARG, sandbox_memory_limit_bytes};
    use std::{
        io,
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::Path,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::*,
        Security::{
            Authorization::ConvertStringSidToSidW, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE,
            GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
            SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
            TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
        },
        System::{JobObjects::*, Threading::*},
    };

    const LOW_INTEGRITY_SID: &str = "S-1-16-4096";
    const SECURITY_MANDATORY_LOW_RID_VAL: u32 = 0x1000;
    const SE_GROUP_INTEGRITY_FLAG: u32 = 0x0000_0020;

    pub(super) struct PlatformGuard {
        job: Option<OwnedHandle>,
        _process: OwnedHandle,
    }

    impl PlatformGuard {
        pub(super) fn terminate(&mut self) {
            if let Some(job) = self.job.take() {
                // SAFETY: owned valid Win32 job handle; closing/terminating stops all contained threads.
                unsafe {
                    let _ = TerminateJobObject(job.as_raw_handle(), 1);
                }
            }
        }
    }

    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    struct Attributes(Vec<usize>);
    impl Drop for Attributes {
        fn drop(&mut self) {
            // SAFETY: initialized via InitializeProcThreadAttributeList.
            unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) }
        }
    }

    struct LocalSid(*mut std::ffi::c_void);
    impl Drop for LocalSid {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSidToSidW via LocalAlloc.
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    fn create_low_restricted_token() -> io::Result<OwnedHandle> {
        // SAFETY: Win32 handles and SID pointers are checked and wrapped in RAII types.
        unsafe {
            let mut current: HANDLE = null_mut();
            check(OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY,
                &mut current,
            ))?;
            let current = OwnedHandle::from_raw_handle(current);

            let mut restricted: HANDLE = null_mut();
            check(CreateRestrictedToken(
                current.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut restricted,
            ))?;
            let restricted = OwnedHandle::from_raw_handle(restricted);

            let low_sid_wide: Vec<u16> = LOW_INTEGRITY_SID.encode_utf16().chain([0]).collect();
            let mut sid_ptr = null_mut();
            check(ConvertStringSidToSidW(low_sid_wide.as_ptr(), &mut sid_ptr))?;
            let sid = LocalSid(sid_ptr);

            let tml = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: sid.0,
                    Attributes: SE_GROUP_INTEGRITY_FLAG,
                },
            };
            let len = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid.0);
            check(SetTokenInformation(
                restricted.as_raw_handle(),
                TokenIntegrityLevel,
                (&raw const tml).cast(),
                len,
            ))?;
            Ok(restricted)
        }
    }

    pub(super) fn build_command_line(exe: &Path) -> Vec<u16> {
        let mut cmd_w = Vec::new();
        cmd_w.push(u16::from(b'"'));
        cmd_w.extend(exe.as_os_str().encode_wide());
        cmd_w.push(u16::from(b'"'));
        cmd_w.push(u16::from(b' '));
        cmd_w.extend(WORKER_ARG.encode_utf16());
        cmd_w.push(0);
        cmd_w
    }

    pub(super) fn spawn(exe: &Path, cwd: &Path) -> Result<LaunchedProcess, String> {
        spawn_inner(exe, cwd).map_err(|e| format!("Windows sandbox spawn failed: {e}"))
    }

    fn spawn_inner(exe: &Path, cwd: &Path) -> io::Result<LaunchedProcess> {
        let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
        let exe_w = wide(exe);
        let mut cmd_w = build_command_line(exe);
        let cwd_w = wide(cwd);
        let token = create_low_restricted_token()?;

        let (stdin_read, stdin_write) = io::pipe()?;
        let (stdout_read, stdout_write) = io::pipe()?;
        let (_stderr_read, stderr_write) = io::pipe()?;
        let handles = [
            stdin_read.as_raw_handle(),
            stdout_write.as_raw_handle(),
            stderr_write.as_raw_handle(),
        ];

        let mut env = Vec::new();
        for key in ["SystemRoot", "SystemDrive", "LOCALAPPDATA", "USERPROFILE"] {
            if let Some(value) = std::env::var_os(key) {
                env.extend(key.encode_utf16());
                env.push(u16::from(b'='));
                env.extend(value.encode_wide());
                env.push(0);
            }
        }
        for key in ["TEMP", "TMP"] {
            env.extend(key.encode_utf16());
            env.push(u16::from(b'='));
            env.extend(cwd.as_os_str().encode_wide());
            env.push(0);
        }
        env.push(0);

        let memory_limit = sandbox_memory_limit_bytes();

        // SAFETY: handles are live through CreateProcessAsUserW; only stdio handles are inherited.
        unsafe {
            let job_raw = CreateJobObjectW(null(), null());
            if job_raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(job_raw);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            limits.BasicLimitInformation.ActiveProcessLimit = 1;
            limits.ProcessMemoryLimit = memory_limit;
            check(SetInformationJobObject(
                job_raw,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            ))?;

            let mut attr_size = 0usize;
            InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut attr_size);
            if attr_size == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut storage = vec![0usize; attr_size.div_ceil(size_of::<usize>())];
            let list = storage.as_mut_ptr().cast();
            check(InitializeProcThreadAttributeList(
                list,
                2,
                0,
                &mut attr_size,
            ))?;
            let _attrs = Attributes(storage);

            for h in handles {
                check(SetHandleInformation(
                    h,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                ))?;
            }
            let raw_job_handle = job.as_raw_handle();
            for (attribute, value, bytes) in [
                (
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    handles.as_ptr().cast(),
                    size_of_val(&handles),
                ),
                (
                    PROC_THREAD_ATTRIBUTE_JOB_LIST,
                    (&raw const raw_job_handle).cast(),
                    size_of_val(&raw_job_handle),
                ),
            ] {
                check(UpdateProcThreadAttribute(
                    list,
                    0,
                    attribute as _,
                    value,
                    bytes,
                    null_mut(),
                    null(),
                ))?;
            }

            let mut start = STARTUPINFOEXW::default();
            start.StartupInfo.cb = size_of_val(&start) as u32;
            start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            [
                start.StartupInfo.hStdInput,
                start.StartupInfo.hStdOutput,
                start.StartupInfo.hStdError,
            ] = handles;
            start.lpAttributeList = list;

            let mut info = PROCESS_INFORMATION::default();
            check(CreateProcessAsUserW(
                token.as_raw_handle(),
                exe_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr().cast(),
                cwd_w.as_ptr(),
                &start.StartupInfo,
                &mut info,
            ))?;
            drop(OwnedHandle::from_raw_handle(info.hThread));
            let process = OwnedHandle::from_raw_handle(info.hProcess);
            let pid = info.dwProcessId;
            Ok(LaunchedProcess {
                pid,
                writer: stdin_write,
                reader: stdout_read,
                guard: PlatformGuard {
                    job: Some(job),
                    _process: process,
                },
            })
        }
    }

    pub(super) fn enforce_child_containment() -> bool {
        // SAFETY: verifies process job attachment, low integrity RID <= 0x1000, and blocks dynamic code.
        unsafe {
            let mut in_job: i32 = 0;
            if IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_job) == 0 || in_job == 0 {
                return false;
            }
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let token = OwnedHandle::from_raw_handle(token);

            let mut needed = 0u32;
            GetTokenInformation(
                token.as_raw_handle(),
                TokenIntegrityLevel,
                null_mut(),
                0,
                &mut needed,
            );
            if (needed as usize) < size_of::<TOKEN_MANDATORY_LABEL>() {
                return false;
            }
            // Pointer-aligned storage avoids strict-alignment UB on ARM64 when casting to TOKEN_MANDATORY_LABEL.
            let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                token.as_raw_handle(),
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ) == 0
            {
                return false;
            }
            let label = &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
            if label.Label.Sid.is_null() {
                return false;
            }
            let count_ptr = GetSidSubAuthorityCount(label.Label.Sid);
            if count_ptr.is_null() || *count_ptr == 0 {
                return false;
            }
            let rid_ptr = GetSidSubAuthority(label.Label.Sid, u32::from(*count_ptr - 1));
            if rid_ptr.is_null() {
                return false;
            }
            if *rid_ptr > SECURITY_MANDATORY_LOW_RID_VAL {
                return false;
            }

            let flags = 1u32;
            SetProcessMitigationPolicy(
                ProcessDynamicCodePolicy,
                (&raw const flags).cast(),
                size_of::<u32>(),
            ) != 0
        }
    }
}

// ---------------------------------------------------------------------------
// Unix sandbox: clean env, closed FDs, rlimit FSIZE=0/CORE=0, Linux seccomp
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod platform {
    use super::{LaunchedProcess, WORKER_ARG};
    use std::{
        io,
        os::unix::io::{FromRawFd, IntoRawFd},
        path::Path,
        process::{Child, Command, Stdio},
    };

    pub(super) struct PlatformGuard(Option<Child>);

    impl PlatformGuard {
        pub(super) fn terminate(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    pub(super) fn spawn(exe: &Path, cwd: &Path) -> Result<LaunchedProcess, String> {
        let mut cmd = Command::new(exe);
        cmd.arg(WORKER_ARG)
            .env_clear()
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for key in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Unix sandbox spawn failed: {e}"))?;
        let pid = child.id();
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "missing sandbox stdin pipe".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "missing sandbox stdout pipe".to_owned())?;
        // Convert ChildStdin/ChildStdout via raw FD into standard io::PipeWriter/PipeReader.
        // SAFETY: ChildStdin and ChildStdout hold unique owned file descriptors taken from `child`.
        let (writer, reader) = unsafe {
            (
                io::PipeWriter::from_raw_fd(stdin.into_raw_fd()),
                io::PipeReader::from_raw_fd(stdout.into_raw_fd()),
            )
        };
        Ok(LaunchedProcess {
            pid,
            writer,
            reader,
            guard: PlatformGuard(Some(child)),
        })
    }

    pub(super) fn enforce_child_containment() -> bool {
        fn cap(resource: libc::c_int, value: libc::rlim_t) -> bool {
            let limit = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            // SAFETY: sets resource limit on the current subprocess only.
            unsafe { libc::setrlimit(resource as _, &limit) == 0 }
        }
        if !cap(libc::RLIMIT_CORE as _, 0) || !cap(libc::RLIMIT_FSIZE as _, 0) {
            return false;
        }
        #[cfg(target_os = "linux")]
        return linux_contain().is_ok();
        // Non-Linux Unix currently enforces RLIMIT_CORE=0 and RLIMIT_FSIZE=0 containment only.
        #[cfg(not(target_os = "linux"))]
        true
    }

    #[cfg(target_os = "linux")]
    fn linux_contain() -> Result<(), Box<dyn std::error::Error>> {
        use libc::*;
        use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
        // SAFETY: closes inherited descriptors above stderr; falls back to /proc/self/fd if close_range fails.
        let closed = unsafe { syscall(SYS_close_range, 3u32, u32::MAX, 0u32) == 0 };
        if !closed && let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            let mut fds = Vec::new();
            for entry in entries.flatten() {
                if let Ok(name) = entry.file_name().into_string()
                    && let Ok(fd) = name.parse::<c_int>()
                    && fd >= 3
                {
                    fds.push(fd);
                }
            }
            for fd in fds {
                // SAFETY: closing inherited descriptor >= 3 in this single-threaded child setup.
                unsafe {
                    let _ = close(fd);
                }
            }
        }
        // SAFETY: sets PR_SET_NO_NEW_PRIVS on the current subprocess only.
        unsafe {
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        // Network + worker-thread syscalls stay allowed while process-spawning,
        // debugging, and mount/privilege syscalls fail with EPERM.
        let denied = [
            SYS_execve,
            SYS_execveat,
            SYS_fork,
            SYS_vfork,
            SYS_ptrace,
            SYS_mount,
            SYS_umount2,
            SYS_pivot_root,
            SYS_chroot,
            SYS_setuid,
            SYS_setgid,
            SYS_swapon,
            SYS_swapoff,
            SYS_reboot,
            SYS_init_module,
            SYS_finit_module,
            SYS_kexec_load,
        ];
        let filter: BpfProgram = SeccompFilter::new(
            denied.into_iter().map(|sys| (sys, Vec::new())).collect(),
            SeccompAction::Allow,
            SeccompAction::Errno(EPERM as u32),
            std::env::consts::ARCH.try_into()?,
        )?
        .try_into()?;
        seccompiler::apply_filter_all_threads(&filter)?;
        Ok(())
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    use super::{LaunchedProcess, WORKER_ARG};
    use std::path::Path;

    pub(super) struct PlatformGuard;
    impl PlatformGuard {
        pub(super) fn terminate(&mut self) {}
    }

    pub(super) fn spawn(_exe: &Path, _cwd: &Path) -> Result<LaunchedProcess, String> {
        Err("Intruder sandbox subprocess is only supported on Windows and Unix hosts.".to_owned())
    }

    pub(super) fn enforce_child_containment() -> bool {
        false
    }
}

fn spawn_platform_process(exe: &Path, cwd: &Path) -> Result<LaunchedProcess, String> {
    platform::spawn(exe, cwd)
}

pub fn enforce_child_containment() -> bool {
    platform::enforce_child_containment()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unexpected_eof_without_finished_records_sandbox_error_instead_of_fake_success() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let sink = Arc::new(SharedSink::default());
        let (_r_cmd, w_cmd) = io::pipe().expect("cmd pipe");
        let handle = SandboxHandle {
            pid: 9999,
            writer: Mutex::new(Some(w_cmd)),
            stopped: AtomicBool::new(false),
            _cwd: tempfile::tempdir().expect("tempdir"),
            guard: Mutex::new(None),
        };
        write_frame(
            &mut writer,
            &WorkerEvent::Ready(SandboxMeta {
                pid: 9999,
                worker_threads: 1,
                platform: "test".into(),
                isolated: true,
            }),
        )
        .unwrap();
        drop(writer);

        pump_worker_events(reader, &sink, &handle);

        assert!(sink.is_done());
        assert_eq!(
            sink.sandbox_error().as_deref(),
            Some("Sandbox subprocess terminated unexpectedly")
        );
    }

    #[test]
    fn worker_arg_dispatch_matches_exact_renderer_switch() {
        assert!(is_worker_args(["kibo.exe", WORKER_ARG]));
        assert!(!is_worker_args(["kibo.exe"]));
        assert!(!is_worker_args(["kibo.exe", "project.osrust"]));
        assert!(!is_worker_args(["kibo.exe", "project.osrust", WORKER_ARG]));
    }

    #[cfg(windows)]
    #[test]
    fn windows_worker_command_line_quotes_exe_and_appends_switch() {
        let cmd = platform::build_command_line(Path::new(r"C:\Program Files\Kibo\kibo.exe"));
        assert_eq!(cmd.last().copied(), Some(0));
        let rendered = String::from_utf16(&cmd[..cmd.len() - 1]).expect("valid utf16");
        assert_eq!(
            rendered,
            r#""C:\Program Files\Kibo\kibo.exe" --type=intruder-worker"#
        );
    }
}
