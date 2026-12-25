//! Safe confined host command runner abstraction (`CommandRunner`, `HostCommandRunner`,
//! `MockCommandRunner`) enabling zero-`unsafe` native OS desktop adapters that compile and
//! test deterministically on Linux, macOS, and Windows (`#![forbid(unsafe_code)]`, `CS-34`, `CS-37`).

use std::{
    collections::hash_map::RandomState,
    env, fmt,
    fs::{self, DirBuilder, File, OpenOptions},
    hash::{BuildHasher as _, Hasher as _},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest as _, Sha256};

use crate::{display_awake::DisplayAwakeLease, types::DesktopError};

/// Default timeout for a single host desktop helper invocation (`10 seconds`).
pub const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 10_000;

/// Maximum stdout bytes accepted from a host desktop helper (`20 MiB` for raw PNG captures, `CS-37`).
pub const MAX_COMMAND_STDOUT_BYTES: usize = 20 * 1024 * 1024;

/// Maximum stderr bytes captured from a host desktop helper (`256 KiB`, `CS-37`).
pub const MAX_COMMAND_STDERR_BYTES: usize = 256 * 1024;

/// Bounded grace period to drain stdout/stderr pipes after the child process exits so
/// background-forking tools (such as `xclip` or `wl-copy`) that inherit pipe FDs never hang.
const POST_EXIT_DRAIN_GRACE: Duration = Duration::from_millis(200);

/// Chunk size for bounded concurrent pipe reads and writes (`CS-37`).
const PIPE_IO_CHUNK_BYTES: usize = 8192;

/// Maximum attempts to allocate a unique private capture directory (`CS-37`).
const MAX_CAPTURE_DIR_ATTEMPTS: u32 = 8;

/// Specification for executing a single host desktop utility without shell interpolation.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub timeout_ms: u64,
}

impl fmt::Debug for CommandSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redact both argv entries and raw stdin bytes in Debug/logs so typed/pasted secrets
        // or sensitive launch arguments never leak (`CS-54`, `R19`).
        formatter
            .debug_struct("CommandSpec")
            .field("program", &self.program)
            .field("arg_count", &self.args.len())
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl CommandSpec {
    /// Construct a [`CommandSpec`] with the default timeout and no stdin payload.
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            stdin: None,
            timeout_ms: DEFAULT_COMMAND_TIMEOUT_MS,
        }
    }

    /// Attach a raw stdin byte payload (e.g. clipboard contents or PowerShell script).
    pub fn with_stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin = Some(bytes);
        self
    }

    /// Override execution timeout in milliseconds (clamped to `1..=60_000` ms).
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = if timeout_ms == 0 {
            1
        } else if timeout_ms > 60_000 {
            60_000
        } else {
            timeout_ms
        };
        self
    }

    /// Validate program name and argv strings fail-closed against empty program names and NUL bytes.
    pub fn validate(&self) -> Result<(), DesktopError> {
        if self.program.trim().is_empty() {
            return Err(DesktopError::Backend(
                "host command program name must not be empty".to_owned(),
            ));
        }
        if self.program.bytes().any(|byte| byte == 0) {
            return Err(DesktopError::Backend(
                "host command program name must not contain NUL bytes".to_owned(),
            ));
        }
        if self
            .args
            .iter()
            .any(|arg| arg.bytes().any(|byte| byte == 0))
        {
            return Err(DesktopError::Backend(
                "host command arguments must not contain NUL bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Bounded output returned by [`CommandRunner::run`].
#[derive(Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl fmt::Debug for CommandOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommandOutput")
            .field("exit_code", &self.exit_code)
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .finish()
    }
}

impl CommandOutput {
    /// Construct a successful (`exit_code = 0`) output with UTF-8 stdout text.
    pub fn ok_text(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into().into_bytes(),
            stderr: Vec::new(),
        }
    }

    /// Construct a successful (`exit_code = 0`) output with raw stdout bytes (e.g. PNG).
    pub fn ok_bytes(stdout: Vec<u8>) -> Self {
        Self {
            exit_code: 0,
            stdout,
            stderr: Vec::new(),
        }
    }

    /// Construct a failed output with exit code and UTF-8 stderr diagnostic.
    pub fn err(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: Vec::new(),
            stderr: stderr.into().into_bytes(),
        }
    }

    /// Decode stdout as UTF-8, returning a typed backend error on invalid UTF-8.
    pub fn stdout_utf8(&self) -> Result<String, DesktopError> {
        String::from_utf8(self.stdout.clone()).map_err(|err| {
            DesktopError::Backend(format!("host command produced non-UTF-8 stdout: {err}"))
        })
    }

    /// Bounded lossy stderr snippet suitable for diagnostics (never unbounded).
    pub fn stderr_summary(&self) -> String {
        let slice = self.stderr.get(..self.stderr.len().min(512)).unwrap_or(&[]);
        String::from_utf8_lossy(slice).trim().to_owned()
    }

    /// Verify `exit_code == 0`, returning a diagnostic error otherwise.
    pub fn ensure_success(&self, program: &str) -> Result<(), DesktopError> {
        if self.exit_code == 0 {
            return Ok(());
        }
        let detail = self.stderr_summary();
        if detail.is_empty() {
            Err(DesktopError::Backend(format!(
                "host utility `{program}` exited with status {}",
                self.exit_code
            )))
        } else {
            Err(DesktopError::Backend(format!(
                "host utility `{program}` exited with status {}: {detail}",
                self.exit_code
            )))
        }
    }
}

/// Handle to a long-lived scoped host child process (such as `systemd-inhibit`, `caffeinate`,
/// or a Windows `SetThreadExecutionState` PowerShell process).
pub trait CommandChildHandle: Send + Sync {
    /// Terminate and reap the child process (idempotent).
    fn terminate(&self) -> Result<(), DesktopError>;

    /// Whether the child process has not been terminated yet.
    fn is_running(&self) -> bool;
}

/// Adapter bridging a [`CommandChildHandle`] to [`DisplayAwakeLease`] so RAII
/// [`crate::DisplayAwakeHold`] automatically terminates the OS power inhibitor on `Drop`.
pub struct ScopedProcessDisplayAwakeLease {
    child: Box<dyn CommandChildHandle>,
}

impl ScopedProcessDisplayAwakeLease {
    pub fn new(child: Box<dyn CommandChildHandle>) -> Self {
        Self { child }
    }
}

impl DisplayAwakeLease for ScopedProcessDisplayAwakeLease {
    fn release(&self) -> Result<(), DesktopError> {
        self.child.terminate()
    }

    fn is_active(&self) -> bool {
        self.child.is_running()
    }
}

/// Safe host command execution bridge implemented by [`HostCommandRunner`] and [`crate::MockCommandRunner`].
pub trait CommandRunner: Send + Sync {
    /// Locate `program` on `PATH` and return its resolved executable path if present.
    fn which(&self, program: &str) -> Option<String>;

    /// Read an environment variable (e.g. `WAYLAND_DISPLAY`, `DISPLAY`, `XDG_SESSION_TYPE`).
    fn env_var(&self, key: &str) -> Option<String>;

    /// Execute a bounded host command without shell interpolation.
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DesktopError>;

    /// Execute a host capture command that writes a PNG image to a temporary output path
    /// (such as `screencapture` or `scrot`), read back the bounded PNG bytes, and clean up the
    /// temporary file automatically even on error!
    fn run_capture_file(
        &self,
        build_spec: &dyn Fn(&str) -> CommandSpec,
    ) -> Result<Vec<u8>, DesktopError>;

    /// Spawn a long-lived scoped child process whose returned handle terminates it on release/Drop.
    fn spawn_scoped(&self, spec: &CommandSpec)
    -> Result<Box<dyn CommandChildHandle>, DesktopError>;
}

/// Production host command runner executing OS utilities directly via `std::process::Command`
/// with zero `unsafe`, zero shell interpolation, bounded output buffers, and strict timeouts.
#[derive(Debug, Default)]
pub struct HostCommandRunner {
    temp_counter: AtomicU64,
}

impl HostCommandRunner {
    pub fn new() -> Self {
        Self::default()
    }
}

struct TempCaptureDirGuard {
    dir: PathBuf,
}

impl Drop for TempCaptureDirGuard {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort private capture directory cleanup in Drop"
        )]
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct HostChildHandle {
    child: Mutex<Option<Child>>,
    running: AtomicBool,
}

impl CommandChildHandle for HostChildHandle {
    fn terminate(&self) -> Result<(), DesktopError> {
        self.running.store(false, Ordering::Release);
        let mut guard = self
            .child
            .lock()
            .map_err(|_| DesktopError::Backend("scoped child mutex poisoned".to_owned()))?;
        if let Some(mut child) = guard.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "child may already have exited before kill"
            )]
            let _ = child.kill();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "reaping child exit status is best-effort"
            )]
            let _ = child.wait();
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut guard) = self.child.lock() else {
            return false;
        };
        let Some(child) = guard.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
                self.running.store(false, Ordering::Release);
                *guard = None;
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }
}

impl Drop for HostChildHandle {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cleanup cannot return errors"
        )]
        let _ = self.terminate();
    }
}

impl CommandRunner for HostCommandRunner {
    fn which(&self, program: &str) -> Option<String> {
        if program.is_empty() || program.bytes().any(|byte| byte == 0) {
            return None;
        }
        let direct = Path::new(program);
        if direct.components().count() > 1 {
            return is_executable_file(direct).then(|| direct.to_string_lossy().into_owned());
        }

        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(program);
            if is_executable_file(&candidate) {
                return Some(candidate.to_string_lossy().into_owned());
            }
            #[cfg(windows)]
            {
                for ext in ["exe", "cmd", "bat"] {
                    let with_ext = dir.join(format!("{program}.{ext}"));
                    if is_executable_file(&with_ext) {
                        return Some(with_ext.to_string_lossy().into_owned());
                    }
                }
            }
        }
        None
    }

    fn env_var(&self, key: &str) -> Option<String> {
        env::var(key).ok().filter(|val| !val.is_empty())
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DesktopError> {
        spec.validate()?;
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if spec.stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().map_err(|err| {
            DesktopError::Backend(format!("failed to spawn `{}`: {err}", spec.program))
        })?;

        let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms.max(1));
        let stdin_writer = spawn_stdin_writer(child.stdin.take(), spec.stdin.clone());
        let stdout_collector =
            spawn_stream_collector(child.stdout.take(), MAX_COMMAND_STDOUT_BYTES);
        let stderr_collector =
            spawn_stream_collector(child.stderr.take(), MAX_COMMAND_STDERR_BYTES);

        let exit_code = match wait_child_with_deadline(&mut child, deadline, &spec.program) {
            Ok(code) => code,
            Err(err) => {
                if let Some(ref writer) = stdin_writer {
                    writer.cancel();
                }
                stdout_collector.abandon();
                stderr_collector.abandon();
                return Err(err);
            }
        };

        let drain_deadline = deadline.min(Instant::now() + POST_EXIT_DRAIN_GRACE);
        let stdout =
            stdout_collector.finish_before(drain_deadline, MAX_COMMAND_STDOUT_BYTES, "stdout")?;
        let stderr =
            stderr_collector.finish_before(drain_deadline, MAX_COMMAND_STDERR_BYTES, "stderr")?;

        if let Some(writer) = stdin_writer {
            let stdin_res = writer.finish_before(drain_deadline, &spec.program);
            if exit_code == 0 {
                stdin_res?;
            }
        }

        Ok(CommandOutput {
            exit_code,
            stdout,
            stderr,
        })
    }

    fn run_capture_file(
        &self,
        build_spec: &dyn Fn(&str) -> CommandSpec,
    ) -> Result<Vec<u8>, DesktopError> {
        let seq = self.temp_counter.fetch_add(1, Ordering::Relaxed);
        let capture_dir = create_private_capture_dir(seq)?;
        let guard = TempCaptureDirGuard {
            dir: capture_dir.clone(),
        };
        let file_path = capture_dir.join("capture.png");
        precreate_exclusive_capture_file(&file_path)?;

        let path_str = file_path.to_str().ok_or_else(|| {
            DesktopError::Backend("temporary capture path is not valid UTF-8".to_owned())
        })?;

        let spec = build_spec(path_str);
        let output = self.run(&spec)?;
        output.ensure_success(&spec.program)?;

        let meta = fs::symlink_metadata(&file_path).map_err(|err| {
            DesktopError::Backend(format!(
                "capture utility `{}` did not create output PNG: {err}",
                spec.program
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(DesktopError::Backend(format!(
                "capture utility `{}` output path is not a regular file",
                spec.program
            )));
        }

        let bytes = {
            let file = File::open(&file_path).map_err(|err| {
                DesktopError::Backend(format!(
                    "capture utility `{}` output PNG could not be opened: {err}",
                    spec.program
                ))
            })?;
            let cap = u64::try_from(MAX_COMMAND_STDOUT_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
            let mut buf = Vec::new();
            file.take(cap).read_to_end(&mut buf).map_err(|err| {
                DesktopError::Backend(format!("failed reading captured PNG file: {err}"))
            })?;
            buf
        };
        drop(guard);

        if bytes.len() > MAX_COMMAND_STDOUT_BYTES {
            return Err(DesktopError::Backend(format!(
                "captured PNG file exceeded maximum of {MAX_COMMAND_STDOUT_BYTES} bytes"
            )));
        }
        Ok(bytes)
    }

    fn spawn_scoped(
        &self,
        spec: &CommandSpec,
    ) -> Result<Box<dyn CommandChildHandle>, DesktopError> {
        spec.validate()?;
        let child = Command::new(&spec.program)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                DesktopError::Backend(format!(
                    "failed to spawn scoped utility `{}`: {err}",
                    spec.program
                ))
            })?;
        Ok(Box::new(HostChildHandle {
            child: Mutex::new(Some(child)),
            running: AtomicBool::new(true),
        }))
    }
}

struct StreamCollectorState {
    buf: Vec<u8>,
    eof: bool,
    overflowed: bool,
    io_error: Option<String>,
}

struct BoundedStreamCollector {
    state: Mutex<StreamCollectorState>,
    done: Condvar,
    abandoned: AtomicBool,
}

impl BoundedStreamCollector {
    fn abandon(&self) {
        self.abandoned.store(true, Ordering::Release);
    }

    fn finish_before(
        &self,
        drain_deadline: Instant,
        max_bytes: usize,
        label: &str,
    ) -> Result<Vec<u8>, DesktopError> {
        let mut guard = self.state.lock().map_err(|_| {
            DesktopError::Backend(format!("host command {label} collector mutex poisoned"))
        })?;
        while !guard.eof {
            let Some(remaining) = drain_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let (next_guard, wait_res) =
                self.done.wait_timeout(guard, remaining).map_err(|_| {
                    DesktopError::Backend(format!("host command {label} collector mutex poisoned"))
                })?;
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
        self.abandoned.store(true, Ordering::Release);
        if guard.overflowed {
            return Err(DesktopError::Backend(format!(
                "host command {label} exceeded maximum bound of {max_bytes} bytes"
            )));
        }
        if let Some(ref err) = guard.io_error {
            return Err(DesktopError::Backend(format!(
                "failed reading command {label}: {err}"
            )));
        }
        Ok(std::mem::take(&mut guard.buf))
    }
}

fn spawn_stream_collector<R: Read + Send + 'static>(
    stream: Option<R>,
    max_bytes: usize,
) -> Arc<BoundedStreamCollector> {
    let collector = Arc::new(BoundedStreamCollector {
        state: Mutex::new(StreamCollectorState {
            buf: Vec::new(),
            eof: stream.is_none(),
            overflowed: false,
            io_error: None,
        }),
        done: Condvar::new(),
        abandoned: AtomicBool::new(false),
    });
    let Some(mut reader) = stream else {
        return collector;
    };
    let worker = Arc::clone(&collector);
    let _thread = thread::spawn(move || {
        let mut chunk = [0u8; PIPE_IO_CHUNK_BYTES];
        loop {
            if worker.abandoned.load(Ordering::Acquire) {
                break;
            }
            match reader.read(&mut chunk) {
                Ok(0) => {
                    if let Ok(mut guard) = worker.state.lock() {
                        guard.eof = true;
                    }
                    worker.done.notify_all();
                    break;
                }
                Ok(count) => {
                    if worker.abandoned.load(Ordering::Acquire) {
                        break;
                    }
                    let mut should_stop = false;
                    if let Ok(mut guard) = worker.state.lock() {
                        let remaining = max_bytes.saturating_sub(guard.buf.len());
                        if count > remaining {
                            guard.overflowed = true;
                            guard.eof = true;
                            should_stop = true;
                        } else if let Some(slice) = chunk.get(..count) {
                            guard.buf.extend_from_slice(slice);
                        }
                    } else {
                        break;
                    }
                    if should_stop {
                        worker.done.notify_all();
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => {
                    if let Ok(mut guard) = worker.state.lock() {
                        guard.io_error = Some(err.to_string());
                        guard.eof = true;
                    }
                    worker.done.notify_all();
                    break;
                }
            }
        }
    });
    collector
}

struct StdinWriterState {
    finished: bool,
    io_error: Option<String>,
}

struct StdinWriterHandle {
    state: Mutex<StdinWriterState>,
    done: Condvar,
    cancelled: AtomicBool,
}

impl StdinWriterHandle {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    fn finish_before(&self, drain_deadline: Instant, program: &str) -> Result<(), DesktopError> {
        let mut guard = self.state.lock().map_err(|_| {
            DesktopError::Backend(format!("host command `{program}` stdin mutex poisoned"))
        })?;
        while !guard.finished {
            let Some(remaining) = drain_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let (next_guard, wait_res) =
                self.done.wait_timeout(guard, remaining).map_err(|_| {
                    DesktopError::Backend(format!("host command `{program}` stdin mutex poisoned"))
                })?;
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
        self.cancelled.store(true, Ordering::Release);
        if !guard.finished {
            return Err(DesktopError::Backend(format!(
                "timed out writing stdin to `{program}`"
            )));
        }
        if let Some(ref err) = guard.io_error {
            return Err(DesktopError::Backend(format!(
                "failed writing stdin to `{program}`: {err}"
            )));
        }
        Ok(())
    }
}

fn spawn_stdin_writer(
    stdin_pipe: Option<ChildStdin>,
    payload: Option<Vec<u8>>,
) -> Option<Arc<StdinWriterHandle>> {
    let (mut pipe, bytes) = (stdin_pipe?, payload?);
    let handle = Arc::new(StdinWriterHandle {
        state: Mutex::new(StdinWriterState {
            finished: false,
            io_error: None,
        }),
        done: Condvar::new(),
        cancelled: AtomicBool::new(false),
    });
    let worker = Arc::clone(&handle);
    let _thread = thread::spawn(move || {
        let mut offset = 0usize;
        let mut err_msg: Option<String> = None;
        while offset < bytes.len() {
            if worker.cancelled.load(Ordering::Acquire) {
                err_msg = Some("stdin write cancelled".to_owned());
                break;
            }
            let end = offset.saturating_add(PIPE_IO_CHUNK_BYTES).min(bytes.len());
            let Some(slice) = bytes.get(offset..end) else {
                break;
            };
            match pipe.write(slice) {
                Ok(0) => {
                    err_msg = Some("unexpected EOF while writing stdin".to_owned());
                    break;
                }
                Ok(written) => {
                    offset = offset.saturating_add(written);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => {
                    err_msg = Some(err.to_string());
                    break;
                }
            }
        }
        drop(pipe);
        if let Ok(mut guard) = worker.state.lock() {
            guard.io_error = err_msg;
            guard.finished = true;
        }
        worker.done.notify_all();
    });
    Some(handle)
}

fn private_dir_builder() -> DirBuilder {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder
    }
    #[cfg(not(unix))]
    {
        DirBuilder::new()
    }
}

fn create_private_capture_dir(seq: u64) -> Result<PathBuf, DesktopError> {
    let base = env::temp_dir();
    for attempt in 0..MAX_CAPTURE_DIR_ATTEMPTS {
        let token = generate_capture_dir_token(seq, attempt);
        let dir_path = base.join(format!("oms-desktop-cap-{token}"));
        let builder = private_dir_builder();
        match builder.create(&dir_path) {
            Ok(()) => return Ok(dir_path),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(DesktopError::Backend(format!(
                    "failed to create private capture directory: {err}"
                )));
            }
        }
    }
    Err(DesktopError::Backend(
        "failed to allocate unique private capture directory after retries".to_owned(),
    ))
}

fn precreate_exclusive_capture_file(path: &Path) -> Result<(), DesktopError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|err| {
        DesktopError::Backend(format!(
            "failed to create exclusive temporary capture file: {err}"
        ))
    })?;
    Ok(())
}

fn generate_capture_dir_token(seq: u64, attempt: u32) -> String {
    let mut hasher = Sha256::new();
    for idx in 0..4u64 {
        let mut rnd = RandomState::new().build_hasher();
        rnd.write_u64(seq);
        rnd.write_u32(attempt);
        rnd.write_u64(idx);
        hasher.update(rnd.finish().to_le_bytes());
    }
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(attempt.to_le_bytes());
    if let Ok(since_epoch) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.update(since_epoch.as_nanos().to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in digest.iter().take(16) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        if let Some(&hi) = HEX.get(usize::from(byte >> 4)) {
            hex.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(byte & 0x0f)) {
            hex.push(char::from(lo));
        }
    }
    hex
}

fn wait_child_with_deadline(
    child: &mut Child,
    deadline: Instant,
    program: &str,
) -> Result<i32, DesktopError> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.code().unwrap_or(-1)),
            Ok(None) => {
                if Instant::now() >= deadline {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "timeout kill is best-effort"
                    )]
                    let _ = child.kill();
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "timeout wait is best-effort"
                    )]
                    let _ = child.wait();
                    return Err(DesktopError::Backend(format!(
                        "host utility `{program}` timed out"
                    )));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                return Err(DesktopError::Backend(format!(
                    "failed waiting on host utility `{program}`: {err}"
                )));
            }
        }
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
