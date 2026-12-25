//! Safe confined host command runner abstraction (`CommandRunner`, `HostCommandRunner`,
//! `MockCommandRunner`) enabling zero-`unsafe` native OS desktop adapters that compile and
//! test deterministically on Linux, macOS, and Windows (`#![forbid(unsafe_code)]`, `CS-34`, `CS-37`).

use std::{
    collections::BTreeMap,
    env, fmt,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use crate::{display_awake::DisplayAwakeLease, types::DesktopError};

/// Default timeout for a single host desktop helper invocation (`10 seconds`).
pub const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 10_000;

/// Maximum stdout bytes accepted from a host desktop helper (`20 MiB` for raw PNG captures, `CS-37`).
pub const MAX_COMMAND_STDOUT_BYTES: usize = 20 * 1024 * 1024;

/// Maximum stderr bytes captured from a host desktop helper (`256 KiB`, `CS-37`).
pub const MAX_COMMAND_STDERR_BYTES: usize = 256 * 1024;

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
        // Redact raw stdin bytes in logs/Debug so pasted/typed secrets never leak (`CS-54`, `R19`).
        formatter
            .debug_struct("CommandSpec")
            .field("program", &self.program)
            .field("args", &self.args)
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

/// Safe host command execution bridge implemented by [`HostCommandRunner`] and [`MockCommandRunner`].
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

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temp file cleanup in Drop"
        )]
        let _ = fs::remove_file(&self.path);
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

        if let Some(ref input) = spec.stdin {
            if let Some(mut stdin_pipe) = child.stdin.take() {
                stdin_pipe.write_all(input).map_err(|err| {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "killing child after stdin failure is best-effort"
                    )]
                    let _ = child.kill();
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "reaping child after stdin failure is best-effort"
                    )]
                    let _ = child.wait();
                    DesktopError::Backend(format!(
                        "failed writing stdin to `{}`: {err}",
                        spec.program
                    ))
                })?;
            }
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms.max(1));

        let (stdout_res, stderr_res, exit_res) = thread::scope(|scope| {
            let stdout_handle = scope.spawn(move || {
                read_bounded_stream(stdout_pipe, MAX_COMMAND_STDOUT_BYTES, "stdout")
            });
            let stderr_handle = scope.spawn(move || {
                read_bounded_stream(stderr_pipe, MAX_COMMAND_STDERR_BYTES, "stderr")
            });

            let status_result = wait_child_with_deadline(&mut child, deadline, &spec.program);
            let out_bytes = stdout_handle.join().unwrap_or_else(|_| {
                Err(DesktopError::Backend(
                    "stdout reader thread panicked".to_owned(),
                ))
            });
            let err_bytes = stderr_handle.join().unwrap_or_else(|_| {
                Err(DesktopError::Backend(
                    "stderr reader thread panicked".to_owned(),
                ))
            });
            (out_bytes, err_bytes, status_result)
        });

        let exit_code = exit_res?;
        let stdout = stdout_res?;
        let stderr = stderr_res?;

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
        let file_name = format!("oms-tool-desktop-capture-{}-{seq}.png", std::process::id());
        let path = env::temp_dir().join(file_name);
        let guard = TempFileGuard { path: path.clone() };
        let path_str = guard.path.to_str().ok_or_else(|| {
            DesktopError::Backend("temporary capture path is not valid UTF-8".to_owned())
        })?;

        let spec = build_spec(path_str);
        let output = self.run(&spec)?;
        output.ensure_success(&spec.program)?;

        let file = File::open(&guard.path).map_err(|err| {
            DesktopError::Backend(format!(
                "capture utility `{}` did not create output PNG: {err}",
                spec.program
            ))
        })?;
        let cap = u64::try_from(MAX_COMMAND_STDOUT_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
        let mut bytes = Vec::new();
        file.take(cap).read_to_end(&mut bytes).map_err(|err| {
            DesktopError::Backend(format!("failed reading captured PNG file: {err}"))
        })?;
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

fn read_bounded_stream<R: Read>(
    stream: Option<R>,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, DesktopError> {
    let Some(reader) = stream else {
        return Ok(Vec::new());
    };
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|err| DesktopError::Backend(format!("failed reading command {label}: {err}")))?;
    if buf.len() > max_bytes {
        return Err(DesktopError::Backend(format!(
            "host command {label} exceeded maximum bound of {max_bytes} bytes"
        )));
    }
    Ok(buf)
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

type MockHandler = Arc<dyn Fn(&CommandSpec) -> Result<CommandOutput, DesktopError> + Send + Sync>;

struct MockCommandRunnerState {
    env: Mutex<BTreeMap<String, String>>,
    tools: Mutex<BTreeMap<String, String>>,
    recorded: Mutex<Vec<CommandSpec>>,
    scoped_specs: Mutex<Vec<CommandSpec>>,
    handler: Mutex<Option<MockHandler>>,
    active_children: AtomicUsize,
    terminated_children: AtomicUsize,
}

/// Deterministic, cross-platform mock [`CommandRunner`] recording every command plan and
/// tracking scoped child lifecycles (`systemd-inhibit`, `caffeinate`, PowerShell inhibitors).
#[derive(Clone)]
pub struct MockCommandRunner {
    state: Arc<MockCommandRunnerState>,
}

impl Default for MockCommandRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MockCommandRunner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MockCommandRunner")
            .field("recorded_count", &self.recorded_commands().len())
            .field("active_scoped_children", &self.active_scoped_children())
            .finish()
    }
}

struct MockChildHandle {
    state: Arc<MockCommandRunnerState>,
    running: AtomicBool,
}

impl CommandChildHandle for MockChildHandle {
    fn terminate(&self) -> Result<(), DesktopError> {
        if self.running.swap(false, Ordering::AcqRel) {
            let _prev = self.state.active_children.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |count| Some(count.saturating_sub(1)),
            );
            let _prev = self.state.terminated_children.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |count| Some(count.saturating_add(1)),
            );
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
}

impl Drop for MockChildHandle {
    fn drop(&mut self) {
        #[expect(clippy::let_underscore_must_use, reason = "Drop cannot return errors")]
        let _ = self.terminate();
    }
}

impl MockCommandRunner {
    /// Construct an empty [`MockCommandRunner`] with no tools or environment variables.
    pub fn new() -> Self {
        Self {
            state: Arc::new(MockCommandRunnerState {
                env: Mutex::new(BTreeMap::new()),
                tools: Mutex::new(BTreeMap::new()),
                recorded: Mutex::new(Vec::new()),
                scoped_specs: Mutex::new(Vec::new()),
                handler: Mutex::new(None),
                active_children: AtomicUsize::new(0),
                terminated_children: AtomicUsize::new(0),
            }),
        }
    }

    /// Set a simulated environment variable (e.g. `WAYLAND_DISPLAY`, `DISPLAY`, `XDG_SESSION_TYPE`).
    pub fn with_env(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.state.env.lock() {
            guard.insert(key.into(), value.into());
        }
        self
    }

    /// Register a simulated host utility on `PATH`.
    pub fn with_tool(self, program: impl Into<String>, resolved_path: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.state.tools.lock() {
            guard.insert(program.into(), resolved_path.into());
        }
        self
    }

    /// Install a handler producing deterministic [`CommandOutput`] for each executed [`CommandSpec`].
    pub fn with_handler<F>(self, handler: F) -> Self
    where
        F: Fn(&CommandSpec) -> Result<CommandOutput, DesktopError> + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.state.handler.lock() {
            *guard = Some(Arc::new(handler));
        }
        self
    }

    /// Return all non-scoped commands executed so far in chronological order.
    pub fn recorded_commands(&self) -> Vec<CommandSpec> {
        self.state
            .recorded
            .lock()
            .map_or_default(|guard| guard.clone())
    }

    /// Return all scoped child commands spawned so far (e.g. `systemd-inhibit`, `caffeinate`).
    pub fn recorded_scoped_commands(&self) -> Vec<CommandSpec> {
        self.state
            .scoped_specs
            .lock()
            .map_or_default(|guard| guard.clone())
    }

    /// Number of currently live scoped child handles.
    pub fn active_scoped_children(&self) -> usize {
        self.state.active_children.load(Ordering::Acquire)
    }

    /// Number of scoped child handles that have been terminated or dropped.
    pub fn terminated_scoped_children(&self) -> usize {
        self.state.terminated_children.load(Ordering::Acquire)
    }
}

impl CommandRunner for MockCommandRunner {
    fn which(&self, program: &str) -> Option<String> {
        self.state
            .tools
            .lock()
            .ok()
            .and_then(|guard| guard.get(program).cloned())
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.state
            .env
            .lock()
            .ok()
            .and_then(|guard| guard.get(key).cloned())
            .filter(|val| !val.is_empty())
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DesktopError> {
        spec.validate()?;
        if let Ok(mut guard) = self.state.recorded.lock() {
            guard.push(spec.clone());
        }
        let handler = self
            .state
            .handler
            .lock()
            .map_err(|_| DesktopError::Backend("mock runner handler mutex poisoned".to_owned()))?
            .clone();
        match handler {
            Some(func) => func(spec),
            None => Ok(CommandOutput::ok_text("")),
        }
    }

    fn run_capture_file(
        &self,
        build_spec: &dyn Fn(&str) -> CommandSpec,
    ) -> Result<Vec<u8>, DesktopError> {
        let spec = build_spec("/tmp/oms-desktop-mock-capture.png");
        let output = self.run(&spec)?;
        output.ensure_success(&spec.program)?;
        Ok(output.stdout)
    }

    fn spawn_scoped(
        &self,
        spec: &CommandSpec,
    ) -> Result<Box<dyn CommandChildHandle>, DesktopError> {
        spec.validate()?;
        if let Ok(mut guard) = self.state.scoped_specs.lock() {
            guard.push(spec.clone());
        }
        let _prev =
            self.state
                .active_children
                .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    Some(count.saturating_add(1))
                });
        Ok(Box::new(MockChildHandle {
            state: Arc::clone(&self.state),
            running: AtomicBool::new(true),
        }))
    }
}
