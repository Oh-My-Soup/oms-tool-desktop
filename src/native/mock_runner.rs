//! Deterministic cross-platform [`MockCommandRunner`] for testing native OS desktop adapters
//! without touching real host binaries (`#![forbid(unsafe_code)]`).

use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use crate::{
    native::runner::{CommandChildHandle, CommandOutput, CommandRunner, CommandSpec},
    types::DesktopError,
};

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
