//! Fail-safe physical Escape-key takeover listener ([`EscapeTakeoverGuard`]) with an atomic
//! cancellation flag and pluggable [`EscapeKeyMonitor`] that immediately halts active desktop
//! automation loops when the human presses physical Escape (`#![forbid(unsafe_code)]`, `§6.2`).

use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use crate::types::DesktopError;

/// Default message recorded when physical Escape halts desktop automation.
pub const DEFAULT_ESCAPE_TAKEOVER_REASON: &str =
    "physical Escape key pressed by user; desktop automation halted immediately";

/// Running monitor handle returned by [`EscapeKeyMonitor::start`]. Dropping the handle stops
/// listening for events.
pub trait EscapeMonitorHandle: Send + Sync {
    /// Poll a synchronous or pull-based monitor for a physical Escape press.
    ///
    /// Background/push monitors that invoke [`EscapeTrigger::trigger_escape`] directly may rely
    /// on the default `Ok(false)` implementation. Any returned `Err(_)` causes
    /// [`EscapeTakeoverGuard`] to fail safe by immediately tripping the takeover flag!
    fn poll(&self) -> Result<bool, DesktopError> {
        Ok(false)
    }
}

/// Pluggable physical Escape-key listener backend (OS listener or deterministic test monitor).
pub trait EscapeKeyMonitor: Send + Sync {
    /// Start monitoring physical Escape presses and invoke `trigger` immediately upon detection.
    fn start(&self, trigger: EscapeTrigger) -> Result<Box<dyn EscapeMonitorHandle>, DesktopError>;
}

struct EscapeTakeoverState {
    cancelled: AtomicBool,
    escape_count: AtomicU64,
    reason: Mutex<Option<String>>,
    monitor: Mutex<Option<Box<dyn EscapeMonitorHandle>>>,
}

impl EscapeTakeoverState {
    fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            escape_count: AtomicU64::new(0),
            reason: Mutex::new(None),
            monitor: Mutex::new(None),
        }
    }

    fn trip(&self, reason: String) {
        // Hold `self.reason` across updating `(reason, escape_count, cancelled)` so
        // `acknowledge_and_reset` can never interleave and wipe a concurrently tripped reason,
        // while fast readers (`is_triggered`, `escape_count`) stay lock-free.
        if let Ok(mut guard) = self.reason.lock() {
            *guard = Some(reason);
            let _prev =
                self.escape_count
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                        Some(current.saturating_add(1))
                    });
            self.cancelled.store(true, Ordering::Release);
        } else {
            let _prev =
                self.escape_count
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                        Some(current.saturating_add(1))
                    });
            self.cancelled.store(true, Ordering::Release);
        }
    }
}

/// Lightweight cloneable callback handle handed to a pluggable [`EscapeKeyMonitor`] so it can
/// immediately trip [`EscapeTakeoverGuard`] from any OS listener thread.
#[derive(Clone)]
pub struct EscapeTrigger {
    state: Arc<EscapeTakeoverState>,
}

impl fmt::Debug for EscapeTrigger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EscapeTrigger")
            .field("triggered", &self.is_triggered())
            .field("escape_count", &self.escape_count())
            .finish()
    }
}

impl EscapeTrigger {
    /// Immediately trip the takeover cancellation flag with the default physical-Escape reason.
    pub fn trigger_escape(&self) {
        self.state.trip(DEFAULT_ESCAPE_TAKEOVER_REASON.to_owned());
    }

    /// Immediately trip the takeover cancellation flag with a specific diagnostic reason
    /// (for example when the underlying OS listener disconnects fail-safe).
    pub fn trigger_with_reason(&self, reason: impl Into<String>) {
        self.state.trip(reason.into());
    }

    /// Lock-free check of whether takeover cancellation has been triggered.
    pub fn is_triggered(&self) -> bool {
        self.state.cancelled.load(Ordering::Acquire)
    }

    /// Total physical Escape / fail-safe stop events observed so far.
    pub fn escape_count(&self) -> u64 {
        self.state.escape_count.load(Ordering::Acquire)
    }
}

/// Instance-scoped atomic Escape takeover guard (`§6.2` zero process-global statics).
///
/// Cloning [`EscapeTakeoverGuard`] yields a second handle to the same atomic cancellation flag
/// so background loops, tool supervisors, and Escape monitors share one lock-free stop signal.
#[derive(Clone)]
pub struct EscapeTakeoverGuard {
    state: Arc<EscapeTakeoverState>,
}

impl Default for EscapeTakeoverGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EscapeTakeoverGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EscapeTakeoverGuard")
            .field("triggered", &self.is_triggered())
            .field("escape_count", &self.escape_count())
            .field("reason", &self.reason())
            .finish()
    }
}

impl EscapeTakeoverGuard {
    /// Create a fresh unarmed [`EscapeTakeoverGuard`].
    pub fn new() -> Self {
        Self {
            state: Arc::new(EscapeTakeoverState::new()),
        }
    }

    /// Create an [`EscapeTakeoverGuard`] and immediately attach a pluggable [`EscapeKeyMonitor`].
    ///
    /// Fails closed if the monitor cannot start.
    pub fn with_monitor<M: EscapeKeyMonitor>(monitor: &M) -> Result<Self, DesktopError> {
        let guard = Self::new();
        guard.attach_monitor(monitor)?;
        Ok(guard)
    }

    /// Start and attach a pluggable [`EscapeKeyMonitor`] to this guard.
    ///
    /// **Fail-safe**: if starting the monitor returns an error, the guard immediately trips its
    /// cancellation flag before propagating the error so automation cannot run unmonitored!
    pub fn attach_monitor<M: EscapeKeyMonitor>(&self, monitor: &M) -> Result<(), DesktopError> {
        match monitor.start(self.trigger_handle()) {
            Ok(handle) => {
                let mut slot = self.state.monitor.lock().map_err(|_| {
                    self.trigger_with_reason("escape monitor lock poisoned; halting fail-safe");
                    DesktopError::Backend("escape monitor mutex poisoned".to_owned())
                })?;
                *slot = Some(handle);
                Ok(())
            }
            Err(err) => {
                self.trigger_with_reason(format!(
                    "escape key monitor failed to start (fail-safe halt): {err}"
                ));
                Err(err)
            }
        }
    }

    /// Detach and drop any attached [`EscapeMonitorHandle`].
    pub fn detach_monitor(&self) {
        if let Ok(mut slot) = self.state.monitor.lock() {
            *slot = None;
        }
    }

    /// Return a cloneable [`EscapeTrigger`] linked to this guard.
    pub fn trigger_handle(&self) -> EscapeTrigger {
        EscapeTrigger {
            state: Arc::clone(&self.state),
        }
    }

    /// Immediately trigger physical-Escape cancellation (atomic, lock-free flag update).
    pub fn trigger_escape(&self) {
        self.state.trip(DEFAULT_ESCAPE_TAKEOVER_REASON.to_owned());
    }

    /// Immediately trigger takeover cancellation with a custom diagnostic reason.
    pub fn trigger_with_reason(&self, reason: impl Into<String>) {
        self.state.trip(reason.into());
    }

    /// Poll an attached monitor (if any). If the monitor reports Escape or fails, immediately
    /// trips the cancellation flag fail-safe!
    pub fn poll_monitor(&self) {
        let poll_result = if let Ok(slot) = self.state.monitor.lock() {
            slot.as_ref().map(|handle| handle.poll())
        } else {
            self.trigger_with_reason("escape monitor mutex poisoned (fail-safe halt)");
            return;
        };
        match poll_result {
            Some(Ok(true)) => self.trigger_escape(),
            Some(Ok(false)) | None => {}
            Some(Err(err)) => {
                self.trigger_with_reason(format!(
                    "escape monitor polling failed (fail-safe halt): {err}"
                ));
            }
        }
    }

    /// Fast lock-free check of whether physical Escape takeover is currently active.
    pub fn is_triggered(&self) -> bool {
        self.state.cancelled.load(Ordering::Acquire)
    }

    /// Monotonic count of Escape / fail-safe stop events recorded by this guard.
    pub fn escape_count(&self) -> u64 {
        self.state.escape_count.load(Ordering::Acquire)
    }

    /// Current human-readable takeover reason, if triggered.
    pub fn reason(&self) -> Option<String> {
        self.state
            .reason
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Check the guard (polling any attached monitor first) and fail closed with
    /// [`DesktopError::UserTakeoverActive`] if triggered!
    pub fn check(&self, owner_epoch: u64, requested_epoch: u64) -> Result<(), DesktopError> {
        self.poll_monitor();
        if self.is_triggered() {
            let reason = self
                .reason()
                .unwrap_or_else(|| DEFAULT_ESCAPE_TAKEOVER_REASON.to_owned());
            return Err(DesktopError::UserTakeoverActive {
                takeover_epoch: owner_epoch,
                requested_epoch,
                reason,
            });
        }
        Ok(())
    }

    /// Acknowledge and clear an Escape takeover only when `acknowledged_count` matches the current
    /// [`Self::escape_count`]. If a newer physical Escape happened concurrently, fails closed so
    /// fresh user interruptions are never lost!
    pub fn acknowledge_and_reset(&self, acknowledged_count: u64) -> Result<(), DesktopError> {
        self.poll_monitor();
        let mut reason_guard = self.state.reason.lock().map_err(|_| {
            self.state.cancelled.store(true, Ordering::Release);
            DesktopError::UserTakeoverActive {
                takeover_epoch: 0,
                requested_epoch: 0,
                reason: "escape takeover guard state lock poisoned (fail-safe)".to_owned(),
            }
        })?;
        let current = self.escape_count();
        if current != acknowledged_count {
            return Err(DesktopError::UserTakeoverActive {
                takeover_epoch: 0,
                requested_epoch: 0,
                reason: format!(
                    "cannot clear Escape takeover: acknowledged count {acknowledged_count} lags behind observed count {current}"
                ),
            });
        }
        // Holding `reason_guard` serializes against `trip()`, so a concurrent physical Escape
        // or custom-reason trip cannot be cleared or lost while resetting.
        *reason_guard = None;
        self.state.cancelled.store(false, Ordering::Release);
        Ok(())
    }

    /// Execute a bounded multi-step automation loop (`0..max_steps`), checking the Escape guard
    /// BEFORE every step and immediately aborting with [`DesktopError::UserTakeoverActive`] as
    /// soon as Escape is triggered!
    pub fn run_guarded_loop<T, F>(
        &self,
        owner_epoch: u64,
        max_steps: usize,
        mut step: F,
    ) -> Result<Vec<T>, DesktopError>
    where
        F: FnMut(usize) -> Result<T, DesktopError>,
    {
        let mut results = Vec::with_capacity(max_steps.min(64));
        for step_idx in 0..max_steps {
            self.check(owner_epoch, owner_epoch)?;
            let outcome = step(step_idx)?;
            results.push(outcome);
            self.check(owner_epoch, owner_epoch)?;
        }
        Ok(results)
    }
}

/// Deterministic pluggable [`EscapeKeyMonitor`] for tests and programmatic event bridging.
///
/// Supports both push notifications (`press_escape()`) and fail-safe fault injection
/// (`inject_monitor_error(...)`) so callers can verify immediate cancellation on every path.
#[derive(Clone, Default)]
pub struct SimulatedEscapeMonitor {
    inner: Arc<SimulatedEscapeMonitorState>,
}

#[derive(Default)]
struct SimulatedEscapeMonitorState {
    trigger: Mutex<Option<EscapeTrigger>>,
    pending_escape: AtomicBool,
    injected_error: Mutex<Option<String>>,
    started: AtomicBool,
    dropped_handles: AtomicU64,
}

impl fmt::Debug for SimulatedEscapeMonitor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SimulatedEscapeMonitor")
            .field("started", &self.inner.started.load(Ordering::Acquire))
            .field(
                "pending_escape",
                &self.inner.pending_escape.load(Ordering::Acquire),
            )
            .field(
                "dropped_handles",
                &self.inner.dropped_handles.load(Ordering::Acquire),
            )
            .finish()
    }
}

struct SimulatedEscapeHandle {
    inner: Arc<SimulatedEscapeMonitorState>,
}

impl EscapeMonitorHandle for SimulatedEscapeHandle {
    fn poll(&self) -> Result<bool, DesktopError> {
        if let Ok(guard) = self.inner.injected_error.lock() {
            if let Some(msg) = guard.as_ref() {
                return Err(DesktopError::Backend(msg.clone()));
            }
        }
        Ok(self.inner.pending_escape.swap(false, Ordering::AcqRel))
    }
}

impl Drop for SimulatedEscapeHandle {
    fn drop(&mut self) {
        self.inner.started.store(false, Ordering::Release);
        let _prev =
            self.inner
                .dropped_handles
                .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    Some(count.saturating_add(1))
                });
    }
}

impl SimulatedEscapeMonitor {
    /// Construct a new deterministic [`SimulatedEscapeMonitor`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulate the human pressing physical Escape (fires the attached [`EscapeTrigger`] immediately
    /// when started, or queues a single pending event if called before [`EscapeKeyMonitor::start`]).
    pub fn press_escape(&self) {
        if let Ok(guard) = self.inner.trigger.lock() {
            if let Some(trigger) = guard.as_ref() {
                trigger.trigger_escape();
                return;
            }
        }
        self.inner.pending_escape.store(true, Ordering::Release);
    }

    /// Inject a monitor error so `start()` or `poll()` fails closed and trips the guard fail-safe!
    pub fn inject_monitor_error(&self, message: impl Into<String>) {
        if let Ok(mut guard) = self.inner.injected_error.lock() {
            *guard = Some(message.into());
        }
    }

    /// True while a monitor handle created by [`EscapeKeyMonitor::start`] is alive.
    pub fn is_running(&self) -> bool {
        self.inner.started.load(Ordering::Acquire)
    }

    /// Number of monitor handles dropped so far.
    pub fn dropped_handle_count(&self) -> u64 {
        self.inner.dropped_handles.load(Ordering::Acquire)
    }
}

impl EscapeKeyMonitor for SimulatedEscapeMonitor {
    fn start(&self, trigger: EscapeTrigger) -> Result<Box<dyn EscapeMonitorHandle>, DesktopError> {
        if let Ok(guard) = self.inner.injected_error.lock() {
            if let Some(msg) = guard.as_ref() {
                return Err(DesktopError::Backend(msg.clone()));
            }
        }
        if let Ok(mut slot) = self.inner.trigger.lock() {
            *slot = Some(trigger.clone());
        }
        self.inner.started.store(true, Ordering::Release);
        if self.inner.pending_escape.swap(false, Ordering::AcqRel) {
            trigger.trigger_escape();
        }
        Ok(Box::new(SimulatedEscapeHandle {
            inner: Arc::clone(&self.inner),
        }))
    }
}
