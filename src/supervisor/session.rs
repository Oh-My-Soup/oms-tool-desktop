//! The supervisor: takeover lease, physical Escape guard, secure input freeze, observation,
//! application allowlist management, menu bar inspection, display-awake holds, and input.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};

use crate::{
    apps::{
        AppLaunchAllowlist, AppListFilter, DesktopApp, LaunchAppRequest, LaunchedApp,
        MenuBarSnapshot,
    },
    ax_delta::{AxDeltaTracker, VersionedAxDelta},
    coords::{CoordinateTransform, DisplayMappedPoint},
    display_awake::{
        DisplayAwakeConfig, DisplayAwakeHold, DisplayAwakeHoldSummary,
        MAX_ACTIVE_DISPLAY_AWAKE_HOLDS,
    },
    escape_guard::EscapeTakeoverGuard,
    keys::{GestureSpec, KeychordPolicy, ParsedKeychord, parse_and_validate_keychord},
    png_codec::{DesktopImageBlobRecorder, ScreenshotImageRef},
    supervisor::{
        backend::DesktopBackend,
        expectation::{ExpectCondition, resolve_act_candidate, verify_expect_condition},
    },
    types::{AxNode, AxRole, DesktopDisplay, DesktopError, DesktopWindow, FeatureCaps, FrontApp},
};

/// Configuration for [`DesktopSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSupervisorConfig {
    /// Policy governing destructive keychords such as `Alt+F4` and `Meta+Q`.
    pub keychord_policy: KeychordPolicy,
    /// Require an explicit `desktop-observe` / `desktop-act` / `desktop-launch-app` capability
    /// grant when `granted_capabilities` is empty.
    pub require_explicit_rpc_capabilities: bool,
}

impl Default for DesktopSupervisorConfig {
    fn default() -> Self {
        Self {
            keychord_policy: KeychordPolicy::default(),
            require_explicit_rpc_capabilities: true,
        }
    }
}

/// Coordinate-safe screenshot artifact returned by [`DesktopSupervisor::capture_frame`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopScreenshot {
    pub display_id: String,
    pub native_width: u32,
    pub native_height: u32,
    pub model_width: u32,
    pub model_height: u32,
    pub dpi_scale: f64,
    pub coordinate_safe: bool,
    pub redacted: bool,
    pub media_type: String,
    pub png_byte_size: usize,
    pub sha256_hex: String,
    pub png_base64: String,
    pub transform: CoordinateTransform,
}

/// Combined read-only observation snapshot of windows, front app, screenshot, and AX tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopObservationReport {
    pub owner_epoch: u64,
    pub user_takeover_active: bool,
    pub secure_input_frozen: bool,
    pub front_app: Option<FrontApp>,
    pub windows: Vec<DesktopWindow>,
    pub screenshot: DesktopScreenshot,
    pub ax_window_id: Option<String>,
    pub ax_text: Option<String>,
}

/// Receipt returned after dispatching a coordinate-mapped pointer gesture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GestureReceipt {
    pub owner_epoch: u64,
    pub window_id: Option<String>,
    pub mapped_start: DisplayMappedPoint,
    pub mapped_end: Option<DisplayMappedPoint>,
}

/// Targeted AX element action request (`act`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopActRequest {
    pub window_id: String,
    /// Target AX element handle (`"e3"`) or human-readable control title/intent (`"Open Settings"`).
    pub target: String,
    /// Optional text to append (`type`) instead of pressing the control.
    #[serde(default)]
    pub type_text: Option<String>,
    /// Optional replacement value (`set_value`) instead of pressing the control.
    #[serde(default)]
    pub set_value: Option<String>,
    /// When `true`, resolves and reports the candidate AX node without mutating desktop state (`SchedulingClass::Read`).
    #[serde(default)]
    pub dry_run: bool,
    /// Optional post-condition verified immediately after executing the AX action!
    #[serde(default)]
    pub expect: Option<ExpectCondition>,
}

/// Result returned by [`DesktopSupervisor::act`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopActOutcome {
    pub window_id: String,
    pub resolved_ref: String,
    pub role: AxRole,
    pub title: Option<String>,
    pub performed_action: String,
    pub dry_run: bool,
    pub expect_verified: bool,
}

/// Instance-scoped Desktop & Computer-Use Supervisor (`§6.2` zero process-global statics).
pub struct DesktopSupervisor<B: DesktopBackend> {
    pub(super) backend: B,
    config: DesktopSupervisorConfig,
    ax_deltas: AxDeltaTracker,
    last_transform: Option<CoordinateTransform>,
    owner_epoch: u64,
    user_takeover_active: bool,
    takeover_epoch: Option<u64>,
    escape_guard: EscapeTakeoverGuard,
    app_launch_allowlist: AppLaunchAllowlist,
    image_blob_recorder: Option<DesktopImageBlobRecorder>,
    active_display_holds: BTreeMap<String, DisplayAwakeHold>,
}

impl<B: DesktopBackend + fmt::Debug> fmt::Debug for DesktopSupervisor<B> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DesktopSupervisor")
            .field("backend", &self.backend)
            .field("config", &self.config)
            .field("owner_epoch", &self.owner_epoch)
            .field("user_takeover_active", &self.user_takeover_active)
            .field("takeover_epoch", &self.takeover_epoch)
            .field("escape_guard", &self.escape_guard)
            .field("app_launch_allowlist", &self.app_launch_allowlist)
            .field(
                "has_image_blob_recorder",
                &self.image_blob_recorder.is_some(),
            )
            .field("active_display_holds", &self.active_display_holds.len())
            .finish_non_exhaustive()
    }
}

impl<B: DesktopBackend> DesktopSupervisor<B> {
    /// Construct a new instance-scoped [`DesktopSupervisor`] wrapping `backend`.
    pub fn new(backend: B) -> Self {
        Self::with_config(backend, DesktopSupervisorConfig::default())
    }

    /// Construct a [`DesktopSupervisor`] with explicit [`DesktopSupervisorConfig`].
    pub fn with_config(backend: B, config: DesktopSupervisorConfig) -> Self {
        Self {
            backend,
            config,
            ax_deltas: AxDeltaTracker::new(),
            last_transform: None,
            owner_epoch: 1,
            user_takeover_active: false,
            takeover_epoch: None,
            escape_guard: EscapeTakeoverGuard::new(),
            app_launch_allowlist: AppLaunchAllowlist::new(),
            image_blob_recorder: None,
            active_display_holds: BTreeMap::new(),
        }
    }

    /// Attach a shared [`EscapeTakeoverGuard`] (builder style).
    pub fn with_escape_guard(mut self, guard: EscapeTakeoverGuard) -> Self {
        self.escape_guard = guard;
        self
    }

    /// Replace the active [`EscapeTakeoverGuard`].
    pub fn set_escape_guard(&mut self, guard: EscapeTakeoverGuard) {
        self.escape_guard = guard;
    }

    /// Borrow the active [`EscapeTakeoverGuard`].
    pub fn escape_guard(&self) -> &EscapeTakeoverGuard {
        &self.escape_guard
    }

    /// Configure the explicit `R13` [`AppLaunchAllowlist`] (builder style).
    pub fn with_app_launch_allowlist(mut self, allowlist: AppLaunchAllowlist) -> Self {
        self.app_launch_allowlist = allowlist;
        self
    }

    /// Replace the explicit `R13` [`AppLaunchAllowlist`].
    pub fn set_app_launch_allowlist(&mut self, allowlist: AppLaunchAllowlist) {
        self.app_launch_allowlist = allowlist;
    }

    /// Add one application ID/name to the explicit `R13` app launch allowlist.
    pub fn allow_app_launch(&mut self, app: &str) -> Result<(), DesktopError> {
        self.app_launch_allowlist.allow(app)
    }

    /// Borrow the explicit `R13` [`AppLaunchAllowlist`].
    pub fn app_launch_allowlist(&self) -> &AppLaunchAllowlist {
        &self.app_launch_allowlist
    }

    /// Attach a multimodal [`DesktopImageBlobRecorder`] callback invoked whenever an unredacted
    /// screenshot emits a [`oms_contracts::ContentBlock::ImageRef`].
    pub fn with_image_blob_recorder(mut self, recorder: DesktopImageBlobRecorder) -> Self {
        self.image_blob_recorder = Some(recorder);
        self
    }

    /// Set or clear the multimodal [`DesktopImageBlobRecorder`].
    pub fn set_image_blob_recorder(&mut self, recorder: Option<DesktopImageBlobRecorder>) {
        self.image_blob_recorder = recorder;
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn config(&self) -> &DesktopSupervisorConfig {
        &self.config
    }

    /// Current turn-owner lease epoch.
    pub fn owner_epoch(&self) -> u64 {
        self.owner_epoch
    }

    /// True while physical user takeover OR physical Escape takeover is active, fencing out all
    /// mutating agent actions.
    pub fn is_user_takeover_active(&self) -> bool {
        self.escape_guard.poll_monitor();
        self.user_takeover_active || self.escape_guard.is_triggered()
    }

    /// Latest coordinate-safe transform established by `capture_frame` / `observe` /
    /// `capture_region` / `capture_window`.
    pub fn last_transform(&self) -> Option<CoordinateTransform> {
        self.last_transform
    }

    pub(super) fn set_last_transform(&mut self, transform: CoordinateTransform) {
        self.last_transform = Some(transform);
    }

    pub(super) fn has_image_blob_recorder(&self) -> bool {
        self.image_blob_recorder.is_some()
    }

    pub(super) fn record_image_ref_blob(
        &self,
        image_ref: &ScreenshotImageRef,
    ) -> Result<(), DesktopError> {
        let Some(ref recorder) = self.image_blob_recorder else {
            return Ok(());
        };
        let bytes = image_ref.cached_png_bytes();
        if bytes.is_empty() {
            let decoded = image_ref.to_png_bytes()?;
            recorder(&image_ref.blob_ref, &image_ref.media_type, &decoded)
        } else {
            recorder(&image_ref.blob_ref, &image_ref.media_type, bytes)
        }
    }

    /// Trigger immediate user takeover!
    ///
    /// Any in-flight or subsequent mutating agent call (`act`, `gesture`, `keys`, `type_text`,
    /// `paste`, `launch_app`, or mutating `call` chain) immediately aborts fail-closed with
    /// [`DesktopError::UserTakeoverActive`] until explicitly released via [`Self::release_user_takeover`]
    /// with a strictly newer `new_owner_epoch`!
    pub fn trigger_user_takeover(&mut self) -> u64 {
        self.user_takeover_active = true;
        self.takeover_epoch = Some(self.owner_epoch);
        self.owner_epoch
    }

    /// Release user takeover by advancing to a strictly higher `new_owner_epoch > self.owner_epoch`.
    /// Stale turns carrying the old `owner_epoch` remain permanently fenced out!
    pub fn release_user_takeover(&mut self, new_owner_epoch: u64) -> Result<u64, DesktopError> {
        let acknowledged = self.escape_guard.escape_count();
        self.release_escape_takeover(new_owner_epoch, acknowledged)
    }

    /// Release user/Escape takeover requiring both a strictly newer `new_owner_epoch` AND an
    /// explicit `acknowledged_escape_count` matching [`EscapeTakeoverGuard::escape_count`] so a
    /// concurrent physical Escape press can never be silently cleared.
    pub fn release_escape_takeover(
        &mut self,
        new_owner_epoch: u64,
        acknowledged_escape_count: u64,
    ) -> Result<u64, DesktopError> {
        if new_owner_epoch <= self.owner_epoch {
            return Err(DesktopError::StaleOwnerLease {
                expected_epoch: self.owner_epoch.saturating_add(1),
                actual_epoch: new_owner_epoch,
            });
        }
        self.escape_guard.poll_monitor();
        if self.escape_guard.is_triggered()
            || self.escape_guard.escape_count() != acknowledged_escape_count
        {
            self.escape_guard
                .acknowledge_and_reset(acknowledged_escape_count)?;
        }
        self.owner_epoch = new_owner_epoch;
        self.user_takeover_active = false;
        self.takeover_epoch = None;
        Ok(self.owner_epoch)
    }

    /// Verify turn-owner lease, physical Escape guard, and user-takeover fence prior to any
    /// desktop mutation.
    pub(super) fn check_mutation_lease(
        &self,
        caller_epoch: Option<u64>,
    ) -> Result<(), DesktopError> {
        let req_epoch = caller_epoch.unwrap_or(self.owner_epoch);
        self.escape_guard.check(self.owner_epoch, req_epoch)?;
        if self.user_takeover_active {
            return Err(DesktopError::UserTakeoverActive {
                takeover_epoch: self.takeover_epoch.unwrap_or(self.owner_epoch),
                requested_epoch: req_epoch,
                reason: "user triggered physical takeover; agent mutations are fenced until released by a new owner epoch"
                    .to_owned(),
            });
        }
        if req_epoch != self.owner_epoch {
            return Err(DesktopError::StaleOwnerLease {
                expected_epoch: self.owner_epoch,
                actual_epoch: req_epoch,
            });
        }
        Ok(())
    }

    fn backend_secure_input_reason(&self) -> Option<String> {
        if self.backend.secure_input_active() {
            let holder = self
                .backend
                .feature_caps()
                .ok()
                .and_then(|caps| caps.secure_input_app)
                .unwrap_or_else(|| "system".to_owned());
            return Some(format!(
                "backend secure keyboard entry is active (holder=`{holder}`)"
            ));
        }
        None
    }

    /// Detect whether OS secure-input is active OR any focused `AxNode` in the focused/target window
    /// has `role == AxRole::PasswordText` or `is_secure == true`.
    ///
    /// Also returns a reason when the backend cannot list the windows or read the accessibility tree
    /// of the focused/target window, because a focused password field would then go unnoticed.
    pub fn detect_secure_input_reason(&self, target_window_id: Option<&str>) -> Option<String> {
        if let Some(reason) = self.backend_secure_input_reason() {
            return Some(reason);
        }

        let windows = match self.backend.list_windows() {
            Ok(windows) => windows,
            Err(error) => {
                return Some(format!(
                    "could not check for a focused password field, because listing windows failed: {error}"
                ));
            }
        };
        for win in &windows {
            let should_check = win.focused || target_window_id == Some(win.id.as_str());
            if !should_check {
                continue;
            }

            let roots = match self.backend.ax_tree(&win.id) {
                Ok(roots) => roots,
                Err(error) => {
                    return Some(format!(
                        "could not check window `{}` for a focused password field, because reading its accessibility tree failed: {error}",
                        win.id
                    ));
                }
            };
            for root in &roots {
                if let Some(sec_node) = root.focused_secure_node() {
                    return Some(format_secure_node_reason(sec_node, &win.id));
                }
            }
        }
        None
    }

    /// Detect whether a full-display, region, or window screenshot must be blocked or redacted
    /// because OS secure input is active, any listed window contains a `PasswordText` / `is_secure`
    /// `AxNode` (focused or visible), or the backend cannot inspect the window list or any window's
    /// accessibility tree.
    pub(super) fn detect_capture_secure_reason(&self) -> Option<String> {
        if let Some(reason) = self.backend_secure_input_reason() {
            return Some(reason);
        }

        let windows = match self.backend.list_windows() {
            Ok(windows) => windows,
            Err(error) => {
                return Some(format!(
                    "could not check for a password field, because listing windows failed: {error}"
                ));
            }
        };
        for win in &windows {
            let roots = match self.backend.ax_tree(&win.id) {
                Ok(roots) => roots,
                Err(error) => {
                    return Some(format!(
                        "could not check window `{}` for a password field, because reading its accessibility tree failed: {error}",
                        win.id
                    ));
                }
            };
            for root in &roots {
                if let Some(sec_node) = root.focused_secure_node().or_else(|| root.secure_node()) {
                    return Some(format_secure_node_reason(sec_node, &win.id));
                }
            }
        }
        None
    }

    pub(super) fn check_secure_input_freeze(
        &self,
        operation: &str,
        target_window_id: Option<&str>,
    ) -> Result<(), DesktopError> {
        if let Some(reason) = self.detect_secure_input_reason(target_window_id) {
            return Err(DesktopError::SecureInputBlocked {
                operation: operation.to_owned(),
                reason,
            });
        }
        Ok(())
    }

    pub(super) fn check_capture_secure_freeze(&self, operation: &str) -> Result<(), DesktopError> {
        if let Some(reason) = self.detect_capture_secure_reason() {
            return Err(DesktopError::SecureInputBlocked {
                operation: operation.to_owned(),
                reason,
            });
        }
        Ok(())
    }

    /// Check that input may go to the window. A window that is not listed is refused, because
    /// nothing is known about its focused field, and the input would go nowhere.
    fn check_input_target(
        &self,
        operation: &str,
        window_id: Option<&str>,
    ) -> Result<(), DesktopError> {
        self.check_secure_input_freeze(operation, window_id)?;
        if let Some(window_id) = window_id {
            let windows = self.backend.list_windows()?;
            if !windows.iter().any(|window| window.id == window_id) {
                return Err(DesktopError::WindowNotFound {
                    window_id: window_id.to_owned(),
                });
            }
        }
        Ok(())
    }

    pub fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        let mut caps = self.backend.feature_caps()?;
        if self.detect_secure_input_reason(None).is_some() {
            caps.secure_input = true;
            caps.gestures = false;
        }
        Ok(caps)
    }

    pub fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        self.backend.displays()
    }

    pub fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        self.backend.list_windows()
    }

    pub fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        self.backend.front_app()
    }

    pub fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        self.backend.ax_tree(window_id)
    }

    /// List installed or currently running desktop applications (`SchedulingClass::Read`).
    pub fn list_apps(
        &self,
        filter: Option<&AppListFilter>,
    ) -> Result<Vec<DesktopApp>, DesktopError> {
        let apps = self.backend.list_apps()?;
        Ok(match filter {
            Some(active_filter) => active_filter.apply(apps),
            None => AppListFilter::default().apply(apps),
        })
    }

    /// Launch an explicitly allowlisted desktop application (`R13`).
    ///
    /// Fails closed on active Escape/user takeover, stale owner epoch, invalid app/args, or an
    /// application not present in [`Self::app_launch_allowlist`].
    pub fn launch_app(
        &mut self,
        request: &LaunchAppRequest,
        caller_epoch: Option<u64>,
    ) -> Result<LaunchedApp, DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        request.validate()?;
        self.app_launch_allowlist.check_allowed(&request.app)?;
        self.backend.launch_app(request)
    }

    /// Inspect the OS or window menu bar hierarchy (`SchedulingClass::Read`).
    pub fn inspect_menu_bar(
        &self,
        window_id: Option<&str>,
    ) -> Result<MenuBarSnapshot, DesktopError> {
        self.backend.inspect_menu_bar(window_id)
    }

    /// Acquire a standalone RAII [`DisplayAwakeHold`] auto-released on `Drop`.
    pub fn acquire_display_awake_hold(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<DisplayAwakeHold, DesktopError> {
        config.validate()?;
        self.backend.acquire_display_awake_hold(config)
    }

    /// Acquire a [`DisplayAwakeHold`] owned by this supervisor instance (auto-dropped when the
    /// supervisor drops or explicitly released via [`Self::release_display_awake_hold`]).
    pub fn hold_display_awake_scoped(
        &mut self,
        config: &DisplayAwakeConfig,
        caller_epoch: Option<u64>,
    ) -> Result<DisplayAwakeHoldSummary, DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        config.validate()?;
        self.active_display_holds.retain(|_, hold| hold.is_active());
        if self.active_display_holds.len() >= MAX_ACTIVE_DISPLAY_AWAKE_HOLDS {
            return Err(DesktopError::CapabilityDenied {
                operation: "hold_display_awake".to_owned(),
                reason: format!(
                    "reached maximum concurrent display-awake hold limit ({MAX_ACTIVE_DISPLAY_AWAKE_HOLDS})"
                ),
            });
        }
        let hold = self.backend.acquire_display_awake_hold(config)?;
        let summary = hold.summary();
        self.active_display_holds
            .insert(summary.hold_id.clone(), hold);
        Ok(summary)
    }

    /// Explicitly release (and drop) a supervisor-owned [`DisplayAwakeHold`] by `hold_id`.
    pub fn release_display_awake_hold(
        &mut self,
        hold_id: &str,
        caller_epoch: Option<u64>,
    ) -> Result<bool, DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        let Some(hold) = self.active_display_holds.remove(hold_id) else {
            return Ok(false);
        };
        hold.release()?;
        Ok(true)
    }

    /// Return summaries of all currently active supervisor-owned display-awake holds.
    pub fn active_display_awake_holds(&self) -> Vec<DisplayAwakeHoldSummary> {
        self.active_display_holds
            .values()
            .filter(|hold| hold.is_active())
            .map(DisplayAwakeHold::summary)
            .collect()
    }

    /// Compute and record a versioned incremental AX delta for `window_id`.
    pub fn observe_ax_delta(
        &mut self,
        window_id: &str,
        baseline: Option<&str>,
    ) -> Result<VersionedAxDelta, DesktopError> {
        let roots = self.backend.ax_tree(window_id)?;
        self.ax_deltas.observe_window(window_id, baseline, roots)
    }

    /// Perform a full read-only desktop observation (`windows`, `front_app`, coordinate-safe
    /// screenshot, and focused/requested window AX dump).
    ///
    /// When `allow_redacted_on_secure == false` (default), fails closed with `SecureInputBlocked`
    /// if secure input or any window's password prompt is active (or cannot be inspected); when
    /// `true`, returns a scrubbed blacked-out frame (`redacted = true`) with
    /// `secure_input_frozen = true`.
    pub fn observe(
        &mut self,
        window_id: Option<&str>,
        display_id: Option<&str>,
        allow_redacted_on_secure: bool,
    ) -> Result<DesktopObservationReport, DesktopError> {
        let mut secure_frozen = false;
        if let Some(reason) = self.detect_capture_secure_reason() {
            if !allow_redacted_on_secure {
                return Err(DesktopError::SecureInputBlocked {
                    operation: "capture_frame".to_owned(),
                    reason,
                });
            }
            secure_frozen = true;
        }
        let windows = self.backend.list_windows()?;
        let front_app = self.backend.front_app()?;
        let chosen_win = window_id
            .map(str::to_owned)
            .or_else(|| front_app.as_ref().and_then(|app| app.window_id.clone()));

        let ax_text = match &chosen_win {
            Some(wid) => {
                let roots = self.backend.ax_tree(wid)?;
                if let Some(sec_node) = roots
                    .iter()
                    .find_map(|root| root.focused_secure_node().or_else(|| root.secure_node()))
                {
                    if !allow_redacted_on_secure {
                        return Err(DesktopError::SecureInputBlocked {
                            operation: "capture_frame".to_owned(),
                            reason: format_secure_node_reason(sec_node, wid),
                        });
                    }
                    secure_frozen = true;
                }
                Some(
                    roots
                        .iter()
                        .map(AxNode::render_ax_text)
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
            }
            None => None,
        };
        // Last, because pointer coordinates refer to the latest screenshot. If a step above failed,
        // the caller never saw this one.
        let screenshot = if allow_redacted_on_secure {
            self.capture_frame_redacted_with_hint(display_id, secure_frozen)?
        } else {
            self.capture_frame(display_id)?
        };

        Ok(DesktopObservationReport {
            owner_epoch: self.owner_epoch,
            user_takeover_active: self.is_user_takeover_active(),
            secure_input_frozen: secure_frozen || screenshot.redacted,
            front_app,
            windows,
            screenshot,
            ax_window_id: chosen_win,
            ax_text,
        })
    }

    /// Verify a post-condition against `window_id`'s live AX tree (`SchedulingClass::Read`).
    pub fn expect(&self, window_id: &str, condition: &ExpectCondition) -> Result<(), DesktopError> {
        let roots = self.backend.ax_tree(window_id)?;
        verify_expect_condition(&roots, condition)
    }

    fn active_or_primary_transform(&mut self) -> Result<CoordinateTransform, DesktopError> {
        if let Some(transform) = self.last_transform {
            return Ok(transform);
        }
        let displays = self.backend.displays()?;
        let primary = displays
            .iter()
            .find(|display| display.is_primary)
            .or_else(|| displays.first())
            .ok_or_else(|| DesktopError::Backend("no active display available".to_owned()))?;
        let transform = CoordinateTransform::for_display_coordinate_safe(primary)?;
        self.last_transform = Some(transform);
        Ok(transform)
    }

    /// Dispatch a pointer gesture (`click`, `double_click`, `move`, `drag`, `scroll`), mapping
    /// model-space screenshot coordinates back to exact native physical & logical coordinates!
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public signature used by other crates"
    )]
    pub fn gesture(
        &mut self,
        window_id: Option<&str>,
        gesture: GestureSpec,
        caller_epoch: Option<u64>,
    ) -> Result<GestureReceipt, DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        self.check_input_target("gesture", window_id)?;
        let transform = self.active_or_primary_transform()?;

        let (mapped_start, mapped_end) = match &gesture {
            GestureSpec::Click { x, y, .. }
            | GestureSpec::DoubleClick { x, y, .. }
            | GestureSpec::Move { x, y }
            | GestureSpec::Scroll { x, y, .. } => (transform.model_to_display_point(*x, *y)?, None),
            GestureSpec::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                ..
            } => (
                transform.model_to_display_point(*from_x, *from_y)?,
                Some(transform.model_to_display_point(*to_x, *to_y)?),
            ),
        };

        self.backend
            .dispatch_gesture(window_id, &gesture, mapped_start, mapped_end)?;

        Ok(GestureReceipt {
            owner_epoch: self.owner_epoch,
            window_id: window_id.map(str::to_owned),
            mapped_start,
            mapped_end,
        })
    }

    /// Validate and dispatch a keychord (`Ctrl+Shift+P`, `Return`, guarding `Alt+F4`).
    ///
    /// Fails closed on active Escape/user takeover (`UserTakeoverActive`) OR secure input / focused
    /// `PasswordText` node (`SecureInputBlocked`)!
    pub fn keys(
        &mut self,
        window_id: Option<&str>,
        chord: &str,
        caller_epoch: Option<u64>,
    ) -> Result<ParsedKeychord, DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        self.check_input_target("keys", window_id)?;
        let parsed = parse_and_validate_keychord(chord, self.config.keychord_policy)?;
        self.backend.dispatch_keychord(window_id, &parsed)?;
        Ok(parsed)
    }

    /// Type text into the focused element, failing closed on user takeover or secure input / `PasswordText`!
    pub fn type_text(
        &mut self,
        window_id: Option<&str>,
        text: &str,
        caller_epoch: Option<u64>,
    ) -> Result<(), DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        self.check_input_target("type", window_id)?;
        self.backend.dispatch_type_text(window_id, text)
    }

    /// Paste text into the focused element, failing closed on user takeover or secure input / `PasswordText`!
    pub fn paste(
        &mut self,
        window_id: Option<&str>,
        text: &str,
        caller_epoch: Option<u64>,
    ) -> Result<(), DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        self.check_input_target("paste", window_id)?;
        self.backend.dispatch_paste(window_id, text)
    }

    /// Targeted AX element action by AX `ref` or human-readable `title`/`intent`, with `dry_run`
    /// support and optional immediate `expect` post-condition verification!
    ///
    /// Every non-`dry_run` action (`press`, `type`, `set_value`) fails closed on user/Escape
    /// takeover (`UserTakeoverActive`), active OS secure input or a focused `PasswordText` node
    /// (`SecureInputBlocked`), unlisted target windows (`WindowNotFound`), or targeting a
    /// `PasswordText` / `is_secure` node directly.
    pub fn act(
        &mut self,
        req: DesktopActRequest,
        caller_epoch: Option<u64>,
    ) -> Result<DesktopActOutcome, DesktopError> {
        if !req.dry_run {
            self.check_mutation_lease(caller_epoch)?;
            self.check_input_target("act", Some(&req.window_id))?;
        }

        let roots = self.backend.ax_tree(&req.window_id)?;
        let target_node = resolve_act_candidate(&roots, &req.target).ok_or_else(|| {
            DesktopError::AxRefNotFound {
                ax_ref: req.target.clone(),
            }
        })?;

        // Never allow typing, setting value, or pressing into a `PasswordText` / `is_secure` field!
        if !req.dry_run && (target_node.role.is_password() || target_node.is_secure) {
            return Err(DesktopError::SecureInputBlocked {
                operation: "act".to_owned(),
                reason: format!(
                    "target AX node `{}` is a protected password/secure entry field",
                    target_node.ax_ref
                ),
            });
        }

        let (action_name, payload) = if let Some(val) = &req.set_value {
            ("set_value", Some(val.as_str()))
        } else if let Some(txt) = &req.type_text {
            ("type", Some(txt.as_str()))
        } else {
            ("press", None)
        };

        let resolved_ref = target_node.ax_ref.clone();
        let role = target_node.role.clone();
        let title = target_node.title.clone();

        if req.dry_run {
            return Ok(DesktopActOutcome {
                window_id: req.window_id,
                resolved_ref,
                role,
                title,
                performed_action: action_name.to_owned(),
                dry_run: true,
                expect_verified: false,
            });
        }

        self.backend
            .perform_ax_action(&req.window_id, &resolved_ref, action_name, payload)?;

        let mut expect_verified = false;
        if let Some(cond) = &req.expect {
            let post_roots = self.backend.ax_tree(&req.window_id)?;
            verify_expect_condition(&post_roots, cond)?;
            expect_verified = true;
        }

        Ok(DesktopActOutcome {
            window_id: req.window_id,
            resolved_ref,
            role,
            title,
            performed_action: action_name.to_owned(),
            dry_run: false,
            expect_verified,
        })
    }
}

pub(super) fn redact_secure_ax_node(node: &mut AxNode) {
    if node.role.is_password() || node.is_secure {
        node.value = Some("[REDACTED]".to_owned());
    }
    for child in &mut node.children {
        redact_secure_ax_node(child);
    }
}

fn format_secure_node_reason(sec_node: &AxNode, window_id: &str) -> String {
    let state = if sec_node.focused {
        "focused"
    } else {
        "visible"
    };
    format!(
        "{state} AX node `{}` (role=`{}`, is_secure={}) in window `{window_id}` is a protected credential/password field",
        sec_node.ax_ref,
        sec_node.role.as_str(),
        sec_node.is_secure,
    )
}
