//! Instance-scoped `DesktopSupervisor<B: DesktopBackend>` enforcing zero ambient singletons (§6.2),
//! coordinate-safe `<= 1280x896` bidirectional pointer scaling, incremental `AxDeltaTracker`,
//! secure-input / `PasswordText` fail-closed freeze, user-takeover turn-owner lease fencing,
//! and OMS Slot 3 `Tool` (`DesktopTool`, `DesktopObserveTool`, `DesktopActTool`) capability gating.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, ResourceHandleId, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    ax_delta::{AxDeltaTracker, VersionedAxDelta},
    coords::{
        COORDINATE_SAFE_MAX_CAPTURE_HEIGHT, COORDINATE_SAFE_MAX_CAPTURE_WIDTH, CoordinateTransform,
        DisplayMappedPoint, downscale_rgba_frame,
    },
    keys::{
        CallChainStep, GestureSpec, KeychordPolicy, Modifiers, MouseButton, ParsedKeychord,
        is_read_only_call_chain, parse_and_validate_keychord,
    },
    types::{
        AxNode, AxRole, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow, FeatureCaps,
        FrontApp, normalize_ax_ref,
    },
};

/// Canonical unified computer-use tool identifier.
pub const DESKTOP_TOOL_ID: &str = "desktop";

/// Strictly read-only desktop observation tool identifier (`SchedulingClass::Read`).
pub const DESKTOP_OBSERVE_TOOL_ID: &str = "desktop_observe";

/// Strictly mutating desktop action tool identifier (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`).
pub const DESKTOP_ACT_TOOL_ID: &str = "desktop_act";

/// Opaque capability handle authorizing read-only desktop observation (`observe`, `list_windows`, `ax_delta`, read-only `call`).
pub const DESKTOP_OBSERVE_CAPABILITY_HANDLE: &str = "desktop-observe";

/// Opaque capability handle authorizing mutating desktop control (`act`, `gesture`, `keys`, `type`, `paste`, mutating `call`).
pub const DESKTOP_ACT_CAPABILITY_HANDLE: &str = "desktop-act";

/// Pure-Rust N-API-free backend interface implemented by OS backends and [`crate::VirtualLinuxDesktopBackend`].
pub trait DesktopBackend: Send + Sync {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError>;
    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError>;
    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError>;
    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError>;
    fn secure_input_active(&self) -> bool;
    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError>;
    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError>;
    fn dispatch_gesture(
        &mut self,
        window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError>;
    fn dispatch_keychord(
        &mut self,
        window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError>;
    fn dispatch_type_text(
        &mut self,
        window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError>;
    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError>;
    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError>;
}

/// Configuration for [`DesktopSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSupervisorConfig {
    /// Policy governing destructive keychords such as `Alt+F4` and `Meta+Q`.
    pub keychord_policy: KeychordPolicy,
    /// Require an explicit `desktop-observe` / `desktop-act` capability grant when `granted_capabilities` is empty.
    /// Defaults to `false` for ergonomic direct library calls while ALWAYS enforcing non-empty OMS `ToolInvocation` grants
    /// AND enforcing `require_explicit_act_capability` on RPC/tool invocations!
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

/// Post-action assertion checked against the window's live AX tree after `act` (or standalone `expect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExpectCondition {
    /// Any node in the window has a `title` or `value` containing `substring` (case-insensitive).
    TextContains { substring: String },
    /// Specific `ax_ref` exists in the window's AX tree.
    NodePresent { ax_ref: String },
    /// Specific `ax_ref` holds focus (`focused == true`).
    NodeFocused { ax_ref: String },
    /// Specific `ax_ref` has exact `value`.
    ValueEquals { ax_ref: String, expected: String },
    /// Any node with `role` exists in the window's AX tree (e.g. `modal_dialog`).
    RolePresent { role: AxRole },
}

impl ExpectCondition {
    pub fn describe(&self) -> String {
        match self {
            Self::TextContains { substring } => format!("text_contains({substring:?})"),
            Self::NodePresent { ax_ref } => format!("node_present({ax_ref})"),
            Self::NodeFocused { ax_ref } => format!("node_focused({ax_ref})"),
            Self::ValueEquals { ax_ref, expected } => {
                format!("value_equals({ax_ref}, {expected:?})")
            }
            Self::RolePresent { role } => format!("role_present({})", role.as_str()),
        }
    }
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
#[derive(Debug)]
pub struct DesktopSupervisor<B: DesktopBackend> {
    backend: B,
    config: DesktopSupervisorConfig,
    ax_deltas: AxDeltaTracker,
    last_transform: Option<CoordinateTransform>,
    owner_epoch: u64,
    user_takeover_active: bool,
    takeover_epoch: Option<u64>,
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
        }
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

    /// True while physical user takeover is active, fencing out all mutating agent actions.
    pub fn is_user_takeover_active(&self) -> bool {
        self.user_takeover_active
    }

    /// Latest coordinate-safe transform established by `capture_frame` / `observe`.
    pub fn last_transform(&self) -> Option<CoordinateTransform> {
        self.last_transform
    }

    /// Trigger immediate user takeover!
    ///
    /// Any in-flight or subsequent mutating agent call (`act`, `gesture`, `keys`, `type_text`,
    /// `paste`, or mutating `call` chain) immediately aborts fail-closed with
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
        if new_owner_epoch <= self.owner_epoch {
            return Err(DesktopError::StaleOwnerLease {
                expected_epoch: self.owner_epoch + 1,
                actual_epoch: new_owner_epoch,
            });
        }
        self.owner_epoch = new_owner_epoch;
        self.user_takeover_active = false;
        self.takeover_epoch = None;
        Ok(self.owner_epoch)
    }

    /// Verify turn-owner lease & user-takeover fence prior to any desktop mutation.
    fn check_mutation_lease(&self, caller_epoch: Option<u64>) -> Result<(), DesktopError> {
        let req_epoch = caller_epoch.unwrap_or(self.owner_epoch);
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

    /// Detect whether OS secure-input is active OR any focused `AxNode` in the focused/target window
    /// has `role == AxRole::PasswordText` or `is_secure == true`.
    ///
    /// Also returns a reason when the backend cannot list the windows or read the accessibility tree
    /// of the focused/target window, because a focused password field would then go unnoticed.
    pub fn detect_secure_input_reason(&self, target_window_id: Option<&str>) -> Option<String> {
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
            if should_check {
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
                        return Some(format!(
                            "focused AX node `{}` (role=`{}`, is_secure={}) in window `{}` is a protected credential/password field",
                            sec_node.ax_ref,
                            sec_node.role.as_str(),
                            sec_node.is_secure,
                            win.id
                        ));
                    }
                }
            }
        }
        None
    }

    fn check_secure_input_freeze(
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

    // ========================================================================
    // Read-Only Inspection Operations (`SchedulingClass::Read`)
    // ========================================================================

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

    /// Compute and record a versioned incremental AX delta for `window_id`.
    pub fn observe_ax_delta(
        &mut self,
        window_id: &str,
        baseline: Option<&str>,
    ) -> Result<VersionedAxDelta, DesktopError> {
        let roots = self.backend.ax_tree(window_id)?;
        self.ax_deltas.observe_window(window_id, baseline, roots)
    }

    /// Capture an unredacted coordinate-safe (`<= 1280x896`) screenshot.
    ///
    /// **Mandatory Security Invariant**: Fails closed with [`DesktopError::SecureInputBlocked`]
    /// whenever `backend.secure_input_active()` is true OR any focused `AxNode` is `PasswordText` / `is_secure`,
    /// or when the backend cannot tell!
    pub fn capture_frame(
        &mut self,
        display_id: Option<&str>,
    ) -> Result<DesktopScreenshot, DesktopError> {
        self.check_secure_input_freeze("capture_frame", None)?;
        self.capture_frame_internal(display_id, false)
    }

    /// Capture a coordinate-safe (`<= 1280x896`) screenshot that automatically scrubs/blacks out
    /// the entire pixel buffer (`redacted = true`) if secure input or a `PasswordText` prompt is active.
    pub fn capture_frame_redacted(
        &mut self,
        display_id: Option<&str>,
    ) -> Result<DesktopScreenshot, DesktopError> {
        let redact = self.detect_secure_input_reason(None).is_some();
        self.capture_frame_internal(display_id, redact)
    }

    fn capture_frame_internal(
        &mut self,
        display_id: Option<&str>,
        redact_pixels: bool,
    ) -> Result<DesktopScreenshot, DesktopError> {
        let (display, raw_frame) = self.backend.capture_raw_frame(display_id)?;
        let transform = CoordinateTransform::for_display_coordinate_safe(&display)?;

        let scaled_frame = if redact_pixels {
            let mut scrubbed = CapturedFrame::solid(
                transform.model_width,
                transform.model_height,
                [0, 0, 0, 255],
            )?;
            scrubbed.redacted = true;
            scrubbed
        } else {
            downscale_rgba_frame(&raw_frame, &transform)?
        };

        let png_bytes = scaled_frame.encode_png()?;
        let mut hasher = Sha256::new();
        hasher.update(&png_bytes);
        let sha256_hex = hex_encode(&hasher.finalize());
        let png_base64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);

        self.last_transform = Some(transform);

        Ok(DesktopScreenshot {
            display_id: display.id,
            native_width: transform.native_pixel_width,
            native_height: transform.native_pixel_height,
            model_width: transform.model_width,
            model_height: transform.model_height,
            dpi_scale: transform.dpi_scale,
            coordinate_safe: transform.model_width <= COORDINATE_SAFE_MAX_CAPTURE_WIDTH
                && transform.model_height <= COORDINATE_SAFE_MAX_CAPTURE_HEIGHT,
            redacted: scaled_frame.redacted,
            media_type: "image/png".to_owned(),
            png_byte_size: png_bytes.len(),
            sha256_hex,
            png_base64,
            transform,
        })
    }

    /// Perform a full read-only desktop observation (`windows`, `front_app`, coordinate-safe
    /// screenshot, and focused/requested window AX dump).
    ///
    /// When `allow_redacted_on_secure == false` (default), fails closed with `SecureInputBlocked`
    /// if a password prompt or secure input is active; when `true`, returns a scrubbed blacked-out frame (`redacted = true`).
    pub fn observe(
        &mut self,
        window_id: Option<&str>,
        display_id: Option<&str>,
        allow_redacted_on_secure: bool,
    ) -> Result<DesktopObservationReport, DesktopError> {
        let secure_frozen = self.detect_secure_input_reason(window_id).is_some();
        let screenshot = if allow_redacted_on_secure {
            self.capture_frame_redacted(display_id)?
        } else {
            self.capture_frame(display_id)?
        };

        let windows = self.backend.list_windows()?;
        let front_app = self.backend.front_app()?;
        let chosen_win = window_id
            .map(str::to_owned)
            .or_else(|| front_app.as_ref().and_then(|app| app.window_id.clone()));

        let ax_text = match &chosen_win {
            Some(wid) => {
                let roots = self.backend.ax_tree(wid)?;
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

        Ok(DesktopObservationReport {
            owner_epoch: self.owner_epoch,
            user_takeover_active: self.user_takeover_active,
            secure_input_frozen: secure_frozen,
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

    // ========================================================================
    // Mutating Control Operations (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`)
    // ========================================================================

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
        self.check_secure_input_freeze("gesture", window_id)?;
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
    /// Fails closed on active user takeover (`UserTakeoverActive`) OR secure input / focused
    /// `PasswordText` node (`SecureInputBlocked`)!
    pub fn keys(
        &mut self,
        window_id: Option<&str>,
        chord: &str,
        caller_epoch: Option<u64>,
    ) -> Result<ParsedKeychord, DesktopError> {
        self.check_mutation_lease(caller_epoch)?;
        self.check_secure_input_freeze("keys", window_id)?;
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
        self.check_secure_input_freeze("type", window_id)?;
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
        self.check_secure_input_freeze("paste", window_id)?;
        self.backend.dispatch_paste(window_id, text)
    }

    /// Targeted AX element action by AX `ref` or human-readable `title`/`intent`, with `dry_run`
    /// support and optional immediate `expect` post-condition verification!
    pub fn act(
        &mut self,
        req: DesktopActRequest,
        caller_epoch: Option<u64>,
    ) -> Result<DesktopActOutcome, DesktopError> {
        if !req.dry_run {
            self.check_mutation_lease(caller_epoch)?;
            if req.type_text.is_some() || req.set_value.is_some() {
                self.check_secure_input_freeze("act", Some(&req.window_id))?;
            }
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

    /// Execute a 1- or 2-step computer-use `call` chain (`desktop.windows()`, `desktop.window(id).observe()`,
    /// `desktop.window(id).axDelta()`, `desktop.window(id).click(x, y)`, `desktop.ref(e3).perform("press")`, etc.).
    pub fn execute_call_chain(
        &mut self,
        chain: &[CallChainStep],
        caller_epoch: Option<u64>,
    ) -> Result<Value, DesktopError> {
        let is_read_only = is_read_only_call_chain(chain)?;
        if !is_read_only {
            self.check_mutation_lease(caller_epoch)?;
        }

        let Some((root, hops)) = chain.split_first() else {
            return Err(DesktopError::InvalidCallChain {
                message: "action `call` requires a non-empty `chain`".to_owned(),
            });
        };
        let Some(step) = hops.first() else {
            return match root.method.as_str() {
                "capabilities" | "features" => {
                    serde_json::to_value(self.feature_caps()?).map_err(map_serde_err)
                }
                "displays" => serde_json::to_value(self.displays()?).map_err(map_serde_err),
                "windows" | "list_windows" => {
                    serde_json::to_value(self.list_windows()?).map_err(map_serde_err)
                }
                "frontApp" | "front_app" | "focusedWindow" => {
                    serde_json::to_value(self.front_app()?).map_err(map_serde_err)
                }
                "screenshot" => {
                    serde_json::to_value(self.capture_frame(None)?).map_err(map_serde_err)
                }
                "observe" => {
                    serde_json::to_value(self.observe(None, None, false)?).map_err(map_serde_err)
                }
                "click" => {
                    let (x, y) = extract_xy_args(&root.args)?;
                    let receipt = self.gesture(
                        None,
                        GestureSpec::Click {
                            x,
                            y,
                            button: MouseButton::Left,
                            modifiers: Modifiers::default(),
                        },
                        caller_epoch,
                    )?;
                    serde_json::to_value(receipt).map_err(map_serde_err)
                }
                "press" | "keys" => {
                    let chord = extract_str_arg(&root.args, 0, "keychord")?;
                    let parsed = self.keys(None, chord, caller_epoch)?;
                    serde_json::to_value(parsed).map_err(map_serde_err)
                }
                "type" => {
                    let text = extract_str_arg(&root.args, 0, "text")?;
                    self.type_text(None, text, caller_epoch)?;
                    Ok(json!({ "typed": text.chars().count() }))
                }
                "paste" => {
                    let text = extract_str_arg(&root.args, 0, "text")?;
                    self.paste(None, text, caller_epoch)?;
                    Ok(json!({ "pasted": text.chars().count() }))
                }
                other => Err(DesktopError::InvalidCallChain {
                    message: format!("unhandled root call method `{other}`"),
                }),
            };
        };

        match root.method.as_str() {
            "window" => {
                let win_id = extract_str_arg(&root.args, 0, "window_id")?;
                match step.method.as_str() {
                    "observe" => serde_json::to_value(self.observe(Some(win_id), None, false)?)
                        .map_err(map_serde_err),
                    "ax" => {
                        let mut roots = self.ax_tree(win_id)?;
                        for root in &mut roots {
                            redact_secure_ax_node(root);
                        }
                        let text = roots
                            .iter()
                            .map(AxNode::render_ax_text)
                            .collect::<Vec<_>>()
                            .join("\n");
                        Ok(json!({ "window_id": win_id, "ax_text": text, "roots": roots }))
                    }
                    "axDelta" | "ax_delta" => {
                        let baseline = step.args.first().and_then(Value::as_str);
                        let delta = self.observe_ax_delta(win_id, baseline)?;
                        serde_json::to_value(delta).map_err(map_serde_err)
                    }
                    "screenshot" => {
                        serde_json::to_value(self.capture_frame(None)?).map_err(map_serde_err)
                    }
                    "click" => {
                        let (x, y) = extract_xy_args(&step.args)?;
                        let receipt = self.gesture(
                            Some(win_id),
                            GestureSpec::Click {
                                x,
                                y,
                                button: MouseButton::Left,
                                modifiers: Modifiers::default(),
                            },
                            caller_epoch,
                        )?;
                        serde_json::to_value(receipt).map_err(map_serde_err)
                    }
                    "press" => {
                        let chord = extract_str_arg(&step.args, 0, "keychord")?;
                        let parsed = self.keys(Some(win_id), chord, caller_epoch)?;
                        serde_json::to_value(parsed).map_err(map_serde_err)
                    }
                    "type" => {
                        let text = extract_str_arg(&step.args, 0, "text")?;
                        self.type_text(Some(win_id), text, caller_epoch)?;
                        Ok(json!({ "window_id": win_id, "typed": text.chars().count() }))
                    }
                    "paste" => {
                        let text = extract_str_arg(&step.args, 0, "text")?;
                        self.paste(Some(win_id), text, caller_epoch)?;
                        Ok(json!({ "window_id": win_id, "pasted": text.chars().count() }))
                    }
                    other => Err(DesktopError::InvalidCallChain {
                        message: format!("unhandled window handle method `{other}`"),
                    }),
                }
            }
            "display" => {
                let disp_id = extract_str_arg(&root.args, 0, "display_id")?;
                match step.method.as_str() {
                    "screenshot" | "captureScoped" => {
                        serde_json::to_value(self.capture_frame(Some(disp_id))?)
                            .map_err(map_serde_err)
                    }
                    "observe" => serde_json::to_value(self.observe(None, Some(disp_id), false)?)
                        .map_err(map_serde_err),
                    other => Err(DesktopError::InvalidCallChain {
                        message: format!("unhandled display handle method `{other}`"),
                    }),
                }
            }
            "ref" => {
                let raw_ref = extract_str_arg(&root.args, 0, "ax_ref")?;
                let norm_ref = normalize_ax_ref(raw_ref);
                let (win_id, node) = self.find_node_across_windows(&norm_ref)?;
                match step.method.as_str() {
                    "value" => {
                        let val = if node.role.is_password() || node.is_secure {
                            node.value.as_ref().map(|_| "[REDACTED]".to_owned())
                        } else {
                            node.value.clone()
                        };
                        Ok(json!({ "window_id": win_id, "ref": norm_ref, "value": val }))
                    }
                    "bounds" => {
                        Ok(json!({ "window_id": win_id, "ref": norm_ref, "bounds": node.bounds }))
                    }
                    "actions" => {
                        Ok(json!({ "window_id": win_id, "ref": norm_ref, "actions": node.actions }))
                    }
                    "press" | "click" | "perform" => {
                        let outcome = self.act(
                            DesktopActRequest {
                                window_id: win_id,
                                target: norm_ref,
                                type_text: None,
                                set_value: None,
                                dry_run: false,
                                expect: None,
                            },
                            caller_epoch,
                        )?;
                        serde_json::to_value(outcome).map_err(map_serde_err)
                    }
                    "setValue" | "set_value" => {
                        let new_val = extract_str_arg(&step.args, 0, "value")?.to_owned();
                        let outcome = self.act(
                            DesktopActRequest {
                                window_id: win_id,
                                target: norm_ref,
                                type_text: None,
                                set_value: Some(new_val),
                                dry_run: false,
                                expect: None,
                            },
                            caller_epoch,
                        )?;
                        serde_json::to_value(outcome).map_err(map_serde_err)
                    }
                    other => Err(DesktopError::InvalidCallChain {
                        message: format!("unhandled ref handle method `{other}`"),
                    }),
                }
            }
            other => Err(DesktopError::InvalidCallChain {
                message: format!("unsupported handle root `{other}`"),
            }),
        }
    }

    fn find_node_across_windows(&self, target_ref: &str) -> Result<(String, AxNode), DesktopError> {
        for win in self.backend.list_windows()? {
            if let Ok(roots) = self.backend.ax_tree(&win.id) {
                for root in &roots {
                    if let Some(found) = root.find_by_ref(target_ref) {
                        return Ok((win.id.clone(), found.clone()));
                    }
                }
            }
        }
        Err(DesktopError::AxRefNotFound {
            ax_ref: target_ref.to_owned(),
        })
    }
}

fn redact_secure_ax_node(node: &mut AxNode) {
    if node.role.is_password() || node.is_secure {
        node.value = Some("[REDACTED]".to_owned());
    }
    for child in &mut node.children {
        redact_secure_ax_node(child);
    }
}

fn resolve_act_candidate<'a>(roots: &'a [AxNode], target: &str) -> Option<&'a AxNode> {
    fn find_matching<'a>(
        node: &'a AxNode,
        needle: &str,
        require_interactive: bool,
    ) -> Option<&'a AxNode> {
        let interactive_ok =
            !require_interactive || node.role.is_interactive() || !node.actions.is_empty();
        if interactive_ok {
            let title_match = node
                .title
                .as_deref()
                .is_some_and(|title| title.to_ascii_lowercase().contains(needle));
            let desc_match = node
                .description
                .as_deref()
                .is_some_and(|description| description.to_ascii_lowercase().contains(needle));
            if title_match || desc_match {
                return Some(node);
            }
        }
        for child in &node.children {
            if let Some(found) = find_matching(child, needle, require_interactive) {
                return Some(found);
            }
        }
        None
    }

    let norm_ref = normalize_ax_ref(target);
    // 1. Exact `ax_ref` match
    for root in roots {
        if let Some(exact) = root.find_by_ref(&norm_ref) {
            return Some(exact);
        }
    }

    // 2. Case-insensitive title/description match on interactive controls first, then any node
    let needle = target.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }

    for root in roots {
        if let Some(found) = find_matching(root, &needle, true) {
            return Some(found);
        }
    }
    for root in roots {
        if let Some(found) = find_matching(root, &needle, false) {
            return Some(found);
        }
    }
    None
}

fn verify_expect_condition(
    roots: &[AxNode],
    condition: &ExpectCondition,
) -> Result<(), DesktopError> {
    fn any_node(roots: &[AxNode], pred: &dyn Fn(&AxNode) -> bool) -> bool {
        fn walk(node: &AxNode, pred: &dyn Fn(&AxNode) -> bool) -> bool {
            if pred(node) {
                return true;
            }
            node.children.iter().any(|child| walk(child, pred))
        }
        roots.iter().any(|root| walk(root, pred))
    }

    match condition {
        ExpectCondition::TextContains { substring } => {
            let needle = substring.to_ascii_lowercase();
            let ok = any_node(roots, &|node| {
                node.title
                    .as_deref()
                    .is_some_and(|title| title.to_ascii_lowercase().contains(&needle))
                    || (!node.role.is_password()
                        && !node.is_secure
                        && node
                            .value
                            .as_deref()
                            .is_some_and(|value| value.to_ascii_lowercase().contains(&needle)))
            });
            if ok {
                Ok(())
            } else {
                Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("no AX node title or value contained `{substring}`"),
                })
            }
        }
        ExpectCondition::NodePresent { ax_ref } => {
            let ok = roots.iter().any(|root| root.find_by_ref(ax_ref).is_some());
            if ok {
                Ok(())
            } else {
                Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` not present in window"),
                })
            }
        }
        ExpectCondition::NodeFocused { ax_ref } => {
            let found = roots.iter().find_map(|root| root.find_by_ref(ax_ref));
            match found {
                Some(node) if node.focused => Ok(()),
                Some(_) => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` exists but is not focused"),
                }),
                None => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` not found"),
                }),
            }
        }
        ExpectCondition::ValueEquals { ax_ref, expected } => {
            let found = roots.iter().find_map(|root| root.find_by_ref(ax_ref));
            match found {
                Some(node) if node.role.is_password() || node.is_secure => {
                    Err(DesktopError::SecureInputBlocked {
                        operation: "expect.value_equals".to_owned(),
                        reason: format!(
                            "AX ref `{ax_ref}` is a protected password/secure entry field"
                        ),
                    })
                }
                Some(node) if node.value.as_deref() == Some(expected.as_str()) => Ok(()),
                Some(node) => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!(
                        "AX ref `{ax_ref}` value was {:?}, expected {expected:?}",
                        node.value
                    ),
                }),
                None => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` not found"),
                }),
            }
        }
        ExpectCondition::RolePresent { role } => {
            let ok = any_node(roots, &|n| &n.role == role);
            if ok {
                Ok(())
            } else {
                Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("no AX node with role `{}` present", role.as_str()),
                })
            }
        }
    }
}

fn extract_str_arg<'a>(args: &'a [Value], idx: usize, name: &str) -> Result<&'a str, DesktopError> {
    args.get(idx)
        .and_then(Value::as_str)
        .ok_or_else(|| DesktopError::InvalidCallChain {
            message: format!("expected string argument `{name}` at index {idx}"),
        })
}

fn extract_xy_args(args: &[Value]) -> Result<(f64, f64), DesktopError> {
    let x = args
        .first()
        .and_then(Value::as_f64)
        .ok_or_else(|| DesktopError::InvalidCallChain {
            message: "expected numeric `x` coordinate at index 0".to_owned(),
        })?;
    let y = args
        .get(1)
        .and_then(Value::as_f64)
        .ok_or_else(|| DesktopError::InvalidCallChain {
            message: "expected numeric `y` coordinate at index 1".to_owned(),
        })?;
    Ok((x, y))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly to map_err, which hands over the error by value"
)]
fn map_serde_err(error: serde_json::Error) -> DesktopError {
    DesktopError::Backend(format!("JSON serialization failed: {error}"))
}

#[expect(
    clippy::indexing_slicing,
    reason = "a nibble is at most 15 and HEX has 16 entries"
)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// OMS Slot 3 (`oms_sdk::Tool`) Classification & Implementations
// ============================================================================

/// High-level desktop tool operation discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopActionKind {
    Capabilities,
    ListWindows,
    FrontApp,
    Observe,
    AxDelta,
    Expect,
    Call,
    Gesture,
    Keys,
    Type,
    Paste,
    Act,
}

/// Authority classification strictly separating read-only `observe` (`SchedulingClass::Read`)
/// from mutating `act` (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopActionAuthority {
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub is_read_only: bool,
    pub required_handle: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopToolInput {
    action: DesktopActionKind,
    #[serde(default)]
    window_id: Option<String>,
    #[serde(default)]
    display_id: Option<String>,
    #[serde(default)]
    baseline: Option<String>,
    #[serde(default)]
    allow_redacted_on_secure: Option<bool>,
    #[serde(default)]
    chain: Option<Vec<CallChainStep>>,
    #[serde(default)]
    gesture: Option<GestureSpec>,
    #[serde(default)]
    chord: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    set_value: Option<String>,
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    expect: Option<ExpectCondition>,
    #[serde(default)]
    owner_epoch: Option<u64>,
}

/// Classify a JSON tool invocation payload into read-only (`SchedulingClass::Read`) vs
/// mutating (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`) authority.
pub fn classify_desktop_invocation(args: &Value) -> Result<DesktopActionAuthority, DesktopError> {
    let parsed: DesktopToolInput =
        serde_json::from_value(args.clone()).map_err(|error| DesktopError::InvalidCallChain {
            message: format!("invalid desktop tool arguments: {error}"),
        })?;
    classify_parsed_input(&parsed)
}

fn classify_parsed_input(input: &DesktopToolInput) -> Result<DesktopActionAuthority, DesktopError> {
    let is_read_only = match input.action {
        DesktopActionKind::Capabilities
        | DesktopActionKind::ListWindows
        | DesktopActionKind::FrontApp
        | DesktopActionKind::Observe
        | DesktopActionKind::AxDelta
        | DesktopActionKind::Expect => true,
        DesktopActionKind::Act => input.dry_run.unwrap_or(false),
        DesktopActionKind::Call => {
            let chain = input
                .chain
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "action `call` requires a `chain` array".to_owned(),
                })?;
            is_read_only_call_chain(chain)?
        }
        DesktopActionKind::Gesture
        | DesktopActionKind::Keys
        | DesktopActionKind::Type
        | DesktopActionKind::Paste => false,
    };

    if is_read_only {
        Ok(DesktopActionAuthority {
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            is_read_only: true,
            required_handle: DESKTOP_OBSERVE_CAPABILITY_HANDLE,
        })
    } else {
        Ok(DesktopActionAuthority {
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::Critical,
            is_read_only: false,
            required_handle: DESKTOP_ACT_CAPABILITY_HANDLE,
        })
    }
}

fn has_program_handle(granted: &[CapabilitySpec], handle: &str) -> bool {
    granted.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles
            .iter()
            .any(|program| program.as_str() == handle),
        CapabilitySpec::Delegate { delegatable, .. } => has_program_handle(delegatable, handle),
        _ => false,
    })
}

fn check_invocation_capability(
    authority: DesktopActionAuthority,
    granted: &[CapabilitySpec],
    require_when_empty: bool,
) -> Result<(), DesktopError> {
    if granted.is_empty() && !require_when_empty {
        return Ok(());
    }

    if authority.is_read_only {
        // Either `desktop-observe` or superset `desktop-act` authorizes read-only inspection.
        if has_program_handle(granted, DESKTOP_OBSERVE_CAPABILITY_HANDLE)
            || has_program_handle(granted, DESKTOP_ACT_CAPABILITY_HANDLE)
        {
            return Ok(());
        }
        return Err(DesktopError::CapabilityDenied {
            operation: "desktop.observe".to_owned(),
            reason: format!(
                "read-only desktop inspection requires `{DESKTOP_OBSERVE_CAPABILITY_HANDLE}` capability grant"
            ),
        });
    }

    if has_program_handle(granted, DESKTOP_ACT_CAPABILITY_HANDLE) {
        return Ok(());
    }
    Err(DesktopError::CapabilityDenied {
        operation: "desktop.act".to_owned(),
        reason: format!(
            "mutating desktop control requires explicit `{DESKTOP_ACT_CAPABILITY_HANDLE}` capability grant (`SchedulingClass::Exec`, `ApprovalSeverity::Critical`); caller only holds read-only observation authority"
        ),
    })
}

fn execute_desktop_input<B: DesktopBackend>(
    sup: &mut DesktopSupervisor<B>,
    input: DesktopToolInput,
) -> Result<ToolOutput, DesktopError> {
    match input.action {
        DesktopActionKind::Capabilities => {
            let caps = sup.feature_caps()?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Desktop backend `{}` (displays={}, scale={}, secure_input={})",
                        caps.backend, caps.display_count, caps.dpi_scale, caps.secure_input
                    ),
                }],
                details_json: serde_json::to_value(&caps).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::ListWindows => {
            let windows = sup.list_windows()?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Active windows: {}", windows.len()),
                }],
                details_json: json!({ "windows": windows }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::FrontApp => {
            let front = sup.front_app()?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Front app: {:?}", front.as_ref().map(|info| &info.app)),
                }],
                details_json: json!({ "front_app": front }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Observe => {
            let report = sup.observe(
                input.window_id.as_deref(),
                input.display_id.as_deref(),
                input.allow_redacted_on_secure.unwrap_or(false),
            )?;
            let mut blocks = vec![ContentBlock::Text {
                text: format!(
                    "Observed desktop ({}x{} -> {}x{}, windows={}, takeover={})",
                    report.screenshot.native_width,
                    report.screenshot.native_height,
                    report.screenshot.model_width,
                    report.screenshot.model_height,
                    report.windows.len(),
                    report.user_takeover_active
                ),
            }];
            if report.screenshot.redacted {
                blocks.push(ContentBlock::Redacted {
                    reason: "secure input / password prompt active; screenshot pixels scrubbed"
                        .to_owned(),
                    digest: None,
                });
            }
            Ok(ToolOutput {
                content_blocks: blocks,
                details_json: serde_json::to_value(&report).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::AxDelta => {
            let wid = input
                .window_id
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`ax_delta` requires `window_id`".to_owned(),
                })?;
            let delta = sup.observe_ax_delta(wid, input.baseline.as_deref())?;
            let summary = delta.delta.render_compact_summary();
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text: summary }],
                details_json: serde_json::to_value(&delta).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Expect => {
            let wid = input
                .window_id
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`expect` requires `window_id`".to_owned(),
                })?;
            let cond = input
                .expect
                .as_ref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`expect` action requires an `expect` condition object".to_owned(),
                })?;
            sup.expect(wid, cond)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Verified expect condition: {}", cond.describe()),
                }],
                details_json: json!({ "verified": true, "condition": cond }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Call => {
            let chain = input
                .chain
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`call` requires `chain`".to_owned(),
                })?;
            let val = sup.execute_call_chain(chain, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Executed desktop call chain ({} step(s))", chain.len()),
                }],
                details_json: val,
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Gesture => {
            let gesture = input
                .gesture
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`gesture` action requires `gesture` object".to_owned(),
                })?;
            let receipt = sup.gesture(input.window_id.as_deref(), gesture, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Dispatched gesture -> native pixel ({:.1}, {:.1})",
                        receipt.mapped_start.native_pixel_x, receipt.mapped_start.native_pixel_y
                    ),
                }],
                details_json: serde_json::to_value(&receipt).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Keys => {
            let chord = input
                .chord
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidKeychord {
                    message: "`keys` action requires `chord` string".to_owned(),
                })?;
            let parsed = sup.keys(input.window_id.as_deref(), chord, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Dispatched keychord `{}`", parsed.raw),
                }],
                details_json: serde_json::to_value(&parsed).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Type => {
            let txt = input
                .text
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`type` action requires `text` string".to_owned(),
                })?;
            sup.type_text(input.window_id.as_deref(), txt, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Typed {} character(s)", txt.chars().count()),
                }],
                details_json: json!({ "typed_chars": txt.chars().count() }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Paste => {
            let txt = input
                .text
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`paste` action requires `text` string".to_owned(),
                })?;
            sup.paste(input.window_id.as_deref(), txt, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Pasted {} character(s)", txt.chars().count()),
                }],
                details_json: json!({ "pasted_chars": txt.chars().count() }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Act => {
            let wid = input
                .window_id
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`act` action requires `window_id`".to_owned(),
                })?;
            let target = input.target.ok_or_else(|| DesktopError::InvalidCallChain {
                message: "`act` action requires `target` AX ref or control title".to_owned(),
            })?;
            let outcome = sup.act(
                DesktopActRequest {
                    window_id: wid,
                    target,
                    type_text: input.text,
                    set_value: input.set_value,
                    dry_run: input.dry_run.unwrap_or(false),
                    expect: input.expect,
                },
                input.owner_epoch,
            )?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Act `{}` on [ref={}] (dry_run={}, expect_verified={})",
                        outcome.performed_action,
                        outcome.resolved_ref,
                        outcome.dry_run,
                        outcome.expect_verified
                    ),
                }],
                details_json: serde_json::to_value(&outcome).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
    }
}

fn desktop_input_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "capabilities", "list_windows", "front_app", "observe", "ax_delta",
                    "expect", "call", "gesture", "keys", "type", "paste", "act"
                ]
            },
            "window_id": { "type": "string" },
            "display_id": { "type": "string" },
            "baseline": { "type": "string" },
            "allow_redacted_on_secure": { "type": "boolean" },
            "chain": { "type": "array" },
            "gesture": { "type": "object" },
            "chord": { "type": "string" },
            "text": { "type": "string" },
            "target": { "type": "string" },
            "set_value": { "type": "string" },
            "dry_run": { "type": "boolean" },
            "expect": { "type": "object" },
            "owner_epoch": { "type": "integer", "minimum": 1 }
        },
        "required": ["action"]
    })
}

/// Strictly read-only Desktop Observation Tool (`tool_id = "desktop_observe"`, `SchedulingClass::Read`).
/// Refuses any mutating action or mutating `call` chain fail-closed!
#[derive(Debug)]
pub struct DesktopObserveTool<B: DesktopBackend> {
    supervisor: Arc<Mutex<DesktopSupervisor<B>>>,
}

impl<B: DesktopBackend> Clone for DesktopObserveTool<B> {
    fn clone(&self) -> Self {
        Self {
            supervisor: Arc::clone(&self.supervisor),
        }
    }
}

impl<B: DesktopBackend> DesktopObserveTool<B> {
    pub fn new(supervisor: Arc<Mutex<DesktopSupervisor<B>>>) -> Self {
        Self { supervisor }
    }
}

#[async_trait]
impl<B: DesktopBackend + 'static> Tool for DesktopObserveTool<B> {
    #[expect(
        clippy::expect_used,
        reason = "the handle is a non-empty constant and descriptor() cannot return an error"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let obs_handle = ResourceHandleId::new(DESKTOP_OBSERVE_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        ToolDescriptor {
            tool_id: DESKTOP_OBSERVE_TOOL_ID.to_owned(),
            description: "Strictly read-only desktop & accessibility observation (`observe`, `list_windows`, `front_app`, `ax_delta`, `expect`, and read-only `call` chains; `SchedulingClass::Read`)."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![obs_handle],
                allow_network: false,
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("desktop_observe cancelled".to_owned()));
        }
        let input: DesktopToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid desktop_observe arguments: {error}"))
            })?;
        let authority = classify_parsed_input(&input)?;
        if !authority.is_read_only {
            return Err(DesktopError::CapabilityDenied {
                operation: format!("{:?}", input.action),
                reason: "`desktop_observe` is strictly read-only (`SchedulingClass::Read`) and refuses mutating actions or mutating call chains"
                    .to_owned(),
            }
            .into());
        }
        let mut sup = self
            .supervisor
            .lock()
            .map_err(|_| SdkError::Internal("desktop supervisor mutex poisoned".to_owned()))?;
        check_invocation_capability(
            authority,
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}

/// Strictly mutating Desktop Control Tool (`tool_id = "desktop_act"`, `SchedulingClass::Exec` + `ApprovalSeverity::Critical`).
#[derive(Debug)]
pub struct DesktopActTool<B: DesktopBackend> {
    supervisor: Arc<Mutex<DesktopSupervisor<B>>>,
}

impl<B: DesktopBackend> Clone for DesktopActTool<B> {
    fn clone(&self) -> Self {
        Self {
            supervisor: Arc::clone(&self.supervisor),
        }
    }
}

impl<B: DesktopBackend> DesktopActTool<B> {
    pub fn new(supervisor: Arc<Mutex<DesktopSupervisor<B>>>) -> Self {
        Self { supervisor }
    }
}

#[async_trait]
impl<B: DesktopBackend + 'static> Tool for DesktopActTool<B> {
    #[expect(
        clippy::expect_used,
        reason = "the handle is a non-empty constant and descriptor() cannot return an error"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let act_handle = ResourceHandleId::new(DESKTOP_ACT_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        ToolDescriptor {
            tool_id: DESKTOP_ACT_TOOL_ID.to_owned(),
            description: "High-privilege mutating desktop computer-use actions (`act`, `gesture`, `keys`, `type`, `paste`, mutating `call`; `SchedulingClass::Exec` + `ApprovalSeverity::Critical`)."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Critical,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![act_handle],
                allow_network: false,
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("desktop_act cancelled".to_owned()));
        }
        let input: DesktopToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid desktop_act arguments: {error}"))
            })?;
        // Always require explicit `desktop-act` capability on `DesktopActTool`!
        let required = DesktopActionAuthority {
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::Critical,
            is_read_only: false,
            required_handle: DESKTOP_ACT_CAPABILITY_HANDLE,
        };
        let mut sup = self
            .supervisor
            .lock()
            .map_err(|_| SdkError::Internal("desktop supervisor mutex poisoned".to_owned()))?;
        check_invocation_capability(
            required,
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}

/// Unified Computer-Use Tool (`tool_id = "desktop"`) enforcing dynamic `is_read_only_call_chain`
/// classification and capability separation (`desktop-observe` vs `desktop-act`).
#[derive(Debug)]
pub struct DesktopTool<B: DesktopBackend> {
    supervisor: Arc<Mutex<DesktopSupervisor<B>>>,
}

impl<B: DesktopBackend> Clone for DesktopTool<B> {
    fn clone(&self) -> Self {
        Self {
            supervisor: Arc::clone(&self.supervisor),
        }
    }
}

impl<B: DesktopBackend> DesktopTool<B> {
    pub fn new(backend: B) -> Self {
        Self {
            supervisor: Arc::new(Mutex::new(DesktopSupervisor::new(backend))),
        }
    }

    pub fn from_supervisor(supervisor: Arc<Mutex<DesktopSupervisor<B>>>) -> Self {
        Self { supervisor }
    }

    pub fn supervisor(&self) -> &Arc<Mutex<DesktopSupervisor<B>>> {
        &self.supervisor
    }
}

#[async_trait]
impl<B: DesktopBackend + 'static> Tool for DesktopTool<B> {
    #[expect(
        clippy::expect_used,
        reason = "the handles are non-empty constants and descriptor() cannot return an error"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let obs_handle = ResourceHandleId::new(DESKTOP_OBSERVE_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        let act_handle = ResourceHandleId::new(DESKTOP_ACT_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        ToolDescriptor {
            tool_id: DESKTOP_TOOL_ID.to_owned(),
            description: "Unified pure-Rust computer-use tool with coordinate-safe `1280x896` capture, incremental `ax_delta`, secure-input freeze, user-takeover fencing, and read/mutate capability gating."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Critical,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![obs_handle, act_handle],
                allow_network: false,
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("desktop tool cancelled".to_owned()));
        }
        let input: DesktopToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid desktop tool arguments: {error}"))
            })?;
        let authority = classify_parsed_input(&input)?;
        ctx.progress
            .emit(
                format!(
                    "desktop.{:?} (class={:?}, severity={:?})",
                    input.action, authority.scheduling_class, authority.approval_severity
                ),
                None,
                None,
            )
            .await?;

        let mut sup = self
            .supervisor
            .lock()
            .map_err(|_| SdkError::Internal("desktop supervisor mutex poisoned".to_owned()))?;
        check_invocation_capability(
            authority,
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}
