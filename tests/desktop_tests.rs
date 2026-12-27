//! Integration & security tests for `oms-tool-desktop`
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2 Ambient Authority Audit).

#![forbid(unsafe_code)]

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use base64::Engine as _;
use oms_confinement::{ConfinementPolicy, probe_confinement_support, spawn_confined};
use oms_contracts::{
    ApprovalSeverity, BranchId, CapabilitySpec, ConnectionEpoch, ContractSlot, LogicalCallId,
    ModuleManifest, ModuleTransport, ResourceHandleId, SchedulingClass, SessionId, ToolInvocation,
    TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, RpcToolClient, SdkError, Tool,
    ToolExecutionContext, default_handshake_info,
};
use oms_tool_desktop::{
    AxNode, AxRole, COORDINATE_SAFE_MAX_CAPTURE_HEIGHT, COORDINATE_SAFE_MAX_CAPTURE_WIDTH,
    CallChainStep, CapturedFrame, CoordinateTransform, DESKTOP_ACT_CAPABILITY_HANDLE,
    DESKTOP_ACT_TOOL_ID, DESKTOP_OBSERVE_CAPABILITY_HANDLE, DESKTOP_OBSERVE_TOOL_ID,
    DESKTOP_TOOL_ID, DesktopActRequest, DesktopBackend, DesktopDisplay, DesktopError,
    DesktopScreenshot, DesktopSupervisor, DesktopTool, DesktopWindow, DisplayMappedPoint,
    ExpectCondition, FeatureCaps, FrontApp, GestureSpec, KeyDirection, KeyName, KeychordPolicy,
    MODULE_ID, Modifiers, MouseButton, PadKey, ParsedKeychord, PhysicalKey,
    VirtualLinuxDesktopBackend, classify_desktop_invocation, compute_ax_delta, hold_keys,
    is_read_only_call_chain, module_manifest_toml, parse_and_validate_keychord, parse_key,
    physical_key,
};
use oms_wire::{WireDeadlines, WireLimits};
use serde_json::{Value, json};

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in desktop test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn make_invocation(
    call_id: u64,
    tool_id: &str,
    args: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

fn cap_handle(handle: &str) -> CapabilitySpec {
    CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(handle).expect("valid handle")],
        allow_network: false,
    }
}

#[test]
fn manifest_validates_against_oms_contracts_schema() {
    let manifest =
        ModuleManifest::from_toml_str(module_manifest_toml()).expect("oms-module.toml must parse");
    assert_eq!(manifest.module_id.as_str(), MODULE_ID);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);
}

#[test]
fn compute_ax_delta_detects_modal_dialog_focus_shift_and_text_edit_omitting_unchanged() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());

    // 1. Seed initial window AX tree (6 nodes: e1 window, e2 toolbar, e3 button, e4 button, e5 focused textfield, e6 status)
    let prev_tree = supervisor.ax_tree("win-editor").expect("initial ax_tree");
    let first_ver = supervisor
        .observe_ax_delta("win-editor", None)
        .expect("seed baseline");
    assert_eq!(first_ver.delta.added.len(), 6);

    // 2. Edit text field `e5` ("fn main" -> "struct DesktopSupervisor") AND press "Open Settings" (`e4`)
    // which opens modal dialog `dlg-settings` and shifts focus from `e5` to `dlg-theme-input`!
    supervisor
        .act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "e5".to_owned(),
                type_text: None,
                set_value: Some("struct DesktopSupervisor".to_owned()),
                dry_run: false,
                expect: None,
            },
            None,
        )
        .expect("edit e5");

    supervisor
        .act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "Open Settings".to_owned(),
                type_text: None,
                set_value: None,
                dry_run: false,
                expect: Some(ExpectCondition::RolePresent {
                    role: AxRole::ModalDialog,
                }),
            },
            None,
        )
        .expect("open settings modal");

    let curr_tree = supervisor.ax_tree("win-editor").expect("updated ax_tree");
    let delta = compute_ax_delta(&prev_tree, &curr_tree);

    // Newly opened modal dialog + its 2 children detected in `added`
    let added_refs: Vec<&str> = delta.added.iter().map(|n| n.ax_ref.as_str()).collect();
    assert_eq!(
        added_refs,
        vec!["dlg-settings", "dlg-theme-input", "dlg-save-btn"]
    );

    // Focus shift from `e5` -> `dlg-theme-input` captured explicitly
    let fc = delta
        .focus_change
        .as_ref()
        .expect("focus must have shifted");
    assert_eq!(fc.previous_focused_ref.as_deref(), Some("e5"));
    assert_eq!(fc.current_focused_ref.as_deref(), Some("dlg-theme-input"));

    // Text-field edit on `e5` recorded in `changed` with `value_changed == true`
    let e5_change = delta
        .changed
        .iter()
        .find(|change| change.ax_ref == "e5")
        .expect("e5 value/focus edit must appear in changed");
    assert!(e5_change.value_changed);
    assert!(e5_change.focus_changed);
    assert_eq!(
        e5_change.current.value.as_deref(),
        Some("struct DesktopSupervisor")
    );

    // Untouched toolbar subtree (`e2`, `e3`, `e4`) and status (`e6`) MUST be omitted from `changed`/`added`/`removed`!
    for untouched in ["e2", "e3", "e4", "e6"] {
        assert!(
            !delta
                .changed
                .iter()
                .any(|change| change.ax_ref == untouched),
            "unchanged node `{untouched}` must be omitted from delta.changed"
        );
    }
    assert_eq!(
        delta.unchanged_count, 4,
        "e2, e3, e4, e6 must be omitted as unchanged"
    );

    // Verify stateful `AxDeltaTracker` matches and then detects dialog removal!
    let second_ver = supervisor
        .observe_ax_delta("win-editor", Some(&first_ver.generation))
        .expect("incremental observe_ax_delta");
    assert_eq!(second_ver.delta.added.len(), 3);
    assert_eq!(second_ver.delta.unchanged_count, 4);

    supervisor
        .backend_mut()
        .close_dialog("win-editor", "dlg-settings", Some("e5"));
    let third_ver = supervisor
        .observe_ax_delta("win-editor", Some(&second_ver.generation))
        .expect("post-close delta");
    assert_eq!(
        third_ver.delta.removed,
        vec!["dlg-settings", "dlg-theme-input", "dlg-save-btn"]
    );
}

#[test]
fn bidirectional_coordinate_safe_scaling_2560x1440_to_1280x720_roundtrips_pointer_accurately() {
    // 1. 2560x1440 (16:9 QHD) -> exact 1280x720 inside 1280x896 box
    let transform =
        CoordinateTransform::from_native_resolution(2560, 1440).expect("2560x1440 transform");
    assert_eq!(transform.model_width, 1280);
    assert_eq!(transform.model_height, 720);
    assert!(transform.is_coordinate_safe());
    assert!(transform.model_width <= COORDINATE_SAFE_MAX_CAPTURE_WIDTH);
    assert!(transform.model_height <= COORDINATE_SAFE_MAX_CAPTURE_HEIGHT);

    for (nx, ny) in [
        (0.0, 0.0),
        (1280.0, 720.0),
        (2000.0, 1080.0),
        (2558.0, 1438.0),
    ] {
        let (mx, my) = transform
            .display_to_model_point(nx, ny)
            .expect("display_to_model_point");
        let mapped = transform
            .model_to_display_point(mx, my)
            .expect("model_to_display_point");
        assert!(
            (mapped.native_pixel_x - nx).abs() < 1e-9,
            "nx mismatch: {} vs {nx}",
            mapped.native_pixel_x
        );
        assert!(
            (mapped.native_pixel_y - ny).abs() < 1e-9,
            "ny mismatch: {} vs {ny}",
            mapped.native_pixel_y
        );
    }

    // 2. 3840x2160 (4K UHD) -> 1280x720 and 1920x1440 (4:3) -> 1195x896 inside 1280x896 box
    let uhd = CoordinateTransform::from_native_resolution(3840, 2160).expect("4K transform");
    assert_eq!((uhd.model_width, uhd.model_height), (1280, 720));

    let four_three =
        CoordinateTransform::from_native_resolution(1920, 1440).expect("4:3 transform");
    assert_eq!(
        (four_three.model_width, four_three.model_height),
        (1195, 896)
    );
    assert!(four_three.is_coordinate_safe());

    // Out-of-bounds model coordinates fail closed
    assert!(matches!(
        transform.model_to_display_point(1280.0, 300.0),
        Err(DesktopError::InvalidCoordinate { .. })
    ));
    assert!(matches!(
        transform.model_to_display_point(-1.0, 10.0),
        Err(DesktopError::InvalidCoordinate { .. })
    ));

    // 3. End-to-end capture + pointer click on VirtualLinuxDesktopBackend (2560x1440 @ 2.0x DPI)
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let shot = supervisor.capture_frame(None).expect("capture_frame");
    assert_eq!((shot.native_width, shot.native_height), (2560, 1440));
    assert_eq!((shot.model_width, shot.model_height), (1280, 720));
    assert!(shot.coordinate_safe);
    let png_bytes = base64::engine::general_purpose::STANDARD
        .decode(&shot.png_base64)
        .expect("valid base64 PNG");
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    // Click at model pixel (640, 360) -> lands on exact native physical pixel (1280, 720) & logical (640, 360)
    let receipt = supervisor
        .gesture(
            Some("win-editor"),
            GestureSpec::Click {
                x: 640.0,
                y: 360.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("gesture click");
    assert_eq!(receipt.mapped_start.native_pixel_x, 1280.0);
    assert_eq!(receipt.mapped_start.native_pixel_y, 720.0);
    assert_eq!(receipt.mapped_start.logical_x, 640.0);
    assert_eq!(receipt.mapped_start.logical_y, 360.0);
    assert_eq!(supervisor.backend().last_pointer_native(), (1280, 720));

    // Also verify double_click, drag, and scroll gestures map coordinates accurately
    let drag_receipt = supervisor
        .gesture(
            Some("win-editor"),
            GestureSpec::Drag {
                from_x: 100.0,
                from_y: 200.0,
                to_x: 400.0,
                to_y: 500.0,
                button: MouseButton::Left,
            },
            None,
        )
        .expect("drag gesture");
    assert_eq!(drag_receipt.mapped_start.native_pixel_x, 200.0);
    assert_eq!(drag_receipt.mapped_start.native_pixel_y, 400.0);
    assert_eq!(drag_receipt.mapped_end.unwrap().native_pixel_x, 800.0);
    assert_eq!(drag_receipt.mapped_end.unwrap().native_pixel_y, 1000.0);
    assert_eq!(supervisor.backend().last_pointer_native(), (800, 1000));

    supervisor
        .gesture(
            Some("win-editor"),
            GestureSpec::DoubleClick {
                x: 300.0,
                y: 150.0,
                button: MouseButton::Left,
            },
            None,
        )
        .expect("double_click gesture");
    supervisor
        .gesture(
            Some("win-editor"),
            GestureSpec::Scroll {
                x: 300.0,
                y: 150.0,
                delta_x: 0,
                delta_y: -3,
            },
            None,
        )
        .expect("scroll gesture");
}

#[test]
fn secure_input_and_focused_password_text_blocks_keys_paste_type_and_unredacted_capture_fail_closed()
 {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());

    // Case 1: Focused `AxRole::PasswordText` node (polkit authentication dialog)
    supervisor.backend_mut().open_password_dialog("win-editor");

    assert!(matches!(
        supervisor.keys(Some("win-editor"), "Return", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.type_text(Some("win-editor"), "my-sudo-pass", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.paste(Some("win-editor"), "pasted-secret", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "pwd-input".to_owned(),
                type_text: Some("inject".to_owned()),
                set_value: None,
                dry_run: false,
                expect: None,
            },
            None,
        ),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(
        matches!(
            supervisor.capture_frame(None),
            Err(DesktopError::SecureInputBlocked { .. })
        ),
        "unredacted screenshot capture MUST fail closed while PasswordText is focused"
    );
    assert!(
        supervisor.backend().recorded_events().is_empty(),
        "ZERO key/type/paste events may reach backend during secure-input freeze"
    );

    // Explicit redacted capture scrubs pixels and sets `redacted = true`
    let redacted_shot = supervisor
        .capture_frame_redacted(None)
        .expect("redacted capture allowed");
    assert!(redacted_shot.redacted);

    // Case 2: Close password dialog, enable OS-level `secure_input_active()` (e.g. `sudo` in terminal)
    supervisor
        .backend_mut()
        .close_dialog("win-editor", "pwd-dlg", Some("e5"));
    supervisor
        .backend_mut()
        .set_secure_input(true, Some("sudo"));

    assert!(matches!(
        supervisor.keys(None, "Ctrl+C", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.paste(None, "token", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));

    // Clearing secure input restores normal operation
    supervisor.backend_mut().set_secure_input(false, None);
    supervisor
        .keys(Some("win-editor"), "Ctrl+Shift+P", None)
        .expect("keys succeed once secure input is cleared");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectionFault {
    ListWindows,
    AxTree,
    AxTreeForWindow(&'static str),
    /// Secure input starts while a frame is captured.
    SecureInputDuringCapture,
}

/// The simulator, with a fault in what the supervisor can find out.
struct UninspectableBackend {
    inner: VirtualLinuxDesktopBackend,
    fault: InspectionFault,
    captured: AtomicBool,
}

impl UninspectableBackend {
    fn new(inner: VirtualLinuxDesktopBackend, fault: InspectionFault) -> Self {
        Self {
            inner,
            fault,
            captured: AtomicBool::new(false),
        }
    }
}

impl UninspectableBackend {
    fn check(&self, call: InspectionFault) -> Result<(), DesktopError> {
        if self.fault == call {
            return Err(DesktopError::Backend(
                "accessibility bus timed out".to_owned(),
            ));
        }
        Ok(())
    }
}

impl DesktopBackend for UninspectableBackend {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        self.inner.displays()
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        self.check(InspectionFault::ListWindows)?;
        self.inner.list_windows()
    }

    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        self.inner.front_app()
    }

    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        self.inner.feature_caps()
    }

    fn secure_input_active(&self) -> bool {
        self.inner.secure_input_active()
            || (self.fault == InspectionFault::SecureInputDuringCapture
                && self.captured.load(Ordering::Relaxed))
    }

    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        self.check(InspectionFault::AxTree)?;
        if matches!(self.fault, InspectionFault::AxTreeForWindow(target) if target == window_id) {
            return Err(DesktopError::Backend(
                "accessibility bus timed out".to_owned(),
            ));
        }
        self.inner.ax_tree(window_id)
    }

    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        self.captured.store(true, Ordering::Relaxed);
        self.inner.capture_raw_frame(display_id)
    }

    fn dispatch_gesture(
        &mut self,
        window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        self.inner
            .dispatch_gesture(window_id, gesture, mapped_start, mapped_end)
    }

    fn dispatch_keychord(
        &mut self,
        window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError> {
        self.inner.dispatch_keychord(window_id, chord)
    }

    fn dispatch_type_text(
        &mut self,
        window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError> {
        self.inner.dispatch_type_text(window_id, text)
    }

    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        self.inner.dispatch_paste(window_id, text)
    }

    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        self.inner
            .perform_ax_action(window_id, ax_ref, action, payload)
    }
}

#[test]
fn input_and_capture_are_refused_when_the_password_field_check_fails() {
    for fault in [InspectionFault::ListWindows, InspectionFault::AxTree] {
        let mut inner = VirtualLinuxDesktopBackend::standard_2560x1440();
        inner.open_password_dialog("win-editor");
        let mut supervisor = DesktopSupervisor::new(UninspectableBackend::new(inner, fault));

        let refusals = [
            supervisor.keys(None, "Return", None).map(|_| ()),
            supervisor.type_text(None, "secret", None),
            supervisor.paste(None, "secret", None),
            supervisor.capture_frame(None).map(|_| ()),
        ];
        for refusal in refusals {
            assert!(
                matches!(&refusal, Err(DesktopError::SecureInputBlocked { reason, .. }) if reason.contains("accessibility bus timed out")),
                "{fault:?}: got {refusal:?}"
            );
        }
        assert!(
            supervisor.backend().inner.recorded_events().is_empty(),
            "{fault:?}: no input may reach the backend"
        );

        let redacted = supervisor
            .capture_frame_redacted(None)
            .expect("a blacked-out frame is still allowed");
        assert!(redacted.redacted);
        assert!(supervisor.feature_caps().expect("caps").secure_input);
    }
}

#[test]
fn a_frame_is_not_shown_if_a_password_prompt_opened_while_it_was_taken() {
    let supervisor = || {
        DesktopSupervisor::new(UninspectableBackend::new(
            VirtualLinuxDesktopBackend::standard_2560x1440(),
            InspectionFault::SecureInputDuringCapture,
        ))
    };
    assert!(matches!(
        supervisor().capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    let redacted = supervisor()
        .capture_frame_redacted(None)
        .expect("a blacked-out frame is allowed");
    assert!(redacted.redacted);
}

#[test]
fn unfocused_window_password_dialog_blocks_or_redacts_full_display_screenshots() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    // `win-editor` remains focused while `win-term` (also visible on eDP-1) opens a password dialog.
    supervisor.backend_mut().open_password_dialog("win-term");

    let step = |method: &str, args| CallChainStep {
        method: method.to_owned(),
        args,
    };

    assert!(
        matches!(
            supervisor.capture_frame(None),
            Err(DesktopError::SecureInputBlocked { .. })
        ),
        "capture_frame must fail closed when an unfocused window has a password dialog"
    );
    assert_eq!(supervisor.last_transform(), None);

    for target in [Some("win-term"), Some("win-editor"), None] {
        assert!(
            matches!(
                supervisor.observe(target, None, false),
                Err(DesktopError::SecureInputBlocked { .. })
            ),
            "observe({target:?}, false) must fail closed when win-term has a password dialog"
        );
    }

    for target in ["win-term", "win-editor"] {
        let chain = [
            step("window", vec![json!(target)]),
            step("screenshot", Vec::new()),
        ];
        assert!(
            matches!(
                supervisor.execute_call_chain(&chain, None),
                Err(DesktopError::SecureInputBlocked { .. })
            ),
            "window({target}).screenshot() must fail closed when win-term has a password dialog"
        );
    }

    let redacted_shot = supervisor
        .capture_frame_redacted(None)
        .expect("redacted full-display capture is allowed");
    assert!(redacted_shot.redacted);
    let expected_black_png = CapturedFrame::solid(
        redacted_shot.model_width,
        redacted_shot.model_height,
        [0, 0, 0, 255],
    )
    .expect("solid black frame")
    .encode_png()
    .expect("encode solid black png");
    let decoded_png = base64::engine::general_purpose::STANDARD
        .decode(&redacted_shot.png_base64)
        .expect("valid base64 png");
    assert_eq!(decoded_png, expected_black_png);

    let obs_term = supervisor
        .observe(Some("win-term"), None, true)
        .expect("observe win-term with redaction allowed");
    assert!(obs_term.secure_input_frozen);
    assert!(obs_term.screenshot.redacted);
    assert!(
        !obs_term
            .ax_text
            .as_deref()
            .unwrap_or("")
            .contains("hunter2"),
        "observe ax_text must not leak password value"
    );

    let obs_editor = supervisor
        .observe(Some("win-editor"), None, true)
        .expect("observe win-editor with redaction allowed");
    assert!(obs_editor.secure_input_frozen);
    assert!(obs_editor.screenshot.redacted);

    // Even if focus moves off the PasswordText field to the dialog's Cancel button,
    // the password prompt is still visible on screen and must remain blocked/redacted.
    supervisor
        .backend_mut()
        .focus_ax_node("win-term", "pwd-cancel")
        .expect("focus pwd-cancel");
    assert!(matches!(
        supervisor.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.observe(Some("win-term"), None, false),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    let still_redacted = supervisor
        .capture_frame_redacted(None)
        .expect("redacted capture while dialog still visible");
    assert!(still_redacted.redacted);
    let obs_unfocused_pwd = supervisor
        .observe(Some("win-term"), None, true)
        .expect("redacted observe while dialog still visible");
    assert!(obs_unfocused_pwd.secure_input_frozen);
    assert!(obs_unfocused_pwd.screenshot.redacted);

    // Closing the password dialog restores normal unredacted screenshots.
    supervisor
        .backend_mut()
        .close_dialog("win-term", "pwd-dlg", Some("t2"));
    let clean_shot = supervisor
        .capture_frame(None)
        .expect("capture_frame succeeds after closing password dialog");
    assert!(!clean_shot.redacted);
    let clean_obs = supervisor
        .observe(Some("win-term"), None, false)
        .expect("observe succeeds after closing password dialog");
    assert!(!clean_obs.secure_input_frozen);
    assert!(!clean_obs.screenshot.redacted);
    let chain_shot = supervisor
        .execute_call_chain(
            &[
                step("window", vec![json!("win-term")]),
                step("screenshot", Vec::new()),
            ],
            None,
        )
        .expect("window.screenshot succeeds after closing password dialog");
    assert_eq!(chain_shot["redacted"], json!(false));
}

#[test]
fn unreadable_unfocused_window_ax_tree_fails_closed_for_display_capture() {
    let mut supervisor = DesktopSupervisor::new(UninspectableBackend::new(
        VirtualLinuxDesktopBackend::standard_2560x1440(),
        InspectionFault::AxTreeForWindow("win-term"),
    ));

    let capture_err = supervisor
        .capture_frame(None)
        .expect_err("capture_frame must fail closed when an unfocused window AX tree fails");
    assert!(
        matches!(&capture_err, DesktopError::SecureInputBlocked { reason, .. } if reason.contains("accessibility bus timed out")),
        "got {capture_err:?}"
    );

    let observe_err = supervisor
        .observe(Some("win-editor"), None, false)
        .expect_err("observe must fail closed when an unfocused window AX tree fails");
    assert!(
        matches!(&observe_err, DesktopError::SecureInputBlocked { reason, .. } if reason.contains("accessibility bus timed out")),
        "got {observe_err:?}"
    );

    let redacted_shot = supervisor
        .capture_frame_redacted(None)
        .expect("redacted capture succeeds with blacked-out pixels");
    assert!(redacted_shot.redacted);

    let redacted_obs = supervisor
        .observe(Some("win-editor"), None, true)
        .expect("redacted observe succeeds with consistent secure_input_frozen");
    assert!(redacted_obs.secure_input_frozen);
    assert!(redacted_obs.screenshot.redacted);
}

#[test]
fn window_screenshot_call_chain_refuses_unknown_window_and_observe_reflects_capture_redaction() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let step = |method: &str, args| CallChainStep {
        method: method.to_owned(),
        args,
    };

    let missing_err = supervisor
        .execute_call_chain(
            &[
                step("window", vec![json!("win-missing")]),
                step("screenshot", Vec::new()),
            ],
            None,
        )
        .expect_err("window(missing).screenshot() must return WindowNotFound");
    assert!(
        matches!(
            missing_err,
            DesktopError::WindowNotFound { ref window_id } if window_id == "win-missing"
        ),
        "got {missing_err:?}"
    );
    assert_eq!(supervisor.last_transform(), None);

    // If secure input activates during observe(..., true), secure_input_frozen must agree with screenshot.redacted.
    let mut racing_sup = DesktopSupervisor::new(UninspectableBackend::new(
        VirtualLinuxDesktopBackend::standard_2560x1440(),
        InspectionFault::SecureInputDuringCapture,
    ));
    let racing_obs = racing_sup
        .observe(Some("win-editor"), None, true)
        .expect("redacted observe during capture race");
    assert!(racing_obs.screenshot.redacted);
    assert!(racing_obs.secure_input_frozen);

    let mut racing_strict = DesktopSupervisor::new(UninspectableBackend::new(
        VirtualLinuxDesktopBackend::standard_2560x1440(),
        InspectionFault::SecureInputDuringCapture,
    ));
    assert!(matches!(
        racing_strict.observe(Some("win-editor"), None, false),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert_eq!(racing_strict.last_transform(), None);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DisplaysMode {
    Normal,
    Fail,
    Empty,
}

/// Two-monitor backend (`eDP-1` primary hosting `win-editor`, `DP-2` secondary hosting `win-term`)
/// with injectable `displays()` failure modes and recorded capture requests.
struct MultiDisplayBackend {
    inner: VirtualLinuxDesktopBackend,
    secondary_display: DesktopDisplay,
    displays_mode: DisplaysMode,
    capture_requests: Mutex<Vec<Option<String>>>,
}

impl MultiDisplayBackend {
    fn dual_monitor(displays_mode: DisplaysMode) -> Self {
        let secondary_display = DesktopDisplay {
            id: "DP-2".to_owned(),
            name: "Virtual Linux Secondary 1920x1200".to_owned(),
            x: 1280,
            y: 0,
            width: 1920,
            height: 1200,
            scale: 1.0,
            pixel_x: 2560,
            pixel_y: 0,
            pixel_width: 1920,
            pixel_height: 1200,
            is_primary: false,
        };
        Self {
            inner: VirtualLinuxDesktopBackend::standard_2560x1440(),
            secondary_display,
            displays_mode,
            capture_requests: Mutex::new(Vec::new()),
        }
    }

    fn set_displays_mode(&mut self, mode: DisplaysMode) {
        self.displays_mode = mode;
    }

    fn secondary_display(&self) -> &DesktopDisplay {
        &self.secondary_display
    }

    fn capture_requests(&self) -> Vec<Option<String>> {
        self.capture_requests
            .lock()
            .expect("capture_requests mutex")
            .clone()
    }
}

impl DesktopBackend for MultiDisplayBackend {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        match self.displays_mode {
            DisplaysMode::Normal => {
                let mut displays = self.inner.displays()?;
                displays.push(self.secondary_display.clone());
                Ok(displays)
            }
            DisplaysMode::Fail => Err(DesktopError::Backend(
                "display enumeration failed".to_owned(),
            )),
            DisplaysMode::Empty => Ok(Vec::new()),
        }
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        let mut windows = self.inner.list_windows()?;
        for win in &mut windows {
            if win.id == "win-term" {
                win.x = 1360;
                win.y = 100;
            }
        }
        Ok(windows)
    }

    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        self.inner.front_app()
    }

    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        self.inner.feature_caps()
    }

    fn secure_input_active(&self) -> bool {
        self.inner.secure_input_active()
    }

    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        self.inner.ax_tree(window_id)
    }

    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        self.capture_requests
            .lock()
            .expect("capture_requests mutex")
            .push(display_id.map(str::to_owned));
        if display_id == Some(self.secondary_display.id.as_str()) {
            let frame = CapturedFrame::solid(
                self.secondary_display.pixel_width,
                self.secondary_display.pixel_height,
                [16, 48, 80, 255],
            )?;
            return Ok((self.secondary_display.clone(), frame));
        }
        self.inner.capture_raw_frame(display_id)
    }

    fn dispatch_gesture(
        &mut self,
        window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        self.inner
            .dispatch_gesture(window_id, gesture, mapped_start, mapped_end)
    }

    fn dispatch_keychord(
        &mut self,
        window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError> {
        self.inner.dispatch_keychord(window_id, chord)
    }

    fn dispatch_type_text(
        &mut self,
        window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError> {
        self.inner.dispatch_type_text(window_id, text)
    }

    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        self.inner.dispatch_paste(window_id, text)
    }

    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        self.inner
            .perform_ax_action(window_id, ax_ref, action, payload)
    }
}

#[test]
fn window_screenshot_captures_the_secondary_display_hosting_the_window() {
    let mut supervisor =
        DesktopSupervisor::new(MultiDisplayBackend::dual_monitor(DisplaysMode::Normal));
    let expected_secondary_transform =
        CoordinateTransform::for_display_coordinate_safe(supervisor.backend().secondary_display())
            .expect("secondary display transform");
    let step = |method: &str, args| CallChainStep {
        method: method.to_owned(),
        args,
    };

    let secondary_value = supervisor
        .execute_call_chain(
            &[
                step("window", vec![json!("win-term")]),
                step("screenshot", Vec::new()),
            ],
            None,
        )
        .expect("window(win-term).screenshot() should capture hosting secondary display");
    let secondary_shot: DesktopScreenshot =
        serde_json::from_value(secondary_value).expect("deserialize secondary screenshot");
    assert_eq!(secondary_shot.display_id, "DP-2");
    assert_eq!(
        (secondary_shot.native_width, secondary_shot.native_height),
        (1920, 1200)
    );
    assert_eq!(
        (secondary_shot.model_width, secondary_shot.model_height),
        (1280, 800)
    );
    assert!((secondary_shot.dpi_scale - 1.0).abs() < f64::EPSILON);
    assert_eq!(secondary_shot.transform, expected_secondary_transform);
    assert_eq!(
        supervisor.last_transform(),
        Some(expected_secondary_transform)
    );

    let primary_value = supervisor
        .execute_call_chain(
            &[
                step("window", vec![json!("win-editor")]),
                step("screenshot", Vec::new()),
            ],
            None,
        )
        .expect("window(win-editor).screenshot() should capture hosting primary display");
    let primary_shot: DesktopScreenshot =
        serde_json::from_value(primary_value).expect("deserialize primary screenshot");
    assert_eq!(primary_shot.display_id, "eDP-1");
    assert_eq!(
        (primary_shot.native_width, primary_shot.native_height),
        (2560, 1440)
    );
    assert_eq!(
        (primary_shot.model_width, primary_shot.model_height),
        (1280, 720)
    );
    assert_eq!(primary_shot.transform.origin_logical_x, 0);
    assert_eq!(supervisor.last_transform(), Some(primary_shot.transform));

    assert_eq!(
        supervisor.backend().capture_requests(),
        vec![Some("DP-2".to_owned()), Some("eDP-1".to_owned())]
    );
}

#[test]
fn window_screenshot_fails_closed_without_updating_transform_when_display_resolution_fails() {
    let step = |method: &str, args| CallChainStep {
        method: method.to_owned(),
        args,
    };
    let chain = [
        step("window", vec![json!("win-term")]),
        step("screenshot", Vec::new()),
    ];

    // 1. Fresh supervisor with failing `displays()` fails closed without capturing or setting `last_transform`.
    let mut failing = DesktopSupervisor::new(MultiDisplayBackend::dual_monitor(DisplaysMode::Fail));
    let backend_err = failing
        .execute_call_chain(&chain, None)
        .expect_err("window(win-term).screenshot() must fail closed when displays() errors");
    assert!(
        matches!(&backend_err, DesktopError::Backend(msg) if msg.contains("display enumeration failed")),
        "got {backend_err:?}"
    );
    assert_eq!(failing.last_transform(), None);
    assert!(
        failing.backend().capture_requests().is_empty(),
        "capture_raw_frame must not be invoked when displays() fails"
    );

    // 2. Fresh supervisor with empty `displays()` propagates DisplaySelector error instead of falling back to None.
    let mut empty = DesktopSupervisor::new(MultiDisplayBackend::dual_monitor(DisplaysMode::Empty));
    let empty_err = empty
        .execute_call_chain(&chain, None)
        .expect_err("window(win-term).screenshot() must fail closed when displays() is empty");
    assert!(
        matches!(empty_err, DesktopError::InvalidCoordinate { .. }),
        "got {empty_err:?}"
    );
    assert_eq!(empty.last_transform(), None);
    assert!(
        empty.backend().capture_requests().is_empty(),
        "capture_raw_frame must not be invoked when display selection fails"
    );

    // 3. Previously established secondary-display `last_transform` is preserved when a later `displays()` fails.
    let mut supervisor =
        DesktopSupervisor::new(MultiDisplayBackend::dual_monitor(DisplaysMode::Normal));
    let initial_shot: DesktopScreenshot = serde_json::from_value(
        supervisor
            .execute_call_chain(&chain, None)
            .expect("initial secondary-display screenshot"),
    )
    .expect("deserialize initial screenshot");
    assert_eq!(initial_shot.display_id, "DP-2");
    let preserved_transform = supervisor.last_transform();
    assert_eq!(preserved_transform, Some(initial_shot.transform));

    supervisor
        .backend_mut()
        .set_displays_mode(DisplaysMode::Fail);
    let later_err = supervisor
        .execute_call_chain(&chain, None)
        .expect_err("displays() failure must not silently capture primary display");
    assert!(
        matches!(&later_err, DesktopError::Backend(msg) if msg.contains("display enumeration failed")),
        "got {later_err:?}"
    );
    assert_eq!(supervisor.last_transform(), preserved_transform);

    supervisor
        .backend_mut()
        .set_displays_mode(DisplaysMode::Empty);
    let later_empty_err = supervisor
        .execute_call_chain(&chain, None)
        .expect_err("empty displays() must not silently capture primary display");
    assert!(
        matches!(later_empty_err, DesktopError::InvalidCoordinate { .. }),
        "got {later_empty_err:?}"
    );
    assert_eq!(supervisor.last_transform(), preserved_transform);
    assert_eq!(
        supervisor.backend().capture_requests(),
        vec![Some("DP-2".to_owned())]
    );
}

#[test]
fn a_failed_observation_does_not_change_what_coordinates_refer_to() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let failed = supervisor.observe(Some("win-missing"), None, false);
    assert!(
        matches!(failed, Err(DesktopError::WindowNotFound { .. })),
        "got {failed:?}"
    );
    assert_eq!(supervisor.last_transform(), None);
    supervisor
        .observe(Some("win-editor"), None, false)
        .expect("observe");
    assert!(supervisor.last_transform().is_some());
}

#[test]
fn input_for_a_window_that_does_not_exist_is_refused() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let missing = Some("win-missing");
    let click = GestureSpec::Move { x: 1.0, y: 1.0 };
    let refusals = [
        supervisor.keys(missing, "Return", None).map(|_| ()),
        supervisor.type_text(missing, "text", None),
        supervisor.paste(missing, "text", None),
        supervisor.gesture(missing, click, None).map(|_| ()),
    ];
    for refusal in refusals {
        assert!(
            matches!(refusal, Err(DesktopError::WindowNotFound { .. })),
            "got {refusal:?}"
        );
    }
    assert_eq!(supervisor.backend().recorded_events(), []);
}

#[test]
fn a_handle_is_not_reported_missing_when_its_window_cannot_be_read() {
    let mut supervisor = DesktopSupervisor::new(UninspectableBackend::new(
        VirtualLinuxDesktopBackend::standard_2560x1440(),
        InspectionFault::AxTree,
    ));
    let step = |method: &str, args| CallChainStep {
        method: method.to_owned(),
        args,
    };
    let chain = [step("ref", vec!["e3".into()]), step("value", Vec::new())];
    let error = supervisor
        .execute_call_chain(&chain, None)
        .expect_err("no tree can be read");
    assert!(
        error.to_string().contains("accessibility bus timed out"),
        "got {error:?}"
    );
}

#[test]
fn a_release_after_the_highest_owner_epoch_is_refused() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    supervisor
        .release_user_takeover(u64::MAX)
        .expect("a higher epoch");
    let refused = supervisor.release_user_takeover(u64::MAX);
    assert!(
        matches!(refused, Err(DesktopError::StaleOwnerLease { .. })),
        "got {refused:?}"
    );
}

#[test]
fn user_takeover_fences_out_agent_mutations_until_released_by_new_owner_epoch() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    assert_eq!(supervisor.owner_epoch(), 1);
    assert!(!supervisor.is_user_takeover_active());

    // Trigger user takeover at epoch 1!
    let frozen_at = supervisor.trigger_user_takeover();
    assert_eq!(frozen_at, 1);
    assert!(supervisor.is_user_takeover_active());

    // Every mutating operation immediately aborts with `UserTakeoverActive`!
    assert!(matches!(
        supervisor.gesture(
            Some("win-editor"),
            GestureSpec::Move { x: 100.0, y: 100.0 },
            Some(1),
        ),
        Err(DesktopError::UserTakeoverActive {
            takeover_epoch: 1,
            requested_epoch: 1,
            ..
        })
    ));
    assert!(matches!(
        supervisor.act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "e3".to_owned(),
                type_text: None,
                set_value: None,
                dry_run: false,
                expect: None,
            },
            Some(1),
        ),
        Err(DesktopError::UserTakeoverActive { .. })
    ));
    assert!(matches!(
        supervisor.keys(Some("win-editor"), "Return", Some(1)),
        Err(DesktopError::UserTakeoverActive { .. })
    ));

    // Read-only `observe` remains strictly separated and reports `user_takeover_active == true`
    let obs = supervisor
        .observe(Some("win-editor"), None, false)
        .expect("read-only observe permitted during user takeover");
    assert!(obs.user_takeover_active);

    // Releasing with non-increasing epoch `1` is rejected (`StaleOwnerLease`)
    assert!(matches!(
        supervisor.release_user_takeover(1),
        Err(DesktopError::StaleOwnerLease { .. })
    ));

    // Release takeover under strictly newer owner epoch `2`
    let new_epoch = supervisor
        .release_user_takeover(2)
        .expect("release with epoch 2");
    assert_eq!(new_epoch, 2);
    assert!(!supervisor.is_user_takeover_active());

    // Stale turn call carrying old epoch `1` is STILL fenced out!
    assert!(matches!(
        supervisor.keys(Some("win-editor"), "Return", Some(1)),
        Err(DesktopError::StaleOwnerLease {
            expected_epoch: 2,
            actual_epoch: 1
        })
    ));

    // Fresh turn call at epoch `2` succeeds!
    supervisor
        .keys(Some("win-editor"), "Return", Some(2))
        .expect("epoch 2 mutation succeeds");
}

#[test]
fn keychord_engine_validates_chords_typo_hints_and_blocks_alt_f4() {
    let ok = parse_and_validate_keychord("Ctrl+Shift+P", KeychordPolicy::default())
        .expect("Ctrl+Shift+P valid");
    assert!(ok.modifiers.ctrl && ok.modifiers.shift && !ok.modifiers.alt);
    assert_eq!(
        ok.keys,
        vec![KeyName::Ctrl, KeyName::Shift, KeyName::Char('p')]
    );

    assert_eq!(parse_key("Return").unwrap(), KeyName::Enter);
    assert_eq!(
        physical_key("KP_Enter").unwrap(),
        PhysicalKey::Pad(PadKey::Enter)
    );
    assert_eq!(
        physical_key("Right-Control").unwrap(),
        PhysicalKey::Side(KeyName::Ctrl, true)
    );

    // Helpful close-match typo hints
    let err_msg = parse_key("cmdd").unwrap_err().to_string();
    assert!(err_msg.contains("`cmd`"), "got: {err_msg}");
    let plus_msg = parse_key("plus").unwrap_err().to_string();
    assert!(plus_msg.contains("shift+equal"), "got: {plus_msg}");

    // Destructive chords blocked fail-closed by default
    for dangerous in ["Alt+F4", "Meta+Q", "Ctrl+Alt+Delete", "Ctrl+Alt+F2"] {
        assert!(
            matches!(
                parse_and_validate_keychord(dangerous, KeychordPolicy::default()),
                Err(DesktopError::DangerousKeychordBlocked { .. })
            ),
            "`{dangerous}` must be guarded by default KeychordPolicy"
        );
    }

    // `hold_keys` releases pressed modifiers in reverse order even if operation fails
    let mut trace = Vec::new();
    let res: Result<(), &str> = hold_keys(
        &mut trace,
        [KeyName::Ctrl, KeyName::Shift],
        |events, key, direction| {
            events.push((key, direction));
            Ok(())
        },
        |_| Err("boom"),
        Result::and,
    );
    assert_eq!(res, Err("boom"));
    assert_eq!(
        trace,
        vec![
            (KeyName::Ctrl, KeyDirection::Press),
            (KeyName::Shift, KeyDirection::Press),
            (KeyName::Shift, KeyDirection::Release),
            (KeyName::Ctrl, KeyDirection::Release),
        ]
    );
}

#[test]
fn targeted_act_verifies_expect_post_condition_and_fails_on_unmet_expect() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());

    // Pressing `Run Checks` (`e3`) updates status `e6` to `"Checks Passed"` -> `expect` succeeds!
    let ok = supervisor
        .act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "Run Checks".to_owned(),
                type_text: None,
                set_value: None,
                dry_run: false,
                expect: Some(ExpectCondition::TextContains {
                    substring: "Checks Passed".to_owned(),
                }),
            },
            None,
        )
        .expect("act + satisfied expect must succeed");
    assert_eq!(ok.resolved_ref, "e3");
    assert!(ok.expect_verified);

    // Unmet `expect` fails with `ExpectConditionFailed`
    let failed = supervisor
        .act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "e3".to_owned(),
                type_text: None,
                set_value: None,
                dry_run: false,
                expect: Some(ExpectCondition::TextContains {
                    substring: "Deployment Complete".to_owned(),
                }),
            },
            None,
        )
        .expect_err("unmet expect must return error");
    assert!(matches!(failed, DesktopError::ExpectConditionFailed { .. }));
}

#[tokio::test]
async fn read_only_call_chain_vs_mutating_act_capability_gating() {
    // 1. Direct `is_read_only_call_chain` classification
    assert!(
        is_read_only_call_chain(&[CallChainStep {
            method: "windows".to_owned(),
            args: vec![]
        }])
        .unwrap()
    );
    assert!(
        is_read_only_call_chain(&[
            CallChainStep {
                method: "window".to_owned(),
                args: vec![json!("win-editor")]
            },
            CallChainStep {
                method: "axDelta".to_owned(),
                args: vec![]
            }
        ])
        .unwrap()
    );
    assert!(
        !is_read_only_call_chain(&[
            CallChainStep {
                method: "window".to_owned(),
                args: vec![json!("win-editor")]
            },
            CallChainStep {
                method: "click".to_owned(),
                args: vec![json!(100.0), json!(100.0)]
            }
        ])
        .unwrap()
    );
    assert!(
        !is_read_only_call_chain(&[
            CallChainStep {
                method: "ref".to_owned(),
                args: vec![json!("e5")]
            },
            CallChainStep {
                method: "setValue".to_owned(),
                args: vec![json!("updated")]
            }
        ])
        .unwrap()
    );

    // Verify `classify_desktop_invocation` separates `SchedulingClass::Read` vs `SchedulingClass::Exec` + `ApprovalSeverity::Critical`
    let read_auth = classify_desktop_invocation(&json!({
        "action": "call",
        "chain": [
            { "method": "window", "args": ["win-editor"] },
            { "method": "observe", "args": [] }
        ]
    }))
    .unwrap();
    assert_eq!(read_auth.scheduling_class, SchedulingClass::Read);
    assert!(read_auth.is_read_only);

    let exec_auth = classify_desktop_invocation(&json!({
        "action": "act",
        "window_id": "win-editor",
        "target": "e3"
    }))
    .unwrap();
    assert_eq!(exec_auth.scheduling_class, SchedulingClass::Exec);
    assert_eq!(exec_auth.approval_severity, ApprovalSeverity::Critical);
    assert!(!exec_auth.is_read_only);

    // 2. Execute through `DesktopTool` with ONLY `desktop-observe` capability!
    let tool = DesktopTool::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let observe_only_grants = vec![cap_handle(DESKTOP_OBSERVE_CAPABILITY_HANDLE)];
    let chain_schema = &tool.descriptor().input_schema_json["properties"]["chain"];
    assert_eq!(chain_schema["items"]["type"], "object");
    assert!(chain_schema["items"]["properties"]["args"]["items"].is_object());

    let obs_out = tool
        .execute(
            make_invocation(
                1,
                DESKTOP_TOOL_ID,
                json!({
                    "action": "call",
                    "chain": [
                        { "method": "window", "args": ["win-editor"] },
                        { "method": "observe", "args": [] }
                    ]
                }),
                observe_only_grants.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("read-only observe call chain must succeed with desktop-observe grant");
    assert!(!obs_out.is_error);
    assert_eq!(obs_out.details_json["screenshot"]["model_width"], 1280);
    assert_eq!(obs_out.details_json["screenshot"]["model_height"], 720);

    // Mutating `act` and mutating `call` chain MUST be denied fail-closed when caller lacks `desktop-act`!
    let denied_act = tool
        .execute(
            make_invocation(
                2,
                DESKTOP_TOOL_ID,
                json!({
                    "action": "act",
                    "window_id": "win-editor",
                    "target": "e3"
                }),
                observe_only_grants.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect_err("mutating act without desktop-act must fail closed");
    assert!(matches!(denied_act, SdkError::CapabilityDenied(_)));

    let denied_call = tool
        .execute(
            make_invocation(
                3,
                DESKTOP_TOOL_ID,
                json!({
                    "action": "call",
                    "chain": [
                        { "method": "window", "args": ["win-editor"] },
                        { "method": "click", "args": [200.0, 200.0] }
                    ]
                }),
                observe_only_grants,
            ),
            make_ctx(3),
        )
        .await
        .expect_err("mutating call chain without desktop-act must fail closed");
    assert!(matches!(denied_call, SdkError::CapabilityDenied(_)));
}

#[test]
fn instance_isolation_zero_ambient_singletons_across_supervisors() {
    let mut sup_a = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let mut sup_b = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());

    sup_a.trigger_user_takeover();
    sup_a.backend_mut().set_secure_input(true, Some("polkit"));

    // Supervisor B shares zero global state with Supervisor A (§6.2)
    assert!(!sup_b.is_user_takeover_active());
    sup_b
        .keys(Some("win-editor"), "Ctrl+Shift+P", None)
        .expect("sup_b unaffected by sup_a takeover or secure input");
    sup_b
        .capture_frame(None)
        .expect("sup_b capture unaffected by sup_a secure input");
}

#[tokio::test]
async fn confined_protobuf_stdio_rpc_roundtrip_over_binary() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-desktop"));
    let args = ["--connection-epoch", "5"];

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-desktop-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    // Spawn inside strict zero-network, zero-subprocess OS confinement!
    let mut confined_child = if probe_confinement_support().is_ok() {
        let policy = ConfinementPolicy::new(&bin, "oms-tool-desktop-rpc-test")
            .with_allow_network(false)
            .with_allow_subprocess(false);
        Some(spawn_confined(&policy, args).expect("spawn confined oms-tool-desktop"))
    } else {
        None
    };

    let mut plain_child = if confined_child.is_none() {
        Some(
            tokio::process::Command::new(&bin)
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .expect("spawn oms-tool-desktop"),
        )
    } else {
        None
    };

    let client = if let Some(child) = &mut confined_child {
        RpcToolClient::connect(
            child.take_stdout().expect("stdout"),
            child.take_stdin().expect("stdin"),
            ConnectionEpoch::new(5),
            host_info,
            Arc::new(DenyAllHostCapProxy::new("unused in desktop test")),
            limits,
            WireDeadlines::default(),
        )
        .await
        .expect("confined RPC handshake must succeed")
    } else {
        RpcToolClient::from_child(
            plain_child.as_mut().unwrap(),
            ConnectionEpoch::new(5),
            host_info,
            Arc::new(DenyAllHostCapProxy::new("unused in desktop test")),
            limits,
            WireDeadlines::default(),
        )
        .await
        .expect("RPC handshake must succeed")
    };

    assert_eq!(client.peer_info().module_id, MODULE_ID);

    let tools = client.list_tools().await.expect("list_tools");
    assert_eq!(tools.len(), 3);
    let obs_desc = tools
        .iter()
        .find(|tool| tool.tool_id == DESKTOP_OBSERVE_TOOL_ID)
        .expect("desktop_observe advertised");
    assert_eq!(obs_desc.scheduling_class, SchedulingClass::Read);

    let act_desc = tools
        .iter()
        .find(|tool| tool.tool_id == DESKTOP_ACT_TOOL_ID)
        .expect("desktop_act advertised");
    assert_eq!(act_desc.scheduling_class, SchedulingClass::Exec);
    assert_eq!(act_desc.approval_severity, ApprovalSeverity::Critical);

    let observe_grant = vec![cap_handle(DESKTOP_OBSERVE_CAPABILITY_HANDLE)];
    let act_grant = vec![
        cap_handle(DESKTOP_OBSERVE_CAPABILITY_HANDLE),
        cap_handle(DESKTOP_ACT_CAPABILITY_HANDLE),
    ];

    // 1. Read-only `desktop_observe` over confined Protobuf stdio RPC
    let obs_out = client
        .invoke_tool(make_invocation(
            100,
            DESKTOP_OBSERVE_TOOL_ID,
            json!({
                "action": "observe",
                "window_id": "win-editor"
            }),
            observe_grant.clone(),
        ))
        .await
        .expect("RPC desktop_observe must succeed");
    assert!(!obs_out.is_error);
    assert_eq!(obs_out.details_json["screenshot"]["model_width"], 1280);
    assert_eq!(obs_out.details_json["screenshot"]["model_height"], 720);
    assert_eq!(obs_out.artifacts.len(), 0);
    assert!(
        !obs_out
            .content_blocks
            .iter()
            .any(|block| matches!(block, oms_contracts::ContentBlock::ImageRef { .. }))
    );
    let shot: DesktopScreenshot =
        serde_json::from_value(obs_out.details_json["screenshot"].clone())
            .expect("standalone screenshot remains inline");
    shot.png_bytes().expect("inline PNG matches digest");

    // 2. Mutating `desktop_act` denied when caller only holds `desktop-observe`!
    let denied = client
        .invoke_tool(make_invocation(
            101,
            DESKTOP_ACT_TOOL_ID,
            json!({
                "action": "act",
                "window_id": "win-editor",
                "target": "Run Checks"
            }),
            observe_grant,
        ))
        .await
        .expect_err("RPC desktop_act without desktop-act capability must fail closed");
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));

    // 3. Mutating `desktop_act` with `desktop-act` capability + `expect` post-condition succeeds!
    let act_out = client
        .invoke_tool(make_invocation(
            102,
            DESKTOP_ACT_TOOL_ID,
            json!({
                "action": "act",
                "window_id": "win-editor",
                "target": "Run Checks",
                "expect": {
                    "kind": "text_contains",
                    "substring": "Checks Passed"
                }
            }),
            act_grant,
        ))
        .await
        .expect("RPC desktop_act with desktop-act capability must succeed");
    assert!(!act_out.is_error);
    assert_eq!(act_out.details_json["resolved_ref"], "e3");
    assert_eq!(act_out.details_json["expect_verified"], true);

    client.shutdown();
    drop(client);

    if let Some(mut child) = confined_child {
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("confined child exits cleanly")
            .expect("wait confined");
        assert!(
            status.success(),
            "expected clean confined exit, got {status}"
        );
    } else if let Some(mut child) = plain_child {
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("child exits cleanly")
            .expect("wait child");
        assert!(status.success(), "expected clean exit, got {status}");
    }
}

#[test]
fn password_field_redacted_in_window_ax_and_blocked_in_value_equals_expect() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    supervisor.backend_mut().open_password_dialog("win-editor");

    // 1. `ExpectCondition::ValueEquals` on a PasswordText / is_secure node MUST fail closed with
    // `SecureInputBlocked` and MUST NEVER leak the secret value in the error message (both mismatch and match).
    let wrong_err = supervisor
        .expect(
            "win-editor",
            &ExpectCondition::ValueEquals {
                ax_ref: "pwd-input".to_owned(),
                expected: "not-the-password".to_owned(),
            },
        )
        .expect_err("ValueEquals mismatch on password field must fail closed");
    assert!(
        matches!(wrong_err, DesktopError::SecureInputBlocked { .. }),
        "expected SecureInputBlocked, got {wrong_err:?}"
    );
    assert!(
        !wrong_err.to_string().contains("hunter2"),
        "error message leaked password value: {wrong_err}"
    );

    let exact_err = supervisor
        .expect(
            "win-editor",
            &ExpectCondition::ValueEquals {
                ax_ref: "pwd-input".to_owned(),
                expected: "hunter2".to_owned(),
            },
        )
        .expect_err("ValueEquals exact match on password field must also fail closed (no oracle)");
    assert!(
        matches!(exact_err, DesktopError::SecureInputBlocked { .. }),
        "expected SecureInputBlocked, got {exact_err:?}"
    );
    assert!(
        !exact_err.to_string().contains("hunter2"),
        "error message leaked password value: {exact_err}"
    );

    // 2. `window(id).ax()` call chain MUST recursively redact password/secure `AxNode` values before serializing `roots`.
    let ax_resp = supervisor
        .execute_call_chain(
            &[
                CallChainStep {
                    method: "window".to_owned(),
                    args: vec![json!("win-editor")],
                },
                CallChainStep {
                    method: "ax".to_owned(),
                    args: vec![],
                },
            ],
            None,
        )
        .expect("window.ax() call chain succeeds with redacted password nodes");

    let serialized = serde_json::to_string(&ax_resp).expect("serialize ax response");
    assert!(
        !serialized.contains("hunter2"),
        "window(id).ax() leaked raw password value in JSON: {serialized}"
    );
    assert!(
        serialized.contains("[REDACTED]"),
        "window(id).ax() must mark password field value as [REDACTED]: {serialized}"
    );

    // Verify nested `pwd-input` inside `roots` specifically has `value == "[REDACTED]"`
    let roots: Vec<AxNode> =
        serde_json::from_value(ax_resp["roots"].clone()).expect("deserialize roots");
    let pwd_node = roots
        .iter()
        .find_map(|root| root.find_by_ref("pwd-input"))
        .expect("pwd-input present in roots");
    assert_eq!(pwd_node.value.as_deref(), Some("[REDACTED]"));
}

#[test]
fn gesture_blocked_fail_closed_during_secure_input_and_focused_password_text() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());

    // Case 1: Focused PasswordText node freezes pointer gestures
    supervisor.backend_mut().open_password_dialog("win-editor");
    let err_click = supervisor
        .gesture(
            Some("win-editor"),
            GestureSpec::Click {
                x: 400.0,
                y: 300.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect_err("gesture click must fail closed when PasswordText is focused");
    assert!(matches!(err_click, DesktopError::SecureInputBlocked { .. }));

    let err_chain_click = supervisor
        .execute_call_chain(
            &[
                CallChainStep {
                    method: "window".to_owned(),
                    args: vec![json!("win-editor")],
                },
                CallChainStep {
                    method: "click".to_owned(),
                    args: vec![json!(400.0), json!(300.0)],
                },
            ],
            None,
        )
        .expect_err("window.click call chain must fail closed during secure input");
    assert!(matches!(
        err_chain_click,
        DesktopError::SecureInputBlocked { .. }
    ));
    assert!(
        supervisor.backend().recorded_events().is_empty(),
        "no pointer event may reach backend during PasswordText freeze"
    );

    // Case 2: OS-level secure_input_active freezes pointer gestures
    supervisor
        .backend_mut()
        .close_dialog("win-editor", "pwd-dlg", Some("e5"));
    supervisor
        .backend_mut()
        .set_secure_input(true, Some("sudo"));
    let err_os_sec = supervisor
        .gesture(
            None,
            GestureSpec::Drag {
                from_x: 100.0,
                from_y: 100.0,
                to_x: 200.0,
                to_y: 200.0,
                button: MouseButton::Left,
            },
            None,
        )
        .expect_err("gesture drag must fail closed when OS secure_input_active is true");
    assert!(matches!(
        err_os_sec,
        DesktopError::SecureInputBlocked { .. }
    ));
    assert!(
        supervisor.backend().recorded_events().is_empty(),
        "no pointer event may reach backend during OS secure input"
    );

    // Clearing secure input restores pointer gestures
    supervisor.backend_mut().set_secure_input(false, None);
    supervisor
        .gesture(
            Some("win-editor"),
            GestureSpec::Move { x: 120.0, y: 120.0 },
            None,
        )
        .expect("gesture succeeds once secure input clears");
}

#[test]
fn destructive_keychords_blocked_even_with_extra_modifiers() {
    let policy = KeychordPolicy::default();
    for bypass in [
        "Alt+F4",
        "Meta+Alt+F4",
        "Shift+Alt+F4",
        "Ctrl+Alt+F4",
        "Ctrl+Meta+Alt+F4",
        "Meta+Q",
        "Meta+Alt+Q",
        "Ctrl+Meta+Q",
        "Shift+Meta+Q",
        "Ctrl+Alt+Meta+Q",
        "Ctrl+Alt+Delete",
        "Ctrl+Alt+Shift+Delete",
        "Ctrl+Alt+Meta+Delete",
        "Ctrl+Alt+Shift+Backspace",
        "Ctrl+Alt+Meta+F2",
    ] {
        assert!(
            matches!(
                parse_and_validate_keychord(bypass, policy),
                Err(DesktopError::DangerousKeychordBlocked { .. })
            ),
            "destructive keychord `{bypass}` with extra modifiers must remain blocked"
        );
    }

    // Non-destructive chords remain permitted
    for safe in ["Ctrl+Shift+Q", "Alt+Shift+Q", "Ctrl+Shift+F4", "Ctrl+C"] {
        parse_and_validate_keychord(safe, policy)
            .unwrap_or_else(|error| panic!("safe chord `{safe}` should be allowed, got {error}"));
    }
}

#[test]
fn compaction_kernel_verified_dimension_fitting_and_overflow_free_coordinate_mapping() {
    use oms_compaction_kernel::{
        MAX_CAPTURE_H, MAX_CAPTURE_W, fit_capture_dimensions, fit_standard_capture_dimensions,
        map_model_point_to_native,
    };

    // 1. Constants are bound directly to the Verus-verified `oms-compaction-kernel`
    assert_eq!(COORDINATE_SAFE_MAX_CAPTURE_WIDTH, MAX_CAPTURE_W);
    assert_eq!(COORDINATE_SAFE_MAX_CAPTURE_HEIGHT, MAX_CAPTURE_H);

    // 2. Standard and custom capture fitting match `oms-compaction-kernel` across aspect ratios
    //    including portrait, 1:1 unscaled, and extreme `u32::MAX` overflow-free dimensions
    for (nw, nh) in [
        (1024, 768),
        (1280, 896),
        (1920, 1440),
        (2560, 1440),
        (3840, 2160),
        (1200, 2400),
        (u32::MAX, u32::MAX),
    ] {
        let expected = fit_standard_capture_dimensions(nw, nh).expect("kernel fit");
        let transform = CoordinateTransform::from_native_resolution(nw, nh).expect("transform");
        assert_eq!((transform.model_width, transform.model_height), expected);
        assert!(transform.is_coordinate_safe());

        // Exact integer pixel mapping delegates directly to `oms_compaction_kernel::map_model_point_to_native`
        let (mx, my) = (transform.model_width - 1, transform.model_height - 1);
        let expected_nat = map_model_point_to_native(
            mx,
            my,
            transform.model_width,
            transform.model_height,
            nw,
            nh,
        )
        .expect("kernel map");
        let actual_nat = transform
            .model_pixel_to_native_pixel(mx, my)
            .expect("model_pixel_to_native_pixel");
        assert_eq!(actual_nat, expected_nat);
        assert!(actual_nat.0 < nw && actual_nat.1 < nh);

        let expected_mod = map_model_point_to_native(
            actual_nat.0,
            actual_nat.1,
            nw,
            nh,
            transform.model_width,
            transform.model_height,
        )
        .expect("kernel inverse map");
        let actual_mod = transform
            .native_pixel_to_model_pixel(actual_nat.0, actual_nat.1)
            .expect("native_pixel_to_model_pixel");
        assert_eq!(actual_mod, expected_mod);
        assert!(actual_mod.0 < transform.model_width && actual_mod.1 < transform.model_height);

        // Edge-of-frame `f64` coordinate strictly stays in-bounds `< native`
        let edge = transform
            .model_to_display_point(
                f64::from(transform.model_width).next_down(),
                f64::from(transform.model_height).next_down(),
            )
            .expect("edge point maps strictly in-bounds");
        assert!(edge.native_pixel_x < f64::from(nw));
        assert!(edge.native_pixel_y < f64::from(nh));
    }

    // 3. Custom max bounds use `fit_capture_dimensions`
    let custom_expected = fit_capture_dimensions(3840, 2160, 640, 480).expect("custom fit");
    let custom = CoordinateTransform::new(3840, 2160, -1920, 100, 1920, 1080, 2.0, 640, 480)
        .expect("custom transform");
    assert_eq!((custom.model_width, custom.model_height), custom_expected);

    // Non-zero negative display origin logical <-> model roundtrip
    let (mx, my) = custom
        .logical_to_model_point(-960.0, 640.0)
        .expect("logical_to_model_point");
    let mapped = custom
        .model_to_display_point(mx, my)
        .expect("model_to_display_point");
    assert!((mapped.logical_x - (-960.0)).abs() < 1e-9);
    assert!((mapped.logical_y - 640.0).abs() < 1e-9);
    assert!((mapped.native_pixel_x - 1920.0).abs() < 1e-9);
    assert!((mapped.native_pixel_y - 1080.0).abs() < 1e-9);

    // 4. Non-divisible 4:3 aspect ratio (`1920x1440 -> 1195x896`) bidirectional roundtrip accuracy
    let four_three = CoordinateTransform::from_native_resolution(1920, 1440).expect("4:3");
    for (nx, ny) in [(0.0, 0.0), (500.0, 777.0), (1919.5, 1439.25)] {
        let (mx, my) = four_three.display_to_model_point(nx, ny).expect("forward");
        let back = four_three.model_to_display_point(mx, my).expect("inverse");
        assert!((back.native_pixel_x - nx).abs() < 1e-9);
        assert!((back.native_pixel_y - ny).abs() < 1e-9);
    }

    // 5. Zero dimensions & out-of-bounds integer pixels fail closed via kernel error mapping
    assert!(matches!(
        CoordinateTransform::from_native_resolution(0, 1080),
        Err(DesktopError::InvalidCoordinate { .. })
    ));
    assert!(matches!(
        CoordinateTransform::new(1920, 1080, 0, 0, 1920, 1080, 1.0, 0, 896),
        Err(DesktopError::InvalidCoordinate { .. })
    ));
    assert!(matches!(
        four_three.model_pixel_to_native_pixel(four_three.model_width, 0),
        Err(DesktopError::InvalidCoordinate { .. })
    ));
}

#[test]
fn act_press_and_ref_call_chains_fail_closed_during_secure_input_and_focused_password_text() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());

    // Case 1: Focused PasswordText dialog freezes non-dry-run `act` press and `ref(...)` actions
    // even when targeting an ordinary non-password button (`pwd-cancel` or `e3`).
    supervisor.backend_mut().open_password_dialog("win-editor");

    for target in ["pwd-cancel", "e3"] {
        let err = supervisor
            .act(
                DesktopActRequest {
                    window_id: "win-editor".to_owned(),
                    target: target.to_owned(),
                    type_text: None,
                    set_value: None,
                    dry_run: false,
                    expect: None,
                },
                None,
            )
            .expect_err("act press must fail closed when PasswordText is focused");
        assert!(
            matches!(
                err,
                DesktopError::SecureInputBlocked { ref operation, .. } if operation == "act"
            ),
            "expected SecureInputBlocked(act) for target `{target}`, got {err:?}"
        );
    }

    for (ax_ref, method) in [
        ("pwd-cancel", "press"),
        ("pwd-cancel", "click"),
        ("pwd-cancel", "perform"),
        ("e3", "press"),
        ("missing-ref", "press"),
    ] {
        let err = supervisor
            .execute_call_chain(
                &[
                    CallChainStep {
                        method: "ref".to_owned(),
                        args: vec![json!(ax_ref)],
                    },
                    CallChainStep {
                        method: method.to_owned(),
                        args: vec![],
                    },
                ],
                None,
            )
            .expect_err("ref mutating call chain must fail closed when PasswordText is focused");
        assert!(
            matches!(
                err,
                DesktopError::SecureInputBlocked { ref operation, .. } if operation == "act"
            ),
            "expected SecureInputBlocked(act) for ref({ax_ref}).{method}(), got {err:?}"
        );
    }

    // Read-only `dry_run` still resolves without mutating the backend.
    let dry_run = supervisor
        .act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "e3".to_owned(),
                type_text: None,
                set_value: None,
                dry_run: true,
                expect: None,
            },
            None,
        )
        .expect("dry_run act does not mutate input");
    assert!(dry_run.dry_run);
    assert_eq!(dry_run.resolved_ref, "e3");
    assert!(
        supervisor.backend().recorded_events().is_empty(),
        "no AX press event may reach backend while PasswordText is focused"
    );

    // Case 2: OS-level secure_input_active freezes `act` press and `ref(...)` chains.
    supervisor
        .backend_mut()
        .close_dialog("win-editor", "pwd-dlg", Some("e5"));
    supervisor
        .backend_mut()
        .set_secure_input(true, Some("sudo"));

    let err_os_act = supervisor
        .act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "e3".to_owned(),
                type_text: None,
                set_value: None,
                dry_run: false,
                expect: None,
            },
            None,
        )
        .expect_err("act press must fail closed when OS secure_input_active is true");
    assert!(matches!(
        err_os_act,
        DesktopError::SecureInputBlocked { ref operation, .. } if operation == "act"
    ));

    for (ax_ref, method) in [
        ("e3", "press"),
        ("e3", "click"),
        ("e3", "perform"),
        ("missing-ref", "press"),
    ] {
        let err_os_chain = supervisor
            .execute_call_chain(
                &[
                    CallChainStep {
                        method: "ref".to_owned(),
                        args: vec![json!(ax_ref)],
                    },
                    CallChainStep {
                        method: method.to_owned(),
                        args: vec![],
                    },
                ],
                None,
            )
            .expect_err("ref call chain must fail closed when OS secure_input_active is true");
        assert!(
            matches!(
                err_os_chain,
                DesktopError::SecureInputBlocked { ref operation, .. } if operation == "act"
            ),
            "expected SecureInputBlocked(act) for ref({ax_ref}).{method}(), got {err_os_chain:?}"
        );
    }

    assert!(
        supervisor.backend().recorded_events().is_empty(),
        "no AX press event may reach backend during OS secure input"
    );

    // Clearing secure input restores both direct `act` press and `ref(...).press()`.
    supervisor.backend_mut().set_secure_input(false, None);
    let ok_act = supervisor
        .act(
            DesktopActRequest {
                window_id: "win-editor".to_owned(),
                target: "e3".to_owned(),
                type_text: None,
                set_value: None,
                dry_run: false,
                expect: None,
            },
            None,
        )
        .expect("act press succeeds once secure input clears");
    assert_eq!(ok_act.resolved_ref, "e3");
    assert_eq!(ok_act.performed_action, "press");

    let ok_chain = supervisor
        .execute_call_chain(
            &[
                CallChainStep {
                    method: "ref".to_owned(),
                    args: vec![json!("e3")],
                },
                CallChainStep {
                    method: "press".to_owned(),
                    args: vec![],
                },
            ],
            None,
        )
        .expect("ref.press succeeds once secure input clears");
    assert_eq!(ok_chain["resolved_ref"], "e3");
    assert_eq!(ok_chain["performed_action"], "press");
}
