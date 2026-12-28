//! Behavior-named tests for multimodal `ImageRef` PNG emission, pure-safe-Rust PNG decoding,
//! region/window capture, physical Escape takeover guard, app launch allowlist/capability gating,
//! menu bar inspection, and scoped `DisplayAwakeHold` Drop release.

#![forbid(unsafe_code)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use oms_contracts::{
    ApprovalSeverity, BlobRef, BranchId, CapabilitySpec, ContentBlock, ContentDigest,
    LogicalCallId, ResourceHandleId, SchedulingClass, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_desktop::{
    AppLaunchAllowlist, CallChainStep, CaptureRegion, CapturedFrame, DESKTOP_ACT_CAPABILITY_HANDLE,
    DESKTOP_ACT_TOOL_ID, DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE, DESKTOP_OBSERVE_CAPABILITY_HANDLE,
    DESKTOP_OBSERVE_TOOL_ID, DESKTOP_TOOL_ID, DesktopActTool, DesktopError, DesktopObserveTool,
    DesktopSupervisor, DesktopTool, DisplayAwakeConfig, EscapeTakeoverGuard, GestureSpec,
    LaunchAppRequest, MAX_APP_ID_LEN, Modifiers, MouseButton, PNG_MEDIA_TYPE,
    SimulatedEscapeMonitor, VirtualDesktopEvent, VirtualLinuxDesktopBackend,
    classify_desktop_invocation, decode_png_to_rgba, desktop_launch_app_handle,
    sniff_png_dimensions,
};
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

fn cap_handles(handles: &[&str]) -> Vec<CapabilitySpec> {
    vec![CapabilitySpec::ProcessSpawn {
        allowed_program_handles: handles
            .iter()
            .map(|handle| ResourceHandleId::new(*handle).expect("valid handle"))
            .collect(),
        allow_network: false,
    }]
}

#[test]
fn png_codec_roundtrips_rgba_frames_and_rejects_corrupted_crc_or_truncated_headers() {
    let mut frame = CapturedFrame::solid(16, 12, [12, 34, 56, 255]).expect("solid frame");
    // Stamp distinct corner pixel to verify pixel-exact roundtrip
    frame.rgba[0..4].copy_from_slice(&[250, 128, 64, 200]);

    let encoded = frame.encode_png().expect("encode png");
    assert_eq!(sniff_png_dimensions(&encoded).expect("sniff"), (16, 12));

    let decoded = decode_png_to_rgba(&encoded).expect("decode png");
    assert_eq!(decoded.width, 16);
    assert_eq!(decoded.height, 12);
    assert_eq!(decoded.rgba, frame.rgba);

    // Flipping a byte inside IHDR/IDAT triggers CRC verification failure fail-closed
    let mut corrupted = encoded.clone();
    corrupted[20] ^= 0xFF;
    assert!(
        decode_png_to_rgba(&corrupted).is_err(),
        "corrupted PNG CRC must fail closed"
    );

    // Truncated header fails closed
    assert!(decode_png_to_rgba(&encoded[..10]).is_err());
    assert!(sniff_png_dimensions(b"not-a-png").is_err());
}

#[test]
fn png_codec_decodes_rgb_grayscale_indexed_and_paeth_filtered_pngs() {
    use std::io::Write as _;

    use flate2::{Compression, write::ZlibEncoder};

    fn write_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
        let len = u32::try_from(data.len()).unwrap();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&chunk_type);
        out.extend_from_slice(data);
        let mut crc = crc32fast::Hasher::new();
        crc.update(&chunk_type);
        crc.update(data);
        out.extend_from_slice(&crc.finalize().to_be_bytes());
    }

    fn build_png(
        width: u32,
        height: u32,
        color_type: u8,
        palette: Option<&[u8]>,
        trns: Option<&[u8]>,
        scanlines: &[u8],
    ) -> Vec<u8> {
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&height.to_be_bytes());
        ihdr[8] = 8;
        ihdr[9] = color_type;
        write_chunk(&mut png, *b"IHDR", &ihdr);
        if let Some(plte) = palette {
            write_chunk(&mut png, *b"PLTE", plte);
        }
        if let Some(alpha) = trns {
            write_chunk(&mut png, *b"tRNS", alpha);
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(scanlines).unwrap();
        let compressed = enc.finish().unwrap();
        write_chunk(&mut png, *b"IDAT", &compressed);
        write_chunk(&mut png, *b"IEND", &[]);
        png
    }

    // 1. 2x2 RGB (color type 2) with Sub filter (1) on row 0 and Paeth filter (4) on row 1
    // Row 0 true pixels: (10, 20, 30), (25, 40, 60) -> Sub: [1, 10, 20, 30, 15, 20, 30]
    // Row 1 true pixels: (10, 20, 30), (25, 40, 60) -> Up/Paeth delta 0: [4, 0, 0, 0, 0, 0, 0]
    let rgb_png = build_png(
        2,
        2,
        2,
        None,
        None,
        &[1, 10, 20, 30, 15, 20, 30, 4, 0, 0, 0, 0, 0, 0],
    );
    let rgb_decoded = decode_png_to_rgba(&rgb_png).expect("decode filtered RGB PNG");
    assert_eq!(
        rgb_decoded.rgba,
        vec![
            10, 20, 30, 255, 25, 40, 60, 255, // row 0
            10, 20, 30, 255, 25, 40, 60, 255, // row 1
        ]
    );

    // 2. 2x2 Grayscale (color type 0) with None (0) on row 0 and Average (3) on row 1
    // Row 0: [0, 100, 200] -> pixels 100, 200
    // Row 1 Average: pixel 0 left=0, above=100 -> avg=50; raw=10 -> 60
    //                pixel 1 left=60, above=200 -> avg=130; raw=20 -> 150
    let gray_png = build_png(2, 2, 0, None, None, &[0, 100, 200, 3, 10, 20]);
    let gray_decoded = decode_png_to_rgba(&gray_png).expect("decode grayscale PNG");
    assert_eq!(
        gray_decoded.rgba,
        vec![
            100, 100, 100, 255, 200, 200, 200, 255, // row 0
            60, 60, 60, 255, 150, 150, 150, 255, // row 1
        ]
    );

    // 3. 2x1 Indexed PLTE + tRNS (color type 3)
    let indexed_png = build_png(
        2,
        1,
        3,
        Some(&[255, 0, 0, 0, 255, 0]),
        Some(&[128, 255]),
        &[0, 0, 1],
    );
    let idx_decoded = decode_png_to_rgba(&indexed_png).expect("decode indexed PNG");
    assert_eq!(idx_decoded.rgba, vec![255, 0, 0, 128, 0, 255, 0, 255]);
}

#[test]
fn escape_takeover_guard_halts_concurrent_thread_loop_atomically() {
    let guard = EscapeTakeoverGuard::new();
    let trigger = guard.trigger_handle();
    let started = Arc::new(AtomicUsize::new(0));
    let started_worker = Arc::clone(&started);
    let worker_guard = guard.clone();

    let worker = std::thread::spawn(move || {
        worker_guard.run_guarded_loop(1, 50_000, |step_idx| {
            started_worker.store(step_idx.saturating_add(1), Ordering::Release);
            std::thread::yield_now();
            Ok(())
        })
    });

    while started.load(Ordering::Acquire) == 0 {
        std::thread::yield_now();
    }
    trigger.trigger_escape();

    let outcome = worker.join().expect("worker thread joins cleanly");
    assert!(
        matches!(outcome, Err(DesktopError::UserTakeoverActive { .. })),
        "concurrent automation loop must abort on cross-thread Escape trigger, got: {outcome:?}"
    );
    assert!(guard.is_triggered());
    assert_eq!(guard.escape_count(), 1);
}

#[tokio::test]
async fn call_screenshots_are_inline_only_without_a_recorder() {
    let tool = DesktopTool::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    for recorded in [false, true] {
        if recorded {
            tool.supervisor()
                .lock()
                .expect("supervisor")
                .set_image_blob_recorder(Some(Arc::new(|blob, _, bytes| {
                    blob.verify_sha256_bytes(bytes).expect("recorded digest");
                    Ok(())
                })));
        }

        for method in ["screenshot", "observe"] {
            let output = tool
                .execute(
                    make_invocation(
                        1,
                        DESKTOP_TOOL_ID,
                        json!({"action": "call", "chain": [{"method": method}]}),
                        cap_handles(&[DESKTOP_OBSERVE_CAPABILITY_HANDLE]),
                    ),
                    make_ctx(1),
                )
                .await
                .expect("call");
            let shot = output
                .details_json
                .get("screenshot")
                .unwrap_or(&output.details_json);
            assert!(shot["sha256_hex"].is_string());
            assert_eq!(shot.get("png_base64").is_none(), recorded);
            assert_eq!(output.artifacts.len(), usize::from(recorded));
            assert_eq!(
                output
                    .content_blocks
                    .iter()
                    .any(|block| matches!(block, ContentBlock::ImageRef { .. })),
                recorded
            );
        }
    }
}

#[tokio::test]
async fn fullscreen_region_and_window_screenshots_emit_verified_multimodal_image_refs() {
    type RecordedBlobList = Arc<Mutex<Vec<(BlobRef, String, Vec<u8>)>>>;
    let recorded_blobs: RecordedBlobList = Arc::new(Mutex::new(Vec::new()));
    let recorder_clone = Arc::clone(&recorded_blobs);

    let supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440())
        .with_image_blob_recorder(Arc::new(move |blob_ref, media_type, bytes| {
            recorder_clone.lock().expect("blobs lock").push((
                blob_ref.clone(),
                media_type.to_owned(),
                bytes.to_vec(),
            ));
            Ok(())
        }));
    let shared = Arc::new(Mutex::new(supervisor));
    let observe_tool = DesktopObserveTool::new(Arc::clone(&shared));
    let observe_grant = cap_handles(&[DESKTOP_OBSERVE_CAPABILITY_HANDLE]);

    // 1. Fullscreen `observe` emits ContentBlock::ImageRef + ToolArtifact + invokes blob recorder
    let obs_out = observe_tool
        .execute(
            make_invocation(
                1,
                DESKTOP_OBSERVE_TOOL_ID,
                json!({ "action": "observe", "window_id": "win-editor" }),
                observe_grant.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("observe succeeds");

    let obs_image_block = obs_out
        .content_blocks
        .iter()
        .find_map(|block| match block {
            ContentBlock::ImageRef {
                blob_ref,
                media_type,
            } => Some((blob_ref.clone(), media_type.clone())),
            _ => None,
        })
        .expect("observe must emit ContentBlock::ImageRef");
    assert_eq!(obs_image_block.1, PNG_MEDIA_TYPE);
    assert_eq!(obs_out.artifacts.len(), 1);
    assert_eq!(obs_out.artifacts[0].blob_ref, obs_image_block.0);
    assert!(
        obs_out.details_json["screenshot"]
            .get("png_base64")
            .is_none()
    );

    // 2. Region `capture_region` crops 400x300 logical region (800x600 physical @ 2x DPI) -> valid PNG ImageRef
    let reg_out = observe_tool
        .execute(
            make_invocation(
                2,
                DESKTOP_OBSERVE_TOOL_ID,
                json!({
                    "action": "capture_region",
                    "region": { "x": 100, "y": 80, "width": 400, "height": 300 }
                }),
                observe_grant.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("capture_region succeeds");

    let reg_blob = reg_out
        .content_blocks
        .iter()
        .find_map(|block| match block {
            ContentBlock::ImageRef {
                blob_ref,
                media_type,
            } => {
                assert_eq!(media_type, PNG_MEDIA_TYPE);
                Some(blob_ref.clone())
            }
            _ => None,
        })
        .expect("capture_region must emit ContentBlock::ImageRef");
    assert_eq!(reg_out.artifacts.len(), 1);
    assert_eq!(reg_out.artifacts[0].blob_ref, reg_blob);
    assert!(
        reg_out.details_json["screenshot"]
            .get("png_base64")
            .is_none()
    );
    assert_eq!(reg_out.details_json["image_ref"]["width"], 800);
    assert_eq!(reg_out.details_json["image_ref"]["height"], 600);

    // 3. Window `capture_window` isolates `win-editor` (900x620 logical -> 1800x1240 physical -> coordinate-safe <= 1280x896)
    let win_out = observe_tool
        .execute(
            make_invocation(
                3,
                DESKTOP_OBSERVE_TOOL_ID,
                json!({ "action": "capture_window", "window_id": "win-editor" }),
                observe_grant,
            ),
            make_ctx(3),
        )
        .await
        .expect("capture_window succeeds");

    let win_blob = win_out
        .content_blocks
        .iter()
        .find_map(|block| match block {
            ContentBlock::ImageRef {
                blob_ref,
                media_type,
            } => {
                assert_eq!(media_type, PNG_MEDIA_TYPE);
                Some(blob_ref.clone())
            }
            _ => None,
        })
        .expect("capture_window must emit ContentBlock::ImageRef");
    assert_eq!(win_out.artifacts.len(), 1);
    assert_eq!(win_out.artifacts[0].blob_ref, win_blob);
    assert!(
        win_out.details_json["screenshot"]
            .get("png_base64")
            .is_none()
    );
    let win_w = win_out.details_json["image_ref"]["width"].as_u64().unwrap();
    let win_h = win_out.details_json["image_ref"]["height"]
        .as_u64()
        .unwrap();
    assert!(win_w <= 1280 && win_h <= 896 && win_w > 0 && win_h > 0);

    // 4. Every recorded PNG blob verifies against its content-addressed SHA-256 BlobRef
    let blobs = recorded_blobs.lock().expect("blobs");
    assert_eq!(blobs.len(), 3);
    for (blob_ref, media_type, png_bytes) in blobs.iter() {
        assert_eq!(media_type, PNG_MEDIA_TYPE);
        blob_ref
            .verify_sha256_bytes(png_bytes)
            .expect("blob_ref SHA-256 digest matches raw PNG bytes");
        let digest = ContentDigest::sha256_of(png_bytes);
        assert_eq!(BlobRef::from_sha256_digest(&digest), *blob_ref);
        assert!(sniff_png_dimensions(png_bytes).is_ok());
    }
}

#[test]
fn region_and_window_captures_fail_closed_or_redact_during_password_dialog_and_reject_oob_regions()
{
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());

    // Out-of-bounds region fails closed without altering last_transform
    let oob = supervisor.capture_region(
        None,
        CaptureRegion {
            x: 1200,
            y: 0,
            width: 400,
            height: 200,
        },
        false,
    );
    assert!(matches!(oob, Err(DesktopError::InvalidCoordinate { .. })));
    assert_eq!(supervisor.last_transform(), None);

    // Zero-dimension region fails closed
    let zero = supervisor.capture_region(
        None,
        CaptureRegion {
            x: 0,
            y: 0,
            width: 0,
            height: 100,
        },
        false,
    );
    assert!(matches!(zero, Err(DesktopError::InvalidCoordinate { .. })));

    // Open password dialog on unfocused `win-term`: region & window captures MUST fail closed unredacted
    supervisor.backend_mut().open_password_dialog("win-term");
    assert!(matches!(
        supervisor.capture_region(
            None,
            CaptureRegion {
                x: 40,
                y: 40,
                width: 200,
                height: 200
            },
            false
        ),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.capture_window("win-editor", false),
        Err(DesktopError::SecureInputBlocked { .. })
    ));

    // Redacted mode returns scrubbed pixels with `redacted == true`
    let redacted_reg = supervisor
        .capture_region(
            None,
            CaptureRegion {
                x: 40,
                y: 40,
                width: 200,
                height: 200,
            },
            true,
        )
        .expect("redacted region capture");
    assert!(redacted_reg.screenshot.redacted);

    let redacted_win = supervisor
        .capture_window("win-editor", true)
        .expect("redacted window capture");
    assert!(redacted_win.screenshot.redacted);
}

#[test]
fn escape_takeover_guard_immediately_halts_automation_loop_and_fences_supervisor_mutations() {
    let monitor = SimulatedEscapeMonitor::new();
    let guard = EscapeTakeoverGuard::with_monitor(&monitor).expect("attach simulated monitor");
    assert!(monitor.is_running());
    assert!(!guard.is_triggered());

    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440())
        .with_escape_guard(guard.clone());

    // Simulate a 10-step automation loop where the human presses physical Escape during step 2!
    let executed_steps = AtomicUsize::new(0);
    let monitor_ref = monitor.clone();
    let loop_err = guard
        .run_guarded_loop(supervisor.owner_epoch(), 10, |step_idx| {
            executed_steps.fetch_add(1, Ordering::AcqRel);
            if step_idx == 2 {
                monitor_ref.press_escape();
            }
            Ok(step_idx)
        })
        .expect_err("loop must halt immediately when physical Escape is pressed");

    assert!(matches!(loop_err, DesktopError::UserTakeoverActive { .. }));
    assert_eq!(
        executed_steps.load(Ordering::Acquire),
        3,
        "automation loop must stop immediately on step 2 with zero further iterations"
    );
    assert!(guard.is_triggered());
    assert_eq!(guard.escape_count(), 1);
    assert!(supervisor.is_user_takeover_active());

    // Every mutating supervisor action is immediately fenced out!
    assert!(matches!(
        supervisor.keys(Some("win-editor"), "Return", None),
        Err(DesktopError::UserTakeoverActive { .. })
    ));
    assert!(matches!(
        supervisor.gesture(
            Some("win-editor"),
            GestureSpec::Click {
                x: 100.0,
                y: 100.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        ),
        Err(DesktopError::UserTakeoverActive { .. })
    ));
    assert_eq!(supervisor.backend().recorded_events(), []);

    // Stale acknowledgement count (`0` when count is `1`) is refused fail-closed!
    assert!(matches!(
        supervisor.release_escape_takeover(2, 0),
        Err(DesktopError::UserTakeoverActive { .. })
    ));
    assert!(supervisor.is_user_takeover_active());

    // Acknowledging exact count `1` with strictly newer epoch `2` resumes mutations cleanly!
    let new_epoch = supervisor
        .release_escape_takeover(2, 1)
        .expect("acknowledge escape count 1 at epoch 2");
    assert_eq!(new_epoch, 2);
    assert!(!supervisor.is_user_takeover_active());

    supervisor
        .keys(Some("win-editor"), "Return", Some(2))
        .expect("keys succeed after acknowledged release");

    guard.detach_monitor();
    assert!(!monitor.is_running());
    assert_eq!(monitor.dropped_handle_count(), 1);
}

#[test]
fn escape_monitor_startup_or_poll_failure_trips_cancellation_fail_safe() {
    // 1. Startup error immediately trips cancellation fail-safe
    let failing_start = SimulatedEscapeMonitor::new();
    failing_start.inject_monitor_error("HID event tap permission revoked");
    let guard = EscapeTakeoverGuard::new();
    let err = guard
        .attach_monitor(&failing_start)
        .expect_err("monitor start failure must fail closed");
    assert!(err.to_string().contains("HID event tap"));
    assert!(
        guard.is_triggered(),
        "guard must trip fail-safe when Escape monitor fails to start"
    );

    // 2. Runtime poll error trips cancellation fail-safe before mutating
    let flaky = SimulatedEscapeMonitor::new();
    let runtime_guard = EscapeTakeoverGuard::with_monitor(&flaky).expect("start monitor");
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440())
        .with_escape_guard(runtime_guard.clone());

    flaky.inject_monitor_error("evdev listener disconnected");
    let refused = supervisor
        .type_text(Some("win-editor"), "should not send", None)
        .expect_err("monitor poll failure must halt mutation fail-safe");
    assert!(matches!(refused, DesktopError::UserTakeoverActive { .. }));
    assert!(runtime_guard.is_triggered());
    assert_eq!(supervisor.backend().recorded_events(), []);
}

#[tokio::test]
async fn launch_app_enforces_explicit_allowlist_and_capability_grants_including_call_chain() {
    // Authority classification requires dedicated `desktop-launch-app` handle
    let launch_auth = classify_desktop_invocation(&json!({
        "action": "launch_app",
        "app": "org.gnome.Calculator"
    }))
    .expect("classify launch_app");
    assert_eq!(launch_auth.scheduling_class, SchedulingClass::Exec);
    assert_eq!(launch_auth.approval_severity, ApprovalSeverity::Critical);
    assert!(!launch_auth.is_read_only);
    assert_eq!(
        launch_auth.required_handle,
        DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE
    );

    let apps_open_auth = classify_desktop_invocation(&json!({
        "action": "call",
        "chain": [{ "method": "apps.open", "args": ["org.gnome.Calculator"] }]
    }))
    .expect("classify apps.open call chain");
    assert_eq!(
        apps_open_auth.required_handle,
        DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE
    );

    // 1. Direct supervisor launch fails closed when allowlist is empty
    let mut sup = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let denied_empty = sup
        .launch_app(
            &LaunchAppRequest {
                app: "org.gnome.Calculator".to_owned(),
                args: Vec::new(),
            },
            None,
        )
        .expect_err("empty allowlist must deny launch_app fail-closed");
    assert!(matches!(
        denied_empty,
        DesktopError::CapabilityDenied { .. }
    ));

    // Allowlist `org.gnome.Calculator` only (not `firefox`)
    sup.set_app_launch_allowlist(
        AppLaunchAllowlist::from_allowed(["org.gnome.Calculator"]).expect("allowlist"),
    );

    let shared = Arc::new(Mutex::new(sup));
    let unified = DesktopTool::from_supervisor(Arc::clone(&shared));
    let act_tool = DesktopActTool::new(Arc::clone(&shared));
    let observe_tool = DesktopObserveTool::new(Arc::clone(&shared));

    // 2. `desktop_observe` refuses `launch_app`
    let obs_denied = observe_tool
        .execute(
            make_invocation(
                10,
                DESKTOP_OBSERVE_TOOL_ID,
                json!({ "action": "launch_app", "app": "org.gnome.Calculator" }),
                cap_handles(&[
                    DESKTOP_OBSERVE_CAPABILITY_HANDLE,
                    DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE,
                ]),
            ),
            make_ctx(10),
        )
        .await
        .expect_err("desktop_observe must refuse launch_app");
    assert!(matches!(obs_denied, SdkError::CapabilityDenied(_)));

    // 3. Plain `desktop-act` WITHOUT `desktop-launch-app` is denied on BOTH `DesktopTool` and `DesktopActTool`
    let act_only = cap_handles(&[DESKTOP_ACT_CAPABILITY_HANDLE]);
    for (tool_id, res) in [
        (
            DESKTOP_TOOL_ID,
            unified
                .execute(
                    make_invocation(
                        11,
                        DESKTOP_TOOL_ID,
                        json!({ "action": "launch_app", "app": "org.gnome.Calculator" }),
                        act_only.clone(),
                    ),
                    make_ctx(11),
                )
                .await,
        ),
        (
            DESKTOP_ACT_TOOL_ID,
            act_tool
                .execute(
                    make_invocation(
                        12,
                        DESKTOP_ACT_TOOL_ID,
                        json!({ "action": "launch_app", "app": "org.gnome.Calculator" }),
                        act_only.clone(),
                    ),
                    make_ctx(12),
                )
                .await,
        ),
        (
            DESKTOP_TOOL_ID,
            unified
                .execute(
                    make_invocation(
                        13,
                        DESKTOP_TOOL_ID,
                        json!({
                            "action": "call",
                            "chain": [{ "method": "apps.open", "args": ["org.gnome.Calculator"] }]
                        }),
                        act_only,
                    ),
                    make_ctx(13),
                )
                .await,
        ),
    ] {
        assert!(
            matches!(res, Err(SdkError::CapabilityDenied(_))),
            "{tool_id} must refuse app launch without desktop-launch-app grant, got: {res:?}"
        );
    }

    // 4. Scoped per-app grant `desktop-launch-app:org.gnome.calculator` permits matching allowlisted app
    let calc_handle = desktop_launch_app_handle("org.gnome.Calculator");
    let launched = unified
        .execute(
            make_invocation(
                14,
                DESKTOP_TOOL_ID,
                json!({
                    "action": "launch_app",
                    "app": "org.gnome.Calculator",
                    "args": ["--mode", "basic"]
                }),
                cap_handles(&[&calc_handle]),
            ),
            make_ctx(14),
        )
        .await
        .expect("allowlisted app with scoped per-app grant must succeed");
    assert_eq!(launched.details_json["resolved_id"], "org.gnome.Calculator");

    // 5. Same grant refuses a non-allowlisted app (`firefox`), AND wildcard grant also refuses non-allowlisted app!
    let unallowlisted = unified
        .execute(
            make_invocation(
                15,
                DESKTOP_TOOL_ID,
                json!({ "action": "launch_app", "app": "firefox" }),
                cap_handles(&[DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE]),
            ),
            make_ctx(15),
        )
        .await
        .expect_err("unallowlisted app must fail closed even with wildcard launch grant");
    assert!(matches!(unallowlisted, SdkError::CapabilityDenied(_)));

    // Confirm only the single allowlisted LaunchApp event reached the backend
    let guard = shared.lock().expect("sup lock");
    let recorded_launches: Vec<_> = guard
        .backend()
        .recorded_events()
        .iter()
        .filter(|event| matches!(event, VirtualDesktopEvent::LaunchApp { .. }))
        .collect();
    assert_eq!(recorded_launches.len(), 1);
}

#[tokio::test]
async fn scoped_launch_app_capability_rejects_untrimmed_control_and_oversized_targets_fail_closed()
{
    let mut sup = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    sup.set_app_launch_allowlist(
        AppLaunchAllowlist::from_allowed(["org.gnome.Calculator"]).expect("allowlist"),
    );

    let shared = Arc::new(Mutex::new(sup));
    let unified = DesktopTool::from_supervisor(Arc::clone(&shared));
    let act_tool = DesktopActTool::new(Arc::clone(&shared));

    let calc_handle = desktop_launch_app_handle("org.gnome.Calculator");
    let scoped_grant = cap_handles(&[&calc_handle]);

    let oversized_padded = format!("{}org.gnome.Calculator", " ".repeat(MAX_APP_ID_LEN));
    let invalid_targets = [
        " org.gnome.Calculator ",
        " org.gnome.Calculator",
        "org.gnome.Calculator ",
        "\norg.gnome.Calculator\r",
        "\torg.gnome.Calculator",
        "org.gnome.Calculator\0",
        oversized_padded.as_str(),
    ];

    let mut next_call_id = 300u64;
    for bad_target in invalid_targets {
        for (tool_name, result) in [
            (
                "desktop.launch_app",
                unified
                    .execute(
                        make_invocation(
                            next_call_id,
                            DESKTOP_TOOL_ID,
                            json!({ "action": "launch_app", "app": bad_target }),
                            scoped_grant.clone(),
                        ),
                        make_ctx(next_call_id),
                    )
                    .await,
            ),
            (
                "desktop_act.launch_app",
                act_tool
                    .execute(
                        make_invocation(
                            next_call_id + 1,
                            DESKTOP_ACT_TOOL_ID,
                            json!({ "action": "launch_app", "app": bad_target }),
                            scoped_grant.clone(),
                        ),
                        make_ctx(next_call_id + 1),
                    )
                    .await,
            ),
            (
                "desktop.call(apps.open)",
                unified
                    .execute(
                        make_invocation(
                            next_call_id + 2,
                            DESKTOP_TOOL_ID,
                            json!({
                                "action": "call",
                                "chain": [{ "method": "apps.open", "args": [bad_target] }]
                            }),
                            scoped_grant.clone(),
                        ),
                        make_ctx(next_call_id + 2),
                    )
                    .await,
            ),
            (
                "desktop_act.call(apps.open)",
                act_tool
                    .execute(
                        make_invocation(
                            next_call_id + 3,
                            DESKTOP_ACT_TOOL_ID,
                            json!({
                                "action": "call",
                                "chain": [{ "method": "apps.open", "args": [bad_target] }]
                            }),
                            scoped_grant.clone(),
                        ),
                        make_ctx(next_call_id + 3),
                    )
                    .await,
            ),
        ] {
            assert!(
                matches!(result, Err(SdkError::CapabilityDenied(_))),
                "{tool_name} must deny invalid scoped launch target `{bad_target:?}` at capability check, got: {result:?}"
            );
        }
        next_call_id += 4;
    }

    // Confirm zero invalid launch requests ever reached the backend.
    {
        let guard = shared.lock().expect("sup lock");
        assert!(
            guard
                .backend()
                .recorded_events()
                .iter()
                .all(|event| !matches!(event, VirtualDesktopEvent::LaunchApp { .. })),
            "rejected scoped launch targets must never reach the backend"
        );
    }

    // Exact valid identifier with the same scoped grant succeeds cleanly.
    let valid_launch = unified
        .execute(
            make_invocation(
                next_call_id,
                DESKTOP_TOOL_ID,
                json!({ "action": "launch_app", "app": "org.gnome.Calculator" }),
                scoped_grant,
            ),
            make_ctx(next_call_id),
        )
        .await
        .expect("exact valid target with matching scoped grant succeeds");
    assert_eq!(
        valid_launch.details_json["resolved_id"],
        "org.gnome.Calculator"
    );

    // Tool-level `hold_display_awake` also rejects untrimmed leading/trailing spaces fail-closed.
    let untrimmed_hold = unified
        .execute(
            make_invocation(
                next_call_id + 1,
                DESKTOP_TOOL_ID,
                json!({
                    "action": "hold_display_awake",
                    "reason": " work ",
                    "max_duration_secs": 60
                }),
                cap_handles(&[DESKTOP_ACT_CAPABILITY_HANDLE]),
            ),
            make_ctx(next_call_id + 1),
        )
        .await
        .expect_err("hold_display_awake must reject untrimmed reason");
    assert!(matches!(untrimmed_hold, SdkError::InvalidArgument(_)));
    assert_eq!(
        shared
            .lock()
            .expect("sup lock")
            .backend()
            .active_display_awake_holds(),
        0
    );
}

#[tokio::test]
async fn list_apps_inspect_menu_bar_and_display_awake_hold_drop_and_tool_lifecycle() {
    let shared = Arc::new(Mutex::new(DesktopSupervisor::new(
        VirtualLinuxDesktopBackend::standard_2560x1440(),
    )));
    let observe_tool = DesktopObserveTool::new(Arc::clone(&shared));
    let unified = DesktopTool::from_supervisor(Arc::clone(&shared));

    let observe_grant = cap_handles(&[DESKTOP_OBSERVE_CAPABILITY_HANDLE]);
    let act_grant = cap_handles(&[DESKTOP_ACT_CAPABILITY_HANDLE]);

    // 1. Read-only `list_apps` with filter works on `DesktopObserveTool`
    let apps_out = observe_tool
        .execute(
            make_invocation(
                20,
                DESKTOP_OBSERVE_TOOL_ID,
                json!({ "action": "list_apps", "query": "editor", "running_only": true }),
                observe_grant.clone(),
            ),
            make_ctx(20),
        )
        .await
        .expect("list_apps succeeds");
    assert_eq!(apps_out.details_json["apps"].as_array().unwrap().len(), 1);
    assert_eq!(apps_out.details_json["apps"][0]["id"], "oms-editor");

    // 2. Read-only `inspect_menu_bar` returns editor menu hierarchy
    let menu_out = observe_tool
        .execute(
            make_invocation(
                21,
                DESKTOP_OBSERVE_TOOL_ID,
                json!({ "action": "inspect_menu_bar", "window_id": "win-editor" }),
                observe_grant.clone(),
            ),
            make_ctx(21),
        )
        .await
        .expect("inspect_menu_bar succeeds");
    assert_eq!(menu_out.details_json["app"], "oms-editor");
    assert_eq!(menu_out.details_json["items"][0]["title"], "File");
    assert_eq!(
        menu_out.details_json["items"][0]["children"][0]["title"],
        "Save"
    );

    // 3. `desktop_observe` refuses `hold_display_awake` (mutating OS power state)
    let hold_denied = observe_tool
        .execute(
            make_invocation(
                22,
                DESKTOP_OBSERVE_TOOL_ID,
                json!({ "action": "hold_display_awake", "reason": "long run", "max_duration_secs": 60 }),
                observe_grant,
            ),
            make_ctx(22),
        )
        .await
        .expect_err("desktop_observe must refuse hold_display_awake");
    assert!(matches!(hold_denied, SdkError::CapabilityDenied(_)));

    // 4. Direct RAII `DisplayAwakeHold` auto-releases on Drop
    {
        let hold = {
            let guard = shared.lock().expect("sup");
            guard
                .acquire_display_awake_hold(
                    &DisplayAwakeConfig::new("direct RAII test", 45).unwrap(),
                )
                .expect("acquire direct hold")
        };
        assert!(hold.is_active());
        assert_eq!(
            shared
                .lock()
                .expect("sup")
                .backend()
                .active_display_awake_holds(),
            1
        );
    }
    assert_eq!(
        shared
            .lock()
            .expect("sup")
            .backend()
            .active_display_awake_holds(),
        0,
        "RAII DisplayAwakeHold must auto-release on Drop"
    );

    // 5. Tool-scoped `hold_display_awake` + `release_display_awake` manages hold cleanly
    let hold_out = unified
        .execute(
            make_invocation(
                23,
                DESKTOP_TOOL_ID,
                json!({
                    "action": "hold_display_awake",
                    "reason": "tool-managed run",
                    "max_duration_secs": 120
                }),
                act_grant.clone(),
            ),
            make_ctx(23),
        )
        .await
        .expect("hold_display_awake succeeds");
    let hold_id = hold_out.details_json["hold_id"]
        .as_str()
        .expect("hold_id string")
        .to_owned();
    assert_eq!(
        shared
            .lock()
            .expect("sup")
            .backend()
            .active_display_awake_holds(),
        1
    );

    let rel_out = unified
        .execute(
            make_invocation(
                24,
                DESKTOP_TOOL_ID,
                json!({ "action": "release_display_awake", "hold_id": hold_id }),
                act_grant,
            ),
            make_ctx(24),
        )
        .await
        .expect("release_display_awake succeeds");
    assert_eq!(rel_out.details_json["released"], true);
    assert_eq!(
        shared
            .lock()
            .expect("sup")
            .backend()
            .active_display_awake_holds(),
        0
    );

    // 6. Verify `apps.list` read-only call chain also works
    let call_apps = shared
        .lock()
        .expect("sup")
        .execute_call_chain(
            &[CallChainStep {
                method: "apps.list".to_owned(),
                args: Vec::new(),
            }],
            None,
        )
        .expect("apps.list call chain");
    assert_eq!(call_apps.as_array().unwrap().len(), 3);
}
