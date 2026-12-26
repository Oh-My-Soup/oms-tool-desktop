//! Regression tests for native command-injection prevention, fail-closed secure-input detection,
//! real AX action dispatch, fail-closed keychord encoding, `HostCommandRunner` pipe/timeout/tempdir
//! safety, clipped screenshot coordinate transforms, Escape guard concurrency, and PNG/JSON checks.

#![forbid(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use base64::Engine as _;
use oms_tool_desktop::{
    CaptureRegion, CapturedFrame, CommandOutput, CommandSpec, DesktopBackend, DesktopError,
    DesktopRegionScreenshot, DesktopSupervisor, DesktopWindow, DesktopWindowScreenshot,
    EscapeKeyMonitor, EscapeMonitorHandle, EscapeTakeoverGuard, EscapeTrigger, GestureSpec,
    KeyName, KeychordPolicy, LaunchAppRequest, LinuxNativeDesktopBackend,
    MacOsNativeDesktopBackend, MockCommandRunner, Modifiers, MouseButton, ParsedKeychord,
    ScreenshotImageRef, VirtualLinuxDesktopBackend, WindowsNativeDesktopBackend,
    parse_and_validate_keychord,
};
use serde_json::json;

fn solid_png(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
    CapturedFrame::solid(width, height, rgba)
        .expect("valid solid frame")
        .encode_png()
        .expect("valid PNG bytes")
}

#[test]
fn windows_powershell_commands_prevent_unicode_single_quote_injection() {
    let runner = MockCommandRunner::new()
        .with_tool("pwsh", "C:\\Program Files\\PowerShell\\7\\pwsh.exe")
        .with_handler(|spec: &CommandSpec| {
            let script = spec.args.last().map_or("", String::as_str);
            if script.contains("Start-Process") {
                Ok(CommandOutput::ok_text(json!({ "pid": 4242 }).to_string()))
            } else if script.contains("ControlType]::MenuBar") {
                Ok(CommandOutput::ok_text(
                    json!({ "app": null, "window_id": "1", "items": [], "truncated": false })
                        .to_string(),
                ))
            } else {
                Ok(CommandOutput::ok_text("[]"))
            }
        });

    let mut backend = WindowsNativeDesktopBackend::detect_with_runner(runner.clone()).expect("win");
    let injection = "safe\u{2018}\u{2019}\u{201A}\u{201B}'; Start-Process calc.exe; #$(whoami)";

    let uia_cmd = backend.build_uia_tree_command(injection);
    let menu_cmd = backend.build_menu_bar_command(Some(injection));
    let launch_cmd = backend
        .build_launch_app_command(&LaunchAppRequest {
            app: "notepad.exe".to_owned(),
            args: vec![injection.to_owned()],
        })
        .expect("launch cmd");

    backend
        .dispatch_type_text(None, injection)
        .expect("type text");
    backend.dispatch_paste(None, injection).expect("paste");
    backend
        .perform_ax_action(injection, "uia-2", "set_value", Some(injection))
        .expect("ax set_value");

    // Verify zero Unicode/ASCII quote injection tokens appear in any `-Command` script argument
    let mut all_specs = vec![uia_cmd.clone(), menu_cmd.clone(), launch_cmd.clone()];
    all_specs.extend(runner.recorded_commands());
    for spec in &all_specs {
        for arg in &spec.args {
            assert!(
                !arg.contains("Start-Process calc.exe")
                    && !arg.contains("$(whoami)")
                    && !arg.contains('\u{2018}')
                    && !arg.contains('\u{2019}')
                    && !arg.contains('\u{201A}')
                    && !arg.contains('\u{201B}'),
                "untrusted input leaked into PowerShell argv: {arg}"
            );
        }
    }

    // Verify Base64 transport for window_id and stdin JSON/UTF-8 transport for launch/text/paste/ax
    let expected_b64 = base64::engine::general_purpose::STANDARD.encode(injection.as_bytes());
    assert!(uia_cmd.args.last().is_some_and(
        |script| script.contains(&expected_b64) && script.contains("FromBase64String")
    ));
    assert!(menu_cmd.args.last().is_some_and(
        |script| script.contains(&expected_b64) && script.contains("FromBase64String")
    ));
    let launch_stdin: serde_json::Value =
        serde_json::from_slice(launch_cmd.stdin.as_deref().expect("launch stdin"))
            .expect("launch JSON stdin");
    assert_eq!(launch_stdin["args"][0], injection);
}

#[test]
fn macos_secure_input_fails_closed_when_ioreg_missing_errors_exits_nonzero_or_non_utf8() {
    // 1. Missing ioreg -> fails closed (true)
    let no_ioreg = MacOsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_tool("screencapture", "/usr/sbin/screencapture")
            .with_tool("osascript", "/usr/bin/osascript"),
    )
    .expect("detect without ioreg");
    assert!(no_ioreg.secure_input_active());

    // 2. Runner error / timeout -> fails closed (true)
    let err_ioreg = MacOsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_tool("screencapture", "/usr/sbin/screencapture")
            .with_tool("osascript", "/usr/bin/osascript")
            .with_tool("ioreg", "/usr/sbin/ioreg")
            .with_handler(|_| {
                Err(DesktopError::Backend(
                    "host utility `ioreg` timed out".to_owned(),
                ))
            }),
    )
    .expect("detect");
    assert!(err_ioreg.secure_input_active());

    // 3. Non-zero exit code -> fails closed (true)
    let nonzero_ioreg = MacOsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_tool("screencapture", "/usr/sbin/screencapture")
            .with_tool("osascript", "/usr/bin/osascript")
            .with_tool("ioreg", "/usr/sbin/ioreg")
            .with_handler(|_| Ok(CommandOutput::err(1, "permission denied"))),
    )
    .expect("detect");
    assert!(nonzero_ioreg.secure_input_active());

    // 4. Invalid UTF-8 stdout -> fails closed (true)
    let bad_utf8_ioreg = MacOsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_tool("screencapture", "/usr/sbin/screencapture")
            .with_tool("osascript", "/usr/bin/osascript")
            .with_tool("ioreg", "/usr/sbin/ioreg")
            .with_handler(|_| Ok(CommandOutput::ok_bytes(vec![0xff, 0xfe, 0xfd]))),
    )
    .expect("detect");
    assert!(bad_utf8_ioreg.secure_input_active());

    // 5. Empty stdout -> fails closed (true)
    let empty_ioreg = MacOsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_tool("screencapture", "/usr/sbin/screencapture")
            .with_tool("osascript", "/usr/bin/osascript")
            .with_tool("ioreg", "/usr/sbin/ioreg")
            .with_handler(|_| Ok(CommandOutput::ok_text("   \n"))),
    )
    .expect("detect");
    assert!(empty_ioreg.secure_input_active());
}

#[test]
fn macos_ax_tree_inspects_unfocused_processes_without_frontmost_or_first_window_fallback() {
    let runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_tool("ioreg", "/usr/sbin/ioreg")
        .with_handler(|spec: &CommandSpec| match spec.program.as_str() {
            "ioreg" => Ok(CommandOutput::ok_text(
                "+-o Root  <class IORegistryEntry, id 0x100000100, retain 20>\n    \"IOConsoleUsers\" = ({\"kCGSSessionUserNameKey\"=\"oms\",\"kCGSSessionOnConsoleKey\"=Yes})\n",
            )),
            "osascript" => {
                let joined = spec.args.join(" ");
                if joined.contains("applicationProcesses") {
                    Ok(CommandOutput::ok_text(
                        json!([
                            {
                                "id": "100-0", "title": "Editor", "app": "TextEdit", "pid": 100,
                                "x": 0, "y": 0, "width": 800, "height": 600, "focused": true
                            },
                            {
                                "id": "200-0", "title": "Auth Prompt", "app": "SecurityAgent", "pid": 200,
                                "x": 200, "y": 200, "width": 400, "height": 220, "focused": false
                            }
                        ])
                        .to_string(),
                    ))
                } else if spec.args.last().map(String::as_str) == Some("200-0") {
                    Ok(CommandOutput::ok_text(
                        json!([{
                            "ax_ref": "ax-1",
                            "role": "AXDialog",
                            "title": "Auth Prompt",
                            "children": [{
                                "ax_ref": "ax-2",
                                "role": "AXTextField",
                                "subrole": "AXSecureTextField",
                                "title": "Admin Password",
                                "focused": false,
                                "children": []
                            }]
                        }])
                        .to_string(),
                    ))
                } else {
                    Ok(CommandOutput::ok_text(
                        json!([{ "ax_ref": "ax-1", "role": "AXWindow", "title": "Editor", "children": [] }])
                            .to_string(),
                    ))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let backend = MacOsNativeDesktopBackend::detect_with_runner(runner).expect("detect");
    assert!(
        !backend.secure_input_active(),
        "clean IOConsoleUsers without SecureInputPID must report false so AXSecureTextField is exercised"
    );
    let ax_cmd = backend.build_ax_tree_command("200-0");
    let script = ax_cmd.args.get(3).map_or("", String::as_str);
    assert!(
        script.contains("se.processes()")
            && !script.contains("frontmost: true")
            && !script.contains("|| wins[0]")
            && script.contains("throw new Error"),
        "macOS AX script must search all processes without frontmost/wins[0] fallback: {script}"
    );

    let mut supervisor = DesktopSupervisor::new(backend);
    assert!(matches!(
        supervisor.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
}

#[test]
fn windows_focus_bounds_secure_input_and_uia_window_matching_fail_closed() {
    let runner = MockCommandRunner::new()
        .with_tool("pwsh", "C:\\Program Files\\PowerShell\\7\\pwsh.exe")
        .with_handler(|spec: &CommandSpec| {
            let script = spec.args.last().map_or("", String::as_str);
            if script.contains("OpenInputDesktop") {
                Ok(CommandOutput::ok_text(
                    json!({ "secure": false }).to_string(),
                ))
            } else if script.contains("GetForegroundWindow") {
                Ok(CommandOutput::ok_text(
                    json!([
                        {
                            "id": "101", "title": "Vault", "app": "keepass", "pid": 400,
                            "x": 120, "y": 80, "width": 640, "height": 480, "focused": true
                        },
                        {
                            "id": "202", "title": "Notes", "app": "notepad", "pid": 401,
                            "x": 800, "y": 80, "width": 500, "height": 400, "focused": false
                        }
                    ])
                    .to_string(),
                ))
            } else if script.contains("Walk-Uia") {
                Ok(CommandOutput::ok_text(
                    json!([{
                        "ax_ref": "uia-1",
                        "role": "ControlType.Window",
                        "title": "Vault",
                        "children": [{
                            "ax_ref": "uia-2",
                            "role": "ControlType.Edit",
                            "title": "Master Key",
                            "focused": true,
                            "is_secure": true,
                            "children": []
                        }]
                    }])
                    .to_string(),
                ))
            } else {
                Ok(CommandOutput::ok_text("[]"))
            }
        });

    let backend = WindowsNativeDesktopBackend::detect_with_runner(runner.clone()).expect("win");
    assert!(!backend.secure_input_active());

    let uia_cmd = backend.build_uia_tree_command("101");
    let uia_script = uia_cmd.args.last().map_or("", String::as_str);
    assert!(
        !uia_script.contains("$wins[0]") && uia_script.contains("exit 1"),
        "Windows UIA script must never fall back to $wins[0]: {uia_script}"
    );

    let windows = backend.list_windows().expect("list windows");
    assert_eq!(windows[0].x, 120);
    assert_eq!(windows[0].width, 640);
    assert!(windows[0].focused);
    assert!(!windows[1].focused);

    let list_cmd = runner
        .recorded_commands()
        .into_iter()
        .find(|cmd| {
            cmd.args
                .last()
                .is_some_and(|script| script.contains("GetForegroundWindow"))
        })
        .expect("list_windows invoked GetForegroundWindow");
    let list_script = list_cmd.args.last().map_or("", String::as_str);
    assert!(list_script.contains("GetWindowRect") && !list_script.contains("focused = $false"));

    // Supervisor `detect_secure_input_reason(None)` now inspects focused window 101 and blocks input
    let mut supervisor = DesktopSupervisor::new(backend);
    assert!(matches!(
        supervisor.type_text(None, "secret", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));

    // Windows secure_input_active fails closed on runner error, non-zero exit, or malformed JSON
    for bad_res in [
        Err(DesktopError::Backend("timeout".to_owned())),
        Ok(CommandOutput::err(1, "access denied")),
        Ok(CommandOutput::ok_text("not-json")),
        Ok(CommandOutput::ok_text(
            json!({ "secure": true }).to_string(),
        )),
    ] {
        let probe_runner = MockCommandRunner::new()
            .with_tool("pwsh", "pwsh.exe")
            .with_handler(move |_| bad_res.clone());
        let win_backend =
            WindowsNativeDesktopBackend::detect_with_runner(probe_runner).expect("win");
        assert!(win_backend.secure_input_active());
    }
}

#[test]
fn macos_and_windows_perform_ax_action_execute_real_actions_and_fail_closed() {
    // 1. macOS performs real AXPress / value / keystroke and fails closed on non-zero exit
    let mac_runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_handler(|spec: &CommandSpec| {
            let payload: serde_json::Value =
                serde_json::from_slice(spec.stdin.as_deref().unwrap_or(b"{}")).unwrap_or_default();
            if payload["ax_ref"] == "ax-missing" {
                Ok(CommandOutput::err(1, "AX element not found"))
            } else {
                Ok(CommandOutput::ok_text(""))
            }
        });
    let mut mac = MacOsNativeDesktopBackend::detect_with_runner(mac_runner.clone()).expect("mac");
    mac.perform_ax_action("100-0", "ax-3", "press", None)
        .expect("real macOS AX press");
    assert!(
        mac.perform_ax_action("100-0", "ax-missing", "press", None)
            .is_err()
    );
    assert!(
        mac.perform_ax_action("100-0", "ax-3", "set_value", None)
            .is_err()
    );
    assert!(mac.perform_ax_action("100-0", "ax-3", "", None).is_err());

    let mac_cmds = mac_runner.recorded_commands();
    let mac_script = mac_cmds[0].args.get(3).map_or("", String::as_str);
    assert!(
        mac_script.contains("AXPress")
            && mac_script.contains("AXSecureTextField")
            && mac_script.contains("found.value"),
        "macOS perform_ax_action must perform real AX operations: {mac_script}"
    );

    // 2. Windows performs real UIA InvokePattern / ValuePattern and fails closed on unsupported actions
    let win_runner = MockCommandRunner::new()
        .with_tool("pwsh", "pwsh.exe")
        .with_handler(|spec: &CommandSpec| {
            let payload: serde_json::Value =
                serde_json::from_slice(spec.stdin.as_deref().unwrap_or(b"{}")).unwrap_or_default();
            if payload["ax_ref"] == "uia-missing" {
                Ok(CommandOutput::err(1, "UIA element not found"))
            } else {
                Ok(CommandOutput::ok_text(""))
            }
        });
    let mut win = WindowsNativeDesktopBackend::detect_with_runner(win_runner.clone()).expect("win");
    win.perform_ax_action("101", "uia-4", "press", None)
        .expect("real UIA press");
    assert!(
        win.perform_ax_action("101", "uia-missing", "press", None)
            .is_err()
    );
    assert!(
        win.perform_ax_action("101", "uia-4", "unknown_op", None)
            .is_err()
    );
    assert!(
        win.perform_ax_action("101", "uia-4", "set_value", None)
            .is_err()
    );

    let win_cmds = win_runner.recorded_commands();
    let win_script = win_cmds[0].args.last().map_or("", String::as_str);
    assert!(
        win_script.contains("InvokePattern")
            && win_script.contains("ValuePattern")
            && win_script.contains("IsPassword")
            && !win_script.contains("Write-Output"),
        "Windows perform_ax_action must invoke real UIA patterns: {win_script}"
    );
}

#[test]
fn native_keychord_encoders_map_full_keys_and_fail_closed_without_enter_fallback() {
    // 1. Linux ydotool maps Ctrl+s, arrows, and function keys accurately (never KEY_ENTER=28!)
    let ydo_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_handler(|_| Ok(CommandOutput::ok_text("")));
    let mut ydo = LinuxNativeDesktopBackend::detect_with_runner(ydo_runner.clone()).expect("ydo");

    let ctrl_s = parse_and_validate_keychord("Ctrl+s", KeychordPolicy::default()).expect("ctrl+s");
    ydo.dispatch_keychord(None, &ctrl_s).expect("ctrl+s");
    let up = parse_and_validate_keychord("Up", KeychordPolicy::default()).expect("up");
    ydo.dispatch_keychord(None, &up).expect("up");
    let f5 = parse_and_validate_keychord("F5", KeychordPolicy::default()).expect("f5");
    ydo.dispatch_keychord(None, &f5).expect("f5");

    let ydo_cmds = ydo_runner.recorded_commands();
    assert_eq!(
        ydo_cmds[0].args,
        vec!["key", "29:1", "31:1", "31:0", "29:0"]
    );
    assert_eq!(ydo_cmds[1].args, vec!["key", "103:1", "103:0"]);
    assert_eq!(ydo_cmds[2].args, vec!["key", "63:1", "63:0"]);

    // Unmapped character fails closed instead of pressing KEY_ENTER (28)
    let unmapped = ParsedKeychord {
        raw: "é".to_owned(),
        modifiers: Modifiers::default(),
        keys: vec![KeyName::Char('é')],
    };
    assert!(matches!(
        ydo.dispatch_keychord(None, &unmapped),
        Err(DesktopError::InvalidKeychord { .. })
    ));

    // 2. macOS AppleScript maps function/navigation/punctuation keys and fails closed on unmapped keys
    let mac_runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_handler(|_| Ok(CommandOutput::ok_text("")));
    let mut mac = MacOsNativeDesktopBackend::detect_with_runner(mac_runner.clone()).expect("mac");

    for (chord_str, expected_code) in [
        ("F5", "key code 96"),
        ("Home", "key code 115"),
        ("PageDown", "key code 121"),
        ("minus", "key code 27"),
        ("bracketleft", "key code 33"),
    ] {
        let parsed = parse_and_validate_keychord(chord_str, KeychordPolicy::default()).unwrap();
        mac.dispatch_keychord(None, &parsed).expect("mac keychord");
        let last = mac_runner.recorded_commands().pop().expect("recorded");
        assert!(
            last.args.iter().any(|arg| arg.contains(expected_code)),
            "expected `{expected_code}` for `{chord_str}`, got {:?}",
            last.args
        );
    }

    for unsupported in [
        ParsedKeychord {
            raw: "Insert".to_owned(),
            modifiers: Modifiers::default(),
            keys: vec![KeyName::Insert],
        },
        ParsedKeychord {
            raw: "F24".to_owned(),
            modifiers: Modifiers::default(),
            keys: vec![KeyName::F24],
        },
        unmapped.clone(),
    ] {
        assert!(matches!(
            mac.dispatch_keychord(None, &unsupported),
            Err(DesktopError::InvalidKeychord { .. })
        ));
    }

    // 3. Windows SendKeys fails closed on Meta modifier or F24 instead of silently dropping
    let win_runner = MockCommandRunner::new()
        .with_tool("pwsh", "pwsh.exe")
        .with_handler(|_| Ok(CommandOutput::ok_text("")));
    let mut win = WindowsNativeDesktopBackend::detect_with_runner(win_runner).expect("win");
    let meta_v = parse_and_validate_keychord("Meta+v", KeychordPolicy::default()).expect("meta+v");
    assert!(matches!(
        win.dispatch_keychord(None, &meta_v),
        Err(DesktopError::InvalidKeychord { .. })
    ));
}

#[test]
fn command_spec_debug_redacts_args_and_stdin() {
    let spec = CommandSpec::new("osascript", ["-e", "super-secret-arg-value"])
        .with_stdin(b"super-secret-stdin-value".to_vec());
    let rendered = format!("{spec:?}");
    assert!(
        !rendered.contains("super-secret-arg-value"),
        "got: {rendered}"
    );
    assert!(
        !rendered.contains("super-secret-stdin-value"),
        "got: {rendered}"
    );
    assert!(rendered.contains("arg_count: 2"), "got: {rendered}");
    assert!(
        rendered.contains("stdin_bytes: Some(24)"),
        "got: {rendered}"
    );
}

#[cfg(unix)]
#[test]
fn host_command_runner_avoids_pipe_deadlock_enforces_stdin_timeout_and_survives_inherited_fds() {
    use std::time::{Duration, Instant};

    use oms_tool_desktop::{CommandRunner, HostCommandRunner};

    let runner = HostCommandRunner::new();

    // 1. Large stdin (> 256 KiB) piped through `cat` completes without pipe-buffer deadlock
    let big_payload = vec![b'A'; 300 * 1024];
    let cat_spec = CommandSpec::new("cat", Vec::<String>::new())
        .with_stdin(big_payload.clone())
        .with_timeout_ms(5_000);
    let cat_out = runner.run(&cat_spec).expect("large stdin cat");
    assert_eq!(cat_out.exit_code, 0);
    assert_eq!(cat_out.stdout.len(), big_payload.len());

    // 2. Large stdin to a process that never reads stdin respects timeout_ms cleanly
    let start = Instant::now();
    let stall_spec = CommandSpec::new("/bin/sh", ["-c", "sleep 10"])
        .with_stdin(vec![b'B'; 300 * 1024])
        .with_timeout_ms(150);
    let stall_err = runner
        .run(&stall_spec)
        .expect_err("stalled stdin writer must time out");
    assert!(
        stall_err.to_string().contains("timed out"),
        "got: {stall_err}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "timeout took too long: {:?}",
        start.elapsed()
    );

    // 3. Background-forking process inheriting stdout/stderr FDs (like `xclip`/`wl-copy`) does not hang
    let fork_start = Instant::now();
    let fork_spec =
        CommandSpec::new("/bin/sh", ["-c", "sleep 3 & printf ok; exit 0"]).with_timeout_ms(5_000);
    let fork_out = runner
        .run(&fork_spec)
        .expect("background-forking tool must return promptly");
    assert_eq!(fork_out.exit_code, 0);
    assert_eq!(fork_out.stdout, b"ok");
    assert!(
        fork_start.elapsed() < Duration::from_secs(2),
        "background child holding FDs caused hang: {:?}",
        fork_start.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn host_command_runner_capture_file_uses_private_directory_and_exclusive_file() {
    use std::{os::unix::fs::PermissionsExt as _, sync::Mutex};

    use oms_tool_desktop::{CommandRunner, HostCommandRunner};

    let runner = HostCommandRunner::new();
    let observed_path = Arc::new(Mutex::new(None::<String>));
    let observed_modes = Arc::new(Mutex::new(None::<(u32, u32)>));
    let path_slot = Arc::clone(&observed_path);
    let modes_slot = Arc::clone(&observed_modes);

    let png = solid_png(8, 8, [10, 20, 30, 255]);
    let png_b64 = base64::engine::general_purpose::STANDARD.encode(&png);

    let bytes = runner
        .run_capture_file(&|out_path| {
            let file_path = std::path::Path::new(out_path);
            let dir_mode = std::fs::metadata(file_path.parent().expect("parent"))
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = std::fs::metadata(file_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777;
            *path_slot.lock().expect("path lock") = Some(out_path.to_owned());
            *modes_slot.lock().expect("modes lock") = Some((dir_mode, file_mode));
            CommandSpec::new(
                "/bin/sh",
                [
                    "-c",
                    "printf '%s' \"$1\" > \"$2\"",
                    "--",
                    &png_b64,
                    out_path,
                ],
            )
        })
        .expect("run_capture_file");
    assert_eq!(bytes, png_b64.as_bytes());

    let (dir_mode, file_mode) = observed_modes
        .lock()
        .expect("modes")
        .expect("recorded modes");
    assert_eq!(dir_mode, 0o700, "private capture dir must be 0o700");
    assert_eq!(file_mode, 0o600, "pre-created capture file must be 0o600");

    let captured_path = observed_path.lock().expect("path").clone().expect("path");
    let parent_dir = std::path::Path::new(&captured_path)
        .parent()
        .expect("parent");
    assert!(
        !parent_dir.exists(),
        "private capture directory must be cleaned up on Drop"
    );
    assert!(
        !captured_path.contains(&format!("oms-tool-desktop-capture-{}", std::process::id())),
        "capture path must not use predictable pid-seq filename directly in temp_dir"
    );
}

#[test]
fn capture_window_clips_partially_offscreen_window_and_aligns_pointer_coordinates() {
    struct OffscreenWrapper {
        inner: VirtualLinuxDesktopBackend,
    }
    impl DesktopBackend for OffscreenWrapper {
        fn displays(&self) -> Result<Vec<oms_tool_desktop::DesktopDisplay>, DesktopError> {
            self.inner.displays()
        }

        fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
            let mut wins = self.inner.list_windows()?;
            wins.push(DesktopWindow {
                id: "win-offscreen".to_owned(),
                title: "Offscreen Window".to_owned(),
                app: "oms-editor".to_owned(),
                pid: Some(4040),
                x: -100,
                y: 50,
                width: 500,
                height: 400,
                focused: false,
            });
            Ok(wins)
        }

        fn front_app(&self) -> Result<Option<oms_tool_desktop::FrontApp>, DesktopError> {
            self.inner.front_app()
        }

        fn feature_caps(&self) -> Result<oms_tool_desktop::FeatureCaps, DesktopError> {
            self.inner.feature_caps()
        }

        fn secure_input_active(&self) -> bool {
            self.inner.secure_input_active()
        }

        fn ax_tree(&self, window_id: &str) -> Result<Vec<oms_tool_desktop::AxNode>, DesktopError> {
            if window_id == "win-offscreen" {
                return Ok(Vec::new());
            }
            self.inner.ax_tree(window_id)
        }

        fn capture_raw_frame(
            &self,
            display_id: Option<&str>,
        ) -> Result<(oms_tool_desktop::DesktopDisplay, CapturedFrame), DesktopError> {
            self.inner.capture_raw_frame(display_id)
        }

        fn dispatch_gesture(
            &mut self,
            window_id: Option<&str>,
            gesture: &GestureSpec,
            mapped_start: oms_tool_desktop::DisplayMappedPoint,
            mapped_end: Option<oms_tool_desktop::DisplayMappedPoint>,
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

        fn dispatch_paste(
            &mut self,
            window_id: Option<&str>,
            text: &str,
        ) -> Result<(), DesktopError> {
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

    let mut supervisor = DesktopSupervisor::new(OffscreenWrapper {
        inner: VirtualLinuxDesktopBackend::standard_2560x1440(),
    });

    let captured = supervisor
        .capture_window("win-offscreen", false)
        .expect("capture partially off-screen window");
    // Visible intersection with (0, 0, 1280x720) is (0, 50, 400x400)
    assert_eq!(
        captured.region,
        CaptureRegion {
            x: 0,
            y: 50,
            width: 400,
            height: 400,
        }
    );
    assert_eq!(captured.screenshot.transform.origin_logical_x, 0);
    assert_eq!(captured.screenshot.transform.origin_logical_y, 50);
    assert_eq!(captured.screenshot.transform.logical_width, 400);
    assert_eq!(captured.screenshot.transform.logical_height, 400);

    // Top-left of captured screenshot maps to logical (0, 50), not (-100, 50)
    let top_left = supervisor
        .gesture(
            Some("win-offscreen"),
            GestureSpec::Click {
                x: 0.0,
                y: 0.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("click top-left");
    assert!((top_left.mapped_start.logical_x - 0.0).abs() < 0.01);
    assert!((top_left.mapped_start.logical_y - 50.0).abs() < 0.01);

    // Center of captured screenshot (400, 400 in 800x800 image) maps to logical (200, 250)
    let center = supervisor
        .gesture(
            Some("win-offscreen"),
            GestureSpec::Click {
                x: f64::from(captured.screenshot.model_width) / 2.0,
                y: f64::from(captured.screenshot.model_height) / 2.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("click center");
    assert!((center.mapped_start.logical_x - 200.0).abs() < 1.0);
    assert!((center.mapped_start.logical_y - 250.0).abs() < 1.0);
}

#[test]
fn failed_blob_recorder_preserves_previous_last_transform_across_capture_modes() {
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let baseline = supervisor.capture_frame(None).expect("initial capture");
    let baseline_transform = baseline.transform;
    assert_eq!(supervisor.last_transform(), Some(baseline_transform));

    supervisor.set_image_blob_recorder(Some(Arc::new(|_, _, _| {
        Err(DesktopError::Backend("blob store full".to_owned()))
    })));

    assert!(supervisor.capture_frame(None).is_err());
    assert_eq!(supervisor.last_transform(), Some(baseline_transform));

    assert!(
        supervisor
            .capture_region(
                None,
                CaptureRegion {
                    x: 10,
                    y: 10,
                    width: 100,
                    height: 100,
                },
                false,
            )
            .is_err()
    );
    assert_eq!(supervisor.last_transform(), Some(baseline_transform));

    assert!(supervisor.capture_window("win-editor", false).is_err());
    assert_eq!(supervisor.last_transform(), Some(baseline_transform));
}

#[test]
fn native_capture_region_validates_display_bounds_and_linux_x11_respects_display_id() {
    let oob = CaptureRegion {
        x: 1800,
        y: 0,
        width: 400,
        height: 200,
    };
    let png = solid_png(2560, 1440, [40, 80, 120, 255]);

    // 1. Linux Scrot & Import honor display_id on multi-monitor X11 AND reject OOB region
    for tool in ["scrot", "import"] {
        let png_clone = png.clone();
        let runner = MockCommandRunner::new()
            .with_env("DISPLAY", ":0")
            .with_tool(tool, format!("/usr/bin/{tool}"))
            .with_tool("xdotool", "/usr/bin/xdotool")
            .with_tool("xrandr", "/usr/bin/xrandr")
            .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
                "xrandr" => Ok(CommandOutput::ok_text(
                    "HDMI-1 connected primary 1920x1080+0+0 normal\nDP-1 connected 2560x1440+1920+0 normal\n",
                )),
                "scrot" | "import" => Ok(CommandOutput::ok_bytes(png_clone.clone())),
                _ => Ok(CommandOutput::ok_text("")),
            });
        let backend = LinuxNativeDesktopBackend::detect_with_runner(runner.clone()).expect("linux");
        assert!(matches!(
            backend.capture_region_raw(Some("HDMI-1"), oob),
            Err(DesktopError::InvalidCoordinate { .. })
        ));
        assert!(
            !runner
                .recorded_commands()
                .iter()
                .any(|cmd| cmd.program == tool),
            "out-of-bounds region must be rejected before invoking `{tool}`"
        );

        let (disp, frame) = backend
            .capture_raw_frame(Some("DP-1"))
            .expect("secondary X11 display capture");
        assert_eq!(disp.id, "DP-1");
        assert_eq!((frame.width, frame.height), (2560, 1440));
        let cap_cmd = runner
            .recorded_commands()
            .into_iter()
            .find(|cmd| cmd.program == tool)
            .expect("capture invoked");
        if tool == "scrot" {
            assert!(
                cap_cmd.args.contains(&"1920,0,2560,1440".to_owned()),
                "scrot must target DP-1 bounds, got: {:?}",
                cap_cmd.args
            );
        } else {
            assert!(
                cap_cmd.args.contains(&"2560x1440+1920+0".to_owned()),
                "import must crop DP-1 bounds, got: {:?}",
                cap_cmd.args
            );
        }
    }

    // 2. macOS capture_region_raw rejects OOB before invoking screencapture
    let mac_runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_handler(|_| {
            Ok(CommandOutput::ok_text(
                json!([{
                    "id": "1", "name": "Main", "x": 0, "y": 0, "width": 1440, "height": 900,
                    "scale": 1.0, "pixel_x": 0, "pixel_y": 0, "pixel_width": 1440, "pixel_height": 900,
                    "is_primary": true
                }])
                .to_string(),
            ))
        });
    let mac = MacOsNativeDesktopBackend::detect_with_runner(mac_runner.clone()).expect("mac");
    assert!(matches!(
        mac.capture_region_raw(Some("1"), oob),
        Err(DesktopError::InvalidCoordinate { .. })
    ));
    assert!(
        !mac_runner
            .recorded_commands()
            .iter()
            .any(|cmd| cmd.program == "screencapture")
    );

    // 3. Windows capture_region_raw rejects OOB before invoking CopyFromScreen
    let win_runner = MockCommandRunner::new()
        .with_tool("pwsh", "pwsh.exe")
        .with_handler(|_| {
            Ok(CommandOutput::ok_text(
                json!([{
                    "id": "\\\\.\\DISPLAY1", "name": "\\\\.\\DISPLAY1",
                    "x": 0, "y": 0, "width": 1920, "height": 1080,
                    "scale": 1.0, "pixel_x": 0, "pixel_y": 0, "pixel_width": 1920, "pixel_height": 1080,
                    "is_primary": true
                }])
                .to_string(),
            ))
        });
    let win = WindowsNativeDesktopBackend::detect_with_runner(win_runner.clone()).expect("win");
    assert!(matches!(
        win.capture_region_raw(None, oob),
        Err(DesktopError::InvalidCoordinate { .. })
    ));
    assert!(!win_runner.recorded_commands().iter().any(|cmd| {
        cmd.args
            .last()
            .is_some_and(|script| script.contains("CopyFromScreen"))
    }));
}

#[test]
fn linux_launch_app_inserts_end_of_options_and_refuses_xdg_open_args() {
    let gtk_backend = LinuxNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_env("WAYLAND_DISPLAY", "wayland-0")
            .with_tool("grim", "/usr/bin/grim")
            .with_tool("ydotool", "/usr/bin/ydotool")
            .with_tool("gtk-launch", "/usr/bin/gtk-launch"),
    )
    .expect("gtk backend");
    let gtk_cmd = gtk_backend
        .build_launch_app_command(&LaunchAppRequest {
            app: "-evil-app".to_owned(),
            args: vec!["--display=:9".to_owned()],
        })
        .expect("gtk-launch spec");
    assert_eq!(gtk_cmd.args, vec!["--", "-evil-app", "--display=:9"]);

    let xdg_backend = LinuxNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_env("DISPLAY", ":0")
            .with_tool("scrot", "/usr/bin/scrot")
            .with_tool("xdotool", "/usr/bin/xdotool")
            .with_tool("xdg-open", "/usr/bin/xdg-open"),
    )
    .expect("xdg backend");
    assert!(
        xdg_backend
            .build_launch_app_command(&LaunchAppRequest {
                app: "calc".to_owned(),
                args: vec!["--arg".to_owned()],
            })
            .is_err(),
        "xdg-open must fail closed instead of silently dropping request.args"
    );
    assert!(
        xdg_backend
            .build_launch_app_command(&LaunchAppRequest {
                app: "--help".to_owned(),
                args: Vec::new(),
            })
            .is_err(),
        "xdg-open must reject leading `-` flag injection"
    );
}

#[test]
fn linux_atspi_perform_action_dispatches_real_dbus_methods_and_blocks_password_fields() {
    let runner = MockCommandRunner::new()
        .with_env("DISPLAY", ":0")
        .with_tool("scrot", "/usr/bin/scrot")
        .with_tool("xdotool", "/usr/bin/xdotool")
        .with_tool("gdbus", "/usr/bin/gdbus")
        .with_handler(|spec: &CommandSpec| {
            let joined = spec.args.join(" ");
            assert!(
                !joined.contains("GetTree") && !joined.contains("DoActionByRef"),
                "must never call non-existent AT-SPI2 methods: {joined}"
            );
            if joined.contains("org.a11y.Bus.GetAddress") {
                Ok(CommandOutput::ok_text(
                    "('unix:path=/run/user/1000/at-spi/bus',)\n",
                ))
            } else if joined.contains("/org/a11y/atspi/accessible/btn") {
                if joined.contains("GetRoleName") {
                    Ok(CommandOutput::ok_text("('push button',)\n"))
                } else if joined.contains("GetActions") {
                    Ok(CommandOutput::ok_text(
                        "([('click', 'Click button', '')],)\n",
                    ))
                } else if joined.contains("DoAction") {
                    Ok(CommandOutput::ok_text("(true,)\n"))
                } else {
                    Ok(CommandOutput::err(1, "unexpected button call"))
                }
            } else if joined.contains("/org/a11y/atspi/accessible/pwd") {
                Ok(CommandOutput::ok_text("('password text',)\n"))
            } else {
                Ok(CommandOutput::err(1, "unexpected gdbus call"))
            }
        });

    let mut backend = LinuxNativeDesktopBackend::detect_with_runner(runner.clone()).expect("linux");
    backend
        .perform_ax_action(
            "win",
            "atspi::1.42:/org/a11y/atspi/accessible/btn",
            "press",
            None,
        )
        .expect("real DoAction succeeds");
    assert!(matches!(
        backend.perform_ax_action(
            "win",
            "atspi::1.42:/org/a11y/atspi/accessible/pwd",
            "press",
            None
        ),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(runner.recorded_commands().iter().any(|cmd| {
        cmd.args
            .iter()
            .any(|arg| arg == "org.a11y.atspi.Action.DoAction")
    }));
}

#[test]
fn release_escape_takeover_polls_monitor_and_preserves_concurrent_custom_reason() {
    struct PullMonitor {
        pending: Arc<AtomicBool>,
    }
    struct PullHandle {
        pending: Arc<AtomicBool>,
    }
    impl EscapeMonitorHandle for PullHandle {
        fn poll(&self) -> Result<bool, DesktopError> {
            Ok(self.pending.swap(false, Ordering::AcqRel))
        }
    }
    impl EscapeKeyMonitor for PullMonitor {
        fn start(
            &self,
            _trigger: EscapeTrigger,
        ) -> Result<Box<dyn EscapeMonitorHandle>, DesktopError> {
            Ok(Box::new(PullHandle {
                pending: Arc::clone(&self.pending),
            }))
        }
    }

    // 1. Pull monitor has pending Escape right before release_escape_takeover -> fails closed
    let pending = Arc::new(AtomicBool::new(false));
    let guard = EscapeTakeoverGuard::with_monitor(&PullMonitor {
        pending: Arc::clone(&pending),
    })
    .expect("attach pull monitor");
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440())
        .with_escape_guard(guard.clone());
    supervisor.trigger_user_takeover();
    pending.store(true, Ordering::Release);

    let err = supervisor
        .release_escape_takeover(2, 0)
        .expect_err("release_escape_takeover must poll monitor before clearing");
    assert!(matches!(err, DesktopError::UserTakeoverActive { .. }));
    assert!(guard.is_triggered());
    assert_eq!(guard.escape_count(), 1);

    // 2. Concurrent custom-reason trip cannot have its reason wiped by acknowledge_and_reset
    let race_guard = EscapeTakeoverGuard::new();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = Arc::clone(&stop);
    let writer_guard = race_guard.clone();
    let writer = std::thread::spawn(move || {
        while !stop_writer.load(Ordering::Acquire) {
            writer_guard.trigger_with_reason("hardware emergency stop");
            std::thread::yield_now();
        }
    });

    for _ in 0..2_000 {
        let count = race_guard.escape_count();
        let _attempt = race_guard.acknowledge_and_reset(count);
        if race_guard.is_triggered() {
            assert_eq!(
                race_guard.reason().as_deref(),
                Some("hardware emergency stop"),
                "concurrent custom takeover reason must never be cleared while triggered"
            );
        }
    }
    stop.store(true, Ordering::Release);
    writer.join().expect("writer joins");
}

#[test]
fn screenshot_image_ref_validates_crc_and_iend_and_region_window_json_deduplicates_base64() {
    let valid_png = solid_png(16, 12, [90, 45, 200, 255]);
    assert!(ScreenshotImageRef::from_png_bytes(valid_png.clone()).is_ok());

    // 24-byte header only (no IHDR CRC, no IDAT, no IEND) fails closed
    assert!(ScreenshotImageRef::from_png_bytes(valid_png[..24].to_vec()).is_err());

    // Corrupted IHDR CRC fails closed
    let mut bad_crc = valid_png.clone();
    bad_crc[30] ^= 0xff;
    assert!(ScreenshotImageRef::from_png_bytes(bad_crc).is_err());

    // Truncated before IEND fails closed
    assert!(
        ScreenshotImageRef::from_png_bytes(valid_png[..valid_png.len() - 12].to_vec()).is_err()
    );

    // Trailing garbage after IEND fails closed
    let mut trailing = valid_png;
    trailing.extend_from_slice(b"junk");
    assert!(ScreenshotImageRef::from_png_bytes(trailing).is_err());

    // DesktopRegionScreenshot and DesktopWindowScreenshot do not duplicate png_base64 in JSON
    let mut supervisor = DesktopSupervisor::new(VirtualLinuxDesktopBackend::standard_2560x1440());
    let reg = supervisor
        .capture_region(
            None,
            CaptureRegion {
                x: 20,
                y: 20,
                width: 200,
                height: 150,
            },
            false,
        )
        .expect("capture region");
    let reg_json = serde_json::to_value(&reg).expect("serialize region");
    assert!(reg_json["screenshot"]["png_base64"].is_string());
    assert!(
        reg_json["image_ref"].get("png_base64").is_none(),
        "DesktopRegionScreenshot must not duplicate png_base64 under image_ref"
    );
    let reg_roundtrip: DesktopRegionScreenshot =
        serde_json::from_value(reg_json).expect("deserialize region");
    assert_eq!(
        reg_roundtrip.image_ref.to_png_bytes().expect("png"),
        reg.image_ref.to_png_bytes().expect("png")
    );

    let win = supervisor
        .capture_window("win-editor", false)
        .expect("capture window");
    let win_json = serde_json::to_value(&win).expect("serialize window");
    assert!(win_json["screenshot"]["png_base64"].is_string());
    assert!(
        win_json["image_ref"].get("png_base64").is_none(),
        "DesktopWindowScreenshot must not duplicate png_base64 under image_ref"
    );
    let win_roundtrip: DesktopWindowScreenshot =
        serde_json::from_value(win_json).expect("deserialize window");
    assert_eq!(
        win_roundtrip.image_ref.to_png_bytes().expect("png"),
        win.image_ref.to_png_bytes().expect("png")
    );
}
