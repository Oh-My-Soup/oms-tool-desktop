//! Behavior-named regression tests for macOS `ioreg` Root secure-input queries, Linux AT-SPI2
//! multi-window resolution, global absolute pointer targeting across secondary monitors/regions/
//! windows, Windows PowerShell single-object display JSON parsing, strict untrimmed identifier
//! and allowlist deserialization validation, and native drag/scroll/menu-bar/Quartz geometry.

#![forbid(unsafe_code)]

use base64::Engine as _;
use oms_tool_desktop::{
    AppLaunchAllowlist, AxRole, CaptureRegion, CapturedFrame, CommandOutput, CommandSpec,
    DesktopBackend, DesktopError, DesktopSupervisor, DisplayAwakeConfig, DisplayMappedPoint,
    GestureSpec, LaunchAppRequest, LinuxNativeDesktopBackend, MAX_APP_ID_LEN, MAX_APP_LIST_ENTRIES,
    MAX_DISPLAY_AWAKE_REASON_LEN, MacOsNativeDesktopBackend, MockCommandRunner, Modifiers,
    MouseButton, WindowsNativeDesktopBackend, validate_app_identifier,
};
use serde_json::json;

fn solid_png(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
    CapturedFrame::solid(width, height, rgba)
        .expect("valid solid frame")
        .encode_png()
        .expect("valid PNG bytes")
}

fn clean_macos_root_ioreg() -> String {
    "+-o Root  <class IORegistryEntry, id 0x100000100, retain 20>\n    \
     \"IOConsoleUsers\" = ({\"kCGSSessionUserNameKey\"=\"oms\",\"kCGSSessionOnConsoleKey\"=Yes})\n"
        .to_owned()
}

#[test]
fn macos_secure_input_queries_ioreg_root_without_truncation_and_requires_console_users() {
    let long_padding = "x".repeat(320);
    let long_secure_line = format!(
        "+-o Root  <class IORegistryEntry, id 0x100000100, retain 20>\n    \
         \"IOConsoleUsers\" = ({{\"kCGSSessionUserNameKey\"=\"{long_padding}\",\
         \"kCGSSessionSecureInputPID\"=4242,\"kCGSSessionOnConsoleKey\"=Yes}})\n"
    );

    let active_runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_tool("ioreg", "/usr/sbin/ioreg")
        .with_handler(move |spec: &CommandSpec| {
            assert_eq!(spec.program, "ioreg");
            assert_eq!(spec.args, vec!["-n", "Root", "-d", "1", "-w", "0"]);
            Ok(CommandOutput::ok_text(long_secure_line.clone()))
        });
    let active_backend =
        MacOsNativeDesktopBackend::detect_with_runner(active_runner.clone()).expect("detect");
    assert_eq!(
        active_backend.build_secure_input_command().args,
        vec!["-n", "Root", "-d", "1", "-w", "0"]
    );
    assert!(active_backend.secure_input_active());
    assert!(
        active_runner
            .recorded_commands()
            .iter()
            .all(|cmd| !cmd.args.iter().any(|arg| arg == "IOHIDSystem"))
    );

    // Clean Root output with IOConsoleUsers and no SecureInputPID reports false.
    let clean_runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_tool("ioreg", "/usr/sbin/ioreg")
        .with_handler(|_| Ok(CommandOutput::ok_text(clean_macos_root_ioreg())));
    let clean_backend = MacOsNativeDesktopBackend::detect_with_runner(clean_runner).expect("clean");
    assert!(!clean_backend.secure_input_active());

    // Output omitting IOConsoleUsers (e.g., IOHIDSystem-only output) fails closed.
    let missing_console_runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_tool("ioreg", "/usr/sbin/ioreg")
        .with_handler(|_| Ok(CommandOutput::ok_text("\"IOHIDIdleTime\" = 1000\n")));
    let missing_console_backend =
        MacOsNativeDesktopBackend::detect_with_runner(missing_console_runner).expect("detect");
    assert!(missing_console_backend.secure_input_active());
}

#[test]
fn linux_atspi_multi_window_app_matches_exact_window_and_blocks_sibling_password_dialog() {
    let full_png = solid_png(1280, 720, [20, 30, 40, 255]);
    let full_clone = full_png.clone();

    let runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "wlr-randr" => Ok(CommandOutput::ok_text(
                "eDP-1 \"Display\"\n  1280x720 px, 60.0 Hz (current)\n  Position: 0,0\n  Scale: 1.0\n",
            )),
            "grim" => Ok(CommandOutput::ok_bytes(full_clone.clone())),
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 42,
                            "name": "Vault Workspace",
                            "app_id": "org.oms.Vault",
                            "pid": 5100,
                            "focused": true,
                            "rect": { "x": 0, "y": 0, "width": 900, "height": 600 }
                        },
                        {
                            "id": 43,
                            "name": "Unlock Vault",
                            "app_id": "org.oms.Vault",
                            "pid": 5100,
                            "focused": false,
                            "rect": { "x": 200, "y": 150, "width": 420, "height": 220 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry")
                    && joined.contains("GetChildren")
                {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.70", "/org/a11y/atspi/accessible/app_vault"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app_vault ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.70", "/org/a11y/atspi/accessible/win_main"],
                                [":1.70", "/org/a11y/atspi/accessible/win_unlock"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Vault"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/win_main ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.70", "/org/a11y/atspi/accessible/mb_main"]
                            ]]})
                            .to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["frame"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Vault Workspace"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/mb_main ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.70", "/org/a11y/atspi/accessible/mi_file"]
                            ]]})
                            .to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["menu bar"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": ""}]}).to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/mi_file ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["menu"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "File"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/win_unlock ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.70", "/org/a11y/atspi/accessible/pwd_entry"],
                                [":1.70", "/org/a11y/atspi/accessible/mb_unlock"]
                            ]]})
                            .to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["dialog"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Unlock Vault"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/pwd_entry ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["password text"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Master Password"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[4352, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/mb_unlock ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.70", "/org/a11y/atspi/accessible/mi_vault"]
                            ]]})
                            .to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["menu bar"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": ""}]}).to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/mi_vault ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["menu"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Vault"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected busctl call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let backend = LinuxNativeDesktopBackend::detect_with_runner(runner).expect("detect");

    // Inspecting the non-first sibling window resolves its own AX tree and menu bar.
    let unlock_tree = backend.ax_tree("43").expect("unlock dialog ax_tree");
    assert_eq!(unlock_tree[0].title.as_deref(), Some("Unlock Vault"));
    let password_node = unlock_tree[0]
        .find_by_ref("atspi::1.70:/org/a11y/atspi/accessible/pwd_entry")
        .expect("password dialog must not be skipped in favor of first sibling window");
    assert_eq!(password_node.role, AxRole::PasswordText);
    assert!(password_node.is_secure);

    let unlock_menu = backend
        .inspect_menu_bar(Some("43"))
        .expect("second window menu bar");
    assert_eq!(unlock_menu.items.len(), 1);
    assert_eq!(unlock_menu.items[0].title, "Vault");

    // Supervisor freezes unredacted capture and targeted input because dialog 43 has PasswordText.
    let mut supervisor = DesktopSupervisor::new(backend);
    assert!(matches!(
        supervisor.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.type_text(Some("43"), "secret", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
}

#[test]
fn linux_atspi_multi_window_mismatch_and_ambiguous_titles_fail_closed_without_sibling_fallback() {
    // Missing second window in AT-SPI2 must fail closed instead of falling back to sibling window.
    let missing_sibling_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(|spec: &CommandSpec| match spec.program.as_str() {
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 10, "name": "Editor", "app_id": "org.oms.Editor", "pid": 100,
                            "focused": true, "rect": { "x": 0, "y": 0, "width": 800, "height": 600 }
                        },
                        {
                            "id": 11, "name": "Unregistered Prompt", "app_id": "org.oms.Editor", "pid": 100,
                            "focused": false, "rect": { "x": 100, "y": 100, "width": 400, "height": 200 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.80", "/org/a11y/atspi/accessible/app"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.80", "/org/a11y/atspi/accessible/only_main"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Editor"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/only_main ") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "v", "data": [{"type": "s", "data": "Editor"}]}).to_string(),
                    ))
                } else {
                    Ok(CommandOutput::err(1, "unexpected call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let missing_backend =
        LinuxNativeDesktopBackend::detect_with_runner(missing_sibling_runner).expect("detect");
    assert!(matches!(
        missing_backend.ax_tree("11"),
        Err(DesktopError::WindowNotFound { .. })
    ));

    // Duplicate same-title windows exposed in AT-SPI2 fail closed as ambiguous rather than guessing.
    let duplicate_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(|spec: &CommandSpec| match spec.program.as_str() {
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 21, "name": "Prompt", "app_id": "org.oms.App", "pid": 200,
                            "focused": true, "rect": { "x": 100, "y": 100, "width": 500, "height": 300 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.81", "/org/a11y/atspi/accessible/app"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.81", "/org/a11y/atspi/accessible/win_a"],
                                [":1.81", "/org/a11y/atspi/accessible/win_b"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.App"}]})
                                .to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "v", "data": [{"type": "s", "data": "Prompt"}]}).to_string(),
                    ))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let dup_backend =
        LinuxNativeDesktopBackend::detect_with_runner(duplicate_runner).expect("detect");
    let dup_err = dup_backend
        .ax_tree("21")
        .expect_err("ambiguous duplicate titles must fail closed");
    assert!(dup_err.to_string().contains("ambiguous"), "got: {dup_err}");

    // Even if AT-SPI2 only exposes one of two identically titled windows for the same app,
    // ax_tree fails closed as ambiguous instead of returning the lone registered sibling.
    let partial_dup_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(|spec: &CommandSpec| match spec.program.as_str() {
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 25, "name": "Dialog", "app_id": "org.oms.App", "pid": 205,
                            "focused": true, "rect": { "x": 0, "y": 0, "width": 500, "height": 300 }
                        },
                        {
                            "id": 26, "name": "Dialog", "app_id": "org.oms.App", "pid": 205,
                            "focused": false, "rect": { "x": 100, "y": 100, "width": 500, "height": 300 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => Ok(CommandOutput::ok_text(
                json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]}).to_string(),
            )),
            _ => Ok(CommandOutput::ok_text("")),
        });
    let partial_dup_backend =
        LinuxNativeDesktopBackend::detect_with_runner(partial_dup_runner).expect("detect");
    let partial_dup_err = partial_dup_backend
        .ax_tree("26")
        .expect_err("duplicate WM app+title must fail closed even when AT-SPI2 has fewer windows");
    assert!(
        partial_dup_err.to_string().contains("ambiguous"),
        "got: {partial_dup_err}"
    );

    // Two distinct apps sharing the same window title resolve unambiguously via app+title priority.
    let cross_app_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(|spec: &CommandSpec| match spec.program.as_str() {
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 31, "name": "Settings", "app_id": "app-two", "pid": 302,
                            "focused": true, "rect": { "x": 10, "y": 10, "width": 500, "height": 400 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.90", "/org/a11y/atspi/accessible/app_one"],
                            [":1.91", "/org/a11y/atspi/accessible/app_two"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app_one ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.90", "/org/a11y/atspi/accessible/settings_one"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "app-one"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/app_two ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.91", "/org/a11y/atspi/accessible/settings_two"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "app-two"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/settings_one ")
                    || joined.contains("/org/a11y/atspi/accessible/settings_two ")
                {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["frame"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Settings"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let cross_app_backend =
        LinuxNativeDesktopBackend::detect_with_runner(cross_app_runner).expect("detect");
    let tree = cross_app_backend.ax_tree("31").expect("app-two settings");
    assert_eq!(
        tree[0].ax_ref,
        "atspi::1.91:/org/a11y/atspi/accessible/settings_two"
    );
}

#[test]
fn linux_atspi_cross_app_and_empty_app_duplicate_titles_fail_closed_when_unexposed() {
    let full_png = solid_png(1280, 720, [20, 30, 40, 255]);

    // 1. Two distinct apps share title `"Settings"` in WM, but AT-SPI2 only exposes benign
    // `app-one`'s window. Querying the unexposed `app-two` window must fail closed instead of
    // falling back via `exact_title_only` to `app-one`, blocking unredacted capture too.
    let cross_app_missing_png = full_png.clone();
    let cross_app_missing_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "wlr-randr" => Ok(CommandOutput::ok_text(
                "eDP-1 \"Display\"\n  1280x720 px, 60.0 Hz (current)\n  Position: 0,0\n  Scale: 1.0\n",
            )),
            "grim" => Ok(CommandOutput::ok_bytes(cross_app_missing_png.clone())),
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 101, "name": "Settings", "app_id": "org.oms.Benign", "pid": 401,
                            "focused": true, "rect": { "x": 0, "y": 0, "width": 600, "height": 400 }
                        },
                        {
                            "id": 102, "name": "Settings", "app_id": "org.oms.Vault", "pid": 402,
                            "focused": false, "rect": { "x": 100, "y": 100, "width": 500, "height": 300 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.92", "/org/a11y/atspi/accessible/app_benign"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app_benign ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.92", "/org/a11y/atspi/accessible/win_benign"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        // Even when AT-SPI2 app name differs from WM app_id, same_title_count > 1
                        // still forbids exact_title_only fallback.
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "BenignSettings"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/win_benign ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["frame"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Settings"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let cross_missing_backend =
        LinuxNativeDesktopBackend::detect_with_runner(cross_app_missing_runner).expect("detect");
    assert!(matches!(
        cross_missing_backend.ax_tree("102"),
        Err(DesktopError::WindowNotFound { .. })
    ));
    assert!(cross_missing_backend.inspect_menu_bar(Some("102")).is_err());
    let mut cross_missing_sup = DesktopSupervisor::new(cross_missing_backend);
    assert!(matches!(
        cross_missing_sup.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));

    // 2. Two windows with empty `app` share title `"Dialog"` in WM while AT-SPI2 exposes one
    // benign `"Dialog"`: both windows must fail closed as ambiguous and freeze capture.
    let empty_app_dup_png = full_png.clone();
    let empty_app_dup_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "wlr-randr" => Ok(CommandOutput::ok_text(
                "eDP-1 \"Display\"\n  1280x720 px, 60.0 Hz (current)\n  Position: 0,0\n  Scale: 1.0\n",
            )),
            "grim" => Ok(CommandOutput::ok_bytes(empty_app_dup_png.clone())),
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 201, "name": "Dialog", "app_id": "", "pid": 501,
                            "focused": true, "rect": { "x": 0, "y": 0, "width": 500, "height": 300 }
                        },
                        {
                            "id": 202, "name": "Dialog", "app_id": "", "pid": 502,
                            "focused": false, "rect": { "x": 80, "y": 80, "width": 500, "height": 300 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => Ok(CommandOutput::ok_text(
                json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]}).to_string(),
            )),
            _ => Ok(CommandOutput::ok_text("")),
        });

    let empty_dup_backend =
        LinuxNativeDesktopBackend::detect_with_runner(empty_app_dup_runner).expect("detect");
    let empty_dup_err = empty_dup_backend
        .ax_tree("202")
        .expect_err("duplicate empty-app titles must fail closed as ambiguous");
    assert!(
        empty_dup_err.to_string().contains("ambiguous"),
        "got: {empty_dup_err}"
    );
    let mut empty_dup_sup = DesktopSupervisor::new(empty_dup_backend);
    assert!(matches!(
        empty_dup_sup.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));

    // 3. One empty-app window and one named-app window share title `"Sign In"` while AT-SPI2 only
    // exposes the named benign app's `"Sign In"`: empty-app window fails closed and freezes capture.
    let mixed_empty_png = full_png.clone();
    let mixed_empty_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "wlr-randr" => Ok(CommandOutput::ok_text(
                "eDP-1 \"Display\"\n  1280x720 px, 60.0 Hz (current)\n  Position: 0,0\n  Scale: 1.0\n",
            )),
            "grim" => Ok(CommandOutput::ok_bytes(mixed_empty_png.clone())),
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 301, "name": "Sign In", "app_id": "org.oms.Benign", "pid": 601,
                            "focused": true, "rect": { "x": 0, "y": 0, "width": 500, "height": 300 }
                        },
                        {
                            "id": 302, "name": "Sign In", "app_id": "", "pid": 602,
                            "focused": false, "rect": { "x": 60, "y": 60, "width": 500, "height": 300 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.93", "/org/a11y/atspi/accessible/app_benign"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app_benign ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.93", "/org/a11y/atspi/accessible/win_benign"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Benign"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/win_benign ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["frame"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Sign In"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let mixed_empty_backend =
        LinuxNativeDesktopBackend::detect_with_runner(mixed_empty_runner).expect("detect");
    let mixed_err = mixed_empty_backend
        .ax_tree("302")
        .expect_err("empty-app window colliding with another window's title must fail closed");
    assert!(
        mixed_err.to_string().contains("ambiguous"),
        "got: {mixed_err}"
    );
    let mut mixed_sup = DesktopSupervisor::new(mixed_empty_backend);
    assert!(matches!(
        mixed_sup.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));

    // 4. Even when `same_title_count == 1`, title-only fallback must not match an AT-SPI2 window
    // whose `app_name` belongs to a different listed WM application.
    let diff_app_png = full_png;
    let diff_app_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "wlr-randr" => Ok(CommandOutput::ok_text(
                "eDP-1 \"Display\"\n  1280x720 px, 60.0 Hz (current)\n  Position: 0,0\n  Scale: 1.0\n",
            )),
            "grim" => Ok(CommandOutput::ok_bytes(diff_app_png.clone())),
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 401, "name": "Dashboard", "app_id": "org.oms.Benign", "pid": 701,
                            "focused": true, "rect": { "x": 0, "y": 0, "width": 600, "height": 400 }
                        },
                        {
                            "id": 402, "name": "Unlock", "app_id": "org.oms.Vault", "pid": 702,
                            "focused": false, "rect": { "x": 120, "y": 120, "width": 400, "height": 220 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.94", "/org/a11y/atspi/accessible/app_benign"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app_benign ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.94", "/org/a11y/atspi/accessible/win_benign_unlock"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Benign"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/win_benign_unlock ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["frame"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Unlock"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let diff_app_backend =
        LinuxNativeDesktopBackend::detect_with_runner(diff_app_runner).expect("detect");
    assert!(matches!(
        diff_app_backend.ax_tree("402"),
        Err(DesktopError::WindowNotFound { .. })
    ));
    let mut diff_app_sup = DesktopSupervisor::new(diff_app_backend);
    assert!(matches!(
        diff_app_sup.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));

    // 5. When both distinct WM apps sharing `"Settings"` ARE exposed in AT-SPI2 under matching app
    // names, `exact_app_and_title` still resolves each window unambiguously.
    let both_exposed_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(|spec: &CommandSpec| match spec.program.as_str() {
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 501, "name": "Settings", "app_id": "org.oms.Benign", "pid": 801,
                            "focused": true, "rect": { "x": 0, "y": 0, "width": 600, "height": 400 }
                        },
                        {
                            "id": 502, "name": "Settings", "app_id": "org.oms.Vault", "pid": 802,
                            "focused": false, "rect": { "x": 100, "y": 100, "width": 600, "height": 400 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.95", "/org/a11y/atspi/accessible/app_benign"],
                            [":1.96", "/org/a11y/atspi/accessible/app_vault"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app_benign ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.95", "/org/a11y/atspi/accessible/win_benign"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Benign"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/app_vault ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.96", "/org/a11y/atspi/accessible/win_vault"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Vault"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("/org/a11y/atspi/accessible/win_benign ")
                    || joined.contains("/org/a11y/atspi/accessible/win_vault ")
                {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["frame"]}).to_string(),
                        ))
                    } else if joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Settings"}]})
                                .to_string(),
                        ))
                    } else if joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let both_exposed_backend =
        LinuxNativeDesktopBackend::detect_with_runner(both_exposed_runner).expect("detect");
    let benign_tree = both_exposed_backend
        .ax_tree("501")
        .expect("benign settings");
    assert_eq!(
        benign_tree[0].ax_ref,
        "atspi::1.95:/org/a11y/atspi/accessible/win_benign"
    );
    let vault_tree = both_exposed_backend.ax_tree("502").expect("vault settings");
    assert_eq!(
        vault_tree[0].ax_ref,
        "atspi::1.96:/org/a11y/atspi/accessible/win_vault"
    );
}

#[test]
fn windows_and_wayland_pointer_gestures_target_global_origin_after_region_window_and_secondary_captures()
 {
    // Windows: secondary right monitor, secondary negative-X left monitor, region, and window.
    let win_secondary_png =
        base64::engine::general_purpose::STANDARD.encode(solid_png(2560, 1440, [10, 20, 30, 255]));
    let win_left_png =
        base64::engine::general_purpose::STANDARD.encode(solid_png(1920, 1080, [10, 20, 30, 255]));
    let win_region_png =
        base64::engine::general_purpose::STANDARD.encode(solid_png(500, 400, [10, 20, 30, 255]));
    let win_window_png =
        base64::engine::general_purpose::STANDARD.encode(solid_png(600, 400, [10, 20, 30, 255]));

    let win_runner = MockCommandRunner::new()
        .with_tool("pwsh", "pwsh.exe")
        .with_handler(move |spec: &CommandSpec| {
            let script = spec.args.last().map_or("", String::as_str);
            if script.contains("OpenInputDesktop") {
                Ok(CommandOutput::ok_text(
                    json!({ "secure": false }).to_string(),
                ))
            } else if script.contains("AllScreens") {
                Ok(CommandOutput::ok_text(
                    json!([
                        {
                            "id": "\\\\.\\DISPLAY1", "name": "\\\\.\\DISPLAY1",
                            "x": 0, "y": 0, "width": 1920, "height": 1080,
                            "scale": 1.0, "pixel_x": 0, "pixel_y": 0,
                            "pixel_width": 1920, "pixel_height": 1080, "is_primary": true
                        },
                        {
                            "id": "\\\\.\\DISPLAY2", "name": "\\\\.\\DISPLAY2",
                            "x": 1920, "y": 0, "width": 2560, "height": 1440,
                            "scale": 1.0, "pixel_x": 1920, "pixel_y": 0,
                            "pixel_width": 2560, "pixel_height": 1440, "is_primary": false
                        },
                        {
                            "id": "\\\\.\\DISPLAY3", "name": "\\\\.\\DISPLAY3",
                            "x": -1920, "y": 0, "width": 1920, "height": 1080,
                            "scale": 1.0, "pixel_x": 0, "pixel_y": 0,
                            "pixel_width": 1920, "pixel_height": 1080, "is_primary": false
                        }
                    ])
                    .to_string(),
                ))
            } else if script.contains("GetForegroundWindow") {
                Ok(CommandOutput::ok_text(
                    json!([{
                        "id": "555", "title": "Docs", "app": "notepad", "pid": 420,
                        "x": 220, "y": 140, "width": 600, "height": 400, "focused": true
                    }])
                    .to_string(),
                ))
            } else if script.contains("Walk-Uia") {
                Ok(CommandOutput::ok_text(
                    json!([{
                        "ax_ref": "uia-1", "role": "ControlType.Window", "title": "Docs",
                        "is_secure": false, "children": []
                    }])
                    .to_string(),
                ))
            } else if script.contains("CopyFromScreen(1920, 0") {
                Ok(CommandOutput::ok_text(win_secondary_png.clone()))
            } else if script.contains("CopyFromScreen(-1920, 0") {
                Ok(CommandOutput::ok_text(win_left_png.clone()))
            } else if script.contains("CopyFromScreen(400, 300") {
                Ok(CommandOutput::ok_text(win_region_png.clone()))
            } else if script.contains("CopyFromScreen(220, 140") {
                Ok(CommandOutput::ok_text(win_window_png.clone()))
            } else {
                Ok(CommandOutput::ok_text(""))
            }
        });

    let win_backend =
        WindowsNativeDesktopBackend::detect_with_runner(win_runner.clone()).expect("win");
    let mut win_sup = DesktopSupervisor::new(win_backend);

    win_sup
        .capture_frame(Some("\\\\.\\DISPLAY2"))
        .expect("secondary display capture");
    win_sup
        .gesture(
            None,
            GestureSpec::Click {
                x: 640.0,
                y: 360.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("secondary display click");

    win_sup
        .capture_frame(Some("\\\\.\\DISPLAY3"))
        .expect("negative-origin display capture");
    win_sup
        .gesture(
            None,
            GestureSpec::Click {
                x: 160.0,
                y: 90.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("negative-origin display click");

    win_sup
        .capture_region(
            None,
            CaptureRegion {
                x: 400,
                y: 300,
                width: 500,
                height: 400,
            },
            false,
        )
        .expect("region capture");
    win_sup
        .gesture(
            None,
            GestureSpec::Click {
                x: 100.0,
                y: 50.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("region click");

    win_sup
        .capture_window("555", false)
        .expect("window capture");
    win_sup
        .gesture(
            Some("555"),
            GestureSpec::Drag {
                from_x: 10.0,
                from_y: 20.0,
                to_x: 310.0,
                to_y: 220.0,
                button: MouseButton::Left,
            },
            None,
        )
        .expect("window drag");

    let win_scripts: Vec<String> = win_runner
        .recorded_commands()
        .into_iter()
        .filter_map(|cmd| cmd.args.last().cloned())
        .filter(|script| script.contains("Cursor]::Position"))
        .collect();
    assert!(
        win_scripts
            .iter()
            .any(|script| script.contains("Point(3200, 720)")),
        "secondary display center must land at global (3200, 720), got: {win_scripts:?}"
    );
    assert!(
        win_scripts
            .iter()
            .any(|script| script.contains("Point(-1680, 135)")),
        "negative-origin left display click must land at global (-1680, 135), got: {win_scripts:?}"
    );
    assert!(
        win_scripts
            .iter()
            .any(|script| script.contains("Point(500, 350)")),
        "region click must include region origin (400, 300), got: {win_scripts:?}"
    );
    assert!(
        win_scripts.iter().any(|script| {
            script.contains("Point(230, 160)") && script.contains("Point(530, 360)")
        }),
        "window drag must offset both start and end by window origin (220, 140), got: {win_scripts:?}"
    );

    // Linux Wayland (`ydotool`): secondary HiDPI display, HiDPI region, and window capture.
    let way_sec_png = solid_png(2560, 1440, [40, 50, 60, 255]);
    let way_reg_png = solid_png(800, 600, [40, 50, 60, 255]);
    let way_win_png = solid_png(500, 300, [40, 50, 60, 255]);

    let way_runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "wlr-randr" => Ok(CommandOutput::ok_text(
                "eDP-1 \"Primary\"\n  1920x1080 px, 60.0 Hz (current)\n  Position: 0,0\n  Scale: 1.0\n\
                 DP-2 \"Secondary\"\n  2560x1440 px, 60.0 Hz (current)\n  Position: 1920,0\n  Scale: 2.0\n",
            )),
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [{
                        "id": 77, "name": "Notes", "app_id": "org.oms.Notes", "pid": 900,
                        "focused": true, "rect": { "x": 320, "y": 180, "width": 500, "height": 300 }
                    }]
                })
                .to_string(),
            )),
            "busctl" => {
                let joined = spec.args.join(" ");
                if joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus"]})
                            .to_string(),
                    ))
                } else if joined.contains("org.a11y.atspi.Registry") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.50", "/org/a11y/atspi/accessible/app"]
                        ]]})
                        .to_string(),
                    ))
                } else if joined.contains("/org/a11y/atspi/accessible/app ") {
                    if joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.50", "/org/a11y/atspi/accessible/win"]
                            ]]})
                            .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Notes"}]})
                                .to_string(),
                        ))
                    }
                } else if joined.contains("GetChildren") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[]]}).to_string(),
                    ))
                } else if joined.contains("GetRoleName") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["frame"]}).to_string(),
                    ))
                } else if joined.contains("Properties Get") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "v", "data": [{"type": "s", "data": "Notes"}]}).to_string(),
                    ))
                } else if joined.contains("GetState") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "au", "data": [[256, 0]]}).to_string(),
                    ))
                } else {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(sss)", "data": [[]]}).to_string(),
                    ))
                }
            }
            "grim" => {
                if spec.args.iter().any(|arg| arg == "2020,100 400x300") {
                    Ok(CommandOutput::ok_bytes(way_reg_png.clone()))
                } else if spec.args.iter().any(|arg| arg == "320,180 500x300") {
                    Ok(CommandOutput::ok_bytes(way_win_png.clone()))
                } else {
                    Ok(CommandOutput::ok_bytes(way_sec_png.clone()))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let way_backend =
        LinuxNativeDesktopBackend::detect_with_runner(way_runner.clone()).expect("wayland");
    let mut way_sup = DesktopSupervisor::new(way_backend);

    way_sup
        .capture_frame(Some("DP-2"))
        .expect("wayland secondary capture");
    way_sup
        .gesture(
            None,
            GestureSpec::Click {
                x: 640.0,
                y: 360.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("wayland secondary click");

    way_sup
        .capture_region(
            Some("DP-2"),
            CaptureRegion {
                x: 2020,
                y: 100,
                width: 400,
                height: 300,
            },
            false,
        )
        .expect("wayland region capture");
    way_sup
        .gesture(
            None,
            GestureSpec::Click {
                x: 400.0,
                y: 300.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("wayland region click");

    way_sup
        .capture_window("77", false)
        .expect("wayland window capture");
    way_sup
        .gesture(
            Some("77"),
            GestureSpec::Drag {
                from_x: 20.0,
                from_y: 30.0,
                to_x: 220.0,
                to_y: 130.0,
                button: MouseButton::Left,
            },
            None,
        )
        .expect("wayland window drag");

    let ydo_moves: Vec<Vec<String>> = way_runner
        .recorded_commands()
        .into_iter()
        .filter(|cmd| {
            cmd.program == "ydotool" && cmd.args.first().map(String::as_str) == Some("mousemove")
        })
        .map(|cmd| cmd.args)
        .collect();
    assert!(
        ydo_moves
            .iter()
            .any(|args| args == &vec!["mousemove", "--absolute", "-x", "2560", "-y", "360"]),
        "wayland secondary HiDPI display click must land at global (2560, 360), got: {ydo_moves:?}"
    );
    assert!(
        ydo_moves
            .iter()
            .any(|args| args == &vec!["mousemove", "--absolute", "-x", "2220", "-y", "250"]),
        "wayland HiDPI region click must land at global (2220, 250), got: {ydo_moves:?}"
    );
    assert!(
        ydo_moves
            .iter()
            .any(|args| args == &vec!["mousemove", "--absolute", "-x", "340", "-y", "210"])
            && ydo_moves
                .iter()
                .any(|args| args == &vec!["mousemove", "--absolute", "-x", "540", "-y", "310"]),
        "wayland window drag must offset start/end by window origin (320, 180), got: {ydo_moves:?}"
    );
}

#[test]
fn windows_displays_accepts_single_object_json_from_windows_powershell() {
    let png_b64 =
        base64::engine::general_purpose::STANDARD.encode(solid_png(1920, 1080, [15, 25, 35, 255]));
    let png_clone = png_b64.clone();

    let runner = MockCommandRunner::new()
        .with_tool(
            "powershell",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        )
        .with_handler(move |spec: &CommandSpec| {
            let script = spec.args.last().map_or("", String::as_str);
            if script.contains("AllScreens") {
                Ok(CommandOutput::ok_text(
                    json!({
                        "id": "\\\\.\\DISPLAY1",
                        "name": "\\\\.\\DISPLAY1",
                        "x": 0, "y": 0, "width": 1920, "height": 1080,
                        "scale": 1.0, "pixel_x": 0, "pixel_y": 0,
                        "pixel_width": 1920, "pixel_height": 1080, "is_primary": true
                    })
                    .to_string(),
                ))
            } else if script.contains("CopyFromScreen") {
                Ok(CommandOutput::ok_text(png_clone.clone()))
            } else {
                Ok(CommandOutput::ok_text("null"))
            }
        });

    let backend = WindowsNativeDesktopBackend::detect_with_runner(runner).expect("detect ps5");
    let displays = backend
        .displays()
        .expect("single-object JSON from PowerShell 5.1 must parse");
    assert_eq!(displays.len(), 1);
    assert_eq!(displays[0].id, "\\\\.\\DISPLAY1");

    let (captured_display, frame) = backend
        .capture_raw_frame(None)
        .expect("capture works on single-monitor PowerShell 5.1 host");
    assert_eq!(captured_display.id, "\\\\.\\DISPLAY1");
    assert_eq!((frame.width, frame.height), (1920, 1080));

    // Empty/null display responses still fail closed.
    for empty_payload in ["null", "[]", ""] {
        let empty_runner = MockCommandRunner::new()
            .with_tool("powershell", "powershell.exe")
            .with_handler(move |_| Ok(CommandOutput::ok_text(empty_payload)));
        let empty_backend =
            WindowsNativeDesktopBackend::detect_with_runner(empty_runner).expect("detect");
        assert!(empty_backend.displays().is_err());
    }
}

#[test]
fn app_identifier_display_awake_and_allowlist_deserialization_reject_untrimmed_controls_and_oversized_inputs()
 {
    let oversized_whitespace_app = format!("{}calc", " ".repeat(MAX_APP_ID_LEN));
    let invalid_apps = [
        oversized_whitespace_app.as_str(),
        "\ncalc\r",
        "\tcalc",
        "calc\n",
        "calc\r",
        "calc\u{0085}",
        "\0calc",
        " calc",
        "calc ",
        " calc ",
    ];

    let allowlist = AppLaunchAllowlist::from_allowed(["calc", "Visual Studio Code"]).expect("list");
    assert!(allowlist.is_allowed("calc"));
    assert!(allowlist.is_allowed("Visual Studio Code"));

    let gtk_backend = LinuxNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_env("WAYLAND_DISPLAY", "wayland-0")
            .with_tool("grim", "/usr/bin/grim")
            .with_tool("ydotool", "/usr/bin/ydotool")
            .with_tool("gtk-launch", "/usr/bin/gtk-launch")
            .with_tool("systemd-inhibit", "/usr/bin/systemd-inhibit"),
    )
    .expect("gtk");
    let xdg_backend = LinuxNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_env("DISPLAY", ":0")
            .with_tool("scrot", "/usr/bin/scrot")
            .with_tool("xdotool", "/usr/bin/xdotool")
            .with_tool("xdg-open", "/usr/bin/xdg-open"),
    )
    .expect("xdg");
    let mac_backend = MacOsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new()
            .with_tool("screencapture", "/usr/sbin/screencapture")
            .with_tool("osascript", "/usr/bin/osascript")
            .with_tool("open", "/usr/bin/open"),
    )
    .expect("mac");
    let win_backend = WindowsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new().with_tool("pwsh", "pwsh.exe"),
    )
    .expect("win");

    for bad_app in invalid_apps {
        assert!(
            validate_app_identifier(bad_app).is_err(),
            "validate_app_identifier must reject `{bad_app:?}`"
        );
        assert!(
            !allowlist.is_allowed(bad_app),
            "allowlist.is_allowed must reject `{bad_app:?}`"
        );
        assert!(
            allowlist.check_allowed(bad_app).is_err(),
            "allowlist.check_allowed must reject `{bad_app:?}`"
        );
        let req = LaunchAppRequest {
            app: bad_app.to_owned(),
            args: Vec::new(),
        };
        assert!(req.validate().is_err());
        assert!(gtk_backend.build_launch_app_command(&req).is_err());
        assert!(xdg_backend.build_launch_app_command(&req).is_err());
        assert!(mac_backend.build_launch_app_command(&req).is_err());
        assert!(win_backend.build_launch_app_command(&req).is_err());
    }

    // Both DisplayAwakeConfig::new and DisplayAwakeConfig::validate reject untrimmed whitespace,
    // empty reasons, control characters, and oversized padding identically fail-closed.
    let oversized_reason = format!("{}work", " ".repeat(MAX_DISPLAY_AWAKE_REASON_LEN));
    for bad_reason in [
        oversized_reason.as_str(),
        "",
        "   ",
        "\nwork\r",
        "\twork",
        "work\n",
        " work",
        "work ",
        " work ",
        "\u{00A0}work",
    ] {
        let cfg = DisplayAwakeConfig {
            reason: bad_reason.to_owned(),
            max_duration_secs: 60,
        };
        assert!(
            DisplayAwakeConfig::new(bad_reason, 60).is_err(),
            "DisplayAwakeConfig::new must reject `{bad_reason:?}`"
        );
        assert!(
            cfg.validate().is_err(),
            "DisplayAwakeConfig::validate must reject `{bad_reason:?}`"
        );
        assert!(gtk_backend.build_display_awake_command(&cfg).is_err());
    }
    let valid_awake = DisplayAwakeConfig::new("active desktop automation", 60)
        .expect("trimmed valid DisplayAwakeConfig succeeds");
    assert_eq!(valid_awake.reason, "active desktop automation");
    valid_awake
        .validate()
        .expect("valid config passes validate");

    // AppLaunchAllowlist deserialization normalizes entries, validates them, and enforces MAX_APP_LIST_ENTRIES.
    let deserialized: AppLaunchAllowlist = serde_json::from_value(
        json!({ "allowed": ["Org.Gnome.Calculator", "Visual Studio Code"] }),
    )
    .expect("valid allowlist deserializes and normalizes");
    assert!(deserialized.is_allowed("org.gnome.calculator"));
    assert!(deserialized.is_allowed("Org.Gnome.Calculator"));
    assert_eq!(
        deserialized.allowed_apps(),
        vec!["org.gnome.calculator", "visual studio code"]
    );

    for bad_json in [
        json!({ "allowed": ["\ncalc\r"] }),
        json!({ "allowed": [" calc "] }),
        json!({ "allowed": ["bad;rm -rf /"] }),
        json!({ "allowed": ["a".repeat(MAX_APP_ID_LEN + 1)] }),
        json!({ "allowed": (0..=MAX_APP_LIST_ENTRIES).map(|idx| format!("app-{idx}")).collect::<Vec<_>>() }),
        json!({ "allowed": vec!["calc"; MAX_APP_LIST_ENTRIES + 1] }),
        json!({ "allowed": ["calc"], "extra": true }),
    ] {
        assert!(
            serde_json::from_value::<AppLaunchAllowlist>(bad_json.clone()).is_err(),
            "malformed/oversized AppLaunchAllowlist JSON must fail closed: {bad_json}"
        );
    }
}

#[test]
fn macos_drag_gestures_emit_button_specific_dragged_events() {
    let runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_handler(|_| Ok(CommandOutput::ok_text("")));

    let mut backend = MacOsNativeDesktopBackend::detect_with_runner(runner.clone()).expect("mac");
    let start = DisplayMappedPoint {
        model_x: 10.0,
        model_y: 20.0,
        native_pixel_x: 20.0,
        native_pixel_y: 40.0,
        logical_x: 100.0,
        logical_y: 200.0,
    };
    let end = DisplayMappedPoint {
        model_x: 50.0,
        model_y: 80.0,
        native_pixel_x: 100.0,
        native_pixel_y: 160.0,
        logical_x: 250.0,
        logical_y: 350.0,
    };

    for (button, expected_down, expected_dragged, expected_up) in [
        (
            MouseButton::Left,
            "$.kCGEventLeftMouseDown",
            "$.kCGEventLeftMouseDragged",
            "$.kCGEventLeftMouseUp",
        ),
        (
            MouseButton::Right,
            "$.kCGEventRightMouseDown",
            "$.kCGEventRightMouseDragged",
            "$.kCGEventRightMouseUp",
        ),
        (
            MouseButton::Middle,
            "$.kCGEventOtherMouseDown",
            "$.kCGEventOtherMouseDragged",
            "$.kCGEventOtherMouseUp",
        ),
    ] {
        backend
            .dispatch_gesture(
                None,
                &GestureSpec::Drag {
                    from_x: 10.0,
                    from_y: 20.0,
                    to_x: 50.0,
                    to_y: 80.0,
                    button,
                },
                start,
                Some(end),
            )
            .expect("macos drag");
        let last = runner.recorded_commands().pop().expect("recorded");
        let script = last.args.last().map_or("", String::as_str);
        assert!(
            script.contains(expected_down)
                && script.contains(expected_dragged)
                && script.contains(expected_up),
            "drag for {button:?} must emit matching dragged event, got: {script}"
        );
        if button != MouseButton::Left {
            assert!(
                !script.contains("kCGEventLeftMouseDragged"),
                "non-left drag for {button:?} must not emit kCGEventLeftMouseDragged: {script}"
            );
        }
    }
}

#[test]
fn linux_x11_scroll_handles_horizontal_deltas_and_omits_clicks_on_zero_axes() {
    let mapped = DisplayMappedPoint {
        model_x: 100.0,
        model_y: 120.0,
        native_pixel_x: 100.0,
        native_pixel_y: 120.0,
        logical_x: 100.0,
        logical_y: 120.0,
    };

    let run_scroll = |delta_x: i32, delta_y: i32| -> Vec<Vec<String>> {
        let runner = MockCommandRunner::new()
            .with_env("DISPLAY", ":0")
            .with_tool("scrot", "/usr/bin/scrot")
            .with_tool("xdotool", "/usr/bin/xdotool")
            .with_handler(|_| Ok(CommandOutput::ok_text("")));
        let mut backend =
            LinuxNativeDesktopBackend::detect_with_runner(runner.clone()).expect("x11");
        backend
            .dispatch_gesture(
                None,
                &GestureSpec::Scroll {
                    x: 100.0,
                    y: 120.0,
                    delta_x,
                    delta_y,
                },
                mapped,
                None,
            )
            .expect("x11 scroll");
        runner
            .recorded_commands()
            .into_iter()
            .map(|cmd| cmd.args)
            .collect()
    };

    // Zero delta on both axes moves cursor without clicking scroll buttons.
    assert_eq!(
        run_scroll(0, 0),
        vec![vec!["mousemove", "--sync", "100", "120"]]
    );

    // Pure horizontal right scroll emits button 7 only (no downward button 5).
    assert_eq!(
        run_scroll(3, 0),
        vec![
            vec!["mousemove", "--sync", "100", "120"],
            vec!["click", "--repeat", "3", "7"],
        ]
    );

    // Pure horizontal left scroll emits button 6 only.
    assert_eq!(
        run_scroll(-2, 0),
        vec![
            vec!["mousemove", "--sync", "100", "120"],
            vec!["click", "--repeat", "2", "6"],
        ]
    );

    // Pure vertical up scroll emits button 4 only.
    assert_eq!(
        run_scroll(0, -4),
        vec![
            vec!["mousemove", "--sync", "100", "120"],
            vec!["click", "--repeat", "4", "4"],
        ]
    );

    // Combined diagonal scroll emits vertical then horizontal scroll clicks.
    assert_eq!(
        run_scroll(2, 3),
        vec![
            vec!["mousemove", "--sync", "100", "120"],
            vec!["click", "--repeat", "3", "5"],
            vec!["click", "--repeat", "2", "7"],
        ]
    );
}

#[test]
fn windows_menu_bar_without_window_id_scopes_to_foreground_window_instead_of_root() {
    let backend = WindowsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new().with_tool("pwsh", "pwsh.exe"),
    )
    .expect("win");

    let fg_cmd = backend.build_menu_bar_command(None);
    let fg_script = fg_cmd.args.last().map_or("", String::as_str);
    assert!(
        fg_script.contains("GetForegroundWindow")
            && fg_script.contains("GetAncestor")
            && fg_script.contains("FromHandle"),
        "menu bar command without window_id must resolve foreground window: {fg_script}"
    );
    assert!(
        !fg_script.contains("$scopeRoot = $root")
            && !fg_script
                .contains("$root.FindAll([System.Windows.Automation.TreeScope]::Descendants"),
        "menu bar command must never traverse all descendants of RootElement: {fg_script}"
    );

    let targeted_cmd = backend.build_menu_bar_command(Some("9988"));
    let targeted_script = targeted_cmd.args.last().map_or("", String::as_str);
    assert!(
        targeted_script.contains("FromBase64String")
            && targeted_script.contains("window not found")
            && !targeted_script.contains("$scopeRoot = $root"),
        "targeted menu bar command must stay scoped and fail closed: {targeted_script}"
    );
}

#[test]
fn macos_displays_converts_appkit_frames_to_quartz_top_left_coordinates() {
    let upper_win_png = solid_png(600, 400, [50, 70, 90, 255]);
    let upper_clone = upper_win_png.clone();

    let runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_tool("ioreg", "/usr/sbin/ioreg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "ioreg" => Ok(CommandOutput::ok_text(clean_macos_root_ioreg())),
            "osascript" => {
                let joined = spec.args.join(" ");
                if joined.contains("NSScreen") {
                    // Secondary 2560x1440 monitor stacked above primary 1440x900 has Quartz y = -1440.
                    Ok(CommandOutput::ok_text(
                        json!([
                            {
                                "id": "1", "name": "Built-in",
                                "x": 0, "y": 0, "width": 1440, "height": 900,
                                "scale": 2.0, "pixel_x": 0, "pixel_y": 0,
                                "pixel_width": 2880, "pixel_height": 1800, "is_primary": true
                            },
                            {
                                "id": "2", "name": "External Above",
                                "x": 0, "y": -1440, "width": 2560, "height": 1440,
                                "scale": 1.0, "pixel_x": 0, "pixel_y": 0,
                                "pixel_width": 2560, "pixel_height": 1440, "is_primary": false
                            }
                        ])
                        .to_string(),
                    ))
                } else if joined.contains("applicationProcesses") {
                    Ok(CommandOutput::ok_text(
                        json!([{
                            "id": "500-0", "title": "Upper Window", "app": "Terminal", "pid": 500,
                            "x": 100, "y": -1300, "width": 600, "height": 400, "focused": true
                        }])
                        .to_string(),
                    ))
                } else if joined.contains("AXSecureTextField") {
                    Ok(CommandOutput::ok_text(
                        json!([{ "ax_ref": "ax-1", "role": "AXWindow", "title": "Upper Window", "children": [] }])
                            .to_string(),
                    ))
                } else {
                    Ok(CommandOutput::ok_text(""))
                }
            }
            "screencapture" => Ok(CommandOutput::ok_bytes(upper_clone.clone())),
            _ => Ok(CommandOutput::ok_text("")),
        });

    let backend = MacOsNativeDesktopBackend::detect_with_runner(runner.clone()).expect("mac");
    let display_cmd = backend.build_displays_command();
    let display_script = display_cmd.args.last().map_or("", String::as_str);
    assert!(
        display_script.contains("screens.objectAtIndex(0).frame.size.height")
            && display_script.contains("primaryH - (f.origin.y + f.size.height)")
            && display_script.contains("y: Math.round(qy)")
            && display_script.contains("pixel_y: Math.max(0, Math.round(qy * scale))"),
        "macOS displays() JXA must convert AppKit bottom-left origin to Quartz top-left origin: {display_script}"
    );

    let mut supervisor = DesktopSupervisor::new(backend);
    let captured = supervisor
        .capture_window("500-0", false)
        .expect("window on monitor above primary matches Quartz display bounds");
    assert_eq!(captured.screenshot.display_id, "2");
    assert_eq!(
        captured.region,
        CaptureRegion {
            x: 100,
            y: -1300,
            width: 600,
            height: 400,
        }
    );

    supervisor
        .gesture(
            Some("500-0"),
            GestureSpec::Click {
                x: 50.0,
                y: 80.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
            None,
        )
        .expect("click inside window on upper Quartz monitor");
    let cmds = runner.recorded_commands();
    assert!(cmds.iter().any(|cmd| {
        cmd.program == "screencapture" && cmd.args.contains(&"100,-1300,600,400".to_owned())
    }));
    assert!(cmds.iter().any(|cmd| {
        cmd.program == "osascript"
            && cmd
                .args
                .last()
                .is_some_and(|script| script.contains("CGPointMake(150.00, -1220.00)"))
    }));
}
