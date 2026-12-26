//! Cross-platform deterministic tests for native OS desktop adapters (`LinuxNativeDesktopBackend`,
//! `MacOsNativeDesktopBackend`, `WindowsNativeDesktopBackend`, and `NativeDesktopBackend::detect`)
//! using [`MockCommandRunner`] so every OS adapter is verified on Linux, macOS, and Windows CI.

#![forbid(unsafe_code)]

use base64::Engine as _;
use oms_tool_desktop::{
    AxRole, CaptureRegion, CapturedFrame, CommandOutput, CommandSpec, DesktopBackend, DesktopError,
    DesktopSupervisor, DisplayAwakeConfig, GestureSpec, LaunchAppRequest, LinuxAxTool,
    LinuxCaptureTool, LinuxDisplayServer, LinuxInputTool, LinuxLaunchTool,
    LinuxNativeDesktopBackend, MacOsNativeDesktopBackend, MockCommandRunner, Modifiers,
    MouseButton, NativeDesktopBackend, NativePlatform, WindowsNativeDesktopBackend,
    WindowsShellTool,
};
use serde_json::json;

fn solid_png(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
    CapturedFrame::solid(width, height, rgba)
        .expect("valid solid frame")
        .encode_png()
        .expect("valid PNG bytes")
}

#[test]
fn linux_wayland_detection_selects_grim_ydotool_wtype_busctl_and_systemd_inhibit() {
    let runner = MockCommandRunner::new()
        .with_env("XDG_SESSION_TYPE", "wayland")
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("wtype", "/usr/bin/wtype")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("gtk-launch", "/usr/bin/gtk-launch")
        .with_tool("systemd-inhibit", "/usr/bin/systemd-inhibit")
        .with_tool("wl-copy", "/usr/bin/wl-copy")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg");

    let backend = LinuxNativeDesktopBackend::detect_with_runner(runner).expect("wayland detect");
    let chain = backend.toolchain();
    assert_eq!(chain.display_server, LinuxDisplayServer::Wayland);
    assert_eq!(chain.capture_tool, LinuxCaptureTool::Grim);
    assert_eq!(chain.input_tool, LinuxInputTool::Ydotool);
    assert_eq!(chain.keyboard_tool, Some(LinuxInputTool::Wtype));
    assert_eq!(chain.ax_tool, Some(LinuxAxTool::Busctl));
    assert_eq!(chain.launch_tool, Some(LinuxLaunchTool::GtkLaunch));
    assert!(chain.has_systemd_inhibit);
    assert_eq!(chain.clipboard_tool.as_deref(), Some("wl-copy"));
    assert_eq!(chain.display_query_tool.as_deref(), Some("wlr-randr"));
    assert_eq!(chain.window_query_tool.as_deref(), Some("swaymsg"));
}

#[test]
fn linux_x11_detection_selects_scrot_xdotool_gdbus_and_xdg_open() {
    let runner = MockCommandRunner::new()
        .with_env("DISPLAY", ":0")
        .with_tool("scrot", "/usr/bin/scrot")
        .with_tool("xdotool", "/usr/bin/xdotool")
        .with_tool("gdbus", "/usr/bin/gdbus")
        .with_tool("xdg-open", "/usr/bin/xdg-open")
        .with_tool("xclip", "/usr/bin/xclip")
        .with_tool("xrandr", "/usr/bin/xrandr")
        .with_tool("wmctrl", "/usr/bin/wmctrl");

    let backend = LinuxNativeDesktopBackend::detect_with_runner(runner).expect("x11 detect");
    let chain = backend.toolchain();
    assert_eq!(chain.display_server, LinuxDisplayServer::X11);
    assert_eq!(chain.capture_tool, LinuxCaptureTool::Scrot);
    assert_eq!(chain.input_tool, LinuxInputTool::Xdotool);
    assert_eq!(chain.ax_tool, Some(LinuxAxTool::Gdbus));
    assert_eq!(chain.launch_tool, Some(LinuxLaunchTool::XdgOpen));
    assert_eq!(chain.clipboard_tool.as_deref(), Some("xclip"));
    assert_eq!(chain.display_query_tool.as_deref(), Some("xrandr"));
    assert_eq!(chain.window_query_tool.as_deref(), Some("wmctrl"));
}

#[test]
fn linux_detection_fails_closed_with_diagnostic_when_session_or_utilities_are_missing() {
    let no_session = LinuxNativeDesktopBackend::detect_with_runner(MockCommandRunner::new())
        .expect_err("missing WAYLAND_DISPLAY/DISPLAY must fail closed");
    assert!(
        no_session.to_string().contains("WAYLAND_DISPLAY"),
        "expected session diagnostic, got: {no_session}"
    );

    let missing_tools = LinuxNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new().with_env("WAYLAND_DISPLAY", "wayland-0"),
    )
    .expect_err("missing capture/input tools must fail closed");
    let msg = missing_tools.to_string();
    assert!(msg.contains("grim"), "got: {msg}");
    assert!(msg.contains("ydotool"), "got: {msg}");
}

#[test]
fn linux_wayland_captures_fullscreen_region_and_runs_display_awake_drop_release() {
    let full_png = solid_png(1600, 900, [20, 40, 80, 255]);
    let region_png = solid_png(320, 180, [100, 150, 200, 255]);
    let full_clone = full_png.clone();
    let region_clone = region_png.clone();

    let runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-1")
        .with_tool("grim", "/usr/bin/grim")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("wtype", "/usr/bin/wtype")
        .with_tool("busctl", "/usr/bin/busctl")
        .with_tool("gtk-launch", "/usr/bin/gtk-launch")
        .with_tool("systemd-inhibit", "/usr/bin/systemd-inhibit")
        .with_tool("wlr-randr", "/usr/bin/wlr-randr")
        .with_tool("swaymsg", "/usr/bin/swaymsg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "wlr-randr" => Ok(CommandOutput::ok_text(
                "eDP-1 \"Virtual Wayland\"\n  1600x900 px, 60.000000 Hz (current)\n  Position: 0,0\n  Scale: 1.000000\n",
            )),
            "swaymsg" => Ok(CommandOutput::ok_text(
                json!({
                    "id": 1,
                    "nodes": [
                        {
                            "id": 42,
                            "name": "Wayland Editor",
                            "app_id": "org.oms.Editor",
                            "pid": 9001,
                            "focused": true,
                            "rect": { "x": 100, "y": 50, "width": 800, "height": 500 }
                        }
                    ]
                })
                .to_string(),
            )),
            "busctl" => {
                let args_joined = spec.args.join(" ");
                if args_joined.contains("GetAddress") {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "s", "data": ["unix:path=/run/user/1000/at-spi/bus_0"]})
                            .to_string(),
                    ))
                } else if args_joined.contains("org.a11y.atspi.Registry")
                    && args_joined.contains("GetChildren")
                {
                    Ok(CommandOutput::ok_text(
                        json!({"type": "a(so)", "data": [[
                            [":1.42", "/org/a11y/atspi/accessible/app1"]
                        ]]})
                        .to_string(),
                    ))
                } else if args_joined.contains("/org/a11y/atspi/accessible/app1 ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.42", "/org/a11y/atspi/accessible/win1"]
                            ]]})
                            .to_string(),
                        ))
                    } else if args_joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "org.oms.Editor"}]})
                                .to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["application"]}).to_string(),
                        ))
                    }
                } else if args_joined.contains("/org/a11y/atspi/accessible/win1 ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.42", "/org/a11y/atspi/accessible/mb1"]
                            ]]})
                            .to_string(),
                        ))
                    } else if args_joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["frame"]}).to_string(),
                        ))
                    } else if args_joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Wayland Editor"}]})
                                .to_string(),
                        ))
                    } else if args_joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if args_joined.contains("/org/a11y/atspi/accessible/mb1 ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.42", "/org/a11y/atspi/accessible/m1"]
                            ]]})
                            .to_string(),
                        ))
                    } else if args_joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["menu bar"]}).to_string(),
                        ))
                    } else if args_joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": ""}]}).to_string(),
                        ))
                    } else if args_joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if args_joined.contains("/org/a11y/atspi/accessible/m1 ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[
                                [":1.42", "/org/a11y/atspi/accessible/mi1"]
                            ]]})
                            .to_string(),
                        ))
                    } else if args_joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["menu"]}).to_string(),
                        ))
                    } else if args_joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "File"}]})
                                .to_string(),
                        ))
                    } else if args_joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[]]}).to_string(),
                        ))
                    }
                } else if args_joined.contains("/org/a11y/atspi/accessible/mi1 ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(so)", "data": [[]]}).to_string(),
                        ))
                    } else if args_joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "s", "data": ["menu item"]}).to_string(),
                        ))
                    } else if args_joined.contains("Properties Get") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "v", "data": [{"type": "s", "data": "Save"}]})
                                .to_string(),
                        ))
                    } else if args_joined.contains("GetState") {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "au", "data": [[256, 0]]}).to_string(),
                        ))
                    } else {
                        Ok(CommandOutput::ok_text(
                            json!({"type": "a(sss)", "data": [[["click", "Activate Save", ""]]]})
                                .to_string(),
                        ))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected busctl call"))
                }
            }
            "grim" => {
                if spec.args.iter().any(|arg| arg == "-g") {
                    Ok(CommandOutput::ok_bytes(region_clone.clone()))
                } else {
                    Ok(CommandOutput::ok_bytes(full_clone.clone()))
                }
            }
            "ps" => Ok(CommandOutput::ok_text("9001 oms-editor\n9002 foot\n")),
            _ => Ok(CommandOutput::ok_text("")),
        });

    let backend = LinuxNativeDesktopBackend::detect_with_runner(runner.clone()).expect("detect");
    let mut supervisor = DesktopSupervisor::new(backend);
    supervisor
        .allow_app_launch("org.gnome.Calculator")
        .expect("allow app");

    // 1. Fullscreen capture downscales 1600x900 -> 1280x720 and emits verified ImageRef
    let shot = supervisor.capture_frame(None).expect("fullscreen capture");
    assert_eq!((shot.native_width, shot.native_height), (1600, 900));
    assert_eq!((shot.model_width, shot.model_height), (1280, 720));
    let full_img = shot.to_image_ref().expect("full image_ref");
    assert_eq!((full_img.width, full_img.height), (1280, 720));
    assert!(full_img.blob_ref.as_str().starts_with("blob:sha256:"));

    // 2. Region capture invokes `grim -t png -g "100,50 320x180" -`
    let reg = supervisor
        .capture_region(
            None,
            CaptureRegion {
                x: 100,
                y: 50,
                width: 320,
                height: 180,
            },
            false,
        )
        .expect("region capture");
    assert_eq!((reg.image_ref.width, reg.image_ref.height), (320, 180));

    // 3. Menu bar inspection walks AT-SPI2 menu-bar subtree
    let menu = supervisor.inspect_menu_bar(None).expect("menu bar");
    assert_eq!(menu.app.as_deref(), Some("org.oms.Editor"));
    assert_eq!(menu.items.len(), 1);
    assert_eq!(menu.items[0].title, "File");
    assert_eq!(menu.items[0].children[0].title, "Save");

    // 4. App list & allowlisted launch via `gtk-launch`
    let apps = supervisor.list_apps(None).expect("list_apps");
    assert_eq!(apps.len(), 2);
    let launched = supervisor
        .launch_app(
            &LaunchAppRequest {
                app: "org.gnome.Calculator".to_owned(),
                args: vec!["--solve".to_owned(), "2+2".to_owned()],
            },
            None,
        )
        .expect("launch allowlisted");
    assert_eq!(launched.backend, "linux-native");

    // 5. Scoped `systemd-inhibit` DisplayAwakeHold spawns and auto-terminates on Drop
    assert_eq!(runner.active_scoped_children(), 0);
    {
        let hold = supervisor
            .acquire_display_awake_hold(
                &DisplayAwakeConfig::new("running desktop flow", 120).unwrap(),
            )
            .expect("acquire hold");
        assert!(hold.is_active());
        assert_eq!(runner.active_scoped_children(), 1);
    }
    assert_eq!(runner.active_scoped_children(), 0);
    assert_eq!(runner.terminated_scoped_children(), 1);

    let scoped = runner.recorded_scoped_commands();
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0].program, "systemd-inhibit");
    assert!(scoped[0].args.contains(&"--what=idle:sleep".to_owned()));
    assert!(scoped[0].args.contains(&"120".to_owned()));

    let commands = runner.recorded_commands();
    assert!(
        commands.iter().any(|cmd| {
            cmd.program == "grim" && cmd.args.contains(&"100,50 320x180".to_owned())
        })
    );
    assert!(commands.iter().any(|cmd| {
        cmd.program == "gtk-launch"
            && cmd.args == vec!["--", "org.gnome.Calculator", "--solve", "2+2"]
    }));
}

#[test]
fn linux_x11_dispatches_xdotool_input_and_bounds_atspi_depth_while_redacting_passwords() {
    let runner = MockCommandRunner::new()
        .with_env("DISPLAY", ":1")
        .with_tool("scrot", "/usr/bin/scrot")
        .with_tool("xdotool", "/usr/bin/xdotool")
        .with_tool("gdbus", "/usr/bin/gdbus")
        .with_tool("xclip", "/usr/bin/xclip")
        .with_tool("xrandr", "/usr/bin/xrandr")
        .with_tool("wmctrl", "/usr/bin/wmctrl")
        .with_handler(|spec: &CommandSpec| match spec.program.as_str() {
            "xrandr" => Ok(CommandOutput::ok_text(
                "Screen 0: minimum 320 x 200\nHDMI-1 connected primary 1920x1080+0+0 normal\n",
            )),
            "wmctrl" => Ok(CommandOutput::ok_text(
                "0x02400003  0 5555   10   20  800  600 xterm.XTerm host X11 Terminal\n",
            )),
            "xdotool" if spec.args.first().map(String::as_str) == Some("getactivewindow") => {
                Ok(CommandOutput::ok_text("37748739\n"))
            }
            "gdbus" => {
                let args_joined = spec.args.join(" ");
                if args_joined.contains("org.a11y.Bus.GetAddress") {
                    Ok(CommandOutput::ok_text(
                        "('unix:path=/run/user/1000/at-spi/bus_1',)\n",
                    ))
                } else if args_joined.contains("org.a11y.atspi.Registry")
                    && args_joined.contains("GetChildren")
                {
                    Ok(CommandOutput::ok_text(
                        "([(':1.99', objectpath '/org/a11y/atspi/accessible/app')],)\n",
                    ))
                } else if args_joined.contains("/org/a11y/atspi/accessible/app ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            "([(':1.99', objectpath '/org/a11y/atspi/accessible/root')],)\n",
                        ))
                    } else {
                        Ok(CommandOutput::ok_text("(<'XTerm'>,)\n"))
                    }
                } else if args_joined.contains("/org/a11y/atspi/accessible/root ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            "([(':1.99', objectpath '/org/a11y/atspi/accessible/lvl1')],)\n",
                        ))
                    } else if args_joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text("('frame',)\n"))
                    } else if args_joined.contains("Properties.Get") {
                        Ok(CommandOutput::ok_text("(<'X11 Terminal'>,)\n"))
                    } else if args_joined.contains("GetState") {
                        Ok(CommandOutput::ok_text("([uint32 256, 0],)\n"))
                    } else {
                        Ok(CommandOutput::ok_text("(@a(sss) [],)\n"))
                    }
                } else if args_joined.contains("/org/a11y/atspi/accessible/lvl1 ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            "([(':1.99', objectpath '/org/a11y/atspi/accessible/pwd')],)\n",
                        ))
                    } else if args_joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text("('panel',)\n"))
                    } else if args_joined.contains("Properties.Get") {
                        Ok(CommandOutput::ok_text("(<'Content'>,)\n"))
                    } else if args_joined.contains("GetState") {
                        Ok(CommandOutput::ok_text("([uint32 256, 0],)\n"))
                    } else {
                        Ok(CommandOutput::ok_text("(@a(sss) [],)\n"))
                    }
                } else if args_joined.contains("/org/a11y/atspi/accessible/pwd ") {
                    if args_joined.contains("GetChildren") {
                        Ok(CommandOutput::ok_text(
                            "([(':1.99', objectpath '/org/a11y/atspi/accessible/too_deep')],)\n",
                        ))
                    } else if args_joined.contains("GetRoleName") {
                        Ok(CommandOutput::ok_text("('password text',)\n"))
                    } else if args_joined.contains("Properties.Get") {
                        Ok(CommandOutput::ok_text("(<'Vault Password'>,)\n"))
                    } else if args_joined.contains("GetState") {
                        Ok(CommandOutput::ok_text("([uint32 4352, 0],)\n"))
                    } else {
                        Ok(CommandOutput::ok_text("(@a(sss) [],)\n"))
                    }
                } else {
                    Ok(CommandOutput::err(1, "unexpected gdbus call"))
                }
            }
            _ => Ok(CommandOutput::ok_text("")),
        });

    let mut backend = LinuxNativeDesktopBackend::detect_with_runner(runner.clone())
        .expect("x11 detect")
        .with_ax_limits(2, 100);

    let displays = backend.displays().expect("xrandr displays");
    assert_eq!(displays.len(), 1);
    assert_eq!(displays[0].id, "HDMI-1");
    assert_eq!((displays[0].width, displays[0].height), (1920, 1080));

    let windows = backend.list_windows().expect("wmctrl windows");
    assert_eq!(windows.len(), 1);
    assert!(windows[0].focused);
    assert_eq!(windows[0].app, "XTerm");
    assert_eq!(windows[0].title, "X11 Terminal");

    // Verify AT-SPI2 depth bound (depth 0 -> 1 -> 2, so depth 3 `too_deep` is pruned) AND password redaction
    let tree = backend.ax_tree("0x02400003").expect("gdbus ax_tree");
    let pwd = tree[0]
        .find_by_ref("atspi::1.99:/org/a11y/atspi/accessible/pwd")
        .expect("pwd node at depth 2");
    assert_eq!(pwd.role, AxRole::PasswordText);
    assert!(pwd.is_secure);
    assert!(pwd.focused);
    assert_eq!(
        pwd.value, None,
        "AT-SPI2 parser must never retain password values"
    );
    assert!(
        tree[0]
            .find_by_ref("atspi::1.99:/org/a11y/atspi/accessible/too_deep")
            .is_none(),
        "nodes deeper than max_ax_depth must be pruned"
    );

    // Verify xdotool pointer, keychord, type, and xclip paste commands
    let mapped = oms_tool_desktop::DisplayMappedPoint {
        model_x: 100.0,
        model_y: 200.0,
        native_pixel_x: 150.0,
        native_pixel_y: 300.0,
        logical_x: 150.0,
        logical_y: 300.0,
    };
    backend
        .dispatch_gesture(
            Some("0x02400003"),
            &GestureSpec::Click {
                x: 100.0,
                y: 200.0,
                button: MouseButton::Right,
                modifiers: Modifiers::default(),
            },
            mapped,
            None,
        )
        .expect("xdotool click");
    backend
        .dispatch_type_text(Some("0x02400003"), "-flag text")
        .expect("xdotool type");
    backend
        .dispatch_paste(Some("0x02400003"), "clipboard-secret")
        .expect("xclip paste");

    let recorded = runner.recorded_commands();
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "xdotool" && cmd.args == vec!["mousemove", "--sync", "150", "300"]
    }));
    assert!(
        recorded
            .iter()
            .any(|cmd| { cmd.program == "xdotool" && cmd.args == vec!["click", "3"] })
    );
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "xdotool"
            && cmd.args == vec!["type", "--clearmodifiers", "--file", "-"]
            && cmd.stdin.as_deref() == Some(b"-flag text".as_slice())
    }));
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "xclip"
            && cmd.args == vec!["-selection", "clipboard"]
            && cmd.stdin.as_deref() == Some(b"clipboard-secret".as_slice())
    }));
}

#[test]
fn macos_detection_and_native_capture_menu_apps_secure_input_and_caffeinate_drop_release() {
    // 1. Missing required utilities fail closed with clear diagnostic
    let missing = MacOsNativeDesktopBackend::detect_with_runner(
        MockCommandRunner::new().with_tool("osascript", "/usr/bin/osascript"),
    )
    .expect_err("missing screencapture must fail closed");
    assert!(missing.to_string().contains("screencapture"));

    // 2. Full mock macOS environment
    let display_png = solid_png(1440, 900, [30, 60, 90, 255]);
    let win_png = solid_png(600, 400, [90, 60, 30, 255]);
    let display_clone = display_png.clone();
    let win_clone = win_png.clone();

    let runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_tool("lsappinfo", "/usr/bin/lsappinfo")
        .with_tool("open", "/usr/bin/open")
        .with_tool("caffeinate", "/usr/bin/caffeinate")
        .with_tool("pbcopy", "/usr/bin/pbcopy")
        .with_tool("ioreg", "/usr/sbin/ioreg")
        .with_handler(move |spec: &CommandSpec| match spec.program.as_str() {
            "osascript" => {
                let joined = spec.args.join(" ");
                if joined.contains("NSScreen") {
                    Ok(CommandOutput::ok_text(
                        json!([{
                            "id": "1",
                            "name": "Built-in Retina Display",
                            "x": 0, "y": 0, "width": 1440, "height": 900,
                            "scale": 1.0, "pixel_x": 0, "pixel_y": 0,
                            "pixel_width": 1440, "pixel_height": 900, "is_primary": true
                        }])
                        .to_string(),
                    ))
                } else if joined.contains("applicationProcesses") {
                    Ok(CommandOutput::ok_text(
                        json!([{
                            "id": "8812",
                            "title": "Notes",
                            "app": "Notes",
                            "pid": 880,
                            "x": 100, "y": 80, "width": 600, "height": 400,
                            "focused": true
                        }])
                        .to_string(),
                    ))
                } else if joined.contains("menuBars") {
                    Ok(CommandOutput::ok_text(
                        json!({
                            "app": "Notes",
                            "window_id": "8812",
                            "items": [
                                {
                                    "title": "File",
                                    "path": ["File"],
                                    "enabled": true,
                                    "checked": false,
                                    "shortcut": null,
                                    "children": [
                                        {
                                            "title": "New Note",
                                            "path": ["File", "New Note"],
                                            "enabled": true,
                                            "checked": false,
                                            "shortcut": "Cmd+N",
                                            "children": []
                                        }
                                    ]
                                }
                            ],
                            "truncated": false
                        })
                        .to_string(),
                    ))
                } else if joined.contains("AXSecureTextField") {
                    Ok(CommandOutput::ok_text(
                        json!([{
                            "ax_ref": "ax-1",
                            "role": "AXWindow",
                            "title": "Notes",
                            "children": [
                                {
                                    "ax_ref": "ax-2",
                                    "role": "AXTextField",
                                    "subrole": "AXSecureTextField",
                                    "title": "Locked Note Passphrase",
                                    "value": "never-expose",
                                    "focused": false,
                                    "children": []
                                }
                            ]
                        }])
                        .to_string(),
                    ))
                } else {
                    Ok(CommandOutput::ok_text(""))
                }
            }
            "screencapture" => {
                if spec.args.iter().any(|arg| arg == "-l") {
                    Ok(CommandOutput::ok_bytes(win_clone.clone()))
                } else {
                    Ok(CommandOutput::ok_bytes(display_clone.clone()))
                }
            }
            "lsappinfo" => Ok(CommandOutput::ok_text(
                "1) \"Finder\" ASN:0x0-0x1001:\n    bundleID=\"com.apple.finder\"\n    executable path=\"/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\"\n    pid = 410\n2) \"Notes\" ASN:0x0-0x2002:\n    bundleID=\"com.apple.Notes\"\n    pid = 880\n",
            )),
            "ioreg" => Ok(CommandOutput::ok_text(
                "+-o Root  <class IORegistryEntry, id 0x100000100, retain 20>\n    \"IOConsoleUsers\" = ({\"kCGSSessionUserNameKey\"=\"oms\",\"kCGSSessionOnConsoleKey\"=Yes})\n",
            )),
            _ => Ok(CommandOutput::ok_text("")),
        });

    let mut backend = MacOsNativeDesktopBackend::detect_with_runner(runner.clone()).expect("macos");

    // Window capture uses `screencapture -x -t png -l 8812 <path>` for numeric CGWindowID
    let (_disp, win, frame) = backend
        .capture_window_raw("8812")
        .expect("cg window capture");
    assert_eq!(win.title, "Notes");
    assert_eq!((frame.width, frame.height), (600, 400));

    // AXSecureTextField is mapped to PasswordText + is_secure=true with value scrubbed
    let ax = backend.ax_tree("8812").expect("ax tree");
    let secure_field = ax[0].find_by_ref("ax-2").expect("ax-2");
    assert_eq!(secure_field.role, AxRole::PasswordText);
    assert!(secure_field.is_secure);
    assert_eq!(secure_field.value, None);

    // OS menu bar inspection
    let menu = backend.inspect_menu_bar(Some("8812")).expect("menu bar");
    assert_eq!(menu.app.as_deref(), Some("Notes"));
    assert_eq!(menu.items[0].children[0].title, "New Note");

    // `lsappinfo` app list and `open -a` launch
    let apps = backend.list_apps().expect("lsappinfo list");
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].id, "com.apple.finder");
    assert_eq!(apps[0].pid, Some(410));

    backend
        .launch_app(&LaunchAppRequest {
            app: "Calculator".to_owned(),
            args: vec!["--mode".to_owned(), "sci".to_owned()],
        })
        .expect("open -a");

    // Safe argv typing (zero AppleScript injection!)
    backend
        .dispatch_type_text(None, "hello \"quoted\" world")
        .expect("argv keystroke");

    // Scoped `caffeinate` hold releases on Drop
    assert_eq!(runner.active_scoped_children(), 0);
    {
        let hold = backend
            .acquire_display_awake_hold(&DisplayAwakeConfig::new("macos automation", 90).unwrap())
            .expect("caffeinate hold");
        assert!(hold.is_active());
        assert_eq!(runner.active_scoped_children(), 1);
    }
    assert_eq!(runner.active_scoped_children(), 0);
    assert_eq!(runner.terminated_scoped_children(), 1);

    let scoped = runner.recorded_scoped_commands();
    assert_eq!(scoped[0].program, "caffeinate");
    assert_eq!(scoped[0].args, vec!["-d", "-i", "-t", "90"]);

    let cmds = runner.recorded_commands();
    assert!(cmds.iter().any(|cmd| {
        cmd.program == "screencapture"
            && cmd.args.contains(&"-l".to_owned())
            && cmd.args.contains(&"8812".to_owned())
    }));
    assert!(cmds.iter().any(|cmd| {
        cmd.program == "open" && cmd.args == vec!["-a", "Calculator", "--args", "--mode", "sci"]
    }));
    assert!(cmds.iter().any(|cmd| {
        cmd.program == "osascript"
            && cmd.stdin.as_deref() == Some(b"hello \"quoted\" world".as_slice())
            && !cmd
                .args
                .iter()
                .any(|arg| arg.contains("hello \"quoted\" world"))
    }));
}

#[test]
fn macos_ioreg_secure_input_blocks_unredacted_capture_and_input_fail_closed() {
    let runner = MockCommandRunner::new()
        .with_tool("screencapture", "/usr/sbin/screencapture")
        .with_tool("osascript", "/usr/bin/osascript")
        .with_tool("ioreg", "/usr/sbin/ioreg")
        .with_handler(|spec: &CommandSpec| {
            if spec.program == "ioreg" {
                Ok(CommandOutput::ok_text(
                    "\"kCGSSessionSecureInputPID\" = 999\n",
                ))
            } else {
                Ok(CommandOutput::ok_text("[]"))
            }
        });

    let backend = MacOsNativeDesktopBackend::detect_with_runner(runner).expect("detect");
    assert!(backend.secure_input_active());
    let mut supervisor = DesktopSupervisor::new(backend);
    assert!(matches!(
        supervisor.capture_frame(None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
    assert!(matches!(
        supervisor.keys(None, "Return", None),
        Err(DesktopError::SecureInputBlocked { .. })
    ));
}

#[test]
fn windows_powershell_capture_uia_apps_menu_bar_and_execution_state_drop_release() {
    // 1. Missing PowerShell fails closed
    let missing = WindowsNativeDesktopBackend::detect_with_runner(MockCommandRunner::new())
        .expect_err("missing pwsh/powershell must fail closed");
    assert!(missing.to_string().contains("pwsh"));

    // 2. Prefers `pwsh` over `powershell`
    let png_b64 =
        base64::engine::general_purpose::STANDARD.encode(solid_png(800, 600, [10, 90, 40, 255]));
    let png_b64_clone = png_b64.clone();

    let runner = MockCommandRunner::new()
        .with_tool("pwsh", "C:\\Program Files\\PowerShell\\7\\pwsh.exe")
        .with_tool("powershell", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        .with_handler(move |spec: &CommandSpec| {
            let script = spec.args.last().map_or("", String::as_str);
            if script.contains("AllScreens") {
                Ok(CommandOutput::ok_text(
                    json!([{
                        "id": "\\\\.\\DISPLAY1",
                        "name": "\\\\.\\DISPLAY1",
                        "x": 0, "y": 0, "width": 800, "height": 600,
                        "scale": 1.0, "pixel_x": 0, "pixel_y": 0,
                        "pixel_width": 800, "pixel_height": 600, "is_primary": true
                    }])
                    .to_string(),
                ))
            } else if script.contains("CopyFromScreen") {
                Ok(CommandOutput::ok_text(png_b64_clone.clone()))
            } else if script.contains("ControlType]::MenuBar") {
                Ok(CommandOutput::ok_text(
                    json!({
                        "app": null,
                        "window_id": "1234",
                        "items": [
                            { "title": "File", "path": ["File"], "enabled": true, "checked": false, "shortcut": null, "children": [] }
                        ],
                        "truncated": false
                    })
                    .to_string(),
                ))
            } else if script.contains("Walk-Uia") {
                Ok(CommandOutput::ok_text(
                    json!({
                        "ax_ref": "uia-1",
                        "role": "ControlType.Window",
                        "title": "Notepad",
                        "children": [
                            {
                                "ax_ref": "uia-2",
                                "role": "ControlType.Edit",
                                "title": "PIN",
                                "value": "1234",
                                "is_secure": true,
                                "children": []
                            }
                        ]
                    })
                    .to_string(),
                ))
            } else if script.contains("Get-Process") && script.contains("executable =") {
                Ok(CommandOutput::ok_text(
                    json!({
                        "id": "notepad",
                        "name": "Untitled - Notepad",
                        "executable": "C:\\Windows\\notepad.exe",
                        "running": true,
                        "pid": 7711
                    })
                    .to_string(),
                ))
            } else if script.contains("Start-Process") {
                Ok(CommandOutput::ok_text(json!({ "pid": 8822 }).to_string()))
            } else {
                Ok(CommandOutput::ok_text("[]"))
            }
        });

    let mut backend = WindowsNativeDesktopBackend::detect_with_runner(runner.clone()).expect("win");
    assert_eq!(backend.toolchain().shell_tool, WindowsShellTool::Pwsh);

    // CopyFromScreen capture
    let (disp, frame) = backend.capture_raw_frame(None).expect("windows capture");
    assert_eq!(disp.id, "\\\\.\\DISPLAY1");
    assert_eq!((frame.width, frame.height), (800, 600));

    // UIA tree parses single-object PowerShell JSON & scrubs IsPassword field
    let uia = backend.ax_tree("1234").expect("uia tree");
    let pin = uia[0].find_by_ref("uia-2").expect("uia-2");
    assert_eq!(pin.role, AxRole::PasswordText);
    assert!(pin.is_secure);
    assert_eq!(pin.value, None);

    // SendKeys escapes metacharacters and PowerShell quotes safely
    backend
        .dispatch_type_text(None, "a+b(c)'d")
        .expect("sendkeys type");

    // Get-Process list, Start-Process launch, and UIA MenuBar inspection
    let apps = backend.list_apps().expect("list_apps");
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, "notepad");
    assert_eq!(apps[0].pid, Some(7711));

    let launched = backend
        .launch_app(&LaunchAppRequest {
            app: "notepad.exe".to_owned(),
            args: vec!["notes.txt".to_owned()],
        })
        .expect("start-process");
    assert_eq!(launched.pid, Some(8822));

    let menu = backend.inspect_menu_bar(Some("1234")).expect("menu bar");
    assert_eq!(menu.items[0].title, "File");

    // Scoped SetThreadExecutionState hold releases on Drop
    assert_eq!(runner.active_scoped_children(), 0);
    {
        let hold = backend
            .acquire_display_awake_hold(&DisplayAwakeConfig::new("windows work", 60).unwrap())
            .expect("execution state hold");
        assert!(hold.is_active());
        assert_eq!(runner.active_scoped_children(), 1);
    }
    assert_eq!(runner.active_scoped_children(), 0);
    assert_eq!(runner.terminated_scoped_children(), 1);

    let scoped = runner.recorded_scoped_commands();
    assert_eq!(scoped[0].program, "pwsh");
    assert!(
        scoped[0]
            .args
            .last()
            .is_some_and(|script| script.contains("SetThreadExecutionState(0x80000003)"))
    );

    let cmds = runner.recorded_commands();
    assert!(cmds.iter().any(|cmd| {
        cmd.stdin.as_deref() == Some(b"a{+}b{(}c{)}'d".as_slice())
            && !cmd.args.iter().any(|arg| arg.contains("a{+}b{(}c{)}"))
    }));
}

#[test]
fn native_desktop_backend_detect_for_platform_dispatches_each_os_and_fails_closed_on_missing_tools()
{
    let linux_ok = NativeDesktopBackend::detect_for_platform(
        NativePlatform::Linux,
        MockCommandRunner::new()
            .with_env("WAYLAND_DISPLAY", "wayland-0")
            .with_tool("grim", "/usr/bin/grim")
            .with_tool("ydotool", "/usr/bin/ydotool"),
    )
    .expect("linux platform");
    assert_eq!(linux_ok.platform(), NativePlatform::Linux);

    let macos_ok = NativeDesktopBackend::detect_for_platform(
        NativePlatform::MacOs,
        MockCommandRunner::new()
            .with_tool("screencapture", "/usr/sbin/screencapture")
            .with_tool("osascript", "/usr/bin/osascript"),
    )
    .expect("macos platform");
    assert_eq!(macos_ok.platform(), NativePlatform::MacOs);

    let windows_ok = NativeDesktopBackend::detect_for_platform(
        NativePlatform::Windows,
        MockCommandRunner::new().with_tool("powershell", "powershell.exe"),
    )
    .expect("windows platform");
    assert_eq!(windows_ok.platform(), NativePlatform::Windows);

    // Nothing listens for the Escape key, so the user must not be told that it stops the agent.
    for backend in [&linux_ok, &macos_ok, &windows_ok] {
        assert!(!backend.feature_caps().expect("feature caps").takeover);
    }

    // Every platform fails closed when required utilities are missing
    for platform in [
        NativePlatform::Linux,
        NativePlatform::MacOs,
        NativePlatform::Windows,
    ] {
        assert!(
            NativeDesktopBackend::detect_for_platform(platform, MockCommandRunner::new()).is_err(),
            "platform {platform:?} must fail closed when utilities are absent"
        );
    }
}

#[test]
fn linux_wayland_ydotool_drag_scroll_wtype_chords_and_wl_copy_paste_command_plans() {
    let runner = MockCommandRunner::new()
        .with_env("WAYLAND_DISPLAY", "wayland-0")
        .with_tool("import", "/usr/bin/import")
        .with_tool("ydotool", "/usr/bin/ydotool")
        .with_tool("wtype", "/usr/bin/wtype")
        .with_tool("wl-copy", "/usr/bin/wl-copy")
        .with_handler(|_spec: &CommandSpec| Ok(CommandOutput::ok_text("")));

    let mut backend =
        LinuxNativeDesktopBackend::detect_with_runner(runner.clone()).expect("detect");
    assert_eq!(backend.toolchain().capture_tool, LinuxCaptureTool::Import);

    let capture_cmd = backend.build_region_capture_command(
        CaptureRegion {
            x: 10,
            y: 20,
            width: 300,
            height: 200,
        },
        None,
    );
    assert_eq!(capture_cmd.program, "import");
    assert_eq!(
        capture_cmd.args,
        vec!["-window", "root", "-crop", "300x200+10+20", "png:-"]
    );

    let start = oms_tool_desktop::DisplayMappedPoint {
        model_x: 50.0,
        model_y: 60.0,
        native_pixel_x: 100.0,
        native_pixel_y: 120.0,
        logical_x: 1970.0,
        logical_y: 160.0,
    };
    let end = oms_tool_desktop::DisplayMappedPoint {
        model_x: 200.0,
        model_y: 250.0,
        native_pixel_x: 400.0,
        native_pixel_y: 500.0,
        logical_x: 2120.0,
        logical_y: 350.0,
    };
    backend
        .dispatch_gesture(
            None,
            &GestureSpec::Drag {
                from_x: 50.0,
                from_y: 60.0,
                to_x: 200.0,
                to_y: 250.0,
                button: MouseButton::Left,
            },
            start,
            Some(end),
        )
        .expect("ydotool drag");
    backend
        .dispatch_gesture(
            None,
            &GestureSpec::Scroll {
                x: 50.0,
                y: 60.0,
                delta_x: 0,
                delta_y: -3,
            },
            start,
            None,
        )
        .expect("ydotool scroll");
    backend
        .dispatch_type_text(None, "wayland text")
        .expect("wtype text");
    backend
        .dispatch_paste(None, "wayland clipboard")
        .expect("wl-copy paste");

    let recorded = runner.recorded_commands();
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "ydotool"
            && cmd.args == vec!["mousemove", "--absolute", "-x", "1970", "-y", "160"]
    }));
    assert!(
        recorded
            .iter()
            .any(|cmd| { cmd.program == "ydotool" && cmd.args == vec!["click", "0x40"] })
    );
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "ydotool"
            && cmd.args == vec!["mousemove", "--absolute", "-x", "2120", "-y", "350"]
    }));
    assert!(
        recorded
            .iter()
            .any(|cmd| { cmd.program == "ydotool" && cmd.args == vec!["click", "0x80"] })
    );
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "ydotool" && cmd.args == vec!["mousemove", "--wheel", "-x", "0", "-y", "-3"]
    }));
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "wtype"
            && cmd.args == vec!["-"]
            && cmd.stdin.as_deref() == Some(b"wayland text".as_slice())
    }));
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "wl-copy" && cmd.stdin.as_deref() == Some(b"wayland clipboard".as_slice())
    }));
    assert!(recorded.iter().any(|cmd| {
        cmd.program == "wtype" && cmd.args == vec!["-M", "ctrl", "-k", "v", "-m", "ctrl"]
    }));
}

#[test]
fn command_spec_debug_redacts_stdin_payload_secrets() {
    let spec = CommandSpec::new("pbcopy", Vec::<String>::new())
        .with_stdin(b"top-secret-api-token-xyz".to_vec());
    let rendered = format!("{spec:?}");
    assert!(
        !rendered.contains("top-secret-api-token-xyz"),
        "CommandSpec Debug must never leak stdin payload: {rendered}"
    );
    assert!(
        rendered.contains("stdin_bytes: Some(24)"),
        "got: {rendered}"
    );
}
