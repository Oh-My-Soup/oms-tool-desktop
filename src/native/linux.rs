//! Zero-`unsafe` Linux native desktop backend (`LinuxNativeDesktopBackend`) bridging Wayland/X11
//! host utilities: `grim`/`scrot`/`import` capture, `ydotool`/`wtype`/`xdotool` input over `stdin`,
//! real AT-SPI2 D-Bus (`busctl`/`gdbus`) bounded accessibility trees & actions,
//! `gtk-launch --`/`xdg-open` app launch, and `systemd-inhibit` display-awake holds
//! (`#![forbid(unsafe_code)]`).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    apps::{
        CaptureRegion, DesktopApp, LaunchAppRequest, LaunchedApp, MenuBarSnapshot,
        extract_menu_bar_from_ax,
    },
    coords::DisplayMappedPoint,
    display_awake::{DisplayAwakeConfig, DisplayAwakeHold},
    keys::{GestureSpec, KeychordPolicy, ParsedKeychord, parse_and_validate_keychord},
    native::{
        linux_atspi::{AtspiWindowHint, perform_atspi_ax_action, query_atspi_window_tree},
        linux_parse::{
            detect_linux_display_server, first_present, format_int_coord, format_wtype_chord_args,
            format_xdotool_chord, format_ydotool_chord_args, parse_linux_ps_apps,
            parse_sway_outputs_json, parse_sway_tree_windows, parse_wlr_randr_outputs,
            parse_wmctrl_windows, parse_xrandr_outputs, select_display_by_id_or_primary,
            select_first_tool, xdotool_button_num, ydotool_button_code, ydotool_button_down,
            ydotool_button_up,
        },
        runner::{CommandRunner, CommandSpec, HostCommandRunner, ScopedProcessDisplayAwakeLease},
    },
    png_codec::{crop_display_frame_to_region, decode_png_to_rgba},
    supervisor::DesktopBackend,
    types::{
        AxNode, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow, FeatureCaps, FrontApp,
        ScreenState,
    },
};

/// Default bounded AT-SPI2 traversal depth (`CS-37`).
pub const DEFAULT_LINUX_AX_MAX_DEPTH: usize = 12;

/// Maximum bounded AT-SPI2 node count parsed per window (`CS-37`).
pub const DEFAULT_LINUX_AX_MAX_NODES: usize = 1024;

/// Active Linux display server session detected from environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxDisplayServer {
    Wayland,
    X11,
}

impl LinuxDisplayServer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wayland => "wayland",
            Self::X11 => "x11",
        }
    }
}

/// Selected Linux screen capture utility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxCaptureTool {
    Grim,
    Scrot,
    Import,
}

impl LinuxCaptureTool {
    pub const fn program_name(self) -> &'static str {
        match self {
            Self::Grim => "grim",
            Self::Scrot => "scrot",
            Self::Import => "import",
        }
    }
}

/// Selected Linux input injection utility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxInputTool {
    Ydotool,
    Wtype,
    Xdotool,
}

impl LinuxInputTool {
    pub const fn program_name(self) -> &'static str {
        match self {
            Self::Ydotool => "ydotool",
            Self::Wtype => "wtype",
            Self::Xdotool => "xdotool",
        }
    }
}

/// Selected Linux AT-SPI2 D-Bus inspection utility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxAxTool {
    Busctl,
    Gdbus,
}

impl LinuxAxTool {
    pub const fn program_name(self) -> &'static str {
        match self {
            Self::Busctl => "busctl",
            Self::Gdbus => "gdbus",
        }
    }
}

/// Selected Linux application launch utility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxLaunchTool {
    GtkLaunch,
    XdgOpen,
}

impl LinuxLaunchTool {
    pub const fn program_name(self) -> &'static str {
        match self {
            Self::GtkLaunch => "gtk-launch",
            Self::XdgOpen => "xdg-open",
        }
    }
}

/// Discovered Linux desktop host utilities probed by [`LinuxNativeDesktopBackend::detect_with_runner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxToolChain {
    pub display_server: LinuxDisplayServer,
    pub capture_tool: LinuxCaptureTool,
    pub input_tool: LinuxInputTool,
    pub keyboard_tool: Option<LinuxInputTool>,
    pub ax_tool: Option<LinuxAxTool>,
    pub launch_tool: Option<LinuxLaunchTool>,
    pub has_systemd_inhibit: bool,
    pub clipboard_tool: Option<String>,
    pub display_query_tool: Option<String>,
    pub window_query_tool: Option<String>,
}

/// Pure-Rust zero-`unsafe` Linux native desktop backend operating through confined host utilities.
#[derive(Debug)]
pub struct LinuxNativeDesktopBackend<R: CommandRunner = HostCommandRunner> {
    runner: R,
    toolchain: LinuxToolChain,
    max_ax_depth: usize,
    max_ax_nodes: usize,
    next_hold_seq: AtomicU64,
}

impl LinuxNativeDesktopBackend<HostCommandRunner> {
    /// Detect the active Linux Wayland/X11 session and required host utilities on the current host,
    /// failing closed with a clear diagnostic if session or utilities are missing.
    pub fn detect() -> Result<Self, DesktopError> {
        Self::detect_with_runner(HostCommandRunner::new())
    }
}

impl<R: CommandRunner> LinuxNativeDesktopBackend<R> {
    /// Detect a Linux Wayland/X11 session and host utilities through a custom [`CommandRunner`].
    pub fn detect_with_runner(runner: R) -> Result<Self, DesktopError> {
        let display_server = detect_linux_display_server(&runner)?;
        let mut missing = Vec::new();

        let capture_tool = match display_server {
            LinuxDisplayServer::Wayland => select_first_tool(
                &runner,
                &[
                    ("grim", LinuxCaptureTool::Grim),
                    ("import", LinuxCaptureTool::Import),
                    ("scrot", LinuxCaptureTool::Scrot),
                ],
            ),
            LinuxDisplayServer::X11 => select_first_tool(
                &runner,
                &[
                    ("scrot", LinuxCaptureTool::Scrot),
                    ("import", LinuxCaptureTool::Import),
                    ("grim", LinuxCaptureTool::Grim),
                ],
            ),
        };
        if capture_tool.is_none() {
            missing
                .push("screen capture utility (`grim` for Wayland, or `scrot` / `import` for X11)");
        }

        let input_tool = match display_server {
            LinuxDisplayServer::Wayland => select_first_tool(
                &runner,
                &[
                    ("ydotool", LinuxInputTool::Ydotool),
                    ("wtype", LinuxInputTool::Wtype),
                    ("xdotool", LinuxInputTool::Xdotool),
                ],
            ),
            LinuxDisplayServer::X11 => select_first_tool(
                &runner,
                &[
                    ("xdotool", LinuxInputTool::Xdotool),
                    ("ydotool", LinuxInputTool::Ydotool),
                    ("wtype", LinuxInputTool::Wtype),
                ],
            ),
        };
        if input_tool.is_none() {
            missing.push("input utility (`ydotool`/`wtype` for Wayland, or `xdotool` for X11)");
        }

        if !missing.is_empty() {
            return Err(DesktopError::Backend(format!(
                "Linux ({}) native desktop backend unavailable; missing required host utilities: {}",
                display_server.as_str(),
                missing.join("; ")
            )));
        }

        let capture_tool = capture_tool
            .ok_or_else(|| DesktopError::Backend("missing Linux capture utility".to_owned()))?;
        let input_tool = input_tool
            .ok_or_else(|| DesktopError::Backend("missing Linux input utility".to_owned()))?;

        let keyboard_tool = match display_server {
            LinuxDisplayServer::Wayland if runner.which("wtype").is_some() => {
                Some(LinuxInputTool::Wtype)
            }
            _ => Some(input_tool),
        };
        let ax_tool = select_first_tool(
            &runner,
            &[
                ("busctl", LinuxAxTool::Busctl),
                ("gdbus", LinuxAxTool::Gdbus),
            ],
        );
        let launch_tool = select_first_tool(
            &runner,
            &[
                ("gtk-launch", LinuxLaunchTool::GtkLaunch),
                ("xdg-open", LinuxLaunchTool::XdgOpen),
            ],
        );
        let has_systemd_inhibit = runner.which("systemd-inhibit").is_some();
        let clipboard_tool = match display_server {
            LinuxDisplayServer::Wayland => first_present(&runner, &["wl-copy", "xclip", "xsel"]),
            LinuxDisplayServer::X11 => first_present(&runner, &["xclip", "xsel", "wl-copy"]),
        };
        let display_query_tool = match display_server {
            LinuxDisplayServer::Wayland => {
                first_present(&runner, &["wlr-randr", "swaymsg", "xrandr"])
            }
            LinuxDisplayServer::X11 => first_present(&runner, &["xrandr", "wlr-randr"]),
        };
        let window_query_tool = match display_server {
            LinuxDisplayServer::Wayland => first_present(&runner, &["swaymsg", "wmctrl"]),
            LinuxDisplayServer::X11 => first_present(&runner, &["wmctrl", "swaymsg"]),
        };

        Ok(Self {
            runner,
            toolchain: LinuxToolChain {
                display_server,
                capture_tool,
                input_tool,
                keyboard_tool,
                ax_tool,
                launch_tool,
                has_systemd_inhibit,
                clipboard_tool,
                display_query_tool,
                window_query_tool,
            },
            max_ax_depth: DEFAULT_LINUX_AX_MAX_DEPTH,
            max_ax_nodes: DEFAULT_LINUX_AX_MAX_NODES,
            next_hold_seq: AtomicU64::new(1),
        })
    }

    pub fn toolchain(&self) -> &LinuxToolChain {
        &self.toolchain
    }

    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// Configure bounded AT-SPI2 traversal limits (`1..=32` depth, `1..=4096` nodes).
    pub fn with_ax_limits(mut self, max_depth: usize, max_nodes: usize) -> Self {
        self.max_ax_depth = max_depth.clamp(1, 32);
        self.max_ax_nodes = max_nodes.clamp(1, 4096);
        self
    }

    /// Build the exact host [`CommandSpec`] used to capture a full display (or default display).
    pub fn build_capture_command(
        &self,
        display_id: Option<&str>,
        out_path: Option<&str>,
    ) -> CommandSpec {
        match self.toolchain.capture_tool {
            LinuxCaptureTool::Grim => {
                let mut args = vec!["-t".to_owned(), "png".to_owned()];
                if let Some(disp) = display_id {
                    args.push("-o".to_owned());
                    args.push(disp.to_owned());
                }
                args.push("-".to_owned());
                CommandSpec::new("grim", args)
            }
            LinuxCaptureTool::Scrot => {
                let target = out_path.unwrap_or("-");
                CommandSpec::new("scrot", ["-o", target])
            }
            LinuxCaptureTool::Import => CommandSpec::new("import", ["-window", "root", "png:-"]),
        }
    }

    /// Build the exact host [`CommandSpec`] used to capture a rectangular region.
    pub fn build_region_capture_command(
        &self,
        region: CaptureRegion,
        out_path: Option<&str>,
    ) -> CommandSpec {
        match self.toolchain.capture_tool {
            LinuxCaptureTool::Grim => {
                let geom = format!(
                    "{},{} {}x{}",
                    region.x, region.y, region.width, region.height
                );
                CommandSpec::new("grim", ["-t", "png", "-g", &geom, "-"])
            }
            LinuxCaptureTool::Import => {
                let crop = format!(
                    "{}x{}{:+}{:+}",
                    region.width, region.height, region.x, region.y
                );
                CommandSpec::new("import", ["-window", "root", "-crop", &crop, "png:-"])
            }
            LinuxCaptureTool::Scrot => {
                let area = format!(
                    "{},{},{},{}",
                    region.x, region.y, region.width, region.height
                );
                let target = out_path.unwrap_or("-");
                CommandSpec::new("scrot", ["-o", "-a", &area, target])
            }
        }
    }

    /// Build the host [`CommandSpec`] for launching an allowlisted Linux application.
    ///
    /// Inserts `--` before positional operands for `gtk-launch` (preventing flag injection) and
    /// fails closed if `request.args` is non-empty under `xdg-open` (`CS-34`).
    pub fn build_launch_app_command(
        &self,
        request: &LaunchAppRequest,
    ) -> Result<CommandSpec, DesktopError> {
        request.validate()?;
        let Some(launch_tool) = self.toolchain.launch_tool else {
            return Err(DesktopError::Backend(
                "Linux app launch unavailable: neither `gtk-launch` nor `xdg-open` found on PATH"
                    .to_owned(),
            ));
        };
        match launch_tool {
            LinuxLaunchTool::GtkLaunch => {
                let mut args = Vec::with_capacity(2 + request.args.len());
                args.push("--".to_owned());
                args.push(request.app.clone());
                args.extend(request.args.iter().cloned());
                Ok(CommandSpec::new("gtk-launch", args))
            }
            LinuxLaunchTool::XdgOpen => {
                if !request.args.is_empty() {
                    return Err(DesktopError::Backend(
                        "Linux app launch via `xdg-open` cannot forward launch arguments; install `gtk-launch` or omit `args`"
                            .to_owned(),
                    ));
                }
                if request.app.starts_with('-') {
                    return Err(DesktopError::InvalidCallChain {
                        message: "application identifier for `xdg-open` must not start with `-`"
                            .to_owned(),
                    });
                }
                Ok(CommandSpec::new("xdg-open", [request.app.as_str()]))
            }
        }
    }

    /// Build the scoped `systemd-inhibit` [`CommandSpec`] for [`DisplayAwakeHold`].
    pub fn build_display_awake_command(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<CommandSpec, DesktopError> {
        config.validate()?;
        if !self.toolchain.has_systemd_inhibit {
            return Err(DesktopError::Backend(
                "Linux display-awake hold unavailable: `systemd-inhibit` not found on PATH"
                    .to_owned(),
            ));
        }
        Ok(CommandSpec::new(
            "systemd-inhibit",
            [
                "--what=idle:sleep",
                "--who=oms-tool-desktop",
                &format!("--why={}", config.reason),
                "--mode=block",
                "sleep",
                &config.max_duration_secs.to_string(),
            ],
        ))
    }

    fn capture_png_bytes(&self, display: &DesktopDisplay) -> Result<Vec<u8>, DesktopError> {
        match self.toolchain.capture_tool {
            LinuxCaptureTool::Grim => {
                let spec = self.build_capture_command(Some(&display.id), None);
                let out = self.runner.run(&spec)?;
                out.ensure_success(&spec.program)?;
                Ok(out.stdout)
            }
            LinuxCaptureTool::Scrot | LinuxCaptureTool::Import => {
                let display_region = CaptureRegion {
                    x: display.x,
                    y: display.y,
                    width: display.pixel_width,
                    height: display.pixel_height,
                };
                display_region.validate()?;
                self.capture_region_png_bytes(display_region)
            }
        }
    }

    fn capture_region_png_bytes(&self, region: CaptureRegion) -> Result<Vec<u8>, DesktopError> {
        match self.toolchain.capture_tool {
            LinuxCaptureTool::Grim | LinuxCaptureTool::Import => {
                let spec = self.build_region_capture_command(region, None);
                let out = self.runner.run(&spec)?;
                out.ensure_success(&spec.program)?;
                Ok(out.stdout)
            }
            LinuxCaptureTool::Scrot => self
                .runner
                .run_capture_file(&|path| self.build_region_capture_command(region, Some(path))),
        }
    }

    fn run_pointer_ydotool(
        &self,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        let sx = format_int_coord(mapped_start.logical_x);
        let sy = format_int_coord(mapped_start.logical_y);
        let move_spec =
            CommandSpec::new("ydotool", ["mousemove", "--absolute", "-x", &sx, "-y", &sy]);
        self.runner
            .run(&move_spec)?
            .ensure_success(&move_spec.program)?;

        match gesture {
            GestureSpec::Move { .. } => Ok(()),
            GestureSpec::Click { button, .. } => {
                let click = CommandSpec::new("ydotool", ["click", ydotool_button_code(*button)]);
                self.runner.run(&click)?.ensure_success(&click.program)
            }
            GestureSpec::DoubleClick { button, .. } => {
                let click = CommandSpec::new(
                    "ydotool",
                    ["click", "--repeat", "2", ydotool_button_code(*button)],
                );
                self.runner.run(&click)?.ensure_success(&click.program)
            }
            GestureSpec::Drag { button, .. } => {
                let end = mapped_end.unwrap_or(mapped_start);
                let ex = format_int_coord(end.logical_x);
                let ey = format_int_coord(end.logical_y);
                let down = CommandSpec::new("ydotool", ["click", ydotool_button_down(*button)]);
                self.runner.run(&down)?.ensure_success(&down.program)?;
                let drag =
                    CommandSpec::new("ydotool", ["mousemove", "--absolute", "-x", &ex, "-y", &ey]);
                let drag_res = self
                    .runner
                    .run(&drag)
                    .and_then(|out| out.ensure_success(&drag.program));
                let up = CommandSpec::new("ydotool", ["click", ydotool_button_up(*button)]);
                let up_res = self
                    .runner
                    .run(&up)
                    .and_then(|out| out.ensure_success(&up.program));
                drag_res.and(up_res)
            }
            GestureSpec::Scroll {
                delta_x, delta_y, ..
            } => {
                let dx = delta_x.to_string();
                let dy = delta_y.to_string();
                let wheel =
                    CommandSpec::new("ydotool", ["mousemove", "--wheel", "-x", &dx, "-y", &dy]);
                self.runner.run(&wheel)?.ensure_success(&wheel.program)
            }
        }
    }

    fn run_pointer_xdotool(
        &self,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        let sx = format_int_coord(mapped_start.logical_x);
        let sy = format_int_coord(mapped_start.logical_y);
        let move_spec = CommandSpec::new("xdotool", ["mousemove", "--sync", &sx, &sy]);
        self.runner
            .run(&move_spec)?
            .ensure_success(&move_spec.program)?;

        match gesture {
            GestureSpec::Move { .. } => Ok(()),
            GestureSpec::Click { button, .. } => {
                let click = CommandSpec::new("xdotool", ["click", xdotool_button_num(*button)]);
                self.runner.run(&click)?.ensure_success(&click.program)
            }
            GestureSpec::DoubleClick { button, .. } => {
                let click = CommandSpec::new(
                    "xdotool",
                    ["click", "--repeat", "2", xdotool_button_num(*button)],
                );
                self.runner.run(&click)?.ensure_success(&click.program)
            }
            GestureSpec::Drag { button, .. } => {
                let end = mapped_end.unwrap_or(mapped_start);
                let ex = format_int_coord(end.logical_x);
                let ey = format_int_coord(end.logical_y);
                let btn = xdotool_button_num(*button);
                let down = CommandSpec::new("xdotool", ["mousedown", btn]);
                self.runner.run(&down)?.ensure_success(&down.program)?;
                let mv = CommandSpec::new("xdotool", ["mousemove", "--sync", &ex, &ey]);
                let mv_res = self
                    .runner
                    .run(&mv)
                    .and_then(|out| out.ensure_success(&mv.program));
                let up = CommandSpec::new("xdotool", ["mouseup", btn]);
                let up_res = self
                    .runner
                    .run(&up)
                    .and_then(|out| out.ensure_success(&up.program));
                mv_res.and(up_res)
            }
            GestureSpec::Scroll {
                delta_x, delta_y, ..
            } => {
                if *delta_y != 0 {
                    let button = if *delta_y < 0 { "4" } else { "5" };
                    let repeats = delta_y.unsigned_abs().clamp(1, 20).to_string();
                    let scroll =
                        CommandSpec::new("xdotool", ["click", "--repeat", &repeats, button]);
                    self.runner.run(&scroll)?.ensure_success(&scroll.program)?;
                }
                if *delta_x != 0 {
                    let button = if *delta_x < 0 { "6" } else { "7" };
                    let repeats = delta_x.unsigned_abs().clamp(1, 20).to_string();
                    let scroll =
                        CommandSpec::new("xdotool", ["click", "--repeat", &repeats, button]);
                    self.runner.run(&scroll)?.ensure_success(&scroll.program)?;
                }
                Ok(())
            }
        }
    }
}

impl<R: CommandRunner> DesktopBackend for LinuxNativeDesktopBackend<R> {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        let Some(query_tool) = self.toolchain.display_query_tool.as_deref() else {
            return Err(DesktopError::Backend(
                "Linux display query unavailable: install `wlr-randr`, `swaymsg`, or `xrandr`"
                    .to_owned(),
            ));
        };
        let spec = match query_tool {
            "wlr-randr" => CommandSpec::new("wlr-randr", Vec::<String>::new()),
            "swaymsg" => CommandSpec::new("swaymsg", ["-t", "get_outputs"]),
            _ => CommandSpec::new("xrandr", ["--query"]),
        };
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        let text = out.stdout_utf8()?;
        let displays = match query_tool {
            "wlr-randr" => parse_wlr_randr_outputs(&text),
            "swaymsg" => parse_sway_outputs_json(&text)?,
            _ => parse_xrandr_outputs(&text),
        };
        if displays.is_empty() {
            return Err(DesktopError::Backend(format!(
                "`{query_tool}` reported zero connected displays"
            )));
        }
        Ok(displays)
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        let Some(win_tool) = self.toolchain.window_query_tool.as_deref() else {
            return Err(DesktopError::Backend(
                "Linux window listing unavailable: install `swaymsg` (Wayland) or `wmctrl` (X11)"
                    .to_owned(),
            ));
        };
        if win_tool == "swaymsg" {
            let spec = CommandSpec::new("swaymsg", ["-t", "get_tree"]);
            let out = self.runner.run(&spec)?;
            out.ensure_success(&spec.program)?;
            parse_sway_tree_windows(&out.stdout_utf8()?)
        } else {
            let spec = CommandSpec::new("wmctrl", ["-lpGx"]);
            let out = self.runner.run(&spec)?;
            out.ensure_success(&spec.program)?;
            let active_id = if self.runner.which("xdotool").is_some() {
                let active_spec = CommandSpec::new("xdotool", ["getactivewindow"]);
                self.runner
                    .run(&active_spec)
                    .ok()
                    .filter(|res| res.exit_code == 0)
                    .and_then(|res| res.stdout_utf8().ok())
                    .and_then(|txt| txt.trim().parse::<u64>().ok())
            } else {
                None
            };
            Ok(parse_wmctrl_windows(&out.stdout_utf8()?, active_id))
        }
    }

    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        let windows = self.list_windows()?;
        Ok(windows
            .into_iter()
            .find(|win| win.focused)
            .map(|win| FrontApp {
                app: win.app,
                pid: win.pid,
                window_id: Some(win.id),
                title: Some(win.title),
            }))
    }

    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        let displays = self.displays().unwrap_or_default();
        let primary_scale = displays.first().map_or(1.0, |disp| disp.scale);
        Ok(FeatureCaps {
            backend: "linux-native".to_owned(),
            display_server: Some(self.toolchain.display_server.as_str().to_owned()),
            capture: true,
            input: true,
            ax: self.toolchain.ax_tool.is_some(),
            background_window_input: false,
            takeover: false,
            canvas: false,
            overlay: false,
            raw_window_feed: true,
            raw_display_feed: true,
            gestures: !matches!(self.toolchain.input_tool, LinuxInputTool::Wtype),
            ax_delta: self.toolchain.ax_tool.is_some(),
            rich_paste: self.toolchain.clipboard_tool.is_some(),
            paste_formats: if self.toolchain.clipboard_tool.is_some() {
                vec!["text/plain".to_owned()]
            } else {
                Vec::new()
            },
            viewer: false,
            system_audio: false,
            agent_cursor: false,
            secure_input: false,
            secure_input_app: None,
            display_count: u32::try_from(displays.len()).unwrap_or(1),
            dpi_scale: primary_scale,
            screen_state: ScreenState::default(),
        })
    }

    fn secure_input_active(&self) -> bool {
        false
    }

    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        let Some(ax_tool) = self.toolchain.ax_tool else {
            return Err(DesktopError::Backend(
                "Linux AT-SPI2 inspection unavailable: neither `busctl` nor `gdbus` found on PATH"
                    .to_owned(),
            ));
        };
        let listed_windows = if window_id.starts_with("atspi:") {
            None
        } else {
            self.list_windows().ok()
        };
        let window_hint = listed_windows.as_ref().and_then(|wins| {
            let target = wins.iter().find(|win| win.id == window_id)?;
            let app_window_count = wins
                .iter()
                .filter(|win| !target.app.is_empty() && win.app.eq_ignore_ascii_case(&target.app))
                .count();
            let same_app_title_count = wins
                .iter()
                .filter(|win| {
                    win.app.eq_ignore_ascii_case(&target.app) && win.title == target.title
                })
                .count();
            let same_title_count = wins.iter().filter(|win| win.title == target.title).count();
            Some(AtspiWindowHint {
                window: target,
                listed_windows: wins.as_slice(),
                app_window_count,
                same_app_title_count,
                same_title_count,
            })
        });
        query_atspi_window_tree(
            &self.runner,
            ax_tool,
            window_id,
            window_hint,
            self.max_ax_depth,
            self.max_ax_nodes,
        )
    }

    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let displays = self.displays()?;
        let display = select_display_by_id_or_primary(displays, display_id, "Linux")?;
        let png = self.capture_png_bytes(&display)?;
        let frame = decode_png_to_rgba(&png)?;
        Ok((display, frame))
    }

    fn capture_region_raw(
        &self,
        display_id: Option<&str>,
        region: CaptureRegion,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let displays = self.displays()?;
        let display = select_display_by_id_or_primary(displays, display_id, "Linux")?;
        region.validate_within_display(&display)?;
        if let Ok(png) = self.capture_region_png_bytes(region) {
            Ok((display, decode_png_to_rgba(&png)?))
        } else {
            let (full_disp, full_frame) = self.capture_raw_frame(Some(&display.id))?;
            let cropped = crop_display_frame_to_region(&full_disp, &full_frame, region)?;
            Ok((full_disp, cropped))
        }
    }

    fn dispatch_gesture(
        &mut self,
        _window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        match self.toolchain.input_tool {
            LinuxInputTool::Ydotool => self.run_pointer_ydotool(gesture, mapped_start, mapped_end),
            LinuxInputTool::Xdotool => self.run_pointer_xdotool(gesture, mapped_start, mapped_end),
            LinuxInputTool::Wtype => Err(DesktopError::Backend(
                "pointer gestures require `ydotool` or `xdotool`; `wtype` supports keyboard input only"
                    .to_owned(),
            )),
        }
    }

    fn dispatch_keychord(
        &mut self,
        _window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError> {
        let tool = self
            .toolchain
            .keyboard_tool
            .unwrap_or(self.toolchain.input_tool);
        match tool {
            LinuxInputTool::Wtype => {
                let spec = CommandSpec::new("wtype", format_wtype_chord_args(chord)?);
                self.runner.run(&spec)?.ensure_success(&spec.program)
            }
            LinuxInputTool::Xdotool => {
                let x_chord = format_xdotool_chord(chord)?;
                let spec = CommandSpec::new("xdotool", ["key", "--clearmodifiers", &x_chord]);
                self.runner.run(&spec)?.ensure_success(&spec.program)
            }
            LinuxInputTool::Ydotool => {
                let mut args = vec!["key".to_owned()];
                args.extend(format_ydotool_chord_args(chord)?);
                let spec = CommandSpec::new("ydotool", args);
                self.runner.run(&spec)?.ensure_success(&spec.program)
            }
        }
    }

    fn dispatch_type_text(
        &mut self,
        _window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError> {
        // Transport typed text strictly via `stdin` across all Linux input backends so user
        // text/secrets never appear in OS process tables (`argv`) or logs (`CS-54`, `R19`).
        let tool = self
            .toolchain
            .keyboard_tool
            .unwrap_or(self.toolchain.input_tool);
        let spec = match tool {
            LinuxInputTool::Wtype => {
                CommandSpec::new("wtype", ["-"]).with_stdin(text.as_bytes().to_vec())
            }
            LinuxInputTool::Ydotool => CommandSpec::new("ydotool", ["type", "--file", "-"])
                .with_stdin(text.as_bytes().to_vec()),
            LinuxInputTool::Xdotool => {
                CommandSpec::new("xdotool", ["type", "--clearmodifiers", "--file", "-"])
                    .with_stdin(text.as_bytes().to_vec())
            }
        };
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        let Some(clip_tool) = self.toolchain.clipboard_tool.as_deref() else {
            return Err(DesktopError::Backend(
                "Linux paste unavailable: install `wl-copy` (Wayland) or `xclip`/`xsel` (X11)"
                    .to_owned(),
            ));
        };
        let copy_spec = match clip_tool {
            "wl-copy" => CommandSpec::new("wl-copy", Vec::<String>::new()),
            "xsel" => CommandSpec::new("xsel", ["--clipboard", "--input"]),
            _ => CommandSpec::new("xclip", ["-selection", "clipboard"]),
        }
        .with_stdin(text.as_bytes().to_vec());
        self.runner
            .run(&copy_spec)?
            .ensure_success(&copy_spec.program)?;

        let paste_chord = parse_and_validate_keychord("Ctrl+v", KeychordPolicy::default())?;
        self.dispatch_keychord(window_id, &paste_chord)
    }

    fn perform_ax_action(
        &mut self,
        _window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        let Some(ax_tool) = self.toolchain.ax_tool else {
            return Err(DesktopError::Backend(
                "Linux AT-SPI2 action unavailable: neither `busctl` nor `gdbus` found on PATH"
                    .to_owned(),
            ));
        };
        perform_atspi_ax_action(&self.runner, ax_tool, ax_ref, action, payload)
    }

    fn list_apps(&self) -> Result<Vec<DesktopApp>, DesktopError> {
        let spec = CommandSpec::new("ps", ["-eo", "pid=,comm="]);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        Ok(parse_linux_ps_apps(&out.stdout_utf8()?))
    }

    fn launch_app(&mut self, request: &LaunchAppRequest) -> Result<LaunchedApp, DesktopError> {
        let spec = self.build_launch_app_command(request)?;
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        Ok(LaunchedApp {
            app: request.app.clone(),
            resolved_id: request.app.clone(),
            pid: None,
            backend: "linux-native".to_owned(),
        })
    }

    fn inspect_menu_bar(&self, window_id: Option<&str>) -> Result<MenuBarSnapshot, DesktopError> {
        let windows = self.list_windows()?;
        let target = match window_id {
            Some(wid) => windows
                .into_iter()
                .find(|win| win.id == wid)
                .ok_or_else(|| DesktopError::WindowNotFound {
                    window_id: wid.to_owned(),
                })?,
            None => windows.into_iter().find(|win| win.focused).ok_or_else(|| {
                DesktopError::Backend("no focused Linux window for menu bar inspection".to_owned())
            })?,
        };
        let roots = self.ax_tree(&target.id)?;
        Ok(extract_menu_bar_from_ax(
            &roots,
            Some(target.app),
            Some(target.id),
        ))
    }

    fn acquire_display_awake_hold(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<DisplayAwakeHold, DesktopError> {
        let spec = self.build_display_awake_command(config)?;
        let child = self.runner.spawn_scoped(&spec)?;
        let seq = self.next_hold_seq.fetch_add(1, Ordering::Relaxed);
        Ok(DisplayAwakeHold::new(
            format!("linux-inhibit-{seq}"),
            "linux-native",
            config,
            Box::new(ScopedProcessDisplayAwakeLease::new(child)),
        ))
    }
}
