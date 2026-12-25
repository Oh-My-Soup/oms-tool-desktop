//! Cross-platform native OS desktop backend auto-detection (`NativeDesktopBackend::detect()`)
//! dispatching to [`LinuxNativeDesktopBackend`], [`MacOsNativeDesktopBackend`], or
//! [`WindowsNativeDesktopBackend`] with zero `unsafe` code (`#![forbid(unsafe_code)]`).

pub mod linux;
pub mod linux_parse;
pub mod macos;
pub mod macos_parse;
pub mod runner;
pub mod windows;

pub use linux::{
    DEFAULT_LINUX_AX_MAX_DEPTH, DEFAULT_LINUX_AX_MAX_NODES, LinuxAxTool, LinuxCaptureTool,
    LinuxDisplayServer, LinuxInputTool, LinuxLaunchTool, LinuxNativeDesktopBackend, LinuxToolChain,
};
pub use linux_parse::{
    parse_atspi_ax_json, parse_wlr_randr_outputs, parse_wmctrl_windows, parse_xrandr_outputs,
};
pub use macos::{
    DEFAULT_MACOS_AX_MAX_DEPTH, DEFAULT_MACOS_AX_MAX_NODES, MacOsNativeDesktopBackend,
    MacOsToolChain,
};
pub use macos_parse::{parse_lsappinfo_list, parse_macos_ax_json, parse_macos_menu_bar_json};
pub use runner::{
    CommandChildHandle, CommandOutput, CommandRunner, CommandSpec, DEFAULT_COMMAND_TIMEOUT_MS,
    HostCommandRunner, MAX_COMMAND_STDERR_BYTES, MAX_COMMAND_STDOUT_BYTES, MockCommandRunner,
    ScopedProcessDisplayAwakeLease,
};
pub use windows::{
    DEFAULT_WINDOWS_UIA_MAX_DEPTH, DEFAULT_WINDOWS_UIA_MAX_NODES, WindowsNativeDesktopBackend,
    WindowsShellTool, WindowsToolChain, parse_windows_uia_json,
};

use crate::{
    apps::{CaptureRegion, DesktopApp, LaunchAppRequest, LaunchedApp, MenuBarSnapshot},
    coords::DisplayMappedPoint,
    display_awake::{DisplayAwakeConfig, DisplayAwakeHold},
    keys::{GestureSpec, ParsedKeychord},
    supervisor::DesktopBackend,
    types::{
        AxNode, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow, FeatureCaps, FrontApp,
    },
};

/// Operating system platform target for native desktop backend detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativePlatform {
    Linux,
    MacOs,
    Windows,
}

impl NativePlatform {
    /// Detect the compile-time target OS platform.
    pub const fn current() -> Option<Self> {
        if cfg!(target_os = "linux") {
            Some(Self::Linux)
        } else if cfg!(target_os = "macos") {
            Some(Self::MacOs)
        } else if cfg!(target_os = "windows") {
            Some(Self::Windows)
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Windows => "windows",
        }
    }
}

/// Platform-selected native OS desktop backend implementing [`DesktopBackend`].
#[derive(Debug)]
pub enum NativeDesktopBackend<R: CommandRunner = HostCommandRunner> {
    Linux(LinuxNativeDesktopBackend<R>),
    MacOs(MacOsNativeDesktopBackend<R>),
    Windows(WindowsNativeDesktopBackend<R>),
}

impl NativeDesktopBackend<HostCommandRunner> {
    /// Detect the current OS desktop backend and verify required host utilities exist, failing
    /// closed with a clear diagnostic if the OS is unsupported or required host utilities are
    /// missing.
    pub fn detect() -> Result<Self, DesktopError> {
        Self::detect_with_runner(HostCommandRunner::new())
    }
}

impl<R: CommandRunner> NativeDesktopBackend<R> {
    /// Detect the current OS desktop backend using a custom [`CommandRunner`].
    pub fn detect_with_runner(runner: R) -> Result<Self, DesktopError> {
        let Some(platform) = NativePlatform::current() else {
            return Err(DesktopError::Backend(
                "native desktop backend is unsupported on this target operating system".to_owned(),
            ));
        };
        Self::detect_for_platform(platform, runner)
    }

    /// Detect a specific OS backend through `runner` (enabling deterministic testing of Linux,
    /// macOS, and Windows detection on every CI platform).
    pub fn detect_for_platform(platform: NativePlatform, runner: R) -> Result<Self, DesktopError> {
        match platform {
            NativePlatform::Linux => Ok(Self::Linux(
                LinuxNativeDesktopBackend::detect_with_runner(runner)?,
            )),
            NativePlatform::MacOs => Ok(Self::MacOs(
                MacOsNativeDesktopBackend::detect_with_runner(runner)?,
            )),
            NativePlatform::Windows => Ok(Self::Windows(
                WindowsNativeDesktopBackend::detect_with_runner(runner)?,
            )),
        }
    }

    /// Return the selected [`NativePlatform`].
    pub const fn platform(&self) -> NativePlatform {
        match self {
            Self::Linux(_) => NativePlatform::Linux,
            Self::MacOs(_) => NativePlatform::MacOs,
            Self::Windows(_) => NativePlatform::Windows,
        }
    }
}

impl<R: CommandRunner> DesktopBackend for NativeDesktopBackend<R> {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        match self {
            Self::Linux(backend) => backend.displays(),
            Self::MacOs(backend) => backend.displays(),
            Self::Windows(backend) => backend.displays(),
        }
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        match self {
            Self::Linux(backend) => backend.list_windows(),
            Self::MacOs(backend) => backend.list_windows(),
            Self::Windows(backend) => backend.list_windows(),
        }
    }

    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        match self {
            Self::Linux(backend) => backend.front_app(),
            Self::MacOs(backend) => backend.front_app(),
            Self::Windows(backend) => backend.front_app(),
        }
    }

    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        match self {
            Self::Linux(backend) => backend.feature_caps(),
            Self::MacOs(backend) => backend.feature_caps(),
            Self::Windows(backend) => backend.feature_caps(),
        }
    }

    fn secure_input_active(&self) -> bool {
        match self {
            Self::Linux(backend) => backend.secure_input_active(),
            Self::MacOs(backend) => backend.secure_input_active(),
            Self::Windows(backend) => backend.secure_input_active(),
        }
    }

    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        match self {
            Self::Linux(backend) => backend.ax_tree(window_id),
            Self::MacOs(backend) => backend.ax_tree(window_id),
            Self::Windows(backend) => backend.ax_tree(window_id),
        }
    }

    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        match self {
            Self::Linux(backend) => backend.capture_raw_frame(display_id),
            Self::MacOs(backend) => backend.capture_raw_frame(display_id),
            Self::Windows(backend) => backend.capture_raw_frame(display_id),
        }
    }

    fn capture_region_raw(
        &self,
        display_id: Option<&str>,
        region: CaptureRegion,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        match self {
            Self::Linux(backend) => backend.capture_region_raw(display_id, region),
            Self::MacOs(backend) => backend.capture_region_raw(display_id, region),
            Self::Windows(backend) => backend.capture_region_raw(display_id, region),
        }
    }

    fn capture_window_raw(
        &self,
        window_id: &str,
    ) -> Result<(DesktopDisplay, DesktopWindow, CapturedFrame), DesktopError> {
        match self {
            Self::Linux(backend) => backend.capture_window_raw(window_id),
            Self::MacOs(backend) => backend.capture_window_raw(window_id),
            Self::Windows(backend) => backend.capture_window_raw(window_id),
        }
    }

    fn dispatch_gesture(
        &mut self,
        window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        match self {
            Self::Linux(backend) => {
                backend.dispatch_gesture(window_id, gesture, mapped_start, mapped_end)
            }
            Self::MacOs(backend) => {
                backend.dispatch_gesture(window_id, gesture, mapped_start, mapped_end)
            }
            Self::Windows(backend) => {
                backend.dispatch_gesture(window_id, gesture, mapped_start, mapped_end)
            }
        }
    }

    fn dispatch_keychord(
        &mut self,
        window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError> {
        match self {
            Self::Linux(backend) => backend.dispatch_keychord(window_id, chord),
            Self::MacOs(backend) => backend.dispatch_keychord(window_id, chord),
            Self::Windows(backend) => backend.dispatch_keychord(window_id, chord),
        }
    }

    fn dispatch_type_text(
        &mut self,
        window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError> {
        match self {
            Self::Linux(backend) => backend.dispatch_type_text(window_id, text),
            Self::MacOs(backend) => backend.dispatch_type_text(window_id, text),
            Self::Windows(backend) => backend.dispatch_type_text(window_id, text),
        }
    }

    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        match self {
            Self::Linux(backend) => backend.dispatch_paste(window_id, text),
            Self::MacOs(backend) => backend.dispatch_paste(window_id, text),
            Self::Windows(backend) => backend.dispatch_paste(window_id, text),
        }
    }

    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        match self {
            Self::Linux(backend) => backend.perform_ax_action(window_id, ax_ref, action, payload),
            Self::MacOs(backend) => backend.perform_ax_action(window_id, ax_ref, action, payload),
            Self::Windows(backend) => backend.perform_ax_action(window_id, ax_ref, action, payload),
        }
    }

    fn list_apps(&self) -> Result<Vec<DesktopApp>, DesktopError> {
        match self {
            Self::Linux(backend) => backend.list_apps(),
            Self::MacOs(backend) => backend.list_apps(),
            Self::Windows(backend) => backend.list_apps(),
        }
    }

    fn launch_app(&mut self, request: &LaunchAppRequest) -> Result<LaunchedApp, DesktopError> {
        match self {
            Self::Linux(backend) => backend.launch_app(request),
            Self::MacOs(backend) => backend.launch_app(request),
            Self::Windows(backend) => backend.launch_app(request),
        }
    }

    fn inspect_menu_bar(&self, window_id: Option<&str>) -> Result<MenuBarSnapshot, DesktopError> {
        match self {
            Self::Linux(backend) => backend.inspect_menu_bar(window_id),
            Self::MacOs(backend) => backend.inspect_menu_bar(window_id),
            Self::Windows(backend) => backend.inspect_menu_bar(window_id),
        }
    }

    fn acquire_display_awake_hold(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<DisplayAwakeHold, DesktopError> {
        match self {
            Self::Linux(backend) => backend.acquire_display_awake_hold(config),
            Self::MacOs(backend) => backend.acquire_display_awake_hold(config),
            Self::Windows(backend) => backend.acquire_display_awake_hold(config),
        }
    }
}
