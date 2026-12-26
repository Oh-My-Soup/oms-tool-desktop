//! `oms-tool-desktop` — Pure-Rust N-API-free, instance-scoped Desktop & Computer-Use store pack
//! for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2 Ambient Authority Audit).
//!
//! # Security & Architectural Guarantees
//! - `#![forbid(unsafe_code)]` & **Zero Ambient Singletons**: `DesktopSupervisor<B: DesktopBackend>`
//!   owns all window/AX baselines, coordinate transforms, Escape guards, app allowlists, display
//!   holds, and turn-owner leases with NO process-global statics.
//! - **Real Native OS Backends (Zero `unsafe`)**: [`NativeDesktopBackend::detect()`] selects
//!   [`LinuxNativeDesktopBackend`], [`MacOsNativeDesktopBackend`], or [`WindowsNativeDesktopBackend`]
//!   bridging safe confined host utilities, alongside deterministic [`VirtualLinuxDesktopBackend`].
//! - **Multimodal `ImageRef` Screenshots**: full-screen, region, and window screenshots emit real
//!   PNG [`ScreenshotImageRef`] / [`oms_contracts::ContentBlock::ImageRef`] /
//!   [`oms_contracts::ToolArtifact`] with verified SHA-256 digests and coordinate-safe `<= 1280x896`
//!   bidirectional pointer transforms.
//! - **Secure-Input / `PasswordText` Freeze**: fails closed (`SecureInputBlocked`) on `gesture`,
//!   `act`, `keys`, `type`, `paste`, mutating `call` chains, and unredacted captures whenever
//!   `backend.secure_input_active()` is true or a protected `AxNode` (`role == AxRole::PasswordText`
//!   / `is_secure == true`) is focused or visible, or when the backend cannot tell.
//! - **Physical Escape & User Takeover Fencing**: [`EscapeTakeoverGuard`] and
//!   `trigger_user_takeover()` immediately fence out all mutating agent calls (`UserTakeoverActive`)
//!   until explicitly acknowledged and released by a strictly newer owner epoch. Nothing here
//!   listens to the keyboard yet: the guard needs an [`EscapeKeyMonitor`] of the host.
//! - **Read vs Mutate vs App Launch Separation (`R13`)**: read-only observation (`desktop-observe`),
//!   mutating input (`desktop-act`), and allowlisted app launch (`desktop-launch-app`) are strictly
//!   gated by distinct capabilities.

#![forbid(unsafe_code)]

pub mod apps;
pub mod ax_delta;
pub mod coords;
pub mod display_awake;
pub mod escape_guard;
pub mod keys;
pub mod native;
pub mod png_codec;
pub mod supervisor;
pub mod types;
pub mod virtual_linux;

use std::sync::{Arc, Mutex};

pub use apps::{
    AppLaunchAllowlist, AppListFilter, CaptureRegion, DesktopApp, LaunchAppRequest, LaunchedApp,
    MAX_APP_ID_LEN, MAX_APP_LIST_ENTRIES, MAX_CAPTURE_REGION_DIMENSION, MAX_LAUNCH_ARG_LEN,
    MAX_LAUNCH_ARGS, MAX_MENU_DEPTH, MAX_MENU_ITEMS, MenuBarItem, MenuBarSnapshot,
    extract_menu_bar_from_ax, normalize_app_key, validate_app_identifier,
};
pub use ax_delta::{
    AX_DELTA_WINDOW_LIMIT, AxDeltaTracker, AxFocusChange, AxNodeChange, AxNodeMove, AxTreeDelta,
    FlatAxEntry, VersionedAxDelta, compute_ax_delta,
};
pub use coords::{
    COORDINATE_SAFE_MAX_CAPTURE_HEIGHT, COORDINATE_SAFE_MAX_CAPTURE_WIDTH, CoordinateTransform,
    DisplayMappedPoint, downscale_rgba_frame,
};
pub use display_awake::{
    DEFAULT_DISPLAY_AWAKE_SECS, DisplayAwakeConfig, DisplayAwakeHold, DisplayAwakeHoldSummary,
    DisplayAwakeLease, MAX_ACTIVE_DISPLAY_AWAKE_HOLDS, MAX_DISPLAY_AWAKE_REASON_LEN,
    MAX_DISPLAY_AWAKE_SECS,
};
pub use escape_guard::{
    DEFAULT_ESCAPE_TAKEOVER_REASON, EscapeKeyMonitor, EscapeMonitorHandle, EscapeTakeoverGuard,
    EscapeTrigger, SimulatedEscapeMonitor,
};
pub use keys::{
    CallChainStep, GestureSpec, KeyDirection, KeyName, KeychordPolicy, Modifiers, MouseButton,
    PadKey, ParsedKeychord, PhysicalKey, hold_keys, is_read_only_call_chain,
    parse_and_validate_keychord, parse_key, parse_keys, parse_modifiers, physical_key,
};
pub use native::{
    CommandChildHandle, CommandOutput, CommandRunner, CommandSpec, DEFAULT_COMMAND_TIMEOUT_MS,
    DEFAULT_LINUX_AX_MAX_DEPTH, DEFAULT_LINUX_AX_MAX_NODES, DEFAULT_MACOS_AX_MAX_DEPTH,
    DEFAULT_MACOS_AX_MAX_NODES, DEFAULT_WINDOWS_UIA_MAX_DEPTH, DEFAULT_WINDOWS_UIA_MAX_NODES,
    HostCommandRunner, LinuxAxTool, LinuxCaptureTool, LinuxDisplayServer, LinuxInputTool,
    LinuxLaunchTool, LinuxNativeDesktopBackend, LinuxToolChain, MAX_COMMAND_STDERR_BYTES,
    MAX_COMMAND_STDOUT_BYTES, MacOsNativeDesktopBackend, MacOsToolChain, MockCommandRunner,
    NativeDesktopBackend, NativePlatform, ScopedProcessDisplayAwakeLease,
    WindowsNativeDesktopBackend, WindowsShellTool, WindowsToolChain,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use png_codec::{
    DesktopImageBlobRecorder, MAX_DECODED_RGBA_BYTES, MAX_PNG_DIMENSION, MAX_SCREENSHOT_PNG_BYTES,
    PNG_MEDIA_TYPE, ScreenshotImageRef, crop_display_frame_to_region, crop_rgba_frame,
    decode_png_to_rgba, sniff_png_dimensions,
};
pub use supervisor::{
    DESKTOP_ACT_CAPABILITY_HANDLE, DESKTOP_ACT_TOOL_ID, DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE,
    DESKTOP_OBSERVE_CAPABILITY_HANDLE, DESKTOP_OBSERVE_TOOL_ID, DESKTOP_TOOL_ID, DesktopActOutcome,
    DesktopActRequest, DesktopActTool, DesktopActionAuthority, DesktopActionKind, DesktopBackend,
    DesktopObservationReport, DesktopObserveTool, DesktopRegionScreenshot, DesktopScreenshot,
    DesktopSupervisor, DesktopSupervisorConfig, DesktopTool, DesktopWindowScreenshot,
    ExpectCondition, GestureReceipt, classify_desktop_invocation, desktop_launch_app_handle,
};
pub use types::{
    AxBounds, AxNode, AxRole, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow,
    DisplaySelector, FeatureCaps, FrontApp, ScreenState, normalize_ax_ref,
};
pub use virtual_linux::{VirtualDesktopEvent, VirtualLinuxDesktopBackend};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-desktop";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-desktop`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-desktop`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`DesktopObserveTool`], [`DesktopActTool`],
/// and [`DesktopTool`] sharing a single instance-scoped [`DesktopSupervisor`].
pub fn build_rpc_server<B: DesktopBackend + 'static>(
    backend: B,
    config: DesktopSupervisorConfig,
) -> RpcToolServer {
    let limits = WireLimits::default();
    let supervisor = Arc::new(Mutex::new(DesktopSupervisor::with_config(backend, config)));
    let observe_tool = DesktopObserveTool::new(Arc::clone(&supervisor));
    let act_tool = DesktopActTool::new(Arc::clone(&supervisor));
    let unified_tool = DesktopTool::from_supervisor(supervisor);

    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(observe_tool))
        .with_tool(Arc::new(act_tool))
        .with_tool(Arc::new(unified_tool))
}

/// Serve the confined Protobuf stdio RPC loop for `oms-tool-desktop` over a [`DesktopBackend`].
pub async fn serve_tool_stdio<B: DesktopBackend + 'static>(
    backend: B,
    config: DesktopSupervisorConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(backend, config)
        .serve_stdio(connection_epoch)
        .await
}
