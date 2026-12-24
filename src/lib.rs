//! `oms-tool-desktop` — Pure-Rust N-API-free, instance-scoped Desktop & Computer-Use store pack
//! for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2 Ambient Authority Audit, §7 Phase 3).
//!
//! # Security & Architectural Guarantees
//! - `#![forbid(unsafe_code)]` & **Zero Ambient Singletons**: `DesktopSupervisor<B: DesktopBackend>`
//!   owns all window/AX baselines, coordinate transforms, and turn-owner leases with NO process-global statics.
//! - **Coordinate-Safe Capture & Bidirectional Pointer Mapping** (`1280x896` max box): exact aspect-preserving
//!   downscale transform and `model_to_display_point` inverse mapping so pointer gestures land on the exact pixel
//!   the model saw.
//! - **Secure-Input / `PasswordText` Freeze**: fails closed (`SecureInputBlocked`) on `keys`, `type`, `paste`,
//!   and unredacted `capture_frame` whenever `backend.secure_input_active()` is true or a protected
//!   `AxNode` (`role == AxRole::PasswordText` / `is_secure == true`) is focused (or present in any
//!   window during display capture), or when the backend cannot tell.
//! - **User Takeover & Turn-Owner Lease Fencing**: `trigger_user_takeover()` immediately fences out all mutating
//!   agent calls (`UserTakeoverActive`) until explicitly released by a strictly newer owner epoch.
//! - **Read vs Mutate Separation**: read-only `observe` (`SchedulingClass::Read`) and mutating `act`
//!   (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`) are strictly gated by distinct capabilities.

#![forbid(unsafe_code)]

pub mod ax_delta;
pub mod coords;
pub mod keys;
pub mod supervisor;
pub mod types;
pub mod virtual_linux;

use std::sync::{Arc, Mutex};

pub use ax_delta::{
    AX_DELTA_WINDOW_LIMIT, AxDeltaTracker, AxFocusChange, AxNodeChange, AxNodeMove, AxTreeDelta,
    FlatAxEntry, VersionedAxDelta, compute_ax_delta,
};
pub use coords::{
    COORDINATE_SAFE_MAX_CAPTURE_HEIGHT, COORDINATE_SAFE_MAX_CAPTURE_WIDTH, CoordinateTransform,
    DisplayMappedPoint, downscale_rgba_frame,
};
pub use keys::{
    CallChainStep, GestureSpec, KeyDirection, KeyName, KeychordPolicy, Modifiers, MouseButton,
    PadKey, ParsedKeychord, PhysicalKey, hold_keys, is_read_only_call_chain,
    parse_and_validate_keychord, parse_key, parse_keys, parse_modifiers, physical_key,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use supervisor::{
    DESKTOP_ACT_CAPABILITY_HANDLE, DESKTOP_ACT_TOOL_ID, DESKTOP_OBSERVE_CAPABILITY_HANDLE,
    DESKTOP_OBSERVE_TOOL_ID, DESKTOP_TOOL_ID, DesktopActOutcome, DesktopActRequest, DesktopActTool,
    DesktopActionAuthority, DesktopActionKind, DesktopBackend, DesktopObservationReport,
    DesktopObserveTool, DesktopScreenshot, DesktopSupervisor, DesktopSupervisorConfig, DesktopTool,
    ExpectCondition, GestureReceipt, classify_desktop_invocation,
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
