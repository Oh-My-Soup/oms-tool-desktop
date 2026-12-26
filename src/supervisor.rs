//! Instance-scoped `DesktopSupervisor<B: DesktopBackend>` enforcing zero ambient singletons (§6.2),
//! coordinate-safe `<= 1280x896` bidirectional pointer scaling, incremental `AxDeltaTracker`,
//! secure-input / `PasswordText` fail-closed freeze, physical Escape & user-takeover lease fencing,
//! multimodal `ImageRef` screenshots, app allowlist gating (`R13`), menu bar inspection, scoped
//! `DisplayAwakeHold`, and OMS Slot 3 `Tool` (`DesktopTool`, `DesktopObserveTool`, `DesktopActTool`).

mod backend;
mod call_chain;
mod expectation;
mod screenshot;
mod session;
mod tool;
mod tool_dispatch;

pub use backend::DesktopBackend;
pub(crate) use backend::intersect_window_with_display;
pub use expectation::ExpectCondition;
pub use screenshot::{DesktopRegionScreenshot, DesktopWindowScreenshot};
pub use session::{
    DesktopActOutcome, DesktopActRequest, DesktopObservationReport, DesktopScreenshot,
    DesktopSupervisor, DesktopSupervisorConfig, GestureReceipt,
};
pub use tool::{
    DESKTOP_ACT_CAPABILITY_HANDLE, DESKTOP_ACT_TOOL_ID, DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE,
    DESKTOP_OBSERVE_CAPABILITY_HANDLE, DESKTOP_OBSERVE_TOOL_ID, DESKTOP_TOOL_ID, DesktopActTool,
    DesktopActionAuthority, DesktopActionKind, DesktopObserveTool, DesktopTool,
    classify_desktop_invocation, desktop_launch_app_handle,
};
