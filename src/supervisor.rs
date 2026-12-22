//! Instance-scoped `DesktopSupervisor<B: DesktopBackend>` enforcing zero ambient singletons (§6.2),
//! coordinate-safe `<= 1280x896` bidirectional pointer scaling, incremental `AxDeltaTracker`,
//! secure-input / `PasswordText` fail-closed freeze, user-takeover turn-owner lease fencing,
//! and OMS Slot 3 `Tool` (`DesktopTool`, `DesktopObserveTool`, `DesktopActTool`) capability gating.

mod backend;
mod call_chain;
mod expectation;
mod session;
mod tool;

pub use backend::DesktopBackend;
pub use expectation::ExpectCondition;
pub use session::{
    DesktopActOutcome, DesktopActRequest, DesktopObservationReport, DesktopScreenshot,
    DesktopSupervisor, DesktopSupervisorConfig, GestureReceipt,
};
pub use tool::{
    DESKTOP_ACT_CAPABILITY_HANDLE, DESKTOP_ACT_TOOL_ID, DESKTOP_OBSERVE_CAPABILITY_HANDLE,
    DESKTOP_OBSERVE_TOOL_ID, DESKTOP_TOOL_ID, DesktopActTool, DesktopActionAuthority,
    DesktopActionKind, DesktopObserveTool, DesktopTool, classify_desktop_invocation,
};
