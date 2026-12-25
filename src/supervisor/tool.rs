//! The desktop tools: classification, capability checks (`R13`), and dispatch.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, MountMode, ResourceHandleId, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    apps::{CaptureRegion, normalize_app_key, validate_app_identifier},
    keys::{CallChainStep, GestureSpec, is_read_only_call_chain},
    supervisor::{
        backend::DesktopBackend,
        expectation::ExpectCondition,
        session::DesktopSupervisor,
        tool_dispatch::{desktop_input_schema, execute_desktop_input},
    },
    types::DesktopError,
};

/// Canonical unified computer-use tool identifier.
pub const DESKTOP_TOOL_ID: &str = "desktop";

/// Strictly read-only desktop observation tool identifier (`SchedulingClass::Read`).
pub const DESKTOP_OBSERVE_TOOL_ID: &str = "desktop_observe";

/// Strictly mutating desktop action tool identifier (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`).
pub const DESKTOP_ACT_TOOL_ID: &str = "desktop_act";

/// Opaque capability handle authorizing read-only desktop observation (`observe`, `capture_region`,
/// `capture_window`, `list_windows`, `list_apps`, `inspect_menu_bar`, `ax_delta`, read-only `call`).
pub const DESKTOP_OBSERVE_CAPABILITY_HANDLE: &str = "desktop-observe";

/// Opaque capability handle authorizing mutating desktop control (`act`, `gesture`, `keys`, `type`,
/// `paste`, `hold_display_awake`, `release_display_awake`, mutating `call`).
pub const DESKTOP_ACT_CAPABILITY_HANDLE: &str = "desktop-act";

/// Opaque capability handle authorizing explicit `R13` application launching (`launch_app` /
/// `apps.open`). Per-app scoped grants use [`desktop_launch_app_handle`].
pub const DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE: &str = "desktop-launch-app";

/// Build a per-application scoped `R13` capability handle (`"desktop-launch-app:<normalized_app>"`).
pub fn desktop_launch_app_handle(app: &str) -> String {
    format!(
        "{DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE}:{}",
        normalize_app_key(app)
    )
}

/// High-level desktop tool operation discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopActionKind {
    Capabilities,
    ListWindows,
    FrontApp,
    Observe,
    CaptureRegion,
    CaptureWindow,
    ListApps,
    LaunchApp,
    InspectMenuBar,
    HoldDisplayAwake,
    ReleaseDisplayAwake,
    AxDelta,
    Expect,
    Call,
    Gesture,
    Keys,
    Type,
    Paste,
    Act,
}

/// Authority classification strictly separating read-only `observe` (`SchedulingClass::Read`)
/// from mutating `act` (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`) and `launch_app`
/// (`R13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopActionAuthority {
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub is_read_only: bool,
    pub required_handle: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DesktopToolInput {
    pub(super) action: DesktopActionKind,
    #[serde(default)]
    pub(super) window_id: Option<String>,
    #[serde(default)]
    pub(super) display_id: Option<String>,
    #[serde(default)]
    pub(super) baseline: Option<String>,
    #[serde(default)]
    pub(super) allow_redacted_on_secure: Option<bool>,
    #[serde(default)]
    pub(super) region: Option<CaptureRegion>,
    #[serde(default)]
    pub(super) app: Option<String>,
    #[serde(default)]
    pub(super) args: Option<Vec<String>>,
    #[serde(default)]
    pub(super) query: Option<String>,
    #[serde(default)]
    pub(super) running_only: Option<bool>,
    #[serde(default)]
    pub(super) reason: Option<String>,
    #[serde(default)]
    pub(super) max_duration_secs: Option<u32>,
    #[serde(default)]
    pub(super) hold_id: Option<String>,
    #[serde(default)]
    pub(super) chain: Option<Vec<CallChainStep>>,
    #[serde(default)]
    pub(super) gesture: Option<GestureSpec>,
    #[serde(default)]
    pub(super) chord: Option<String>,
    #[serde(default)]
    pub(super) text: Option<String>,
    #[serde(default)]
    pub(super) target: Option<String>,
    #[serde(default)]
    pub(super) set_value: Option<String>,
    #[serde(default)]
    pub(super) dry_run: Option<bool>,
    #[serde(default)]
    pub(super) expect: Option<ExpectCondition>,
    #[serde(default)]
    pub(super) owner_epoch: Option<u64>,
}

/// Classify a JSON tool invocation payload into read-only (`SchedulingClass::Read`) vs
/// mutating (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`) authority.
pub fn classify_desktop_invocation(args: &Value) -> Result<DesktopActionAuthority, DesktopError> {
    let parsed: DesktopToolInput =
        serde_json::from_value(args.clone()).map_err(|error| DesktopError::InvalidCallChain {
            message: format!("invalid desktop tool arguments: {error}"),
        })?;
    classify_parsed_input(&parsed)
}

fn classify_parsed_input(input: &DesktopToolInput) -> Result<DesktopActionAuthority, DesktopError> {
    if input.action == DesktopActionKind::LaunchApp {
        return Ok(DesktopActionAuthority {
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::Critical,
            is_read_only: false,
            required_handle: DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE,
        });
    }

    if input.action == DesktopActionKind::Call {
        let chain = input
            .chain
            .as_deref()
            .ok_or_else(|| DesktopError::InvalidCallChain {
                message: "action `call` requires a `chain` array".to_owned(),
            })?;
        let read_only = is_read_only_call_chain(chain)?;
        if chain.first().is_some_and(|step| step.method == "apps.open") {
            return Ok(DesktopActionAuthority {
                scheduling_class: SchedulingClass::Exec,
                approval_severity: ApprovalSeverity::Critical,
                is_read_only: false,
                required_handle: DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE,
            });
        }
        return Ok(if read_only {
            DesktopActionAuthority {
                scheduling_class: SchedulingClass::Read,
                approval_severity: ApprovalSeverity::Low,
                is_read_only: true,
                required_handle: DESKTOP_OBSERVE_CAPABILITY_HANDLE,
            }
        } else {
            DesktopActionAuthority {
                scheduling_class: SchedulingClass::Exec,
                approval_severity: ApprovalSeverity::Critical,
                is_read_only: false,
                required_handle: DESKTOP_ACT_CAPABILITY_HANDLE,
            }
        });
    }

    let is_read_only = match input.action {
        DesktopActionKind::Capabilities
        | DesktopActionKind::ListWindows
        | DesktopActionKind::FrontApp
        | DesktopActionKind::Observe
        | DesktopActionKind::CaptureRegion
        | DesktopActionKind::CaptureWindow
        | DesktopActionKind::ListApps
        | DesktopActionKind::InspectMenuBar
        | DesktopActionKind::AxDelta
        | DesktopActionKind::Expect => true,
        DesktopActionKind::Act => input.dry_run.unwrap_or(false),
        DesktopActionKind::Gesture
        | DesktopActionKind::Keys
        | DesktopActionKind::Type
        | DesktopActionKind::Paste
        | DesktopActionKind::HoldDisplayAwake
        | DesktopActionKind::ReleaseDisplayAwake
        | DesktopActionKind::LaunchApp
        | DesktopActionKind::Call => false,
    };

    if is_read_only {
        Ok(DesktopActionAuthority {
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            is_read_only: true,
            required_handle: DESKTOP_OBSERVE_CAPABILITY_HANDLE,
        })
    } else {
        Ok(DesktopActionAuthority {
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::Critical,
            is_read_only: false,
            required_handle: DESKTOP_ACT_CAPABILITY_HANDLE,
        })
    }
}

fn launch_app_target(input: &DesktopToolInput) -> Option<&str> {
    if input.action == DesktopActionKind::LaunchApp {
        return input.app.as_deref();
    }
    if input.action == DesktopActionKind::Call {
        let root = input.chain.as_deref()?.first()?;
        if root.method == "apps.open" {
            return root.args.first().and_then(Value::as_str);
        }
    }
    None
}

fn has_program_handle(granted: &[CapabilitySpec], handle: &str) -> bool {
    granted.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles
            .iter()
            .any(|program| program.as_str().eq_ignore_ascii_case(handle)),
        CapabilitySpec::Delegate { delegatable, .. } => has_program_handle(delegatable, handle),
        _ => false,
    })
}

fn check_invocation_capability(
    authority: DesktopActionAuthority,
    app_target: Option<&str>,
    granted: &[CapabilitySpec],
    require_when_empty: bool,
) -> Result<(), DesktopError> {
    if authority.required_handle == DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE {
        if granted.is_empty() && !require_when_empty {
            return Ok(());
        }
        let has_wildcard = has_program_handle(granted, DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE);
        let has_scoped = app_target.is_some_and(|app| {
            validate_app_identifier(app).is_ok()
                && has_program_handle(granted, &desktop_launch_app_handle(app))
        });
        if has_wildcard || has_scoped {
            return Ok(());
        }
        let target_label = app_target.unwrap_or("<unspecified>");
        return Err(DesktopError::CapabilityDenied {
            operation: "desktop.launch_app".to_owned(),
            reason: format!(
                "launching application `{target_label}` requires explicit `{DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE}` or `{}` capability grant (`R13`)",
                desktop_launch_app_handle(target_label)
            ),
        });
    }

    if granted.is_empty() && !require_when_empty {
        return Ok(());
    }

    if authority.is_read_only {
        // Either `desktop-observe` or superset `desktop-act` authorizes read-only inspection.
        if has_program_handle(granted, DESKTOP_OBSERVE_CAPABILITY_HANDLE)
            || has_program_handle(granted, DESKTOP_ACT_CAPABILITY_HANDLE)
        {
            return Ok(());
        }
        return Err(DesktopError::CapabilityDenied {
            operation: "desktop.observe".to_owned(),
            reason: format!(
                "read-only desktop inspection requires `{DESKTOP_OBSERVE_CAPABILITY_HANDLE}` capability grant"
            ),
        });
    }

    if has_program_handle(granted, DESKTOP_ACT_CAPABILITY_HANDLE) {
        return Ok(());
    }
    Err(DesktopError::CapabilityDenied {
        operation: "desktop.act".to_owned(),
        reason: format!(
            "mutating desktop control requires explicit `{DESKTOP_ACT_CAPABILITY_HANDLE}` capability grant (`SchedulingClass::Exec`, `ApprovalSeverity::Critical`); caller only holds read-only observation authority"
        ),
    })
}

/// Strictly read-only Desktop Observation Tool (`tool_id = "desktop_observe"`, `SchedulingClass::Read`).
/// Refuses any mutating action or mutating `call` chain fail-closed!
#[derive(Debug)]
pub struct DesktopObserveTool<B: DesktopBackend> {
    supervisor: Arc<Mutex<DesktopSupervisor<B>>>,
}

impl<B: DesktopBackend> Clone for DesktopObserveTool<B> {
    fn clone(&self) -> Self {
        Self {
            supervisor: Arc::clone(&self.supervisor),
        }
    }
}

impl<B: DesktopBackend> DesktopObserveTool<B> {
    pub fn new(supervisor: Arc<Mutex<DesktopSupervisor<B>>>) -> Self {
        Self { supervisor }
    }
}

#[async_trait]
impl<B: DesktopBackend + 'static> Tool for DesktopObserveTool<B> {
    #[expect(
        clippy::expect_used,
        reason = "the handle is a non-empty constant and descriptor() cannot return an error"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let obs_handle = ResourceHandleId::new(DESKTOP_OBSERVE_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        ToolDescriptor {
            tool_id: DESKTOP_OBSERVE_TOOL_ID.to_owned(),
            description: "Strictly read-only desktop & accessibility observation (`observe`, `capture_region`, `capture_window`, `list_windows`, `list_apps`, `inspect_menu_bar`, `front_app`, `ax_delta`, `expect`, and read-only `call` chains; `SchedulingClass::Read`)."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![obs_handle],
                allow_network: false,
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("desktop_observe cancelled".to_owned()));
        }
        let input: DesktopToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid desktop_observe arguments: {error}"))
            })?;
        let authority = classify_parsed_input(&input)?;
        if !authority.is_read_only {
            return Err(DesktopError::CapabilityDenied {
                operation: format!("{:?}", input.action),
                reason: "`desktop_observe` is strictly read-only (`SchedulingClass::Read`) and refuses mutating actions or mutating call chains"
                    .to_owned(),
            }
            .into());
        }
        let mut sup = self
            .supervisor
            .lock()
            .map_err(|_| SdkError::Internal("desktop supervisor mutex poisoned".to_owned()))?;
        check_invocation_capability(
            authority,
            launch_app_target(&input),
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}

/// Strictly mutating Desktop Control Tool (`tool_id = "desktop_act"`, `SchedulingClass::Exec` + `ApprovalSeverity::Critical`).
#[derive(Debug)]
pub struct DesktopActTool<B: DesktopBackend> {
    supervisor: Arc<Mutex<DesktopSupervisor<B>>>,
}

impl<B: DesktopBackend> Clone for DesktopActTool<B> {
    fn clone(&self) -> Self {
        Self {
            supervisor: Arc::clone(&self.supervisor),
        }
    }
}

impl<B: DesktopBackend> DesktopActTool<B> {
    pub fn new(supervisor: Arc<Mutex<DesktopSupervisor<B>>>) -> Self {
        Self { supervisor }
    }
}

#[async_trait]
impl<B: DesktopBackend + 'static> Tool for DesktopActTool<B> {
    #[expect(
        clippy::expect_used,
        reason = "the handles are non-empty constants and descriptor() cannot return an error"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let act_handle = ResourceHandleId::new(DESKTOP_ACT_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        let launch_handle = ResourceHandleId::new(DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE)
            .expect("static launch handle valid");
        ToolDescriptor {
            tool_id: DESKTOP_ACT_TOOL_ID.to_owned(),
            description: "High-privilege mutating desktop computer-use actions (`act`, `gesture`, `keys`, `type`, `paste`, `launch_app`, `hold_display_awake`, `release_display_awake`, mutating `call`; `SchedulingClass::Exec` + `ApprovalSeverity::Critical`)."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Critical,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![act_handle, launch_handle],
                allow_network: false,
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("desktop_act cancelled".to_owned()));
        }
        let input: DesktopToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid desktop_act arguments: {error}"))
            })?;
        let classified = classify_parsed_input(&input)?;
        // Always require at least `desktop-act`, and enforce `desktop-launch-app` for app launches!
        let required = if classified.required_handle == DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE {
            classified
        } else {
            DesktopActionAuthority {
                scheduling_class: SchedulingClass::Exec,
                approval_severity: ApprovalSeverity::Critical,
                is_read_only: false,
                required_handle: DESKTOP_ACT_CAPABILITY_HANDLE,
            }
        };
        let mut sup = self
            .supervisor
            .lock()
            .map_err(|_| SdkError::Internal("desktop supervisor mutex poisoned".to_owned()))?;
        check_invocation_capability(
            required,
            launch_app_target(&input),
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}

/// Unified Computer-Use Tool (`tool_id = "desktop"`) enforcing dynamic `is_read_only_call_chain`
/// classification and capability separation (`desktop-observe` vs `desktop-act` vs `desktop-launch-app`).
#[derive(Debug)]
pub struct DesktopTool<B: DesktopBackend> {
    supervisor: Arc<Mutex<DesktopSupervisor<B>>>,
}

impl<B: DesktopBackend> Clone for DesktopTool<B> {
    fn clone(&self) -> Self {
        Self {
            supervisor: Arc::clone(&self.supervisor),
        }
    }
}

impl<B: DesktopBackend> DesktopTool<B> {
    pub fn new(backend: B) -> Self {
        Self {
            supervisor: Arc::new(Mutex::new(DesktopSupervisor::new(backend))),
        }
    }

    pub fn from_supervisor(supervisor: Arc<Mutex<DesktopSupervisor<B>>>) -> Self {
        Self { supervisor }
    }

    pub fn supervisor(&self) -> &Arc<Mutex<DesktopSupervisor<B>>> {
        &self.supervisor
    }
}

#[async_trait]
impl<B: DesktopBackend + 'static> Tool for DesktopTool<B> {
    #[expect(
        clippy::expect_used,
        reason = "the handles are non-empty constants and descriptor() cannot return an error"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let obs_handle = ResourceHandleId::new(DESKTOP_OBSERVE_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        let act_handle = ResourceHandleId::new(DESKTOP_ACT_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        let launch_handle = ResourceHandleId::new(DESKTOP_LAUNCH_APP_CAPABILITY_HANDLE)
            .expect("static launch handle valid");
        ToolDescriptor {
            tool_id: DESKTOP_TOOL_ID.to_owned(),
            description: "Unified pure-Rust computer-use tool with multimodal `ImageRef` screenshots, coordinate-safe `1280x896` capture, incremental `ax_delta`, Escape takeover fencing, secure-input freeze, app management, menu bar inspection, display-awake holds, and read/mutate capability gating."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Critical,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![obs_handle, act_handle, launch_handle],
                allow_network: false,
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("desktop tool cancelled".to_owned()));
        }
        let input: DesktopToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid desktop tool arguments: {error}"))
            })?;
        let authority = classify_parsed_input(&input)?;
        ctx.progress
            .emit(
                format!(
                    "desktop.{:?} (class={:?}, severity={:?})",
                    input.action, authority.scheduling_class, authority.approval_severity
                ),
                None,
                None,
            )
            .await?;

        let mut sup = self
            .supervisor
            .lock()
            .map_err(|_| SdkError::Internal("desktop supervisor mutex poisoned".to_owned()))?;
        check_invocation_capability(
            authority,
            launch_app_target(&input),
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}
