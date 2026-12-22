//! The desktop tools: classification, capability checks and dispatch.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, ResourceHandleId, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    keys::{CallChainStep, GestureSpec, is_read_only_call_chain},
    supervisor::{
        backend::DesktopBackend,
        expectation::ExpectCondition,
        session::{DesktopActRequest, DesktopSupervisor},
    },
    types::DesktopError,
};

/// Canonical unified computer-use tool identifier.
pub const DESKTOP_TOOL_ID: &str = "desktop";

/// Strictly read-only desktop observation tool identifier (`SchedulingClass::Read`).
pub const DESKTOP_OBSERVE_TOOL_ID: &str = "desktop_observe";

/// Strictly mutating desktop action tool identifier (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`).
pub const DESKTOP_ACT_TOOL_ID: &str = "desktop_act";

/// Opaque capability handle authorizing read-only desktop observation (`observe`, `list_windows`, `ax_delta`, read-only `call`).
pub const DESKTOP_OBSERVE_CAPABILITY_HANDLE: &str = "desktop-observe";

/// Opaque capability handle authorizing mutating desktop control (`act`, `gesture`, `keys`, `type`, `paste`, mutating `call`).
pub const DESKTOP_ACT_CAPABILITY_HANDLE: &str = "desktop-act";

/// High-level desktop tool operation discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopActionKind {
    Capabilities,
    ListWindows,
    FrontApp,
    Observe,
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
/// from mutating `act` (`SchedulingClass::Exec` + `ApprovalSeverity::Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopActionAuthority {
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub is_read_only: bool,
    pub required_handle: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopToolInput {
    action: DesktopActionKind,
    #[serde(default)]
    window_id: Option<String>,
    #[serde(default)]
    display_id: Option<String>,
    #[serde(default)]
    baseline: Option<String>,
    #[serde(default)]
    allow_redacted_on_secure: Option<bool>,
    #[serde(default)]
    chain: Option<Vec<CallChainStep>>,
    #[serde(default)]
    gesture: Option<GestureSpec>,
    #[serde(default)]
    chord: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    set_value: Option<String>,
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    expect: Option<ExpectCondition>,
    #[serde(default)]
    owner_epoch: Option<u64>,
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
    let is_read_only = match input.action {
        DesktopActionKind::Capabilities
        | DesktopActionKind::ListWindows
        | DesktopActionKind::FrontApp
        | DesktopActionKind::Observe
        | DesktopActionKind::AxDelta
        | DesktopActionKind::Expect => true,
        DesktopActionKind::Act => input.dry_run.unwrap_or(false),
        DesktopActionKind::Call => {
            let chain = input
                .chain
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "action `call` requires a `chain` array".to_owned(),
                })?;
            is_read_only_call_chain(chain)?
        }
        DesktopActionKind::Gesture
        | DesktopActionKind::Keys
        | DesktopActionKind::Type
        | DesktopActionKind::Paste => false,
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

fn has_program_handle(granted: &[CapabilitySpec], handle: &str) -> bool {
    granted.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles
            .iter()
            .any(|program| program.as_str() == handle),
        CapabilitySpec::Delegate { delegatable, .. } => has_program_handle(delegatable, handle),
        _ => false,
    })
}

fn check_invocation_capability(
    authority: DesktopActionAuthority,
    granted: &[CapabilitySpec],
    require_when_empty: bool,
) -> Result<(), DesktopError> {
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

fn execute_desktop_input<B: DesktopBackend>(
    sup: &mut DesktopSupervisor<B>,
    input: DesktopToolInput,
) -> Result<ToolOutput, DesktopError> {
    match input.action {
        DesktopActionKind::Capabilities => {
            let caps = sup.feature_caps()?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Desktop backend `{}` (displays={}, scale={}, secure_input={})",
                        caps.backend, caps.display_count, caps.dpi_scale, caps.secure_input
                    ),
                }],
                details_json: serde_json::to_value(&caps).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::ListWindows => {
            let windows = sup.list_windows()?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Active windows: {}", windows.len()),
                }],
                details_json: json!({ "windows": windows }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::FrontApp => {
            let front = sup.front_app()?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Front app: {:?}", front.as_ref().map(|info| &info.app)),
                }],
                details_json: json!({ "front_app": front }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Observe => {
            let report = sup.observe(
                input.window_id.as_deref(),
                input.display_id.as_deref(),
                input.allow_redacted_on_secure.unwrap_or(false),
            )?;
            let mut blocks = vec![ContentBlock::Text {
                text: format!(
                    "Observed desktop ({}x{} -> {}x{}, windows={}, takeover={})",
                    report.screenshot.native_width,
                    report.screenshot.native_height,
                    report.screenshot.model_width,
                    report.screenshot.model_height,
                    report.windows.len(),
                    report.user_takeover_active
                ),
            }];
            if report.screenshot.redacted {
                blocks.push(ContentBlock::Redacted {
                    reason: "secure input / password prompt active; screenshot pixels scrubbed"
                        .to_owned(),
                    digest: None,
                });
            }
            Ok(ToolOutput {
                content_blocks: blocks,
                details_json: serde_json::to_value(&report).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::AxDelta => {
            let wid = input
                .window_id
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`ax_delta` requires `window_id`".to_owned(),
                })?;
            let delta = sup.observe_ax_delta(wid, input.baseline.as_deref())?;
            let summary = delta.delta.render_compact_summary();
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text: summary }],
                details_json: serde_json::to_value(&delta).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Expect => {
            let wid = input
                .window_id
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`expect` requires `window_id`".to_owned(),
                })?;
            let cond = input
                .expect
                .as_ref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`expect` action requires an `expect` condition object".to_owned(),
                })?;
            sup.expect(wid, cond)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Verified expect condition: {}", cond.describe()),
                }],
                details_json: json!({ "verified": true, "condition": cond }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Call => {
            let chain = input
                .chain
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`call` requires `chain`".to_owned(),
                })?;
            let val = sup.execute_call_chain(chain, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Executed desktop call chain ({} step(s))", chain.len()),
                }],
                details_json: val,
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Gesture => {
            let gesture = input
                .gesture
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`gesture` action requires `gesture` object".to_owned(),
                })?;
            let receipt = sup.gesture(input.window_id.as_deref(), gesture, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Dispatched gesture -> native pixel ({:.1}, {:.1})",
                        receipt.mapped_start.native_pixel_x, receipt.mapped_start.native_pixel_y
                    ),
                }],
                details_json: serde_json::to_value(&receipt).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Keys => {
            let chord = input
                .chord
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidKeychord {
                    message: "`keys` action requires `chord` string".to_owned(),
                })?;
            let parsed = sup.keys(input.window_id.as_deref(), chord, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Dispatched keychord `{}`", parsed.raw),
                }],
                details_json: serde_json::to_value(&parsed).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Type => {
            let txt = input
                .text
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`type` action requires `text` string".to_owned(),
                })?;
            sup.type_text(input.window_id.as_deref(), txt, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Typed {} character(s)", txt.chars().count()),
                }],
                details_json: json!({ "typed_chars": txt.chars().count() }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Paste => {
            let txt = input
                .text
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`paste` action requires `text` string".to_owned(),
                })?;
            sup.paste(input.window_id.as_deref(), txt, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Pasted {} character(s)", txt.chars().count()),
                }],
                details_json: json!({ "pasted_chars": txt.chars().count() }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::Act => {
            let wid = input
                .window_id
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`act` action requires `window_id`".to_owned(),
                })?;
            let target = input.target.ok_or_else(|| DesktopError::InvalidCallChain {
                message: "`act` action requires `target` AX ref or control title".to_owned(),
            })?;
            let outcome = sup.act(
                DesktopActRequest {
                    window_id: wid,
                    target,
                    type_text: input.text,
                    set_value: input.set_value,
                    dry_run: input.dry_run.unwrap_or(false),
                    expect: input.expect,
                },
                input.owner_epoch,
            )?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Act `{}` on [ref={}] (dry_run={}, expect_verified={})",
                        outcome.performed_action,
                        outcome.resolved_ref,
                        outcome.dry_run,
                        outcome.expect_verified
                    ),
                }],
                details_json: serde_json::to_value(&outcome).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
    }
}

fn desktop_input_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "capabilities", "list_windows", "front_app", "observe", "ax_delta",
                    "expect", "call", "gesture", "keys", "type", "paste", "act"
                ]
            },
            "window_id": { "type": "string" },
            "display_id": { "type": "string" },
            "baseline": { "type": "string" },
            "allow_redacted_on_secure": { "type": "boolean" },
            "chain": { "type": "array" },
            "gesture": { "type": "object" },
            "chord": { "type": "string" },
            "text": { "type": "string" },
            "target": { "type": "string" },
            "set_value": { "type": "string" },
            "dry_run": { "type": "boolean" },
            "expect": { "type": "object" },
            "owner_epoch": { "type": "integer", "minimum": 1 }
        },
        "required": ["action"]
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
            description: "Strictly read-only desktop & accessibility observation (`observe`, `list_windows`, `front_app`, `ax_delta`, `expect`, and read-only `call` chains; `SchedulingClass::Read`)."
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
        reason = "the handle is a non-empty constant and descriptor() cannot return an error"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let act_handle = ResourceHandleId::new(DESKTOP_ACT_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        ToolDescriptor {
            tool_id: DESKTOP_ACT_TOOL_ID.to_owned(),
            description: "High-privilege mutating desktop computer-use actions (`act`, `gesture`, `keys`, `type`, `paste`, mutating `call`; `SchedulingClass::Exec` + `ApprovalSeverity::Critical`)."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Critical,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![act_handle],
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
        // Always require explicit `desktop-act` capability on `DesktopActTool`!
        let required = DesktopActionAuthority {
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::Critical,
            is_read_only: false,
            required_handle: DESKTOP_ACT_CAPABILITY_HANDLE,
        };
        let mut sup = self
            .supervisor
            .lock()
            .map_err(|_| SdkError::Internal("desktop supervisor mutex poisoned".to_owned()))?;
        check_invocation_capability(
            required,
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}

/// Unified Computer-Use Tool (`tool_id = "desktop"`) enforcing dynamic `is_read_only_call_chain`
/// classification and capability separation (`desktop-observe` vs `desktop-act`).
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
        ToolDescriptor {
            tool_id: DESKTOP_TOOL_ID.to_owned(),
            description: "Unified pure-Rust computer-use tool with coordinate-safe `1280x896` capture, incremental `ax_delta`, secure-input freeze, user-takeover fencing, and read/mutate capability gating."
                .to_owned(),
            input_schema_json: desktop_input_schema(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Critical,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![obs_handle, act_handle],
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
            &invocation.granted_capabilities,
            sup.config().require_explicit_rpc_capabilities,
        )?;
        Ok(execute_desktop_input(&mut sup, input)?)
    }
}
