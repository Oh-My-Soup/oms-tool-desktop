//! Tool input payload dispatch and multimodal `ImageRef` output assembly for desktop tools.

use oms_contracts::{ContentBlock, ToolArtifact, ToolOutput};
use serde_json::{Value, json};

use crate::{
    apps::{AppListFilter, LaunchAppRequest},
    display_awake::{DEFAULT_DISPLAY_AWAKE_SECS, DisplayAwakeConfig},
    supervisor::{
        backend::DesktopBackend,
        session::{DesktopActRequest, DesktopScreenshot, DesktopSupervisor},
        tool::{DesktopActionKind, DesktopToolInput},
    },
    types::DesktopError,
};

pub(super) fn execute_desktop_input<B: DesktopBackend>(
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
            let mut artifacts = Vec::new();
            append_screenshot_media(
                &report.screenshot,
                format!("desktop-observe-{}.png", report.screenshot.display_id),
                &mut blocks,
                &mut artifacts,
            )?;
            Ok(ToolOutput {
                content_blocks: blocks,
                details_json: serde_json::to_value(&report).unwrap_or(Value::Null),
                is_error: false,
                artifacts,
            })
        }
        DesktopActionKind::CaptureRegion => {
            let region = input
                .region
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message:
                        "`capture_region` action requires a `region` object { x, y, width, height }"
                            .to_owned(),
                })?;
            let captured = sup.capture_region(
                input.display_id.as_deref(),
                region,
                input.allow_redacted_on_secure.unwrap_or(false),
            )?;
            let mut blocks = vec![ContentBlock::Text {
                text: format!(
                    "Captured region ({}, {}, {}x{}) -> {}x{} PNG ({} bytes, {})",
                    region.x,
                    region.y,
                    region.width,
                    region.height,
                    captured.image_ref.width,
                    captured.image_ref.height,
                    captured.image_ref.byte_size,
                    captured.image_ref.blob_ref
                ),
            }];
            let mut artifacts = Vec::new();
            append_screenshot_media(
                &captured.screenshot,
                format!(
                    "desktop-region-{}-{}-{}x{}.png",
                    region.x, region.y, region.width, region.height
                ),
                &mut blocks,
                &mut artifacts,
            )?;
            Ok(ToolOutput {
                content_blocks: blocks,
                details_json: serde_json::to_value(&captured).unwrap_or(Value::Null),
                is_error: false,
                artifacts,
            })
        }
        DesktopActionKind::CaptureWindow => {
            let wid = input
                .window_id
                .as_deref()
                .ok_or_else(|| DesktopError::InvalidCallChain {
                    message: "`capture_window` action requires `window_id`".to_owned(),
                })?;
            let captured =
                sup.capture_window(wid, input.allow_redacted_on_secure.unwrap_or(false))?;
            let mut blocks = vec![ContentBlock::Text {
                text: format!(
                    "Captured window `{}` ({}x{} PNG, {} bytes, {})",
                    captured.window_id,
                    captured.image_ref.width,
                    captured.image_ref.height,
                    captured.image_ref.byte_size,
                    captured.image_ref.blob_ref
                ),
            }];
            let mut artifacts = Vec::new();
            append_screenshot_media(
                &captured.screenshot,
                format!("desktop-window-{}.png", captured.window_id),
                &mut blocks,
                &mut artifacts,
            )?;
            Ok(ToolOutput {
                content_blocks: blocks,
                details_json: serde_json::to_value(&captured).unwrap_or(Value::Null),
                is_error: false,
                artifacts,
            })
        }
        DesktopActionKind::ListApps => {
            let filter = AppListFilter {
                query: input.query,
                running_only: input.running_only.unwrap_or(false),
            };
            let apps = sup.list_apps(Some(&filter))?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Listed {} desktop application(s)", apps.len()),
                }],
                details_json: json!({ "apps": apps }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::LaunchApp => {
            let app = input.app.ok_or_else(|| DesktopError::InvalidCallChain {
                message: "`launch_app` action requires `app` identifier".to_owned(),
            })?;
            let launched = sup.launch_app(
                &LaunchAppRequest {
                    app,
                    args: input.args.unwrap_or_default(),
                },
                input.owner_epoch,
            )?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Launched allowlisted application `{}` via `{}`",
                        launched.resolved_id, launched.backend
                    ),
                }],
                details_json: serde_json::to_value(&launched).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::InspectMenuBar => {
            let snapshot = sup.inspect_menu_bar(input.window_id.as_deref())?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Inspected menu bar ({} top-level item(s), truncated={})",
                        snapshot.items.len(),
                        snapshot.truncated
                    ),
                }],
                details_json: serde_json::to_value(&snapshot).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::HoldDisplayAwake => {
            let reason = input
                .reason
                .unwrap_or_else(|| "oms-tool-desktop active desktop automation".to_owned());
            let duration = input
                .max_duration_secs
                .unwrap_or(DEFAULT_DISPLAY_AWAKE_SECS);
            let config = DisplayAwakeConfig::new(reason, duration)?;
            let summary = sup.hold_display_awake_scoped(&config, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Acquired display-awake hold `{}` (backend={}, max={}s)",
                        summary.hold_id, summary.backend, summary.max_duration_secs
                    ),
                }],
                details_json: serde_json::to_value(&summary).unwrap_or(Value::Null),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        DesktopActionKind::ReleaseDisplayAwake => {
            let hold_id =
                input
                    .hold_id
                    .as_deref()
                    .ok_or_else(|| DesktopError::InvalidCallChain {
                        message: "`release_display_awake` action requires `hold_id`".to_owned(),
                    })?;
            let released = sup.release_display_awake_hold(hold_id, input.owner_epoch)?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: if released {
                        format!("Released display-awake hold `{hold_id}`")
                    } else {
                        format!("Display-awake hold `{hold_id}` was not active")
                    },
                }],
                details_json: json!({ "hold_id": hold_id, "released": released }),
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
            let mut blocks = vec![ContentBlock::Text {
                text: format!("Executed desktop call chain ({} step(s))", chain.len()),
            }];
            let mut artifacts = Vec::new();
            if let Some(shot) = extract_screenshot_from_call_result(&val) {
                append_screenshot_media(
                    &shot,
                    format!("desktop-call-{}.png", shot.display_id),
                    &mut blocks,
                    &mut artifacts,
                )?;
            }
            Ok(ToolOutput {
                content_blocks: blocks,
                details_json: val,
                is_error: false,
                artifacts,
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

fn append_screenshot_media(
    screenshot: &DesktopScreenshot,
    artifact_name: String,
    blocks: &mut Vec<ContentBlock>,
    artifacts: &mut Vec<ToolArtifact>,
) -> Result<(), DesktopError> {
    if screenshot.redacted {
        blocks.push(ContentBlock::Redacted {
            reason: "secure input / password prompt active; screenshot pixels scrubbed".to_owned(),
            digest: screenshot.content_digest().ok(),
        });
        return Ok(());
    }
    blocks.push(screenshot.to_content_block()?);
    artifacts.push(screenshot.to_tool_artifact(artifact_name)?);
    Ok(())
}

fn extract_screenshot_from_call_result(value: &Value) -> Option<DesktopScreenshot> {
    if let Ok(shot) = serde_json::from_value::<DesktopScreenshot>(value.clone()) {
        return Some(shot);
    }
    value
        .get("screenshot")
        .and_then(|inner| serde_json::from_value::<DesktopScreenshot>(inner.clone()).ok())
}

pub(super) fn desktop_input_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "capabilities", "list_windows", "front_app", "observe", "ax_delta",
                    "expect", "call", "gesture", "keys", "type", "paste", "act",
                    "capture_region", "capture_window", "list_apps", "launch_app",
                    "inspect_menu_bar", "hold_display_awake", "release_display_awake"
                ]
            },
            "window_id": { "type": "string" },
            "display_id": { "type": "string" },
            "baseline": { "type": "string" },
            "allow_redacted_on_secure": { "type": "boolean" },
            "region": {
                "type": "object",
                "properties": {
                    "x": { "type": "integer" },
                    "y": { "type": "integer" },
                    "width": { "type": "integer", "minimum": 1 },
                    "height": { "type": "integer", "minimum": 1 }
                },
                "required": ["x", "y", "width", "height"]
            },
            "app": { "type": "string" },
            "args": { "type": "array", "items": { "type": "string" } },
            "query": { "type": "string" },
            "running_only": { "type": "boolean" },
            "reason": { "type": "string" },
            "max_duration_secs": { "type": "integer", "minimum": 1, "maximum": 3600 },
            "hold_id": { "type": "string" },
            "chain": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "method": { "type": "string" },
                        "args": {
                            "type": "array",
                            "items": { "anyOf": [{ "type": "string" }, { "type": "number" }] }
                        }
                    },
                    "required": ["method"]
                }
            },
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
