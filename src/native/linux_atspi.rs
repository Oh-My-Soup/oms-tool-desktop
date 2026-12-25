//! Real Linux AT-SPI2 D-Bus traversal and action dispatch over `busctl --json=short` and
//! `gdbus call` (parsing `GLib` `GVariant` text output, never assuming JSON from `gdbus`),
//! implementing `org.a11y.Bus.GetAddress`, `org.a11y.atspi.Accessible.{GetChildren,GetRoleName,GetState}`,
//! `org.freedesktop.DBus.Properties.Get`, `org.a11y.atspi.Action.{GetActions,DoAction}`, and
//! `org.a11y.atspi.EditableText.{SetTextContents,InsertText}` (`#![forbid(unsafe_code)]`, `CS-34`, `CS-37`).

use crate::{
    native::{
        linux::LinuxAxTool,
        linux_atspi_parse::{
            format_gvariant_string, parse_dbus_actions, parse_dbus_bool, parse_dbus_children,
            parse_dbus_state, parse_dbus_string, parse_dbus_variant_string,
        },
        linux_parse::map_atspi_role,
        runner::{CommandRunner, CommandSpec},
    },
    types::{AxNode, DesktopError, DesktopWindow},
};

const ATSPI_REGISTRY_DEST: &str = "org.a11y.atspi.Registry";
const ATSPI_ROOT_PATH: &str = "/org/a11y/atspi/accessible/root";
const ATSPI_ACCESSIBLE_IFACE: &str = "org.a11y.atspi.Accessible";
const ATSPI_ACTION_IFACE: &str = "org.a11y.atspi.Action";
const ATSPI_EDITABLE_TEXT_IFACE: &str = "org.a11y.atspi.EditableText";
const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

/// `AtspiStateType` bit positions in word 0 of `GetState()` (`atspi-constants.h`).
const ATSPI_STATE_CHECKED_BIT: u32 = 1 << 4;
const ATSPI_STATE_ENABLED_BIT: u32 = 1 << 8;
const ATSPI_STATE_FOCUSED_BIT: u32 = 1 << 12;
const ATSPI_STATE_SELECTED_BIT: u32 = 1 << 23;

/// Build the session-bus command resolving the private AT-SPI2 accessibility bus address via
/// `org.a11y.Bus.GetAddress`.
pub(super) fn build_atspi_address_command(ax_tool: LinuxAxTool) -> CommandSpec {
    match ax_tool {
        LinuxAxTool::Busctl => CommandSpec::new(
            "busctl",
            [
                "--user",
                "--json=short",
                "call",
                "org.a11y.Bus",
                "/org/a11y/bus",
                "org.a11y.Bus",
                "GetAddress",
            ],
        ),
        LinuxAxTool::Gdbus => CommandSpec::new(
            "gdbus",
            [
                "call",
                "--session",
                "--dest",
                "org.a11y.Bus",
                "--object-path",
                "/org/a11y/bus",
                "--method",
                "org.a11y.Bus.GetAddress",
            ],
        ),
    }
}

#[derive(Clone, Copy)]
struct AtspiCallContext<'a> {
    ax_tool: LinuxAxTool,
    a11y_addr: &'a str,
    dest: &'a str,
    object_path: &'a str,
}

/// Build an AT-SPI2 D-Bus method call against the dedicated accessibility bus `ctx.a11y_addr`.
fn build_atspi_call_command(
    ctx: AtspiCallContext<'_>,
    interface: &str,
    method: &str,
    busctl_sig_args: &[&str],
    gdbus_args: &[String],
) -> CommandSpec {
    match ctx.ax_tool {
        LinuxAxTool::Busctl => {
            let mut args = vec![
                format!("--address={}", ctx.a11y_addr),
                "--json=short".to_owned(),
                "call".to_owned(),
                "--".to_owned(),
                ctx.dest.to_owned(),
                ctx.object_path.to_owned(),
                interface.to_owned(),
                method.to_owned(),
            ];
            args.extend(busctl_sig_args.iter().map(|item| (*item).to_owned()));
            CommandSpec::new("busctl", args)
        }
        LinuxAxTool::Gdbus => {
            let mut args = vec![
                "call".to_owned(),
                "--address".to_owned(),
                ctx.a11y_addr.to_owned(),
                "--dest".to_owned(),
                ctx.dest.to_owned(),
                "--object-path".to_owned(),
                ctx.object_path.to_owned(),
                "--method".to_owned(),
                format!("{interface}.{method}"),
            ];
            if !gdbus_args.is_empty() {
                args.push("--".to_owned());
                args.extend(gdbus_args.iter().cloned());
            }
            CommandSpec::new("gdbus", args)
        }
    }
}

/// Format an AT-SPI2 node's D-Bus `(bus_name, object_path)` address into a canonical `ax_ref`.
pub(super) fn format_atspi_ax_ref(bus_name: &str, object_path: &str) -> String {
    format!("atspi:{bus_name}:{object_path}")
}

/// Parse and validate an AT-SPI2 `ax_ref` (`"atspi:<bus_name>:<object_path>"`) fail-closed.
pub(super) fn parse_atspi_ax_ref(ax_ref: &str) -> Result<(String, String), DesktopError> {
    let rest = ax_ref
        .trim()
        .strip_prefix("atspi:")
        .ok_or_else(|| DesktopError::AxRefNotFound {
            ax_ref: ax_ref.to_owned(),
        })?;
    let split_idx = rest
        .rfind(":/")
        .ok_or_else(|| DesktopError::AxRefNotFound {
            ax_ref: ax_ref.to_owned(),
        })?;
    let bus_name = rest
        .get(..split_idx)
        .ok_or_else(|| DesktopError::AxRefNotFound {
            ax_ref: ax_ref.to_owned(),
        })?;
    let object_path =
        rest.get(split_idx.saturating_add(1)..)
            .ok_or_else(|| DesktopError::AxRefNotFound {
                ax_ref: ax_ref.to_owned(),
            })?;
    validate_dbus_name(bus_name)?;
    validate_dbus_object_path(object_path)?;
    Ok((bus_name.to_owned(), object_path.to_owned()))
}

fn validate_dbus_name(name: &str) -> Result<(), DesktopError> {
    if name.is_empty()
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-'))
    {
        return Err(DesktopError::Backend(format!(
            "invalid AT-SPI2 D-Bus destination name `{name}`"
        )));
    }
    Ok(())
}

fn validate_dbus_object_path(path: &str) -> Result<(), DesktopError> {
    if !path.starts_with('/')
        || path.contains("//")
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_'))
    {
        return Err(DesktopError::Backend(format!(
            "invalid AT-SPI2 D-Bus object path `{path}`"
        )));
    }
    Ok(())
}

/// Resolve the AT-SPI2 private bus address on the session bus via `org.a11y.Bus.GetAddress`.
pub(super) fn resolve_atspi_bus_address<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
) -> Result<String, DesktopError> {
    let spec = build_atspi_address_command(ax_tool);
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    let addr = parse_dbus_string(ax_tool, &out.stdout_utf8()?)?;
    if addr.trim().is_empty() || addr.bytes().any(|byte| byte == 0) {
        return Err(DesktopError::Backend(
            "AT-SPI2 org.a11y.Bus.GetAddress returned an empty bus address".to_owned(),
        ));
    }
    Ok(addr)
}

/// Window metadata hint passed from window-manager listing into AT-SPI2 window matching,
/// including per-app and cross-app title counts across all listed windows so multi-window or
/// duplicate-title scenarios never fall back to a sibling or another app's window (`CS-34`, `R19`).
#[derive(Clone, Copy)]
pub(super) struct AtspiWindowHint<'a> {
    pub(super) window: &'a DesktopWindow,
    pub(super) listed_windows: &'a [DesktopWindow],
    pub(super) app_window_count: usize,
    pub(super) same_app_title_count: usize,
    pub(super) same_title_count: usize,
}

impl AtspiWindowHint<'_> {
    /// True only when title-only fallback (`exact_title_only`) cannot misdirect to another listed
    /// window: the target title must be unique across all listed windows (`same_title_count <= 1`)
    /// and the candidate AT-SPI2 application name must not match a different listed application.
    fn allows_title_only_match(&self, atspi_app_name: &str) -> bool {
        if self.same_title_count > 1 {
            return false;
        }
        if atspi_app_name.is_empty() {
            return true;
        }
        !self.listed_windows.iter().any(|other| {
            other.id != self.window.id
                && !other.app.is_empty()
                && other.app.eq_ignore_ascii_case(atspi_app_name)
                && !other.app.eq_ignore_ascii_case(&self.window.app)
        })
    }
}

fn select_unique_atspi_candidate(
    mut candidates: Vec<(String, String)>,
    window_id: &str,
) -> Result<(String, String), DesktopError> {
    if candidates.len() == 1 {
        candidates
            .pop()
            .ok_or_else(|| DesktopError::WindowNotFound {
                window_id: window_id.to_owned(),
            })
    } else {
        Err(DesktopError::Backend(format!(
            "ambiguous AT-SPI2 window match for `{window_id}` ({} candidates)",
            candidates.len()
        )))
    }
}

/// Query the bounded AT-SPI2 accessibility tree for `window_id` by traversing real D-Bus
/// `org.a11y.atspi.Accessible` objects (`GetChildren`, `GetRoleName`, `Properties.Get`, `GetState`).
///
/// Resolves windows unambiguously in priority order (`exact ref` -> `app + title` -> `unique title`
/// -> `unique untitled window in app` -> `sole window of single-window app`), disallowing
/// title-only fallback whenever multiple listed windows share the title or the AT-SPI2 app name
/// belongs to another listed app, and failing closed on misses or ambiguity (`CS-34`, `R19`).
pub(super) fn query_atspi_window_tree<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    window_id: &str,
    window_hint: Option<AtspiWindowHint<'_>>,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Vec<AxNode>, DesktopError> {
    let a11y_addr = resolve_atspi_bus_address(runner, ax_tool)?;

    // Direct AT-SPI2 ref (`atspi:<bus>:<path>`) resolves immediately without scanning Registry.
    if let Ok((bus_name, object_path)) = parse_atspi_ax_ref(window_id) {
        let mut remaining = max_nodes;
        let Some(node) = walk_atspi_node(
            runner,
            ax_tool,
            &a11y_addr,
            &bus_name,
            &object_path,
            0,
            max_depth,
            &mut remaining,
        )?
        else {
            return Ok(Vec::new());
        };
        return Ok(vec![node]);
    }

    if let Some(hint_ctx) = window_hint {
        if hint_ctx.same_app_title_count > 1 {
            return Err(DesktopError::Backend(format!(
                "ambiguous AT-SPI2 window match for `{window_id}` ({} listed windows share app `{}` and title `{}`)",
                hint_ctx.same_app_title_count, hint_ctx.window.app, hint_ctx.window.title
            )));
        }
        if hint_ctx.window.app.is_empty() && hint_ctx.same_title_count > 1 {
            return Err(DesktopError::Backend(format!(
                "ambiguous AT-SPI2 window match for `{window_id}` ({} listed windows share title `{}` with no distinguishing app identifier)",
                hint_ctx.same_title_count, hint_ctx.window.title
            )));
        }
    }

    let apps = call_get_children(
        runner,
        ax_tool,
        &a11y_addr,
        ATSPI_REGISTRY_DEST,
        ATSPI_ROOT_PATH,
    )?;

    let mut exact_ref: Option<(String, String)> = None;
    let mut exact_app_and_title: Vec<(String, String)> = Vec::new();
    let mut exact_title_only: Vec<(String, String)> = Vec::new();
    let mut unique_untitled_in_app: Vec<(String, String)> = Vec::new();
    let mut sole_window_in_app: Vec<(String, String)> = Vec::new();
    let mut saw_matching_app = false;
    let mut visited_candidates = 0usize;

    'outer: for (app_bus, app_path) in apps {
        if visited_candidates >= max_nodes {
            break;
        }
        visited_candidates = visited_candidates.saturating_add(1);
        let app_name = call_get_name(runner, ax_tool, &a11y_addr, &app_bus, &app_path)
            .ok()
            .flatten()
            .unwrap_or_default();
        let app_matches = window_hint.is_some_and(|hint_ctx| {
            !hint_ctx.window.app.is_empty()
                && !app_name.is_empty()
                && app_name.eq_ignore_ascii_case(&hint_ctx.window.app)
        });
        if app_matches {
            saw_matching_app = true;
        }
        let Ok(app_windows) = call_get_children(runner, ax_tool, &a11y_addr, &app_bus, &app_path)
        else {
            continue;
        };
        let app_win_count = app_windows.len();
        for (win_bus, win_path) in app_windows {
            if visited_candidates >= max_nodes {
                break 'outer;
            }
            visited_candidates = visited_candidates.saturating_add(1);
            let win_ref = format_atspi_ax_ref(&win_bus, &win_path);
            if win_ref == window_id {
                exact_ref = Some((win_bus, win_path));
                break 'outer;
            }
            let win_name = call_get_name(runner, ax_tool, &a11y_addr, &win_bus, &win_path)
                .ok()
                .flatten()
                .unwrap_or_default();

            if let Some(hint_ctx) = window_hint {
                let hint = hint_ctx.window;
                if !hint.title.is_empty() {
                    if win_name == hint.title {
                        if app_matches {
                            exact_app_and_title.push((win_bus, win_path));
                        } else if hint_ctx.allows_title_only_match(&app_name) {
                            exact_title_only.push((win_bus, win_path));
                        }
                    } else if app_matches
                        && win_name.is_empty()
                        && app_win_count == 1
                        && hint_ctx.app_window_count <= 1
                    {
                        sole_window_in_app.push((win_bus, win_path));
                    }
                } else if app_matches {
                    if win_name.is_empty() {
                        unique_untitled_in_app.push((win_bus, win_path));
                    } else if app_win_count == 1 && hint_ctx.app_window_count <= 1 {
                        sole_window_in_app.push((win_bus, win_path));
                    }
                }
            } else if !win_name.is_empty() && win_name == window_id {
                exact_title_only.push((win_bus, win_path));
            }
        }
    }

    let (target_bus, target_path) = if let Some(target) = exact_ref {
        target
    } else if !exact_app_and_title.is_empty() {
        select_unique_atspi_candidate(exact_app_and_title, window_id)?
    } else if !saw_matching_app && !exact_title_only.is_empty() {
        select_unique_atspi_candidate(exact_title_only, window_id)?
    } else if !unique_untitled_in_app.is_empty() {
        select_unique_atspi_candidate(unique_untitled_in_app, window_id)?
    } else if !sole_window_in_app.is_empty() {
        select_unique_atspi_candidate(sole_window_in_app, window_id)?
    } else {
        return Err(DesktopError::WindowNotFound {
            window_id: window_id.to_owned(),
        });
    };

    let mut remaining = max_nodes;
    let Some(root) = walk_atspi_node(
        runner,
        ax_tool,
        &a11y_addr,
        &target_bus,
        &target_path,
        0,
        max_depth,
        &mut remaining,
    )?
    else {
        return Ok(Vec::new());
    };
    Ok(vec![root])
}

/// Perform a real AT-SPI2 D-Bus action (`org.a11y.atspi.Action.DoAction`,
/// `org.a11y.atspi.EditableText.SetTextContents`, or `InsertText`), failing closed on invalid
/// refs, password nodes, unsupported actions, or `false` return values (`CS-34`, `R19`).
pub(super) fn perform_atspi_ax_action<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    ax_ref: &str,
    action: &str,
    payload: Option<&str>,
) -> Result<(), DesktopError> {
    let (bus_name, object_path) = parse_atspi_ax_ref(ax_ref)?;
    let a11y_addr = resolve_atspi_bus_address(runner, ax_tool)?;

    // Defense in depth: inspect live role before acting and refuse password fields fail-closed.
    let role_name = call_get_role_name(runner, ax_tool, &a11y_addr, &bus_name, &object_path)?;
    if map_atspi_role(&role_name).is_password() {
        return Err(DesktopError::SecureInputBlocked {
            operation: "perform_ax_action".to_owned(),
            reason: format!("AT-SPI2 node `{ax_ref}` has protected password role `{role_name}`"),
        });
    }

    let normalized = action.trim();
    match normalized {
        "press" | "click" => {
            let actions = call_get_actions(runner, ax_tool, &a11y_addr, &bus_name, &object_path)?;
            if actions.is_empty() {
                return Err(DesktopError::Backend(format!(
                    "AT-SPI2 node `{ax_ref}` exposes zero actions"
                )));
            }
            let index = actions
                .iter()
                .position(|name| {
                    let lower = name.trim().to_ascii_lowercase();
                    matches!(lower.as_str(), "click" | "press" | "activate")
                })
                .unwrap_or(0);
            call_do_action(runner, ax_tool, &a11y_addr, &bus_name, &object_path, index)
        }
        "set_value" => {
            let val = payload.ok_or_else(|| {
                DesktopError::Backend("AT-SPI2 `set_value` requires a text payload".to_owned())
            })?;
            call_set_text_contents(runner, ax_tool, &a11y_addr, &bus_name, &object_path, val)
        }
        "type" => {
            let val = payload.ok_or_else(|| {
                DesktopError::Backend("AT-SPI2 `type` requires a text payload".to_owned())
            })?;
            call_insert_text(runner, ax_tool, &a11y_addr, &bus_name, &object_path, val)
        }
        other if !other.is_empty() => {
            let actions = call_get_actions(runner, ax_tool, &a11y_addr, &bus_name, &object_path)?;
            let index = actions
                .iter()
                .position(|name| name.eq_ignore_ascii_case(other))
                .ok_or_else(|| {
                    DesktopError::Backend(format!(
                        "AT-SPI2 node `{ax_ref}` does not expose action `{other}`"
                    ))
                })?;
            call_do_action(runner, ax_tool, &a11y_addr, &bus_name, &object_path, index)
        }
        _ => Err(DesktopError::Backend(
            "AT-SPI2 action name must not be empty".to_owned(),
        )),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal bounded recursive AT-SPI2 walker"
)]
fn walk_atspi_node<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    bus_name: &str,
    object_path: &str,
    depth: usize,
    max_depth: usize,
    remaining: &mut usize,
) -> Result<Option<AxNode>, DesktopError> {
    if depth > max_depth || *remaining == 0 {
        return Ok(None);
    }
    *remaining = remaining.saturating_sub(1);

    let native_role = call_get_role_name(runner, ax_tool, a11y_addr, bus_name, object_path)?;
    let role = map_atspi_role(&native_role);
    let is_secure = role.is_password();
    let title = call_get_name(runner, ax_tool, a11y_addr, bus_name, object_path)?;
    let (state_low, _) = call_get_state(runner, ax_tool, a11y_addr, bus_name, object_path)?;
    let enabled = (state_low & ATSPI_STATE_ENABLED_BIT) != 0;
    let focused = (state_low & ATSPI_STATE_FOCUSED_BIT) != 0;
    let selected = if (state_low & ATSPI_STATE_CHECKED_BIT) != 0
        || (state_low & ATSPI_STATE_SELECTED_BIT) != 0
    {
        Some(true)
    } else {
        None
    };
    let actions =
        call_get_actions(runner, ax_tool, a11y_addr, bus_name, object_path).unwrap_or_default();

    let mut children = Vec::new();
    if depth < max_depth && *remaining > 0 {
        let child_refs = call_get_children(runner, ax_tool, a11y_addr, bus_name, object_path)?;
        for (child_bus, child_path) in child_refs {
            if *remaining == 0 {
                break;
            }
            if let Some(child_node) = walk_atspi_node(
                runner,
                ax_tool,
                a11y_addr,
                &child_bus,
                &child_path,
                depth.saturating_add(1),
                max_depth,
                remaining,
            )? {
                children.push(child_node);
            }
        }
    }

    Ok(Some(AxNode {
        ax_ref: format_atspi_ax_ref(bus_name, object_path),
        role,
        native_role,
        title,
        // Never query or retain password/credential field text (`R19`).
        value: None,
        description: None,
        enabled,
        focused,
        selected,
        is_secure,
        bounds: None,
        actions,
        children,
    }))
}

fn call_get_children<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
) -> Result<Vec<(String, String)>, DesktopError> {
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        ATSPI_ACCESSIBLE_IFACE,
        "GetChildren",
        &[],
        &[],
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    parse_dbus_children(ax_tool, &out.stdout_utf8()?)
}

fn call_get_role_name<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
) -> Result<String, DesktopError> {
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        ATSPI_ACCESSIBLE_IFACE,
        "GetRoleName",
        &[],
        &[],
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    parse_dbus_string(ax_tool, &out.stdout_utf8()?)
}

fn call_get_name<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
) -> Result<Option<String>, DesktopError> {
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        DBUS_PROPS_IFACE,
        "Get",
        &["ss", ATSPI_ACCESSIBLE_IFACE, "Name"],
        &[
            format_gvariant_string(ATSPI_ACCESSIBLE_IFACE),
            format_gvariant_string("Name"),
        ],
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    let name = parse_dbus_variant_string(ax_tool, &out.stdout_utf8()?)?;
    Ok((!name.is_empty()).then_some(name))
}

fn call_get_state<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
) -> Result<(u32, u32), DesktopError> {
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        ATSPI_ACCESSIBLE_IFACE,
        "GetState",
        &[],
        &[],
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    parse_dbus_state(ax_tool, &out.stdout_utf8()?)
}

fn call_get_actions<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
) -> Result<Vec<String>, DesktopError> {
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        ATSPI_ACTION_IFACE,
        "GetActions",
        &[],
        &[],
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    parse_dbus_actions(ax_tool, &out.stdout_utf8()?)
}

fn call_do_action<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
    index: usize,
) -> Result<(), DesktopError> {
    let idx_i32 = i32::try_from(index)
        .map_err(|_| DesktopError::Backend("AT-SPI2 action index out of i32 bounds".to_owned()))?;
    let idx_str = idx_i32.to_string();
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        ATSPI_ACTION_IFACE,
        "DoAction",
        &["i", &idx_str],
        std::slice::from_ref(&idx_str),
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    if !parse_dbus_bool(ax_tool, &out.stdout_utf8()?)? {
        return Err(DesktopError::Backend(format!(
            "AT-SPI2 DoAction({idx_i32}) on `{dest}:{path}` returned false"
        )));
    }
    Ok(())
}

fn call_set_text_contents<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
    value: &str,
) -> Result<(), DesktopError> {
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        ATSPI_EDITABLE_TEXT_IFACE,
        "SetTextContents",
        &["s", value],
        &[format_gvariant_string(value)],
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    if !parse_dbus_bool(ax_tool, &out.stdout_utf8()?)? {
        return Err(DesktopError::Backend(format!(
            "AT-SPI2 SetTextContents on `{dest}:{path}` returned false"
        )));
    }
    Ok(())
}

fn call_insert_text<R: CommandRunner>(
    runner: &R,
    ax_tool: LinuxAxTool,
    a11y_addr: &str,
    dest: &str,
    path: &str,
    value: &str,
) -> Result<(), DesktopError> {
    let char_len = i32::try_from(value.chars().count())
        .map_err(|_| DesktopError::Backend("AT-SPI2 text length overflowed i32".to_owned()))?;
    let len_str = char_len.to_string();
    let spec = build_atspi_call_command(
        AtspiCallContext {
            ax_tool,
            a11y_addr,
            dest,
            object_path: path,
        },
        ATSPI_EDITABLE_TEXT_IFACE,
        "InsertText",
        &["isi", "0", value, &len_str],
        &[
            "0".to_owned(),
            format_gvariant_string(value),
            len_str.clone(),
        ],
    );
    let out = runner.run(&spec)?;
    out.ensure_success(&spec.program)?;
    if !parse_dbus_bool(ax_tool, &out.stdout_utf8()?)? {
        return Err(DesktopError::Backend(format!(
            "AT-SPI2 InsertText on `{dest}:{path}` returned false"
        )));
    }
    Ok(())
}
