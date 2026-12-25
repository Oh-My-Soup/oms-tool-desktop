//! macOS JXA/AppleScript builders and output parsers (`lsappinfo`, AX JSON, menu bar JSON).

use serde::Deserialize;

use crate::{
    apps::{
        DesktopApp, MAX_APP_LIST_ENTRIES, MAX_MENU_DEPTH, MAX_MENU_ITEMS, MenuBarItem,
        MenuBarSnapshot,
    },
    coords::DisplayMappedPoint,
    keys::{GestureSpec, KeyName, MouseButton, ParsedKeychord},
    types::{AxBounds, AxNode, AxRole, DesktopError},
};

pub(super) fn build_macos_gesture_jxa(
    gesture: &GestureSpec,
    mapped_start: DisplayMappedPoint,
    mapped_end: Option<DisplayMappedPoint>,
) -> String {
    let sx = mapped_start.logical_x;
    let sy = mapped_start.logical_y;
    match gesture {
        GestureSpec::Move { .. } => format!(
            "ObjC.import('CoreGraphics'); \
             const pt = $.CGPointMake({sx:.2}, {sy:.2}); \
             const ev = $.CGEventCreateMouseEvent($(), $.kCGEventMouseMoved, pt, $.kCGMouseButtonLeft); \
             $.CGEventPost($.kCGHIDEventTap, ev);"
        ),
        GestureSpec::Click { button, .. } => {
            let (down, up, btn) = macos_button_constants(*button);
            format!(
                "ObjC.import('CoreGraphics'); \
                 const pt = $.CGPointMake({sx:.2}, {sy:.2}); \
                 $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent($(), {down}, pt, {btn})); \
                 $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent($(), {up}, pt, {btn}));"
            )
        }
        GestureSpec::DoubleClick { button, .. } => {
            let (down, up, btn) = macos_button_constants(*button);
            format!(
                "ObjC.import('CoreGraphics'); \
                 const pt = $.CGPointMake({sx:.2}, {sy:.2}); \
                 for (let c = 1; c <= 2; c++) {{ \
                   const d = $.CGEventCreateMouseEvent($(), {down}, pt, {btn}); \
                   $.CGEventSetIntegerValueField(d, $.kCGMouseEventClickState, c); \
                   $.CGEventPost($.kCGHIDEventTap, d); \
                   const u = $.CGEventCreateMouseEvent($(), {up}, pt, {btn}); \
                   $.CGEventSetIntegerValueField(u, $.kCGMouseEventClickState, c); \
                   $.CGEventPost($.kCGHIDEventTap, u); \
                 }}"
            )
        }
        GestureSpec::Drag { button, .. } => {
            let end = mapped_end.unwrap_or(mapped_start);
            let ex = end.logical_x;
            let ey = end.logical_y;
            let (down, up, btn) = macos_button_constants(*button);
            format!(
                "ObjC.import('CoreGraphics'); \
                 const p0 = $.CGPointMake({sx:.2}, {sy:.2}); \
                 const p1 = $.CGPointMake({ex:.2}, {ey:.2}); \
                 $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent($(), {down}, p0, {btn})); \
                 $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent($(), $.kCGEventLeftMouseDragged, p1, {btn})); \
                 $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent($(), {up}, p1, {btn}));"
            )
        }
        GestureSpec::Scroll {
            delta_x, delta_y, ..
        } => format!(
            "ObjC.import('CoreGraphics'); \
             const pt = $.CGPointMake({sx:.2}, {sy:.2}); \
             $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent($(), $.kCGEventMouseMoved, pt, $.kCGMouseButtonLeft)); \
             const ev = $.CGEventCreateScrollWheelEvent($(), $.kCGScrollEventUnitLine, 2, {delta_y}, {delta_x}); \
             $.CGEventPost($.kCGHIDEventTap, ev);"
        ),
    }
}

const fn macos_button_constants(button: MouseButton) -> (&'static str, &'static str, &'static str) {
    match button {
        MouseButton::Left => (
            "$.kCGEventLeftMouseDown",
            "$.kCGEventLeftMouseUp",
            "$.kCGMouseButtonLeft",
        ),
        MouseButton::Right => (
            "$.kCGEventRightMouseDown",
            "$.kCGEventRightMouseUp",
            "$.kCGMouseButtonRight",
        ),
        MouseButton::Middle => (
            "$.kCGEventOtherMouseDown",
            "$.kCGEventOtherMouseUp",
            "$.kCGMouseButtonCenter",
        ),
    }
}

pub(super) fn build_macos_keychord_applescript(chord: &ParsedKeychord) -> String {
    let mut mods = Vec::new();
    if chord.modifiers.meta {
        mods.push("command down");
    }
    if chord.modifiers.ctrl {
        mods.push("control down");
    }
    if chord.modifiers.alt {
        mods.push("option down");
    }
    if chord.modifiers.shift {
        mods.push("shift down");
    }
    let using_clause = if mods.is_empty() {
        String::new()
    } else {
        format!(" using {{{}}}", mods.join(", "))
    };

    let primary = chord
        .keys
        .iter()
        .rev()
        .find(|key| !key.is_modifier())
        .copied();
    match primary {
        Some(KeyName::Enter) => {
            format!("tell application \"System Events\" to key code 36{using_clause}")
        }
        Some(KeyName::Escape) => {
            format!("tell application \"System Events\" to key code 53{using_clause}")
        }
        Some(KeyName::Tab) => {
            format!("tell application \"System Events\" to key code 48{using_clause}")
        }
        Some(KeyName::Space) => {
            format!("tell application \"System Events\" to key code 49{using_clause}")
        }
        Some(KeyName::Backspace) => {
            format!("tell application \"System Events\" to key code 51{using_clause}")
        }
        Some(KeyName::Delete) => {
            format!("tell application \"System Events\" to key code 117{using_clause}")
        }
        Some(KeyName::Up) => {
            format!("tell application \"System Events\" to key code 126{using_clause}")
        }
        Some(KeyName::Down) => {
            format!("tell application \"System Events\" to key code 125{using_clause}")
        }
        Some(KeyName::Left) => {
            format!("tell application \"System Events\" to key code 123{using_clause}")
        }
        Some(KeyName::Right) => {
            format!("tell application \"System Events\" to key code 124{using_clause}")
        }
        Some(KeyName::Char(ch)) if ch.is_ascii_alphanumeric() => {
            format!("tell application \"System Events\" to keystroke \"{ch}\"{using_clause}")
        }
        _ => format!("tell application \"System Events\" to key code 36{using_clause}"),
    }
}

#[derive(Deserialize)]
struct RawMacAxNode {
    #[serde(default)]
    ax_ref: Option<String>,
    role: String,
    #[serde(default)]
    subrole: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    focused: bool,
    #[serde(default)]
    selected: Option<bool>,
    #[serde(default)]
    is_secure: bool,
    #[serde(default)]
    bounds: Option<AxBounds>,
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    children: Vec<RawMacAxNode>,
}

const fn default_true() -> bool {
    true
}

/// Parse bounded macOS JXA AX JSON output into [`AxNode`] trees, enforcing `max_depth`,
/// `max_nodes`, and `AXSecureTextField` redaction (`CS-37`, `R19`).
pub fn parse_macos_ax_json(
    stdout: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Vec<AxNode>, DesktopError> {
    fn convert(
        raw: RawMacAxNode,
        depth: usize,
        max_depth: usize,
        remaining: &mut usize,
        next_id: &mut u64,
    ) -> Option<AxNode> {
        if depth > max_depth || *remaining == 0 {
            return None;
        }
        *remaining = remaining.saturating_sub(1);
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        let is_secure_subrole = raw
            .subrole
            .as_deref()
            .is_some_and(|sub| sub.eq_ignore_ascii_case("AXSecureTextField"));
        let role = if is_secure_subrole {
            AxRole::PasswordText
        } else {
            map_macos_ax_role(&raw.role)
        };
        let is_secure = raw.is_secure || is_secure_subrole || role.is_password();
        let safe_value = if is_secure { None } else { raw.value };

        let mut children = Vec::new();
        if depth < max_depth {
            for child in raw.children {
                if let Some(node) = convert(
                    child,
                    depth.saturating_add(1),
                    max_depth,
                    remaining,
                    next_id,
                ) {
                    children.push(node);
                }
            }
        }

        Some(AxNode {
            ax_ref: raw.ax_ref.unwrap_or_else(|| format!("ax-{id}")),
            role,
            native_role: raw.role,
            title: raw.title,
            value: safe_value,
            description: raw.description,
            enabled: raw.enabled,
            focused: raw.focused,
            selected: raw.selected,
            is_secure,
            bounds: raw.bounds,
            actions: raw.actions,
            children,
        })
    }

    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: Vec<RawMacAxNode> = serde_json::from_str(trimmed)
        .map_err(|err| DesktopError::Backend(format!("failed to parse macOS AX JSON: {err}")))?;
    let mut remaining = max_nodes;
    let mut next_id = 1u64;
    let mut roots = Vec::new();
    for raw in parsed {
        if let Some(node) = convert(raw, 0, max_depth, &mut remaining, &mut next_id) {
            roots.push(node);
        }
    }
    Ok(roots)
}

fn map_macos_ax_role(role: &str) -> AxRole {
    match role.trim() {
        "AXWindow" => AxRole::Window,
        "AXSheet" | "AXDialog" => AxRole::Dialog,
        "AXButton" => AxRole::Button,
        "AXCheckBox" => AxRole::CheckBox,
        "AXRadioButton" => AxRole::RadioButton,
        "AXTextField" => AxRole::TextField,
        "AXTextArea" => AxRole::TextArea,
        "AXStaticText" => AxRole::StaticText,
        "AXLink" => AxRole::Link,
        "AXMenuBar" => AxRole::MenuBar,
        "AXMenu" => AxRole::Menu,
        "AXMenuItem" | "AXMenuBarItem" => AxRole::MenuItem,
        "AXTabGroup" => AxRole::Tab,
        "AXList" => AxRole::List,
        "AXTable" => AxRole::Table,
        "AXCell" => AxRole::Cell,
        "AXSlider" => AxRole::Slider,
        "AXComboBox" | "AXPopUpButton" => AxRole::ComboBox,
        "AXToolbar" => AxRole::Toolbar,
        "AXGroup" => AxRole::Group,
        other => AxRole::Custom(other.to_owned()),
    }
}

/// Parse `lsappinfo list` stdout into [`DesktopApp`] inventory entries (`CS-37`).
pub fn parse_lsappinfo_list(stdout: &str) -> Vec<DesktopApp> {
    let mut apps = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_bundle: Option<String> = None;
    let mut current_exec: Option<String> = None;
    let mut current_proc_id: Option<u32> = None;

    let flush = |out: &mut Vec<DesktopApp>,
                 name_opt: &mut Option<String>,
                 bundle_opt: &mut Option<String>,
                 exec_opt: &mut Option<String>,
                 proc_opt: &mut Option<u32>| {
        if out.len() >= MAX_APP_LIST_ENTRIES {
            *name_opt = None;
            *bundle_opt = None;
            *exec_opt = None;
            *proc_opt = None;
            return;
        }
        if let Some(name) = name_opt.take() {
            let id = bundle_opt.take().unwrap_or_else(|| name.clone());
            out.push(DesktopApp {
                id,
                name,
                executable: exec_opt.take(),
                running: true,
                pid: proc_opt.take(),
            });
        }
    };

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((num, rest)) = trimmed.split_once(')') {
            if !num.is_empty() && num.bytes().all(|byte| byte.is_ascii_digit()) {
                flush(
                    &mut apps,
                    &mut current_name,
                    &mut current_bundle,
                    &mut current_exec,
                    &mut current_proc_id,
                );
                if let Some(quoted) = extract_quoted_value(rest) {
                    current_name = Some(quoted);
                }
                continue;
            }
        }
        if let Some(val) = trimmed.strip_prefix("bundleID=") {
            current_bundle = extract_quoted_value(val).or_else(|| Some(val.trim().to_owned()));
        } else if let Some(val) = trimmed.strip_prefix("executable path=") {
            current_exec = extract_quoted_value(val).or_else(|| Some(val.trim().to_owned()));
        } else if let Some(val) = trimmed.strip_prefix("pid =") {
            let digits = val
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(',');
            current_proc_id = digits.parse::<u32>().ok();
        }
    }
    flush(
        &mut apps,
        &mut current_name,
        &mut current_bundle,
        &mut current_exec,
        &mut current_proc_id,
    );
    apps
}

fn extract_quoted_value(raw: &str) -> Option<String> {
    let (_, after_open) = raw.split_once('"')?;
    let (inner, _) = after_open.split_once('"')?;
    (!inner.is_empty()).then(|| inner.to_owned())
}

/// Parse bounded macOS menu bar JSON into [`MenuBarSnapshot`].
pub fn parse_macos_menu_bar_json(stdout: &str) -> Result<MenuBarSnapshot, DesktopError> {
    fn bound_items(
        items: Vec<MenuBarItem>,
        depth: usize,
        remaining: &mut usize,
        truncated: &mut bool,
    ) -> Vec<MenuBarItem> {
        if depth >= MAX_MENU_DEPTH {
            if !items.is_empty() {
                *truncated = true;
            }
            return Vec::new();
        }
        let mut out = Vec::new();
        for mut item in items {
            if *remaining == 0 {
                *truncated = true;
                break;
            }
            *remaining = remaining.saturating_sub(1);
            item.children =
                bound_items(item.children, depth.saturating_add(1), remaining, truncated);
            out.push(item);
        }
        out
    }

    let mut snapshot: MenuBarSnapshot = serde_json::from_str(stdout.trim()).map_err(|err| {
        DesktopError::Backend(format!("failed to parse macOS menu bar JSON: {err}"))
    })?;
    let mut remaining = MAX_MENU_ITEMS;
    let mut truncated = snapshot.truncated;
    snapshot.items = bound_items(snapshot.items, 0, &mut remaining, &mut truncated);
    snapshot.truncated = truncated;
    Ok(snapshot)
}
