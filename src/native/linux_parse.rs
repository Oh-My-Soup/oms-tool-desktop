//! Linux desktop output parsers (`xrandr`, `wlr-randr`, `swaymsg`, `wmctrl`, AT-SPI2 JSON, `ps`)
//! and input command encoders (`xdotool`, `wtype`, `ydotool`).

use serde::Deserialize;

use crate::{
    apps::{DesktopApp, MAX_APP_LIST_ENTRIES},
    keys::{KeyName, MouseButton, ParsedKeychord},
    native::{linux::LinuxDisplayServer, runner::CommandRunner},
    types::{AxBounds, AxNode, AxRole, DesktopDisplay, DesktopError, DesktopWindow},
};

pub(super) fn select_display_by_id_or_primary(
    displays: Vec<DesktopDisplay>,
    display_id: Option<&str>,
    platform_label: &str,
) -> Result<DesktopDisplay, DesktopError> {
    match display_id {
        Some(id) => displays
            .into_iter()
            .find(|disp| disp.id == id)
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: format!("{platform_label} display `{id}` not found"),
            }),
        None => displays
            .iter()
            .find(|disp| disp.is_primary)
            .or_else(|| displays.first())
            .cloned()
            .ok_or_else(|| DesktopError::Backend(format!("no {platform_label} displays reported"))),
    }
}

pub(super) fn detect_linux_display_server<R: CommandRunner>(
    runner: &R,
) -> Result<LinuxDisplayServer, DesktopError> {
    if let Some(session_type) = runner.env_var("XDG_SESSION_TYPE") {
        if session_type.eq_ignore_ascii_case("wayland") {
            return Ok(LinuxDisplayServer::Wayland);
        }
        if session_type.eq_ignore_ascii_case("x11") {
            return Ok(LinuxDisplayServer::X11);
        }
    }
    if runner.env_var("WAYLAND_DISPLAY").is_some() {
        return Ok(LinuxDisplayServer::Wayland);
    }
    if runner.env_var("DISPLAY").is_some() {
        return Ok(LinuxDisplayServer::X11);
    }
    Err(DesktopError::Backend(
        "no active Linux desktop session detected (set $WAYLAND_DISPLAY or $DISPLAY)".to_owned(),
    ))
}

pub(super) fn select_first_tool<R: CommandRunner, T: Copy>(
    runner: &R,
    candidates: &[(&str, T)],
) -> Option<T> {
    candidates
        .iter()
        .find(|(program, _)| runner.which(program).is_some())
        .map(|(_, tool)| *tool)
}

pub(super) fn first_present<R: CommandRunner>(runner: &R, candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .find(|program| runner.which(program).is_some())
        .map(|program| (*program).to_owned())
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "clamped desktop pixel coordinates fit within i64"
)]
pub(super) fn format_int_coord(value: f64) -> String {
    (value.round() as i64).to_string()
}

pub(super) const fn ydotool_button_code(button: MouseButton) -> &'static str {
    match button {
        MouseButton::Left => "0xC0",
        MouseButton::Right => "0xC1",
        MouseButton::Middle => "0xC2",
    }
}

pub(super) const fn ydotool_button_down(button: MouseButton) -> &'static str {
    match button {
        MouseButton::Left => "0x40",
        MouseButton::Right => "0x41",
        MouseButton::Middle => "0x42",
    }
}

pub(super) const fn ydotool_button_up(button: MouseButton) -> &'static str {
    match button {
        MouseButton::Left => "0x80",
        MouseButton::Right => "0x81",
        MouseButton::Middle => "0x82",
    }
}

pub(super) const fn xdotool_button_num(button: MouseButton) -> &'static str {
    match button {
        MouseButton::Left => "1",
        MouseButton::Middle => "2",
        MouseButton::Right => "3",
    }
}

pub(super) fn format_xdotool_chord(chord: &ParsedKeychord) -> String {
    chord
        .keys
        .iter()
        .map(|key| match key {
            KeyName::Ctrl => "ctrl".to_owned(),
            KeyName::Alt => "alt".to_owned(),
            KeyName::Shift => "shift".to_owned(),
            KeyName::Meta => "super".to_owned(),
            KeyName::Enter => "Return".to_owned(),
            KeyName::Escape => "Escape".to_owned(),
            KeyName::Tab => "Tab".to_owned(),
            KeyName::Space => "space".to_owned(),
            KeyName::Backspace => "BackSpace".to_owned(),
            KeyName::Delete => "Delete".to_owned(),
            KeyName::Insert => "Insert".to_owned(),
            KeyName::Home => "Home".to_owned(),
            KeyName::End => "End".to_owned(),
            KeyName::PageUp => "Page_Up".to_owned(),
            KeyName::PageDown => "Page_Down".to_owned(),
            KeyName::Up => "Up".to_owned(),
            KeyName::Down => "Down".to_owned(),
            KeyName::Left => "Left".to_owned(),
            KeyName::Right => "Right".to_owned(),
            KeyName::F1 => "F1".to_owned(),
            KeyName::F2 => "F2".to_owned(),
            KeyName::F3 => "F3".to_owned(),
            KeyName::F4 => "F4".to_owned(),
            KeyName::F5 => "F5".to_owned(),
            KeyName::F6 => "F6".to_owned(),
            KeyName::F7 => "F7".to_owned(),
            KeyName::F8 => "F8".to_owned(),
            KeyName::F9 => "F9".to_owned(),
            KeyName::F10 => "F10".to_owned(),
            KeyName::F11 => "F11".to_owned(),
            KeyName::F12 => "F12".to_owned(),
            KeyName::Char(ch) => ch.to_string(),
            other => format!("{other:?}"),
        })
        .collect::<Vec<_>>()
        .join("+")
}

pub(super) fn format_wtype_chord_args(chord: &ParsedKeychord) -> Vec<String> {
    let mut args = Vec::new();
    let mut held_mods = Vec::new();
    for key in &chord.keys {
        match key {
            KeyName::Ctrl => {
                args.push("-M".to_owned());
                args.push("ctrl".to_owned());
                held_mods.push("ctrl");
            }
            KeyName::Alt => {
                args.push("-M".to_owned());
                args.push("alt".to_owned());
                held_mods.push("alt");
            }
            KeyName::Shift => {
                args.push("-M".to_owned());
                args.push("shift".to_owned());
                held_mods.push("shift");
            }
            KeyName::Meta => {
                args.push("-M".to_owned());
                args.push("logo".to_owned());
                held_mods.push("logo");
            }
            KeyName::Enter => {
                args.push("-k".to_owned());
                args.push("Return".to_owned());
            }
            KeyName::Escape => {
                args.push("-k".to_owned());
                args.push("Escape".to_owned());
            }
            KeyName::Tab => {
                args.push("-k".to_owned());
                args.push("Tab".to_owned());
            }
            KeyName::Char(ch) => {
                args.push("-k".to_owned());
                args.push(ch.to_string());
            }
            other => {
                args.push("-k".to_owned());
                args.push(format!("{other:?}"));
            }
        }
    }
    for modifier in held_mods.into_iter().rev() {
        args.push("-m".to_owned());
        args.push(modifier.to_owned());
    }
    args
}

pub(super) fn format_ydotool_chord_args(chord: &ParsedKeychord) -> Vec<String> {
    let codes: Vec<u16> = chord.keys.iter().map(|key| evdev_keycode(*key)).collect();
    let mut out = Vec::with_capacity(codes.len().saturating_mul(2));
    for &code in &codes {
        out.push(format!("{code}:1"));
    }
    for &code in codes.iter().rev() {
        out.push(format!("{code}:0"));
    }
    out
}

const fn evdev_keycode(key: KeyName) -> u16 {
    match key {
        KeyName::Ctrl => 29,
        KeyName::Shift => 42,
        KeyName::Alt => 56,
        KeyName::Meta => 125,
        KeyName::Escape => 1,
        KeyName::Tab => 15,
        KeyName::Space => 57,
        KeyName::Backspace => 14,
        KeyName::Delete => 111,
        KeyName::Char('a') => 30,
        KeyName::Char('c') => 46,
        KeyName::Char('p') => 25,
        KeyName::Char('v') => 47,
        KeyName::Char('x') => 45,
        _ => 28,
    }
}

/// Parse `xrandr --query` stdout into [`DesktopDisplay`] entries.
pub fn parse_xrandr_outputs(stdout: &str) -> Vec<DesktopDisplay> {
    let mut displays = Vec::new();
    for line in stdout.lines() {
        let mut tokens = line.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        if tokens.next() != Some("connected") {
            continue;
        }
        let mut is_primary = false;
        let mut geom_token: Option<&str> = None;
        for token in tokens {
            if token == "primary" {
                is_primary = true;
            } else if token.contains('x') && token.contains('+') {
                geom_token = Some(token);
                break;
            }
        }
        let Some(geom) = geom_token else {
            continue;
        };
        let Some((wh, rest)) = geom.split_once('+') else {
            continue;
        };
        let Some((width_str, height_str)) = wh.split_once('x') else {
            continue;
        };
        let Some((x_str, y_str)) = rest.split_once('+') else {
            continue;
        };
        let (Ok(width), Ok(height), Ok(origin_x), Ok(origin_y)) = (
            width_str.parse::<u32>(),
            height_str.parse::<u32>(),
            x_str.parse::<i32>(),
            y_str.parse::<i32>(),
        ) else {
            continue;
        };
        if width == 0 || height == 0 {
            continue;
        }
        displays.push(DesktopDisplay {
            id: name.to_owned(),
            name: name.to_owned(),
            x: origin_x,
            y: origin_y,
            width,
            height,
            scale: 1.0,
            pixel_x: u32::try_from(origin_x.max(0)).unwrap_or(0),
            pixel_y: u32::try_from(origin_y.max(0)).unwrap_or(0),
            pixel_width: width,
            pixel_height: height,
            is_primary,
        });
    }
    let has_primary = displays.iter().any(|disp| disp.is_primary);
    if !has_primary {
        if let Some(first) = displays.first_mut() {
            first.is_primary = true;
        }
    }
    displays
}

/// Parse `wlr-randr` stdout into [`DesktopDisplay`] entries.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "positive scale and dimensions are clamped to >= 1 and u32 bounds"
)]
pub fn parse_wlr_randr_outputs(stdout: &str) -> Vec<DesktopDisplay> {
    let mut displays = Vec::new();
    let mut current_id: Option<String> = None;
    let mut pixel_w = 0u32;
    let mut pixel_h = 0u32;
    let mut pos_x = 0i32;
    let mut pos_y = 0i32;
    let mut scale = 1.0f64;

    let flush = |out: &mut Vec<DesktopDisplay>,
                 id_opt: &mut Option<String>,
                 pw: &mut u32,
                 ph: &mut u32,
                 px: &mut i32,
                 py: &mut i32,
                 sc: &mut f64| {
        if let Some(id) = id_opt.take() {
            if *pw > 0 && *ph > 0 {
                let effective_scale = if sc.is_finite() && *sc > 0.0 {
                    *sc
                } else {
                    1.0
                };
                let logical_w = (f64::from(*pw) / effective_scale)
                    .round()
                    .clamp(1.0, f64::from(u32::MAX)) as u32;
                let logical_h = (f64::from(*ph) / effective_scale)
                    .round()
                    .clamp(1.0, f64::from(u32::MAX)) as u32;
                let is_primary = out.is_empty();
                out.push(DesktopDisplay {
                    id: id.clone(),
                    name: id,
                    x: *px,
                    y: *py,
                    width: logical_w,
                    height: logical_h,
                    scale: effective_scale,
                    pixel_x: u32::try_from((*px).max(0)).unwrap_or(0),
                    pixel_y: u32::try_from((*py).max(0)).unwrap_or(0),
                    pixel_width: *pw,
                    pixel_height: *ph,
                    is_primary,
                });
            }
        }
        *pw = 0;
        *ph = 0;
        *px = 0;
        *py = 0;
        *sc = 1.0;
    };

    for line in stdout.lines() {
        if !line.starts_with(char::is_whitespace) && !line.trim().is_empty() {
            flush(
                &mut displays,
                &mut current_id,
                &mut pixel_w,
                &mut pixel_h,
                &mut pos_x,
                &mut pos_y,
                &mut scale,
            );
            if let Some(id) = line.split_whitespace().next() {
                current_id = Some(id.to_owned());
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.contains("(current)") {
            if let Some(res) = trimmed.split_whitespace().next() {
                if let Some((w_str, h_str)) = res.split_once('x') {
                    if let (Ok(parsed_w), Ok(parsed_h)) =
                        (w_str.parse::<u32>(), h_str.parse::<u32>())
                    {
                        pixel_w = parsed_w;
                        pixel_h = parsed_h;
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Position:") {
            if let Some((x_str, y_str)) = rest.trim().split_once(',') {
                if let (Ok(parsed_x), Ok(parsed_y)) =
                    (x_str.trim().parse::<i32>(), y_str.trim().parse::<i32>())
                {
                    pos_x = parsed_x;
                    pos_y = parsed_y;
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Scale:") {
            if let Ok(parsed_scale) = rest.trim().parse::<f64>() {
                scale = parsed_scale;
            }
        }
    }
    flush(
        &mut displays,
        &mut current_id,
        &mut pixel_w,
        &mut pixel_h,
        &mut pos_x,
        &mut pos_y,
        &mut scale,
    );
    displays
}

#[derive(Deserialize)]
struct SwayRect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

#[derive(Deserialize)]
struct SwayOutput {
    name: String,
    #[serde(default)]
    active: bool,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    scale: Option<f64>,
    rect: SwayRect,
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped positive display pixel dimensions fit in u32"
)]
pub(super) fn parse_sway_outputs_json(stdout: &str) -> Result<Vec<DesktopDisplay>, DesktopError> {
    let raw: Vec<SwayOutput> = serde_json::from_str(stdout).map_err(|err| {
        DesktopError::Backend(format!("failed to parse swaymsg outputs JSON: {err}"))
    })?;
    let mut out = Vec::new();
    for item in raw {
        if !item.active || item.rect.width == 0 || item.rect.height == 0 {
            continue;
        }
        let scale = item
            .scale
            .filter(|val| val.is_finite() && *val > 0.0)
            .unwrap_or(1.0);
        let pixel_width = (f64::from(item.rect.width) * scale)
            .round()
            .clamp(1.0, f64::from(u32::MAX)) as u32;
        let pixel_height = (f64::from(item.rect.height) * scale)
            .round()
            .clamp(1.0, f64::from(u32::MAX)) as u32;
        out.push(DesktopDisplay {
            id: item.name.clone(),
            name: item.name,
            x: item.rect.x,
            y: item.rect.y,
            width: item.rect.width,
            height: item.rect.height,
            scale,
            pixel_x: u32::try_from(item.rect.x.max(0)).unwrap_or(0),
            pixel_y: u32::try_from(item.rect.y.max(0)).unwrap_or(0),
            pixel_width,
            pixel_height,
            is_primary: item.primary,
        });
    }
    let has_primary = out.iter().any(|disp| disp.is_primary);
    if !has_primary {
        if let Some(first) = out.first_mut() {
            first.is_primary = true;
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct SwayTreeNode {
    id: u64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    app_id: Option<String>,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    focused: bool,
    #[serde(default)]
    rect: Option<SwayRect>,
    #[serde(default)]
    nodes: Vec<SwayTreeNode>,
    #[serde(default)]
    floating_nodes: Vec<SwayTreeNode>,
}

pub(super) fn parse_sway_tree_windows(stdout: &str) -> Result<Vec<DesktopWindow>, DesktopError> {
    fn walk(node: &SwayTreeNode, depth: usize, out: &mut Vec<DesktopWindow>) {
        if depth > 32 || out.len() >= 256 {
            return;
        }
        if let (Some(app_id), Some(rect)) = (&node.app_id, &node.rect) {
            if rect.width > 0 && rect.height > 0 {
                out.push(DesktopWindow {
                    id: node.id.to_string(),
                    title: node.name.clone().unwrap_or_default(),
                    app: app_id.clone(),
                    pid: node.pid,
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                    focused: node.focused,
                });
            }
        }
        for child in &node.nodes {
            walk(child, depth.saturating_add(1), out);
        }
        for child in &node.floating_nodes {
            walk(child, depth.saturating_add(1), out);
        }
    }

    let root: SwayTreeNode = serde_json::from_str(stdout).map_err(|err| {
        DesktopError::Backend(format!("failed to parse swaymsg tree JSON: {err}"))
    })?;
    let mut windows = Vec::new();
    walk(&root, 0, &mut windows);
    Ok(windows)
}

/// Parse `wmctrl -lpG` lines into [`DesktopWindow`] entries.
pub fn parse_wmctrl_windows(stdout: &str, active_window_id: Option<u64>) -> Vec<DesktopWindow> {
    let mut windows = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 8 {
            continue;
        }
        let Some(&win_id) = parts.first() else {
            continue;
        };
        let parsed_hex = win_id
            .strip_prefix("0x")
            .or_else(|| win_id.strip_prefix("0X"))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok());
        let pid = parts.get(2).and_then(|val| val.parse::<u32>().ok());
        let (Some(win_x), Some(win_y), Some(width), Some(height)) = (
            parts.get(3).and_then(|val| val.parse::<i32>().ok()),
            parts.get(4).and_then(|val| val.parse::<i32>().ok()),
            parts.get(5).and_then(|val| val.parse::<u32>().ok()),
            parts.get(6).and_then(|val| val.parse::<u32>().ok()),
        ) else {
            continue;
        };
        let title = parts.get(8..).map_or_default(|slice| slice.join(" "));
        let app = parts.get(7).copied().unwrap_or("x11-app").to_owned();
        let focused = active_window_id.is_some() && parsed_hex == active_window_id;
        windows.push(DesktopWindow {
            id: win_id.to_owned(),
            title,
            app,
            pid,
            x: win_x,
            y: win_y,
            width,
            height,
            focused,
        });
    }
    windows
}

#[derive(Deserialize)]
struct RawAtSpiNode {
    #[serde(default)]
    ax_ref: Option<String>,
    role: String,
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
    children: Vec<RawAtSpiNode>,
}

const fn default_true() -> bool {
    true
}

/// Parse bounded AT-SPI2 JSON output into [`AxNode`] trees, enforcing `max_depth`, `max_nodes`,
/// and secure/password field redaction (`CS-37`, `R19`).
pub fn parse_atspi_ax_json(
    stdout: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Vec<AxNode>, DesktopError> {
    fn convert(
        raw: RawAtSpiNode,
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
        let role = map_atspi_role(&raw.role);
        let is_secure = raw.is_secure || role.is_password();
        let safe_value = if is_secure { None } else { raw.value };

        let mut children = Vec::new();
        if depth < max_depth {
            for child in raw.children {
                if let Some(converted) = convert(
                    child,
                    depth.saturating_add(1),
                    max_depth,
                    remaining,
                    next_id,
                ) {
                    children.push(converted);
                }
            }
        }

        Some(AxNode {
            ax_ref: raw.ax_ref.unwrap_or_else(|| format!("atspi-{id}")),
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
    let parsed: Vec<RawAtSpiNode> = serde_json::from_str(trimmed).map_err(|err| {
        DesktopError::Backend(format!("failed to parse Linux AT-SPI2 AX JSON: {err}"))
    })?;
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

fn map_atspi_role(role: &str) -> AxRole {
    match role.trim().to_ascii_lowercase().as_str() {
        "frame" | "window" => AxRole::Window,
        "dialog" => AxRole::Dialog,
        "modal-dialog" | "modal_dialog" => AxRole::ModalDialog,
        "alert" => AxRole::Alert,
        "push-button" | "button" => AxRole::Button,
        "check-box" | "checkbox" => AxRole::CheckBox,
        "radio-button" | "radio" => AxRole::RadioButton,
        "entry" | "text" | "textfield" => AxRole::TextField,
        "terminal" | "textarea" => AxRole::TextArea,
        "password-text" | "password_text" => AxRole::PasswordText,
        "label" | "static" => AxRole::StaticText,
        "heading" => AxRole::Heading,
        "link" => AxRole::Link,
        "menu-bar" | "menubar" => AxRole::MenuBar,
        "menu" => AxRole::Menu,
        "menu-item" | "menuitem" => AxRole::MenuItem,
        "page-tab" | "tab" => AxRole::Tab,
        "list" => AxRole::List,
        "list-item" | "listitem" => AxRole::ListItem,
        "table" => AxRole::Table,
        "table-cell" | "cell" => AxRole::Cell,
        "slider" => AxRole::Slider,
        "combo-box" | "combobox" => AxRole::ComboBox,
        "tool-bar" | "toolbar" => AxRole::Toolbar,
        "panel" | "group" => AxRole::Group,
        other => AxRole::Custom(other.to_owned()),
    }
}

pub(super) fn parse_linux_ps_apps(stdout: &str) -> Vec<DesktopApp> {
    let mut apps = Vec::new();
    for line in stdout.lines() {
        if apps.len() >= MAX_APP_LIST_ENTRIES {
            break;
        }
        let mut parts = line.split_whitespace();
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let Some(comm) = parts.next() else {
            continue;
        };
        apps.push(DesktopApp {
            id: comm.to_owned(),
            name: comm.to_owned(),
            executable: Some(comm.to_owned()),
            running: true,
            pid: Some(pid),
        });
    }
    apps
}
