//! Linux desktop output parsers (`xrandr`, `wlr-randr`, `swaymsg`, `wmctrl -lpGx`, `ps`)
//! and fail-closed input command encoders (`xdotool`, `wtype`, `ydotool`).

use serde::Deserialize;

use crate::{
    apps::{DesktopApp, MAX_APP_LIST_ENTRIES},
    keys::{KeyName, MouseButton, ParsedKeychord},
    native::{linux::LinuxDisplayServer, runner::CommandRunner},
    types::{AxRole, DesktopDisplay, DesktopError, DesktopWindow},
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

fn xkb_keysym_name(key: KeyName) -> Result<String, DesktopError> {
    match key {
        KeyName::Enter => Ok("Return".to_owned()),
        KeyName::Escape => Ok("Escape".to_owned()),
        KeyName::Tab => Ok("Tab".to_owned()),
        KeyName::Space => Ok("space".to_owned()),
        KeyName::Backspace => Ok("BackSpace".to_owned()),
        KeyName::Delete => Ok("Delete".to_owned()),
        KeyName::Insert => Ok("Insert".to_owned()),
        KeyName::Home => Ok("Home".to_owned()),
        KeyName::End => Ok("End".to_owned()),
        KeyName::PageUp => Ok("Page_Up".to_owned()),
        KeyName::PageDown => Ok("Page_Down".to_owned()),
        KeyName::Up => Ok("Up".to_owned()),
        KeyName::Down => Ok("Down".to_owned()),
        KeyName::Left => Ok("Left".to_owned()),
        KeyName::Right => Ok("Right".to_owned()),
        KeyName::CapsLock => Ok("Caps_Lock".to_owned()),
        KeyName::NumLock => Ok("Num_Lock".to_owned()),
        KeyName::PrintScreen => Ok("Print".to_owned()),
        KeyName::F1 => Ok("F1".to_owned()),
        KeyName::F2 => Ok("F2".to_owned()),
        KeyName::F3 => Ok("F3".to_owned()),
        KeyName::F4 => Ok("F4".to_owned()),
        KeyName::F5 => Ok("F5".to_owned()),
        KeyName::F6 => Ok("F6".to_owned()),
        KeyName::F7 => Ok("F7".to_owned()),
        KeyName::F8 => Ok("F8".to_owned()),
        KeyName::F9 => Ok("F9".to_owned()),
        KeyName::F10 => Ok("F10".to_owned()),
        KeyName::F11 => Ok("F11".to_owned()),
        KeyName::F12 => Ok("F12".to_owned()),
        KeyName::F13 => Ok("F13".to_owned()),
        KeyName::F14 => Ok("F14".to_owned()),
        KeyName::F15 => Ok("F15".to_owned()),
        KeyName::F16 => Ok("F16".to_owned()),
        KeyName::F17 => Ok("F17".to_owned()),
        KeyName::F18 => Ok("F18".to_owned()),
        KeyName::F19 => Ok("F19".to_owned()),
        KeyName::F20 => Ok("F20".to_owned()),
        KeyName::F21 => Ok("F21".to_owned()),
        KeyName::F22 => Ok("F22".to_owned()),
        KeyName::F23 => Ok("F23".to_owned()),
        KeyName::F24 => Ok("F24".to_owned()),
        KeyName::Char(ch) if ch.is_ascii_alphanumeric() => Ok(ch.to_string()),
        KeyName::Char('-') => Ok("minus".to_owned()),
        KeyName::Char('=') => Ok("equal".to_owned()),
        KeyName::Char(',') => Ok("comma".to_owned()),
        KeyName::Char('.') => Ok("period".to_owned()),
        KeyName::Char('/') => Ok("slash".to_owned()),
        KeyName::Char('\\') => Ok("backslash".to_owned()),
        KeyName::Char(';') => Ok("semicolon".to_owned()),
        KeyName::Char('\'') => Ok("apostrophe".to_owned()),
        KeyName::Char('`') => Ok("grave".to_owned()),
        KeyName::Char('[') => Ok("bracketleft".to_owned()),
        KeyName::Char(']') => Ok("bracketright".to_owned()),
        other => Err(DesktopError::InvalidKeychord {
            message: format!("unsupported key `{other:?}` for Linux XKB keysym mapping"),
        }),
    }
}

pub(super) fn format_xdotool_chord(chord: &ParsedKeychord) -> Result<String, DesktopError> {
    let mut tokens = Vec::with_capacity(chord.keys.len());
    for &key in &chord.keys {
        let token = match key {
            KeyName::Ctrl => "ctrl".to_owned(),
            KeyName::Alt => "alt".to_owned(),
            KeyName::Shift => "shift".to_owned(),
            KeyName::Meta => "super".to_owned(),
            other => xkb_keysym_name(other)?,
        };
        tokens.push(token);
    }
    Ok(tokens.join("+"))
}

pub(super) fn format_wtype_chord_args(chord: &ParsedKeychord) -> Result<Vec<String>, DesktopError> {
    let mut args = Vec::new();
    let mut held_mods = Vec::new();
    for &key in &chord.keys {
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
            other => {
                let keysym = xkb_keysym_name(other)?;
                args.push("-k".to_owned());
                args.push(keysym);
            }
        }
    }
    for modifier in held_mods.into_iter().rev() {
        args.push("-m".to_owned());
        args.push(modifier.to_owned());
    }
    Ok(args)
}

pub(super) fn format_ydotool_chord_args(
    chord: &ParsedKeychord,
) -> Result<Vec<String>, DesktopError> {
    let mut codes = Vec::with_capacity(chord.keys.len());
    for &key in &chord.keys {
        codes.push(evdev_keycode(key)?);
    }
    let mut out = Vec::with_capacity(codes.len().saturating_mul(2));
    for &code in &codes {
        out.push(format!("{code}:1"));
    }
    for &code in codes.iter().rev() {
        out.push(format!("{code}:0"));
    }
    Ok(out)
}

/// Map a [`KeyName`] to its Linux `<linux/input-event-codes.h>` evdev keycode, failing closed
/// on any unmapped key instead of silently falling back to `KEY_ENTER` (`CS-34`).
fn evdev_keycode(key: KeyName) -> Result<u16, DesktopError> {
    let code = match key {
        KeyName::Escape => 1,
        KeyName::Char('1') => 2,
        KeyName::Char('2') => 3,
        KeyName::Char('3') => 4,
        KeyName::Char('4') => 5,
        KeyName::Char('5') => 6,
        KeyName::Char('6') => 7,
        KeyName::Char('7') => 8,
        KeyName::Char('8') => 9,
        KeyName::Char('9') => 10,
        KeyName::Char('0') => 11,
        KeyName::Char('-') => 12,
        KeyName::Char('=') => 13,
        KeyName::Backspace => 14,
        KeyName::Tab => 15,
        KeyName::Char('q') => 16,
        KeyName::Char('w') => 17,
        KeyName::Char('e') => 18,
        KeyName::Char('r') => 19,
        KeyName::Char('t') => 20,
        KeyName::Char('y') => 21,
        KeyName::Char('u') => 22,
        KeyName::Char('i') => 23,
        KeyName::Char('o') => 24,
        KeyName::Char('p') => 25,
        KeyName::Char('[') => 26,
        KeyName::Char(']') => 27,
        KeyName::Enter => 28,
        KeyName::Ctrl => 29,
        KeyName::Char('a') => 30,
        KeyName::Char('s') => 31,
        KeyName::Char('d') => 32,
        KeyName::Char('f') => 33,
        KeyName::Char('g') => 34,
        KeyName::Char('h') => 35,
        KeyName::Char('j') => 36,
        KeyName::Char('k') => 37,
        KeyName::Char('l') => 38,
        KeyName::Char(';') => 39,
        KeyName::Char('\'') => 40,
        KeyName::Char('`') => 41,
        KeyName::Shift => 42,
        KeyName::Char('\\') => 43,
        KeyName::Char('z') => 44,
        KeyName::Char('x') => 45,
        KeyName::Char('c') => 46,
        KeyName::Char('v') => 47,
        KeyName::Char('b') => 48,
        KeyName::Char('n') => 49,
        KeyName::Char('m') => 50,
        KeyName::Char(',') => 51,
        KeyName::Char('.') => 52,
        KeyName::Char('/') => 53,
        KeyName::Alt => 56,
        KeyName::Space => 57,
        KeyName::CapsLock => 58,
        KeyName::F1 => 59,
        KeyName::F2 => 60,
        KeyName::F3 => 61,
        KeyName::F4 => 62,
        KeyName::F5 => 63,
        KeyName::F6 => 64,
        KeyName::F7 => 65,
        KeyName::F8 => 66,
        KeyName::F9 => 67,
        KeyName::F10 => 68,
        KeyName::NumLock => 69,
        KeyName::F11 => 87,
        KeyName::F12 => 88,
        KeyName::PrintScreen => 99,
        KeyName::Home => 102,
        KeyName::Up => 103,
        KeyName::PageUp => 104,
        KeyName::Left => 105,
        KeyName::Right => 106,
        KeyName::End => 107,
        KeyName::Down => 108,
        KeyName::PageDown => 109,
        KeyName::Insert => 110,
        KeyName::Delete => 111,
        KeyName::Meta => 125,
        KeyName::F13 => 183,
        KeyName::F14 => 184,
        KeyName::F15 => 185,
        KeyName::F16 => 186,
        KeyName::F17 => 187,
        KeyName::F18 => 188,
        KeyName::F19 => 189,
        KeyName::F20 => 190,
        KeyName::F21 => 191,
        KeyName::F22 => 192,
        KeyName::F23 => 193,
        KeyName::F24 => 194,
        other @ KeyName::Char(_) => {
            return Err(DesktopError::InvalidKeychord {
                message: format!("unsupported key `{other:?}` for Linux ydotool evdev keycode"),
            });
        }
    };
    Ok(code)
}

/// Parse `xrandr --query` stdout into [`DesktopDisplay`] entries.
pub(super) fn parse_xrandr_outputs(stdout: &str) -> Vec<DesktopDisplay> {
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
pub(super) fn parse_wlr_randr_outputs(stdout: &str) -> Vec<DesktopDisplay> {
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

/// Parse `wmctrl -lpGx` lines into [`DesktopWindow`] entries.
///
/// Columns: `0:win_id 1:desktop 2:pid 3:x 4:y 5:width 6:height 7:WM_CLASS 8:hostname 9..:title`.
pub(super) fn parse_wmctrl_windows(
    stdout: &str,
    active_window_id: Option<u64>,
) -> Vec<DesktopWindow> {
    let mut windows = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 {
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
        let wm_class = parts.get(7).copied().unwrap_or("N/A");
        let app = extract_wm_class_app(wm_class);
        // Column 8 is client machine hostname; title starts at column 9.
        let title = parts.get(9..).map_or_default(|slice| slice.join(" "));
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

fn extract_wm_class_app(wm_class: &str) -> String {
    let trimmed = wm_class.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("N/A") {
        return "x11-app".to_owned();
    }
    if let Some((_, class_name)) = trimmed.split_once('.') {
        if !class_name.is_empty() {
            return class_name.to_owned();
        }
    }
    trimmed.to_owned()
}

pub(super) fn map_atspi_role(role: &str) -> AxRole {
    let normalized = role.trim().to_ascii_lowercase().replace([' ', '_'], "-");
    match normalized.as_str() {
        "frame" | "window" => AxRole::Window,
        "dialog" => AxRole::Dialog,
        "modal-dialog" => AxRole::ModalDialog,
        "alert" => AxRole::Alert,
        "push-button" | "button" => AxRole::Button,
        "check-box" | "checkbox" => AxRole::CheckBox,
        "radio-button" | "radio" => AxRole::RadioButton,
        "entry" | "text" | "textfield" | "text-field" => AxRole::TextField,
        "terminal" | "textarea" | "text-area" => AxRole::TextArea,
        "password-text" => AxRole::PasswordText,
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
