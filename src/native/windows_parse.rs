//! Windows PowerShell command/input encoders and UIA/JSON output parsers (`#![forbid(unsafe_code)]`,
//! `CS-34`, `CS-37`, `R19`).
//!
//! All untrusted strings are transported via Base64 decoding or UTF-8/JSON `stdin` rather than
//! PowerShell quote-escaped script interpolation so neither ASCII nor Unicode single quotes
//! (`U+2018`–`U+201B`) can ever break out of string literals.

use base64::Engine as _;
use serde::Deserialize;

use crate::{
    apps::MenuBarSnapshot,
    coords::DisplayMappedPoint,
    keys::{GestureSpec, KeyName, MouseButton, ParsedKeychord},
    types::{AxBounds, AxNode, AxRole, DesktopError},
};

/// PowerShell expression reading the full UTF-8 `stdin` stream without touching console handles
/// (works in headless / redirected-stdio Windows PowerShell 5.1 and `pwsh` 7+).
pub(super) const PS_READ_STDIN_UTF8: &str = "(New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8)).ReadToEnd()";

/// Encode an arbitrary UTF-8 string as a PowerShell expression decoded from standard Base64.
///
/// Standard Base64 uses only `[A-Za-z0-9+/=]`, eliminating any possibility of ASCII or Unicode
/// quote/delimiter injection into `-Command` scripts (`R13`).
pub(super) fn ps_utf8_from_base64_expr(raw: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    format!("[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))")
}

pub(super) fn escape_sendkeys_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '+' | '^' | '%' | '~' | '(' | ')' | '{' | '}' | '[' | ']' => {
                out.push('{');
                out.push(ch);
                out.push('}');
            }
            '\n' => out.push_str("{ENTER}"),
            '\t' => out.push_str("{TAB}"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

/// Encode a [`ParsedKeychord`] into a Windows `SendKeys` sequence, failing closed on any
/// unsupported modifier (`Meta`) or unmapped key (`CS-34`).
pub(super) fn format_windows_sendkeys_chord(
    chord: &ParsedKeychord,
) -> Result<String, DesktopError> {
    if chord.modifiers.meta {
        return Err(DesktopError::InvalidKeychord {
            message: format!(
                "keychord `{}` uses `Meta`/Win modifier, which is unsupported by Windows SendKeys",
                chord.raw
            ),
        });
    }
    let mut out = String::new();
    if chord.modifiers.ctrl {
        out.push('^');
    }
    if chord.modifiers.alt {
        out.push('%');
    }
    if chord.modifiers.shift {
        out.push('+');
    }
    let primary = chord
        .keys
        .iter()
        .rev()
        .find(|key| !key.is_modifier())
        .copied()
        .ok_or_else(|| DesktopError::InvalidKeychord {
            message: format!(
                "keychord `{}` has no non-modifier primary key for Windows SendKeys",
                chord.raw
            ),
        })?;
    match primary {
        KeyName::Enter => out.push_str("{ENTER}"),
        KeyName::Escape => out.push_str("{ESC}"),
        KeyName::Tab => out.push_str("{TAB}"),
        KeyName::Backspace => out.push_str("{BS}"),
        KeyName::Delete => out.push_str("{DEL}"),
        KeyName::Insert => out.push_str("{INSERT}"),
        KeyName::Home => out.push_str("{HOME}"),
        KeyName::End => out.push_str("{END}"),
        KeyName::PageUp => out.push_str("{PGUP}"),
        KeyName::PageDown => out.push_str("{PGDN}"),
        KeyName::Up => out.push_str("{UP}"),
        KeyName::Down => out.push_str("{DOWN}"),
        KeyName::Left => out.push_str("{LEFT}"),
        KeyName::Right => out.push_str("{RIGHT}"),
        KeyName::Space => out.push(' '),
        KeyName::CapsLock => out.push_str("{CAPSLOCK}"),
        KeyName::NumLock => out.push_str("{NUMLOCK}"),
        KeyName::PrintScreen => out.push_str("{PRTSC}"),
        KeyName::F1 => out.push_str("{F1}"),
        KeyName::F2 => out.push_str("{F2}"),
        KeyName::F3 => out.push_str("{F3}"),
        KeyName::F4 => out.push_str("{F4}"),
        KeyName::F5 => out.push_str("{F5}"),
        KeyName::F6 => out.push_str("{F6}"),
        KeyName::F7 => out.push_str("{F7}"),
        KeyName::F8 => out.push_str("{F8}"),
        KeyName::F9 => out.push_str("{F9}"),
        KeyName::F10 => out.push_str("{F10}"),
        KeyName::F11 => out.push_str("{F11}"),
        KeyName::F12 => out.push_str("{F12}"),
        KeyName::F13 => out.push_str("{F13}"),
        KeyName::F14 => out.push_str("{F14}"),
        KeyName::F15 => out.push_str("{F15}"),
        KeyName::F16 => out.push_str("{F16}"),
        KeyName::Char(ch) if ch.is_ascii_graphic() => {
            out.push_str(&escape_sendkeys_literal(&ch.to_string()));
        }
        other => {
            return Err(DesktopError::InvalidKeychord {
                message: format!(
                    "key `{other:?}` in `{}` is unsupported by Windows SendKeys",
                    chord.raw
                ),
            });
        }
    }
    Ok(out)
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "screen coordinates are clamped to i32 range before rounding"
)]
pub(super) fn build_windows_gesture_ps(
    gesture: &GestureSpec,
    mapped_start: DisplayMappedPoint,
    mapped_end: Option<DisplayMappedPoint>,
) -> String {
    let sx = mapped_start
        .logical_x
        .round()
        .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
    let sy = mapped_start
        .logical_y
        .round()
        .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
    let preamble = "Add-Type -AssemblyName System.Windows.Forms; \
        Add-Type -Name NativeMouse -Namespace OmsDesktop -MemberDefinition \
        '[DllImport(\"user32.dll\")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);';";
    match gesture {
        GestureSpec::Move { .. } => {
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy})"
            )
        }
        GestureSpec::Click { button, .. } => {
            let (down, up) = win32_button_flags(*button);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 [OmsDesktop.NativeMouse]::mouse_event({down}, 0, 0, 0, [UIntPtr]::Zero); \
                 [OmsDesktop.NativeMouse]::mouse_event({up}, 0, 0, 0, [UIntPtr]::Zero)"
            )
        }
        GestureSpec::DoubleClick { button, .. } => {
            let (down, up) = win32_button_flags(*button);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 for ($i = 0; $i -lt 2; $i++) {{ \
                   [OmsDesktop.NativeMouse]::mouse_event({down}, 0, 0, 0, [UIntPtr]::Zero); \
                   [OmsDesktop.NativeMouse]::mouse_event({up}, 0, 0, 0, [UIntPtr]::Zero) \
                 }}"
            )
        }
        GestureSpec::Drag { button, .. } => {
            let end = mapped_end.unwrap_or(mapped_start);
            let ex = end
                .logical_x
                .round()
                .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
            let ey = end
                .logical_y
                .round()
                .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
            let (down, up) = win32_button_flags(*button);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 [OmsDesktop.NativeMouse]::mouse_event({down}, 0, 0, 0, [UIntPtr]::Zero); \
                 [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({ex}, {ey}); \
                 [OmsDesktop.NativeMouse]::mouse_event({up}, 0, 0, 0, [UIntPtr]::Zero)"
            )
        }
        GestureSpec::Scroll { delta_y, .. } => {
            let wheel_delta = delta_y.saturating_mul(120);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 [OmsDesktop.NativeMouse]::mouse_event(0x0800, 0, 0, {wheel_delta}, [UIntPtr]::Zero)"
            )
        }
    }
}

const fn win32_button_flags(button: MouseButton) -> (&'static str, &'static str) {
    match button {
        MouseButton::Left => ("0x0002", "0x0004"),
        MouseButton::Right => ("0x0008", "0x0010"),
        MouseButton::Middle => ("0x0020", "0x0040"),
    }
}

pub(super) fn decode_base64_png_stdout(stdout: &str) -> Result<Vec<u8>, DesktopError> {
    let compact: String = stdout.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(DesktopError::Backend(
            "Windows screen capture produced empty base64 PNG stdout".to_owned(),
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|err| {
            DesktopError::Backend(format!("invalid base64 PNG from Windows capture: {err}"))
        })
}

/// PowerShell `ConvertTo-Json` serializes single-element pipelines as a JSON object instead of an
/// array; accept either an array or a single object seamlessly.
pub(super) fn parse_ps_array_or_single<T: for<'de> Deserialize<'de>>(
    stdout: &str,
) -> Result<Vec<T>, DesktopError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<T>>(trimmed).map_err(|err| {
            DesktopError::Backend(format!(
                "failed to parse Windows PowerShell JSON array: {err}"
            ))
        })
    } else {
        serde_json::from_str::<T>(trimmed)
            .map(|single| vec![single])
            .map_err(|err| {
                DesktopError::Backend(format!(
                    "failed to parse Windows PowerShell JSON object: {err}"
                ))
            })
    }
}

#[derive(Deserialize)]
struct WindowsSecureInputProbe {
    secure: bool,
}

/// Parse the Windows secure-desktop / focused-`IsPassword` probe output, failing closed (`true`)
/// on malformed or unexpected output (`CS-34`, `R19`).
pub(super) fn parse_windows_secure_input_probe(stdout: &str) -> bool {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return true;
    }
    serde_json::from_str::<WindowsSecureInputProbe>(trimmed).map_or(true, |probe| probe.secure)
}

#[derive(Deserialize)]
struct RawUiaNode {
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
    children: Vec<RawUiaNode>,
}

const fn default_true() -> bool {
    true
}

/// Parse bounded Windows `System.Windows.Automation` JSON into [`AxNode`] trees, enforcing
/// `max_depth`, `max_nodes`, and password redaction (`CS-37`, `R19`).
pub(super) fn parse_windows_uia_json(
    stdout: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Vec<AxNode>, DesktopError> {
    fn convert(
        raw: RawUiaNode,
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
        let role = if raw.is_secure {
            AxRole::PasswordText
        } else {
            map_uia_role(&raw.role)
        };
        let is_secure = raw.is_secure || role.is_password();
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
            ax_ref: raw.ax_ref.unwrap_or_else(|| format!("uia-{id}")),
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

    let raw_nodes = parse_ps_array_or_single::<RawUiaNode>(stdout)?;
    let mut remaining = max_nodes;
    let mut next_id = 1u64;
    let mut roots = Vec::new();
    for raw in raw_nodes {
        if let Some(node) = convert(raw, 0, max_depth, &mut remaining, &mut next_id) {
            roots.push(node);
        }
    }
    Ok(roots)
}

fn map_uia_role(role: &str) -> AxRole {
    let trimmed = role
        .trim()
        .strip_prefix("ControlType.")
        .unwrap_or(role.trim());
    match trimmed.to_ascii_lowercase().as_str() {
        "window" => AxRole::Window,
        "button" => AxRole::Button,
        "checkbox" => AxRole::CheckBox,
        "radiobutton" => AxRole::RadioButton,
        "edit" => AxRole::TextField,
        "document" => AxRole::TextArea,
        "text" => AxRole::StaticText,
        "hyperlink" => AxRole::Link,
        "menubar" => AxRole::MenuBar,
        "menu" => AxRole::Menu,
        "menuitem" => AxRole::MenuItem,
        "tabitem" | "tab" => AxRole::Tab,
        "list" => AxRole::List,
        "listitem" => AxRole::ListItem,
        "table" | "datagrid" => AxRole::Table,
        "dataitem" => AxRole::Cell,
        "slider" => AxRole::Slider,
        "combobox" => AxRole::ComboBox,
        "toolbar" => AxRole::Toolbar,
        "group" | "pane" => AxRole::Group,
        other => AxRole::Custom(other.to_owned()),
    }
}

pub(super) fn parse_windows_menu_bar_json(stdout: &str) -> Result<MenuBarSnapshot, DesktopError> {
    MenuBarSnapshot::parse_bounded_json(stdout, "Windows")
}
