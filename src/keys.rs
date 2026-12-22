//! Keychord parser, destructive-chord guard (`Alt+F4`), gesture validation, and
//! computer-use `call` chain read-only classifier (`is_read_only_call_chain`),
//! extracted N-API-free from `oh-my-soup/crates/natives/src/desktop/keys.rs` and
//! `packages/coding-agent/src/tools/computer/call.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::DesktopError;

/// Canonical keyboard key identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyName {
    Ctrl,
    Alt,
    Shift,
    Meta,
    Enter,
    Escape,
    Tab,
    Space,
    Backspace,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    Up,
    Down,
    Left,
    Right,
    CapsLock,
    NumLock,
    PrintScreen,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    F13,
    F14,
    F15,
    F16,
    F17,
    F18,
    F19,
    F20,
    F21,
    F22,
    F23,
    F24,
    Char(char),
}

impl KeyName {
    pub const fn is_modifier(self) -> bool {
        matches!(self, Self::Ctrl | Self::Alt | Self::Shift | Self::Meta)
    }
}

/// Active modifier state bitmask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public serialized modifier flags, one per modifier key"
)]
pub struct Modifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
}

/// Physical key preserving left/right modifier side and numpad distinction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhysicalKey {
    Standard(KeyName),
    /// `(modifier, true == right_side)`
    Side(KeyName, bool),
    Pad(PadKey),
}

/// Physical numeric keypad key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PadKey {
    Digit(u8),
    Enter,
    Add,
    Subtract,
    Multiply,
    Divide,
    Decimal,
    Equal,
}

/// Press / release transition direction used by [`hold_keys`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyDirection {
    Press,
    Release,
}

const KEY_NAMES: &[(&str, KeyName)] = &[
    ("ctrl", KeyName::Ctrl),
    ("control", KeyName::Ctrl),
    ("shift", KeyName::Shift),
    ("alt", KeyName::Alt),
    ("option", KeyName::Alt),
    ("meta", KeyName::Meta),
    ("cmd", KeyName::Meta),
    ("command", KeyName::Meta),
    ("super", KeyName::Meta),
    ("win", KeyName::Meta),
    ("windows", KeyName::Meta),
    ("enter", KeyName::Enter),
    ("return", KeyName::Enter),
    ("esc", KeyName::Escape),
    ("escape", KeyName::Escape),
    ("tab", KeyName::Tab),
    ("space", KeyName::Space),
    ("backspace", KeyName::Backspace),
    ("delete", KeyName::Delete),
    ("del", KeyName::Delete),
    ("insert", KeyName::Insert),
    ("home", KeyName::Home),
    ("end", KeyName::End),
    ("pageup", KeyName::PageUp),
    ("pgup", KeyName::PageUp),
    ("pagedown", KeyName::PageDown),
    ("pgdn", KeyName::PageDown),
    ("up", KeyName::Up),
    ("arrowup", KeyName::Up),
    ("down", KeyName::Down),
    ("arrowdown", KeyName::Down),
    ("left", KeyName::Left),
    ("arrowleft", KeyName::Left),
    ("right", KeyName::Right),
    ("arrowright", KeyName::Right),
    ("capslock", KeyName::CapsLock),
    ("numlock", KeyName::NumLock),
    ("printscreen", KeyName::PrintScreen),
    ("printscr", KeyName::PrintScreen),
    ("f1", KeyName::F1),
    ("f2", KeyName::F2),
    ("f3", KeyName::F3),
    ("f4", KeyName::F4),
    ("f5", KeyName::F5),
    ("f6", KeyName::F6),
    ("f7", KeyName::F7),
    ("f8", KeyName::F8),
    ("f9", KeyName::F9),
    ("f10", KeyName::F10),
    ("f11", KeyName::F11),
    ("f12", KeyName::F12),
    ("f13", KeyName::F13),
    ("f14", KeyName::F14),
    ("f15", KeyName::F15),
    ("f16", KeyName::F16),
    ("f17", KeyName::F17),
    ("f18", KeyName::F18),
    ("f19", KeyName::F19),
    ("f20", KeyName::F20),
    ("f21", KeyName::F21),
    ("f22", KeyName::F22),
    ("f23", KeyName::F23),
    ("f24", KeyName::F24),
    ("minus", KeyName::Char('-')),
    ("hyphen", KeyName::Char('-')),
    ("equal", KeyName::Char('=')),
    ("equals", KeyName::Char('=')),
    ("comma", KeyName::Char(',')),
    ("period", KeyName::Char('.')),
    ("dot", KeyName::Char('.')),
    ("slash", KeyName::Char('/')),
    ("backslash", KeyName::Char('\\')),
    ("semicolon", KeyName::Char(';')),
    ("quote", KeyName::Char('\'')),
    ("apostrophe", KeyName::Char('\'')),
    ("backquote", KeyName::Char('`')),
    ("backtick", KeyName::Char('`')),
    ("grave", KeyName::Char('`')),
    ("bracketleft", KeyName::Char('[')),
    ("leftbracket", KeyName::Char('[')),
    ("bracketright", KeyName::Char(']')),
    ("rightbracket", KeyName::Char(']')),
];

/// Parse a single key token case-insensitively with Levenshtein typo guidance.
pub fn parse_key(value: &str) -> Result<KeyName, DesktopError> {
    let trimmed = value.trim();
    if let Some(&(_, key)) = KEY_NAMES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(trimmed))
    {
        return Ok(key);
    }
    let mut chars = trimmed.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) if !ch.is_control() => {
            Ok(KeyName::Char(ch.to_lowercase().next().unwrap_or(ch)))
        }
        _ => Err(DesktopError::InvalidKeychord {
            message: unknown_key_message(value),
        }),
    }
}

fn unknown_key_message(value: &str) -> String {
    let wanted = value.trim().to_ascii_lowercase();
    if wanted == "plus" {
        return format!(
            "unsupported key `{value}`: `+` is shifted, so press `shift+equal`; `numpad_add` is the keypad key"
        );
    }
    let mut close: Vec<(usize, &str)> = KEY_NAMES
        .iter()
        .map(|&(name, _)| (edit_distance(&wanted, name), name))
        .filter(|&(dist, name)| dist <= (name.len() / 3).max(1))
        .collect();
    close.sort_by_key(|&(dist, _)| dist);
    let suggestions: Vec<String> = close
        .iter()
        .take(4)
        .map(|(_, name)| format!("`{name}`"))
        .collect();
    if suggestions.is_empty() {
        format!(
            "unsupported key `{value}`: use a single character or a named key such as `enter`, `tab`, `esc`, `pageup`, `f5`, `minus`, `equal`, `comma`, `slash`, `bracketleft`"
        )
    } else {
        format!(
            "unsupported key `{value}`; did you mean {}?",
            suggestions.join(", ")
        )
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "row has b_chars.len() + 1 cells and j < b_chars.len()"
)]
fn edit_distance(wanted: &str, candidate: &str) -> usize {
    let b_chars: Vec<char> = candidate.chars().collect();
    let mut row: Vec<usize> = (0..=b_chars.len()).collect();
    for (i, ca) in wanted.chars().enumerate() {
        let mut diag = row[0];
        row[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (above + 1)
                .min(row[j] + 1)
                .min(diag + usize::from(ca != cb));
            diag = above;
        }
    }
    row[b_chars.len()]
}

/// Parse a physical key token preserving left/right side modifiers and keypad keys.
pub fn physical_key(value: &str) -> Result<PhysicalKey, DesktopError> {
    let name = value.trim().to_ascii_lowercase();
    for (side, right) in [("left", false), ("right", true)] {
        if let Some(base) = name.strip_prefix(side).or_else(|| name.strip_suffix(side)) {
            let base = base.trim_matches(['-', '_', ' ']);
            let modifier = match base {
                "ctrl" | "control" => KeyName::Ctrl,
                "shift" => KeyName::Shift,
                "alt" | "option" => KeyName::Alt,
                "cmd" | "command" | "meta" | "super" | "win" => KeyName::Meta,
                _ => continue,
            };
            return Ok(PhysicalKey::Side(modifier, right));
        }
    }
    if let Some(tail) = ["numpad", "keypad", "kp"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
    {
        let pad = match tail.trim_start_matches(['_', ' ']).as_bytes() {
            &[digit] if digit.is_ascii_digit() => PadKey::Digit(digit - b'0'),
            b"enter" | b"return" => PadKey::Enter,
            b"add" | b"plus" | b"+" => PadKey::Add,
            b"subtract" | b"minus" | b"-" => PadKey::Subtract,
            b"multiply" | b"*" => PadKey::Multiply,
            b"divide" | b"/" => PadKey::Divide,
            b"decimal" | b"period" | b"." => PadKey::Decimal,
            b"equal" | b"=" => PadKey::Equal,
            _ => {
                return Err(DesktopError::InvalidKeychord {
                    message: format!("unknown keypad key `{value}`"),
                });
            }
        };
        return Ok(PhysicalKey::Pad(pad));
    }
    parse_key(value).map(PhysicalKey::Standard)
}

/// Validated keychord (`Ctrl+Shift+P`, `Return`, etc.) ready for guarded dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedKeychord {
    pub raw: String,
    pub modifiers: Modifiers,
    pub keys: Vec<KeyName>,
}

/// Policy controlling whether destructive window/session-closing keychords (`Alt+F4`, `Meta+Q`,
/// `Ctrl+Alt+Delete`, `Ctrl+Alt+Backspace`) are permitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychordPolicy {
    /// When `false` (default), `Alt+F4`, `Meta+Q`, `Ctrl+Alt+Delete`, and VT-switch chords are blocked fail-closed.
    pub allow_destructive_chords: bool,
}

/// Parse a keychord string (e.g. `"Ctrl+Shift+P"`, `"Return"`, `"Alt+F4"`) and enforce [`KeychordPolicy`].
pub fn parse_and_validate_keychord(
    chord: &str,
    policy: KeychordPolicy,
) -> Result<ParsedKeychord, DesktopError> {
    let trimmed = chord.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidKeychord {
            message: "keychord must not be empty".to_owned(),
        });
    }

    let mut modifiers = Modifiers::default();
    let mut keys = Vec::new();

    for component in trimmed.split('+') {
        if component.trim().is_empty() {
            return Err(DesktopError::InvalidKeychord {
                message: format!(
                    "invalid empty component in keychord `{chord}`: `+` separates keys; for `+` press `shift+equal`"
                ),
            });
        }
        let key = parse_key(component)?;
        match key {
            KeyName::Ctrl => modifiers.ctrl = true,
            KeyName::Alt => modifiers.alt = true,
            KeyName::Shift => modifiers.shift = true,
            KeyName::Meta => modifiers.meta = true,
            _ => {}
        }
        keys.push(key);
    }

    if !policy.allow_destructive_chords {
        check_destructive_keychord(trimmed, modifiers, &keys)?;
    }

    Ok(ParsedKeychord {
        raw: trimmed.to_owned(),
        modifiers,
        keys,
    })
}

fn check_destructive_keychord(
    trimmed: &str,
    modifiers: Modifiers,
    keys: &[KeyName],
) -> Result<(), DesktopError> {
    // Guard `Alt+F4` (forcible window close) regardless of extra modifiers (e.g. `Meta+Alt+F4`, `Shift+Alt+F4`)
    if modifiers.alt && keys.contains(&KeyName::F4) {
        return Err(DesktopError::DangerousKeychordBlocked {
            chord: trimmed.to_owned(),
            reason: "`Alt+F4` forcible window termination is blocked by default KeychordPolicy"
                .to_owned(),
        });
    }
    // Guard `Meta+Q` / `Cmd+Q` (application quit) regardless of extra modifiers (e.g. `Meta+Alt+Q`, `Ctrl+Meta+Q`)
    if modifiers.meta && keys.contains(&KeyName::Char('q')) {
        return Err(DesktopError::DangerousKeychordBlocked {
            chord: trimmed.to_owned(),
            reason: "`Meta+Q` application quit is blocked by default KeychordPolicy".to_owned(),
        });
    }
    // Guard `Ctrl+Alt+Delete` & `Ctrl+Alt+Backspace` & Linux VT switch `Ctrl+Alt+F1..F12`
    // regardless of extra modifiers (e.g. `Ctrl+Alt+Shift+Delete`, `Ctrl+Alt+Meta+Delete`).
    if modifiers.ctrl && modifiers.alt {
        let hits_system_trap = keys.iter().any(|key| {
            matches!(
                key,
                KeyName::Delete
                    | KeyName::Backspace
                    | KeyName::F1
                    | KeyName::F2
                    | KeyName::F3
                    | KeyName::F4
                    | KeyName::F5
                    | KeyName::F6
                    | KeyName::F7
                    | KeyName::F8
                    | KeyName::F9
                    | KeyName::F10
                    | KeyName::F11
                    | KeyName::F12
            )
        });
        if hits_system_trap {
            return Err(DesktopError::DangerousKeychordBlocked {
                chord: trimmed.to_owned(),
                reason: "system/session-killing `Ctrl+Alt+*` trap chord is blocked".to_owned(),
            });
        }
    }
    Ok(())
}

/// Parse a sequence of key strings into flat [`KeyName`] tokens.
pub fn parse_keys(keys: &[String]) -> Result<Vec<KeyName>, DesktopError> {
    let mut out = Vec::new();
    for chord in keys {
        let parsed = parse_and_validate_keychord(
            chord,
            KeychordPolicy {
                allow_destructive_chords: true,
            },
        )?;
        out.extend(parsed.keys);
    }
    Ok(out)
}

/// Parse mouse modifier names (`["Ctrl", "Shift"]`), rejecting duplicates or non-modifiers.
pub fn parse_modifiers(mods: &[String]) -> Result<Modifiers, DesktopError> {
    let mut result = Modifiers::default();
    for key in parse_keys(mods)? {
        let slot = match key {
            KeyName::Ctrl => &mut result.ctrl,
            KeyName::Alt => &mut result.alt,
            KeyName::Shift => &mut result.shift,
            KeyName::Meta => &mut result.meta,
            _ => {
                return Err(DesktopError::InvalidKeychord {
                    message: "mouse modifiers may contain modifier keys only".to_owned(),
                });
            }
        };
        if *slot {
            return Err(DesktopError::InvalidKeychord {
                message: "mouse modifiers contain a duplicate modifier key".to_owned(),
            });
        }
        *slot = true;
    }
    Ok(result)
}

/// Press `keys` in order, execute `operation`, then release all pressed keys in reverse order
/// even when a press or `operation` fails (faithful to `desktop/keys.rs`).
pub fn hold_keys<C, E>(
    ctx: &mut C,
    keys: impl IntoIterator<Item = KeyName>,
    mut emit: impl FnMut(&mut C, KeyName, KeyDirection) -> Result<(), E>,
    operation: impl FnOnce(&mut C) -> Result<(), E>,
    mut merge: impl FnMut(Result<(), E>, Result<(), E>) -> Result<(), E>,
) -> Result<(), E> {
    let iter = keys.into_iter();
    let mut pressed = Vec::with_capacity(iter.size_hint().0);
    let mut result = Ok(());
    for key in iter {
        if let Err(err) = emit(ctx, key, KeyDirection::Press) {
            result = Err(err);
            break;
        }
        pressed.push(key);
    }
    if result.is_ok() {
        result = operation(ctx);
    }
    let mut cleanup = Ok(());
    for &key in pressed.iter().rev() {
        let rel = emit(ctx, key, KeyDirection::Release);
        cleanup = merge(cleanup, rel);
    }
    merge(result, cleanup)
}

// ============================================================================
// Pointer Gestures & `is_read_only_call_chain` Classifier (`computer/call.ts`)
// ============================================================================

/// Mouse button selector for pointer gestures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    #[default]
    Left,
    Right,
    Middle,
}

/// Pointer gesture specification in model-visible screenshot coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GestureSpec {
    Click {
        x: f64,
        y: f64,
        #[serde(default)]
        button: MouseButton,
        #[serde(default)]
        modifiers: Modifiers,
    },
    DoubleClick {
        x: f64,
        y: f64,
        #[serde(default)]
        button: MouseButton,
    },
    Move {
        x: f64,
        y: f64,
    },
    Drag {
        from_x: f64,
        from_y: f64,
        to_x: f64,
        to_y: f64,
        #[serde(default)]
        button: MouseButton,
    },
    Scroll {
        x: f64,
        y: f64,
        delta_x: i32,
        delta_y: i32,
    },
}

/// One step in a computer-use `call` chain (faithful to `ComputerCallStep` in `computer/call.ts`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallChainStep {
    pub method: String,
    #[serde(default)]
    pub args: Vec<Value>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallPolicy {
    Read,
    Exec,
}

fn desktop_method_policy(method: &str) -> Option<CallPolicy> {
    match method {
        "capabilities"
        | "features"
        | "systemAudio.backend"
        | "displays"
        | "display"
        | "apps.list"
        | "control.state"
        | "windows"
        | "window"
        | "focusedWindow"
        | "frontApp"
        | "front_app"
        | "list_windows"
        | "observe"
        | "screenshot"
        | "zoom"
        | "elementAt"
        | "focusedElement"
        | "ref"
        | "clipboard.read" => Some(CallPolicy::Read),
        "systemAudio.record" | "systemAudio.stop" | "dismissCanvas" | "apps.open"
        | "control.acquire" | "control.release" | "holdKeys" | "holdMouse" | "click"
        | "doubleClick" | "double_click" | "move" | "drag" | "scroll" | "type" | "press"
        | "keys" | "paste" | "clipboard.write" => Some(CallPolicy::Exec),
        _ => None,
    }
}

fn display_method_policy(method: &str) -> Option<CallPolicy> {
    match method {
        "captureScoped" | "frames" | "canvases" | "renderCanvas" | "observe" | "screenshot"
        | "zoom" => Some(CallPolicy::Read),
        "canvas" | "presentCanvas" | "click" | "doubleClick" | "double_click" | "move" | "drag"
        | "scroll" | "type" | "press" | "holdKeys" | "holdMouse" => Some(CallPolicy::Exec),
        _ => None,
    }
}

fn window_method_policy(method: &str) -> Option<CallPolicy> {
    match method {
        "captureScoped" | "frames" | "canvases" | "renderCanvas" | "canvasBasis" | "axDelta"
        | "ax_delta" | "viewerScreenshot" | "observe" | "screenshot" | "zoom" | "ax" | "find"
        | "ref" => Some(CallPolicy::Read),
        "canvas"
        | "presentCanvas"
        | "gesture"
        | "startGesture"
        | "advanceGesture"
        | "refreshGesture"
        | "finishGesture"
        | "paste"
        | "menu.items"
        | "menu.select"
        | "bringToCurrentSpace"
        | "holdKeys"
        | "holdMouse"
        | "click"
        | "doubleClick"
        | "double_click"
        | "move"
        | "drag"
        | "scroll"
        | "type"
        | "press"
        | "raise" => Some(CallPolicy::Exec),
        _ => None,
    }
}

fn element_method_policy(method: &str) -> Option<CallPolicy> {
    match method {
        "value" | "bounds" | "attributes" | "actions" | "parent" | "children" => {
            Some(CallPolicy::Read)
        }
        "setValue" | "set_value" | "selectText" | "perform" | "press" | "type" | "click"
        | "doubleClick" | "double_click" | "focus" => Some(CallPolicy::Exec),
        _ => None,
    }
}

/// Validate a 1- or 2-step desktop `call` chain and classify whether EVERY step is inspection-only
/// (`Ok(true)` -> `SchedulingClass::Read`) vs mutating (`Ok(false)` -> `SchedulingClass::Exec`),
/// faithful to `isReadOnlyComputerCall` in `packages/coding-agent/src/tools/computer/call.ts`.
pub fn is_read_only_call_chain(chain: &[CallChainStep]) -> Result<bool, DesktopError> {
    let Some((root, hops)) = chain.split_first() else {
        return Err(DesktopError::InvalidCallChain {
            message: "action `call` requires a non-empty `chain`".to_owned(),
        });
    };
    if hops.len() > 1 {
        return Err(DesktopError::InvalidCallChain {
            message: "call chains support at most one handle hop (2 steps)".to_owned(),
        });
    }

    let Some(root_policy) = desktop_method_policy(&root.method) else {
        return Err(DesktopError::InvalidCallChain {
            message: format!("unknown desktop root method `{}`", root.method),
        });
    };

    let Some(step) = hops.first() else {
        return Ok(root_policy == CallPolicy::Read);
    };

    let hop_policy = match root.method.as_str() {
        "window" => {
            window_method_policy(&step.method).ok_or_else(|| DesktopError::InvalidCallChain {
                message: format!("unknown window handle method `{}`", step.method),
            })?
        }
        "display" => {
            display_method_policy(&step.method).ok_or_else(|| DesktopError::InvalidCallChain {
                message: format!("unknown display handle method `{}`", step.method),
            })?
        }
        "ref" => {
            element_method_policy(&step.method).ok_or_else(|| DesktopError::InvalidCallChain {
                message: format!("unknown AX element handle method `{}`", step.method),
            })?
        }
        other => {
            return Err(DesktopError::InvalidCallChain {
                message: format!(
                    "only `window`, `display`, or `ref` accept a chained handle call; got `{other}`"
                ),
            });
        }
    };

    Ok(hop_policy == CallPolicy::Read)
}
