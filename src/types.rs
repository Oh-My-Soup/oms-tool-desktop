//! Pure-Rust N-API-free Desktop, Display, Window, `FeatureCaps`, Accessibility (`AxNode`),
//! RGBA/PNG Frame, and Error domain types extracted from `oh-my-soup/crates/natives/src/desktop/`
//! (RFC-0001 v5 §4.3, §4.4 Slot 3, §6.2).

use std::{fmt::Write as _, io::Write};

use flate2::{Compression, write::ZlibEncoder};
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Typed errors returned by `oms-tool-desktop` components.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DesktopError {
    /// Active secure-input or focused `PasswordText` / `is_secure` node froze input or unredacted capture.
    #[error("[SecureInputBlocked] desktop `{operation}` blocked fail-closed: {reason}")]
    SecureInputBlocked { operation: String, reason: String },

    /// User physical takeover is active, fencing out mutating agent operations until released by a new owner epoch.
    #[error(
        "[UserTakeoverActive] desktop mutation refused at takeover_epoch={takeover_epoch} (caller_epoch={requested_epoch}): {reason}"
    )]
    UserTakeoverActive {
        takeover_epoch: u64,
        requested_epoch: u64,
        reason: String,
    },

    /// Caller presented a stale or non-monotonic owner lease epoch.
    #[error(
        "[StaleOwnerLease] stale turn-owner epoch {actual_epoch} (current owner_epoch={expected_epoch})"
    )]
    StaleOwnerLease {
        expected_epoch: u64,
        actual_epoch: u64,
    },

    /// Operation lacks required OMS capability grant (`desktop-observe` or `desktop-act`).
    #[error("[CapabilityDenied] `{operation}` denied: {reason}")]
    CapabilityDenied { operation: String, reason: String },

    /// Out-of-bounds or non-finite coordinate / invalid display geometry.
    #[error("[InvalidCoordinate] {message}")]
    InvalidCoordinate { message: String },

    /// Malformed or unrecognized key name / keychord syntax.
    #[error("[InvalidKeychord] {message}")]
    InvalidKeychord { message: String },

    /// Guarded destructive/session-closing keychord (`Alt+F4`, `Ctrl+Alt+Delete`, `Meta+Q`) refused by policy.
    #[error("[DangerousKeychordBlocked] keychord `{chord}` blocked by policy: {reason}")]
    DangerousKeychordBlocked { chord: String, reason: String },

    /// Requested window ID was not found in the active desktop roster.
    #[error("[WindowNotFound] window `{window_id}` is not present in active roster")]
    WindowNotFound { window_id: String },

    /// Requested AX element handle or selector matched no node in the window's AX tree.
    #[error("[AxRefNotFound] AX target `{ax_ref}` not found")]
    AxRefNotFound { ax_ref: String },

    /// Post-action `expect` condition did not hold on the post-mutation AX state.
    #[error("[ExpectConditionFailed] expected `{condition}` failed: {reason}")]
    ExpectConditionFailed { condition: String, reason: String },

    /// Malformed or unsupported `call` chain.
    #[error("[InvalidCallChain] {message}")]
    InvalidCallChain { message: String },

    /// Backend/encoding failure.
    #[error("[DesktopBackend] {0}")]
    Backend(String),
}

impl From<DesktopError> for SdkError {
    fn from(err: DesktopError) -> Self {
        match &err {
            DesktopError::SecureInputBlocked { .. }
            | DesktopError::UserTakeoverActive { .. }
            | DesktopError::CapabilityDenied { .. }
            | DesktopError::DangerousKeychordBlocked { .. } => {
                SdkError::CapabilityDenied(err.to_string())
            }
            DesktopError::StaleOwnerLease { .. } => SdkError::StaleEpoch(err.to_string()),
            DesktopError::WindowNotFound { .. } | DesktopError::AxRefNotFound { .. } => {
                SdkError::NotFound(err.to_string())
            }
            DesktopError::InvalidCoordinate { .. }
            | DesktopError::InvalidKeychord { .. }
            | DesktopError::InvalidCallChain { .. } => SdkError::InvalidArgument(err.to_string()),
            DesktopError::ExpectConditionFailed { .. } | DesktopError::Backend(_) => {
                SdkError::Internal(err.to_string())
            }
        }
    }
}

/// Monitor geometry in both global logical desktop coordinates and native physical pixels
/// (faithful to `oh-my-soup/crates/natives/src/desktop/types.rs`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopDisplay {
    pub id: String,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    /// Display DPI / `HiDPI` scale factor (e.g. `1.0`, `1.5`, `2.0`).
    pub scale: f64,
    pub pixel_x: u32,
    pub pixel_y: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
    pub is_primary: bool,
}

/// Top-level desktop window entry in global logical coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopWindow {
    pub id: String,
    pub title: String,
    pub app: String,
    pub pid: Option<u32>,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub focused: bool,
}

/// Currently focused foreground application summary (`front_app`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontApp {
    pub app: String,
    pub pid: Option<u32>,
    pub window_id: Option<String>,
    pub title: Option<String>,
}

/// Lock and display-sleep state of the user desktop session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenState {
    pub locked: bool,
    pub display_asleep: bool,
}

impl ScreenState {
    pub const fn failure_note(self) -> Option<&'static str> {
        match (self.locked, self.display_asleep) {
            (true, true) => Some("the screen is locked and the display is asleep"),
            (true, false) => Some("the screen is locked"),
            (false, true) => Some("the display is asleep"),
            (false, false) => None,
        }
    }
}

/// Feature and permission capability surface of a [`crate::DesktopBackend`]
/// (extracted from `desktop/types.rs` + `desktop/feature_caps.rs`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public serialized capability flags"
)]
pub struct FeatureCaps {
    pub backend: String,
    pub display_server: Option<String>,
    pub capture: bool,
    pub input: bool,
    pub ax: bool,
    pub background_window_input: bool,
    /// Whether the user can stop the agent with the Escape key. No native backend can report `true`
    /// before there is an [`EscapeKeyMonitor`](crate::EscapeKeyMonitor) that listens to the keyboard.
    pub takeover: bool,
    pub canvas: bool,
    pub overlay: bool,
    pub raw_window_feed: bool,
    pub raw_display_feed: bool,
    pub gestures: bool,
    pub ax_delta: bool,
    pub rich_paste: bool,
    pub paste_formats: Vec<String>,
    pub viewer: bool,
    pub system_audio: bool,
    pub agent_cursor: bool,
    pub secure_input: bool,
    pub secure_input_app: Option<String>,
    pub display_count: u32,
    pub dpi_scale: f64,
    pub screen_state: ScreenState,
}

/// Display selector matching upstream `DisplaySelector` (`Active`, `All`, `Id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisplaySelector {
    Active,
    All,
    Id(String),
}

impl DisplaySelector {
    pub fn parse(display: Option<&str>) -> Self {
        match display.map(str::trim) {
            None | Some("") => Self::Active,
            Some(value) if value.eq_ignore_ascii_case("active") => Self::Active,
            Some(value) if value.eq_ignore_ascii_case("all") => Self::All,
            Some(id) => Self::Id(id.to_owned()),
        }
    }

    /// Select matching displays; `Active` picks largest intersection with `focused`, falling back to `is_primary`.
    pub fn select(
        &self,
        mut displays: Vec<DesktopDisplay>,
        focused: Option<&DesktopWindow>,
    ) -> Result<Vec<DesktopDisplay>, DesktopError> {
        match self {
            Self::All => {}
            Self::Id(id) => displays.retain(|display| display.id == *id),
            Self::Active => {
                let selected = focused
                    .and_then(|win| {
                        displays
                            .iter()
                            .enumerate()
                            .map(|(idx, disp)| {
                                let left = i64::from(win.x).max(i64::from(disp.x));
                                let top = i64::from(win.y).max(i64::from(disp.y));
                                let right = (i64::from(win.x) + i64::from(win.width))
                                    .min(i64::from(disp.x) + i64::from(disp.width));
                                let bottom = (i64::from(win.y) + i64::from(win.height))
                                    .min(i64::from(disp.y) + i64::from(disp.height));
                                #[expect(
                                    clippy::cast_sign_loss,
                                    reason = "both extents are clamped to be non-negative"
                                )]
                                let area =
                                    (right - left).max(0) as u64 * (bottom - top).max(0) as u64;
                                (idx, area, disp.is_primary)
                            })
                            .filter(|(_, area, _)| *area > 0)
                            .max_by_key(|(_, area, primary)| (*area, *primary))
                            .map(|(idx, ..)| idx)
                    })
                    .or_else(|| displays.iter().position(|display| display.is_primary))
                    .or_else(|| (!displays.is_empty()).then_some(0));

                if let Some(idx) = selected {
                    let chosen = displays.swap_remove(idx);
                    displays.clear();
                    displays.push(chosen);
                }
            }
        }
        if displays.is_empty() {
            return Err(DesktopError::InvalidCoordinate {
                message: format!("no active display matched selector `{self:?}`"),
            });
        }
        Ok(displays)
    }
}

/// Semantic Accessibility (`AX` / AT-SPI2) role.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxRole {
    Window,
    Dialog,
    ModalDialog,
    Alert,
    Button,
    CheckBox,
    RadioButton,
    TextField,
    TextArea,
    PasswordText,
    StaticText,
    Heading,
    Link,
    MenuBar,
    Menu,
    MenuItem,
    Tab,
    List,
    ListItem,
    Table,
    Cell,
    Slider,
    ComboBox,
    Toolbar,
    Group,
    Generic,
    Custom(String),
}

impl AxRole {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Window => "window",
            Self::Dialog => "dialog",
            Self::ModalDialog => "modal_dialog",
            Self::Alert => "alert",
            Self::Button => "button",
            Self::CheckBox => "checkbox",
            Self::RadioButton => "radio",
            Self::TextField => "textfield",
            Self::TextArea => "textarea",
            Self::PasswordText => "password_text",
            Self::StaticText => "text",
            Self::Heading => "heading",
            Self::Link => "link",
            Self::MenuBar => "menubar",
            Self::Menu => "menu",
            Self::MenuItem => "menuitem",
            Self::Tab => "tab",
            Self::List => "list",
            Self::ListItem => "listitem",
            Self::Table => "table",
            Self::Cell => "cell",
            Self::Slider => "slider",
            Self::ComboBox => "combobox",
            Self::Toolbar => "toolbar",
            Self::Group => "group",
            Self::Generic => "generic",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// True if this role is a password / credential entry field.
    pub fn is_password(&self) -> bool {
        matches!(self, Self::PasswordText)
    }

    /// True if this role is directly operable via `act` (parity with upstream `AX_CONTROL_ROLES`).
    pub fn is_interactive(&self) -> bool {
        matches!(
            self,
            Self::Button
                | Self::CheckBox
                | Self::RadioButton
                | Self::TextField
                | Self::TextArea
                | Self::PasswordText
                | Self::Link
                | Self::MenuItem
                | Self::Tab
                | Self::Slider
                | Self::ComboBox
                | Self::ListItem
                | Self::Cell
        )
    }
}

/// Logical desktop bounding rectangle of an [`AxNode`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AxBounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl AxBounds {
    pub fn center(&self) -> (f64, f64) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }
}

/// Hierarchical Accessibility Tree node (`AxNode`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AxNode {
    pub ax_ref: String,
    pub role: AxRole,
    pub native_role: String,
    pub title: Option<String>,
    pub value: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub focused: bool,
    pub selected: Option<bool>,
    /// Marks credential/sudo/polkit secure-entry fields even if `role` is a generic `TextField`.
    pub is_secure: bool,
    pub bounds: Option<AxBounds>,
    pub actions: Vec<String>,
    pub children: Vec<AxNode>,
}

impl AxNode {
    /// Locate a descendant (or self) by exact `ax_ref` (accepting `"e1"`, `"@e1"`, or `"[ref=e1]"`).
    pub fn find_by_ref(&self, raw_ref: &str) -> Option<&AxNode> {
        let target = normalize_ax_ref(raw_ref);
        if self.ax_ref == target {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_by_ref(&target) {
                return Some(found);
            }
        }
        None
    }

    /// Mutable lookup by `ax_ref`.
    pub fn find_by_ref_mut(&mut self, raw_ref: &str) -> Option<&mut AxNode> {
        let target = normalize_ax_ref(raw_ref);
        if self.ax_ref == target {
            return Some(self);
        }
        for child in &mut self.children {
            if let Some(found) = child.find_by_ref_mut(&target) {
                return Some(found);
            }
        }
        None
    }

    /// Locate the deepest currently focused [`AxNode`] in this subtree.
    pub fn find_focused(&self) -> Option<&AxNode> {
        for child in &self.children {
            if let Some(deep) = child.find_focused() {
                return Some(deep);
            }
        }
        if self.focused { Some(self) } else { None }
    }

    /// Returns `Some(&AxNode)` if any focused node in this subtree is a `PasswordText` role
    /// OR has `is_secure == true`.
    pub fn focused_secure_node(&self) -> Option<&AxNode> {
        if self.focused && (self.role.is_password() || self.is_secure) {
            return Some(self);
        }
        for child in &self.children {
            if let Some(sec) = child.focused_secure_node() {
                return Some(sec);
            }
        }
        None
    }

    /// Returns `Some(&AxNode)` if any node in this subtree is a `PasswordText` role
    /// OR has `is_secure == true`, whether currently focused or not.
    pub fn secure_node(&self) -> Option<&AxNode> {
        if self.role.is_password() || self.is_secure {
            return Some(self);
        }
        for child in &self.children {
            if let Some(sec) = child.secure_node() {
                return Some(sec);
            }
        }
        None
    }

    /// Render upstream-compatible indented `ax()` text (`- role "title" [ref=eN]: "value" (focused) actions=press`).
    pub fn render_ax_text(&self) -> String {
        let mut lines = Vec::new();
        self.render_into(0, &mut lines);
        lines.join("\n")
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "formatting into a String cannot fail"
    )]
    fn render_into(&self, depth: usize, out: &mut Vec<String>) {
        let indent = "  ".repeat(depth);
        let mut line = format!("{indent}- {}", self.role.as_str());
        if let Some(title) = &self.title {
            if !title.is_empty() {
                let _ = write!(line, " {title:?}");
            }
        }
        let _ = write!(line, " [ref={}]", self.ax_ref);
        if self.role.is_password() || self.is_secure {
            // Never leak password field values in AX text dumps!
            if self.value.as_ref().is_some_and(|value| !value.is_empty()) {
                line.push_str(": \"[REDACTED]\"");
            }
        } else if let Some(val) = &self.value {
            if !val.is_empty() {
                let _ = write!(line, ": {val:?}");
            }
        }
        if !self.enabled {
            line.push_str(" (disabled)");
        }
        if self.focused {
            line.push_str(" (focused)");
        }
        if self.role.is_password() || self.is_secure {
            line.push_str(" (secure)");
        }
        if !self.actions.is_empty() {
            let _ = write!(line, " actions={}", self.actions.join(","));
        }
        out.push(line);
        for child in &self.children {
            child.render_into(depth + 1, out);
        }
    }
}

/// Normalize `"e3"`, `"@e3"`, `"aria-ref=e3"`, or `"[ref=e3]"` to `"e3"`.
pub fn normalize_ax_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("[ref=")
        .and_then(|tail| tail.strip_suffix(']'))
    {
        return inner.trim().to_owned();
    }
    if let Some(rest) = trimmed.strip_prefix("aria-ref=") {
        return rest.trim().to_owned();
    }
    if let Some(rest) = trimmed.strip_prefix('@') {
        return rest.trim().to_owned();
    }
    trimmed.to_owned()
}

/// RGBA8 frame buffer with zero-unsafe pure-Rust PNG encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    /// Row-major RGBA8 bytes (`width * height * 4`).
    pub rgba: Vec<u8>,
    /// True if frame pixels were scrubbed/redacted due to secure input.
    pub redacted: bool,
}

impl CapturedFrame {
    /// Allocate a solid-color RGBA8 frame (`width * height * 4`).
    pub fn solid(width: u32, height: u32, rgba_pixel: [u8; 4]) -> Result<Self, DesktopError> {
        if width == 0 || height == 0 {
            return Err(DesktopError::InvalidCoordinate {
                message: "frame dimensions must be >= 1x1".to_owned(),
            });
        }
        let pixel_count = usize::try_from(width)
            .ok()
            .and_then(|columns| {
                usize::try_from(height)
                    .ok()
                    .and_then(|rows| columns.checked_mul(rows))
            })
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "frame pixel count overflowed".to_owned(),
            })?;
        let byte_len =
            pixel_count
                .checked_mul(4)
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: "frame byte size overflowed".to_owned(),
                })?;
        let mut rgba = Vec::with_capacity(byte_len);
        for _ in 0..pixel_count {
            rgba.extend_from_slice(&rgba_pixel);
        }
        Ok(Self {
            width,
            height,
            rgba,
            redacted: false,
        })
    }

    /// Encode this RGBA8 frame into a valid RFC 2083 PNG byte vector using pure safe Rust
    /// (`flate2` zlib stream + `crc32fast` chunk CRCs).
    pub fn encode_png(&self) -> Result<Vec<u8>, DesktopError> {
        let expected_len = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| DesktopError::Backend("PNG frame size overflow".to_owned()))?;
        if self.rgba.len() != expected_len {
            return Err(DesktopError::Backend(format!(
                "RGBA buffer length {} does not match {}x{}x4 ({expected_len})",
                self.rgba.len(),
                self.width,
                self.height
            )));
        }

        let mut png = Vec::with_capacity(64 + expected_len / 4);
        // PNG 8-byte signature
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

        // IHDR chunk (width, height, bit_depth=8, color_type=6 RGBA, compression=0, filter=0, interlace=0)
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&self.width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&self.height.to_be_bytes());
        ihdr[8] = 8; // 8 bits per channel
        ihdr[9] = 6; // Truecolor with alpha (RGBA)
        ihdr[10] = 0;
        ihdr[11] = 0;
        ihdr[12] = 0;
        write_png_chunk(&mut png, *b"IHDR", &ihdr);

        // IDAT chunk: filter byte `0` (None) prepended to each scanline, compressed with zlib
        let stride = (self.width as usize) * 4;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        for row in self.rgba.chunks_exact(stride) {
            encoder.write_all(&[0u8]).map_err(|error| {
                DesktopError::Backend(format!("PNG zlib write failed: {error}"))
            })?;
            encoder.write_all(row).map_err(|error| {
                DesktopError::Backend(format!("PNG zlib write failed: {error}"))
            })?;
        }
        let compressed = encoder
            .finish()
            .map_err(|error| DesktopError::Backend(format!("PNG zlib finish failed: {error}")))?;
        write_png_chunk(&mut png, *b"IDAT", &compressed);

        // IEND chunk
        write_png_chunk(&mut png, *b"IEND", &[]);
        Ok(png)
    }
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);

    let mut crc = crc32fast::Hasher::new();
    crc.update(&chunk_type);
    crc.update(data);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
}
