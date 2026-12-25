//! Application inventory, explicit `R13` app-launch allowlist, OS menu bar inspection types,
//! and validated rectangular [`CaptureRegion`] geometry (`CS-34`, `CS-37`).

use std::{collections::BTreeSet, fmt};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};

use crate::types::{AxNode, AxRole, DesktopDisplay, DesktopError};

/// Maximum number of applications returned by `list_apps` (`CS-37`).
pub const MAX_APP_LIST_ENTRIES: usize = 512;

/// Maximum byte length of an application identifier or display name (`CS-37`).
pub const MAX_APP_ID_LEN: usize = 256;

/// Maximum number of launch arguments accepted by `launch_app` (`CS-37`).
pub const MAX_LAUNCH_ARGS: usize = 32;

/// Maximum byte length of a single launch argument (`CS-37`).
pub const MAX_LAUNCH_ARG_LEN: usize = 1024;

/// Maximum menu bar recursion depth (`CS-37`).
pub const MAX_MENU_DEPTH: usize = 8;

/// Maximum total menu bar items returned by `inspect_menu_bar` (`CS-37`).
pub const MAX_MENU_ITEMS: usize = 512;

/// Maximum capture region width or height in pixels (`CS-37`).
pub const MAX_CAPTURE_REGION_DIMENSION: u32 = 16_384;

/// Rectangular region to capture in global logical desktop coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRegion {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl CaptureRegion {
    /// Validate that the capture region has positive, bounded dimensions and does not overflow
    /// coordinate extents (`CS-34`, `CS-36`).
    pub fn validate(self) -> Result<(), DesktopError> {
        if self.width == 0 || self.height == 0 {
            return Err(DesktopError::InvalidCoordinate {
                message: "capture region width and height must both be >= 1".to_owned(),
            });
        }
        if self.width > MAX_CAPTURE_REGION_DIMENSION || self.height > MAX_CAPTURE_REGION_DIMENSION {
            return Err(DesktopError::InvalidCoordinate {
                message: format!(
                    "capture region {}x{} exceeds maximum supported dimension {MAX_CAPTURE_REGION_DIMENSION}",
                    self.width, self.height
                ),
            });
        }
        let _right = i64::from(self.x)
            .checked_add(i64::from(self.width))
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "capture region right extent overflowed".to_owned(),
            })?;
        let _bottom = i64::from(self.y)
            .checked_add(i64::from(self.height))
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "capture region bottom extent overflowed".to_owned(),
            })?;
        Ok(())
    }

    /// Validate that this capture region lies strictly within `display`'s logical bounds
    /// (`CS-34`, `CS-36`).
    pub(crate) fn validate_within_display(
        self,
        display: &DesktopDisplay,
    ) -> Result<(), DesktopError> {
        self.validate()?;
        let disp_left = i64::from(display.x);
        let disp_top = i64::from(display.y);
        let disp_right = disp_left
            .checked_add(i64::from(display.width))
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: format!("display `{}` right extent overflowed", display.id),
            })?;
        let disp_bottom = disp_top
            .checked_add(i64::from(display.height))
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: format!("display `{}` bottom extent overflowed", display.id),
            })?;

        let reg_left = i64::from(self.x);
        let reg_top = i64::from(self.y);
        let reg_right = reg_left + i64::from(self.width);
        let reg_bottom = reg_top + i64::from(self.height);

        if reg_left < disp_left
            || reg_top < disp_top
            || reg_right > disp_right
            || reg_bottom > disp_bottom
        {
            return Err(DesktopError::InvalidCoordinate {
                message: format!(
                    "capture region ({}, {}, {}x{}) is outside display `{}` logical bounds ({}, {}, {}x{})",
                    self.x,
                    self.y,
                    self.width,
                    self.height,
                    display.id,
                    display.x,
                    display.y,
                    display.width,
                    display.height
                ),
            });
        }
        Ok(())
    }
}

/// Installed or running desktop application reported by `list_apps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopApp {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Optional filter applied to `list_apps`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppListFilter {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub running_only: bool,
}

impl AppListFilter {
    /// Filter and bound an application list deterministically (`CS-37`).
    pub fn apply(&self, mut apps: Vec<DesktopApp>) -> Vec<DesktopApp> {
        let needle = self
            .query
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_ascii_lowercase);

        apps.retain(|app| {
            if self.running_only && !app.running {
                return false;
            }
            if let Some(ref query) = needle {
                let matches_id = app.id.to_ascii_lowercase().contains(query);
                let matches_name = app.name.to_ascii_lowercase().contains(query);
                let matches_exec = app
                    .executable
                    .as_deref()
                    .is_some_and(|exec| exec.to_ascii_lowercase().contains(query));
                return matches_id || matches_name || matches_exec;
            }
            true
        });

        apps.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.id.cmp(&right.id))
                .then_with(|| left.pid.cmp(&right.pid))
        });
        apps.truncate(MAX_APP_LIST_ENTRIES);
        apps
    }
}

/// Validated request to launch a desktop application (`launch_app`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchAppRequest {
    /// Canonical application identifier or display name (e.g. `"org.gnome.Calculator"`, `"Calculator"`).
    pub app: String,
    /// Optional command arguments forwarded directly via argv (never shell-interpolated).
    #[serde(default)]
    pub args: Vec<String>,
}

impl LaunchAppRequest {
    /// Validate application identifier and launch arguments fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), DesktopError> {
        validate_app_identifier(&self.app)?;
        if self.args.len() > MAX_LAUNCH_ARGS {
            return Err(DesktopError::InvalidCallChain {
                message: format!(
                    "launch_app received {} args, exceeding max {MAX_LAUNCH_ARGS}",
                    self.args.len()
                ),
            });
        }
        for arg in &self.args {
            if arg.len() > MAX_LAUNCH_ARG_LEN {
                return Err(DesktopError::InvalidCallChain {
                    message: format!(
                        "launch_app argument length {} exceeds max {MAX_LAUNCH_ARG_LEN}",
                        arg.len()
                    ),
                });
            }
            if arg.bytes().any(|byte| byte == 0) {
                return Err(DesktopError::InvalidCallChain {
                    message: "launch_app argument must not contain NUL bytes".to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Outcome returned after launching an allowlisted desktop application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchedApp {
    pub app: String,
    pub resolved_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub backend: String,
}

/// Explicit `R13` allowlist governing which applications may be launched by `launch_app`.
///
/// Defaults to **empty** (fail-closed): no application can be launched unless explicitly
/// allowlisted by ID or name (`CS-34`). Deserialization validates, normalizes, and enforces
/// [`MAX_APP_LIST_ENTRIES`] stream-wise so untrusted input cannot bypass allowlist invariants
/// (`CS-34`, `CS-37`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AppLaunchAllowlist {
    allowed: BTreeSet<String>,
}

impl<'de> Deserialize<'de> for AppLaunchAllowlist {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Allowed,
        }

        struct BoundedAllowedSeed;

        impl<'de> DeserializeSeed<'de> for BoundedAllowedSeed {
            type Value = BTreeSet<String>;

            fn deserialize<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                struct AllowedSeqVisitor;

                impl<'de> Visitor<'de> for AllowedSeqVisitor {
                    type Value = BTreeSet<String>;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str(
                            "a bounded sequence of valid desktop application identifiers",
                        )
                    }

                    fn visit_seq<A: SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut normalized = BTreeSet::new();
                        let mut seen = 0usize;
                        while let Some(raw_entry) = seq.next_element::<String>()? {
                            seen = seen.saturating_add(1);
                            if seen > MAX_APP_LIST_ENTRIES {
                                return Err(de::Error::custom(format!(
                                    "app launch allowlist exceeds max capacity {MAX_APP_LIST_ENTRIES}"
                                )));
                            }
                            validate_app_identifier(&raw_entry).map_err(de::Error::custom)?;
                            normalized.insert(normalize_app_key(&raw_entry));
                        }
                        Ok(normalized)
                    }
                }

                deserializer.deserialize_seq(AllowedSeqVisitor)
            }
        }

        struct AllowlistVisitor;

        impl<'de> Visitor<'de> for AllowlistVisitor {
            type Value = AppLaunchAllowlist;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct AppLaunchAllowlist")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let allowed = seq
                    .next_element_seed(BoundedAllowedSeed)?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                Ok(AppLaunchAllowlist { allowed })
            }

            fn visit_map<V: MapAccess<'de>>(self, mut map: V) -> Result<Self::Value, V::Error> {
                let mut allowed: Option<BTreeSet<String>> = None;
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Allowed => {
                            if allowed.is_some() {
                                return Err(de::Error::duplicate_field("allowed"));
                            }
                            allowed = Some(map.next_value_seed(BoundedAllowedSeed)?);
                        }
                    }
                }
                let allowed = allowed.ok_or_else(|| de::Error::missing_field("allowed"))?;
                Ok(AppLaunchAllowlist { allowed })
            }
        }

        const FIELDS: &[&str] = &["allowed"];
        deserializer.deserialize_struct("AppLaunchAllowlist", FIELDS, AllowlistVisitor)
    }
}

impl AppLaunchAllowlist {
    /// Construct an empty fail-closed allowlist (denies every `launch_app` call).
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an allowlist from an iterator of permitted application IDs/names.
    pub fn from_allowed<I, S>(apps: I) -> Result<Self, DesktopError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut list = Self::new();
        for app in apps {
            list.allow(app.as_ref())?;
        }
        Ok(list)
    }

    /// Permit launching `app` (stored normalized as lowercase for case-insensitive exact matching).
    pub fn allow(&mut self, app: &str) -> Result<(), DesktopError> {
        validate_app_identifier(app)?;
        let key = normalize_app_key(app);
        if !self.allowed.contains(&key) && self.allowed.len() >= MAX_APP_LIST_ENTRIES {
            return Err(DesktopError::CapabilityDenied {
                operation: "app_allowlist".to_owned(),
                reason: format!("app launch allowlist reached max capacity {MAX_APP_LIST_ENTRIES}"),
            });
        }
        self.allowed.insert(key);
        Ok(())
    }

    /// True if `app` is a valid identifier matching an explicitly allowlisted entry.
    pub fn is_allowed(&self, app: &str) -> bool {
        if validate_app_identifier(app).is_err() {
            return false;
        }
        let key = normalize_app_key(app);
        !key.is_empty() && self.allowed.contains(&key)
    }

    /// True if no applications are currently allowlisted.
    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }

    /// Return all allowlisted normalized application identifiers.
    pub fn allowed_apps(&self) -> Vec<String> {
        self.allowed.iter().cloned().collect()
    }

    /// Enforce that `app` is explicitly allowlisted, failing closed with [`DesktopError::CapabilityDenied`].
    pub fn check_allowed(&self, app: &str) -> Result<(), DesktopError> {
        validate_app_identifier(app)?;
        if self.is_allowed(app) {
            return Ok(());
        }
        Err(DesktopError::CapabilityDenied {
            operation: "desktop.launch_app".to_owned(),
            reason: format!(
                "application `{app}` is not in the explicit desktop app launch allowlist"
            ),
        })
    }
}

/// Normalize an application identifier for case-insensitive allowlist and capability-handle checks.
pub fn normalize_app_key(app: &str) -> String {
    app.trim().to_ascii_lowercase()
}

/// Validate an application identifier fail-closed against oversized lengths, control characters,
/// NUL bytes, leading/trailing whitespace, path traversal, and shell metacharacters without
/// trimming prior to validation (`CS-34`, `CS-37`).
pub fn validate_app_identifier(app: &str) -> Result<(), DesktopError> {
    if app.len() > MAX_APP_ID_LEN {
        return Err(DesktopError::InvalidCallChain {
            message: format!(
                "application identifier length {} exceeds max {MAX_APP_ID_LEN}",
                app.len()
            ),
        });
    }
    if app.bytes().any(|byte| byte < 0x20 || byte == 0x7F) || app.chars().any(char::is_control) {
        return Err(DesktopError::InvalidCallChain {
            message: "application identifier must not contain NUL or control characters".to_owned(),
        });
    }
    if app.trim().is_empty() {
        return Err(DesktopError::InvalidCallChain {
            message: "application identifier must not be empty".to_owned(),
        });
    }
    if app != app.trim() {
        return Err(DesktopError::InvalidCallChain {
            message: "application identifier must not have leading or trailing whitespace"
                .to_owned(),
        });
    }
    if app.contains("..") {
        return Err(DesktopError::InvalidCallChain {
            message: "application identifier must not contain parent-directory traversal `..`"
                .to_owned(),
        });
    }
    if app
        .chars()
        .any(|ch| matches!(ch, ';' | '|' | '&' | '$' | '`' | '>' | '<'))
    {
        return Err(DesktopError::InvalidCallChain {
            message: "application identifier contains disallowed shell metacharacters".to_owned(),
        });
    }
    Ok(())
}

/// One node in an OS or window menu bar hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuBarItem {
    pub title: String,
    pub path: Vec<String>,
    pub enabled: bool,
    pub checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    #[serde(default)]
    pub children: Vec<MenuBarItem>,
}

/// Bounded menu bar inspection snapshot returned by `inspect_menu_bar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuBarSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    pub items: Vec<MenuBarItem>,
    pub truncated: bool,
}

impl MenuBarSnapshot {
    /// Parse a native menu bar JSON payload and enforce [`MAX_MENU_DEPTH`] and
    /// [`MAX_MENU_ITEMS`] bounds (`CS-37`, `CS-85`).
    pub(crate) fn parse_bounded_json(
        stdout: &str,
        platform_label: &str,
    ) -> Result<Self, DesktopError> {
        let mut snapshot: Self = serde_json::from_str(stdout.trim()).map_err(|err| {
            DesktopError::Backend(format!(
                "failed to parse {platform_label} menu bar JSON: {err}"
            ))
        })?;
        let mut remaining = MAX_MENU_ITEMS;
        let mut truncated = snapshot.truncated;
        snapshot.items = bound_menu_bar_items(snapshot.items, 0, &mut remaining, &mut truncated);
        snapshot.truncated = truncated;
        Ok(snapshot)
    }
}

fn bound_menu_bar_items(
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
            bound_menu_bar_items(item.children, depth.saturating_add(1), remaining, truncated);
        out.push(item);
    }
    out
}

/// Extract a bounded [`MenuBarSnapshot`] from an accessibility tree (`MenuBar` / `Menu` / `MenuItem`).
pub fn extract_menu_bar_from_ax(
    roots: &[AxNode],
    app: Option<String>,
    window_id: Option<String>,
) -> MenuBarSnapshot {
    fn collect_menu_bars(
        node: &AxNode,
        depth: usize,
        remaining: &mut usize,
        truncated: &mut bool,
        out: &mut Vec<MenuBarItem>,
    ) {
        if depth > MAX_MENU_DEPTH {
            *truncated = true;
            return;
        }
        if matches!(node.role, AxRole::MenuBar) {
            for child in &node.children {
                if let Some(item) = convert_menu_node(child, &[], 0, remaining, truncated) {
                    out.push(item);
                }
            }
            return;
        }
        for child in &node.children {
            collect_menu_bars(child, depth.saturating_add(1), remaining, truncated, out);
        }
    }

    fn convert_menu_node(
        node: &AxNode,
        prefix: &[String],
        depth: usize,
        remaining: &mut usize,
        truncated: &mut bool,
    ) -> Option<MenuBarItem> {
        if depth >= MAX_MENU_DEPTH || *remaining == 0 {
            *truncated = true;
            return None;
        }
        if !matches!(node.role, AxRole::Menu | AxRole::MenuItem | AxRole::MenuBar) {
            return None;
        }
        *remaining = remaining.saturating_sub(1);
        let title = node
            .title
            .clone()
            .filter(|text| !text.trim().is_empty())
            .unwrap_or_else(|| node.ax_ref.clone());
        let mut path = prefix.to_vec();
        path.push(title.clone());

        let mut children = Vec::new();
        for child in &node.children {
            if let Some(child_item) =
                convert_menu_node(child, &path, depth.saturating_add(1), remaining, truncated)
            {
                children.push(child_item);
            }
        }

        Some(MenuBarItem {
            title,
            path,
            enabled: node.enabled,
            checked: node.selected.unwrap_or(false),
            shortcut: node.description.clone(),
            children,
        })
    }

    let mut items = Vec::new();
    let mut remaining = MAX_MENU_ITEMS;
    let mut truncated = false;
    for root in roots {
        collect_menu_bars(root, 0, &mut remaining, &mut truncated, &mut items);
    }

    MenuBarSnapshot {
        app,
        window_id,
        items,
        truncated,
    }
}
