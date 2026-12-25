//! The interface that a desktop backend implements.

use crate::{
    apps::{
        CaptureRegion, DesktopApp, LaunchAppRequest, LaunchedApp, MenuBarSnapshot,
        extract_menu_bar_from_ax,
    },
    coords::DisplayMappedPoint,
    display_awake::{DisplayAwakeConfig, DisplayAwakeHold},
    keys::{GestureSpec, ParsedKeychord},
    png_codec::crop_display_frame_to_region,
    types::{
        AxNode, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow, DisplaySelector,
        FeatureCaps, FrontApp,
    },
};

/// Pure-Rust N-API-free backend interface implemented by OS backends and
/// [`crate::VirtualLinuxDesktopBackend`].
///
/// Wave 2A methods (`capture_region_raw`, `capture_window_raw`, `list_apps`, `launch_app`,
/// `inspect_menu_bar`, `acquire_display_awake_hold`) carry backwards-compatible default
/// implementations so existing Wave 1 [`DesktopBackend`] implementors continue compiling unchanged.
pub trait DesktopBackend: Send + Sync {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError>;
    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError>;
    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError>;
    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError>;
    fn secure_input_active(&self) -> bool;
    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError>;
    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError>;
    fn dispatch_gesture(
        &mut self,
        window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError>;
    fn dispatch_keychord(
        &mut self,
        window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError>;
    fn dispatch_type_text(
        &mut self,
        window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError>;
    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError>;
    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError>;

    /// Capture a rectangular logical [`CaptureRegion`] from `display_id` (or the active/primary
    /// display when `None`). Defaults to cropping [`Self::capture_raw_frame`].
    fn capture_region_raw(
        &self,
        display_id: Option<&str>,
        region: CaptureRegion,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let (display, frame) = self.capture_raw_frame(display_id)?;
        let cropped = crop_display_frame_to_region(&display, &frame, region)?;
        Ok((display, cropped))
    }

    /// Capture the bounds of a specific window (`window_id`). Defaults to locating the window's
    /// hosting display and cropping its visible intersection with that display.
    fn capture_window_raw(
        &self,
        window_id: &str,
    ) -> Result<(DesktopDisplay, DesktopWindow, CapturedFrame), DesktopError> {
        let windows = self.list_windows()?;
        let window = windows
            .into_iter()
            .find(|win| win.id == window_id)
            .ok_or_else(|| DesktopError::WindowNotFound {
                window_id: window_id.to_owned(),
            })?;
        let displays = self.displays()?;
        let display = DisplaySelector::Active
            .select(displays, Some(&window))?
            .into_iter()
            .next()
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "no active display matched selector `Active`".to_owned(),
            })?;
        let region = intersect_window_with_display(&window, &display)?;
        let (captured_display, frame) = self.capture_region_raw(Some(&display.id), region)?;
        Ok((captured_display, window, frame))
    }

    /// List installed or currently running desktop applications. Defaults to synthesizing
    /// running entries from [`Self::list_windows`].
    fn list_apps(&self) -> Result<Vec<DesktopApp>, DesktopError> {
        let windows = self.list_windows()?;
        let mut apps = Vec::new();
        for win in windows {
            if !apps
                .iter()
                .any(|existing: &DesktopApp| existing.id == win.app && existing.pid == win.pid)
            {
                apps.push(DesktopApp {
                    id: win.app.clone(),
                    name: win.app,
                    executable: None,
                    running: true,
                    pid: win.pid,
                });
            }
        }
        Ok(apps)
    }

    /// Launch an allowlisted desktop application. Callers MUST enforce `R13` allowlist and
    /// capability grants before invoking this method.
    fn launch_app(&mut self, request: &LaunchAppRequest) -> Result<LaunchedApp, DesktopError> {
        let _ = request;
        Err(DesktopError::Backend(
            "application launching is not supported by this desktop backend".to_owned(),
        ))
    }

    /// Inspect the OS or window menu bar hierarchy. Defaults to extracting `MenuBar`/`Menu`/
    /// `MenuItem` nodes from the target or focused window's AX tree.
    fn inspect_menu_bar(&self, window_id: Option<&str>) -> Result<MenuBarSnapshot, DesktopError> {
        let windows = self.list_windows()?;
        let target = match window_id {
            Some(wid) => windows
                .into_iter()
                .find(|win| win.id == wid)
                .ok_or_else(|| DesktopError::WindowNotFound {
                    window_id: wid.to_owned(),
                })?,
            None => match windows.into_iter().find(|win| win.focused) {
                Some(win) => win,
                None => {
                    return Ok(MenuBarSnapshot {
                        app: None,
                        window_id: None,
                        items: Vec::new(),
                        truncated: false,
                    });
                }
            },
        };
        let roots = self.ax_tree(&target.id)?;
        Ok(extract_menu_bar_from_ax(
            &roots,
            Some(target.app),
            Some(target.id),
        ))
    }

    /// Acquire a scoped [`DisplayAwakeHold`] preventing display sleep until dropped.
    fn acquire_display_awake_hold(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<DisplayAwakeHold, DesktopError> {
        let _ = config;
        Err(DesktopError::Backend(
            "display-awake hold is not supported by this desktop backend".to_owned(),
        ))
    }
}

pub(crate) fn intersect_window_with_display(
    window: &DesktopWindow,
    display: &DesktopDisplay,
) -> Result<CaptureRegion, DesktopError> {
    let left = i64::from(window.x).max(i64::from(display.x));
    let top = i64::from(window.y).max(i64::from(display.y));
    let right = (i64::from(window.x) + i64::from(window.width))
        .min(i64::from(display.x) + i64::from(display.width));
    let bottom = (i64::from(window.y) + i64::from(window.height))
        .min(i64::from(display.y) + i64::from(display.height));
    if right <= left || bottom <= top {
        return Err(DesktopError::InvalidCoordinate {
            message: format!(
                "window `{}` does not intersect display `{}`",
                window.id, display.id
            ),
        });
    }
    let x = i32::try_from(left).map_err(|_| DesktopError::InvalidCoordinate {
        message: "window capture x coordinate out of i32 bounds".to_owned(),
    })?;
    let y = i32::try_from(top).map_err(|_| DesktopError::InvalidCoordinate {
        message: "window capture y coordinate out of i32 bounds".to_owned(),
    })?;
    let width = u32::try_from(right - left).map_err(|_| DesktopError::InvalidCoordinate {
        message: "window capture width out of u32 bounds".to_owned(),
    })?;
    let height = u32::try_from(bottom - top).map_err(|_| DesktopError::InvalidCoordinate {
        message: "window capture height out of u32 bounds".to_owned(),
    })?;
    let region = CaptureRegion {
        x,
        y,
        width,
        height,
    };
    region.validate()?;
    Ok(region)
}
