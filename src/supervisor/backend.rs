//! The interface that a desktop backend implements.

use crate::{
    coords::DisplayMappedPoint,
    keys::{GestureSpec, ParsedKeychord},
    types::{
        AxNode, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow, FeatureCaps, FrontApp,
    },
};

/// Pure-Rust N-API-free backend interface implemented by OS backends and [`crate::VirtualLinuxDesktopBackend`].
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
}
