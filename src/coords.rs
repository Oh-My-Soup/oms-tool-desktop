//! Coordinate-safe capture sizing (`<= 1280x896`), pure-Rust RGBA downscaling, and
//! bidirectional model-screenshot <-> native-display pointer coordinate mapping
//! (matching upstream `packages/coding-agent/src/tools/computer.ts` lines 40–57 and
//! `crates/natives/src/desktop/frame.rs`).

use crate::types::{CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow};
use serde::{Deserialize, Serialize};

/// Empirically verified maximum model-visible screenshot width preserving 1:1 coordinate fidelity.
pub const COORDINATE_SAFE_MAX_CAPTURE_WIDTH: u32 = 1280;

/// Empirically verified maximum model-visible screenshot height preserving 1:1 coordinate fidelity.
pub const COORDINATE_SAFE_MAX_CAPTURE_HEIGHT: u32 = 896;

/// Native physical pixel + global logical desktop coordinates mapped from a model screenshot point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DisplayMappedPoint {
    /// Coordinate in the model-visible downscaled screenshot (`[0, model_width) x [0, model_height)`).
    pub model_x: f64,
    pub model_y: f64,
    /// Exact native physical pixel coordinate in the unscaled source capture (`[0, native_pixel_width) x [0, native_pixel_height)`).
    pub native_pixel_x: f64,
    pub native_pixel_y: f64,
    /// Global logical desktop coordinate accounting for display/window origin and DPI scale factor.
    pub logical_x: f64,
    pub logical_y: f64,
}

/// Exact aspect-preserving coordinate transform between a native display or window capture
/// and its coordinate-safe model-visible screenshot (`<= 1280x896`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CoordinateTransform {
    pub native_pixel_width: u32,
    pub native_pixel_height: u32,
    pub model_width: u32,
    pub model_height: u32,
    pub origin_logical_x: i32,
    pub origin_logical_y: i32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub dpi_scale: f64,
}

impl CoordinateTransform {
    /// Construct a coordinate-safe transform bounded by `(max_width, max_height)` (never upscaling).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        native_pixel_width: u32,
        native_pixel_height: u32,
        origin_logical_x: i32,
        origin_logical_y: i32,
        logical_width: u32,
        logical_height: u32,
        dpi_scale: f64,
        max_width: u32,
        max_height: u32,
    ) -> Result<Self, DesktopError> {
        if native_pixel_width == 0
            || native_pixel_height == 0
            || logical_width == 0
            || logical_height == 0
            || max_width == 0
            || max_height == 0
        {
            return Err(DesktopError::InvalidCoordinate {
                message: "display, logical, and max capture dimensions must all be >= 1".to_owned(),
            });
        }
        if !dpi_scale.is_finite() || dpi_scale <= 0.0 {
            return Err(DesktopError::InvalidCoordinate {
                message: format!("invalid display dpi_scale `{dpi_scale}`"),
            });
        }

        let ratio_w = f64::from(max_width) / f64::from(native_pixel_width);
        let ratio_h = f64::from(max_height) / f64::from(native_pixel_height);
        let ratio = 1.0_f64.min(ratio_w).min(ratio_h);

        let model_width = (f64::from(native_pixel_width) * ratio)
            .round()
            .clamp(1.0, f64::from(max_width)) as u32;
        let model_height = (f64::from(native_pixel_height) * ratio)
            .round()
            .clamp(1.0, f64::from(max_height)) as u32;

        Ok(Self {
            native_pixel_width,
            native_pixel_height,
            model_width,
            model_height,
            origin_logical_x,
            origin_logical_y,
            logical_width,
            logical_height,
            dpi_scale,
        })
    }

    /// Construct a coordinate-safe (`<= 1280x896`) transform for a [`DesktopDisplay`].
    pub fn for_display_coordinate_safe(display: &DesktopDisplay) -> Result<Self, DesktopError> {
        Self::new(
            display.pixel_width,
            display.pixel_height,
            display.x,
            display.y,
            display.width,
            display.height,
            display.scale,
            COORDINATE_SAFE_MAX_CAPTURE_WIDTH,
            COORDINATE_SAFE_MAX_CAPTURE_HEIGHT,
        )
    }

    /// Construct a coordinate-safe (`<= 1280x896`) transform for an isolated [`DesktopWindow`].
    pub fn for_window_coordinate_safe(
        window: &DesktopWindow,
        dpi_scale: f64,
    ) -> Result<Self, DesktopError> {
        let px_w = (f64::from(window.width) * dpi_scale).round().max(1.0) as u32;
        let px_h = (f64::from(window.height) * dpi_scale).round().max(1.0) as u32;
        Self::new(
            px_w,
            px_h,
            window.x,
            window.y,
            window.width,
            window.height,
            dpi_scale,
            COORDINATE_SAFE_MAX_CAPTURE_WIDTH,
            COORDINATE_SAFE_MAX_CAPTURE_HEIGHT,
        )
    }

    /// Convenience constructor for native pixel resolution `(native_w, native_h)` at `1.0` scale
    /// into the standard `1280x896` coordinate-safe bounding box.
    pub fn from_native_resolution(native_w: u32, native_h: u32) -> Result<Self, DesktopError> {
        Self::new(
            native_w,
            native_h,
            0,
            0,
            native_w,
            native_h,
            1.0,
            COORDINATE_SAFE_MAX_CAPTURE_WIDTH,
            COORDINATE_SAFE_MAX_CAPTURE_HEIGHT,
        )
    }

    /// True iff `model_width <= 1280 && model_height <= 896`.
    pub const fn is_coordinate_safe(&self) -> bool {
        self.model_width <= COORDINATE_SAFE_MAX_CAPTURE_WIDTH
            && self.model_height <= COORDINATE_SAFE_MAX_CAPTURE_HEIGHT
    }

    /// Forward map: native display pixel coordinate `(native_x, native_y)` -> model screenshot `(model_x, model_y)`.
    pub fn display_to_model_point(
        &self,
        native_x: f64,
        native_y: f64,
    ) -> Result<(f64, f64), DesktopError> {
        if !native_x.is_finite()
            || !native_y.is_finite()
            || native_x < 0.0
            || native_y < 0.0
            || native_x >= f64::from(self.native_pixel_width)
            || native_y >= f64::from(self.native_pixel_height)
        {
            return Err(DesktopError::InvalidCoordinate {
                message: format!(
                    "native pixel ({native_x}, {native_y}) is outside native frame ({}x{} px)",
                    self.native_pixel_width, self.native_pixel_height
                ),
            });
        }
        let mx = native_x * f64::from(self.model_width) / f64::from(self.native_pixel_width);
        let my = native_y * f64::from(self.model_height) / f64::from(self.native_pixel_height);
        Ok((mx, my))
    }

    /// Forward map: global logical desktop point `(logical_x, logical_y)` -> model screenshot `(model_x, model_y)`.
    pub fn logical_to_model_point(
        &self,
        logical_x: f64,
        logical_y: f64,
    ) -> Result<(f64, f64), DesktopError> {
        let rel_x = logical_x - f64::from(self.origin_logical_x);
        let rel_y = logical_y - f64::from(self.origin_logical_y);
        if !rel_x.is_finite()
            || !rel_y.is_finite()
            || rel_x < 0.0
            || rel_y < 0.0
            || rel_x >= f64::from(self.logical_width)
            || rel_y >= f64::from(self.logical_height)
        {
            return Err(DesktopError::InvalidCoordinate {
                message: format!(
                    "logical point ({logical_x}, {logical_y}) is outside captured target bounds"
                ),
            });
        }
        let mx = rel_x * f64::from(self.model_width) / f64::from(self.logical_width);
        let my = rel_y * f64::from(self.model_height) / f64::from(self.logical_height);
        Ok((mx, my))
    }

    /// Inverse map: model-visible screenshot pixel `(model_x, model_y)` -> exact native physical
    /// pixel AND global logical desktop coordinates so clicks land on the exact pixel the model saw!
    pub fn model_to_display_point(
        &self,
        model_x: f64,
        model_y: f64,
    ) -> Result<DisplayMappedPoint, DesktopError> {
        if !model_x.is_finite()
            || !model_y.is_finite()
            || model_x < 0.0
            || model_y < 0.0
            || model_x >= f64::from(self.model_width)
            || model_y >= f64::from(self.model_height)
        {
            return Err(DesktopError::InvalidCoordinate {
                message: format!(
                    "model coordinate ({model_x}, {model_y}) is outside last capture frame ({}x{} px)",
                    self.model_width, self.model_height
                ),
            });
        }

        let native_pixel_x =
            model_x * f64::from(self.native_pixel_width) / f64::from(self.model_width);
        let native_pixel_y =
            model_y * f64::from(self.native_pixel_height) / f64::from(self.model_height);

        let logical_x = f64::from(self.origin_logical_x)
            + model_x * f64::from(self.logical_width) / f64::from(self.model_width);
        let logical_y = f64::from(self.origin_logical_y)
            + model_y * f64::from(self.logical_height) / f64::from(self.model_height);

        Ok(DisplayMappedPoint {
            model_x,
            model_y,
            native_pixel_x,
            native_pixel_y,
            logical_x,
            logical_y,
        })
    }
}

/// Downscale a native [`CapturedFrame`] into the coordinate-safe `(max_width, max_height)` box
/// using deterministic area/bilinear resampling in 100% safe Rust.
pub fn downscale_rgba_frame(
    source: &CapturedFrame,
    transform: &CoordinateTransform,
) -> Result<CapturedFrame, DesktopError> {
    if source.width != transform.native_pixel_width
        || source.height != transform.native_pixel_height
    {
        return Err(DesktopError::InvalidCoordinate {
            message: format!(
                "source frame {}x{} does not match transform native dimensions {}x{}",
                source.width,
                source.height,
                transform.native_pixel_width,
                transform.native_pixel_height
            ),
        });
    }

    let dst_w = transform.model_width;
    let dst_h = transform.model_height;
    if dst_w == source.width && dst_h == source.height {
        return Ok(source.clone());
    }

    let src_w = source.width as usize;
    let src_h = source.height as usize;
    let out_w = dst_w as usize;
    let out_h = dst_h as usize;
    let mut dst_rgba = vec![0u8; out_w * out_h * 4];

    for dy in 0..out_h {
        let sy_center = ((dy as f64 + 0.5) * (src_h as f64) / (out_h as f64) - 0.5)
            .clamp(0.0, (src_h - 1) as f64);
        let y0 = sy_center.floor() as usize;
        let y1 = (y0 + 1).min(src_h - 1);
        let wy = sy_center - (y0 as f64);

        for dx in 0..out_w {
            let sx_center = ((dx as f64 + 0.5) * (src_w as f64) / (out_w as f64) - 0.5)
                .clamp(0.0, (src_w - 1) as f64);
            let x0 = sx_center.floor() as usize;
            let x1 = (x0 + 1).min(src_w - 1);
            let wx = sx_center - (x0 as f64);

            let idx00 = (y0 * src_w + x0) * 4;
            let idx10 = (y0 * src_w + x1) * 4;
            let idx01 = (y1 * src_w + x0) * 4;
            let idx11 = (y1 * src_w + x1) * 4;
            let dst_idx = (dy * out_w + dx) * 4;

            for c in 0..4 {
                let p00 = f64::from(source.rgba[idx00 + c]);
                let p10 = f64::from(source.rgba[idx10 + c]);
                let p01 = f64::from(source.rgba[idx01 + c]);
                let p11 = f64::from(source.rgba[idx11 + c]);
                let top = p00 * (1.0 - wx) + p10 * wx;
                let bot = p01 * (1.0 - wx) + p11 * wx;
                let val = (top * (1.0 - wy) + bot * wy).round().clamp(0.0, 255.0) as u8;
                dst_rgba[dst_idx + c] = val;
            }
        }
    }

    Ok(CapturedFrame {
        width: dst_w,
        height: dst_h,
        rgba: dst_rgba,
        redacted: source.redacted,
    })
}
