//! Coordinate-safe capture sizing (`<= 1280x896`), pure-Rust RGBA downscaling, and
//! bidirectional model-screenshot <-> native-display pointer coordinate mapping backed directly
//! by the Verus-verified `oms-compaction-kernel` overflow-free integer coordinate primitives
//! (matching upstream `packages/coding-agent/src/tools/computer.ts` lines 40–57 and
//! `crates/natives/src/desktop/frame.rs`).

use oms_compaction_kernel::{
    CompactionKernelError, MAX_CAPTURE_H, MAX_CAPTURE_W, fit_capture_dimensions,
    fit_standard_capture_dimensions, map_model_point_to_native,
};
use serde::{Deserialize, Serialize};

use crate::types::{CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow};

/// Empirically verified maximum model-visible screenshot width preserving 1:1 coordinate fidelity
/// (sourced directly from Verus-verified [`oms_compaction_kernel::MAX_CAPTURE_W`]).
pub const COORDINATE_SAFE_MAX_CAPTURE_WIDTH: u32 = MAX_CAPTURE_W;

/// Empirically verified maximum model-visible screenshot height preserving 1:1 coordinate fidelity
/// (sourced directly from Verus-verified [`oms_compaction_kernel::MAX_CAPTURE_H`]).
pub const COORDINATE_SAFE_MAX_CAPTURE_HEIGHT: u32 = MAX_CAPTURE_H;

fn map_kernel_error(err: CompactionKernelError) -> DesktopError {
    match err {
        CompactionKernelError::ZeroDimension => DesktopError::InvalidCoordinate {
            message: "display, logical, and max capture dimensions must all be >= 1".to_owned(),
        },
        CompactionKernelError::CoordinateOutOfBounds => DesktopError::InvalidCoordinate {
            message: "coordinate is outside verified capture bounds".to_owned(),
        },
        other => DesktopError::InvalidCoordinate {
            message: format!("verified compaction kernel coordinate error: {other:?}"),
        },
    }
}

fn clamp_strictly_below(val: f64, upper: u32) -> f64 {
    let limit = f64::from(upper);
    if val >= limit {
        limit.next_down()
    } else if val < 0.0 {
        0.0
    } else {
        val
    }
}

/// Project a coordinate `(x, y)` in `[0, src_w) x [0, src_h)` into `[0, dst_w) x [0, dst_h)`
/// using the Verus-verified overflow-free integer projection
/// [`oms_compaction_kernel::map_model_point_to_native`] for the base pixel quotient and widened
/// `u64` exact rational remainder + sub-pixel offset preservation.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "x and y are checked to lie in [0, u32 source size) before flooring; remainders are below a u32 divisor, so exact in f64"
)]
fn project_point_verified(
    x: f64,
    y: f64,
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    out_of_bounds_msg: impl FnOnce() -> String,
) -> Result<(f64, f64), DesktopError> {
    if !x.is_finite()
        || !y.is_finite()
        || x < 0.0
        || y < 0.0
        || x >= f64::from(src_w)
        || y >= f64::from(src_h)
    {
        return Err(DesktopError::InvalidCoordinate {
            message: out_of_bounds_msg(),
        });
    }

    // Because `0.0 <= x < src_w` and every `u32` is exactly representable in `f64`,
    // `ix < src_w` and `iy < src_h`, while `fx, fy` lie in `[0.0, 1.0)`.
    let ix = x.floor() as u32;
    let iy = y.floor() as u32;
    let fx = x - f64::from(ix);
    let fy = y - f64::from(iy);

    // Execute Verus-verified overflow-free `u64` integer projection `floor((i * dst) / src)`.
    let (base_x, base_y) =
        map_model_point_to_native(ix, iy, src_w, src_h, dst_w, dst_h).map_err(map_kernel_error)?;

    // Exact widened `u64` remainder (`u32::MAX * u32::MAX < u64::MAX`, zero overflow):
    // `((ix + f) * dst) / src = base + (rem + f * dst) / src`.
    let rem_x = (u64::from(ix) * u64::from(dst_w)) % u64::from(src_w);
    let rem_y = (u64::from(iy) * u64::from(dst_h)) % u64::from(src_h);

    let px = if rem_x == 0 && fx == 0.0 {
        f64::from(base_x)
    } else {
        let raw = f64::from(base_x) + (rem_x as f64 + fx * f64::from(dst_w)) / f64::from(src_w);
        clamp_strictly_below(raw, dst_w)
    };
    let py = if rem_y == 0 && fy == 0.0 {
        f64::from(base_y)
    } else {
        let raw = f64::from(base_y) + (rem_y as f64 + fy * f64::from(dst_h)) / f64::from(src_h);
        clamp_strictly_below(raw, dst_h)
    };

    Ok((px, py))
}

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
    /// Construct a coordinate-safe transform bounded by `(max_width, max_height)` (never upscaling),
    /// using the Verus-verified overflow-free `oms-compaction-kernel` capture dimension fitter.
    #[expect(
        clippy::too_many_arguments,
        reason = "public constructor signature used by other crates"
    )]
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
        if logical_width == 0 || logical_height == 0 {
            return Err(DesktopError::InvalidCoordinate {
                message: "display, logical, and max capture dimensions must all be >= 1".to_owned(),
            });
        }
        if !dpi_scale.is_finite() || dpi_scale <= 0.0 {
            return Err(DesktopError::InvalidCoordinate {
                message: format!("invalid display dpi_scale `{dpi_scale}`"),
            });
        }

        let (model_width, model_height) =
            if max_width == MAX_CAPTURE_W && max_height == MAX_CAPTURE_H {
                fit_standard_capture_dimensions(native_pixel_width, native_pixel_height)
            } else {
                fit_capture_dimensions(
                    native_pixel_width,
                    native_pixel_height,
                    max_width,
                    max_height,
                )
            }
            .map_err(map_kernel_error)?;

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
        if !dpi_scale.is_finite() || dpi_scale <= 0.0 {
            return Err(DesktopError::InvalidCoordinate {
                message: format!("invalid display dpi_scale `{dpi_scale}`"),
            });
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "value is clamped to [1, u32::MAX] and dpi_scale is finite"
        )]
        let px_w = if window.width == 0 {
            0
        } else {
            (f64::from(window.width) * dpi_scale)
                .round()
                .clamp(1.0, f64::from(u32::MAX)) as u32
        };
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "value is clamped to [1, u32::MAX] and dpi_scale is finite"
        )]
        let px_h = if window.height == 0 {
            0
        } else {
            (f64::from(window.height) * dpi_scale)
                .round()
                .clamp(1.0, f64::from(u32::MAX)) as u32
        };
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

    /// Exact Verus-verified overflow-free integer projection from model pixel `(model_x, model_y)`
    /// in `[0..model_width) x [0..model_height)` to native physical pixel `(nat_x, nat_y)`
    /// in `[0..native_pixel_width) x [0..native_pixel_height)`.
    pub fn model_pixel_to_native_pixel(
        &self,
        model_x: u32,
        model_y: u32,
    ) -> Result<(u32, u32), DesktopError> {
        map_model_point_to_native(
            model_x,
            model_y,
            self.model_width,
            self.model_height,
            self.native_pixel_width,
            self.native_pixel_height,
        )
        .map_err(map_kernel_error)
    }

    /// Exact Verus-verified overflow-free integer projection from native physical pixel
    /// `(native_x, native_y)` in `[0..native_pixel_width) x [0..native_pixel_height)` to
    /// model screenshot pixel `(model_x, model_y)` in `[0..model_width) x [0..model_height)`.
    pub fn native_pixel_to_model_pixel(
        &self,
        native_x: u32,
        native_y: u32,
    ) -> Result<(u32, u32), DesktopError> {
        map_model_point_to_native(
            native_x,
            native_y,
            self.native_pixel_width,
            self.native_pixel_height,
            self.model_width,
            self.model_height,
        )
        .map_err(map_kernel_error)
    }

    /// Forward map: native display pixel coordinate `(native_x, native_y)` -> model screenshot `(model_x, model_y)`.
    pub fn display_to_model_point(
        &self,
        native_x: f64,
        native_y: f64,
    ) -> Result<(f64, f64), DesktopError> {
        project_point_verified(
            native_x,
            native_y,
            self.native_pixel_width,
            self.native_pixel_height,
            self.model_width,
            self.model_height,
            || {
                format!(
                    "native pixel ({native_x}, {native_y}) is outside native frame ({}x{} px)",
                    self.native_pixel_width, self.native_pixel_height
                )
            },
        )
    }

    /// Forward map: global logical desktop point `(logical_x, logical_y)` -> model screenshot `(model_x, model_y)`.
    pub fn logical_to_model_point(
        &self,
        logical_x: f64,
        logical_y: f64,
    ) -> Result<(f64, f64), DesktopError> {
        let rel_x = logical_x - f64::from(self.origin_logical_x);
        let rel_y = logical_y - f64::from(self.origin_logical_y);
        project_point_verified(
            rel_x,
            rel_y,
            self.logical_width,
            self.logical_height,
            self.model_width,
            self.model_height,
            || {
                format!(
                    "logical point ({logical_x}, {logical_y}) is outside captured target bounds"
                )
            },
        )
    }

    /// Inverse map: model-visible screenshot pixel `(model_x, model_y)` -> exact native physical
    /// pixel AND global logical desktop coordinates so clicks land on the exact pixel the model saw!
    pub fn model_to_display_point(
        &self,
        model_x: f64,
        model_y: f64,
    ) -> Result<DisplayMappedPoint, DesktopError> {
        let oob = || {
            format!(
                "model coordinate ({model_x}, {model_y}) is outside last capture frame ({}x{} px)",
                self.model_width, self.model_height
            )
        };

        let (native_pixel_x, native_pixel_y) = project_point_verified(
            model_x,
            model_y,
            self.model_width,
            self.model_height,
            self.native_pixel_width,
            self.native_pixel_height,
            oob,
        )?;

        let (rel_logical_x, rel_logical_y) = project_point_verified(
            model_x,
            model_y,
            self.model_width,
            self.model_height,
            self.logical_width,
            self.logical_height,
            oob,
        )?;

        let logical_x = f64::from(self.origin_logical_x) + rel_logical_x;
        let logical_y = f64::from(self.origin_logical_y) + rel_logical_y;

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
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "indices derive from u32 frame dimensions and are exact in f64; sample coordinates and channel values are clamped non-negative before casting"
)]
pub fn downscale_rgba_frame(
    source: &CapturedFrame,
    transform: &CoordinateTransform,
) -> Result<CapturedFrame, DesktopError> {
    if source.width == 0
        || source.height == 0
        || transform.model_width == 0
        || transform.model_height == 0
    {
        return Err(DesktopError::InvalidCoordinate {
            message: "source and model capture dimensions must all be >= 1".to_owned(),
        });
    }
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
    let dst_len = out_w
        .checked_mul(out_h)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| DesktopError::InvalidCoordinate {
            message: "downscaled frame byte size overflowed".to_owned(),
        })?;
    let mut dst_rgba = vec![0u8; dst_len];

    let source_pixel = |offset: usize| {
        source
            .rgba
            .get(offset..)
            .and_then(<[u8]>::first_chunk::<4>)
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "source frame buffer is shorter than its dimensions".to_owned(),
            })
    };

    for (dy, dst_row) in dst_rgba.chunks_exact_mut(out_w * 4).enumerate() {
        let source_row = ((dy as f64 + 0.5) * (src_h as f64) / (out_h as f64) - 0.5)
            .clamp(0.0, (src_h - 1) as f64);
        let y0 = source_row.floor() as usize;
        let y1 = (y0 + 1).min(src_h - 1);
        let wy = source_row - (y0 as f64);

        for (dx, dst_pixel) in dst_row.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let source_col = ((dx as f64 + 0.5) * (src_w as f64) / (out_w as f64) - 0.5)
                .clamp(0.0, (src_w - 1) as f64);
            let x0 = source_col.floor() as usize;
            let x1 = (x0 + 1).min(src_w - 1);
            let wx = source_col - (x0 as f64);

            let idx00 = (y0 * src_w + x0) * 4;
            let idx10 = (y0 * src_w + x1) * 4;
            let idx01 = (y1 * src_w + x0) * 4;
            let idx11 = (y1 * src_w + x1) * 4;

            let channels = dst_pixel
                .iter_mut()
                .zip(source_pixel(idx00)?)
                .zip(source_pixel(idx10)?)
                .zip(source_pixel(idx01)?)
                .zip(source_pixel(idx11)?);
            for ((((out, &c00), &c10), &c01), &c11) in channels {
                let top = f64::from(c00) * (1.0 - wx) + f64::from(c10) * wx;
                let bot = f64::from(c01) * (1.0 - wx) + f64::from(c11) * wx;
                *out = (top * (1.0 - wy) + bot * wy).round().clamp(0.0, 255.0) as u8;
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
