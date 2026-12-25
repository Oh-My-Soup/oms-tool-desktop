//! Coordinate-safe full-screen, region, and window screenshot capture with real multimodal
//! [`ScreenshotImageRef`] / [`ContentBlock::ImageRef`] / [`ToolArtifact`] emission.

use base64::Engine as _;
use oms_contracts::{BlobRef, ContentBlock, ContentDigest, ToolArtifact};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::{
    apps::CaptureRegion,
    coords::{
        COORDINATE_SAFE_MAX_CAPTURE_HEIGHT, COORDINATE_SAFE_MAX_CAPTURE_WIDTH, CoordinateTransform,
        downscale_rgba_frame,
    },
    png_codec::{PNG_MEDIA_TYPE, ScreenshotImageRef},
    supervisor::{
        backend::{DesktopBackend, intersect_window_with_display},
        session::{DesktopScreenshot, DesktopSupervisor},
    },
    types::{CapturedFrame, DesktopDisplay, DesktopError, DisplaySelector},
};

#[derive(Serialize)]
struct ImageRefMetadata<'a> {
    blob_ref: &'a BlobRef,
    digest: &'a ContentDigest,
    media_type: &'a str,
    width: u32,
    height: u32,
    byte_size: u64,
}

fn serialize_image_ref_metadata<S: Serializer>(
    image_ref: &ScreenshotImageRef,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    ImageRefMetadata {
        blob_ref: &image_ref.blob_ref,
        digest: &image_ref.digest,
        media_type: &image_ref.media_type,
        width: image_ref.width,
        height: image_ref.height,
        byte_size: image_ref.byte_size,
    }
    .serialize(serializer)
}

/// Multimodal coordinate-safe screenshot artifact returned by [`DesktopSupervisor::capture_region`].
///
/// Serializes `image_ref` metadata without duplicating `screenshot.png_base64`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DesktopRegionScreenshot {
    pub region: CaptureRegion,
    pub screenshot: DesktopScreenshot,
    #[serde(serialize_with = "serialize_image_ref_metadata")]
    pub image_ref: ScreenshotImageRef,
}

impl<'de> Deserialize<'de> for DesktopRegionScreenshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            region: CaptureRegion,
            screenshot: DesktopScreenshot,
            image_ref: ScreenshotImageRef,
        }
        let mut raw = Raw::deserialize(deserializer)?;
        if raw.image_ref.png_base64.is_empty() {
            raw.image_ref.png_base64 = raw.screenshot.png_base64.clone();
        }
        Ok(Self {
            region: raw.region,
            screenshot: raw.screenshot,
            image_ref: raw.image_ref,
        })
    }
}

/// Multimodal coordinate-safe screenshot artifact returned by [`DesktopSupervisor::capture_window`].
///
/// Serializes `image_ref` metadata without duplicating `screenshot.png_base64`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DesktopWindowScreenshot {
    pub window_id: String,
    pub window_title: String,
    pub window_app: String,
    pub region: CaptureRegion,
    pub screenshot: DesktopScreenshot,
    #[serde(serialize_with = "serialize_image_ref_metadata")]
    pub image_ref: ScreenshotImageRef,
}

impl<'de> Deserialize<'de> for DesktopWindowScreenshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            window_id: String,
            window_title: String,
            window_app: String,
            region: CaptureRegion,
            screenshot: DesktopScreenshot,
            image_ref: ScreenshotImageRef,
        }
        let mut raw = Raw::deserialize(deserializer)?;
        if raw.image_ref.png_base64.is_empty() {
            raw.image_ref.png_base64 = raw.screenshot.png_base64.clone();
        }
        Ok(Self {
            window_id: raw.window_id,
            window_title: raw.window_title,
            window_app: raw.window_app,
            region: raw.region,
            screenshot: raw.screenshot,
            image_ref: raw.image_ref,
        })
    }
}

impl DesktopScreenshot {
    /// Parse the verified SHA-256 [`ContentDigest`] of this screenshot's PNG bytes.
    pub fn content_digest(&self) -> Result<ContentDigest, DesktopError> {
        ContentDigest::from_hex(&self.sha256_hex).map_err(|err| {
            DesktopError::Backend(format!("invalid screenshot sha256 digest: {err}"))
        })
    }

    /// Build the canonical content-addressed [`BlobRef`] (`blob:sha256:<hex>`) for this screenshot.
    pub fn blob_ref(&self) -> Result<BlobRef, DesktopError> {
        let digest = self.content_digest()?;
        Ok(BlobRef::from_sha256_digest(&digest))
    }

    /// Decode and verify the raw PNG bytes of this screenshot against its SHA-256 digest.
    pub fn png_bytes(&self) -> Result<Vec<u8>, DesktopError> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.png_base64)
            .map_err(|err| {
                DesktopError::Backend(format!("invalid screenshot PNG base64: {err}"))
            })?;
        let blob_ref = self.blob_ref()?;
        blob_ref
            .verify_sha256_bytes(&bytes)
            .map_err(|err| DesktopError::Backend(format!("screenshot digest mismatch: {err}")))?;
        Ok(bytes)
    }

    /// Build a verified multimodal [`ScreenshotImageRef`] carrying raw PNG bytes, SHA-256 digest,
    /// content-addressed [`BlobRef`], and width/height.
    pub fn to_image_ref(&self) -> Result<ScreenshotImageRef, DesktopError> {
        let bytes = self.png_bytes()?;
        ScreenshotImageRef::from_png_bytes(bytes)
    }

    /// Build the canonical [`ContentBlock::ImageRef`] for this screenshot.
    pub fn to_content_block(&self) -> Result<ContentBlock, DesktopError> {
        let blob_ref = self.blob_ref()?;
        Ok(ContentBlock::ImageRef {
            blob_ref,
            media_type: self.media_type.clone(),
        })
    }

    /// Build the paired [`ToolArtifact`] descriptor for this screenshot.
    pub fn to_tool_artifact(&self, name: impl Into<String>) -> Result<ToolArtifact, DesktopError> {
        let digest = self.content_digest()?;
        let blob_ref = BlobRef::from_sha256_digest(&digest);
        let byte_size = u64::try_from(self.png_byte_size).unwrap_or(u64::MAX);
        Ok(ToolArtifact {
            name: name.into(),
            media_type: self.media_type.clone(),
            blob_ref,
            digest,
            byte_size,
        })
    }
}

impl<B: DesktopBackend> DesktopSupervisor<B> {
    /// Capture an unredacted coordinate-safe (`<= 1280x896`) full-display screenshot.
    ///
    /// **Mandatory Security Invariant**: Fails closed with [`DesktopError::SecureInputBlocked`]
    /// whenever `backend.secure_input_active()` is true OR any listed window contains a
    /// `PasswordText` / `is_secure` `AxNode`, or when the backend cannot tell!
    pub fn capture_frame(
        &mut self,
        display_id: Option<&str>,
    ) -> Result<DesktopScreenshot, DesktopError> {
        self.check_capture_secure_freeze("capture_frame")?;
        let captured = self.backend.capture_raw_frame(display_id)?;
        // A password prompt can open while the frame is taken, and then it can be in the picture.
        self.check_capture_secure_freeze("capture_frame")?;
        let (screenshot, image_ref) = encode_screenshot(captured, false)?;
        self.record_image_ref_blob(&image_ref)?;
        self.set_last_transform(screenshot.transform);
        Ok(screenshot)
    }

    /// Capture an unredacted screenshot for the display hosting `window_id`, validating that
    /// `window_id` exists and failing closed if any window has an active password prompt or
    /// display resolution fails.
    pub(super) fn capture_window_frame(
        &mut self,
        window_id: &str,
    ) -> Result<DesktopScreenshot, DesktopError> {
        self.check_capture_secure_freeze("capture_frame")?;
        let windows = self.backend.list_windows()?;
        let window = windows
            .into_iter()
            .find(|win| win.id == window_id)
            .ok_or_else(|| DesktopError::WindowNotFound {
                window_id: window_id.to_owned(),
            })?;
        let displays = self.backend.displays()?;
        let display = DisplaySelector::Active
            .select(displays, Some(&window))?
            .into_iter()
            .next()
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "no active display matched selector `Active`".to_owned(),
            })?;
        self.capture_frame(Some(&display.id))
    }

    /// Capture a coordinate-safe (`<= 1280x896`) screenshot that automatically scrubs/blacks out
    /// the entire pixel buffer (`redacted = true`) if secure input or any window's `PasswordText` /
    /// `is_secure` prompt is active, or when the backend cannot tell.
    pub fn capture_frame_redacted(
        &mut self,
        display_id: Option<&str>,
    ) -> Result<DesktopScreenshot, DesktopError> {
        self.capture_frame_redacted_with_hint(display_id, false)
    }

    pub(super) fn capture_frame_redacted_with_hint(
        &mut self,
        display_id: Option<&str>,
        already_secure: bool,
    ) -> Result<DesktopScreenshot, DesktopError> {
        let was_secure = already_secure || self.detect_capture_secure_reason().is_some();
        let captured = self.backend.capture_raw_frame(display_id)?;
        let redact = was_secure || self.detect_capture_secure_reason().is_some();
        let (screenshot, image_ref) = encode_screenshot(captured, redact)?;
        if !screenshot.redacted {
            self.record_image_ref_blob(&image_ref)?;
        }
        self.set_last_transform(screenshot.transform);
        Ok(screenshot)
    }

    /// Capture a coordinate-safe (`<= 1280x896`) rectangular [`CaptureRegion`] screenshot and
    /// return its verified multimodal [`ScreenshotImageRef`].
    ///
    /// Fails closed with [`DesktopError::SecureInputBlocked`] whenever secure input or any
    /// password prompt is active (or cannot be inspected) unless `allow_redacted_on_secure` is `true`.
    pub fn capture_region(
        &mut self,
        display_id: Option<&str>,
        region: CaptureRegion,
        allow_redacted_on_secure: bool,
    ) -> Result<DesktopRegionScreenshot, DesktopError> {
        region.validate()?;
        let mut redact = false;
        if let Some(reason) = self.detect_capture_secure_reason() {
            if !allow_redacted_on_secure {
                return Err(DesktopError::SecureInputBlocked {
                    operation: "capture_region".to_owned(),
                    reason,
                });
            }
            redact = true;
        }
        let (display, raw_frame) = self.backend.capture_region_raw(display_id, region)?;
        if let Some(reason) = self.detect_capture_secure_reason() {
            if !allow_redacted_on_secure {
                return Err(DesktopError::SecureInputBlocked {
                    operation: "capture_region".to_owned(),
                    reason,
                });
            }
            redact = true;
        }

        let transform = CoordinateTransform::new(
            raw_frame.width,
            raw_frame.height,
            region.x,
            region.y,
            region.width,
            region.height,
            display.scale,
            COORDINATE_SAFE_MAX_CAPTURE_WIDTH,
            COORDINATE_SAFE_MAX_CAPTURE_HEIGHT,
        )?;
        let (screenshot, image_ref) =
            encode_frame_with_transform(&display.id, &raw_frame, transform, redact)?;
        if !screenshot.redacted {
            self.record_image_ref_blob(&image_ref)?;
        }
        self.set_last_transform(screenshot.transform);
        Ok(DesktopRegionScreenshot {
            region,
            screenshot,
            image_ref,
        })
    }

    /// Capture a coordinate-safe (`<= 1280x896`) screenshot isolated to `window_id` and return its
    /// verified multimodal [`ScreenshotImageRef`].
    ///
    /// Fails closed with [`DesktopError::SecureInputBlocked`] whenever secure input or any
    /// password prompt is active (or cannot be inspected) unless `allow_redacted_on_secure` is `true`.
    pub fn capture_window(
        &mut self,
        window_id: &str,
        allow_redacted_on_secure: bool,
    ) -> Result<DesktopWindowScreenshot, DesktopError> {
        let mut redact = false;
        if let Some(reason) = self.detect_capture_secure_reason() {
            if !allow_redacted_on_secure {
                return Err(DesktopError::SecureInputBlocked {
                    operation: "capture_window".to_owned(),
                    reason,
                });
            }
            redact = true;
        }
        let (display, window, raw_frame) = self.backend.capture_window_raw(window_id)?;
        if let Some(reason) = self.detect_capture_secure_reason() {
            if !allow_redacted_on_secure {
                return Err(DesktopError::SecureInputBlocked {
                    operation: "capture_window".to_owned(),
                    reason,
                });
            }
            redact = true;
        }

        let region = intersect_window_with_display(&window, &display)?;
        let transform = CoordinateTransform::new(
            raw_frame.width,
            raw_frame.height,
            region.x,
            region.y,
            region.width,
            region.height,
            display.scale,
            COORDINATE_SAFE_MAX_CAPTURE_WIDTH,
            COORDINATE_SAFE_MAX_CAPTURE_HEIGHT,
        )?;
        let (screenshot, image_ref) =
            encode_frame_with_transform(&display.id, &raw_frame, transform, redact)?;
        if !screenshot.redacted {
            self.record_image_ref_blob(&image_ref)?;
        }
        self.set_last_transform(screenshot.transform);
        Ok(DesktopWindowScreenshot {
            window_id: window.id,
            window_title: window.title,
            window_app: window.app,
            region,
            screenshot,
            image_ref,
        })
    }
}

/// Scale a captured display frame for the model without mutating `last_transform` until
/// blob persistence succeeds.
fn encode_screenshot(
    (display, raw_frame): (DesktopDisplay, CapturedFrame),
    redact_pixels: bool,
) -> Result<(DesktopScreenshot, ScreenshotImageRef), DesktopError> {
    let transform = CoordinateTransform::for_display_coordinate_safe(&display)?;
    encode_frame_with_transform(&display.id, &raw_frame, transform, redact_pixels)
}

fn encode_frame_with_transform(
    display_id: &str,
    raw_frame: &CapturedFrame,
    transform: CoordinateTransform,
    redact_pixels: bool,
) -> Result<(DesktopScreenshot, ScreenshotImageRef), DesktopError> {
    let scaled_frame = if redact_pixels {
        let mut scrubbed = CapturedFrame::solid(
            transform.model_width,
            transform.model_height,
            [0, 0, 0, 255],
        )?;
        scrubbed.redacted = true;
        scrubbed
    } else {
        downscale_rgba_frame(raw_frame, &transform)?
    };

    let png_bytes = scaled_frame.encode_png()?;
    let mut hasher = Sha256::new();
    hasher.update(&png_bytes);
    let sha256_hex = hex_encode(&hasher.finalize());
    let png_byte_size = png_bytes.len();
    let image_ref = ScreenshotImageRef::from_png_bytes(png_bytes)?;
    let png_base64 = image_ref.png_base64.clone();

    let screenshot = DesktopScreenshot {
        display_id: display_id.to_owned(),
        native_width: transform.native_pixel_width,
        native_height: transform.native_pixel_height,
        model_width: transform.model_width,
        model_height: transform.model_height,
        dpi_scale: transform.dpi_scale,
        coordinate_safe: transform.model_width <= COORDINATE_SAFE_MAX_CAPTURE_WIDTH
            && transform.model_height <= COORDINATE_SAFE_MAX_CAPTURE_HEIGHT,
        redacted: scaled_frame.redacted,
        media_type: PNG_MEDIA_TYPE.to_owned(),
        png_byte_size,
        sha256_hex,
        png_base64,
        transform,
    };
    Ok((screenshot, image_ref))
}

#[expect(
    clippy::indexing_slicing,
    reason = "a nibble is at most 15 and HEX has 16 entries"
)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
