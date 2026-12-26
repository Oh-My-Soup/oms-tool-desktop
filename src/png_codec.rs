//! Pure-safe-Rust PNG decoding, RGBA cropping, and multimodal [`ScreenshotImageRef`]
//! construction for OMS [`ContentBlock::ImageRef`] & [`ToolArtifact`] emission
//! (`#![forbid(unsafe_code)]`, `CS-34`, `CS-36`, `CS-37`).

use std::{fmt, io::Read, sync::Arc};

use base64::Engine as _;
use flate2::read::ZlibDecoder;
use oms_contracts::{BlobRef, ContentBlock, ContentDigest, ToolArtifact};
use serde::{Deserialize, Serialize};

use crate::{
    apps::CaptureRegion,
    types::{CapturedFrame, DesktopDisplay, DesktopError},
};

/// Canonical MIME type emitted for desktop screenshots.
pub const PNG_MEDIA_TYPE: &str = "image/png";

/// Maximum accepted raw PNG byte length (`20 MiB`, aligned with `oms-provider-support`).
pub const MAX_SCREENSHOT_PNG_BYTES: usize = 20 * 1024 * 1024;

/// Maximum accepted PNG width or height in pixels (`CS-37`).
pub const MAX_PNG_DIMENSION: u32 = 16_384;

/// Maximum decoded RGBA8 buffer size in bytes (`128 MiB`, `CS-37`).
pub const MAX_DECODED_RGBA_BYTES: usize = 128 * 1024 * 1024;

/// Standard 8-byte RFC 2083 PNG magic header.
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Optional host callback invoked when a desktop screenshot emits a multimodal
/// [`ContentBlock::ImageRef`], allowing the host/session blob store to persist the raw PNG
/// bytes keyed by [`BlobRef`].
///
/// Arguments: `(blob_ref, canonical_media_type, raw_png_bytes)`.
pub type DesktopImageBlobRecorder =
    Arc<dyn Fn(&BlobRef, &str, &[u8]) -> Result<(), DesktopError> + Send + Sync>;

/// Verified multimodal PNG screenshot reference carrying raw PNG bytes, SHA-256 [`ContentDigest`],
/// content-addressed [`BlobRef`], and pixel dimensions.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotImageRef {
    pub blob_ref: BlobRef,
    pub digest: ContentDigest,
    pub media_type: String,
    pub width: u32,
    pub height: u32,
    pub byte_size: u64,
    #[serde(default)]
    pub png_base64: String,
    #[serde(skip)]
    png_bytes: Vec<u8>,
}

impl fmt::Debug for ScreenshotImageRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScreenshotImageRef")
            .field("blob_ref", &self.blob_ref)
            .field("digest", &self.digest)
            .field("media_type", &self.media_type)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("byte_size", &self.byte_size)
            .finish_non_exhaustive()
    }
}

impl ScreenshotImageRef {
    /// Construct a verified [`ScreenshotImageRef`] from raw PNG bytes, validating the PNG
    /// signature, bounded byte length, `IHDR`, chunk CRCs, `IDAT`, and terminating `IEND`
    /// fail-closed (`CS-34`, `CS-37`).
    pub fn from_png_bytes(png_bytes: Vec<u8>) -> Result<Self, DesktopError> {
        if png_bytes.is_empty() {
            return Err(DesktopError::Backend(
                "screenshot PNG payload must not be empty".to_owned(),
            ));
        }
        if png_bytes.len() > MAX_SCREENSHOT_PNG_BYTES {
            return Err(DesktopError::Backend(format!(
                "screenshot PNG payload ({} bytes) exceeds maximum of {MAX_SCREENSHOT_PNG_BYTES} bytes",
                png_bytes.len()
            )));
        }
        let (width, height) = validate_png_structure(&png_bytes)?;
        let digest = ContentDigest::sha256_of(&png_bytes);
        let blob_ref = BlobRef::from_sha256_digest(&digest);
        let byte_size = u64::try_from(png_bytes.len()).unwrap_or(u64::MAX);
        let png_base64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);

        Ok(Self {
            blob_ref,
            digest,
            media_type: PNG_MEDIA_TYPE.to_owned(),
            width,
            height,
            byte_size,
            png_base64,
            png_bytes,
        })
    }

    /// Borrow or decode the raw PNG bytes of this screenshot reference.
    pub fn to_png_bytes(&self) -> Result<Vec<u8>, DesktopError> {
        if !self.png_bytes.is_empty() {
            return Ok(self.png_bytes.clone());
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&self.png_base64)
            .map_err(|err| {
                DesktopError::Backend(format!("invalid screenshot PNG base64: {err}"))
            })?;
        self.blob_ref
            .verify_sha256_bytes(&decoded)
            .map_err(|err| DesktopError::Backend(format!("screenshot digest mismatch: {err}")))?;
        Ok(decoded)
    }

    /// Borrow in-memory PNG bytes directly when constructed locally (empty only after JSON
    /// round-trip deserialization, in which case [`Self::to_png_bytes`] decodes and verifies).
    pub fn cached_png_bytes(&self) -> &[u8] {
        &self.png_bytes
    }

    /// Build the canonical [`ContentBlock::ImageRef`] emitted in [`oms_contracts::ToolOutput`].
    pub fn to_content_block(&self) -> ContentBlock {
        ContentBlock::ImageRef {
            blob_ref: self.blob_ref.clone(),
            media_type: self.media_type.clone(),
        }
    }

    /// Build the paired [`ToolArtifact`] descriptor emitted in [`oms_contracts::ToolOutput`].
    pub fn to_tool_artifact(&self, name: impl Into<String>) -> ToolArtifact {
        ToolArtifact {
            name: name.into(),
            media_type: self.media_type.clone(),
            blob_ref: self.blob_ref.clone(),
            digest: self.digest.clone(),
            byte_size: self.byte_size,
        }
    }
}

/// Extract `(width, height)` from a valid PNG `IHDR` header (including `IHDR` length and CRC-32),
/// failing closed on invalid headers or oversized dimensions (`CS-34`, `CS-37`).
pub fn sniff_png_dimensions(bytes: &[u8]) -> Result<(u32, u32), DesktopError> {
    if bytes.get(..8) != Some(PNG_SIGNATURE.as_slice()) {
        return Err(DesktopError::Backend(
            "invalid PNG header: missing RFC 2083 PNG signature".to_owned(),
        ));
    }
    let len_bytes: [u8; 4] = bytes
        .get(8..12)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| DesktopError::Backend("truncated PNG IHDR length".to_owned()))?;
    if u32::from_be_bytes(len_bytes) != 13 {
        return Err(DesktopError::Backend(format!(
            "invalid PNG IHDR chunk length {}, expected 13",
            u32::from_be_bytes(len_bytes)
        )));
    }
    if bytes.get(12..16) != Some(b"IHDR".as_slice()) {
        return Err(DesktopError::Backend(
            "invalid PNG header: first chunk is not IHDR".to_owned(),
        ));
    }
    let ihdr_data = bytes
        .get(16..29)
        .ok_or_else(|| DesktopError::Backend("truncated PNG IHDR payload".to_owned()))?;
    let crc_bytes: [u8; 4] = bytes
        .get(29..33)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| DesktopError::Backend("truncated PNG IHDR CRC".to_owned()))?;
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(b"IHDR");
    hasher.update(ihdr_data);
    if hasher.finalize() != u32::from_be_bytes(crc_bytes) {
        return Err(DesktopError::Backend(
            "PNG IHDR chunk failed CRC-32 verification".to_owned(),
        ));
    }
    let hdr = parse_ihdr(ihdr_data)?;
    Ok((hdr.width, hdr.height))
}

fn validate_png_structure(png_bytes: &[u8]) -> Result<(u32, u32), DesktopError> {
    if png_bytes.len() > MAX_SCREENSHOT_PNG_BYTES {
        return Err(DesktopError::Backend(format!(
            "PNG byte size {} exceeds maximum of {MAX_SCREENSHOT_PNG_BYTES}",
            png_bytes.len()
        )));
    }
    if png_bytes.get(..8) != Some(PNG_SIGNATURE.as_slice()) {
        return Err(DesktopError::Backend(
            "invalid PNG header: missing RFC 2083 PNG signature".to_owned(),
        ));
    }

    let mut cursor = 8usize;
    let mut header: Option<PngHeader> = None;
    let mut saw_idat = false;
    let mut idat_total = 0usize;
    let mut saw_iend = false;

    while cursor < png_bytes.len() {
        let len_bytes: [u8; 4] = png_bytes
            .get(cursor..cursor.saturating_add(4))
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk length".to_owned()))?;
        let chunk_len = usize::try_from(u32::from_be_bytes(len_bytes))
            .map_err(|_| DesktopError::Backend("PNG chunk length overflowed usize".to_owned()))?;
        let type_start = cursor
            .checked_add(4)
            .ok_or_else(|| DesktopError::Backend("PNG chunk cursor overflow".to_owned()))?;
        let data_start = type_start
            .checked_add(4)
            .ok_or_else(|| DesktopError::Backend("PNG chunk cursor overflow".to_owned()))?;
        let data_end = data_start
            .checked_add(chunk_len)
            .ok_or_else(|| DesktopError::Backend("PNG chunk data end overflow".to_owned()))?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| DesktopError::Backend("PNG chunk CRC end overflow".to_owned()))?;

        let chunk_type: [u8; 4] = png_bytes
            .get(type_start..data_start)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk type".to_owned()))?;
        let data = png_bytes
            .get(data_start..data_end)
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk payload".to_owned()))?;
        let crc_bytes: [u8; 4] = png_bytes
            .get(data_end..crc_end)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk CRC".to_owned()))?;

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&chunk_type);
        hasher.update(data);
        if hasher.finalize() != u32::from_be_bytes(crc_bytes) {
            return Err(DesktopError::Backend(format!(
                "PNG chunk {:?} failed CRC-32 verification",
                String::from_utf8_lossy(&chunk_type)
            )));
        }

        if cursor == 8 && &chunk_type != b"IHDR" {
            return Err(DesktopError::Backend(
                "invalid PNG header: first chunk is not IHDR".to_owned(),
            ));
        }
        match &chunk_type {
            b"IHDR" => {
                if header.is_some() {
                    return Err(DesktopError::Backend("duplicate PNG IHDR chunk".to_owned()));
                }
                header = Some(parse_ihdr(data)?);
            }
            b"IDAT" => {
                saw_idat = true;
                idat_total = idat_total
                    .checked_add(data.len())
                    .ok_or_else(|| DesktopError::Backend("PNG IDAT size overflow".to_owned()))?;
                if idat_total > MAX_SCREENSHOT_PNG_BYTES {
                    return Err(DesktopError::Backend(
                        "PNG compressed IDAT stream exceeds max byte cap".to_owned(),
                    ));
                }
            }
            b"IEND" => {
                if !data.is_empty() {
                    return Err(DesktopError::Backend(
                        "PNG IEND chunk must have zero payload length".to_owned(),
                    ));
                }
                saw_iend = true;
                cursor = crc_end;
                break;
            }
            _ => {}
        }
        cursor = crc_end;
    }

    let hdr =
        header.ok_or_else(|| DesktopError::Backend("PNG is missing IHDR chunk".to_owned()))?;
    if !saw_idat {
        return Err(DesktopError::Backend(
            "PNG is missing image data (IDAT) chunk".to_owned(),
        ));
    }
    if !saw_iend {
        return Err(DesktopError::Backend(
            "PNG is missing terminating IEND chunk".to_owned(),
        ));
    }
    if cursor != png_bytes.len() {
        return Err(DesktopError::Backend(
            "PNG contains unexpected trailing bytes after IEND".to_owned(),
        ));
    }
    Ok((hdr.width, hdr.height))
}

/// Pure-safe-Rust RFC 2083 PNG decoder converting standard non-interlaced 8-bit PNG images
/// (Grayscale, RGB, Indexed `PLTE`+`tRNS`, Grayscale+Alpha, RGBA; all 5 scanline filters)
/// into a [`CapturedFrame`] with strict memory and CRC validation (`CS-34`, `CS-36`, `CS-37`).
pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<CapturedFrame, DesktopError> {
    if png_bytes.len() > MAX_SCREENSHOT_PNG_BYTES {
        return Err(DesktopError::Backend(format!(
            "PNG byte size {} exceeds maximum of {MAX_SCREENSHOT_PNG_BYTES}",
            png_bytes.len()
        )));
    }
    if png_bytes.get(..8) != Some(PNG_SIGNATURE.as_slice()) {
        return Err(DesktopError::Backend(
            "cannot decode PNG: missing PNG signature".to_owned(),
        ));
    }

    let mut cursor = 8usize;
    let mut header: Option<PngHeader> = None;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut transparency: Vec<u8> = Vec::new();
    let mut idat = Vec::new();
    let mut saw_iend = false;

    while cursor < png_bytes.len() {
        let len_bytes: [u8; 4] = png_bytes
            .get(cursor..cursor.saturating_add(4))
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk length".to_owned()))?;
        let chunk_len = usize::try_from(u32::from_be_bytes(len_bytes))
            .map_err(|_| DesktopError::Backend("PNG chunk length overflowed usize".to_owned()))?;
        let type_start = cursor
            .checked_add(4)
            .ok_or_else(|| DesktopError::Backend("PNG chunk cursor overflow".to_owned()))?;
        let data_start = type_start
            .checked_add(4)
            .ok_or_else(|| DesktopError::Backend("PNG chunk cursor overflow".to_owned()))?;
        let data_end = data_start
            .checked_add(chunk_len)
            .ok_or_else(|| DesktopError::Backend("PNG chunk data end overflow".to_owned()))?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| DesktopError::Backend("PNG chunk CRC end overflow".to_owned()))?;

        let chunk_type: [u8; 4] = png_bytes
            .get(type_start..data_start)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk type".to_owned()))?;
        let data = png_bytes
            .get(data_start..data_end)
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk payload".to_owned()))?;
        let crc_bytes: [u8; 4] = png_bytes
            .get(data_end..crc_end)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated PNG chunk CRC".to_owned()))?;

        let expected_crc = u32::from_be_bytes(crc_bytes);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&chunk_type);
        hasher.update(data);
        if hasher.finalize() != expected_crc {
            return Err(DesktopError::Backend(format!(
                "PNG chunk {:?} failed CRC-32 verification",
                String::from_utf8_lossy(&chunk_type)
            )));
        }

        if cursor == 8 && &chunk_type != b"IHDR" {
            return Err(DesktopError::Backend(
                "invalid PNG header: first chunk is not IHDR".to_owned(),
            ));
        }

        match &chunk_type {
            b"IHDR" => {
                if header.is_some() {
                    return Err(DesktopError::Backend("duplicate PNG IHDR chunk".to_owned()));
                }
                header = Some(parse_ihdr(data)?);
            }
            b"PLTE" => {
                if data.len() % 3 != 0 || data.len() > 256 * 3 {
                    return Err(DesktopError::Backend(
                        "invalid PNG PLTE chunk length".to_owned(),
                    ));
                }
                for &[red, green, blue] in data.as_chunks::<3>().0 {
                    palette.push([red, green, blue]);
                }
            }
            b"tRNS" => {
                transparency.extend_from_slice(data);
            }
            b"IDAT" => {
                let next_len = idat
                    .len()
                    .checked_add(data.len())
                    .ok_or_else(|| DesktopError::Backend("PNG IDAT size overflow".to_owned()))?;
                if next_len > MAX_SCREENSHOT_PNG_BYTES {
                    return Err(DesktopError::Backend(
                        "PNG compressed IDAT stream exceeds max byte cap".to_owned(),
                    ));
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => {
                if !data.is_empty() {
                    return Err(DesktopError::Backend(
                        "PNG IEND chunk must have zero payload length".to_owned(),
                    ));
                }
                saw_iend = true;
                cursor = crc_end;
                break;
            }
            _ => {}
        }

        cursor = crc_end;
    }

    let hdr =
        header.ok_or_else(|| DesktopError::Backend("PNG is missing IHDR chunk".to_owned()))?;
    if !saw_iend {
        return Err(DesktopError::Backend(
            "PNG is missing terminating IEND chunk".to_owned(),
        ));
    }
    if cursor != png_bytes.len() {
        return Err(DesktopError::Backend(
            "PNG contains unexpected trailing bytes after IEND".to_owned(),
        ));
    }

    let bpp = hdr.bytes_per_pixel();
    let width_usize = usize::try_from(hdr.width)
        .map_err(|_| DesktopError::Backend("PNG width overflowed usize".to_owned()))?;
    let height_usize = usize::try_from(hdr.height)
        .map_err(|_| DesktopError::Backend("PNG height overflowed usize".to_owned()))?;
    let rgba_len = width_usize
        .checked_mul(height_usize)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| DesktopError::Backend("PNG RGBA buffer size overflow".to_owned()))?;
    if rgba_len > MAX_DECODED_RGBA_BYTES {
        return Err(DesktopError::Backend(format!(
            "decoded PNG RGBA size {rgba_len} exceeds maximum of {MAX_DECODED_RGBA_BYTES} bytes"
        )));
    }

    let scanline_bytes = width_usize
        .checked_mul(bpp)
        .ok_or_else(|| DesktopError::Backend("PNG scanline width overflow".to_owned()))?;
    let raw_row_len = scanline_bytes
        .checked_add(1)
        .ok_or_else(|| DesktopError::Backend("PNG filtered row length overflow".to_owned()))?;
    let expected_inflated = raw_row_len
        .checked_mul(height_usize)
        .ok_or_else(|| DesktopError::Backend("PNG inflated buffer size overflow".to_owned()))?;

    let mut inflated = Vec::with_capacity(expected_inflated.min(MAX_DECODED_RGBA_BYTES));
    let take_cap = u64::try_from(expected_inflated.saturating_add(1)).unwrap_or(u64::MAX);
    ZlibDecoder::new(idat.as_slice())
        .take(take_cap)
        .read_to_end(&mut inflated)
        .map_err(|err| DesktopError::Backend(format!("PNG zlib decompression failed: {err}")))?;
    if inflated.len() != expected_inflated {
        return Err(DesktopError::Backend(format!(
            "PNG decompressed payload length {} does not match expected {expected_inflated}",
            inflated.len()
        )));
    }

    let mut prev_row = vec![0u8; scanline_bytes];
    let mut curr_row = vec![0u8; scanline_bytes];
    let mut rgba = Vec::with_capacity(rgba_len);

    for filtered_row in inflated.chunks_exact(raw_row_len) {
        let Some((&filter_type, src_bytes)) = filtered_row.split_first() else {
            return Err(DesktopError::Backend("empty PNG scanline".to_owned()));
        };
        unfilter_scanline(filter_type, src_bytes, &prev_row, &mut curr_row, bpp)?;
        expand_scanline_to_rgba(
            hdr.color_type,
            &curr_row,
            &palette,
            &transparency,
            &mut rgba,
        )?;
        prev_row.copy_from_slice(&curr_row);
    }

    Ok(CapturedFrame {
        width: hdr.width,
        height: hdr.height,
        rgba,
        redacted: false,
    })
}

#[derive(Debug, Clone, Copy)]
struct PngHeader {
    width: u32,
    height: u32,
    color_type: u8,
}

impl PngHeader {
    const fn bytes_per_pixel(self) -> usize {
        match self.color_type {
            0 | 3 => 1,
            2 => 3,
            4 => 2,
            _ => 4,
        }
    }
}

fn parse_ihdr(data: &[u8]) -> Result<PngHeader, DesktopError> {
    if data.len() != 13 {
        return Err(DesktopError::Backend(format!(
            "invalid PNG IHDR length {}, expected 13",
            data.len()
        )));
    }
    let width = u32::from_be_bytes(
        data.get(0..4)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated IHDR width".to_owned()))?,
    );
    let height = u32::from_be_bytes(
        data.get(4..8)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| DesktopError::Backend("truncated IHDR height".to_owned()))?,
    );
    if width == 0 || height == 0 || width > MAX_PNG_DIMENSION || height > MAX_PNG_DIMENSION {
        return Err(DesktopError::Backend(format!(
            "PNG dimensions {width}x{height} are outside allowed bounds 1..={MAX_PNG_DIMENSION}"
        )));
    }
    let bit_depth = *data
        .get(8)
        .ok_or_else(|| DesktopError::Backend("missing IHDR bit depth".to_owned()))?;
    let color_type = *data
        .get(9)
        .ok_or_else(|| DesktopError::Backend("missing IHDR color type".to_owned()))?;
    let compression = *data
        .get(10)
        .ok_or_else(|| DesktopError::Backend("missing IHDR compression".to_owned()))?;
    let filter_method = *data
        .get(11)
        .ok_or_else(|| DesktopError::Backend("missing IHDR filter method".to_owned()))?;
    let interlace = *data
        .get(12)
        .ok_or_else(|| DesktopError::Backend("missing IHDR interlace".to_owned()))?;

    if bit_depth != 8 {
        return Err(DesktopError::Backend(format!(
            "unsupported PNG bit depth {bit_depth} (only 8-bit channels supported)"
        )));
    }
    if !matches!(color_type, 0 | 2 | 3 | 4 | 6) {
        return Err(DesktopError::Backend(format!(
            "unsupported PNG color type {color_type}"
        )));
    }
    if compression != 0 || filter_method != 0 || interlace != 0 {
        return Err(DesktopError::Backend(format!(
            "unsupported PNG compression={compression} filter={filter_method} interlace={interlace}"
        )));
    }

    Ok(PngHeader {
        width,
        height,
        color_type,
    })
}

fn unfilter_scanline(
    filter_type: u8,
    src: &[u8],
    prev: &[u8],
    dst: &mut [u8],
    bpp: usize,
) -> Result<(), DesktopError> {
    if src.len() != dst.len() || prev.len() != dst.len() {
        return Err(DesktopError::Backend(
            "PNG scanline length mismatch during unfilter".to_owned(),
        ));
    }
    for idx in 0..src.len() {
        let raw = *src.get(idx).unwrap_or(&0);
        let left = idx
            .checked_sub(bpp)
            .and_then(|pos| dst.get(pos).copied())
            .unwrap_or(0);
        let above = prev.get(idx).copied().unwrap_or(0);
        let upper_left = idx
            .checked_sub(bpp)
            .and_then(|pos| prev.get(pos).copied())
            .unwrap_or(0);

        let recon = match filter_type {
            0 => raw,
            1 => raw.wrapping_add(left),
            2 => raw.wrapping_add(above),
            3 => {
                let avg =
                    u8::try_from(u16::midpoint(u16::from(left), u16::from(above))).unwrap_or(0);
                raw.wrapping_add(avg)
            }
            4 => raw.wrapping_add(paeth_predictor(left, above, upper_left)),
            other => {
                return Err(DesktopError::Backend(format!(
                    "unsupported PNG scanline filter type {other}"
                )));
            }
        };
        if let Some(slot) = dst.get_mut(idx) {
            *slot = recon;
        }
    }
    Ok(())
}

fn paeth_predictor(left: u8, above: u8, upper_left: u8) -> u8 {
    let left_i = i32::from(left);
    let above_i = i32::from(above);
    let upper_left_i = i32::from(upper_left);
    let estimate = left_i + above_i - upper_left_i;
    let dist_left = (estimate - left_i).abs();
    let dist_above = (estimate - above_i).abs();
    let dist_upper = (estimate - upper_left_i).abs();
    if dist_left <= dist_above && dist_left <= dist_upper {
        left
    } else if dist_above <= dist_upper {
        above
    } else {
        upper_left
    }
}

fn expand_scanline_to_rgba(
    color_type: u8,
    row: &[u8],
    palette: &[[u8; 3]],
    transparency: &[u8],
    rgba_out: &mut Vec<u8>,
) -> Result<(), DesktopError> {
    match color_type {
        0 => {
            for &gray in row {
                rgba_out.extend_from_slice(&[gray, gray, gray, 255]);
            }
        }
        2 => {
            for &[red, green, blue] in row.as_chunks::<3>().0 {
                rgba_out.extend_from_slice(&[red, green, blue, 255]);
            }
        }
        3 => {
            for &palette_idx in row {
                let idx = usize::from(palette_idx);
                let [red, green, blue] = *palette.get(idx).ok_or_else(|| {
                    DesktopError::Backend(format!("PNG palette index {idx} out of bounds"))
                })?;
                let alpha = transparency.get(idx).copied().unwrap_or(255);
                rgba_out.extend_from_slice(&[red, green, blue, alpha]);
            }
        }
        4 => {
            for &[gray, alpha] in row.as_chunks::<2>().0 {
                rgba_out.extend_from_slice(&[gray, gray, gray, alpha]);
            }
        }
        6 => {
            rgba_out.extend_from_slice(row);
        }
        other => {
            return Err(DesktopError::Backend(format!(
                "unsupported PNG color type {other}"
            )));
        }
    }
    Ok(())
}

/// Crop an RGBA8 [`CapturedFrame`] to pixel rectangle `(x, y, width, height)` fail-closed (`CS-34`, `CS-36`).
pub fn crop_rgba_frame(
    frame: &CapturedFrame,
    origin_x: u32,
    origin_y: u32,
    width: u32,
    height: u32,
) -> Result<CapturedFrame, DesktopError> {
    if width == 0 || height == 0 {
        return Err(DesktopError::InvalidCoordinate {
            message: "crop width and height must both be >= 1".to_owned(),
        });
    }
    let end_x = origin_x
        .checked_add(width)
        .ok_or_else(|| DesktopError::InvalidCoordinate {
            message: "crop right coordinate overflowed".to_owned(),
        })?;
    let end_y = origin_y
        .checked_add(height)
        .ok_or_else(|| DesktopError::InvalidCoordinate {
            message: "crop bottom coordinate overflowed".to_owned(),
        })?;
    if end_x > frame.width || end_y > frame.height {
        return Err(DesktopError::InvalidCoordinate {
            message: format!(
                "crop rectangle ({origin_x}, {origin_y}, {width}x{height}) exceeds frame {}x{}",
                frame.width, frame.height
            ),
        });
    }

    let frame_w = usize::try_from(frame.width).map_err(|_| DesktopError::InvalidCoordinate {
        message: "frame width overflowed usize".to_owned(),
    })?;
    let crop_x = usize::try_from(origin_x).map_err(|_| DesktopError::InvalidCoordinate {
        message: "crop x overflowed usize".to_owned(),
    })?;
    let crop_y = usize::try_from(origin_y).map_err(|_| DesktopError::InvalidCoordinate {
        message: "crop y overflowed usize".to_owned(),
    })?;
    let crop_w = usize::try_from(width).map_err(|_| DesktopError::InvalidCoordinate {
        message: "crop width overflowed usize".to_owned(),
    })?;
    let crop_h = usize::try_from(height).map_err(|_| DesktopError::InvalidCoordinate {
        message: "crop height overflowed usize".to_owned(),
    })?;

    let out_len = crop_w
        .checked_mul(crop_h)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| DesktopError::InvalidCoordinate {
            message: "cropped frame byte length overflowed".to_owned(),
        })?;
    let mut rgba = Vec::with_capacity(out_len);

    for row_idx in 0..crop_h {
        let src_row =
            crop_y
                .checked_add(row_idx)
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: "crop row index overflowed".to_owned(),
                })?;
        let start = src_row
            .checked_mul(frame_w)
            .and_then(|offset| offset.checked_add(crop_x))
            .and_then(|pixels| pixels.checked_mul(4))
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "crop byte offset overflowed".to_owned(),
            })?;
        let end = start.checked_add(crop_w.saturating_mul(4)).ok_or_else(|| {
            DesktopError::InvalidCoordinate {
                message: "crop row end offset overflowed".to_owned(),
            }
        })?;
        let slice = frame
            .rgba
            .get(start..end)
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "source RGBA buffer is shorter than declared dimensions".to_owned(),
            })?;
        rgba.extend_from_slice(slice);
    }

    Ok(CapturedFrame {
        width,
        height,
        rgba,
        redacted: frame.redacted,
    })
}

/// Crop a full-display [`CapturedFrame`] to a logical [`CaptureRegion`] on `display`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "region extents are validated to lie inside display bounds before scaling and clamping to u32 frame coordinates"
)]
pub fn crop_display_frame_to_region(
    display: &DesktopDisplay,
    frame: &CapturedFrame,
    region: CaptureRegion,
) -> Result<CapturedFrame, DesktopError> {
    region.validate_within_display(display)?;
    if !display.scale.is_finite() || display.scale <= 0.0 {
        return Err(DesktopError::InvalidCoordinate {
            message: format!("invalid display scale `{}`", display.scale),
        });
    }

    let rel_x = (i64::from(region.x) - i64::from(display.x)) as f64;
    let rel_y = (i64::from(region.y) - i64::from(display.y)) as f64;
    let scale_x = f64::from(frame.width) / f64::from(display.width.max(1));
    let scale_y = f64::from(frame.height) / f64::from(display.height.max(1));

    let px_x = (rel_x * scale_x)
        .floor()
        .clamp(0.0, f64::from(frame.width.saturating_sub(1))) as u32;
    let px_y = (rel_y * scale_y)
        .floor()
        .clamp(0.0, f64::from(frame.height.saturating_sub(1))) as u32;
    let max_w = frame.width.saturating_sub(px_x).max(1);
    let max_h = frame.height.saturating_sub(px_y).max(1);
    let px_w = (f64::from(region.width) * scale_x)
        .round()
        .clamp(1.0, f64::from(max_w)) as u32;
    let px_h = (f64::from(region.height) * scale_y)
        .round()
        .clamp(1.0, f64::from(max_h)) as u32;

    crop_rgba_frame(frame, px_x, px_y, px_w, px_h)
}
