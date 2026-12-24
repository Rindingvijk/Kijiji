//! Tier-1 Pure-Rust Structural Image Metadata Stripper & Pre-Ingest Blossom Guard
//! (`crates/adapter-blossom-security`, `ADR-0004`, `INT-03`, `NEG-05`, `SEC-P4S1-FU3`, `SEC-P4S2-04`).
//!
//! ZERO in-process PDF parsing (`0` `lopdf` dependency — PDFs belong exclusively in jailed
//! `services/pdf-sanitizer-worker`!).
//!
//! Structurally enforces strict rendering allowlists across ALL supported image formats:
//! - **JPEG:** retains ONLY safe `APP0` (`JFIF\0`), `APP2` (`ICC_PROFILE\0`), `APP14` (`Adobe`), and image
//!   coding segments — stripping `APP1` (EXIF/GPS/XMP), `APP0` `JFXX\0` thumbnails, non-ICC `APP2`
//!   (`MPF\0`/`FPXR\0`/JUMBF), `APP3`..`APP13`, `APP15`, `COM`, AND any trailing post-`EOI` polyglot bytes!
//! - **PNG:** strict rendering-chunk allowlist (`IHDR`, `PLTE`, `IDAT`, `IEND`, `tRNS`, `gAMA`, `cHRM`,
//!   `sRGB`, `iCCP`, `bKGD`, `pHYs`) + strips any trailing post-`IEND` bytes!
//! - **WebP:** strict RFC 9649 rendering-chunk allowlist (`VP8 `, `VP8L`, `VP8X`, `ALPH`, `ANIM`, `ANMF`,
//!   `ICCP`) + clears `VP8X` EXIF/XMP flags + strips any trailing post-RIFF bytes!
//!
//! Re-parses output after stripping and in `assert_image_metadata_clean` rejects ANY image where
//! `stripped_segments > 0` OR trailing bytes were discarded (`res.bytes != raw`), closing `SEC-P4S2-04`!

use bytes::Bytes;
use core_types::{DomainError, ErrorCode};
use img_parts::{
    jpeg::markers,
    png::Png,
    riff::RiffContent,
    webp::WebP,
    ImageEXIF,
};

/// Hard decompression-bomb pixel ceiling (`100 MP`, `MED-04`).
pub const MAX_IMAGE_PIXELS: u64 = 100_000_000;

/// Fails closed when declared image dimensions are zero or exceed `100 MP` (`MED-04`).
fn validate_image_dimensions(width: u64, height: u64, trace_id: &str) -> Result<(), DomainError> {
    if width == 0 || height == 0 || width.saturating_mul(height) > MAX_IMAGE_PIXELS {
        return Err(DomainError::new(
            ErrorCode::ModerationScanQuarantined,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("image dimensions are zero or exceed 100 MP decompression-bomb cap"));
    }
    Ok(())
}

/// Returns true for ITU-T T.81 JPEG Start-Of-Frame markers carrying `height`/`width` (`SOF0`..`SOF15`
/// excluding `DHT` `0xC4`, `JPG` `0xC8`, and `DAC` `0xCC`).
fn is_jpeg_sof_marker(marker: u8) -> bool {
    matches!(
        marker,
        0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
    )
}

/// Result of structurally sanitizing an image upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedImageResult {
    pub bytes: Vec<u8>,
    pub stripped_segments: usize,
    pub stripped_trailing_bytes: usize,
}

/// Structurally strips EXIF, GPS, IPTC, XMP, thumbnails, vendor chunks, and trailing polyglot bytes
/// from JPEG, PNG, or WebP images and verifies zero sensitive metadata survives (`NEG-05`, `SEC-P4S2-04`).
pub fn strip_image_metadata_strict(
    raw: &[u8],
    mime: &str,
    trace_id: &str,
) -> Result<SanitizedImageResult, DomainError> {
    match mime.to_ascii_lowercase().as_str() {
        "image/jpeg" => strip_jpeg(raw, trace_id),
        "image/png" => strip_png(raw, trace_id),
        "image/webp" => strip_webp(raw, trace_id),
        _ => Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("unsupported image MIME for structural metadata stripping")),
    }
}

/// Verifies that an image contains zero EXIF, IPTC, XMP, comment, vendor, or post-EOF trailing bytes.
/// Used server-side on Blossom `PUT /blossom/upload` so clients must strip BEFORE content-addressed hashing (`SEC-P4S2-04`).
pub fn assert_image_metadata_clean(
    raw: &[u8],
    mime: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    let res = strip_image_metadata_strict(raw, mime, trace_id)?;
    if res.stripped_segments > 0 || res.stripped_trailing_bytes > 0 || res.bytes != raw {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("image contains unstripped metadata segments, vendor chunks, or trailing post-EOF bytes"));
    }
    Ok(())
}

/// Strict allowlist for JPEG segments: rejects `COM` and any `APP*` except safe `APP0 JFIF\0`,
/// `APP2 ICC_PROFILE\0`, and `APP14 Adobe` (`SEC-P4S2-04` / `CR-P4S2-06`).
fn is_allowed_jpeg_marker_payload(marker: u8, payload: &[u8]) -> bool {
    match marker {
        markers::APP0 => payload.starts_with(b"JFIF\0"),
        markers::APP2 => payload.starts_with(b"ICC_PROFILE\0"),
        markers::APP14 => payload.starts_with(b"Adobe"),
        markers::APP1
        | markers::APP3
        | markers::APP4
        | markers::APP5
        | markers::APP6
        | markers::APP7
        | markers::APP8
        | markers::APP9
        | markers::APP10
        | markers::APP11
        | markers::APP12
        | markers::APP13
        | markers::APP15
        | markers::COM => false,
        _ => true,
    }
}

/// Pure ITU-T T.81 JPEG structural walker & rewriter handling BOTH baseline and multi-scan progressive JPEGs.
/// Strips ALL disallowed `APP*`/`COM` segments (even between progressive scans) AND truncates any trailing
/// post-`EOI` (`0xFF 0xD9`) polyglot / Android Motion Photo / MPF bytes (`SEC-P4S2-04`).
fn rewrite_jpeg_strict(raw: &[u8], trace_id: &str) -> Result<SanitizedImageResult, DomainError> {
    if raw.len() < 4 || raw[0] != 0xFF || raw[1] != markers::SOI {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("invalid JPEG SOI magic bytes"));
    }

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&[0xFF, markers::SOI]);

    let mut pos = 2usize;
    let mut stripped_segments = 0usize;
    let mut saw_eoi = false;
    let mut saw_sof = false;

    while pos < raw.len() {
        if raw[pos] != 0xFF {
            return Err(DomainError::new(
                ErrorCode::BlossomExifStripFailed,
                "adapter-blossom-security",
                trace_id,
            )
            .with_detail("malformed JPEG marker alignment"));
        }
        while pos < raw.len() && raw[pos] == 0xFF {
            pos += 1;
        }
        if pos >= raw.len() {
            return Err(DomainError::new(
                ErrorCode::BlossomExifStripFailed,
                "adapter-blossom-security",
                trace_id,
            )
            .with_detail("truncated JPEG marker"));
        }
        let marker = raw[pos];
        pos += 1;

        if marker == markers::EOI {
            out.extend_from_slice(&[0xFF, markers::EOI]);
            saw_eoi = true;
            break;
        }
        if marker == 0x00 || marker == markers::SOI {
            return Err(DomainError::new(
                ErrorCode::BlossomExifStripFailed,
                "adapter-blossom-security",
                trace_id,
            )
            .with_detail("unexpected JPEG marker byte"));
        }
        // Standalone markers with no length field (TEM 0x01, RST0..RST7 0xD0..=0xD7)
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        if pos + 2 > raw.len() {
            return Err(DomainError::new(
                ErrorCode::BlossomExifStripFailed,
                "adapter-blossom-security",
                trace_id,
            )
            .with_detail("truncated JPEG segment length"));
        }
        let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > raw.len() {
            return Err(DomainError::new(
                ErrorCode::BlossomExifStripFailed,
                "adapter-blossom-security",
                trace_id,
            )
            .with_detail("invalid JPEG segment length"));
        }
        let payload = &raw[pos + 2..pos + seg_len];
        let seg_bytes = &raw[pos..pos + seg_len];
        pos += seg_len;

        if is_jpeg_sof_marker(marker) {
            if payload.len() < 5 {
                return Err(DomainError::new(
                    ErrorCode::ModerationScanQuarantined,
                    "adapter-blossom-security",
                    trace_id,
                )
                .with_detail("malformed JPEG SOF frame header"));
            }
            let height = u64::from(u16::from_be_bytes([payload[1], payload[2]]));
            let width = u64::from(u16::from_be_bytes([payload[3], payload[4]]));
            validate_image_dimensions(width, height, trace_id)?;
            saw_sof = true;
        }

        if marker == markers::SOS {
            out.extend_from_slice(&[0xFF, markers::SOS]);
            out.extend_from_slice(seg_bytes);
            // Scan ITU-T T.81 byte-stuffed entropy stream until next non-stuffed, non-RST marker
            let entropy_start = pos;
            let mut found_next_marker = false;
            while pos < raw.len() {
                if raw[pos] == 0xFF {
                    let mut m_pos = pos + 1;
                    while m_pos < raw.len() && raw[m_pos] == 0xFF {
                        m_pos += 1;
                    }
                    if m_pos >= raw.len() {
                        return Err(DomainError::new(
                            ErrorCode::BlossomExifStripFailed,
                            "adapter-blossom-security",
                            trace_id,
                        )
                        .with_detail("truncated JPEG entropy scan"));
                    }
                    let next_m = raw[m_pos];
                    if next_m == 0x00 || (0xD0..=0xD7).contains(&next_m) {
                        pos = m_pos + 1;
                        continue;
                    }
                    out.extend_from_slice(&raw[entropy_start..pos]);
                    found_next_marker = true;
                    break;
                }
                pos += 1;
            }
            if !found_next_marker {
                return Err(DomainError::new(
                    ErrorCode::BlossomExifStripFailed,
                    "adapter-blossom-security",
                    trace_id,
                )
                .with_detail("JPEG entropy scan missing terminating EOI marker"));
            }
        } else if is_allowed_jpeg_marker_payload(marker, payload) {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(seg_bytes);
        } else {
            stripped_segments = stripped_segments.saturating_add(1);
        }
    }

    if !saw_eoi {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("JPEG missing EOI marker"));
    }
    if !saw_sof {
        return Err(DomainError::new(
            ErrorCode::ModerationScanQuarantined,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("JPEG missing SOF frame dimension header"));
    }

    let stripped_trailing_bytes = raw.len().saturating_sub(pos);
    Ok(SanitizedImageResult {
        bytes: out,
        stripped_segments,
        stripped_trailing_bytes,
    })
}

fn strip_jpeg(raw: &[u8], trace_id: &str) -> Result<SanitizedImageResult, DomainError> {
    if !raw.starts_with(b"\xFF\xD8\xFF") {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("invalid JPEG magic bytes"));
    }
    let result = rewrite_jpeg_strict(raw, trace_id)?;
    // Post-strip structural verification: fail closed if ANY disallowed segment or trailing byte survives!
    let verify = rewrite_jpeg_strict(&result.bytes, trace_id)?;
    if verify.stripped_segments > 0 || verify.stripped_trailing_bytes > 0 {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("post-strip JPEG verification found remaining metadata segment"));
    }
    Ok(result)
}

/// Strict allowlist of safe PNG rendering chunks (drops `eXIf`, `tEXt`, `zTXt`, `iTXt`, `tIME`, and unknown ancillary chunks).
fn is_allowed_png_chunk(kind: [u8; 4]) -> bool {
    matches!(
        &kind,
        b"IHDR"
            | b"PLTE"
            | b"IDAT"
            | b"IEND"
            | b"tRNS"
            | b"gAMA"
            | b"cHRM"
            | b"sRGB"
            | b"iCCP"
            | b"bKGD"
            | b"pHYs"
    )
}

fn strip_png(raw: &[u8], trace_id: &str) -> Result<SanitizedImageResult, DomainError> {
    if !raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("invalid PNG magic bytes"));
    }
    let mut png = Png::from_bytes(Bytes::copy_from_slice(raw)).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("failed parsing PNG chunks")
    })?;

    // MED-04: Validate PNG IHDR dimensions against 100 MP decompression-bomb cap fail-closed!
    let mut ihdr_count = 0usize;
    for chunk in png.chunks() {
        if chunk.kind() == *b"IHDR" {
            ihdr_count += 1;
            let data = chunk.contents();
            if data.len() < 8 {
                return Err(DomainError::new(
                    ErrorCode::ModerationScanQuarantined,
                    "adapter-blossom-security",
                    trace_id,
                )
                .with_detail("malformed PNG IHDR chunk"));
            }
            let width = u64::from(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            let height = u64::from(u32::from_be_bytes([data[4], data[5], data[6], data[7]]));
            validate_image_dimensions(width, height, trace_id)?;
        }
    }
    if ihdr_count != 1 {
        return Err(DomainError::new(
            ErrorCode::ModerationScanQuarantined,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("PNG must contain exactly one valid IHDR chunk"));
    }

    let mut pre_strip_encoded = Vec::with_capacity(raw.len());
    png.clone()
        .encoder()
        .write_to(&mut pre_strip_encoded)
        .map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomExifStripFailed,
                "adapter-blossom-security",
                trace_id,
            )
        })?;
    let stripped_trailing_bytes = raw.len().saturating_sub(pre_strip_encoded.len());

    let before = png.chunks().len();
    png.chunks_mut()
        .retain(|chunk| is_allowed_png_chunk(chunk.kind()));
    let stripped_segments = before.saturating_sub(png.chunks().len());

    let mut out = Vec::with_capacity(pre_strip_encoded.len());
    png.encoder().write_to(&mut out).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("failed re-encoding stripped PNG")
    })?;

    let verify = Png::from_bytes(Bytes::copy_from_slice(&out)).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
    })?;
    if verify
        .chunks()
        .iter()
        .any(|c| !is_allowed_png_chunk(c.kind()))
    {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        ));
    }

    Ok(SanitizedImageResult {
        bytes: out,
        stripped_segments,
        stripped_trailing_bytes,
    })
}

/// Strict RFC 9649 WebP rendering-chunk allowlist (`SEC-P4S2-04` / `CR-P4S2-06`).
/// Drops `EXIF`, `XMP `, `LIST`/`INFO`, `C2PA`, `META`, and all unknown vendor chunks.
fn is_allowed_webp_chunk(id: [u8; 4]) -> bool {
    matches!(
        &id,
        b"VP8 " | b"VP8L" | b"VP8X" | b"ALPH" | b"ANIM" | b"ANMF" | b"ICCP"
    )
}

fn strip_webp(raw: &[u8], trace_id: &str) -> Result<SanitizedImageResult, DomainError> {
    if raw.len() < 12 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WEBP" {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("invalid WebP RIFF header"));
    }
    let mut webp = WebP::from_bytes(Bytes::copy_from_slice(raw)).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("failed parsing WebP RIFF chunks")
    })?;

    // MED-04: Validate WebP VP8X/VP8/VP8L/ANMF dimensions against 100 MP decompression-bomb cap fail-closed!
    let mut saw_webp_dims = false;
    for chunk in webp.chunks() {
        match &chunk.id() {
            b"VP8X" => {
                let RiffContent::Data(data) = chunk.content() else {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("malformed WebP VP8X chunk"));
                };
                if data.len() < 10 {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("truncated WebP VP8X header"));
                }
                let width = u64::from(
                    u32::from(data[4]) | (u32::from(data[5]) << 8) | (u32::from(data[6]) << 16),
                ) + 1;
                let height = u64::from(
                    u32::from(data[7]) | (u32::from(data[8]) << 8) | (u32::from(data[9]) << 16),
                ) + 1;
                validate_image_dimensions(width, height, trace_id)?;
                saw_webp_dims = true;
            }
            b"VP8 " => {
                let RiffContent::Data(data) = chunk.content() else {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("malformed WebP VP8 chunk"));
                };
                if data.len() < 10 || (data[0] & 0x01) != 0 || data[3..6] != [0x9D, 0x01, 0x2A] {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("malformed WebP VP8 bitstream keyframe header"));
                }
                let width = u64::from(u16::from_le_bytes([data[6], data[7]]) & 0x3FFF);
                let height = u64::from(u16::from_le_bytes([data[8], data[9]]) & 0x3FFF);
                validate_image_dimensions(width, height, trace_id)?;
                saw_webp_dims = true;
            }
            b"VP8L" => {
                let RiffContent::Data(data) = chunk.content() else {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("malformed WebP VP8L chunk"));
                };
                if data.len() < 5 || data[0] != 0x2F {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("malformed WebP VP8L header"));
                }
                let bits = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                let width = u64::from(bits & 0x3FFF) + 1;
                let height = u64::from((bits >> 14) & 0x3FFF) + 1;
                validate_image_dimensions(width, height, trace_id)?;
                saw_webp_dims = true;
            }
            b"ANMF" => {
                let RiffContent::Data(data) = chunk.content() else {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("malformed WebP ANMF chunk"));
                };
                if data.len() < 12 {
                    return Err(DomainError::new(
                        ErrorCode::ModerationScanQuarantined,
                        "adapter-blossom-security",
                        trace_id,
                    )
                    .with_detail("truncated WebP ANMF header"));
                }
                let width = u64::from(
                    u32::from(data[6]) | (u32::from(data[7]) << 8) | (u32::from(data[8]) << 16),
                ) + 1;
                let height = u64::from(
                    u32::from(data[9]) | (u32::from(data[10]) << 8) | (u32::from(data[11]) << 16),
                ) + 1;
                validate_image_dimensions(width, height, trace_id)?;
            }
            _ => {}
        }
    }
    if !saw_webp_dims {
        return Err(DomainError::new(
            ErrorCode::ModerationScanQuarantined,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("WebP missing VP8X/VP8/VP8L dimension header"));
    }

    let mut pre_strip_encoded = Vec::with_capacity(raw.len());
    webp.clone()
        .encoder()
        .write_to(&mut pre_strip_encoded)
        .map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomExifStripFailed,
                "adapter-blossom-security",
                trace_id,
            )
        })?;
    let stripped_trailing_bytes = raw.len().saturating_sub(pre_strip_encoded.len());

    let mut stripped_segments = webp
        .chunks()
        .iter()
        .filter(|c| !is_allowed_webp_chunk(c.id()))
        .count();

    // Clear EXIF via ImageEXIF trait (updates VP8X header cleanly) + retain ONLY RFC 9649 rendering chunks!
    webp.set_exif(None);
    webp.chunks_mut()
        .retain(|chunk| is_allowed_webp_chunk(chunk.id()));

    // Clear VP8X XMP bit (bit 2 = 0x04) and EXIF bit (bit 3 = 0x08) if VP8X chunk is present
    if let Some(vp8x) = webp.chunks_mut().iter_mut().find(|c| &c.id() == b"VP8X") {
        if let RiffContent::Data(ref mut data) = vp8x.content_mut() {
            let mut flags_buf = data.to_vec();
            if !flags_buf.is_empty() && (flags_buf[0] & (0x04 | 0x08)) != 0 {
                flags_buf[0] &= !(0x04 | 0x08);
                *data = Bytes::from(flags_buf);
                stripped_segments = stripped_segments.saturating_add(1);
            }
        }
    }

    let mut out = Vec::with_capacity(pre_strip_encoded.len());
    webp.encoder().write_to(&mut out).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
        .with_detail("failed re-encoding stripped WebP")
    })?;

    let verify = WebP::from_bytes(Bytes::copy_from_slice(&out)).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        )
    })?;
    if verify.exif().is_some()
        || verify
            .chunks()
            .iter()
            .any(|c| !is_allowed_webp_chunk(c.id()))
    {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "adapter-blossom-security",
            trace_id,
        ));
    }

    Ok(SanitizedImageResult {
        bytes: out,
        stripped_segments,
        stripped_trailing_bytes,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn crafted_jpeg(sof_marker: u8, width: u16, height: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xFF, 0xD8]); // SOI
        out.extend_from_slice(&[0xFF, sof_marker, 0x00, 0x0B, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        out.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x01,
        ]);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn crafted_png(width: u32, height: u32) -> Vec<u8> {
        let minimal_png: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00,
            0x90, 0x77, 0x53, 0xDE,
            0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T',
            0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00,
            0x18, 0xDD, 0x8D, 0xB0,
            0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D',
            0xAE, 0x42, 0x60, 0x82,
        ];
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[0x08, 0x02, 0x00, 0x00, 0x00]);
        let mut png = Png::from_bytes(Bytes::copy_from_slice(minimal_png)).unwrap();
        png.chunks_mut()[0] = img_parts::png::PngChunk::new(*b"IHDR", Bytes::from(ihdr));
        let mut out = Vec::new();
        png.encoder().write_to(&mut out).unwrap();
        out
    }

    fn crafted_webp_vp8x(width: u32, height: u32) -> Vec<u8> {
        let w_m1 = width.saturating_sub(1);
        let h_m1 = height.saturating_sub(1);
        let payload = [
            0x00,
            0x00,
            0x00,
            0x00,
            (w_m1 & 0xFF) as u8,
            ((w_m1 >> 8) & 0xFF) as u8,
            ((w_m1 >> 16) & 0xFF) as u8,
            (h_m1 & 0xFF) as u8,
            ((h_m1 >> 8) & 0xFF) as u8,
            ((h_m1 >> 16) & 0xFF) as u8,
        ];
        let mut raw = Vec::new();
        raw.extend_from_slice(b"RIFF");
        raw.extend_from_slice(&(4u32 + 8 + payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(b"WEBP");
        raw.extend_from_slice(b"VP8X");
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&payload);
        raw
    }

    fn crafted_webp_vp8(width: u16, height: u16) -> Vec<u8> {
        let mut payload = vec![0x30, 0x01, 0x00, 0x9D, 0x01, 0x2A];
        payload.extend_from_slice(&(width & 0x3FFF).to_le_bytes());
        payload.extend_from_slice(&(height & 0x3FFF).to_le_bytes());
        let mut raw = Vec::new();
        raw.extend_from_slice(b"RIFF");
        raw.extend_from_slice(&(4u32 + 8 + payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(b"WEBP");
        raw.extend_from_slice(b"VP8 ");
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&payload);
        raw
    }

    fn crafted_webp_vp8l(width: u32, height: u32) -> Vec<u8> {
        let bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14);
        let mut payload = vec![0x2F];
        payload.extend_from_slice(&bits.to_le_bytes());
        let padded_len = payload.len() + (payload.len() & 1);
        let mut raw = Vec::new();
        raw.extend_from_slice(b"RIFF");
        raw.extend_from_slice(&(4u32 + 8 + padded_len as u32).to_le_bytes());
        raw.extend_from_slice(b"WEBP");
        raw.extend_from_slice(b"VP8L");
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&payload);
        if payload.len() & 1 == 1 {
            raw.push(0x00);
        }
        raw
    }

    #[test]
    fn med_04_100mp_pixel_cap_rejects_decompression_bombs_across_jpeg_png_and_webp() {
        // JPEG: exact 100 MP (10000 x 10000) passes; 10001 x 10000 (SOF0 & SOF2) and 0x10 fail!
        let ok_jpg = crafted_jpeg(0xC0, 10_000, 10_000);
        assert!(strip_image_metadata_strict(&ok_jpg, "image/jpeg", "t-jpg-ok").is_ok());

        for (marker, w, h) in [
            (0xC0, 10_001, 10_000),
            (0xC2, 20_000, 10_000),
            (0xC0, 0, 100),
            (0xC2, 100, 0),
        ] {
            let bomb = crafted_jpeg(marker, w, h);
            assert_eq!(
                strip_image_metadata_strict(&bomb, "image/jpeg", "t-jpg-bomb")
                    .unwrap_err()
                    .code,
                ErrorCode::ModerationScanQuarantined
            );
            assert_eq!(
                assert_image_metadata_clean(&bomb, "image/jpeg", "t-jpg-bomb-clean")
                    .unwrap_err()
                    .code,
                ErrorCode::ModerationScanQuarantined
            );
        }

        // PNG: 10000 x 10000 passes; 10001 x 10000 and 0x10 fail!
        assert!(strip_image_metadata_strict(
            &crafted_png(10_000, 10_000),
            "image/png",
            "t-png-ok"
        )
        .is_ok());
        for (w, h) in [(10_001, 10_000), (65_535, 65_535), (0, 100), (100, 0)] {
            let bomb = crafted_png(w, h);
            assert_eq!(
                strip_image_metadata_strict(&bomb, "image/png", "t-png-bomb")
                    .unwrap_err()
                    .code,
                ErrorCode::ModerationScanQuarantined
            );
        }

        // WebP: VP8X, VP8, VP8L > 100 MP fail closed; valid <= 100 MP pass!
        assert!(strip_image_metadata_strict(
            &crafted_webp_vp8x(10_000, 10_000),
            "image/webp",
            "t-vp8x-ok"
        )
        .is_ok());
        assert_eq!(
            strip_image_metadata_strict(
                &crafted_webp_vp8x(10_001, 10_000),
                "image/webp",
                "t-vp8x-bomb"
            )
            .unwrap_err()
            .code,
            ErrorCode::ModerationScanQuarantined
        );
        assert_eq!(
            strip_image_metadata_strict(
                &crafted_webp_vp8(12_000, 10_000),
                "image/webp",
                "t-vp8-bomb"
            )
            .unwrap_err()
            .code,
            ErrorCode::ModerationScanQuarantined
        );
        assert_eq!(
            strip_image_metadata_strict(
                &crafted_webp_vp8l(12_000, 10_000),
                "image/webp",
                "t-vp8l-bomb"
            )
            .unwrap_err()
            .code,
            ErrorCode::ModerationScanQuarantined
        );
    }
}
