//! Moderation Audit Chain, Zero-Correlation Class B-2 Capability Tokens, Homework Quotas,
//! Blind Per-Reporter HMAC Rate Buckets, Double-Ephemeral Leak Guards & R1.1 AI/Tools Firewalls
//! (`INT-03`, `INT-06`, `FE-05`, `SEC-P2-002`, `SEC-P3-01`, `SEC-P4S0-06`, `SEC-P4S0-09`, `NEG-04B`..`NEG-14`).

use core_ports::{AiAssistantRequest, BlobDescriptor};
use core_redaction::{contains_gps_pattern, scrub_text_value};
use core_types::{
    AiContextRef, DomainError, ErrorCode, MediaClass, HOMEWORK_AUDIO_MAX_BYTES,
    HOMEWORK_CLASS_B2_HARD_TTL_SECONDS, HOMEWORK_LEARNER_ACTIVE_CAP_BYTES,
    HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION, HOMEWORK_MAX_SUBMISSION_TOTAL_BYTES,
    HOMEWORK_PHOTO_MAX_BYTES, HOMEWORK_UPLOAD_RATE_CAP_PER_24H, MEDIA_AUDIO_MAX_BYTES,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Computes lower-hex SHA-256 of arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes `delete_token_hash = SHA256(random_256bit_token)` for Class B-2 zero-correlation deletion (`SEC-P3-01`).
#[must_use]
pub fn compute_delete_token_hash(raw_token: &[u8; 32]) -> String {
    sha256_hex(raw_token)
}

/// Constant-time verification of `SHA256(presented_token) == stored_delete_token_hash` (`ADR-0004` §4.2 #4).
pub fn verify_delete_capability_token(
    presented_token: &[u8; 32],
    stored_hash_hex: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    let computed = Sha256::digest(presented_token);
    let expected = hex::decode(stored_hash_hex).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomDeleteTokenInvalid,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
    })?;
    if expected.len() != 32 || !bool::from(computed.as_slice().ct_eq(expected.as_slice())) {
        return Err(DomainError::new(
            ErrorCode::BlossomDeleteTokenInvalid,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        ));
    }
    Ok(())
}

/// Enforces canonical `HOMEWORK_*` Class B-2 quotas (`ADR-0004` §4.2 #4 & `SEC-P3-01`).
#[allow(clippy::too_many_arguments)]
pub fn check_homework_upload_quotas(
    is_audio: bool,
    attachment_size_bytes: u64,
    submission_attachment_count: usize,
    submission_total_bytes: u64,
    learner_active_bytes: u64,
    learner_uploads_last_24h: u32,
    trace_id: &str,
) -> Result<(), DomainError> {
    let per_file_cap = if is_audio {
        HOMEWORK_AUDIO_MAX_BYTES
    } else {
        HOMEWORK_PHOTO_MAX_BYTES
    };
    if attachment_size_bytes > per_file_cap
        || submission_attachment_count > HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION
        || submission_total_bytes > HOMEWORK_MAX_SUBMISSION_TOTAL_BYTES
        || learner_active_bytes.saturating_add(attachment_size_bytes)
            > HOMEWORK_LEARNER_ACTIVE_CAP_BYTES
        || learner_uploads_last_24h >= HOMEWORK_UPLOAD_RATE_CAP_PER_24H
    {
        return Err(DomainError::new(
            ErrorCode::BlossomQuotaExceeded,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("canonical Class B-2 HOMEWORK_* quota exceeded"));
    }
    Ok(())
}

/// Checks if a Class B-2 Homework blob has reached the `90d` server-side hard-TTL GC backstop (`SEC-P3-01`).
#[must_use]
pub fn is_class_b2_hard_ttl_expired(created_at_unix: i64, clock_now_unix: i64) -> bool {
    let age = clock_now_unix.saturating_sub(created_at_unix);
    age >= 0 && (age as u64) >= HOMEWORK_CLASS_B2_HARD_TTL_SECONDS
}

/// Verifies `SEC-P2-002` Vector B invariant: Class B-2 metadata MUST omit `uploader_pubkey` (`None`).
pub fn assert_class_b2_anonymous_descriptor(
    descriptor: &BlobDescriptor,
    trace_id: &str,
) -> Result<(), DomainError> {
    if descriptor.storage_class == MediaClass::ClassB2 && descriptor.uploader_pubkey.is_some() {
        return Err(DomainError::new(
            ErrorCode::TelemetryRedactionBreach,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("Class B-2 Blossom descriptor MUST have uploader_pubkey == null"));
    }
    Ok(())
}

/// Strict MIME + magic-byte (images + audio + PDFs) + Classroom-only flattened PDF gate (`INT-03`, `NEG-04B`).
pub fn validate_media_bytes_and_mime(
    bytes: &[u8],
    declared_mime: &str,
    class: MediaClass,
    is_classroom_surface: bool,
    is_educator: bool,
    trace_id: &str,
) -> Result<(), DomainError> {
    // Class B-2 uploads MUST be opaque ciphertext (`application/octet-stream`), rejecting raw plaintext headers
    if class == MediaClass::ClassB2 {
        if declared_mime != "application/octet-stream"
            || bytes.starts_with(b"\xFF\xD8\xFF")
            || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
            || bytes.starts_with(b"%PDF-")
            || bytes.starts_with(b"<svg")
            || bytes.starts_with(b"<!DOCTYPE")
            || bytes.starts_with(b"OggS")
        {
            return Err(DomainError::new(
                ErrorCode::BlossomClassB2PlaintextBlocked,
                "core-protocol-engine::moderation_and_blossom",
                trace_id,
            ));
        }
        return Ok(());
    }

    let lower_mime = declared_mime.to_ascii_lowercase();
    if matches!(
        lower_mime.as_str(),
        "image/svg+xml" | "text/html" | "application/javascript" | "text/javascript"
    ) {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        ));
    }

    match lower_mime.as_str() {
        "image/jpeg" => {
            if !bytes.starts_with(b"\xFF\xD8\xFF") {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
            if contains_exif_or_html_bytes(bytes) {
                return Err(DomainError::new(
                    ErrorCode::BlossomExifStripFailed,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
        }
        "image/png" => {
            if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
            if contains_exif_or_html_bytes(bytes) {
                return Err(DomainError::new(
                    ErrorCode::BlossomExifStripFailed,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
        }
        "image/webp" => {
            if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
            if contains_exif_or_html_bytes(bytes) {
                return Err(DomainError::new(
                    ErrorCode::BlossomExifStripFailed,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
        }
        "audio/ogg" => {
            if !bytes.starts_with(b"OggS") || contains_exif_or_html_bytes(bytes) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
        }
        "audio/mpeg" => {
            let valid_mp3 = bytes.starts_with(b"ID3")
                || (bytes.len() >= 2
                    && bytes[0] == 0xFF
                    && matches!(bytes[1], 0xFB | 0xF3 | 0xF2));
            if !valid_mp3 || contains_exif_or_html_bytes(bytes) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
        }
        "audio/mp4" => {
            let valid_mp4 = bytes.len() >= 8 && &bytes[4..8] == b"ftyp";
            if !valid_mp4 || contains_exif_or_html_bytes(bytes) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
        }
        "application/pdf" => {
            if !is_classroom_surface || !is_educator || !bytes.starts_with(b"%PDF-") {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                ));
            }
            validate_static_pdf_no_active_objects(bytes, trace_id)?;
        }
        _ => {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "core-protocol-engine::moderation_and_blossom",
                trace_id,
            ));
        }
    }

    Ok(())
}

fn contains_exif_or_html_bytes(bytes: &[u8]) -> bool {
    bytes.windows(5).any(|w| w == b"Exif\0")
        || bytes.windows(10).any(|w| w == b"<x:xmpmeta")
        || bytes.windows(7).any(|w| w.eq_ignore_ascii_case(b"<script"))
        || bytes.windows(5).any(|w| w.eq_ignore_ascii_case(b"<html"))
}

/// Checks if `bytes[pos..]` starts with a valid 4-byte MPEG Layer I/II/III audio frame sync header:
/// `0xFF`, `(b1 & 0xE0) == 0xE0`, non-reserved version `(b1 & 0x18) != 0x08`,
/// non-reserved layer `(b1 & 0x06) != 0x00`, `bitrate_idx != 0x0F`, `sample_rate_idx != 0x03`.
#[must_use]
fn is_valid_mpeg_frame_sync_at(bytes: &[u8], pos: usize) -> bool {
    if pos + 4 > bytes.len() {
        return false;
    }
    let b0 = bytes[pos];
    let b1 = bytes[pos + 1];
    let b2 = bytes[pos + 2];
    b0 == 0xFF
        && (b1 & 0xE0) == 0xE0
        && (b1 & 0x18) != 0x08
        && (b1 & 0x06) != 0x00
        && (b2 >> 4) != 0x0F
        && ((b2 >> 2) & 0x03) != 0x03
}

/// Detects canonical Classroom media MIME from magic bytes (`ADR-0006` §17.3, `SEC-FB-06`).
#[must_use]
pub fn detect_classroom_media_magic_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.starts_with(b"OggS") {
        return Some("audio/ogg");
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some("audio/mp4");
    }
    if bytes.starts_with(b"ID3") || is_valid_mpeg_frame_sync_at(bytes, 0) {
        return Some("audio/mpeg");
    }
    None
}

/// Linear `O(n)` detector for ISO-6709 GPS coordinates (`[+-]\d{2,3}\.\d+[+-]\d{2,3}\.\d+`).
#[must_use]
fn contains_iso6709_pattern(text: &str) -> bool {
    let b = text.as_bytes();
    let len = b.len();
    for i in 0..len {
        if b[i] != b'+' && b[i] != b'-' {
            continue;
        }
        let mut p = i + 1;
        let d1_start = p;
        while p < len && b[p].is_ascii_digit() && p - d1_start < 3 {
            p += 1;
        }
        let d1_len = p - d1_start;
        if !(2..=3).contains(&d1_len) || p >= len || b[p] != b'.' {
            continue;
        }
        p += 1;
        let f1_start = p;
        while p < len && b[p].is_ascii_digit() {
            p += 1;
        }
        if p == f1_start || p >= len || (b[p] != b'+' && b[p] != b'-') {
            continue;
        }
        p += 1;
        let d2_start = p;
        while p < len && b[p].is_ascii_digit() && p - d2_start < 3 {
            p += 1;
        }
        let d2_len = p - d2_start;
        if !(2..=3).contains(&d2_len) || p >= len || b[p] != b'.' {
            continue;
        }
        p += 1;
        let f2_start = p;
        while p < len && b[p].is_ascii_digit() {
            p += 1;
        }
        if p > f2_start {
            return true;
        }
    }
    false
}

fn contains_active_markup_lower(lower: &str) -> bool {
    lower.contains("<script")
        || lower.contains("<html")
        || lower.contains("<svg")
        || lower.contains("<!doctype")
        || lower.contains("<?xml")
        || lower.contains("javascript:")
}

/// Scans an audio metadata slice in BOTH raw UTF-8/Latin-1 AND UTF-16-zero-stripped form
/// against `contains_gps_pattern`, ISO-6709, `Exif\0`, `<x:xmpmeta`, and HTML/SVG/XML/JS (`SEC-FB-02`).
fn scan_audio_metadata_slice(slice: &[u8], trace_id: &str) -> Result<(), DomainError> {
    if slice.is_empty() {
        return Ok(());
    }
    if slice.windows(5).any(|w| w == b"Exif\0") {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("EXIF metadata segment rejected in Classroom audio"));
    }

    let raw_lower = String::from_utf8_lossy(slice).to_ascii_lowercase();
    if raw_lower.contains("<x:xmpmeta") {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("XMP metadata segment rejected in Classroom audio"));
    }
    if contains_active_markup_lower(&raw_lower) {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("HTML/SVG/XML/JS markup rejected in Classroom audio metadata"));
    }
    if contains_gps_pattern(&raw_lower) || contains_iso6709_pattern(&raw_lower) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("GPS or ISO-6709 coordinate rejected in Classroom audio metadata"));
    }

    // UTF-16 zero-stripped projection catches UTF-16LE/BE encoded GPS, ISO-6709, XMP, and HTML/JS!
    let zero_stripped: Vec<u8> = slice.iter().copied().filter(|&b| b != 0).collect();
    let stripped_lower = String::from_utf8_lossy(&zero_stripped).to_ascii_lowercase();
    if stripped_lower.contains("<x:xmpmeta") {
        return Err(DomainError::new(
            ErrorCode::BlossomExifStripFailed,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("UTF-16 XMP metadata segment rejected in Classroom audio"));
    }
    if contains_active_markup_lower(&stripped_lower) {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("UTF-16 HTML/SVG/XML/JS markup rejected in Classroom audio metadata"));
    }
    if contains_gps_pattern(&stripped_lower) || contains_iso6709_pattern(&stripped_lower) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("UTF-16 GPS or ISO-6709 coordinate rejected in Classroom audio metadata"));
    }

    Ok(())
}

/// Single-pass `O(n)` full-buffer scan for 4+ byte dangerous polyglot/metadata signatures (`SEC-FB-02`).
/// NOTE: `MZ` is strictly checked at offset `0` and container/ID3/box/page boundaries — NEVER inside
/// raw compressed audio frames!
fn scan_audio_buffer_anti_polyglot(bytes: &[u8], trace_id: &str) -> Result<(), DomainError> {
    if bytes.starts_with(b"MZ") {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("PE/MZ executable signature rejected at audio offset 0"));
    }

    let len = bytes.len();
    for i in 0..len {
        let rest = &bytes[i..];
        match bytes[i] {
            b'<' => {
                if (rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"<script"))
                    || (rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"<html"))
                    || (rest.len() >= 4 && rest[..4].eq_ignore_ascii_case(b"<svg"))
                    || (rest.len() >= 9 && rest[..9].eq_ignore_ascii_case(b"<!doctype"))
                    || (rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"<?xml"))
                {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "core-protocol-engine::moderation_and_blossom",
                        trace_id,
                    )
                    .with_detail("HTML/SVG/XML polyglot signature rejected in Classroom audio"));
                }
                if rest.len() >= 10 && rest[..10].eq_ignore_ascii_case(b"<x:xmpmeta") {
                    return Err(DomainError::new(
                        ErrorCode::BlossomExifStripFailed,
                        "core-protocol-engine::moderation_and_blossom",
                        trace_id,
                    )
                    .with_detail("XMP metadata signature rejected in Classroom audio"));
                }
            }
            b'j' | b'J' if rest.len() >= 11 && rest[..11].eq_ignore_ascii_case(b"javascript:") => {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                )
                .with_detail("javascript: polyglot signature rejected in Classroom audio"));
            }
            b'E' if rest.len() >= 5 && &rest[..5] == b"Exif\0" => {
                return Err(DomainError::new(
                    ErrorCode::BlossomExifStripFailed,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                )
                .with_detail("Exif\\0 metadata signature rejected in Classroom audio"));
            }
            0x7F if rest.len() >= 4 && &rest[..4] == b"\x7fELF" => {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                )
                .with_detail("ELF polyglot signature rejected in Classroom audio"));
            }
            b'%' if rest.len() >= 5 && &rest[..5] == b"%PDF-" => {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                )
                .with_detail("PDF polyglot signature rejected in Classroom audio"));
            }
            b'P' if rest.len() >= 4 && &rest[..4] == b"PK\x03\x04" => {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                )
                .with_detail("ZIP/PK polyglot signature rejected in Classroom audio"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_boundary_mz(slice: &[u8], trace_id: &str) -> Result<(), DomainError> {
    if slice.starts_with(b"MZ") {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("PE/MZ executable signature rejected at container/frame boundary"));
    }
    Ok(())
}

fn decode_synchsafe_u32(b: &[u8]) -> Option<usize> {
    if b.len() < 4 || b[..4].iter().any(|&x| (x & 0x80) != 0) {
        return None;
    }
    let val = (u32::from(b[0]) << 21)
        | (u32::from(b[1]) << 14)
        | (u32::from(b[2]) << 7)
        | u32::from(b[3]);
    usize::try_from(val).ok()
}

fn validate_apic_or_pic_payload(payload: &[u8], is_v22: bool, trace_id: &str) -> Result<(), DomainError> {
    check_boundary_mz(payload, trace_id)?;
    scan_audio_metadata_slice(payload, trace_id)?;
    // Skip encoding (1B), MIME/format (null-terminated or 3B in v2.2), pic_type (1B), description (null-terminated)
    let mut pos = 1usize;
    if is_v22 {
        pos = pos.saturating_add(4); // 3B format + 1B pic_type
    } else if pos < payload.len() {
        while pos < payload.len() && payload[pos] != 0 {
            pos += 1;
        }
        pos = pos.saturating_add(2); // null + pic_type
    }
    if pos < payload.len() {
        let encoding = payload[0];
        if encoding == 1 || encoding == 2 {
            while pos + 1 < payload.len() && !(payload[pos] == 0 && payload[pos + 1] == 0) {
                pos += 2;
            }
            pos = pos.saturating_add(2);
        } else {
            while pos < payload.len() && payload[pos] != 0 {
                pos += 1;
            }
            pos = pos.saturating_add(1);
        }
    }
    if pos < payload.len() {
        check_boundary_mz(&payload[pos..], trace_id)?;
    }
    Ok(())
}

fn validate_mp3_audio(bytes: &[u8], trace_id: &str) -> Result<(), DomainError> {
    let bad_mime = |detail: &'static str| {
        DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail(detail)
    };

    let mut search_start = 0usize;
    if bytes.starts_with(b"ID3") {
        if bytes.len() < 10 {
            return Err(bad_mime("truncated ID3v2 header"));
        }
        let ver_major = bytes[3];
        let ver_rev = bytes[4];
        let flags = bytes[5];
        if ver_major == 0xFF || ver_rev == 0xFF {
            return Err(bad_mime("invalid ID3v2 version bytes"));
        }
        let Some(tag_size) = decode_synchsafe_u32(&bytes[6..10]) else {
            return Err(bad_mime("invalid non-synchsafe ID3v2 size"));
        };
        let footer_len = if (flags & 0x10) != 0 { 10usize } else { 0usize };
        let body_end = 10usize
            .checked_add(tag_size)
            .ok_or_else(|| bad_mime("ID3v2 size overflow"))?;
        let id3_end = body_end
            .checked_add(footer_len)
            .ok_or_else(|| bad_mime("ID3v2 footer overflow"))?;
        if id3_end >= bytes.len() {
            return Err(bad_mime("ID3v2 tag extends past end of MP3 buffer"));
        }

        check_boundary_mz(&bytes[10..body_end], trace_id)?;
        check_boundary_mz(&bytes[id3_end..], trace_id)?;

        // Walk ID3v2 frames inside `[10..body_end]` to reject `GEOB`/`GEO` unconditionally and inspect `APIC`/`PIC`
        let mut fpos = 10usize;
        if (flags & 0x40) != 0 {
            if ver_major == 4 {
                if fpos + 4 > body_end {
                    return Err(bad_mime("truncated ID3v2.4 extended header"));
                }
                let Some(ext_sz) = decode_synchsafe_u32(&bytes[fpos..fpos + 4]) else {
                    return Err(bad_mime("invalid ID3v2.4 extended header synchsafe size"));
                };
                if ext_sz < 4 || fpos.saturating_add(ext_sz) > body_end {
                    return Err(bad_mime("ID3v2.4 extended header out of bounds"));
                }
                fpos += ext_sz;
            } else if ver_major == 3 {
                if fpos + 4 > body_end {
                    return Err(bad_mime("truncated ID3v2.3 extended header"));
                }
                let ext_sz = u32::from_be_bytes([
                    bytes[fpos],
                    bytes[fpos + 1],
                    bytes[fpos + 2],
                    bytes[fpos + 3],
                ]) as usize;
                let skip = 4usize
                    .checked_add(ext_sz)
                    .ok_or_else(|| bad_mime("ID3v2.3 extended header overflow"))?;
                if fpos.saturating_add(skip) > body_end {
                    return Err(bad_mime("ID3v2.3 extended header out of bounds"));
                }
                fpos += skip;
            }
        }

        let mut frame_count = 0usize;
        if ver_major == 2 {
            while fpos + 6 <= body_end {
                if bytes[fpos] == 0 {
                    if !bytes[fpos..body_end].iter().all(|&b| b == 0) {
                        return Err(bad_mime("non-zero bytes inside ID3v2.2 padding tail rejected"));
                    }
                    fpos = body_end;
                    break;
                }
                frame_count += 1;
                if frame_count > 4_096 {
                    return Err(bad_mime("ID3v2.2 frame count exceeds limit"));
                }
                let fid = &bytes[fpos..fpos + 3];
                if !fid.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
                    return Err(bad_mime("malformed ID3v2.2 frame identifier"));
                }
                let fsize = (usize::from(bytes[fpos + 3]) << 16)
                    | (usize::from(bytes[fpos + 4]) << 8)
                    | usize::from(bytes[fpos + 5]);
                let payload_start = fpos + 6;
                let payload_end = payload_start
                    .checked_add(fsize)
                    .ok_or_else(|| bad_mime("ID3v2.2 frame size overflow"))?;
                if payload_end > body_end {
                    return Err(bad_mime("truncated ID3v2.2 frame"));
                }
                if fid == b"GEO" {
                    return Err(bad_mime("ID3v2.2 GEO frame rejected unconditionally"));
                }
                if fid == b"PIC" {
                    validate_apic_or_pic_payload(&bytes[payload_start..payload_end], true, trace_id)?;
                } else {
                    check_boundary_mz(&bytes[payload_start..payload_end], trace_id)?;
                }
                fpos = payload_end;
            }
            if fpos < body_end && !bytes[fpos..body_end].iter().all(|&b| b == 0) {
                return Err(bad_mime("trailing non-zero bytes after ID3v2.2 frames rejected"));
            }
        } else if ver_major == 3 || ver_major == 4 {
            while fpos + 10 <= body_end {
                if bytes[fpos] == 0 {
                    if !bytes[fpos..body_end].iter().all(|&b| b == 0) {
                        return Err(bad_mime("non-zero bytes inside ID3v2 padding tail rejected"));
                    }
                    fpos = body_end;
                    break;
                }
                frame_count += 1;
                if frame_count > 4_096 {
                    return Err(bad_mime("ID3v2 frame count exceeds limit"));
                }
                let fid = &bytes[fpos..fpos + 4];
                if !fid.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
                    return Err(bad_mime("malformed ID3v2 frame identifier"));
                }
                let fsize = if ver_major == 4 {
                    decode_synchsafe_u32(&bytes[fpos + 4..fpos + 8])
                        .ok_or_else(|| bad_mime("invalid ID3v2.4 frame synchsafe size"))?
                } else {
                    u32::from_be_bytes([
                        bytes[fpos + 4],
                        bytes[fpos + 5],
                        bytes[fpos + 6],
                        bytes[fpos + 7],
                    ]) as usize
                };
                let payload_start = fpos + 10;
                let payload_end = payload_start
                    .checked_add(fsize)
                    .ok_or_else(|| bad_mime("ID3v2 frame size overflow"))?;
                if payload_end > body_end {
                    return Err(bad_mime("truncated ID3v2 frame"));
                }
                if fid == b"GEOB" {
                    return Err(bad_mime("ID3v2 GEOB frame rejected unconditionally"));
                }
                if fid == b"APIC" {
                    validate_apic_or_pic_payload(&bytes[payload_start..payload_end], false, trace_id)?;
                } else {
                    check_boundary_mz(&bytes[payload_start..payload_end], trace_id)?;
                }
                fpos = payload_end;
            }
            if fpos < body_end && !bytes[fpos..body_end].iter().all(|&b| b == 0) {
                return Err(bad_mime("trailing non-zero bytes after ID3v2 frames rejected"));
            }
        } else {
            return Err(bad_mime("unsupported ID3v2 major version"));
        }

        scan_audio_metadata_slice(&bytes[0..id3_end], trace_id)?;
        search_start = id3_end;
    }

    let search_end = search_start.saturating_add(64).min(bytes.len());
    let mut found_sync = false;
    for pos in search_start..search_end {
        if is_valid_mpeg_frame_sync_at(bytes, pos) {
            found_sync = true;
            break;
        }
    }
    if !found_sync {
        return Err(bad_mime("missing valid MPEG audio frame sync within 64 bytes"));
    }

    // Scan trailing 512 B (ID3v1 / APE metadata) in raw + UTF-16-zero-stripped form
    let tail_start = bytes.len().saturating_sub(512);
    scan_audio_metadata_slice(&bytes[tail_start..], trace_id)?;
    if bytes.len() >= 128 && &bytes[bytes.len() - 128..bytes.len() - 125] == b"TAG" {
        check_boundary_mz(&bytes[bytes.len() - 125..], trace_id)?;
    }
    Ok(())
}

/// Minimal bounded Base64 decoder used strictly to inspect Vorbis/Opus `METADATA_BLOCK_PICTURE=` comments.
fn decode_base64_bounded(raw: &[u8], max_out: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    for &b in raw {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            quad[qlen] = 0xFF;
            qlen += 1;
        } else {
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                _ => break,
            };
            quad[qlen] = val;
            qlen += 1;
        }
        if qlen == 4 {
            if quad[0] < 64 && quad[1] < 64 {
                out.push((quad[0] << 2) | (quad[1] >> 4));
                if quad[2] < 64 {
                    out.push((quad[1] << 4) | (quad[2] >> 2));
                    if quad[3] < 64 {
                        out.push((quad[2] << 6) | quad[3]);
                    }
                }
            }
            qlen = 0;
            if out.len() >= max_out {
                break;
            }
        }
    }
    out
}

/// Hard bound on reassembled Ogg comment/metadata packet buffer (`2 MiB`, `POST-SEC-01`).
const MAX_OGG_COMMENT_PACKET_BYTES: usize = 2 * 1024 * 1024;

fn scan_ogg_comment_payload(payload: &[u8], trace_id: &str) -> Result<(), DomainError> {
    check_boundary_mz(payload, trace_id)?;
    scan_audio_metadata_slice(payload, trace_id)?;

    // Also inspect any Base64-encoded `METADATA_BLOCK_PICTURE=` comment value for hidden EXIF/XMP/GPS/HTML/MZ
    let needle = b"metadata_block_picture=";
    for i in 0..payload.len() {
        let rest = &payload[i..];
        if rest.len() > needle.len() && rest[..needle.len()].eq_ignore_ascii_case(needle) {
            let b64_slice = &rest[needle.len()..];
            let decoded = decode_base64_bounded(b64_slice, MAX_OGG_COMMENT_PACKET_BYTES);
            if !decoded.is_empty() {
                check_boundary_mz(&decoded, trace_id)?;
                scan_audio_metadata_slice(&decoded, trace_id)?;
            }
        }
    }
    Ok(())
}

fn validate_ogg_audio(bytes: &[u8], trace_id: &str) -> Result<(), DomainError> {
    let bad_mime = |detail: &'static str| {
        DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail(detail)
    };

    const MAX_OGG_PAGES: usize = 65_536;
    let mut pos = 0usize;
    let mut page_idx = 0usize;
    let mut is_ogg_flac = false;
    let mut pending_packet_open = false;
    let mut pending_comment_buf: Option<Vec<u8>> = None;

    while pos < bytes.len() {
        page_idx += 1;
        if page_idx > MAX_OGG_PAGES {
            return Err(bad_mime("Ogg page count exceeds safety bound"));
        }
        check_boundary_mz(&bytes[pos..], trace_id)?;
        if pos + 27 > bytes.len() {
            return Err(bad_mime("truncated Ogg page header"));
        }
        if &bytes[pos..pos + 4] != b"OggS" || bytes[pos + 4] != 0x00 {
            return Err(bad_mime("invalid OggS page capture pattern or version"));
        }
        let header_type = bytes[pos + 5];
        let is_continuation = (header_type & 0x01) != 0;
        let seg_count = usize::from(bytes[pos + 26]);
        let header_end = pos + 27 + seg_count;
        if header_end > bytes.len() {
            return Err(bad_mime("truncated Ogg segment table"));
        }
        let lacing = &bytes[pos + 27..header_end];
        let page_body_len: usize = lacing.iter().map(|&s| usize::from(s)).sum();
        let page_end = header_end
            .checked_add(page_body_len)
            .ok_or_else(|| bad_mime("Ogg page size overflow"))?;
        if page_end > bytes.len() {
            return Err(bad_mime("truncated Ogg page payload"));
        }
        let payload = &bytes[header_end..page_end];
        check_boundary_mz(payload, trace_id)?;

        if page_idx == 1 {
            if (header_type & 0x02) == 0 || is_continuation {
                return Err(bad_mime(
                    "Ogg page 0 must set BOS flag (0x02) and clear continuation flag",
                ));
            }
            if seg_count == 0 {
                return Err(bad_mime("Ogg page 0 missing BOS packet segments"));
            }
            let finished_packets = lacing.iter().filter(|&&l| l < 255).count();
            let ends_unfinished = lacing[seg_count - 1] == 255;
            if ends_unfinished || finished_packets != 1 {
                return Err(bad_mime(
                    "Ogg page 0 must contain strictly one complete BOS identification packet",
                ));
            }
            let id_prefix_len = if payload.starts_with(b"\x01vorbis") {
                7usize
            } else if payload.starts_with(b"OpusHead") {
                8usize
            } else if payload.starts_with(b"\x7fFLAC") {
                is_ogg_flac = true;
                5usize
            } else {
                return Err(bad_mime(
                    "Ogg page 0 payload must start with \\x01vorbis, OpusHead, or \\x7fFLAC",
                ));
            };
            // Defensively scan any Page 0 bytes beyond the identification magic prefix (`POST-SEC-01`).
            if payload.len() > id_prefix_len {
                scan_audio_metadata_slice(&payload[id_prefix_len..], trace_id)?;
            }
            pending_packet_open = false;
        } else {
            if is_continuation != pending_packet_open {
                return Err(bad_mime(
                    "Ogg page continuation flag (0x01) disagrees with prior page lacing state",
                ));
            }
            if is_continuation && seg_count == 0 {
                return Err(bad_mime("Ogg continuation page must contain at least one segment"));
            }
            let mut seg_offset = 0usize;
            let mut packet_start = 0usize;
            let mut continuing_from_prev = is_continuation;

            for (seg_idx, &lacing_val) in lacing.iter().enumerate() {
                seg_offset = seg_offset
                    .checked_add(usize::from(lacing_val))
                    .ok_or_else(|| bad_mime("Ogg lacing offset overflow"))?;
                let packet_complete = lacing_val < 255;
                let is_last_seg = seg_idx + 1 == seg_count;

                if packet_complete || is_last_seg {
                    let chunk = &payload[packet_start..seg_offset];
                    packet_start = seg_offset;

                    if continuing_from_prev {
                        continuing_from_prev = false;
                        if let Some(ref mut buf) = pending_comment_buf {
                            if buf.len().saturating_add(chunk.len()) > MAX_OGG_COMMENT_PACKET_BYTES {
                                return Err(bad_mime(
                                    "Ogg comment/metadata packet exceeds 2 MiB reassembly cap",
                                ));
                            }
                            buf.extend_from_slice(chunk);
                            if packet_complete {
                                if let Some(complete_pkt) = pending_comment_buf.take() {
                                    scan_ogg_comment_payload(&complete_pkt, trace_id)?;
                                }
                            }
                        }
                    } else {
                        check_boundary_mz(chunk, trace_id)?;
                        let is_comment_pkt = chunk.starts_with(b"\x03vorbis")
                            || chunk.starts_with(b"OpusTags")
                            || (is_ogg_flac
                                && !chunk.is_empty()
                                && matches!(chunk[0] & 0x7F, 4 | 6));
                        if is_comment_pkt {
                            if chunk.len() > MAX_OGG_COMMENT_PACKET_BYTES {
                                return Err(bad_mime(
                                    "Ogg comment/metadata packet exceeds 2 MiB reassembly cap",
                                ));
                            }
                            if packet_complete {
                                scan_ogg_comment_payload(chunk, trace_id)?;
                            } else {
                                pending_comment_buf = Some(chunk.to_vec());
                            }
                        }
                    }
                }
            }

            pending_packet_open = seg_count > 0 && lacing[seg_count - 1] == 255;
        }

        pos = page_end;
    }

    if let Some(unfinished_comment) = pending_comment_buf {
        scan_ogg_comment_payload(&unfinished_comment, trace_id)?;
        return Err(bad_mime("truncated unfinished Ogg comment/metadata packet at EOF"));
    }
    if page_idx == 0 {
        return Err(bad_mime("empty Ogg buffer"));
    }
    Ok(())
}

fn read_mp4_box(
    data: &[u8],
    pos: usize,
    trace_id: &str,
) -> Result<([u8; 4], usize, usize), DomainError> {
    let bad_mime = |detail: &'static str| {
        DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail(detail)
    };
    check_boundary_mz(&data[pos..], trace_id)?;
    if pos + 8 > data.len() {
        return Err(bad_mime("truncated ISO BMFF box header"));
    }
    let size32 = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    let box_type = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
    let (header_len, box_size) = match size32 {
        0 => (8usize, data.len() - pos),
        1 => {
            if pos + 16 > data.len() {
                return Err(bad_mime("truncated ISO BMFF 64-bit largesize box header"));
            }
            let size64 = u64::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            if size64 < 16 {
                return Err(bad_mime("invalid ISO BMFF 64-bit box size < 16"));
            }
            let sz = usize::try_from(size64)
                .map_err(|_| bad_mime("ISO BMFF 64-bit box size overflow"))?;
            (16usize, sz)
        }
        2..=7 => return Err(bad_mime("invalid ISO BMFF box size in 2..=7")),
        n => (8usize, n as usize),
    };
    let box_end = pos
        .checked_add(box_size)
        .ok_or_else(|| bad_mime("ISO BMFF box end overflow"))?;
    if box_end > data.len() {
        return Err(bad_mime("ISO BMFF box extends past container boundary"));
    }
    check_boundary_mz(&data[pos + header_len..box_end], trace_id)?;
    Ok((box_type, pos + header_len, box_end))
}

fn walk_mp4_moov_children(
    data: &[u8],
    depth: usize,
    sub_box_count: &mut usize,
    trace_id: &str,
) -> Result<(), DomainError> {
    const MAX_MOOV_DEPTH: usize = 6;
    const MAX_MOOV_SUB_BOXES: usize = 1_024;

    if depth > MAX_MOOV_DEPTH {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("MP4 moov nesting depth exceeds 6"));
    }

    let mut pos = 0usize;
    while pos < data.len() {
        *sub_box_count += 1;
        if *sub_box_count > MAX_MOOV_SUB_BOXES {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "core-protocol-engine::moderation_and_blossom",
                trace_id,
            )
            .with_detail("MP4 moov sub-box count exceeds 1024"));
        }

        let (box_type, payload_start, box_end) = read_mp4_box(data, pos, trace_id)?;
        let payload = &data[payload_start..box_end];

        match &box_type {
            b"\xA9xyz" | b"loci" | b"xyz " | b"gps " => {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                )
                .with_detail("GPS location atom rejected in MP4 audio container"));
            }
            b"hdlr" => {
                if payload.len() < 12 {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "core-protocol-engine::moderation_and_blossom",
                        trace_id,
                    )
                    .with_detail("truncated MP4 hdlr FullBox"));
                }
                if &payload[8..12] == b"vide" {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "core-protocol-engine::moderation_and_blossom",
                        trace_id,
                    )
                    .with_detail("video track (hdlr=vide) rejected inside audio/mp4 upload"));
                }
            }
            b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" | b"tref" => {
                walk_mp4_moov_children(payload, depth + 1, sub_box_count, trace_id)?;
            }
            b"udta" => {
                scan_audio_metadata_slice(payload, trace_id)?;
                walk_mp4_moov_children(payload, depth + 1, sub_box_count, trace_id)?;
            }
            b"meta" => {
                scan_audio_metadata_slice(payload, trace_id)?;
                if payload.len() < 4 {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "core-protocol-engine::moderation_and_blossom",
                        trace_id,
                    )
                    .with_detail("truncated MP4 meta FullBox"));
                }
                // ISO BMFF `meta` is a FullBox with a 4-byte version/flags header (`[0,0,0,0]`).
                let children = &payload[4..];
                if !children.is_empty() {
                    walk_mp4_moov_children(children, depth + 1, sub_box_count, trace_id)?;
                }
            }
            b"ilst" => {
                scan_audio_metadata_slice(payload, trace_id)?;
                walk_mp4_moov_children(payload, depth + 1, sub_box_count, trace_id)?;
            }
            b"covr" => {
                scan_audio_metadata_slice(payload, trace_id)?;
                // Inspect child `data` atom boundaries inside `covr`
                if !payload.is_empty() {
                    walk_mp4_moov_children(payload, depth + 1, sub_box_count, trace_id)?;
                }
            }
            b"data" => {
                // `data` box in `ilst`/`covr` has 8-byte type/locale header before raw image/text payload
                scan_audio_metadata_slice(payload, trace_id)?;
                if payload.len() > 8 {
                    check_boundary_mz(&payload[8..], trace_id)?;
                }
            }
            _ => {}
        }

        pos = box_end;
    }

    Ok(())
}

fn validate_mp4_audio(bytes: &[u8], trace_id: &str) -> Result<(), DomainError> {
    const MAX_TOP_LEVEL_BOXES: usize = 256;
    const ALLOWED_MAJOR_BRANDS: &[[u8; 4]] = &[
        *b"M4A ", *b"M4B ", *b"mp42", *b"isom", *b"dash", *b"iso2",
    ];

    let mut pos = 0usize;
    let mut top_boxes = 0usize;
    let mut saw_ftyp = false;
    let mut saw_moov = false;
    let mut saw_mdat = false;
    let mut moov_sub_boxes = 0usize;

    while pos < bytes.len() {
        top_boxes += 1;
        if top_boxes > MAX_TOP_LEVEL_BOXES {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "core-protocol-engine::moderation_and_blossom",
                trace_id,
            )
            .with_detail("MP4 top-level box count exceeds 256"));
        }

        let (box_type, payload_start, box_end) = read_mp4_box(bytes, pos, trace_id)?;
        let payload = &bytes[payload_start..box_end];

        match &box_type {
            b"ftyp" => {
                if payload.len() < 8
                    || !ALLOWED_MAJOR_BRANDS
                        .iter()
                        .any(|brand| &payload[0..4] == brand)
                {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "core-protocol-engine::moderation_and_blossom",
                        trace_id,
                    )
                    .with_detail("MP4 ftyp major brand outside audio/mp4 allowlist"));
                }
                saw_ftyp = true;
            }
            b"moov" => {
                saw_moov = true;
                walk_mp4_moov_children(payload, 1, &mut moov_sub_boxes, trace_id)?;
            }
            b"mdat" => {
                saw_mdat = true;
            }
            b"\xA9xyz" | b"loci" | b"xyz " | b"gps " => {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "core-protocol-engine::moderation_and_blossom",
                    trace_id,
                )
                .with_detail("top-level GPS atom rejected in MP4 audio"));
            }
            b"udta" | b"ilst" | b"covr" => {
                scan_audio_metadata_slice(payload, trace_id)?;
                if !payload.is_empty() {
                    walk_mp4_moov_children(payload, 1, &mut moov_sub_boxes, trace_id)?;
                }
            }
            b"meta" => {
                scan_audio_metadata_slice(payload, trace_id)?;
                if payload.len() < 4 {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "core-protocol-engine::moderation_and_blossom",
                        trace_id,
                    )
                    .with_detail("truncated top-level MP4 meta FullBox"));
                }
                let children = &payload[4..];
                if !children.is_empty() {
                    walk_mp4_moov_children(children, 1, &mut moov_sub_boxes, trace_id)?;
                }
            }
            _ => {}
        }

        pos = box_end;
    }

    if !saw_ftyp || !saw_moov || !saw_mdat {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("MP4 audio container must include ftyp, moov, and mdat boxes"));
    }

    Ok(())
}

/// Pure-Rust zero-crate deterministic `O(n)` Classroom audio validator (`ADR-0006` §17.3 #1, `SEC-FB-02`).
/// Validates container structure, zero-GPS / ISO-6709 / EXIF / XMP / HTML hygiene across
/// `audio/mpeg`, `audio/ogg`, and `audio/mp4` (`<= 15 MiB`), plus global 4+ byte anti-polyglot
/// scanning and boundary-only `MZ` checking.
pub fn validate_classroom_audio_bytes(
    bytes: &[u8],
    canonical_mime: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    if bytes.is_empty() {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("empty Classroom audio payload rejected"));
    }
    if bytes.len() as u64 > MEDIA_AUDIO_MAX_BYTES {
        return Err(DomainError::new(
            ErrorCode::BlossomQuotaExceeded,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("Classroom audio payload exceeds 15 MiB ceiling"));
    }

    scan_audio_buffer_anti_polyglot(bytes, trace_id)?;

    match canonical_mime {
        "audio/mpeg" => validate_mp3_audio(bytes, trace_id),
        "audio/ogg" => validate_ogg_audio(bytes, trace_id),
        "audio/mp4" => validate_mp4_audio(bytes, trace_id),
        _ => Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("unsupported audio MIME for Classroom audio upload")),
    }
}

/// Fail-closed active-PDF-object pre-check matching `PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.7 (`NEG-04B`).
pub fn validate_static_pdf_no_active_objects(
    pdf_bytes: &[u8],
    trace_id: &str,
) -> Result<(), DomainError> {
    let forbidden_tokens: &[&[u8]] = &[
        b"/JavaScript",
        b"/JS",
        b"/Launch",
        b"/OpenAction",
        b"/AA",
        b"/EmbeddedFile",
        b"/RichMedia",
        b"/XFA",
        b"/SubmitForm",
        b"/ImportData",
        b"/AcroForm",
    ];
    for tok in forbidden_tokens {
        if pdf_bytes.windows(tok.len()).any(|w| w == *tok) {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "core-protocol-engine::moderation_and_blossom",
                trace_id,
            )
            .with_detail("active PDF dictionary object rejected fail-closed"));
        }
    }
    Ok(())
}

/// Computes volatile blind per-reporter HMAC bucket key (`OQ-007` — secret rotated & destroyed daily).
#[must_use]
pub fn compute_blind_report_bucket(
    daily_ephemeral_secret: &[u8; 32],
    nip42_pubkey: &str,
    utc_day_epoch: i64,
) -> String {
    let mut mac = match HmacSha256::new_from_slice(daily_ephemeral_secret) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    mac.update(nip42_pubkey.as_bytes());
    mac.update(b"|");
    mac.update(&utc_day_epoch.to_be_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Verifies `SEC-P2-002` Vector A: `reporter_real_pubkey` MUST be non-empty and appear `0` times
/// inside any serialized `kind:1059` / `kind:13` / `kind:1984` confidential report artifact (`NEG-12`).
pub fn assert_reporter_blind_wire_json(
    wire_json: &str,
    reporter_real_pubkey: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    if reporter_real_pubkey.trim().is_empty() {
        return Err(DomainError::new(
            ErrorCode::TelemetryRedactionBreach,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("reporter_real_pubkey must be non-empty when checking blind wire payload"));
    }
    if wire_json
        .to_ascii_lowercase()
        .contains(&reporter_real_pubkey.to_ascii_lowercase())
    {
        return Err(DomainError::new(
            ErrorCode::TelemetryRedactionBreach,
            "core-protocol-engine::moderation_and_blossom",
            trace_id,
        )
        .with_detail("SEC-P2-002 violation: reporter_real_pubkey leaked into report wire payload"));
    }
    Ok(())
}

/// Signed `SHA-256` Hash-Chained Moderation Audit Log entry (`INT-06`, `SEC-P4S0-09`, `NEG-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub steward_pubkey: String,
    pub action: String,
    pub target_ref: String,
    pub reason_code: String,
    pub timestamp_unix: i64,
    pub entry_hash: String,
}

impl AuditLogEntry {
    /// Canonical JSON-array hashing prevents field-boundary delimiter ambiguity (`SEC-P4S0-09`).
    #[must_use]
    pub fn compute_hash(
        seq: u64,
        prev_hash: &str,
        steward_pubkey: &str,
        action: &str,
        target_ref: &str,
        reason_code: &str,
        timestamp_unix: i64,
    ) -> String {
        let canonical = serde_json::json!([
            seq,
            prev_hash,
            steward_pubkey,
            action,
            target_ref,
            reason_code,
            timestamp_unix
        ])
        .to_string();
        sha256_hex(canonical.as_bytes())
    }

    #[must_use]
    pub fn create(
        seq: u64,
        prev_hash: impl Into<String>,
        steward_pubkey: impl Into<String>,
        action: impl Into<String>,
        target_ref: impl Into<String>,
        reason_code: impl Into<String>,
        timestamp_unix: i64,
    ) -> Self {
        let prev_hash = prev_hash.into();
        let steward_pubkey = steward_pubkey.into();
        let action = action.into();
        let target_ref = target_ref.into();
        let reason_code = reason_code.into();
        let entry_hash = Self::compute_hash(
            seq,
            &prev_hash,
            &steward_pubkey,
            &action,
            &target_ref,
            &reason_code,
            timestamp_unix,
        );
        Self {
            seq,
            prev_hash,
            steward_pubkey,
            action,
            target_ref,
            reason_code,
            timestamp_unix,
            entry_hash,
        }
    }
}

/// Pure zero-I/O `SHA-256` audit-chain tamper verifier (`INT-06` & `NEG-12`).
pub fn verify_audit_chain(entries: &[AuditLogEntry], trace_id: &str) -> Result<(), DomainError> {
    let mut expected_prev = "GENESIS".to_string();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.seq != idx as u64 || entry.prev_hash != expected_prev {
            return Err(DomainError::new(
                ErrorCode::ModerationAuditChainBroken,
                "core-protocol-engine::moderation_and_blossom",
                trace_id,
            ));
        }
        let recomputed = AuditLogEntry::compute_hash(
            entry.seq,
            &entry.prev_hash,
            &entry.steward_pubkey,
            &entry.action,
            &entry.target_ref,
            &entry.reason_code,
            entry.timestamp_unix,
        );
        if recomputed != entry.entry_hash {
            return Err(DomainError::new(
                ErrorCode::ModerationAuditChainBroken,
                "core-protocol-engine::moderation_and_blossom",
                trace_id,
            ));
        }
        expected_prev = entry.entry_hash.clone();
    }
    Ok(())
}

/// Checks a single AI egress string against R3.3 secrets/PII, `npub1`/`nprofile1` member identifiers,
/// `kind:31925` RSVPs, `NIP-70` `["-"]`, and private homework markers (`SEC-EXP-03`, `SEC-P4S0-06`).
fn check_ai_text_safe(text: &str, trace_id: &str) -> Result<(), DomainError> {
    if scrub_text_value(text).had_leak() {
        return Err(DomainError::new(
            ErrorCode::AiPrivacyFirewallBlocked,
            "core-protocol-engine::ai_firewall",
            trace_id,
        )
        .with_detail("R3.3 secret/PII class blocked before AI egress"));
    }

    let lower = text.to_ascii_lowercase();
    if lower.contains("npub1")
        || lower.contains("nprofile1")
        || lower.contains("kind:31925")
        || lower.contains("\"kind\":31925")
        || lower.contains("\"kind\": 31925")
        || lower.contains("[\"-\"]")
        || lower.contains("private_homework")
    {
        return Err(DomainError::new(
            ErrorCode::AiPrivacyFirewallBlocked,
            "core-protocol-engine::ai_firewall",
            trace_id,
        )
        .with_detail("member npub, RSVP kind:31925, NIP-70 tag, or homework blocked before AI egress"));
    }

    Ok(())
}

/// Tier-1 Release 1.1 `AiAssistantPort` Privacy Firewall (`FE-05`, `SEC-EXP-03`, `SEC-P4S0-06`, `NEG-14`).
pub fn validate_ai_assistant_egress(request: &AiAssistantRequest) -> Result<(), DomainError> {
    check_ai_text_safe(&request.user_prompt, &request.trace_id)?;

    for ctx in &request.opt_in_context_refs {
        match ctx {
            AiContextRef::PublicClassroomLesson {
                addressable_coord,
                sanitized_text,
            } => {
                check_ai_text_safe(addressable_coord, &request.trace_id)?;
                check_ai_text_safe(sanitized_text, &request.trace_id)?;
            }
            AiContextRef::CommunityCalendarEvent {
                event_id,
                sanitized_summary,
                is_cohort_private,
            } => {
                if *is_cohort_private {
                    return Err(DomainError::new(
                        ErrorCode::AiPrivacyFirewallBlocked,
                        "core-protocol-engine::ai_firewall",
                        &request.trace_id,
                    )
                    .with_detail("cohort-private event blocked from external AI egress"));
                }
                check_ai_text_safe(event_id, &request.trace_id)?;
                check_ai_text_safe(sanitized_summary, &request.trace_id)?;
            }
            AiContextRef::VerifiedMerchantDirectoryEntry {
                shop_name,
                coarse_area_label,
                categories,
            } => {
                check_ai_text_safe(shop_name, &request.trace_id)?;
                check_ai_text_safe(coarse_area_label, &request.trace_id)?;
                for cat in categories {
                    check_ai_text_safe(cat, &request.trace_id)?;
                }
            }
        }
    }

    Ok(())
}

/// Tier-1 Release 1.1 Sandboxed Tools Hub URL Guard (`SEC-EXP-05`, `CR-S0-06`, `NEG-14`).
/// Rejects non-https, control chars/whitespace/`\`/`@`, non-443 ports, and unapproved hosts.
pub fn validate_tools_sandbox_url(
    url: &str,
    board_allowlisted_hosts: &[&str],
    trace_id: &str,
) -> Result<(), DomainError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(DomainError::new(
            ErrorCode::ToolsSandboxBridgeDenied,
            "core-protocol-engine::tools_sandbox",
            trace_id,
        )
        .with_detail("whitespace, control chars, or backslash forbidden in Tools Hub URL"));
    }

    let Some(rest) = url.strip_prefix("https://") else {
        return Err(DomainError::new(
            ErrorCode::ToolsSandboxBridgeDenied,
            "core-protocol-engine::tools_sandbox",
            trace_id,
        )
        .with_detail("only Board-signed https:// URLs permitted in Tools Hub"));
    };

    let authority = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(DomainError::new(
            ErrorCode::ToolsSandboxBridgeDenied,
            "core-protocol-engine::tools_sandbox",
            trace_id,
        )
        .with_detail("empty authority or embedded credentials forbidden"));
    }

    let (raw_host, port_ok) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h, p == "443")
    } else {
        (authority, true)
    };
    if !port_ok {
        return Err(DomainError::new(
            ErrorCode::ToolsSandboxBridgeDenied,
            "core-protocol-engine::tools_sandbox",
            trace_id,
        )
        .with_detail("non-443 port forbidden in Tools Hub"));
    }

    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || !board_allowlisted_hosts
            .iter()
            .any(|h| h.trim_end_matches('.').eq_ignore_ascii_case(&host))
    {
        return Err(DomainError::new(
            ErrorCode::ToolsSandboxBridgeDenied,
            "core-protocol-engine::tools_sandbox",
            trace_id,
        )
        .with_detail("host not present on Board-signed Tools Hub allowlist"));
    }
    Ok(())
}

/// Rejects any privileged bridge probe (`nip07`, `keystore`, `wallet`, `geolocation`) from Tools Hub (`NEG-14`).
pub fn check_tools_sandbox_bridge_call(bridge_name: &str, trace_id: &str) -> Result<(), DomainError> {
    let lower = bridge_name.to_ascii_lowercase();
    if lower.contains("geo") || lower.contains("gps") || lower.contains("location") {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::tools_sandbox",
            trace_id,
        ));
    }
    Err(DomainError::new(
        ErrorCode::ToolsSandboxBridgeDenied,
        "core-protocol-engine::tools_sandbox",
        trace_id,
    )
    .with_detail("privileged bridge calls are unconditionally denied inside Tools Hub sandbox"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod classroom_audio_tests {
    use super::*;

    fn mk_id3v23(frames: &[(&[u8; 4], &[u8])], with_footer: bool) -> Vec<u8> {
        let mut body = Vec::new();
        for (fid, payload) in frames {
            body.extend_from_slice(*fid);
            body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            body.extend_from_slice(&[0x00, 0x00]); // flags
            body.extend_from_slice(payload);
        }
        let sz = body.len() as u32;
        let synchsafe = [
            ((sz >> 21) & 0x7F) as u8,
            ((sz >> 14) & 0x7F) as u8,
            ((sz >> 7) & 0x7F) as u8,
            (sz & 0x7F) as u8,
        ];
        let mut out = Vec::new();
        out.extend_from_slice(b"ID3");
        out.push(3); // v2.3
        out.push(0);
        out.push(if with_footer { 0x10 } else { 0x00 });
        out.extend_from_slice(&synchsafe);
        out.extend_from_slice(&body);
        if with_footer {
            out.extend_from_slice(b"3DI");
            out.extend_from_slice(&[3, 0, 0x10]);
            out.extend_from_slice(&synchsafe);
        }
        out
    }

    fn mk_ogg_page(header_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut segs = Vec::new();
        let mut rem = payload.len();
        while rem >= 255 {
            segs.push(255u8);
            rem -= 255;
        }
        segs.push(rem as u8);
        let mut out = Vec::with_capacity(27 + segs.len() + payload.len());
        out.extend_from_slice(b"OggS");
        out.push(0x00); // version
        out.push(header_type);
        out.extend_from_slice(&[0u8; 20]); // granule, serial, seq, crc
        out.push(segs.len() as u8);
        out.extend_from_slice(&segs);
        out.extend_from_slice(payload);
        out
    }

    fn mk_mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(box_type);
        out.extend_from_slice(payload);
        out
    }

    fn mk_clean_mp4_audio(extra_moov_child: Option<&[u8]>, mdat_payload: &[u8]) -> Vec<u8> {
        let ftyp = mk_mp4_box(b"ftyp", b"M4A \x00\x00\x00\x00M4A isom");
        // Minimal `hdlr` with `soun` subtype
        let mut hdlr_payload = vec![0u8; 16];
        hdlr_payload[8..12].copy_from_slice(b"soun");
        let hdlr = mk_mp4_box(b"hdlr", &hdlr_payload);
        let mdia = mk_mp4_box(b"mdia", &hdlr);
        let trak = mk_mp4_box(b"trak", &mdia);
        let mut moov_body = trak;
        if let Some(extra) = extra_moov_child {
            moov_body.extend_from_slice(extra);
        }
        let moov = mk_mp4_box(b"moov", &moov_body);
        let mdat = mk_mp4_box(b"mdat", mdat_payload);
        let mut out = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        out.extend_from_slice(&mdat);
        out
    }

    #[test]
    fn fb1_sec_fb_02_validate_classroom_audio_bytes_full_matrix() {
        // --- MP3 (`audio/mpeg`) ---
        // Valid raw MPEG sync + compressed audio bytes containing `MZ` (MUST NOT false-positive!)
        let mut clean_mp3 = vec![0xFF, 0xFB, 0x90, 0x64, 0x00, 0x11, b'M', b'Z', 0x22, 0x33];
        assert!(validate_classroom_audio_bytes(&clean_mp3, "audio/mpeg", "t-mp3-raw").is_ok());

        // Valid ID3v2.3 + footer + sync within 64 bytes
        let mut mp3_id3 = mk_id3v23(&[(b"TIT2", b"\x03Bitcoin Lesson 1")], true);
        mp3_id3.extend_from_slice(&[0x00; 12]);
        mp3_id3.extend_from_slice(&clean_mp3);
        assert!(validate_classroom_audio_bytes(&mp3_id3, "audio/mpeg", "t-mp3-id3").is_ok());

        // `MZ` at offset 0 -> rejected
        assert_eq!(
            validate_classroom_audio_bytes(b"MZ\xFF\xFB\x90\x64", "audio/mpeg", "t-mp3-mz0")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );
        // `MZ` right at ID3 boundary -> rejected
        let mut mp3_mz_boundary = mk_id3v23(&[(b"TIT2", b"\x03Lesson")], false);
        mp3_mz_boundary.extend_from_slice(b"MZ");
        mp3_mz_boundary.extend_from_slice(&clean_mp3);
        assert_eq!(
            validate_classroom_audio_bytes(&mp3_mz_boundary, "audio/mpeg", "t-mp3-mzb")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );
        // ID3v2 `GEOB` rejected unconditionally
        let mut mp3_geob = mk_id3v23(&[(b"GEOB", b"arbitrary binary")], false);
        mp3_geob.extend_from_slice(&clean_mp3);
        assert_eq!(
            validate_classroom_audio_bytes(&mp3_geob, "audio/mpeg", "t-mp3-geob")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );
        // ID3v2 `APIC` with `Exif\0` rejected
        let mut mp3_apic_exif = mk_id3v23(&[(b"APIC", b"\x00image/jpeg\x00\x03cover\x00\xFF\xD8Exif\0")], false);
        mp3_apic_exif.extend_from_slice(&clean_mp3);
        assert_eq!(
            validate_classroom_audio_bytes(&mp3_apic_exif, "audio/mpeg", "t-mp3-apic")
                .unwrap_err()
                .code,
            ErrorCode::BlossomExifStripFailed
        );
        // ID3v2 UTF-16LE ISO-6709 GPS rejected (`ZeroGpsViolation`)
        let utf16_iso6709: Vec<u8> = "+37.3318-122.0312/"
            .bytes()
            .flat_map(|b| [b, 0x00])
            .collect();
        let mut mp3_utf16_gps = mk_id3v23(&[(b"COMM", &utf16_iso6709)], false);
        mp3_utf16_gps.extend_from_slice(&clean_mp3);
        assert_eq!(
            validate_classroom_audio_bytes(&mp3_utf16_gps, "audio/mpeg", "t-mp3-utf16")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );
        // Trailing ID3v1 GPS rejected
        clean_mp3.extend_from_slice(b"TAGTitle                         -1.2921, 36.8219");
        assert_eq!(
            validate_classroom_audio_bytes(&clean_mp3, "audio/mpeg", "t-mp3-id3v1")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );
        // Reserved bitrate_idx == 0x0F rejected
        assert_eq!(
            validate_classroom_audio_bytes(&[0xFF, 0xFB, 0xF0, 0x64], "audio/mpeg", "t-mp3-br")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );

        // --- Ogg (`audio/ogg`) ---
        let mut clean_opus = mk_ogg_page(0x02, b"OpusHead\x01\x01\x38\x01\x80\xBB\x00\x00");
        clean_opus.extend_from_slice(&mk_ogg_page(0x00, b"OpusTags\x06\x00\x00\x00kijiji"));
        clean_opus.extend_from_slice(&mk_ogg_page(0x04, b"\x01\x02MZ\x03\x04"));
        assert!(validate_classroom_audio_bytes(&clean_opus, "audio/ogg", "t-ogg-ok").is_ok());

        // Ogg Vorbis & FLAC BOS accepted; Theora BOS rejected
        let clean_vorbis = mk_ogg_page(0x02, b"\x01vorbis\x00\x00\x00\x00");
        assert!(validate_classroom_audio_bytes(&clean_vorbis, "audio/ogg", "t-ogg-vorb").is_ok());
        let clean_flac = mk_ogg_page(0x02, b"\x7fFLAC\x01\x00");
        assert!(validate_classroom_audio_bytes(&clean_flac, "audio/ogg", "t-ogg-flac").is_ok());
        let bad_theora = mk_ogg_page(0x02, b"\x80theora\x03\x02");
        assert_eq!(
            validate_classroom_audio_bytes(&bad_theora, "audio/ogg", "t-ogg-theora")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );
        // Ogg comment page with ISO-6709 GPS rejected
        let mut ogg_gps = mk_ogg_page(0x02, b"OpusHead\x01\x01");
        ogg_gps.extend_from_slice(&mk_ogg_page(0x00, b"OpusTagsLOCATION=+52.5200+013.4050/"));
        assert_eq!(
            validate_classroom_audio_bytes(&ogg_gps, "audio/ogg", "t-ogg-gps")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );
        // Ogg `METADATA_BLOCK_PICTURE=` containing Base64-encoded `Exif\0` rejected!
        // `RXhpZgA=` is standard Base64 for `Exif\0`
        let mut ogg_pic_exif = mk_ogg_page(0x02, b"OpusHead\x01\x01");
        ogg_pic_exif.extend_from_slice(&mk_ogg_page(
            0x00,
            b"OpusTagsMETADATA_BLOCK_PICTURE=RXhpZgA=",
        ));
        assert_eq!(
            validate_classroom_audio_bytes(&ogg_pic_exif, "audio/ogg", "t-ogg-pic")
                .unwrap_err()
                .code,
            ErrorCode::BlossomExifStripFailed
        );

        // --- MP4 (`audio/mp4`) ---
        // Clean MP4 with FullBox `meta` (4-byte header) -> `ilst`, AND `MZ` inside compressed `mdat` audio!
        let ilst = mk_mp4_box(b"ilst", &mk_mp4_box(b"\xA9nam", b"Lesson 1"));
        let mut meta_payload = vec![0u8; 4]; // 4-byte FullBox version/flags
        meta_payload.extend_from_slice(&ilst);
        let udta = mk_mp4_box(b"udta", &mk_mp4_box(b"meta", &meta_payload));
        let clean_mp4 = mk_clean_mp4_audio(Some(&udta), b"\xAA\xBBMZ\xCC\xDD");
        assert!(validate_classroom_audio_bytes(&clean_mp4, "audio/mp4", "t-mp4-ok").is_ok());

        // Trailing post-container bytes rejected
        let mut mp4_trailing = clean_mp4.clone();
        mp4_trailing.extend_from_slice(b"EXTRA");
        assert_eq!(
            validate_classroom_audio_bytes(&mp4_trailing, "audio/mp4", "t-mp4-trail")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );

        // `©xyz`, `loci`, `xyz `, `gps ` inside `moov` rejected (`ZeroGpsViolation`)
        for atom in [b"\xA9xyz", b"loci", b"xyz ", b"gps "] {
            let bad_udta = mk_mp4_box(b"udta", &mk_mp4_box(atom, b"+01.23+036.82/"));
            let mp4_gps = mk_clean_mp4_audio(Some(&bad_udta), b"\x01\x02");
            assert_eq!(
                validate_classroom_audio_bytes(&mp4_gps, "audio/mp4", "t-mp4-gps")
                    .unwrap_err()
                    .code,
                ErrorCode::ZeroGpsViolation
            );
        }

        // Video track `hdlr` (`vide`) rejected inside `audio/mp4`
        let mut vide_hdlr = vec![0u8; 16];
        vide_hdlr[8..12].copy_from_slice(b"vide");
        let vide_trak = mk_mp4_box(b"trak", &mk_mp4_box(b"mdia", &mk_mp4_box(b"hdlr", &vide_hdlr)));
        let mp4_vide = mk_clean_mp4_audio(Some(&vide_trak), b"\x01\x02");
        assert_eq!(
            validate_classroom_audio_bytes(&mp4_vide, "audio/mp4", "t-mp4-vide")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );

        // Global anti-polyglot signatures (`%PDF-`, `\x7fELF`, `PK\x03\x04`, `<script`)
        for poly in [
            b"%PDF-1.7".as_slice(),
            b"\x7fELF\x02".as_slice(),
            b"PK\x03\x04\x14".as_slice(),
            b"<script>x</script>".as_slice(),
        ] {
            let mp4_poly = mk_clean_mp4_audio(None, poly);
            assert_eq!(
                validate_classroom_audio_bytes(&mp4_poly, "audio/mp4", "t-mp4-poly")
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomMimeRejected
            );
        }
    }

    fn mk_ogg_page_with_lacing(header_type: u8, lacing: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(27 + lacing.len() + payload.len());
        out.extend_from_slice(b"OggS");
        out.push(0x00);
        out.push(header_type);
        out.extend_from_slice(&[0u8; 20]);
        out.push(lacing.len() as u8);
        out.extend_from_slice(lacing);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn post_sec_01_02_03_l02_l03_ogg_lacing_mp4_top_level_and_id3_padding_tail() {
        // --- POST-SEC-01 (i): Ogg Page 0 multi-packet GPS packing & unfinished BOS packet ---
        let p0_pkt1 = b"OpusHead\x01\x01\x38\x01\x80\xBB\x00\x00";
        let p0_pkt2 = b"OpusTagsLOCATION=+37.3318-122.0312/";
        let mut p0_multi_payload = Vec::new();
        p0_multi_payload.extend_from_slice(p0_pkt1);
        p0_multi_payload.extend_from_slice(p0_pkt2);
        let ogg_p0_multi = mk_ogg_page_with_lacing(
            0x02,
            &[p0_pkt1.len() as u8, p0_pkt2.len() as u8],
            &p0_multi_payload,
        );
        assert_eq!(
            validate_classroom_audio_bytes(&ogg_p0_multi, "audio/ogg", "t-psec01-p0multi")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );

        // Page 0 unfinished BOS packet (`last lacing == 255`) rejected
        let mut bos_255 = b"OpusHead".to_vec();
        bos_255.resize(255, 0x00);
        let ogg_p0_unfin = mk_ogg_page_with_lacing(0x02, &[255], &bos_255);
        assert_eq!(
            validate_classroom_audio_bytes(&ogg_p0_unfin, "audio/ogg", "t-psec01-p0unfin")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );

        // Page 0 oversized single BOS packet hiding GPS beyond OpusHead prefix rejected
        let ogg_p0_gps = mk_ogg_page(
            0x02,
            b"OpusHead\x01\x01\x38\x01\x80\xBB\x00\x00+37.3318-122.0312/",
        );
        assert_eq!(
            validate_classroom_audio_bytes(&ogg_p0_gps, "audio/ogg", "t-psec01-p0gps")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );

        // --- POST-SEC-01 (ii): Ogg Page 2 offset-laced `OpusTags` GPS packing ---
        let mut ogg_offset_tags = mk_ogg_page(0x02, b"OpusHead\x01\x01\x38\x01\x80\xBB\x00\x00");
        ogg_offset_tags.extend_from_slice(&mk_ogg_page(0x00, b"OpusTags\x06\x00\x00\x00kijiji"));
        let dummy_pkt = b"\x01\x02\x03\x04";
        let evil_tags_pkt = b"OpusTagsLOCATION=-01.2921+036.8219/";
        let mut p2_payload = Vec::new();
        p2_payload.extend_from_slice(dummy_pkt);
        p2_payload.extend_from_slice(evil_tags_pkt);
        ogg_offset_tags.extend_from_slice(&mk_ogg_page_with_lacing(
            0x00,
            &[dummy_pkt.len() as u8, evil_tags_pkt.len() as u8],
            &p2_payload,
        ));
        assert_eq!(
            validate_classroom_audio_bytes(&ogg_offset_tags, "audio/ogg", "t-psec01-offset")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );

        // --- POST-SEC-01 (iii): Cross-page split `METADATA_BLOCK_PICTURE=` containing `Exif\0` ---
        // Split right across `METADATA_BLOCK_PICTURE=RXh` | `pZgA=` across Page 1 & Page 2 (`0x01`)!
        let mut full_comment = b"OpusTags".to_vec();
        // Pad so `METADATA_BLOCK_PICTURE=RXh` ends at exact byte 255 of Page 1
        let prefix_part = b"METADATA_BLOCK_PICTURE=RXh";
        let pad_len = 255 - full_comment.len() - prefix_part.len();
        full_comment.extend(std::iter::repeat_n(b'A', pad_len));
        full_comment.extend_from_slice(prefix_part);
        assert_eq!(full_comment.len(), 255);
        let tail_part = b"pZgA="; // Completing Base64 `RXhpZgA=` == `Exif\0`!

        let mut ogg_split_pic = mk_ogg_page(0x02, b"OpusHead\x01\x01\x38\x01\x80\xBB\x00\x00");
        ogg_split_pic.extend_from_slice(&mk_ogg_page_with_lacing(0x00, &[255], &full_comment));
        ogg_split_pic.extend_from_slice(&mk_ogg_page_with_lacing(
            0x01,
            &[tail_part.len() as u8],
            tail_part,
        ));
        assert_eq!(
            validate_classroom_audio_bytes(&ogg_split_pic, "audio/ogg", "t-psec01-split")
                .unwrap_err()
                .code,
            ErrorCode::BlossomExifStripFailed
        );

        // --- L-02: Opus/Vorbis audio frame starting with 0x04 / 0x06 MUST NOT trigger FLAC metadata scan ---
        let mut opus_audio_0x04 = mk_ogg_page(0x02, b"OpusHead\x01\x01\x38\x01\x80\xBB\x00\x00");
        opus_audio_0x04.extend_from_slice(&mk_ogg_page(0x00, b"OpusTags\x06\x00\x00\x00kijiji"));
        // Compressed Opus packet whose byte 0 is `0x04` (would look like FLAC VORBIS_COMMENT if not gated by is_ogg_flac!)
        opus_audio_0x04.extend_from_slice(&mk_ogg_page(0x04, b"\x04\x00\x00\x00+37.3318-122.0312/"));
        assert!(
            validate_classroom_audio_bytes(&opus_audio_0x04, "audio/ogg", "t-l02-opus04").is_ok(),
            "L-02: FLAC block-type matching must ONLY run on Ogg FLAC streams"
        );

        // --- POST-SEC-02 + L-03: Top-level MP4 `meta` & `udta` containing binary fixed-point `loci` GPS ---
        let binary_fixed_point_loci = mk_mp4_box(b"loci", &[0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78]);
        let mut top_meta_payload = vec![0u8; 4]; // 4-byte FullBox header
        top_meta_payload.extend_from_slice(&binary_fixed_point_loci);
        let top_meta = mk_mp4_box(b"meta", &top_meta_payload);
        let mut mp4_top_meta_loci = mk_clean_mp4_audio(None, b"\x01\x02");
        mp4_top_meta_loci.extend_from_slice(&top_meta);
        assert_eq!(
            validate_classroom_audio_bytes(&mp4_top_meta_loci, "audio/mp4", "t-psec02-meta")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );

        let top_udta = mk_mp4_box(b"udta", &binary_fixed_point_loci);
        let mut mp4_top_udta_loci = mk_clean_mp4_audio(None, b"\x01\x02");
        mp4_top_udta_loci.extend_from_slice(&top_udta);
        assert_eq!(
            validate_classroom_audio_bytes(&mp4_top_udta_loci, "audio/mp4", "t-psec02-udta")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );

        // --- POST-SEC-03: MP3 ID3v2 non-zero padding tail after 0x00 containing GEOB / MZ ---
        let clean_mp3_frame = [0xFFu8, 0xFB, 0x90, 0x64, 0x00, 0x11];
        // Build ID3v2.3 with TIT2 + 0x00 padding followed by smuggled `GEOB` / `MZ` bytes!
        let mut id3_body_bad = Vec::new();
        id3_body_bad.extend_from_slice(b"TIT2");
        id3_body_bad.extend_from_slice(&6u32.to_be_bytes());
        id3_body_bad.extend_from_slice(&[0x00, 0x00]);
        id3_body_bad.extend_from_slice(b"\x03Intro");
        id3_body_bad.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // padding start
        id3_body_bad.extend_from_slice(b"GEOB\x00\x00\x00\x02\x00\x00MZ"); // non-zero tail!
        let sz = id3_body_bad.len() as u32;
        let mut mp3_bad_pad = vec![
            b'I',
            b'D',
            b'3',
            3,
            0,
            0,
            ((sz >> 21) & 0x7F) as u8,
            ((sz >> 14) & 0x7F) as u8,
            ((sz >> 7) & 0x7F) as u8,
            (sz & 0x7F) as u8,
        ];
        mp3_bad_pad.extend_from_slice(&id3_body_bad);
        mp3_bad_pad.extend_from_slice(&clean_mp3_frame);
        assert_eq!(
            validate_classroom_audio_bytes(&mp3_bad_pad, "audio/mpeg", "t-psec03-pad")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );

        // Valid all-zero padding tail in ID3v2.3 MUST still pass!
        let mut id3_body_ok = Vec::new();
        id3_body_ok.extend_from_slice(b"TIT2");
        id3_body_ok.extend_from_slice(&6u32.to_be_bytes());
        id3_body_ok.extend_from_slice(&[0x00, 0x00]);
        id3_body_ok.extend_from_slice(b"\x03Intro");
        id3_body_ok.extend_from_slice(&[0x00; 16]);
        let sz_ok = id3_body_ok.len() as u32;
        let mut mp3_ok_pad = vec![
            b'I',
            b'D',
            b'3',
            3,
            0,
            0,
            ((sz_ok >> 21) & 0x7F) as u8,
            ((sz_ok >> 14) & 0x7F) as u8,
            ((sz_ok >> 7) & 0x7F) as u8,
            (sz_ok & 0x7F) as u8,
        ];
        mp3_ok_pad.extend_from_slice(&id3_body_ok);
        mp3_ok_pad.extend_from_slice(&clean_mp3_frame);
        assert!(validate_classroom_audio_bytes(&mp3_ok_pad, "audio/mpeg", "t-psec03-ok").is_ok());
    }
}
