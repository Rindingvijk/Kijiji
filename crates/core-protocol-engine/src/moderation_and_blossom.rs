//! Moderation Audit Chain, Zero-Correlation Class B-2 Capability Tokens, Homework Quotas,
//! Blind Per-Reporter HMAC Rate Buckets, Double-Ephemeral Leak Guards & R1.1 AI/Tools Firewalls
//! (`INT-03`, `INT-06`, `FE-05`, `SEC-P2-002`, `SEC-P3-01`, `SEC-P4S0-06`, `SEC-P4S0-09`, `NEG-04B`..`NEG-14`).

use core_ports::{AiAssistantRequest, BlobDescriptor};
use core_redaction::scrub_text_value;
use core_types::{
    AiContextRef, DomainError, ErrorCode, MediaClass, HOMEWORK_AUDIO_MAX_BYTES,
    HOMEWORK_CLASS_B2_HARD_TTL_SECONDS, HOMEWORK_LEARNER_ACTIVE_CAP_BYTES,
    HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION, HOMEWORK_MAX_SUBMISSION_TOTAL_BYTES,
    HOMEWORK_PHOTO_MAX_BYTES, HOMEWORK_UPLOAD_RATE_CAP_PER_24H,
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
