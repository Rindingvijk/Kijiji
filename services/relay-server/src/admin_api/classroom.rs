//! Tier-1 Admin Dashboard Slice 2 — Classroom Authoring & Zero-Custody Phone Signing Queue
//! (`services/relay-server/src/admin_api/classroom.rs`, `ADR-0006` §13 Amendment 6).
//!
//! Strictly gated to active non-banned `Owner` | `BoardAdmin` | `Educator` (`Moderator` DENIED `403`).
//! Enforces zero server key custody (`SEC-P2-001`), the shared 6-point Classroom event validator
//! across BOTH `/publish` (NIP-07) and `/sign-requests/{req_id}/complete` (Phone NIP-98),
//! strict per-author queue isolation (`author_pubkey == caller_pubkey`), byte-for-byte draft matching,
//! replaceable `(pubkey, kind, d-tag)` monotonic persistence, live WS broadcast, and hash-chained
//! `moderation_audit_log`.

use super::{
    admin_json_err, admin_json_ok, authenticate_admin_mutation, authenticate_admin_nip98_only,
    authenticate_admin_read, extract_bearer_token, has_nip98_auth_header, reject_non_empty_query,
    verify_admin_csrf_headers, MODULE_BOUNDARY,
};
use crate::{
    admission::append_audit_log_in_tx,
    db::{BindParam, RelayDbTx},
    map_merchants::validate_plain_text_field,
    sovereign_export::parse_nip40_expiration,
    tombstone_ledger::{is_tombstoned, is_tombstoned_in_tx, TombstoneArtifactType},
    ws_transport::RelayAppState,
};
use adapter_blossom_security::strip_image_metadata_strict;
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use core_custody::verify_nostr_event_signature;
use core_ports::EntropyPort;
use core_protocol_engine::{
    channel_acl::extract_event_channel_scopes,
    classroom::{reject_raw_html_or_script, KIND_CLASSROOM_LESSON, KIND_CLASSROOM_SYLLABUS},
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    moderation_and_blossom::sha256_hex,
};
use core_redaction::contains_gps_pattern;
use core_types::{
    ErrorCode, NostrEventEnvelope, QuizSchemaV1, CLASSROOM_QUIZ_MAX_QUESTIONS,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

/// Route-scoped body size ceiling for Classroom authoring & signing endpoints (`64 KiB`, `ADR-0006` §13.1).
pub const CLASSROOM_ADMIN_MAX_BODY_BYTES: usize = 64 * 1024;
/// Route-scoped body size ceiling for Classroom course cover uploads (`2 MiB`, `ADR-0006` §14.1).
pub const CLASSROOM_COVER_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Phone signing request TTL (`10 min` = `600 s`, via `ClockPort`, `ADR-0006` §13.3).
pub const ADMIN_SIGN_REQUEST_TTL_SECONDS: i64 = 600;
/// Maximum concurrently pending phone signing requests per educator pubkey (`16`, `ADR-0006` §13.3).
pub const MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY: i64 = 16;

const MAX_CLASSROOM_EVENT_TAGS: usize = 128;
const MAX_QUIZ_QUESTIONS: usize = CLASSROOM_QUIZ_MAX_QUESTIONS;

fn is_valid_sign_req_id(req_id: &str) -> bool {
    let Some(hex_part) = req_id.strip_prefix("srq_") else {
        return false;
    };
    hex_part.len() == 24
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn mint_sign_request_id(entropy: &dyn EntropyPort) -> String {
    let mut raw = [0u8; 12];
    entropy.fill_bytes(&mut raw);
    format!("srq_{}", hex::encode(raw))
}

/// Validates canonical `["d", "<d_slug>"]` (`1..=128` chars, `^[a-z0-9][a-z0-9_-]{0,127}$`).
fn is_valid_classroom_d_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Exact 9-role allowlist for `kind:30004` per-course role gating (`ADR-0006` §13.2 #6).
fn is_allowed_classroom_course_role(raw: &str) -> bool {
    matches!(
        raw,
        "tourist"
            | "probation_member"
            | "neighbor"
            | "program_member"
            | "verified_merchant"
            | "educator"
            | "moderator"
            | "board_admin"
            | "owner"
    )
}

/// Strict MIME allowlist for Classroom course covers & Profile media (`ADR-0006` §14.1 #1, §15.2 #3), stripping optional `;...` params.
pub(super) fn parse_allowed_cover_mime(raw: &str) -> Option<&'static str> {
    let media_type = raw.split(';').next()?.trim().to_ascii_lowercase();
    match media_type.as_str() {
        "image/jpeg" => Some("image/jpeg"),
        "image/png" => Some("image/png"),
        "image/webp" => Some("image/webp"),
        _ => None,
    }
}

/// Validates that a `kind:30004` `["image", "<url>"]` tag strictly matches canonical
/// `https://<active_blossom_host>/blossom/<64-lower-hex>` (`ADR-0006` §14.1 #2):
/// - Lowercase `https://` scheme, HTTPS port `443` only (implicit or `:443`)
/// - Exact lowercase host match against `state.blossom_host`
/// - Canonical `/blossom/<64-lower-hex>` path only
/// - Zero query, fragment, userinfo, backslash, whitespace, control, or BiDi characters
pub(crate) fn canonicalize_pinned_classroom_cover_url(
    raw_url: &str,
    active_blossom_host: &str,
) -> Option<String> {
    let expected_host = active_blossom_host.trim();
    if expected_host.is_empty()
        || raw_url.is_empty()
        || raw_url.len() > 2048
        || raw_url.contains('\\')
        || raw_url.contains('@')
        || raw_url.contains('?')
        || raw_url.contains('#')
        || raw_url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || has_forbidden_control_or_bidi(raw_url, false)
    {
        return None;
    }
    let without_scheme = raw_url.strip_prefix("https://")?;
    let (authority, rest_path) = without_scheme.split_once('/')?;
    let host = if let Some((h, port)) = authority.split_once(':') {
        if port != "443" {
            return None;
        }
        h
    } else {
        authority
    };
    if host != expected_host {
        return None;
    }
    let digest = rest_path.strip_prefix("blossom/")?;
    if !is_canonical_hex64(digest) {
        return None;
    }
    Some(format!("https://{expected_host}/blossom/{digest}"))
}

fn validate_quiz_json_strict(raw: &str) -> Result<(), (StatusCode, &'static str)> {
    let quiz: QuizSchemaV1 = serde_json::from_str(raw)
        .map_err(|_| (StatusCode::BAD_REQUEST, ErrorCode::ClassroomQuizSchemaInvalid.as_str()))?;
    if quiz.schema_version != "1"
        || quiz.quiz_id.trim().is_empty()
        || has_forbidden_control_or_bidi(&quiz.quiz_id, false)
        || quiz.questions.is_empty()
        || quiz.questions.len() > MAX_QUIZ_QUESTIONS
        || quiz.pass_threshold_pct > 100
    {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
        ));
    }
    reject_raw_html_or_script(&quiz.quiz_id, "admin-classroom-quiz").map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
        )
    })?;

    let mut seen_q_ids = HashSet::with_capacity(quiz.questions.len());
    for q in &quiz.questions {
        if q.id.trim().is_empty()
            || has_forbidden_control_or_bidi(&q.id, false)
            || !seen_q_ids.insert(q.id.as_str())
            || q.prompt_plain_text.trim().is_empty()
            || q.choices.len() < 2
        {
            return Err((
                StatusCode::BAD_REQUEST,
                ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
            ));
        }
        reject_raw_html_or_script(&q.id, "admin-classroom-quiz").map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                ErrorCode::ClassroomRawHtmlRejected.as_str(),
            )
        })?;
        reject_raw_html_or_script(&q.prompt_plain_text, "admin-classroom-quiz").map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                ErrorCode::ClassroomRawHtmlRejected.as_str(),
            )
        })?;
        if let Some(exp) = q.explanation_plain_text.as_deref() {
            reject_raw_html_or_script(exp, "admin-classroom-quiz").map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    ErrorCode::ClassroomRawHtmlRejected.as_str(),
                )
            })?;
        }
        let mut seen_c_ids = HashSet::with_capacity(q.choices.len());
        let mut found_correct = false;
        for c in &q.choices {
            if c.id.trim().is_empty()
                || has_forbidden_control_or_bidi(&c.id, false)
                || !seen_c_ids.insert(c.id.as_str())
                || c.text_plain_text.trim().is_empty()
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
                ));
            }
            reject_raw_html_or_script(&c.id, "admin-classroom-quiz").map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    ErrorCode::ClassroomRawHtmlRejected.as_str(),
                )
            })?;
            reject_raw_html_or_script(&c.text_plain_text, "admin-classroom-quiz").map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    ErrorCode::ClassroomRawHtmlRejected.as_str(),
                )
            })?;
            if c.id == q.correct_choice_id {
                found_correct = true;
            }
        }
        if !found_correct {
            return Err((
                StatusCode::BAD_REQUEST,
                ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
            ));
        }
    }
    Ok(())
}

/// Validates Classroom draft fields (`kind`, `tags`, `content`) BEFORE storing in `admin_sign_requests`
/// AND as Points 1, 4, 5, 6 of the shared 6-Point Classroom Validator (`ADR-0006` §§13.2–13.3, §14.1 #2).
/// Returns the validated `d_slug`.
fn validate_classroom_draft_tags_and_content(
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
    active_blossom_host: &str,
) -> Result<String, (StatusCode, &'static str)> {
    // Point 1: kind in {30004, 30023}
    if kind != KIND_CLASSROOM_SYLLABUS && kind != KIND_CLASSROOM_LESSON {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_KIND"));
    }
    if tags.len() > MAX_CLASSROOM_EVENT_TAGS {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
    }

    // Point 4a: Mandatory NIP-70 protected tag `["-"]`
    let has_nip70 = tags.iter().any(|t| t.len() == 1 && t[0] == "-");
    if !has_nip70 {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::RelayScopeLeakBlocked.as_str(),
        ));
    }

    // Point 4b: Exactly one valid `["d", "<d_slug>"]` tag (`1..=128` chars, `^[a-z0-9][a-z0-9_-]{0,127}$`)
    let mut found_d_slug: Option<&str> = None;
    let mut quiz_count: usize = 0;
    let mut role_count: usize = 0;
    let mut image_count: usize = 0;

    for tag in tags {
        let Some(key) = tag.first().map(String::as_str) else {
            return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
        };
        // Zero-GPS defense across ALL draft tag values BEFORE persistence or queuing (`SEC-SF-03`)
        for val in tag.iter().skip(1) {
            if contains_gps_pattern(&val.to_ascii_lowercase()) {
                return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
            }
        }
        match key {
            "h" => {
                // SEC-SF-01: Classroom events are community-wide role-gated (`["role", ...]`),
                // NEVER channel-scoped (`["h", ...]`), blocking any Educator/Owner channel injection!
                return Err((
                    StatusCode::BAD_REQUEST,
                    ErrorCode::RelayChannelAclDenied.as_str(),
                ));
            }
            k if kind == KIND_CLASSROOM_SYLLABUS && k.eq_ignore_ascii_case("expiration") => {
                // HIGH-3 / CR-FA-06: Reject NIP-40 `expiration` on `kind:30004` syllabi fail-closed
                // so active course ACL policies cannot silently expire in DB out-of-sync with RAM index!
                return Err((
                    StatusCode::BAD_REQUEST,
                    ErrorCode::RelayChannelAclDenied.as_str(),
                ));
            }
            "d" => {
                if tag.len() < 2 || found_d_slug.is_some() {
                    return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_SLUG"));
                }
                let slug = tag[1].as_str();
                if !is_valid_classroom_d_slug(slug) {
                    return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_SLUG"));
                }
                found_d_slug = Some(slug);
            }
            "g" => {
                return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
            }
            "title" | "duration" | "format" | "course" | "course_slug" => {
                if let Some(val) = tag.get(1) {
                    if has_forbidden_control_or_bidi(val, false) {
                        return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
                    }
                    reject_raw_html_or_script(val, "admin-classroom-tag").map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            ErrorCode::ClassroomRawHtmlRejected.as_str(),
                        )
                    })?;
                }
            }
            "summary" | "description" => {
                if let Some(val) = tag.get(1) {
                    if has_forbidden_control_or_bidi(val, true) {
                        return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
                    }
                    reject_raw_html_or_script(val, "admin-classroom-tag").map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            ErrorCode::ClassroomRawHtmlRejected.as_str(),
                        )
                    })?;
                }
            }
            "quiz_json" => {
                quiz_count += 1;
                if quiz_count > 1 || tag.len() < 2 {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
                    ));
                }
                validate_quiz_json_strict(&tag[1])?;
            }
            "role" if kind == KIND_CLASSROOM_SYLLABUS => {
                if tag.len() < 2 || !is_allowed_classroom_course_role(&tag[1]) {
                    return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_ROLES"));
                }
                role_count += 1;
            }
            "image" => {
                // ADR-0006 §14.1 #2: At most 1 optional `["image", "https://<active_blossom_host>/blossom/<64hex>"]`
                // strictly on `kind:30004` (rejected fail-closed with 400 BLOSSOM_ORIGIN_INSECURE otherwise).
                if kind != KIND_CLASSROOM_SYLLABUS {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        ErrorCode::BlossomOriginInsecure.as_str(),
                    ));
                }
                image_count += 1;
                if image_count > 1
                    || tag.len() != 2
                    || canonicalize_pinned_classroom_cover_url(&tag[1], active_blossom_host)
                        .is_none()
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        ErrorCode::BlossomOriginInsecure.as_str(),
                    ));
                }
            }
            _ => {}
        }
    }

    let Some(d_slug) = found_d_slug else {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_SLUG"));
    };

    // Point 5: Zero raw HTML/script on content
    reject_raw_html_or_script(content, "admin-classroom-content").map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
        )
    })?;

    // Zero-GPS defense on content
    if contains_gps_pattern(&content.to_ascii_lowercase()) {
        return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
    }

    // Point 6: kind:30004 MUST carry >= 1 valid allowlisted `["role", "<role>"]` tag
    if kind == KIND_CLASSROOM_SYLLABUS && role_count == 0 {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_ROLES"));
    }

    Ok(d_slug.to_string())
}

/// Shared 6-Point Fail-Closed Validator enforced identically by `/publish` AND `/sign-requests/{req_id}/complete`
/// (`ADR-0006` §13.2 #2, §13.3 #2 & §14.1 #2).
fn validate_signed_classroom_event(
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
    active_blossom_host: &str,
) -> Result<String, (StatusCode, &'static str)> {
    // Point 1: kind in {30004, 30023}
    if event.kind != KIND_CLASSROOM_SYLLABUS && event.kind != KIND_CLASSROOM_LESSON {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_KIND"));
    }
    // Point 2: event.pubkey == caller_pubkey (zero impersonation, zero server custody!)
    if event.pubkey != caller_pubkey {
        return Err((StatusCode::FORBIDDEN, "ADMIN_CLASSROOM_PUBKEY_MISMATCH"));
    }
    // Point 3: Canonical NIP-01 SHA-256 event.id AND BIP-340 Schnorr event.sig
    if verify_nostr_event_signature(event, "admin-classroom-sig").is_err() {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_SIGNATURE"));
    }
    // Points 4, 5, 6: NIP-70 `["-"]`, valid `d` slug, zero HTML/script, strict QuizSchemaV1, kind:30004 roles & cover image
    let d_slug = validate_classroom_draft_tags_and_content(
        event.kind,
        &event.tags,
        &event.content,
        active_blossom_host,
    )?;
    // Defense-in-depth Zero-GPS check matching WS transport & Sovereign Exit import
    if enforce_zero_gps_on_event(event, "admin-classroom-gps").is_err() {
        return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
    }
    Ok(d_slug)
}

/// Persists a validated `kind:30004`/`kind:30023` event into `nostr_events` using replaceable
/// parameterized `(pubkey, kind, d-tag)` semantics with strictly monotonic `created_at` (`409` on stale).
/// Enforces fail-closed zero-channel-scope (`SEC-SF-01`), NIP-40 expiration (`SEC-SF-05`), and
/// backup purge tombstone protection (`SEC-SF-05`).
async fn persist_replaceable_classroom_event_in_tx(
    tx: &mut RelayDbTx<'_>,
    event: &NostrEventEnvelope,
    d_slug: &str,
    now_unix: i64,
) -> Result<(), (StatusCode, &'static str)> {
    // SEC-SF-01 defense-in-depth: NEVER persist or broadcast an `"h"`-tagged classroom event
    if !extract_event_channel_scopes(event).is_empty()
        || event
            .tags
            .iter()
            .any(|t| t.first().map(String::as_str) == Some("h"))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::RelayChannelAclDenied.as_str(),
        ));
    }

    // SEC-SF-05: Reject already-expired NIP-40 events (`400`) and tombstoned event IDs (`409`)
    let expiration_unix = parse_nip40_expiration(event, "admin-classroom-exp")
        .map_err(|_| (StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"))?;
    if expiration_unix.is_some_and(|exp| exp <= now_unix) {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_EXPIRED_EVENT"));
    }
    let tombstoned = is_tombstoned_in_tx(
        tx,
        TombstoneArtifactType::Event,
        &event.id,
        "admin-classroom-tombstone",
    )
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
    if tombstoned {
        return Err((StatusCode::CONFLICT, "ADMIN_CLASSROOM_EVENT_TOMBSTONED"));
    }

    let tags_json = serde_json::to_string(&event.tags)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE"))?;

    let existing_rows = tx
        .fetch_all(
            "SELECT id, created_at, tags_json FROM nostr_events WHERE kind = ?1 AND pubkey = ?2",
            &[
                BindParam::I32(i32::from(event.kind)),
                BindParam::Text(&event.pubkey),
            ],
        )
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;

    let mut matching_ids: Vec<String> = Vec::new();
    let mut best_ts: Option<i64> = None;

    for row in existing_rows {
        let Ok(row_tags_json) = row.try_get_string("tags_json") else {
            continue;
        };
        let Ok(row_tags) = serde_json::from_str::<Vec<Vec<String>>>(&row_tags_json) else {
            continue;
        };
        let matches_d = row_tags
            .iter()
            .any(|t| t.len() >= 2 && t[0] == "d" && t[1] == d_slug);
        if matches_d {
            let (Ok(rid), Ok(rts)) = (row.try_get_string("id"), row.try_get_i64("created_at"))
            else {
                continue;
            };
            best_ts = Some(best_ts.map_or(rts, |prev| prev.max(rts)));
            matching_ids.push(rid);
        }
    }

    if let Some(prev_ts) = best_ts {
        if event.created_at <= prev_ts {
            return Err((StatusCode::CONFLICT, "ADMIN_CLASSROOM_STALE_EVENT"));
        }
        for old_id in &matching_ids {
            tx.execute(
                "DELETE FROM nostr_events WHERE kind = ?1 AND pubkey = ?2 AND id = ?3",
                &[
                    BindParam::I32(i32::from(event.kind)),
                    BindParam::Text(&event.pubkey),
                    BindParam::Text(old_id),
                ],
            )
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
        }
    }

    tx.execute(
        "INSERT INTO nostr_events \
         (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        &[
            BindParam::Text(&event.id),
            BindParam::Text(&event.pubkey),
            BindParam::I64(event.created_at),
            BindParam::I32(i32::from(event.kind)),
            BindParam::Text(&tags_json),
            BindParam::Text(&event.content),
            BindParam::Text(&event.sig),
            BindParam::OptText(None),
            BindParam::OptI64(expiration_unix),
        ],
    )
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;

    Ok(())
}

#[derive(Serialize)]
struct AdminClassroomCourseDto {
    d_slug: String,
    title: String,
    description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cover_image_url: Option<String>,
    allowed_roles: Vec<String>,
    lesson_refs: Vec<String>,
    author_pubkey: String,
    created_at: i64,
    event_id: String,
}

#[derive(Serialize)]
struct AdminClassroomLessonDto {
    d_slug: String,
    title: String,
    summary: String,
    course_slug: String,
    duration: String,
    format: String,
    content: String,
    has_quiz: bool,
    quiz_json: Option<String>,
    author_pubkey: String,
    created_at: i64,
    event_id: String,
}

#[derive(Serialize)]
struct AdminSignRequestDto {
    req_id: String,
    kind: u16,
    summary_label: String,
    d_slug: String,
    tags: Vec<Vec<String>>,
    content: String,
    created_at_unix: i64,
    expires_at_unix: i64,
}

fn first_tag_val<'a>(tags: &'a [Vec<String>], key: &str) -> Option<&'a str> {
    tags.iter()
        .find(|t| t.len() >= 2 && t[0] == key)
        .map(|t| t[1].as_str())
}

async fn load_pending_sign_requests_for_author(
    state: &RelayAppState,
    author_pubkey: &str,
    now_unix: i64,
) -> Result<Vec<AdminSignRequestDto>, Response> {
    let rows = state
        .pool
        .fetch_all(
            "SELECT req_id, kind, summary_label, d_slug, tags_json, content, created_at_unix, expires_at_unix \
             FROM admin_sign_requests \
             WHERE author_pubkey = ?1 AND status = 'pending' AND expires_at_unix > ?2 \
             ORDER BY created_at_unix DESC \
             LIMIT 16",
            &[BindParam::Text(author_pubkey), BindParam::I64(now_unix)],
        )
        .await
        .map_err(|_| admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(req_id) = row.try_get_string("req_id") else {
            continue;
        };
        let Ok(kind_i32) = row.try_get_i32("kind") else {
            continue;
        };
        let Ok(kind) = u16::try_from(kind_i32) else {
            continue;
        };
        let Ok(summary_label) = row.try_get_string("summary_label") else {
            continue;
        };
        let Ok(d_slug) = row.try_get_string("d_slug") else {
            continue;
        };
        let Ok(tags_json) = row.try_get_string("tags_json") else {
            continue;
        };
        let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
            continue;
        };
        let Ok(content) = row.try_get_string("content") else {
            continue;
        };
        let Ok(created_at_unix) = row.try_get_i64("created_at_unix") else {
            continue;
        };
        let Ok(expires_at_unix) = row.try_get_i64("expires_at_unix") else {
            continue;
        };
        out.push(AdminSignRequestDto {
            req_id,
            kind,
            summary_label,
            d_slug,
            tags,
            content,
            created_at_unix,
            expires_at_unix,
        });
    }
    Ok(out)
}

/// `GET /api/v1/admin/classroom` (`Owner` | `BoardAdmin` | `Educator` ONLY; `ADR-0006` §13.2).
/// Returns latest deduplicated replaceable `kind:30004` courses, `kind:30023` lessons, and
/// caller's unexpired `pending_sign_requests`.
pub(super) async fn admin_classroom_get_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/classroom").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.classroom_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let event_rows = match state
        .pool
        .fetch_all(
            "SELECT id, pubkey, created_at, kind, tags_json, content \
             FROM nostr_events \
             WHERE kind IN (30004, 30023) AND (expiration_unix IS NULL OR expiration_unix > ?1) \
             ORDER BY created_at DESC, id ASC",
            &[BindParam::I64(now)],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    // Deduplicate replaceable parameterized events by `(pubkey, kind, d_slug)` keeping highest `created_at`
    type DedupKey = (String, u16, String);
    struct LatestEventRow {
        id: String,
        pubkey: String,
        created_at: i64,
        kind: u16,
        d_slug: String,
        tags: Vec<Vec<String>>,
        content: String,
    }
    let mut latest_by_key: BTreeMap<DedupKey, LatestEventRow> = BTreeMap::new();

    for row in event_rows {
        let (Ok(id), Ok(pubkey), Ok(created_at), Ok(kind_i32), Ok(tags_json), Ok(content)) = (
            row.try_get_string("id"),
            row.try_get_string("pubkey"),
            row.try_get_i64("created_at"),
            row.try_get_i32("kind"),
            row.try_get_string("tags_json"),
            row.try_get_string("content"),
        ) else {
            continue;
        };
        let Ok(kind) = u16::try_from(kind_i32) else {
            continue;
        };
        let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
            continue;
        };
        let Some(d_slug) = first_tag_val(&tags, "d").map(ToString::to_string) else {
            continue;
        };
        let key = (pubkey.clone(), kind, d_slug.clone());
        let should_replace = match latest_by_key.get(&key) {
            None => true,
            Some(prev) => {
                created_at > prev.created_at || (created_at == prev.created_at && id < prev.id)
            }
        };
        if should_replace {
            latest_by_key.insert(
                key,
                LatestEventRow {
                    id,
                    pubkey,
                    created_at,
                    kind,
                    d_slug,
                    tags,
                    content,
                },
            );
        }
    }

    let mut courses: Vec<AdminClassroomCourseDto> = Vec::new();
    let mut lessons: Vec<AdminClassroomLessonDto> = Vec::new();

    for ev in latest_by_key.into_values() {
        if ev.kind == KIND_CLASSROOM_SYLLABUS {
            let title = first_tag_val(&ev.tags, "title").unwrap_or("").to_string();
            let description = first_tag_val(&ev.tags, "description")
                .or_else(|| first_tag_val(&ev.tags, "summary"))
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| ev.content.clone());
            let mut allowed_roles: Vec<String> = Vec::new();
            let mut lesson_refs: Vec<String> = Vec::new();
            for tag in &ev.tags {
                if tag.len() >= 2 && tag[0] == "role" && is_allowed_classroom_course_role(&tag[1]) {
                    if !allowed_roles.contains(&tag[1]) {
                        allowed_roles.push(tag[1].clone());
                    }
                } else if tag.len() >= 2 && tag[0] == "a" && !tag[1].is_empty() {
                    lesson_refs.push(tag[1].clone());
                }
            }
            let cover_image_url = first_tag_val(&ev.tags, "image")
                .and_then(|u| canonicalize_pinned_classroom_cover_url(u, &state.blossom_host));
            courses.push(AdminClassroomCourseDto {
                d_slug: ev.d_slug,
                title,
                description,
                cover_image_url,
                allowed_roles,
                lesson_refs,
                author_pubkey: ev.pubkey,
                created_at: ev.created_at,
                event_id: ev.id,
            });
        } else if ev.kind == KIND_CLASSROOM_LESSON {
            let title = first_tag_val(&ev.tags, "title").unwrap_or("").to_string();
            let summary = first_tag_val(&ev.tags, "summary").unwrap_or("").to_string();
            let course_slug = first_tag_val(&ev.tags, "course")
                .or_else(|| first_tag_val(&ev.tags, "course_slug"))
                .unwrap_or("")
                .to_string();
            let duration = first_tag_val(&ev.tags, "duration")
                .unwrap_or("")
                .to_string();
            let format = first_tag_val(&ev.tags, "format").unwrap_or("").to_string();
            let quiz_json = first_tag_val(&ev.tags, "quiz_json").map(ToString::to_string);
            let has_quiz = quiz_json.is_some();
            lessons.push(AdminClassroomLessonDto {
                d_slug: ev.d_slug,
                title,
                summary,
                course_slug,
                duration,
                format,
                content: ev.content,
                has_quiz,
                quiz_json,
                author_pubkey: ev.pubkey,
                created_at: ev.created_at,
                event_id: ev.id,
            });
        }
    }

    courses.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.d_slug.cmp(&b.d_slug))
    });
    lessons.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.d_slug.cmp(&b.d_slug))
    });

    let pending_sign_requests =
        match load_pending_sign_requests_for_author(&state, &admin.pubkey, now).await {
            Ok(list) => list,
            Err(resp) => return resp,
        };

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "courses": courses,
            "lessons": lessons,
            "pending_sign_requests": pending_sign_requests,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminClassroomPublishRequest {
    event: NostrEventEnvelope,
}

/// `POST /api/v1/admin/classroom/publish` (`Owner` | `BoardAdmin` | `Educator` ONLY; `<= 64 KiB`; `ADR-0006` §13.2).
/// Validates client-signed `kind:30004`/`kind:30023` event against the 6-point validator, persists
/// replaceably, appends `ADMIN_CLASSROOM_EVENT_PUBLISHED` audit entry, and broadcasts live over WS.
pub(super) async fn admin_classroom_publish_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        "/api/v1/admin/classroom/publish",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.classroom_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminClassroomPublishRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    let d_slug =
        match validate_signed_classroom_event(&req.event, &admin.pubkey, &state.blossom_host) {
            Ok(slug) => slug,
            Err((status, code)) => return admin_json_err(status, code),
        };

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    if let Err((status, code)) =
        persist_replaceable_classroom_event_in_tx(&mut tx, &req.event, &d_slug, now).await
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(status, code);
    }

    let target_ref = format!("classroom:{}:{d_slug}", req.event.kind);
    let reason_code = format!("PUBLISHED:{}", admin.auth_method.audit_suffix());
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_CLASSROOM_EVENT_PUBLISHED",
        &target_ref,
        &reason_code,
        now,
        "admin-classroom-publish",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if req.event.kind == KIND_CLASSROOM_SYLLABUS {
        if let Err(err) = state
            .refresh_classroom_lesson_acl_index_locked("admin-classroom-publish")
            .await
        {
            drop(_write_guard);
            state.metrics.record_error(MODULE_BOUNDARY, err.code);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    }
    drop(_write_guard);

    state.broadcast_authorized_event_with_classroom_acl(&req.event, None);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "event_id": req.event.id,
            "kind": req.event.kind,
            "d_slug": d_slug,
            "created_at": req.event.created_at,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCreateSignRequestBody {
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    summary_label: String,
}

/// `POST /api/v1/admin/classroom/sign-requests` (`Owner` | `BoardAdmin` | `Educator` ONLY; `<= 64 KiB`; `ADR-0006` §13.3).
/// Pre-validates draft tags/content/HTML/QuizSchemaV1/role-tags BEFORE storing, prunes expired
/// rows, enforces `<= 16` pending cap per pubkey (`429`), and stores a `10 min` TTL draft bound
/// strictly to `author_pubkey = caller_pubkey`.
pub(super) async fn admin_classroom_sign_request_create_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        "/api/v1/admin/classroom/sign-requests",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.classroom_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminCreateSignRequestBody>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    if reject_raw_html_or_script(&req.summary_label, "admin-sign-req-label").is_err() {
        return admin_json_err(
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
        );
    }
    let Some(summary_label) = validate_plain_text_field(&req.summary_label, 1, 128, false) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    if contains_gps_pattern(&summary_label.to_ascii_lowercase()) {
        return admin_json_err(StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str());
    }

    let d_slug = match validate_classroom_draft_tags_and_content(
        req.kind,
        &req.tags,
        &req.content,
        &state.blossom_host,
    ) {
        Ok(slug) => slug,
        Err((status, code)) => return admin_json_err(status, code),
    };

    let Ok(tags_json) = serde_json::to_string(&req.tags) else {
        return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    };

    let now = state.clock.now_unix();
    let expires_at_unix = now.saturating_add(ADMIN_SIGN_REQUEST_TTL_SECONDS);
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    // Prune expired pending rows for caller before checking cap
    if tx
        .execute(
            "UPDATE admin_sign_requests \
             SET status = 'expired', updated_at_unix = ?1 \
             WHERE author_pubkey = ?2 AND status = 'pending' AND expires_at_unix <= ?1",
            &[BindParam::I64(now), BindParam::Text(&admin.pubkey)],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let pending_count = match tx
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM admin_sign_requests \
             WHERE author_pubkey = ?1 AND status = 'pending' AND expires_at_unix > ?2",
            &[BindParam::Text(&admin.pubkey), BindParam::I64(now)],
        )
        .await
    {
        Ok(c) => c,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if pending_count >= MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
        return admin_json_err(StatusCode::TOO_MANY_REQUESTS, "RELAY_RATE_LIMITED");
    }

    let req_id = mint_sign_request_id(state.entropy.as_ref());
    if tx
        .execute(
            "INSERT INTO admin_sign_requests \
             (req_id, author_pubkey, kind, d_slug, summary_label, tags_json, content, status, \
              published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL, ?8, ?9, ?8)",
            &[
                BindParam::Text(&req_id),
                BindParam::Text(&admin.pubkey),
                BindParam::I32(i32::from(req.kind)),
                BindParam::Text(&d_slug),
                BindParam::Text(&summary_label),
                BindParam::Text(&tags_json),
                BindParam::Text(&req.content),
                BindParam::I64(now),
                BindParam::I64(expires_at_unix),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::CREATED,
        &serde_json::json!({
            "req_id": req_id,
            "kind": req.kind,
            "d_slug": d_slug,
            "summary_label": summary_label,
            "status": "pending",
            "created_at_unix": now,
            "expires_at_unix": expires_at_unix,
        }),
    )
}

/// `GET /api/v1/admin/classroom/sign-requests/pending` (`Owner` | `BoardAdmin` | `Educator` ONLY; `ADR-0006` §13.3).
/// Accepts fresh `NIP-98` from Kijiji app OR active Admin Bearer token; returns strictly unexpired
/// `pending` rows owned by `author_pubkey == caller_pubkey`.
pub(super) async fn admin_classroom_sign_requests_pending_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(
        &state,
        &headers,
        "/api/v1/admin/classroom/sign-requests/pending",
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.classroom_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let requests = match load_pending_sign_requests_for_author(&state, &admin.pubkey, now).await {
        Ok(list) => list,
        Err(resp) => return resp,
    };

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "requests": requests }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCompleteSignRequestBody {
    signed_event: NostrEventEnvelope,
}

/// `POST /api/v1/admin/classroom/sign-requests/{req_id}/complete` (`Owner` | `BoardAdmin` | `Educator` ONLY;
/// fresh `NIP-98` REQUIRED; `<= 64 KiB`; `ADR-0006` §13.3).
/// Verifies ownership, unexpired pending state, byte-for-byte `(kind, tags, content)` match against
/// stored draft, runs the exact 6-point Classroom validator, persists replaceably, broadcasts live,
/// marks `completed`, and appends `ADMIN_CLASSROOM_PHONE_SIGNED` to hash-chained `moderation_audit_log`.
pub(super) async fn admin_classroom_sign_request_complete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(req_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_valid_sign_req_id(&req_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    if !state.admin_api_writes_enabled() {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "ADMIN_API_WRITES_DISABLED");
    }
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, false) {
        return resp;
    }

    let path = format!("/api/v1/admin/classroom/sign-requests/{req_id}/complete");
    let body_sha = sha256_hex(&body);
    // Strictly requires fresh NIP-98 from Kijiji phone/desktop app (never QR Bearer alone!)
    let admin =
        match authenticate_admin_nip98_only(&state, &headers, "POST", &path, Some(&body_sha)).await
        {
            Ok(a) => a,
            Err(resp) => return resp,
        };
    if !admin.capabilities.classroom_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminCompleteSignRequestBody>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    // 1. Load sign request & verify strict ownership, pending state, and TTL
    let row = match tx
        .fetch_optional(
            "SELECT author_pubkey, kind, d_slug, tags_json, content, status, expires_at_unix \
             FROM admin_sign_requests WHERE req_id = ?1 LIMIT 1",
            &[BindParam::Text(&req_id)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_SIGN_REQUEST_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let (
        Ok(author_pubkey),
        Ok(stored_kind_i32),
        Ok(_stored_d_slug),
        Ok(stored_tags_json),
        Ok(stored_content),
        Ok(status),
        Ok(expires_at_unix),
    ) = (
        row.try_get_string("author_pubkey"),
        row.try_get_i32("kind"),
        row.try_get_string("d_slug"),
        row.try_get_string("tags_json"),
        row.try_get_string("content"),
        row.try_get_string("status"),
        row.try_get_i64("expires_at_unix"),
    )
    else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };

    if author_pubkey != admin.pubkey {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_SIGN_REQUEST_FORBIDDEN");
    }
    if status == "expired" {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::GONE, "ADMIN_SIGN_REQUEST_EXPIRED");
    }
    if status != "pending" {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::CONFLICT, "ADMIN_SIGN_REQUEST_NOT_PENDING");
    }
    if expires_at_unix <= now {
        let _ = tx
            .execute(
                "UPDATE admin_sign_requests SET status = 'expired', updated_at_unix = ?1 \
                 WHERE req_id = ?2 AND status = 'pending'",
                &[BindParam::I64(now), BindParam::Text(&req_id)],
            )
            .await;
        let _ = tx.commit().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::GONE, "ADMIN_SIGN_REQUEST_EXPIRED");
    }

    // 2. Verify signed_event.(kind, tags, content) matches stored draft BYTE-FOR-BYTE (`400` on any mismatch!)
    let Ok(stored_tags) = serde_json::from_str::<Vec<Vec<String>>>(&stored_tags_json) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    if i32::from(req.signed_event.kind) != stored_kind_i32
        || req.signed_event.tags != stored_tags
        || req.signed_event.content != stored_content
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_SIGN_REQUEST_TAMPERED");
    }

    // 3. Run the exact 6-point Classroom validator (`§13.2` #2 & `§14.1` #2)
    let d_slug = match validate_signed_classroom_event(
        &req.signed_event,
        &admin.pubkey,
        &state.blossom_host,
    ) {
        Ok(slug) => slug,
        Err((st, code)) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(st, code);
        }
    };

    // 4. Persist/replace into nostr_events
    if let Err((st, code)) =
        persist_replaceable_classroom_event_in_tx(&mut tx, &req.signed_event, &d_slug, now).await
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(st, code);
    }

    // 5. Mark admin_sign_requests completed
    let updated = match tx
        .execute(
            "UPDATE admin_sign_requests \
             SET status = 'completed', published_event_id = ?1, updated_at_unix = ?2 \
             WHERE req_id = ?3 AND author_pubkey = ?4 AND status = 'pending'",
            &[
                BindParam::Text(&req.signed_event.id),
                BindParam::I64(now),
                BindParam::Text(&req_id),
                BindParam::Text(&admin.pubkey),
            ],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if updated != 1 {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::CONFLICT, "ADMIN_SIGN_REQUEST_NOT_PENDING");
    }

    // 6. Append ADMIN_CLASSROOM_PHONE_SIGNED to hash-chained moderation_audit_log
    let target_ref = format!("classroom:{}:{d_slug}", req.signed_event.kind);
    let reason_code = "PHONE_SIGNED:AUTH_METHOD_NIP98";
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_CLASSROOM_PHONE_SIGNED",
        &target_ref,
        reason_code,
        now,
        "admin-classroom-phone-sign",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if req.signed_event.kind == KIND_CLASSROOM_SYLLABUS {
        if let Err(err) = state
            .refresh_classroom_lesson_acl_index_locked("admin-classroom-phone-sign")
            .await
        {
            drop(_write_guard);
            state.metrics.record_error(MODULE_BOUNDARY, err.code);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    }
    drop(_write_guard);

    // 7. Broadcast live to matching active WS subscribers with per-course `kind:30023` ACL enforcement
    state.broadcast_authorized_event_with_classroom_acl(&req.signed_event, None);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "req_id": req_id,
            "status": "completed",
            "event_id": req.signed_event.id,
            "kind": req.signed_event.kind,
            "d_slug": d_slug,
        }),
    )
}

/// `DELETE /api/v1/admin/classroom/sign-requests/{req_id}` (`Owner` | `BoardAdmin` | `Educator` ONLY;
/// Admin `NIP-98`, QR `Bearer + X-Kijiji-Csrf`, or Mobile `NIP-98`; `ADR-0006` §13.3).
/// Cancels caller's own `pending` sign request (`404` if missing/not owned/not pending).
pub(super) async fn admin_classroom_sign_request_delete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(req_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if !is_valid_sign_req_id(&req_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    if !state.admin_api_writes_enabled() {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "ADMIN_API_WRITES_DISABLED");
    }
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }

    let path = format!("/api/v1/admin/classroom/sign-requests/{req_id}");
    let admin = if has_nip98_auth_header(&headers) {
        if let Err(resp) = verify_admin_csrf_headers(&state, &headers, false) {
            return resp;
        }
        match authenticate_admin_nip98_only(&state, &headers, "DELETE", &path, None).await {
            Ok(a) => a,
            Err(resp) => return resp,
        }
    } else if extract_bearer_token(&headers).is_some() {
        match authenticate_admin_mutation(
            &state,
            &uri,
            &headers,
            "DELETE",
            &path,
            None,
            true,
            false,
        )
        .await
        {
            Ok(a) => a,
            Err(resp) => return resp,
        }
    } else {
        return admin_json_err(StatusCode::UNAUTHORIZED, "ADMIN_AUTH_REQUIRED");
    };

    if !admin.capabilities.classroom_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let updated = match tx
        .execute(
            "UPDATE admin_sign_requests \
             SET status = 'cancelled', updated_at_unix = ?1 \
             WHERE req_id = ?2 AND author_pubkey = ?3 AND status = 'pending'",
            &[
                BindParam::I64(now),
                BindParam::Text(&req_id),
                BindParam::Text(&admin.pubkey),
            ],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if updated != 1 {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_SIGN_REQUEST_NOT_FOUND");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "req_id": req_id,
            "status": "cancelled",
        }),
    )
}

/// `POST /api/v1/admin/classroom/cover-upload` (`Owner` | `BoardAdmin` | `Educator` ONLY;
/// route-scoped `<= 2 MiB`; dual `NIP-98` or QR `Bearer + X-Kijiji-Csrf`; `ADR-0006` §14.1 #1).
///
/// Accepts raw `image/jpeg`, `image/png`, or `image/webp` bytes (zero multipart deps), strips
/// EXIF/GPS/IPTC/XMP/comment/post-EOF metadata and enforces `100 MP` decompression-bomb guard via
/// Tier-1 `adapter_blossom_security::strip_image_metadata_strict`, checks `blossom_denylist` and
/// `backup_tombstone_ledger`, stores idempotently into `blossom_blobs` as Class `A` / `CLEAN`,
/// appends hash-chained `ADMIN_CLASSROOM_COVER_UPLOADED` audit entry, and returns `201 Created`
/// with canonical `https://<active_blossom_host>/blossom/<64-lower-hex>`.
pub(super) async fn admin_classroom_cover_upload_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body_res: Result<Bytes, BytesRejection>,
) -> Response {
    if !state.admin_api_writes_enabled() {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "ADMIN_API_WRITES_DISABLED");
    }
    if !state.feature_flags.blossom_uploads_enabled() {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
        return admin_json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::BlossomQuotaExceeded.as_str(),
        );
    }
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, true) {
        return resp;
    }

    let body = match body_res {
        Ok(b) => b,
        Err(rej) if rej.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
            return admin_json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                ErrorCode::BlossomQuotaExceeded.as_str(),
            );
        }
        Err(_) => return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"),
    };
    if body.len() > CLASSROOM_COVER_MAX_BYTES {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
        return admin_json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::BlossomQuotaExceeded.as_str(),
        );
    }

    let body_sha = if body.is_empty() {
        None
    } else {
        Some(sha256_hex(&body))
    };
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        "/api/v1/admin/classroom/cover-upload",
        body_sha.as_deref(),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.classroom_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    if body.is_empty() {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }

    // Strict single Content-Type allowlist (`image/jpeg` | `image/png` | `image/webp`)
    let mut ct_iter = headers.get_all(header::CONTENT_TYPE).iter();
    let canonical_mime = match (ct_iter.next(), ct_iter.next()) {
        (Some(v), None) => match v.to_str().ok().and_then(parse_allowed_cover_mime) {
            Some(m) => m,
            None => {
                state
                    .metrics
                    .record_error(MODULE_BOUNDARY, ErrorCode::BlossomMimeRejected);
                return admin_json_err(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::BlossomMimeRejected.as_str(),
                );
            }
        },
        _ => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomMimeRejected);
            return admin_json_err(
                StatusCode::BAD_REQUEST,
                ErrorCode::BlossomMimeRejected.as_str(),
            );
        }
    };

    // Structural magic-byte verification + EXIF/GPS/IPTC/XMP/comment/post-EOF strip + 100 MP bomb guard
    let sanitized = match strip_image_metadata_strict(
        &body,
        canonical_mime,
        "admin-classroom-cover-upload",
    ) {
        Ok(res) => res,
        Err(err) => {
            state.metrics.record_error(MODULE_BOUNDARY, err.code);
            return admin_json_err(StatusCode::BAD_REQUEST, err.code.as_str());
        }
    };
    if sanitized.bytes.is_empty() || sanitized.bytes.len() > CLASSROOM_COVER_MAX_BYTES {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
        return admin_json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::BlossomQuotaExceeded.as_str(),
        );
    }
    let Ok(size_i64) = i64::try_from(sanitized.bytes.len()) else {
        return admin_json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::BlossomQuotaExceeded.as_str(),
        );
    };
    let size_u64 = sanitized.bytes.len() as u64;
    let sha256 = sha256_hex(&sanitized.bytes);

    // FA1: Fail-closed `>= 95%` Blossom storage & optional data-dir circuit breaker
    if let Err(err) = state
        .check_blossom_disk_headroom(size_u64, "admin-classroom-cover-headroom")
        .await
    {
        state.metrics.record_error(MODULE_BOUNDARY, err.code);
        let status = if err.code == ErrorCode::BlossomQuotaExceeded {
            StatusCode::INSUFFICIENT_STORAGE
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return admin_json_err(status, err.code.as_str());
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    // Fail-closed denylist & immutable backup purge tombstone check
    let denylisted = match tx
        .fetch_optional(
            "SELECT 1 FROM blossom_denylist WHERE lower(sha256) = ?1 LIMIT 1",
            &[BindParam::Text(&sha256)],
        )
        .await
    {
        Ok(opt) => opt.is_some(),
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if denylisted {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::BlossomHashDenylisted);
        return admin_json_err(
            StatusCode::FORBIDDEN,
            ErrorCode::BlossomHashDenylisted.as_str(),
        );
    }

    let tombstoned = match is_tombstoned_in_tx(
        &mut tx,
        TombstoneArtifactType::Blob,
        &sha256,
        "admin-classroom-cover-tombstone",
    )
    .await
    {
        Ok(t) => t,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if tombstoned {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::BlossomHashDenylisted);
        return admin_json_err(
            StatusCode::CONFLICT,
            ErrorCode::BlossomHashDenylisted.as_str(),
        );
    }

    let rows_affected = match tx
        .execute(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, 'A', ?2, ?3, ?4, NULL, 'CLEAN', ?5, ?6) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                BindParam::Text(&sha256),
                BindParam::Text(canonical_mime),
                BindParam::I64(size_i64),
                BindParam::Text(&admin.pubkey),
                BindParam::I64(now),
                BindParam::Bytes(&sanitized.bytes),
            ],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    // Idempotent on identical existing Class A CLEAN hash + MIME + size; 409 on class/MIME collision!
    if rows_affected == 0 {
        let existing_opt = match tx
            .fetch_optional(
                "SELECT storage_class, mime, size_bytes, scan_status \
                 FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
                &[BindParam::Text(&sha256)],
            )
            .await
        {
            Ok(opt) => opt,
            Err(_) => {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
        };
        let Some(existing) = existing_opt else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::CONFLICT, ErrorCode::BlossomHashMismatch.as_str());
        };
        let (Ok(ex_class), Ok(ex_mime), Ok(ex_size), Ok(ex_scan)) = (
            existing.try_get_string("storage_class"),
            existing.try_get_string("mime"),
            existing.try_get_i64("size_bytes"),
            existing.try_get_string("scan_status"),
        ) else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        if ex_scan != "CLEAN" {
            let _ = tx.rollback().await;
            drop(_write_guard);
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::ModerationScanQuarantined);
            return admin_json_err(
                StatusCode::FORBIDDEN,
                ErrorCode::ModerationScanQuarantined.as_str(),
            );
        }
        if ex_class != "A" || ex_mime != canonical_mime || ex_size != size_i64 {
            let _ = tx.rollback().await;
            drop(_write_guard);
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomHashMismatch);
            return admin_json_err(StatusCode::CONFLICT, ErrorCode::BlossomHashMismatch.as_str());
        }
    }

    let target_ref = format!("classroom:cover:{sha256}");
    let reason_code = format!(
        "{}:{}",
        if rows_affected == 0 {
            "COVER_REUSED"
        } else {
            "COVER_UPLOADED"
        },
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_CLASSROOM_COVER_UPLOADED",
        &target_ref,
        &reason_code,
        now,
        "admin-classroom-cover-upload",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    let url = format!("https://{}/blossom/{sha256}", state.blossom_host);
    admin_json_ok(
        StatusCode::CREATED,
        &serde_json::json!({
            "sha256": sha256,
            "url": url,
            "mime": canonical_mime,
            "size_bytes": size_u64,
        }),
    )
}

/// `GET /api/v1/admin/classroom/covers/{sha256}` (`Owner` | `BoardAdmin` | `Educator` ONLY;
/// same-origin RAM Bearer or `NIP-98`; `ADR-0006` §14.1 #3).
///
/// Serves ONLY Class `A` `CLEAN` non-denylisted `image/jpeg|image/png|image/webp` blobs so
/// `/admin/` previews saved course covers via `connect-src 'self'` -> `FileReader.readAsDataURL`
/// without weakening `/admin/*` CSP (`img-src 'self' data:` unchanged). Uniform `404` for
/// missing, Class `B-1`/`B-2`, quarantined, non-image, denylisted, or tombstoned hashes.
pub(super) async fn admin_classroom_cover_get_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(sha256): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if !is_canonical_hex64(&sha256) {
        return admin_json_err(
            StatusCode::BAD_REQUEST,
            ErrorCode::BlossomHashMismatch.as_str(),
        );
    }
    let path = format!("/api/v1/admin/classroom/covers/{sha256}");
    let admin = match authenticate_admin_read(&state, &headers, &path).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.classroom_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let denylisted = match state
        .pool
        .fetch_optional(
            "SELECT 1 FROM blossom_denylist WHERE lower(sha256) = ?1 LIMIT 1",
            &[BindParam::Text(&sha256)],
        )
        .await
    {
        Ok(opt) => opt.is_some(),
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    if denylisted {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_COVER_NOT_FOUND");
    }

    let tombstoned = match is_tombstoned(
        &state.pool,
        TombstoneArtifactType::Blob,
        &sha256,
        "admin-classroom-cover-get-tombstone",
    )
    .await
    {
        Ok(t) => t,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    if tombstoned {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_COVER_NOT_FOUND");
    }

    let row = match state
        .pool
        .fetch_optional(
            "SELECT storage_class, mime, scan_status, payload \
             FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
            &[BindParam::Text(&sha256)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_COVER_NOT_FOUND")
        }
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let (Ok(storage_class), Ok(mime), Ok(scan_status), Ok(payload)) = (
        row.try_get_string("storage_class"),
        row.try_get_string("mime"),
        row.try_get_string("scan_status"),
        row.try_get_bytes("payload"),
    ) else {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };

    let Some(canonical_mime) = parse_allowed_cover_mime(&mime) else {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_COVER_NOT_FOUND");
    };
    if storage_class != "A" || scan_status != "CLEAN" {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_COVER_NOT_FOUND");
    }
    if sha256_hex(&payload) != sha256 {
        return admin_json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::BlossomHashMismatch.as_str(),
        );
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(canonical_mime));
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp_headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp_headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );

    (StatusCode::OK, resp_headers, payload).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fa1_classroom_quiz_validator_enforces_canonical_max_20_questions() {
        assert_eq!(MAX_QUIZ_QUESTIONS, 20);
        assert_eq!(CLASSROOM_QUIZ_MAX_QUESTIONS, 20);

        let build_quiz = |count: usize| -> String {
            let questions: Vec<_> = (1..=count)
                .map(|i| {
                    serde_json::json!({
                        "id": format!("q{i}"),
                        "prompt_plain_text": format!("Question {i}?"),
                        "choices": [
                            { "id": "a", "text_plain_text": "Yes" },
                            { "id": "b", "text_plain_text": "No" }
                        ],
                        "correct_choice_id": "a"
                    })
                })
                .collect();
            serde_json::json!({
                "schema_version": "1",
                "quiz_id": "fa1-cap-check",
                "pass_threshold_pct": 80,
                "questions": questions
            })
            .to_string()
        };

        assert!(
            validate_quiz_json_strict(&build_quiz(CLASSROOM_QUIZ_MAX_QUESTIONS)).is_ok(),
            "20 questions MUST pass"
        );
        assert_eq!(
            validate_quiz_json_strict(&build_quiz(CLASSROOM_QUIZ_MAX_QUESTIONS + 1)),
            Err((
                StatusCode::BAD_REQUEST,
                ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
            )),
            "21 questions MUST fail closed"
        );
    }
}
