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
    admin_json_err, admin_json_ok, allowed_admin_origins_for_request, authenticate_admin_mutation,
    authenticate_admin_nip98_only, authenticate_admin_read, capabilities_for_roles,
    extract_bearer_token, has_nip98_auth_header, is_owner_or_board, load_live_admin_member,
    reject_non_empty_query, verify_admin_csrf_headers, AdminAuthMethod, MODULE_BOUNDARY,
};
use crate::{
    admission::append_audit_log_in_tx,
    auth_nip98::verify_nip98_envelope_for_allowed_origins,
    db::{BindParam, RelayDbTx},
    map_merchants::validate_plain_text_field,
    sovereign_export::parse_nip40_expiration,
    tombstone_ledger::{
        is_tombstoned, is_tombstoned_in_tx, record_tombstone_in_tx, TombstoneArtifactType,
    },
    ws_transport::RelayAppState,
};
use adapter_blossom_security::strip_image_metadata_strict;
use axum::{
    body::{Body, Bytes},
    extract::{rejection::BytesRejection, Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use core_custody::verify_nostr_event_signature;
use core_ports::EntropyPort;
use core_protocol_engine::{
    channel_acl::extract_event_channel_scopes,
    classroom::{
        canonicalize_pinned_classroom_blossom_url, extract_youtube_video_id,
        is_allowed_classroom_course_role, is_valid_classroom_d_slug, is_valid_classroom_module_id,
        parse_classroom_base10_u16_strict, parse_classroom_base10_u32_strict,
        parse_classroom_course_modules, parse_classroom_lesson_coord,
        parse_classroom_publish_status_strict, parse_classroom_unix_timestamp_strict,
        reject_raw_html_or_script, validate_classroom_delete_kind5_tags_and_content,
        validate_classroom_event_tags_and_content, ClassroomValidationError,
        ValidatedClassroomDeleteTarget, KIND_CLASSROOM_DELETE, KIND_CLASSROOM_LESSON,
        KIND_CLASSROOM_SYLLABUS,
    },
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::is_canonical_hex64,
    moderation_and_blossom::{
        detect_classroom_media_magic_mime, sha256_hex, validate_classroom_audio_bytes,
    },
};
use core_redaction::contains_gps_pattern;
use core_types::{
    ClassroomCourseModule, ClassroomDripAnchor, ClassroomPacingMode, ClassroomPublishStatus,
    ErrorCode, NostrEventEnvelope, MEDIA_AUDIO_MAX_BYTES, MEDIA_IMAGE_MAX_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use zeroize::Zeroize;

/// Route-scoped body size ceiling for Classroom authoring & signing endpoints (`64 KiB`, `ADR-0006` §13.1).
pub const CLASSROOM_ADMIN_MAX_BODY_BYTES: usize = 64 * 1024;
/// Route-scoped body size ceiling for Classroom course cover uploads (`2 MiB`, `ADR-0006` §14.1).
pub const CLASSROOM_COVER_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Route-scoped image ceiling for `POST /api/v1/admin/classroom/media-upload` (`5 MiB`, `ADR-0006` §17.3).
pub const CLASSROOM_MEDIA_IMAGE_MAX_BYTES: usize = MEDIA_IMAGE_MAX_BYTES as usize;
/// Route-scoped audio ceiling for `POST /api/v1/admin/classroom/media-upload` (`15 MiB`, `ADR-0006` §17.3).
pub const CLASSROOM_MEDIA_AUDIO_MAX_BYTES: usize = MEDIA_AUDIO_MAX_BYTES as usize;
/// Phone signing request TTL (`10 min` = `600 s`, via `ClockPort`, `ADR-0006` §13.3).
pub const ADMIN_SIGN_REQUEST_TTL_SECONDS: i64 = 600;
/// Maximum concurrently pending phone signing requests per educator pubkey (`16` combined SQLite + RAM, `ADR-0006` §13.3 & §17.2).
pub const MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY: i64 = 16;
/// Global cap on volatile RAM `kind:5` delete sign requests (`256`, `ADR-0006` §17.2).
pub const MAX_GLOBAL_CLASSROOM_DELETE_SIGN_REQUESTS: usize = 256;
/// Bounded in-flight concurrent streaming media uploads (`2`, `ADR-0006` §17.3, `SEC-FB-01`).
pub const CLASSROOM_MEDIA_UPLOAD_MAX_INFLIGHT: usize = 2;
/// Volatile per-pubkey media upload rate cap (`20` uploads / `60 s`, `ADR-0006` §17.3, `SEC-FB-01`).
pub const CLASSROOM_MEDIA_UPLOAD_MAX_PER_MIN: usize = 20;

const CLASSROOM_MEDIA_RATE_LIMITER_MAX_ENTRIES: usize = 4_096;
const CLASSROOM_DELETE_DIRECT_FRESHNESS_SECONDS: u64 = 300;
const CLASSROOM_DELETE_SIGN_REQ_FRESHNESS_SECONDS: u64 = 600;
#[cfg(test)]
const MAX_QUIZ_QUESTIONS: usize = core_types::CLASSROOM_QUIZ_MAX_QUESTIONS;

/// Bounded volatile RAM record for pending `kind:5` permanent delete phone-sign requests (`ADR-0006` §17.2, `SEC-FB-03`).
/// Excluded from Sovereign Exit and zeroized unconditionally on drop or `evict_sessions_for_pubkey`.
pub(super) struct PendingClassroomDeleteSignRequest {
    pub(super) req_id: String,
    pub(super) author_pubkey: String,
    pub(super) primary_d_slug: String,
    pub(super) summary_label: String,
    pub(super) tags: Vec<Vec<String>>,
    pub(super) content: String,
    pub(super) created_at_unix: i64,
    pub(super) expires_at_unix: i64,
}

impl Zeroize for PendingClassroomDeleteSignRequest {
    fn zeroize(&mut self) {
        self.req_id.zeroize();
        self.author_pubkey.zeroize();
        self.primary_d_slug.zeroize();
        self.summary_label.zeroize();
        for row in &mut self.tags {
            for elem in row.iter_mut() {
                elem.zeroize();
            }
            row.clear();
        }
        self.tags.clear();
        self.content.zeroize();
        self.created_at_unix = 0;
        self.expires_at_unix = 0;
    }
}

impl Drop for PendingClassroomDeleteSignRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Volatile per-pubkey rolling `60 s` rate limiter for Classroom media uploads (`<= 20` / `60 s`, `SEC-FB-01`).
#[derive(Default)]
pub(super) struct ClassroomMediaUploadRateLimiter {
    windows: HashMap<String, Vec<i64>>,
}

impl ClassroomMediaUploadRateLimiter {
    pub(super) fn try_consume(&mut self, pubkey: &str, now_unix: i64) -> bool {
        if self.windows.len() >= CLASSROOM_MEDIA_RATE_LIMITER_MAX_ENTRIES
            && !self.windows.contains_key(pubkey)
        {
            self.windows.retain(|_, ts_list| {
                ts_list.retain(|&ts| now_unix.saturating_sub(ts) < 60);
                !ts_list.is_empty()
            });
            if self.windows.len() >= CLASSROOM_MEDIA_RATE_LIMITER_MAX_ENTRIES {
                return false;
            }
        }
        let window = self.windows.entry(pubkey.to_string()).or_default();
        window.retain(|&ts| now_unix.saturating_sub(ts) < 60);
        if window.len() >= CLASSROOM_MEDIA_UPLOAD_MAX_PER_MIN {
            return false;
        }
        window.push(now_unix);
        true
    }
}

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

/// Strict 6-MIME allowlist for Classroom lesson media uploads (`ADR-0006` §17.3, `SEC-FB-01`).
/// Returns `(canonical_mime, is_audio, max_bytes)`.
fn parse_allowed_classroom_media_mime(raw: &str) -> Option<(&'static str, bool, usize)> {
    let media_type = raw.split(';').next()?.trim().to_ascii_lowercase();
    match media_type.as_str() {
        "image/jpeg" => Some(("image/jpeg", false, CLASSROOM_MEDIA_IMAGE_MAX_BYTES)),
        "image/png" => Some(("image/png", false, CLASSROOM_MEDIA_IMAGE_MAX_BYTES)),
        "image/webp" => Some(("image/webp", false, CLASSROOM_MEDIA_IMAGE_MAX_BYTES)),
        "audio/mpeg" => Some(("audio/mpeg", true, CLASSROOM_MEDIA_AUDIO_MAX_BYTES)),
        "audio/ogg" => Some(("audio/ogg", true, CLASSROOM_MEDIA_AUDIO_MAX_BYTES)),
        "audio/mp4" => Some(("audio/mp4", true, CLASSROOM_MEDIA_AUDIO_MAX_BYTES)),
        _ => None,
    }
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
/// `https://<active_blossom_host>/blossom/<64-lower-hex>` (`ADR-0006` §14.1 #2 & §17.1).
pub(crate) fn canonicalize_pinned_classroom_cover_url(
    raw_url: &str,
    active_blossom_host: &str,
) -> Option<String> {
    canonicalize_pinned_classroom_blossom_url(raw_url, active_blossom_host)
}

#[cfg(test)]
fn validate_quiz_json_strict(raw: &str) -> Result<(), (StatusCode, &'static str)> {
    core_protocol_engine::classroom::validate_quiz_json_v1(raw, "admin-classroom-quiz")
        .map(|_| ())
        .map_err(|err| (StatusCode::BAD_REQUEST, err.code.as_str()))
}

fn map_classroom_validation_err(err: ClassroomValidationError) -> (StatusCode, &'static str) {
    let status = if err.is_forbidden {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, err.admin_wire_code)
}

/// Validates Classroom draft fields (`kind`, `tags`, `content`) BEFORE storing in `admin_sign_requests`
/// AND as Points 1, 4, 5, 6 of the shared 6-Point Classroom Validator (`ADR-0006` §§13.2–13.3, §17.1).
/// Delegates identically to centralized `core_protocol_engine::classroom::validate_classroom_event_tags_and_content`
/// (`SEC-FB-04`) with `forbid_community_news_tag = true`.
fn validate_classroom_draft_tags_and_content(
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
    active_blossom_host: &str,
    caller_pubkey: &str,
    caller_is_steward: bool,
) -> Result<String, (StatusCode, &'static str)> {
    validate_classroom_event_tags_and_content(
        kind,
        tags,
        content,
        active_blossom_host,
        caller_pubkey,
        caller_is_steward,
        true,
        "admin-classroom-validate",
    )
    .map_err(map_classroom_validation_err)
}

/// Shared 6-Point Fail-Closed Validator enforced identically by `/publish` AND `/sign-requests/{req_id}/complete`
/// (`ADR-0006` §13.2 #2, §13.3 #2, §14.1 #2 & §17.1).
fn validate_signed_classroom_event(
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
    caller_is_steward: bool,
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
    // Points 4, 5, 6: Centralized §17.1 Classroom validator (tags, counts, roles, quiz 2..=6, media, linear Markdown)
    let d_slug = validate_classroom_draft_tags_and_content(
        event.kind,
        &event.tags,
        &event.content,
        active_blossom_host,
        caller_pubkey,
        caller_is_steward,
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
    // Additive §17.1 Studio fields (explicit nullable/default JSON convention)
    status: String,
    publish_at_unix: Option<i64>,
    pacing_mode: String,
    require_sequential_order: bool,
    require_quiz_pass: bool,
    cohort_start_unix: Option<i64>,
    unlocked_lessons: Vec<String>,
    modules: Vec<ClassroomCourseModule>,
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
    // Additive §17.1 Studio fields (explicit nullable/default JSON convention)
    status: String,
    publish_at_unix: Option<i64>,
    unlock_at_unix: Option<i64>,
    unlock_after_days: Option<u16>,
    drip_anchor: String,
    prerequisite: Option<String>,
    require_quiz_pass: Option<bool>,
    module_id: Option<String>,
    has_assignment: bool,
    audio_url: Option<String>,
    audio_duration_secs: Option<u32>,
    video_url: Option<String>,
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

    // Merge unexpired volatile RAM `kind:5` delete sign requests owned by `author_pubkey` (`ADR-0006` §17.2)
    if let Ok(mut del_map) = state.admin_api.classroom_delete_sign_requests.lock() {
        del_map.retain(|_, rec| rec.expires_at_unix > now_unix);
        for rec in del_map.values() {
            if rec.author_pubkey == author_pubkey && rec.expires_at_unix > now_unix {
                out.push(AdminSignRequestDto {
                    req_id: rec.req_id.clone(),
                    kind: KIND_CLASSROOM_DELETE,
                    summary_label: rec.summary_label.clone(),
                    d_slug: rec.primary_d_slug.clone(),
                    tags: rec.tags.clone(),
                    content: rec.content.clone(),
                    created_at_unix: rec.created_at_unix,
                    expires_at_unix: rec.expires_at_unix,
                });
            }
        }
    }

    out.sort_by(|a, b| {
        b.created_at_unix
            .cmp(&a.created_at_unix)
            .then_with(|| a.req_id.cmp(&b.req_id))
    });
    out.truncate(MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY as usize);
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
            let (status, publish_at_unix) = parse_classroom_publish_status_strict(&ev.tags);
            let pacing_mode = first_tag_val(&ev.tags, "pacing_mode")
                .and_then(ClassroomPacingMode::from_tag_str)
                .unwrap_or(ClassroomPacingMode::Free);
            let require_sequential_order = first_tag_val(&ev.tags, "require_sequential_order")
                .is_some_and(|v| v == "true");
            let require_quiz_pass =
                first_tag_val(&ev.tags, "require_quiz_pass").is_some_and(|v| v == "true");
            let cohort_start_unix = first_tag_val(&ev.tags, "cohort_start_unix")
                .and_then(parse_classroom_unix_timestamp_strict)
                .or_else(|| {
                    first_tag_val(&ev.tags, "cohort_start")
                        .and_then(parse_classroom_unix_timestamp_strict)
                });
            let mut unlocked_lessons: Vec<String> = Vec::new();
            for tag in &ev.tags {
                if tag.len() == 2 && tag[0] == "unlocked_lesson" {
                    if let Some((pk, d)) = parse_classroom_lesson_coord(&tag[1]) {
                        let coord = format!("30023:{pk}:{d}");
                        if !unlocked_lessons.contains(&coord) {
                            unlocked_lessons.push(coord);
                        }
                    }
                }
            }
            let modules = parse_classroom_course_modules(&ev.tags);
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
                status: status.as_tag_str().to_string(),
                publish_at_unix,
                pacing_mode: pacing_mode.as_tag_str().to_string(),
                require_sequential_order,
                require_quiz_pass,
                cohort_start_unix,
                unlocked_lessons,
                modules,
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
            let (status, publish_at_unix) = parse_classroom_publish_status_strict(&ev.tags);
            let unlock_at_unix = first_tag_val(&ev.tags, "unlock_at_unix")
                .and_then(parse_classroom_unix_timestamp_strict)
                .or_else(|| {
                    first_tag_val(&ev.tags, "unlock_at")
                        .and_then(parse_classroom_unix_timestamp_strict)
                });
            let unlock_after_days = first_tag_val(&ev.tags, "unlock_after_days")
                .and_then(|v| parse_classroom_base10_u16_strict(v, 0, 3_650));
            let drip_anchor = first_tag_val(&ev.tags, "drip_anchor")
                .and_then(ClassroomDripAnchor::from_tag_str)
                .unwrap_or(ClassroomDripAnchor::Enrollment);
            let prerequisite = first_tag_val(&ev.tags, "prerequisite")
                .and_then(parse_classroom_lesson_coord)
                .map(|(pk, d)| format!("30023:{pk}:{d}"));
            let require_quiz_pass = first_tag_val(&ev.tags, "require_quiz_pass").and_then(|v| {
                match v {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                }
            });
            let module_id = first_tag_val(&ev.tags, "module")
                .filter(|m| is_valid_classroom_module_id(m))
                .map(ToString::to_string);
            let has_assignment =
                first_tag_val(&ev.tags, "has_assignment").is_some_and(|v| v == "true");
            let audio_url = first_tag_val(&ev.tags, "audio_url")
                .and_then(|u| canonicalize_pinned_classroom_blossom_url(u, &state.blossom_host));
            let audio_duration_secs = first_tag_val(&ev.tags, "audio_duration")
                .and_then(|v| parse_classroom_base10_u32_strict(v, 1, 14_400));
            let video_url = first_tag_val(&ev.tags, "video_url")
                .filter(|u| extract_youtube_video_id(u).is_some())
                .map(ToString::to_string);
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
                status: status.as_tag_str().to_string(),
                publish_at_unix,
                unlock_at_unix,
                unlock_after_days,
                drip_anchor: drip_anchor.as_tag_str().to_string(),
                prerequisite,
                require_quiz_pass,
                module_id,
                has_assignment,
                audio_url,
                audio_duration_secs,
                video_url,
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

    let caller_is_steward = is_owner_or_board(&admin.roles);
    let d_slug = match validate_signed_classroom_event(
        &req.event,
        &admin.pubkey,
        caller_is_steward,
        &state.blossom_host,
    ) {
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

#[derive(Debug, Clone, Copy)]
enum ClassroomDeleteFreshness {
    DirectNip07,
    SignRequest { req_created_at_unix: i64 },
}

struct ExecutedClassroomDelete {
    deleted_count: usize,
    deleted_coords: Vec<String>,
    deleted_event_ids: Vec<String>,
    primary_d_slug: String,
}

/// Checks whether ANY `30023:<pk>:<d>` lesson in `targets` is still referenced by ANY active
/// non-archived `kind:30004` course NOT also being deleted in the same `kind:5` batch (`409 ADMIN_CLASSROOM_LESSON_IN_USE`).
fn check_lesson_delete_orphan_guard_rows(
    course_rows: &[crate::db::RelayRow],
    targets: &[ValidatedClassroomDeleteTarget],
) -> Result<(), (StatusCode, &'static str)> {
    let deleted_lesson_coords: HashSet<&str> = targets
        .iter()
        .filter(|t| t.kind == KIND_CLASSROOM_LESSON)
        .map(|t| t.coord.as_str())
        .collect();
    if deleted_lesson_coords.is_empty() {
        return Ok(());
    }
    let deleted_course_coords: HashSet<&str> = targets
        .iter()
        .filter(|t| t.kind == KIND_CLASSROOM_SYLLABUS)
        .map(|t| t.coord.as_str())
        .collect();

    struct WinningCourseRow {
        id: String,
        created_at: i64,
        tags: Vec<Vec<String>>,
    }
    let mut latest_courses: HashMap<(String, String), WinningCourseRow> = HashMap::new();
    for row in course_rows {
        let (Ok(id), Ok(pubkey), Ok(created_at), Ok(tags_json)) = (
            row.try_get_string("id"),
            row.try_get_string("pubkey"),
            row.try_get_i64("created_at"),
            row.try_get_string("tags_json"),
        ) else {
            continue;
        };
        let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
            continue;
        };
        let Some(d_slug) = first_tag_val(&tags, "d")
            .filter(|s| is_valid_classroom_d_slug(s))
            .map(ToString::to_string)
        else {
            continue;
        };
        let key = (pubkey.to_ascii_lowercase(), d_slug);
        let should_replace = match latest_courses.get(&key) {
            None => true,
            Some(prev) => {
                created_at > prev.created_at || (created_at == prev.created_at && id < prev.id)
            }
        };
        if should_replace {
            latest_courses.insert(
                key,
                WinningCourseRow {
                    id,
                    created_at,
                    tags,
                },
            );
        }
    }

    for ((course_pk, course_d_slug), course) in latest_courses {
        let course_coord = format!("30004:{course_pk}:{course_d_slug}");
        if deleted_course_coords.contains(course_coord.as_str()) {
            continue;
        }
        let (status, _) = parse_classroom_publish_status_strict(&course.tags);
        if status == ClassroomPublishStatus::Archived {
            continue;
        }
        for tag in &course.tags {
            if tag.len() >= 2 && tag[0] == "a" {
                if let Some((ref_pk, ref_d)) = parse_classroom_lesson_coord(tag[1].trim()) {
                    let ref_coord = format!("30023:{ref_pk}:{ref_d}");
                    if deleted_lesson_coords.contains(ref_coord.as_str()) {
                        return Err((StatusCode::CONFLICT, "ADMIN_CLASSROOM_LESSON_IN_USE"));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Atomic zero-custody permanent delete executor shared by `POST /api/v1/admin/classroom/delete`
/// and `POST /api/v1/admin/classroom/sign-requests/{req_id}/complete` (`ADR-0006` §17.2 #2, `SEC-FB-03`, `SEC-FB-04`).
/// NEVER persists `kind:5` into `nostr_events` and NEVER broadcasts it over WebSocket.
#[allow(clippy::too_many_arguments)]
async fn execute_signed_classroom_delete_in_tx(
    tx: &mut RelayDbTx<'_>,
    delete_event: &NostrEventEnvelope,
    caller_pubkey: &str,
    caller_is_steward: bool,
    freshness: ClassroomDeleteFreshness,
    audit_reason_code: &str,
    now_unix: i64,
) -> Result<ExecutedClassroomDelete, (StatusCode, &'static str)> {
    if delete_event.kind != KIND_CLASSROOM_DELETE {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_KIND"));
    }
    if delete_event.pubkey != caller_pubkey {
        return Err((StatusCode::FORBIDDEN, "ADMIN_CLASSROOM_PUBKEY_MISMATCH"));
    }
    if verify_nostr_event_signature(delete_event, "admin-classroom-delete-sig").is_err() {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CLASSROOM_INVALID_SIGNATURE"));
    }

    let plan = validate_classroom_delete_kind5_tags_and_content(
        &delete_event.tags,
        &delete_event.content,
        caller_pubkey,
        caller_is_steward,
        "admin-classroom-delete",
    )
    .map_err(map_classroom_validation_err)?;

    // Freshness enforcement (`±300 s` on `/delete`; `created_at >= req.created_at_unix && ±600 s` on `srq_`)
    match freshness {
        ClassroomDeleteFreshness::DirectNip07 => {
            if now_unix.abs_diff(delete_event.created_at) > CLASSROOM_DELETE_DIRECT_FRESHNESS_SECONDS
            {
                return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
            }
        }
        ClassroomDeleteFreshness::SignRequest {
            req_created_at_unix,
        } => {
            if delete_event.created_at < req_created_at_unix
                || now_unix.abs_diff(delete_event.created_at)
                    > CLASSROOM_DELETE_SIGN_REQ_FRESHNESS_SECONDS
            {
                return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
            }
        }
    }

    // Tombstone replay protection on `delete_event.id` (`409 ADMIN_CLASSROOM_EVENT_TOMBSTONED`)
    let already_consumed = is_tombstoned_in_tx(
        tx,
        TombstoneArtifactType::Event,
        &delete_event.id,
        "admin-classroom-delete-replay",
    )
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
    if already_consumed {
        return Err((StatusCode::CONFLICT, "ADMIN_CLASSROOM_EVENT_TOMBSTONED"));
    }

    // Shared-lesson orphan protection (`409 ADMIN_CLASSROOM_LESSON_IN_USE`)
    let active_course_rows = tx
        .fetch_all(
            "SELECT id, pubkey, created_at, tags_json FROM nostr_events \
             WHERE kind = 30004 AND (expiration_unix IS NULL OR expiration_unix > ?1) \
             ORDER BY created_at DESC, id ASC",
            &[BindParam::I64(now_unix)],
        )
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
    check_lesson_delete_orphan_guard_rows(&active_course_rows, &plan.targets)?;

    // Locate matching rows strictly by parsing `tags_json` for exact `["d", d_slug]` (NEVER SQL `LIKE`),
    // enforce causality (`delete_event.created_at >= target.created_at`), delete, and tombstone.
    let mut rows_to_delete: Vec<(String, String)> = Vec::new();
    let mut seen_event_ids: HashSet<String> = HashSet::new();
    for target in &plan.targets {
        let candidate_rows = tx
            .fetch_all(
                "SELECT id, created_at, tags_json FROM nostr_events WHERE kind = ?1 AND pubkey = ?2",
                &[
                    BindParam::I32(i32::from(target.kind)),
                    BindParam::Text(&target.pubkey),
                ],
            )
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;

        for row in candidate_rows {
            let (Ok(row_id), Ok(row_created_at), Ok(row_tags_json)) = (
                row.try_get_string("id"),
                row.try_get_i64("created_at"),
                row.try_get_string("tags_json"),
            ) else {
                continue;
            };
            let Ok(row_tags) = serde_json::from_str::<Vec<Vec<String>>>(&row_tags_json) else {
                continue;
            };
            let exact_d_match = row_tags
                .iter()
                .any(|t| t.len() >= 2 && t[0] == "d" && t[1] == target.d_slug);
            if !exact_d_match {
                continue;
            }
            if delete_event.created_at < row_created_at {
                return Err((StatusCode::CONFLICT, "ADMIN_CLASSROOM_STALE_EVENT"));
            }
            if seen_event_ids.insert(row_id.clone()) {
                rows_to_delete.push((row_id, target.coord.clone()));
            }
        }
    }

    let mut deleted_coords: Vec<String> = Vec::new();
    let mut deleted_event_ids: Vec<String> = Vec::new();
    for (event_id, coord) in &rows_to_delete {
        tx.execute(
            "DELETE FROM nostr_events WHERE id = ?1",
            &[BindParam::Text(event_id)],
        )
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
        record_tombstone_in_tx(
            tx,
            TombstoneArtifactType::Event,
            event_id,
            now_unix,
            "ADMIN_CLASSROOM_EVENT_DELETED",
            "admin-classroom-delete-tombstone-target",
        )
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
        deleted_event_ids.push(event_id.clone());
        if !deleted_coords.contains(coord) {
            deleted_coords.push(coord.clone());
        }
    }

    // Atomically tombstone `delete_event.id` (`CLASSROOM_DELETE_CONSUMED`) to block replay permanently!
    record_tombstone_in_tx(
        tx,
        TombstoneArtifactType::Event,
        &delete_event.id,
        now_unix,
        "CLASSROOM_DELETE_CONSUMED",
        "admin-classroom-delete-tombstone-consumed",
    )
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;

    let target_ref = format!("classroom:delete:{}:{}", plan.targets.len(), plan.primary_d_slug);
    append_audit_log_in_tx(
        tx,
        caller_pubkey,
        "ADMIN_CLASSROOM_EVENT_DELETED",
        &target_ref,
        audit_reason_code,
        now_unix,
        "admin-classroom-delete-audit",
    )
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;

    Ok(ExecutedClassroomDelete {
        deleted_count: deleted_event_ids.len(),
        deleted_coords,
        deleted_event_ids,
        primary_d_slug: plan.primary_d_slug,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminClassroomDeleteRequest {
    event: NostrEventEnvelope,
}

/// `POST /api/v1/admin/classroom/delete` (`Owner` | `BoardAdmin` | `Educator` ONLY; `<= 64 KiB`; `ADR-0006` §17.2 #2).
/// Executes zero-custody NIP-09 `kind:5` permanent hard deletion of Classroom courses/lessons,
/// enforces strict 3-key allowlist, RBAC, orphan guard, causality, tombstone replay protection,
/// audit logging, and refreshes `ClassroomLessonAclIndex` while still holding `audit_log_write_lock`.
pub(super) async fn admin_classroom_delete_handler(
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
        "/api/v1/admin/classroom/delete",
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

    let Ok(req) = serde_json::from_slice::<AdminClassroomDeleteRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    let caller_is_steward = is_owner_or_board(&admin.roles);
    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let reason_code = format!("DELETED:{}", admin.auth_method.audit_suffix());
    let executed = match execute_signed_classroom_delete_in_tx(
        &mut tx,
        &req.event,
        &admin.pubkey,
        caller_is_steward,
        ClassroomDeleteFreshness::DirectNip07,
        &reason_code,
        now,
    )
    .await
    {
        Ok(res) => res,
        Err((status, code)) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(status, code);
        }
    };

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if let Err(err) = state
        .refresh_classroom_lesson_acl_index_locked("admin-classroom-delete")
        .await
    {
        drop(_write_guard);
        state.metrics.record_error(MODULE_BOUNDARY, err.code);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "deleted_count": executed.deleted_count,
            "deleted_coords": executed.deleted_coords,
            "deleted_event_ids": executed.deleted_event_ids,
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

    let caller_is_steward = is_owner_or_board(&admin.roles);
    let now = state.clock.now_unix();
    let expires_at_unix = now.saturating_add(ADMIN_SIGN_REQUEST_TTL_SECONDS);

    // ADR-0006 §17.2 #2: `kind:5` permanent delete sign requests use bounded volatile RAM queue
    // (`0` DB migrations; shared `<= 16` per pubkey cap, `<= 256` global cap, pre-queue RBAC & orphan guard!).
    if req.kind == KIND_CLASSROOM_DELETE {
        let plan = match validate_classroom_delete_kind5_tags_and_content(
            &req.tags,
            &req.content,
            &admin.pubkey,
            caller_is_steward,
            "admin-sign-req-delete",
        ) {
            Ok(p) => p,
            Err(err) => {
                let (st, code) = map_classroom_validation_err(err);
                return admin_json_err(st, code);
            }
        };

        let _write_guard = state.audit_log_write_lock.lock().await;

        let course_rows = match state
            .pool
            .fetch_all(
                "SELECT id, pubkey, created_at, tags_json FROM nostr_events \
                 WHERE kind = 30004 AND (expiration_unix IS NULL OR expiration_unix > ?1) \
                 ORDER BY created_at DESC, id ASC",
                &[BindParam::I64(now)],
            )
            .await
        {
            Ok(r) => r,
            Err(_) => {
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
        };
        if let Err((st, code)) = check_lesson_delete_orphan_guard_rows(&course_rows, &plan.targets) {
            drop(_write_guard);
            return admin_json_err(st, code);
        }

        let sqlite_pending = match state
            .pool
            .fetch_scalar_i64(
                "SELECT COUNT(*) FROM admin_sign_requests \
                 WHERE author_pubkey = ?1 AND status = 'pending' AND expires_at_unix > ?2",
                &[BindParam::Text(&admin.pubkey), BindParam::I64(now)],
            )
            .await
        {
            Ok(c) => c,
            Err(_) => {
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
        };

        let req_id = mint_sign_request_id(state.entropy.as_ref());
        let insert_res: Result<(), (StatusCode, &'static str)> = {
            let Ok(mut del_map) = state.admin_api.classroom_delete_sign_requests.lock() else {
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            };
            del_map.retain(|_, rec| rec.expires_at_unix > now);
            let ram_pending_for_author = del_map
                .values()
                .filter(|rec| rec.author_pubkey == admin.pubkey)
                .count() as i64;
            if sqlite_pending.saturating_add(ram_pending_for_author)
                >= MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY
                || del_map.len() >= MAX_GLOBAL_CLASSROOM_DELETE_SIGN_REQUESTS
            {
                Err((StatusCode::TOO_MANY_REQUESTS, "RELAY_RATE_LIMITED"))
            } else {
                del_map.insert(
                    req_id.clone(),
                    PendingClassroomDeleteSignRequest {
                        req_id: req_id.clone(),
                        author_pubkey: admin.pubkey.clone(),
                        primary_d_slug: plan.primary_d_slug.clone(),
                        summary_label: summary_label.clone(),
                        tags: req.tags,
                        content: req.content,
                        created_at_unix: now,
                        expires_at_unix,
                    },
                );
                Ok(())
            }
        };
        drop(_write_guard);

        if let Err((st, code)) = insert_res {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
            return admin_json_err(st, code);
        }

        return admin_json_ok(
            StatusCode::CREATED,
            &serde_json::json!({
                "req_id": req_id,
                "kind": KIND_CLASSROOM_DELETE,
                "d_slug": plan.primary_d_slug,
                "summary_label": summary_label,
                "status": "pending",
                "created_at_unix": now,
                "expires_at_unix": expires_at_unix,
            }),
        );
    }

    let d_slug = match validate_classroom_draft_tags_and_content(
        req.kind,
        &req.tags,
        &req.content,
        &state.blossom_host,
        &admin.pubkey,
        caller_is_steward,
    ) {
        Ok(slug) => slug,
        Err((status, code)) => return admin_json_err(status, code),
    };

    let Ok(tags_json) = serde_json::to_string(&req.tags) else {
        return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    };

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

    let sqlite_pending = match tx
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
    let ram_pending_for_author = state
        .admin_api
        .classroom_delete_sign_requests
        .lock()
        .map(|mut map| {
            map.retain(|_, rec| rec.expires_at_unix > now);
            map.values()
                .filter(|rec| rec.author_pubkey == admin.pubkey)
                .count() as i64
        })
        .unwrap_or(MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY);
    if sqlite_pending.saturating_add(ram_pending_for_author) >= MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY
    {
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

    let caller_is_steward = is_owner_or_board(&admin.roles);
    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;

    // 0. Check bounded volatile RAM `kind:5` delete sign request queue FIRST (`ADR-0006` §17.2 #2)
    enum RamDeleteLookup {
        NotFound,
        Forbidden,
        Expired,
        Tampered,
        Ready { req_created_at_unix: i64 },
    }
    let ram_lookup = {
        let Ok(mut del_map) = state.admin_api.classroom_delete_sign_requests.lock() else {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        if let Some(stored) = del_map.get(&req_id) {
            if stored.author_pubkey != admin.pubkey {
                RamDeleteLookup::Forbidden
            } else if stored.expires_at_unix <= now {
                del_map.remove(&req_id);
                RamDeleteLookup::Expired
            } else if req.signed_event.kind != KIND_CLASSROOM_DELETE
                || req.signed_event.tags != stored.tags
                || req.signed_event.content != stored.content
            {
                RamDeleteLookup::Tampered
            } else {
                RamDeleteLookup::Ready {
                    req_created_at_unix: stored.created_at_unix,
                }
            }
        } else {
            RamDeleteLookup::NotFound
        }
    };

    match ram_lookup {
        RamDeleteLookup::Forbidden => {
            drop(_write_guard);
            return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_SIGN_REQUEST_FORBIDDEN");
        }
        RamDeleteLookup::Expired => {
            drop(_write_guard);
            return admin_json_err(StatusCode::GONE, "ADMIN_SIGN_REQUEST_EXPIRED");
        }
        RamDeleteLookup::Tampered => {
            drop(_write_guard);
            return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_SIGN_REQUEST_TAMPERED");
        }
        RamDeleteLookup::Ready {
            req_created_at_unix,
        } => {
            let mut tx = match state.pool.begin_write_tx().await {
                Ok(tx) => tx,
                Err(_) => {
                    drop(_write_guard);
                    return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
                }
            };
            let executed = match execute_signed_classroom_delete_in_tx(
                &mut tx,
                &req.signed_event,
                &admin.pubkey,
                caller_is_steward,
                ClassroomDeleteFreshness::SignRequest {
                    req_created_at_unix,
                },
                "PHONE_SIGNED_DELETE:AUTH_METHOD_NIP98",
                now,
            )
            .await
            {
                Ok(res) => res,
                Err((st, code)) => {
                    let _ = tx.rollback().await;
                    drop(_write_guard);
                    return admin_json_err(st, code);
                }
            };
            if tx.commit().await.is_err() {
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
            if let Ok(mut del_map) = state.admin_api.classroom_delete_sign_requests.lock() {
                del_map.remove(&req_id);
            }
            if let Err(err) = state
                .refresh_classroom_lesson_acl_index_locked("admin-classroom-phone-delete")
                .await
            {
                drop(_write_guard);
                state.metrics.record_error(MODULE_BOUNDARY, err.code);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
            drop(_write_guard);

            return admin_json_ok(
                StatusCode::OK,
                &serde_json::json!({
                    "req_id": req_id,
                    "status": "completed",
                    "event_id": req.signed_event.id,
                    "kind": KIND_CLASSROOM_DELETE,
                    "d_slug": executed.primary_d_slug,
                    "deleted_count": executed.deleted_count,
                    "deleted_coords": executed.deleted_coords,
                    "deleted_event_ids": executed.deleted_event_ids,
                }),
            );
        }
        RamDeleteLookup::NotFound => {}
    }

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

    // 3. Run the exact 6-point Classroom validator (`§13.2` #2, `§14.1` #2 & `§17.1`)
    let d_slug = match validate_signed_classroom_event(
        &req.signed_event,
        &admin.pubkey,
        caller_is_steward,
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

    // Cancel volatile RAM `kind:5` delete sign request if present & owned by caller (`ADR-0006` §17.2)
    let cancelled_in_ram = {
        let Ok(mut del_map) = state.admin_api.classroom_delete_sign_requests.lock() else {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        del_map.retain(|_, rec| rec.expires_at_unix > now);
        let owned = del_map
            .get(&req_id)
            .is_some_and(|rec| rec.author_pubkey == admin.pubkey);
        if owned {
            del_map.remove(&req_id);
            true
        } else {
            false
        }
    };
    if cancelled_in_ram {
        drop(_write_guard);
        return admin_json_ok(
            StatusCode::OK,
            &serde_json::json!({
                "req_id": req_id,
                "status": "cancelled",
            }),
        );
    }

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

/// `POST /api/v1/admin/classroom/media-upload` (`Owner` | `BoardAdmin` | `Educator` ONLY;
/// streaming `axum::body::Body` — NEVER pre-buffered `Bytes`!; `<= 5 MiB` image / `<= 15 MiB` audio;
/// `ADR-0006` §17.3 #1, `SEC-FB-01`, `SEC-FB-02`, `SEC-FB-06`).
///
/// Enforces EVERY gate (kill switches, empty query, CSRF, single 6-MIME `Content-Type`, strict
/// `Content-Length`, AuthN + live DB RBAC, NIP-98 `payload` presence, `>= 95%` headroom `507`,
/// `Semaphore(2)` `try_acquire()` -> `429`, and `<= 20` / `60 s` per-pubkey rate cap) BEFORE
/// streaming a single byte of `body`!
pub(super) async fn admin_classroom_media_upload_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // 1. Pre-body kill switches, query rejection & CSRF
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

    // 2. Single Content-Type in strict 6-MIME allowlist -> derive `max_bytes` (`5 MiB` image / `15 MiB` audio)
    let mut ct_iter = headers.get_all(header::CONTENT_TYPE).iter();
    let (canonical_mime, is_audio, max_bytes) = match (ct_iter.next(), ct_iter.next()) {
        (Some(v), None) => match v.to_str().ok().and_then(parse_allowed_classroom_media_mime) {
            Some(parsed) => parsed,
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

    // 3. Strict Content-Length pre-check BEFORE reading a single byte from `body`
    let mut cl_iter = headers.get_all(header::CONTENT_LENGTH).iter();
    let declared_len: usize = match (cl_iter.next(), cl_iter.next()) {
        (Some(v), None) => match v.to_str().ok().map(str::trim).and_then(|s| {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                s.parse::<usize>().ok()
            }
        }) {
            Some(0) | None => {
                return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
            }
            Some(n) => n,
        },
        _ => return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"),
    };
    if declared_len > max_bytes {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
        return admin_json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::BlossomQuotaExceeded.as_str(),
        );
    }

    // 4. Full Pre-Body AuthN + live DB RBAC (`Owner | BoardAdmin | Educator`; `Moderator` 403)
    const UPLOAD_PATH: &str = "/api/v1/admin/classroom/media-upload";
    let now = state.clock.now_unix();
    let (caller_pubkey, auth_method, pending_nip98_binding): (
        String,
        AdminAuthMethod,
        Option<(String, String)>,
    ) = if has_nip98_auth_header(&headers) {
        let owned_origins = allowed_admin_origins_for_request(&state, &headers);
        let origin_refs: Vec<&str> = owned_origins.iter().map(String::as_str).collect();
        let ev = match verify_nip98_envelope_for_allowed_origins(
            &headers,
            now,
            &origin_refs,
            "POST",
            UPLOAD_PATH,
            None,
            ErrorCode::RelayAuthChallengeFailed,
        ) {
            Ok(ev) => ev,
            Err((status, _)) => {
                state
                    .metrics
                    .record_error(MODULE_BOUNDARY, ErrorCode::RelayAuthChallengeFailed);
                return admin_json_err(status, "RELAY_AUTH_CHALLENGE_FAILED");
            }
        };
        // Require canonical 64-lower-hex `payload` (or `x`) tag BEFORE streaming!
        let payload_tags = ev.tag_values("payload");
        let x_tags = ev.tag_values("x");
        let expected_sha = match (payload_tags.as_slice(), x_tags.as_slice()) {
            ([p], []) if is_canonical_hex64(p) => (*p).to_string(),
            ([], [x]) if is_canonical_hex64(x) => (*x).to_string(),
            ([p], [x]) if p == x && is_canonical_hex64(p) => (*p).to_string(),
            _ => {
                state
                    .metrics
                    .record_error(MODULE_BOUNDARY, ErrorCode::BlossomHashMismatch);
                return admin_json_err(
                    StatusCode::UNAUTHORIZED,
                    ErrorCode::BlossomHashMismatch.as_str(),
                );
            }
        };
        let roles = match load_live_admin_member(&state, &ev.pubkey).await {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let caps = capabilities_for_roles(&roles);
        if !caps.classroom_write {
            return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
        }
        (ev.pubkey, AdminAuthMethod::Nip07, Some((ev.id, expected_sha)))
    } else if let Some(bearer) = extract_bearer_token(&headers) {
        let mut csrf_iter = headers.get_all("x-kijiji-csrf").iter();
        let csrf_hdr = match (csrf_iter.next(), csrf_iter.next()) {
            (Some(_), Some(_)) => {
                return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_CSRF_INVALID");
            }
            (Some(v), None) => v.to_str().map(str::trim).unwrap_or(""),
            (None, _) => "",
        };
        let touched = match state
            .admin_api
            .lookup_and_touch_session(&bearer, now, Some(csrf_hdr), true)
        {
            Ok(t) => t,
            Err((st, code)) => return admin_json_err(st, code),
        };
        let roles = match load_live_admin_member(&state, &touched.pubkey).await {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let caps = capabilities_for_roles(&roles);
        if !caps.classroom_write {
            return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
        }
        (touched.pubkey, touched.auth_method, None)
    } else {
        return admin_json_err(StatusCode::UNAUTHORIZED, "ADMIN_AUTH_REQUIRED");
    };

    // 5. Pre-body `>= 95%` Blossom storage/data-dir circuit breaker (`507`), `Semaphore(2)` (`429`),
    //    and volatile per-pubkey upload rate cap (`<= 20` / `60 s` -> `429`)!
    if let Err(err) = state
        .check_blossom_disk_headroom(declared_len as u64, "admin-classroom-media-headroom-pre")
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

    let Ok(_inflight_permit) = state.admin_api.classroom_media_upload_semaphore.try_acquire()
    else {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
        return admin_json_err(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited.as_str(),
        );
    };

    let rate_allowed = state
        .admin_api
        .classroom_media_upload_rate_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&caller_pubkey, now));
    if !rate_allowed {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
        return admin_json_err(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited.as_str(),
        );
    }

    // 6. ONLY NOW stream `body` strictly capped at `max_bytes`!
    let raw_bytes = match axum::body::to_bytes(body, max_bytes).await {
        Ok(b) => b,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
            return admin_json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                ErrorCode::BlossomQuotaExceeded.as_str(),
            );
        }
    };
    if raw_bytes.is_empty() {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    if raw_bytes.len() > max_bytes {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
        return admin_json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::BlossomQuotaExceeded.as_str(),
        );
    }
    if raw_bytes.len() != declared_len {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }

    // 7. Post-stream NIP-98 SHA-256 verification & atomic single-use replay consumption
    if let Some((nip98_event_id, expected_sha)) = pending_nip98_binding {
        let actual_raw_sha = sha256_hex(&raw_bytes);
        if actual_raw_sha != expected_sha {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomHashMismatch);
            return admin_json_err(
                StatusCode::UNAUTHORIZED,
                ErrorCode::BlossomHashMismatch.as_str(),
            );
        }
        let recorded = state
            .admin_api
            .nip98_replay
            .lock()
            .is_ok_and(|mut cache| cache.try_record(&nip98_event_id, now));
        if !recorded {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayAuthChallengeFailed);
            return admin_json_err(StatusCode::UNAUTHORIZED, "RELAY_AUTH_CHALLENGE_FAILED");
        }
    }

    // 8. Deterministic `O(n)` content validation & metadata stripping (`SEC-FB-02`)
    let final_bytes: Vec<u8> = if is_audio {
        if let Err(err) =
            validate_classroom_audio_bytes(&raw_bytes, canonical_mime, "admin-classroom-media-audio")
        {
            state.metrics.record_error(MODULE_BOUNDARY, err.code);
            let status = if err.code == ErrorCode::BlossomQuotaExceeded {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            return admin_json_err(status, err.code.as_str());
        }
        raw_bytes.to_vec()
    } else {
        if detect_classroom_media_magic_mime(&raw_bytes) != Some(canonical_mime) {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomMimeRejected);
            return admin_json_err(
                StatusCode::BAD_REQUEST,
                ErrorCode::BlossomMimeRejected.as_str(),
            );
        }
        let sanitized = match strip_image_metadata_strict(
            &raw_bytes,
            canonical_mime,
            "admin-classroom-media-image",
        ) {
            Ok(res) => res,
            Err(err) => {
                state.metrics.record_error(MODULE_BOUNDARY, err.code);
                return admin_json_err(StatusCode::BAD_REQUEST, err.code.as_str());
            }
        };
        if sanitized.bytes.is_empty() || sanitized.bytes.len() > CLASSROOM_MEDIA_IMAGE_MAX_BYTES {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomQuotaExceeded);
            return admin_json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                ErrorCode::BlossomQuotaExceeded.as_str(),
            );
        }
        sanitized.bytes
    };

    let Ok(size_i64) = i64::try_from(final_bytes.len()) else {
        return admin_json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::BlossomQuotaExceeded.as_str(),
        );
    };
    let size_u64 = final_bytes.len() as u64;
    let sha256 = sha256_hex(&final_bytes);
    let media_kind = if is_audio { "audio" } else { "image" };

    // Post-sanitization headroom check before persistence
    if let Err(err) = state
        .check_blossom_disk_headroom(size_u64, "admin-classroom-media-headroom-post")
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

    // 9. Denylist, tombstone, Class `A` / `CLEAN` storage, collision gate & audit log (`SEC-FB-06`)
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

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
        "admin-classroom-media-tombstone",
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
                BindParam::Text(&caller_pubkey),
                BindParam::I64(now),
                BindParam::Bytes(&final_bytes),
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

    let target_ref = format!("classroom:media:{media_kind}:{sha256}");
    let reason_code = format!(
        "{}:{}",
        if rows_affected == 0 {
            "MEDIA_REUSED"
        } else {
            "MEDIA_UPLOADED"
        },
        auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &caller_pubkey,
        "ADMIN_CLASSROOM_MEDIA_UPLOADED",
        &target_ref,
        &reason_code,
        now,
        "admin-classroom-media-upload",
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
            "media_kind": media_kind,
        }),
    )
}

/// `GET /api/v1/admin/classroom/media/{sha256}` (`Owner` | `BoardAdmin` | `Educator` ONLY;
/// `ADR-0006` §17.3 #2, `SEC-FB-06`).
/// Serves ONLY Class `A` `CLEAN` non-denylisted non-tombstoned images (`<= 5 MiB`) and audio
/// (`<= 15 MiB`) after re-verifying SHA-256 and magic-byte MIME parity, returning uniform `404`
/// on any mismatch and the exact 6 mandatory security headers.
pub(super) async fn admin_classroom_media_get_handler(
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
    let path = format!("/api/v1/admin/classroom/media/{sha256}");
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
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_MEDIA_NOT_FOUND");
    }

    let tombstoned = match is_tombstoned(
        &state.pool,
        TombstoneArtifactType::Blob,
        &sha256,
        "admin-classroom-media-get-tombstone",
    )
    .await
    {
        Ok(t) => t,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    if tombstoned {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_MEDIA_NOT_FOUND");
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
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_MEDIA_NOT_FOUND")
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

    let Some((canonical_mime, _is_audio, max_bytes)) = parse_allowed_classroom_media_mime(&mime)
    else {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_MEDIA_NOT_FOUND");
    };
    if storage_class != "A"
        || scan_status != "CLEAN"
        || payload.is_empty()
        || payload.len() > max_bytes
        || sha256_hex(&payload) != sha256
        || detect_classroom_media_magic_mime(&payload) != Some(canonical_mime)
    {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_CLASSROOM_MEDIA_NOT_FOUND");
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(canonical_mime));
    resp_headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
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
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );

    (StatusCode::OK, resp_headers, payload).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::CLASSROOM_QUIZ_MAX_QUESTIONS;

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
