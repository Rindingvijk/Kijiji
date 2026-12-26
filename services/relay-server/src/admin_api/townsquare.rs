//! Tier-1 Admin Dashboard Slice 3 — Townsquare Moderation, Privacy-First Hybrid Report Signals
//! & Official Announcements (`services/relay-server/src/admin_api/townsquare.rs`, `ADR-0006` §15.3).
//!
//! Privacy & Security Invariants:
//! - `POST /api/v1/townsquare/report-signal` NEVER persists `reporter_pubkey` or free-text PII;
//!   deduplicates solely via salted `SHA-256("kijiji:report-signal:v1:" || community_slug || ":" ||
//!   target_event_id || ":" || caller_pubkey)` and enforces volatile RAM `<= 10 / 24h` (`<= 4_096`
//!   tracked pubkeys).
//! - Unconditionally EXCLUDES `kind:1059`, `kind:0`, `kind:3`, `kind:9`, `kind:30078`,
//!   `#board-private`, `#program-mothers`, `#merchants`, `classroom-*`, and `group-*` across all
//!   Townsquare read/report/remove operations.
//! - `Moderator` CANNOT remove Steward-authored (`Owner | BoardAdmin | Moderator`) posts (`403`).

use super::{
    admin_json_err, admin_json_ok, authenticate_admin_mutation, authenticate_admin_read,
    avatars::{load_admin_handles_for_pubkeys, load_admin_profiles_for_pubkeys},
    governance_sign::load_pending_governance_sign_requests_for_author,
    is_owner_or_board,
    profile::{
        sanitize_audit_reason, upsert_community_profile_config_in_tx, validate_profile_text_field,
    },
    reject_non_empty_query, MODULE_BOUNDARY,
};
use crate::{
    admission::append_audit_log_in_tx,
    db::{BindParam, RelayDbTx},
    sovereign_export::parse_nip40_expiration,
    tombstone_ledger::{is_tombstoned_in_tx, record_tombstone_in_tx, TombstoneArtifactType},
    ws_transport::{
        authenticate_nip98_for_non_tourist_member_pub, record_nip98_auth_err_pub, RelayAppState,
    },
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use core_custody::verify_nostr_event_signature;
use core_ports::EntropyPort;
use core_protocol_engine::{
    channel_acl::extract_event_channel_scopes,
    classroom::reject_raw_html_or_script,
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    moderation_and_blossom::sha256_hex,
};
use core_redaction::contains_gps_pattern;
use core_types::{CommunityRole, ErrorCode, NostrEventEnvelope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Route-scoped body size ceiling for `POST /api/v1/townsquare/report-signal` (`4 KiB`, `ADR-0006` §15.3 #1).
pub const TOWNSQUARE_REPORT_SIGNAL_MAX_BODY_BYTES: usize = 4 * 1024;
/// Rolling per-member report signal cap (`<= 10` per `86_400 s` via `ClockPort`, volatile RAM only).
pub const MAX_TOWNSQUARE_REPORTS_PER_24H: usize = 10;
/// Maximum tracked member pubkeys in volatile RAM report limiter (`4_096`).
pub const MAX_TOWNSQUARE_REPORT_TRACKED_PUBKEYS: usize = 4_096;

const TOWNSQUARE_REPORT_WINDOW_SECONDS: i64 = 86_400;
const MAX_ANNOUNCEMENT_CONTENT_BYTES: usize = 4_096;
const MAX_ANNOUNCEMENT_TAGS: usize = 64;
const ENCRYPTED_REPORTS_NOTICE: &str =
    "Confidential E2EE reports (NIP-59 kind:1984) are delivered end-to-end encrypted to Stewards' mobile Steward Desk and are never decrypted on the relay server.";

/// Bounded volatile RAM rolling 24h rate limiter for anonymous Townsquare report signals
/// (`<= 10` / `86_400 s`, `<= 4_096` tracked pubkeys; ZERO SQLite persistence!).
#[derive(Default)]
pub(super) struct TownsquareReportRateLimiter {
    entries: HashMap<String, Vec<i64>>,
}

impl TownsquareReportRateLimiter {
    pub(super) fn try_consume(&mut self, pubkey: &str, now_unix: i64) -> bool {
        let cutoff = now_unix.saturating_sub(TOWNSQUARE_REPORT_WINDOW_SECONDS);
        if self.entries.len() >= MAX_TOWNSQUARE_REPORT_TRACKED_PUBKEYS
            && !self.entries.contains_key(pubkey)
        {
            self.entries.retain(|_, timestamps| {
                timestamps.retain(|&ts| ts > cutoff);
                !timestamps.is_empty()
            });
            if self.entries.len() >= MAX_TOWNSQUARE_REPORT_TRACKED_PUBKEYS {
                return false;
            }
        }
        let window = self.entries.entry(pubkey.to_string()).or_default();
        window.retain(|&ts| ts > cutoff);
        if window.len() >= MAX_TOWNSQUARE_REPORTS_PER_24H {
            return false;
        }
        window.push(now_unix);
        true
    }
}

fn mint_report_signal_id(entropy: &dyn EntropyPort) -> String {
    let mut raw = [0u8; 12];
    entropy.fill_bytes(&mut raw);
    format!("rsg_{}", hex::encode(raw))
}

fn is_public_townsquare_scope(channel_scope: Option<&str>) -> bool {
    match channel_scope {
        None => true,
        Some(sc) => matches!(sc, "general" | "announcements" | "discounts"),
    }
}

fn tags_are_public_townsquare_only(tags: &[Vec<String>]) -> bool {
    let dummy = NostrEventEnvelope {
        id: String::new(),
        pubkey: String::new(),
        created_at: 0,
        kind: 1,
        tags: tags.to_vec(),
        content: String::new(),
        sig: String::new(),
    };
    let scopes = extract_event_channel_scopes(&dummy);
    scopes
        .iter()
        .all(|s| matches!(*s, "general" | "announcements" | "discounts"))
}

fn truncate_preview(content: &str, max_chars: usize) -> String {
    let trimmed = content.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let prefix: String = trimmed.chars().take(max_chars).collect();
        format!("{prefix}…")
    }
}

fn attach_no_store_headers(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// Computes the next pinned announcement list (max `2`, newest first, deduplicated).
pub(super) fn compute_prepended_pins(existing: &[String], event_id: &str) -> Vec<String> {
    let mut next = Vec::with_capacity(2);
    next.push(event_id.to_string());
    for id in existing {
        if id != event_id && next.len() < 2 {
            next.push(id.clone());
        }
    }
    next
}

/// Shared draft validator for official `kind:1` `#announcements` (`ADR-0006` §15.3 #7 & §15.4 #6).
pub(super) fn validate_announcement_draft_tags_and_content(
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
) -> Result<(), (StatusCode, &'static str)> {
    if kind != 1 {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_INVALID_KIND"));
    }
    if tags.len() > MAX_ANNOUNCEMENT_TAGS {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
    }
    let has_nip70 = tags.iter().any(|t| t.len() == 1 && t[0] == "-");
    if !has_nip70 {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::RelayScopeLeakBlocked.as_str(),
        ));
    }

    let mut h_count = 0usize;
    let mut has_announcement_t = false;
    for tag in tags {
        let Some(key) = tag.first().map(String::as_str) else {
            return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
        };
        for val in tag.iter().skip(1) {
            if contains_gps_pattern(&val.to_ascii_lowercase()) {
                return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
            }
        }
        match key {
            "h" => {
                h_count += 1;
                if h_count > 1 || tag.len() != 2 || tag[1] != "announcements" {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        ErrorCode::RelayChannelAclDenied.as_str(),
                    ));
                }
            }
            "t" => {
                if tag.len() == 2 && tag[1] == "announcement" {
                    has_announcement_t = true;
                }
            }
            "g" => {
                return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
            }
            _ => {}
        }
    }

    if h_count != 1 || !has_announcement_t {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_INVALID_TAGS"));
    }

    if content.trim().is_empty() || content.len() > MAX_ANNOUNCEMENT_CONTENT_BYTES {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_INVALID_CONTENT"));
    }
    if has_forbidden_control_or_bidi(content, true) {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_INVALID_CONTENT"));
    }
    if reject_raw_html_or_script(content, "admin-announcement-content").is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
        ));
    }
    if contains_gps_pattern(&content.to_ascii_lowercase()) {
        return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
    }
    Ok(())
}

/// Shared signed-event validator for official `kind:1` `#announcements` (`ADR-0006` §15.3 #7 & §15.4 #6).
pub(super) fn validate_signed_announcement_event(
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
) -> Result<(), (StatusCode, &'static str)> {
    if event.kind != 1 {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_INVALID_KIND"));
    }
    if event.pubkey != caller_pubkey {
        return Err((StatusCode::FORBIDDEN, "ADMIN_ANNOUNCEMENT_PUBKEY_MISMATCH"));
    }
    if verify_nostr_event_signature(event, "admin-announcement-sig").is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            "ADMIN_ANNOUNCEMENT_INVALID_SIGNATURE",
        ));
    }
    validate_announcement_draft_tags_and_content(event.kind, &event.tags, &event.content)?;
    if enforce_zero_gps_on_event(event, "admin-announcement-gps").is_err() {
        return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
    }
    Ok(())
}

/// Persists a validated `kind:1` `#announcements` event inside an active write transaction,
/// enforcing NIP-40 non-expiration and backup purge tombstone checks.
pub(super) async fn persist_announcement_event_in_tx(
    tx: &mut RelayDbTx<'_>,
    event: &NostrEventEnvelope,
    now_unix: i64,
) -> Result<(), (StatusCode, &'static str)> {
    let expiration_unix = parse_nip40_expiration(event, "admin-announcement-exp")
        .map_err(|_| (StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"))?;
    if expiration_unix.is_some_and(|exp| exp <= now_unix) {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_EXPIRED_EVENT"));
    }
    let tombstoned = is_tombstoned_in_tx(
        tx,
        TombstoneArtifactType::Event,
        &event.id,
        "admin-announcement-tombstone",
    )
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
    if tombstoned {
        return Err((StatusCode::CONFLICT, "ADMIN_ANNOUNCEMENT_EVENT_TOMBSTONED"));
    }

    let tags_json = serde_json::to_string(&event.tags)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE"))?;
    tx.execute(
        "INSERT INTO nostr_events \
         (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'announcements', ?8) \
         ON CONFLICT (id) DO NOTHING",
        &[
            BindParam::Text(&event.id),
            BindParam::Text(&event.pubkey),
            BindParam::I64(event.created_at),
            BindParam::I32(i32::from(event.kind)),
            BindParam::Text(&tags_json),
            BindParam::Text(&event.content),
            BindParam::Text(&event.sig),
            BindParam::OptI64(expiration_unix),
        ],
    )
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TownsquareReportSignalRequest {
    target_event_id: String,
    category: String,
}

/// `POST /api/v1/townsquare/report-signal` — Member Anonymous Report Signal (`ADR-0006` §15.3 #1).
/// Fresh single-use `NIP-98` (active non-banned non-`Tourist` member; `<= 4 KiB`; `Cache-Control: no-store`).
/// NEVER persists `reporter_pubkey` or free-text PII; deduplicates via salted `reporter_dedup_hash`.
pub async fn townsquare_report_signal_post_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    let body_sha = sha256_hex(&body);
    let (caller_pk, _roles) = match authenticate_nip98_for_non_tourist_member_pub(
        &headers,
        &state,
        "POST",
        "/api/v1/townsquare/report-signal",
        Some(&body_sha),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return attach_no_store_headers(err.into_response());
        }
    };

    let Ok(req) = serde_json::from_slice::<TownsquareReportSignalRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "TOWNSQUARE_REPORT_INVALID_PAYLOAD");
    };
    if !is_canonical_hex64(&req.target_event_id)
        || !matches!(
            req.category.as_str(),
            "spam" | "scam" | "harassment" | "illegal" | "off_topic"
        )
    {
        return admin_json_err(StatusCode::BAD_REQUEST, "TOWNSQUARE_REPORT_INVALID_PAYLOAD");
    }

    let now = state.clock.now_unix();

    // Verify target exists in local nostr_events as a public Townsquare event (strictly NEVER kind:1059 or #board-private!)
    let target_row = match state
        .pool
        .fetch_optional(
            "SELECT kind, channel_scope, tags_json \
             FROM nostr_events \
             WHERE id = ?1 \
               AND kind IN (1, 30402, 31922, 31923) \
               AND (channel_scope IS NULL OR channel_scope IN ('general', 'announcements', 'discounts')) \
               AND (expiration_unix IS NULL OR expiration_unix > ?2) \
             LIMIT 1",
            &[BindParam::Text(&req.target_event_id), BindParam::I64(now)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return admin_json_err(StatusCode::NOT_FOUND, "TOWNSQUARE_EVENT_NOT_FOUND"),
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let tags_ok = target_row
        .try_get_string("tags_json")
        .ok()
        .and_then(|j| serde_json::from_str::<Vec<Vec<String>>>(&j).ok())
        .is_some_and(|tags| tags_are_public_townsquare_only(&tags));
    if !tags_ok {
        return admin_json_err(StatusCode::NOT_FOUND, "TOWNSQUARE_EVENT_NOT_FOUND");
    }

    // Bounded volatile RAM per-member rate limit (`<= 10 / 86_400 s`, max `4_096` tracked pubkeys; zero DB history!)
    let allowed = state
        .admin_api
        .townsquare_report_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&caller_pk, now));
    if !allowed {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
        return admin_json_err(StatusCode::TOO_MANY_REQUESTS, "RELAY_RATE_LIMITED");
    }

    let reporter_dedup_hash = sha256_hex(
        format!(
            "kijiji:report-signal:v1:{}:{}:{}",
            state.config.community_slug, req.target_event_id, caller_pk
        )
        .as_bytes(),
    );
    let signal_id = mint_report_signal_id(state.entropy.as_ref());

    if state
        .pool
        .execute(
            "INSERT INTO townsquare_report_signals \
             (signal_id, target_event_id, category, reporter_dedup_hash, status, \
              resolved_by_pubkey, resolved_at_unix, created_at_unix) \
             VALUES (?1, ?2, ?3, ?4, 'pending', NULL, NULL, ?5) \
             ON CONFLICT (target_event_id, reporter_dedup_hash) DO NOTHING",
            &[
                BindParam::Text(&signal_id),
                BindParam::Text(&req.target_event_id),
                BindParam::Text(&req.category),
                BindParam::Text(&reporter_dedup_hash),
                BindParam::I64(now),
            ],
        )
        .await
        .is_err()
    {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    admin_json_ok(
        StatusCode::CREATED,
        &serde_json::json!({ "status": "recorded" }),
    )
}

#[derive(Serialize, Deserialize)]
struct AdminAnnouncementItemDto {
    event_id: String,
    pubkey: String,
    created_at: i64,
    content: String,
    is_pinned: bool,
    #[serde(default)]
    author_display_name: Option<String>,
    #[serde(default)]
    author_handle: Option<String>,
    #[serde(default)]
    author_avatar_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct AdminReportedPostDto {
    event_id: String,
    kind: u16,
    pubkey: String,
    created_at: i64,
    channel_scope: Option<String>,
    content_preview: String,
    report_count: u64,
    categories: Vec<String>,
    latest_report_at_unix: i64,
    #[serde(default)]
    author_display_name: Option<String>,
    #[serde(default)]
    author_handle: Option<String>,
    #[serde(default)]
    author_avatar_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct AdminRecentPostDto {
    event_id: String,
    kind: u16,
    pubkey: String,
    created_at: i64,
    channel_scope: Option<String>,
    content_preview: String,
    report_count: u64,
    #[serde(default)]
    author_display_name: Option<String>,
    #[serde(default)]
    author_handle: Option<String>,
    #[serde(default)]
    author_avatar_sha256: Option<String>,
}

/// `GET /api/v1/admin/townsquare` (`Owner | BoardAdmin | Moderator`; `Educator` `403`; `ADR-0006` §15.3 #2).
/// Strictly excludes `kind:1059`, `kind:0`, `kind:3`, `kind:9`, `kind:30078`, `#board-private`,
/// `#program-mothers`, `#merchants`, `classroom-*`, and `group-*`.
pub(super) async fn admin_townsquare_get_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/townsquare").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.townsquare_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let profile = state.effective_community_profile_snapshot();
    let pinned_set: BTreeSet<&str> = profile
        .pinned_announcement_ids
        .iter()
        .map(String::as_str)
        .collect();

    // 1. Aggregate pending report signals (zero reporter pubkeys exist in table!)
    let sig_rows = match state
        .pool
        .fetch_all(
            "SELECT target_event_id, category, created_at_unix \
             FROM townsquare_report_signals \
             WHERE status = 'pending' \
             ORDER BY created_at_unix DESC \
             LIMIT 500",
            &[],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    struct ReportAgg {
        count: u64,
        categories: BTreeSet<String>,
        latest_at: i64,
    }
    let mut report_aggs: BTreeMap<String, ReportAgg> = BTreeMap::new();
    for row in sig_rows {
        let (Ok(target_id), Ok(category), Ok(created_at)) = (
            row.try_get_string("target_event_id"),
            row.try_get_string("category"),
            row.try_get_i64("created_at_unix"),
        ) else {
            continue;
        };
        let entry = report_aggs.entry(target_id).or_insert_with(|| ReportAgg {
            count: 0,
            categories: BTreeSet::new(),
            latest_at: created_at,
        });
        entry.count = entry.count.saturating_add(1);
        entry.categories.insert(category);
        if created_at > entry.latest_at {
            entry.latest_at = created_at;
        }
    }

    // 2. Query ONLY public Townsquare events (strict allowlist of kinds and public scopes!)
    let event_rows = match state
        .pool
        .fetch_all(
            "SELECT id, pubkey, created_at, kind, tags_json, content, channel_scope \
             FROM nostr_events \
             WHERE kind IN (1, 30402, 31922, 31923) \
               AND (channel_scope IS NULL OR channel_scope IN ('general', 'announcements', 'discounts')) \
               AND (expiration_unix IS NULL OR expiration_unix > ?1) \
             ORDER BY created_at DESC, id ASC \
             LIMIT 200",
            &[BindParam::I64(now)],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let mut announcements: Vec<AdminAnnouncementItemDto> = Vec::new();
    let mut reported_posts: Vec<AdminReportedPostDto> = Vec::new();
    let mut recent_posts: Vec<AdminRecentPostDto> = Vec::new();
    let mut seen_reported_ids: BTreeSet<String> = BTreeSet::new();

    for row in event_rows {
        let (
            Ok(id),
            Ok(pubkey),
            Ok(created_at),
            Ok(kind_i32),
            Ok(tags_json),
            Ok(content),
            Ok(channel_scope),
        ) = (
            row.try_get_string("id"),
            row.try_get_string("pubkey"),
            row.try_get_i64("created_at"),
            row.try_get_i32("kind"),
            row.try_get_string("tags_json"),
            row.try_get_string("content"),
            row.try_get_opt_string("channel_scope"),
        )
        else {
            continue;
        };
        let Ok(kind) = u16::try_from(kind_i32) else {
            continue;
        };
        if !matches!(kind, 1 | 30402 | 31922 | 31923)
            || !is_public_townsquare_scope(channel_scope.as_deref())
        {
            continue;
        }
        let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
            continue;
        };
        if !tags_are_public_townsquare_only(&tags) {
            continue;
        }

        if kind == 1 && channel_scope.as_deref() == Some("announcements") && announcements.len() < 50
        {
            announcements.push(AdminAnnouncementItemDto {
                event_id: id.clone(),
                pubkey: pubkey.clone(),
                created_at,
                content: content.clone(),
                is_pinned: pinned_set.contains(id.as_str()),
                author_display_name: None,
                author_handle: None,
                author_avatar_sha256: None,
            });
        }

        let report_count = report_aggs.get(&id).map_or(0, |a| a.count);
        if let Some(agg) = report_aggs.get(&id) {
            seen_reported_ids.insert(id.clone());
            reported_posts.push(AdminReportedPostDto {
                event_id: id.clone(),
                kind,
                pubkey: pubkey.clone(),
                created_at,
                channel_scope: channel_scope.clone(),
                content_preview: truncate_preview(&content, 240),
                report_count: agg.count,
                categories: agg.categories.iter().cloned().collect(),
                latest_report_at_unix: agg.latest_at,
                author_display_name: None,
                author_handle: None,
                author_avatar_sha256: None,
            });
        }

        if recent_posts.len() < 50 {
            recent_posts.push(AdminRecentPostDto {
                event_id: id,
                kind,
                pubkey,
                created_at,
                channel_scope,
                content_preview: truncate_preview(&content, 240),
                report_count,
                author_display_name: None,
                author_handle: None,
                author_avatar_sha256: None,
            });
        }
    }

    // Fetch any older reported public Townsquare events not in the newest 200 window
    for (target_id, agg) in &report_aggs {
        if seen_reported_ids.contains(target_id) {
            continue;
        }
        let Ok(Some(row)) = state
            .pool
            .fetch_optional(
                "SELECT id, pubkey, created_at, kind, tags_json, content, channel_scope \
                 FROM nostr_events \
                 WHERE id = ?1 \
                   AND kind IN (1, 30402, 31922, 31923) \
                   AND (channel_scope IS NULL OR channel_scope IN ('general', 'announcements', 'discounts')) \
                   AND (expiration_unix IS NULL OR expiration_unix > ?2) \
                 LIMIT 1",
                &[BindParam::Text(target_id), BindParam::I64(now)],
            )
            .await
        else {
            continue;
        };
        let (
            Ok(id),
            Ok(pubkey),
            Ok(created_at),
            Ok(kind_i32),
            Ok(tags_json),
            Ok(content),
            Ok(channel_scope),
        ) = (
            row.try_get_string("id"),
            row.try_get_string("pubkey"),
            row.try_get_i64("created_at"),
            row.try_get_i32("kind"),
            row.try_get_string("tags_json"),
            row.try_get_string("content"),
            row.try_get_opt_string("channel_scope"),
        )
        else {
            continue;
        };
        let Ok(kind) = u16::try_from(kind_i32) else {
            continue;
        };
        let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
            continue;
        };
        if !tags_are_public_townsquare_only(&tags) {
            continue;
        }
        reported_posts.push(AdminReportedPostDto {
            event_id: id,
            kind,
            pubkey,
            created_at,
            channel_scope,
            content_preview: truncate_preview(&content, 240),
            report_count: agg.count,
            categories: agg.categories.iter().cloned().collect(),
            latest_report_at_unix: agg.latest_at,
            author_display_name: None,
            author_handle: None,
            author_avatar_sha256: None,
        });
    }

    reported_posts.sort_by(|a, b| {
        b.latest_report_at_unix
            .cmp(&a.latest_report_at_unix)
            .then_with(|| b.report_count.cmp(&a.report_count))
            .then_with(|| a.event_id.cmp(&b.event_id))
    });

    // Batch-enrich author display_name, handle, and avatar_sha256 across all 3 lists (zero N+1)
    let mut author_pubkeys: Vec<String> = Vec::with_capacity(
        announcements.len() + reported_posts.len() + recent_posts.len(),
    );
    for a in &announcements {
        author_pubkeys.push(a.pubkey.clone());
    }
    for r in &reported_posts {
        author_pubkeys.push(r.pubkey.clone());
    }
    for p in &recent_posts {
        author_pubkeys.push(p.pubkey.clone());
    }
    let profiles = match load_admin_profiles_for_pubkeys(&state, &author_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let handles = match load_admin_handles_for_pubkeys(&state, &author_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    for a in &mut announcements {
        if let Some(prof) = profiles.get(&a.pubkey) {
            a.author_display_name = prof.display_name.clone();
            a.author_avatar_sha256 = prof.avatar_sha256.clone();
        }
        a.author_handle = handles.get(&a.pubkey).cloned();
    }
    for r in &mut reported_posts {
        if let Some(prof) = profiles.get(&r.pubkey) {
            r.author_display_name = prof.display_name.clone();
            r.author_avatar_sha256 = prof.avatar_sha256.clone();
        }
        r.author_handle = handles.get(&r.pubkey).cloned();
    }
    for p in &mut recent_posts {
        if let Some(prof) = profiles.get(&p.pubkey) {
            p.author_display_name = prof.display_name.clone();
            p.author_avatar_sha256 = prof.avatar_sha256.clone();
        }
        p.author_handle = handles.get(&p.pubkey).cloned();
    }

    let pending_sign_requests = if admin.capabilities.townsquare_announcements {
        match load_pending_governance_sign_requests_for_author(&state, &admin.pubkey, Some(1), now)
            .await
        {
            Ok(list) => list,
            Err(resp) => return resp,
        }
    } else {
        Vec::new()
    };

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "tourist_can_post_general": profile.tourist_can_post_general,
            "pinned_announcement_ids": profile.pinned_announcement_ids,
            "announcements": announcements,
            "reported_posts": reported_posts,
            "recent_posts": recent_posts,
            "pending_sign_requests": pending_sign_requests,
            "encrypted_reports_notice": ENCRYPTED_REPORTS_NOTICE,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminModerationReasonRequest {
    reason: String,
}

/// `POST /api/v1/admin/townsquare/posts/{event_id}/remove` (`Owner | BoardAdmin | Moderator`;
/// `Moderator` CANNOT remove Steward-authored posts -> `403`; `ADR-0006` §15.3 #3).
pub(super) async fn admin_townsquare_post_remove_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(event_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_canonical_hex64(&event_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    let path = format!("/api/v1/admin/townsquare/posts/{event_id}/remove");
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        &path,
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.townsquare_moderate {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminModerationReasonRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    let clean_reason = match validate_profile_text_field(&req.reason, 1, 128, false) {
        Ok(r) => r,
        Err((st, code)) => return admin_json_err(st, code),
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

    let row = match tx
        .fetch_optional(
            "SELECT pubkey, kind, channel_scope, tags_json \
             FROM nostr_events WHERE id = ?1 LIMIT 1",
            &[BindParam::Text(&event_id)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::NOT_FOUND, "TOWNSQUARE_EVENT_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let (Ok(author_pubkey), Ok(kind_i32), Ok(channel_scope), Ok(tags_json)) = (
        row.try_get_string("pubkey"),
        row.try_get_i32("kind"),
        row.try_get_opt_string("channel_scope"),
        row.try_get_string("tags_json"),
    ) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    let Ok(kind) = u16::try_from(kind_i32) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_TOWNSQUARE_EVENT_FORBIDDEN");
    };
    let tags_public = serde_json::from_str::<Vec<Vec<String>>>(&tags_json)
        .is_ok_and(|tags| tags_are_public_townsquare_only(&tags));

    // Strictly verify removable public Townsquare event (NEVER kind:1059 or #board-private or group chats!)
    if !matches!(kind, 1 | 6 | 7 | 30402 | 31922 | 31923 | 31925)
        || !is_public_townsquare_scope(channel_scope.as_deref())
        || !tags_public
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_TOWNSQUARE_EVENT_FORBIDDEN");
    }

    // Hierarchy check (`ADR-0006` §15.3 #3): Moderator CANNOT remove Steward-authored posts -> 403!
    if !is_owner_or_board(&admin.roles) {
        let author_roles: Vec<CommunityRole> = match tx
            .fetch_optional(
                "SELECT roles_json FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
                &[BindParam::Text(&author_pubkey)],
            )
            .await
        {
            Ok(Some(r)) => r
                .try_get_string("roles_json")
                .ok()
                .and_then(|j| serde_json::from_str(&j).ok())
                .unwrap_or_default(),
            Ok(None) => Vec::new(),
            Err(_) => {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
        };
        if author_roles.iter().any(|r| r.is_steward()) {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_HIERARCHY_FORBIDDEN");
        }
    }

    if tx
        .execute(
            "DELETE FROM nostr_events WHERE id = ?1",
            &[BindParam::Text(&event_id)],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if record_tombstone_in_tx(
        &mut tx,
        TombstoneArtifactType::Event,
        &event_id,
        now,
        "ADMIN_TOWNSQUARE_POST_REMOVED",
        "admin-ts-remove",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let resolved_signals = match tx
        .execute(
            "UPDATE townsquare_report_signals \
             SET status = 'resolved', resolved_by_pubkey = ?1, resolved_at_unix = ?2 \
             WHERE target_event_id = ?3 AND status = 'pending'",
            &[
                BindParam::Text(&admin.pubkey),
                BindParam::I64(now),
                BindParam::Text(&event_id),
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

    // Unpin if removed event was pinned in community_profile_config
    let mut updated_profile_opt = None;
    let current_profile = state.effective_community_profile_snapshot();
    if current_profile.pinned_announcement_ids.contains(&event_id) {
        let mut next_profile = current_profile;
        next_profile.pinned_announcement_ids.retain(|id| id != &event_id);
        next_profile.updated_by_pubkey = Some(admin.pubkey.clone());
        next_profile.updated_at_unix = Some(now);
        if upsert_community_profile_config_in_tx(&mut tx, &next_profile, &admin.pubkey, now)
            .await
            .is_err()
        {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
        updated_profile_opt = Some(next_profile);
    }

    let target_ref = format!("event:{event_id}");
    let reason_code = sanitize_audit_reason(&clean_reason, admin.auth_method);
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_TOWNSQUARE_POST_REMOVED",
        &target_ref,
        &reason_code,
        now,
        "admin-ts-remove",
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
    if let Some(next_profile) = updated_profile_opt {
        state.set_effective_community_profile(next_profile);
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "event_id": event_id,
            "removed": true,
            "resolved_signals": resolved_signals,
        }),
    )
}

/// `POST /api/v1/admin/townsquare/reports/{event_id}/dismiss` (`Owner | BoardAdmin | Moderator`; `ADR-0006` §15.3 #4).
pub(super) async fn admin_townsquare_report_dismiss_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(event_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_canonical_hex64(&event_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    let path = format!("/api/v1/admin/townsquare/reports/{event_id}/dismiss");
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        &path,
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.townsquare_moderate {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminModerationReasonRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    let clean_reason = match validate_profile_text_field(&req.reason, 1, 128, false) {
        Ok(r) => r,
        Err((st, code)) => return admin_json_err(st, code),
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

    let dismissed_signals = match tx
        .execute(
            "UPDATE townsquare_report_signals \
             SET status = 'dismissed', resolved_by_pubkey = ?1, resolved_at_unix = ?2 \
             WHERE target_event_id = ?3 AND status = 'pending'",
            &[
                BindParam::Text(&admin.pubkey),
                BindParam::I64(now),
                BindParam::Text(&event_id),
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

    let target_ref = format!("event:{event_id}");
    let reason_code = sanitize_audit_reason(&clean_reason, admin.auth_method);
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_TOWNSQUARE_REPORT_DISMISSED",
        &target_ref,
        &reason_code,
        now,
        "admin-ts-dismiss",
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
        StatusCode::OK,
        &serde_json::json!({
            "event_id": event_id,
            "dismissed_signals": dismissed_signals,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminTownsquarePolicyPutRequest {
    tourist_can_post_general: bool,
}

/// `PUT /api/v1/admin/townsquare/policy` (`Owner | BoardAdmin` ONLY; `ADR-0006` §15.3 #5).
pub(super) async fn admin_townsquare_policy_put_handler(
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
        "PUT",
        "/api/v1/admin/townsquare/policy",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.profile_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminTownsquarePolicyPutRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut next_profile = state.effective_community_profile_snapshot();
    next_profile.tourist_can_post_general = req.tourist_can_post_general;
    next_profile.updated_by_pubkey = Some(admin.pubkey.clone());
    next_profile.updated_at_unix = Some(now);

    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    if upsert_community_profile_config_in_tx(&mut tx, &next_profile, &admin.pubkey, now)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let reason_code = format!(
        "TOURIST_POST_GENERAL_{}:{}",
        if req.tourist_can_post_general {
            "ON"
        } else {
            "OFF"
        },
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_TOWNSQUARE_POLICY_UPDATED",
        "community_profile_config:1",
        &reason_code,
        now,
        "admin-ts-policy",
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

    state.set_effective_community_profile(next_profile);
    if state
        .refresh_community_groups_and_member_acls_locked("admin-ts-policy")
        .await
        .is_err()
    {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({ "tourist_can_post_general": req.tourist_can_post_general }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminAnnouncementPinsPutRequest {
    event_ids: Vec<String>,
}

/// `PUT /api/v1/admin/townsquare/announcements/pins` (`Owner | BoardAdmin` ONLY; `0..=2` valid announcement IDs; `ADR-0006` §15.3 #6).
pub(super) async fn admin_townsquare_announcements_pins_put_handler(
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
        "PUT",
        "/api/v1/admin/townsquare/announcements/pins",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.townsquare_announcements {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminAnnouncementPinsPutRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    if req.event_ids.len() > 2 {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_PINS_INVALID");
    }
    let mut seen = BTreeSet::new();
    for id in &req.event_ids {
        if !is_canonical_hex64(id) || !seen.insert(id.as_str()) {
            return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_PINS_INVALID");
        }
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

    for ev_id in &req.event_ids {
        let found = match tx
            .fetch_optional(
                "SELECT 1 FROM nostr_events \
                 WHERE id = ?1 AND kind = 1 AND channel_scope = 'announcements' \
                   AND (expiration_unix IS NULL OR expiration_unix > ?2) \
                 LIMIT 1",
                &[BindParam::Text(ev_id), BindParam::I64(now)],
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
        if !found {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_ANNOUNCEMENT_NOT_FOUND");
        }
    }

    let mut next_profile = state.effective_community_profile_snapshot();
    next_profile.pinned_announcement_ids = req.event_ids.clone();
    next_profile.updated_by_pubkey = Some(admin.pubkey.clone());
    next_profile.updated_at_unix = Some(now);

    if upsert_community_profile_config_in_tx(&mut tx, &next_profile, &admin.pubkey, now)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let reason_code = format!(
        "PINS_{}:{}",
        req.event_ids.len(),
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_ANNOUNCEMENT_PINS_UPDATED",
        "community_profile_config:1",
        &reason_code,
        now,
        "admin-ts-pins",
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
    state.set_effective_community_profile(next_profile);
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({ "pinned_announcement_ids": req.event_ids }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminPublishAnnouncementRequest {
    event: NostrEventEnvelope,
    #[serde(default)]
    pin: bool,
}

/// `POST /api/v1/admin/townsquare/announcements/publish` (`Owner | BoardAdmin` ONLY; `<= 16 KiB`;
/// NIP-07 direct publish; `ADR-0006` §15.3 #7).
pub(super) async fn admin_townsquare_announcements_publish_handler(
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
        "/api/v1/admin/townsquare/announcements/publish",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.townsquare_announcements {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminPublishAnnouncementRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    if let Err((st, code)) = validate_signed_announcement_event(&req.event, &admin.pubkey) {
        return admin_json_err(st, code);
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

    if let Err((st, code)) = persist_announcement_event_in_tx(&mut tx, &req.event, now).await {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(st, code);
    }

    let mut next_profile_opt = None;
    if req.pin {
        let mut next_profile = state.effective_community_profile_snapshot();
        next_profile.pinned_announcement_ids =
            compute_prepended_pins(&next_profile.pinned_announcement_ids, &req.event.id);
        next_profile.updated_by_pubkey = Some(admin.pubkey.clone());
        next_profile.updated_at_unix = Some(now);
        if upsert_community_profile_config_in_tx(&mut tx, &next_profile, &admin.pubkey, now)
            .await
            .is_err()
        {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
        next_profile_opt = Some(next_profile);
    }

    let target_ref = format!("event:{}", req.event.id);
    let reason_code = format!(
        "{}:{}",
        if req.pin {
            "ANNOUNCEMENT_PINNED"
        } else {
            "ANNOUNCEMENT_PUBLISHED"
        },
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_ANNOUNCEMENT_PUBLISHED",
        &target_ref,
        &reason_code,
        now,
        "admin-ts-announce-publish",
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
    if let Some(next_profile) = next_profile_opt {
        state.set_effective_community_profile(next_profile);
    }
    drop(_write_guard);

    state.subscriptions.broadcast_authorized_event(
        &state.config.community_slug,
        &req.event,
        Some("announcements"),
    );

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "event_id": req.event.id,
            "created_at": req.event.created_at,
            "pinned": req.pin,
        }),
    )
}
