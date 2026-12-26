//! Tier-1 Admin Dashboard Slice 3 — Unified Zero-Custody Governance Phone Signing Queue
//! (`services/relay-server/src/admin_api/governance_sign.rs`, `ADR-0006` §15.4 #6).
//!
//! Strictly gated to active non-banned `Owner | BoardAdmin` (`Moderator` & `Educator` DENIED `403`).
//! Supports unsigned governance drafts for:
//! - `kind:1` official `#announcements` (optional `pin_after_publish`)
//! - `kind:30078` official NIP-29 community groups (`pin_after_publish` MUST be `false`)
//!
//! Enforces: `gsq_<24lowerhex>` IDs, `600 s` TTL (`410 Gone`), max `16` pending per pubkey (`429`),
//! strict per-author ownership (`author_pubkey == caller_pubkey` -> `403` cross-author),
//! fresh `NIP-98` ONLY on `/complete`, byte-for-byte `(kind, tags, content)` match (`400` on tamper),
//! single-use `pending -> completed`, live broadcast + ACL/pin refresh, and hash-chained
//! `ADMIN_GOVERNANCE_PHONE_SIGNED` audit entry.

use super::{
    admin_json_err, admin_json_ok, authenticate_admin_mutation, authenticate_admin_nip98_only,
    authenticate_admin_read,
    chats::{validate_community_group_draft_tags_and_content, validate_signed_community_group_event},
    extract_bearer_token, has_nip98_auth_header, is_owner_or_board,
    profile::upsert_community_profile_config_in_tx,
    reject_non_empty_query,
    townsquare::{
        compute_prepended_pins, persist_announcement_event_in_tx,
        validate_announcement_draft_tags_and_content, validate_signed_announcement_event,
    },
    verify_admin_csrf_headers, MODULE_BOUNDARY,
};
use crate::{
    admission::append_audit_log_in_tx,
    db::BindParam,
    map_merchants::validate_plain_text_field,
    tombstone_ledger::{is_tombstoned_in_tx, TombstoneArtifactType},
    ws_transport::RelayAppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
};
use core_ports::EntropyPort;
use core_protocol_engine::{
    classroom::reject_raw_html_or_script, moderation_and_blossom::sha256_hex,
};
use core_redaction::contains_gps_pattern;
use core_types::{ErrorCode, NostrEventEnvelope};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Route-scoped body size ceiling for Governance phone-signing JSON endpoints (`16 KiB`, `ADR-0006` §15.4 #6).
pub const GOVERNANCE_ADMIN_MAX_BODY_BYTES: usize = 16 * 1024;
/// Governance phone signing request TTL (`10 min` = `600 s`, via `ClockPort`, `ADR-0006` §15.4 #6).
pub const GOVERNANCE_SIGN_REQUEST_TTL_SECONDS: i64 = 600;
/// Maximum concurrently pending governance phone signing requests per pubkey (`16`).
pub const MAX_PENDING_GOV_SIGN_REQUESTS_PER_PUBKEY: i64 = 16;

fn is_valid_governance_sign_req_id(req_id: &str) -> bool {
    let Some(hex_part) = req_id.strip_prefix("gsq_") else {
        return false;
    };
    hex_part.len() == 24
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn mint_governance_sign_request_id(entropy: &dyn EntropyPort) -> String {
    let mut raw = [0u8; 12];
    entropy.fill_bytes(&mut raw);
    format!("gsq_{}", hex::encode(raw))
}

#[derive(Serialize)]
pub(super) struct AdminGovernanceSignRequestDto {
    pub req_id: String,
    pub kind: u16,
    pub target_slug: String,
    pub summary_label: String,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub pin_after_publish: bool,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

pub(super) async fn load_pending_governance_sign_requests_for_author(
    state: &RelayAppState,
    author_pubkey: &str,
    kind_filter: Option<u16>,
    now_unix: i64,
) -> Result<Vec<AdminGovernanceSignRequestDto>, Response> {
    let rows = match kind_filter {
        Some(k) => state
            .pool
            .fetch_all(
                "SELECT req_id, kind, target_slug, summary_label, tags_json, content, \
                        pin_after_publish, created_at_unix, expires_at_unix \
                 FROM admin_governance_sign_requests \
                 WHERE author_pubkey = ?1 AND status = 'pending' AND expires_at_unix > ?2 AND kind = ?3 \
                 ORDER BY created_at_unix DESC \
                 LIMIT 16",
                &[
                    BindParam::Text(author_pubkey),
                    BindParam::I64(now_unix),
                    BindParam::I32(i32::from(k)),
                ],
            )
            .await
            .map_err(|_| admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?,
        None => state
            .pool
            .fetch_all(
                "SELECT req_id, kind, target_slug, summary_label, tags_json, content, \
                        pin_after_publish, created_at_unix, expires_at_unix \
                 FROM admin_governance_sign_requests \
                 WHERE author_pubkey = ?1 AND status = 'pending' AND expires_at_unix > ?2 \
                 ORDER BY created_at_unix DESC \
                 LIMIT 16",
                &[BindParam::Text(author_pubkey), BindParam::I64(now_unix)],
            )
            .await
            .map_err(|_| admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?,
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let (
            Ok(req_id),
            Ok(kind_i32),
            Ok(target_slug),
            Ok(summary_label),
            Ok(tags_json),
            Ok(content),
            Ok(pin_i32),
            Ok(created_at_unix),
            Ok(expires_at_unix),
        ) = (
            row.try_get_string("req_id"),
            row.try_get_i32("kind"),
            row.try_get_string("target_slug"),
            row.try_get_string("summary_label"),
            row.try_get_string("tags_json"),
            row.try_get_string("content"),
            row.try_get_i32("pin_after_publish"),
            row.try_get_i64("created_at_unix"),
            row.try_get_i64("expires_at_unix"),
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
        out.push(AdminGovernanceSignRequestDto {
            req_id,
            kind,
            target_slug,
            summary_label,
            tags,
            content,
            pin_after_publish: pin_i32 != 0,
            created_at_unix,
            expires_at_unix,
        });
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCreateGovernanceSignRequestBody {
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    summary_label: String,
    #[serde(default)]
    pin_after_publish: bool,
}

/// `POST /api/v1/admin/governance/sign-requests` (`Owner | BoardAdmin` ONLY; `ADR-0006` §15.4 #6).
pub(super) async fn admin_governance_sign_request_create_handler(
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
        "/api/v1/admin/governance/sign-requests",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !is_owner_or_board(&admin.roles) {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminCreateGovernanceSignRequestBody>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    if reject_raw_html_or_script(&req.summary_label, "admin-gov-sign-label").is_err() {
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

    let target_slug = match req.kind {
        1 => {
            if let Err((st, code)) =
                validate_announcement_draft_tags_and_content(req.kind, &req.tags, &req.content)
            {
                return admin_json_err(st, code);
            }
            "announcements".to_string()
        }
        30078 => {
            if req.pin_after_publish {
                return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
            }
            match validate_community_group_draft_tags_and_content(
                &admin.pubkey,
                &admin.roles,
                req.kind,
                &req.tags,
                &req.content,
            ) {
                Ok(slug) => slug,
                Err((st, code)) => return admin_json_err(st, code),
            }
        }
        _ => return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_GOVERNANCE_INVALID_KIND"),
    };

    let Ok(tags_json) = serde_json::to_string(&req.tags) else {
        return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    };

    let now = state.clock.now_unix();
    let expires_at_unix = now.saturating_add(GOVERNANCE_SIGN_REQUEST_TTL_SECONDS);
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    if tx
        .execute(
            "UPDATE admin_governance_sign_requests \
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
            "SELECT COUNT(*) FROM admin_governance_sign_requests \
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
    if pending_count >= MAX_PENDING_GOV_SIGN_REQUESTS_PER_PUBKEY {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
        return admin_json_err(StatusCode::TOO_MANY_REQUESTS, "RELAY_RATE_LIMITED");
    }

    let req_id = mint_governance_sign_request_id(state.entropy.as_ref());
    if tx
        .execute(
            "INSERT INTO admin_governance_sign_requests \
             (req_id, author_pubkey, kind, target_slug, summary_label, tags_json, content, \
              pin_after_publish, status, published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', NULL, ?9, ?10, ?9)",
            &[
                BindParam::Text(&req_id),
                BindParam::Text(&admin.pubkey),
                BindParam::I32(i32::from(req.kind)),
                BindParam::Text(&target_slug),
                BindParam::Text(&summary_label),
                BindParam::Text(&tags_json),
                BindParam::Text(&req.content),
                BindParam::I32(i32::from(req.pin_after_publish)),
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
            "target_slug": target_slug,
            "summary_label": summary_label,
            "pin_after_publish": req.pin_after_publish,
            "status": "pending",
            "created_at_unix": now,
            "expires_at_unix": expires_at_unix,
        }),
    )
}

/// `GET /api/v1/admin/governance/sign-requests/pending` (`Owner | BoardAdmin` ONLY;
/// dual auth `Bearer` OR `NIP-98`; strictly `author_pubkey == caller_pubkey`; `ADR-0006` §15.4 #6).
pub(super) async fn admin_governance_sign_requests_pending_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(
        &state,
        &headers,
        "/api/v1/admin/governance/sign-requests/pending",
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !is_owner_or_board(&admin.roles) {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let requests =
        match load_pending_governance_sign_requests_for_author(&state, &admin.pubkey, None, now)
            .await
        {
            Ok(list) => list,
            Err(resp) => return resp,
        };

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "requests": requests }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCompleteGovernanceSignRequestBody {
    signed_event: NostrEventEnvelope,
}

/// `POST /api/v1/admin/governance/sign-requests/{req_id}/complete` (`Owner | BoardAdmin` ONLY;
/// fresh `NIP-98` REQUIRED — NEVER Bearer alone!; `ADR-0006` §15.4 #6).
pub(super) async fn admin_governance_sign_request_complete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(req_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_valid_governance_sign_req_id(&req_id) {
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

    let path = format!("/api/v1/admin/governance/sign-requests/{req_id}/complete");
    let body_sha = sha256_hex(&body);
    let admin =
        match authenticate_admin_nip98_only(&state, &headers, "POST", &path, Some(&body_sha)).await
        {
            Ok(a) => a,
            Err(resp) => return resp,
        };
    if !is_owner_or_board(&admin.roles) {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminCompleteGovernanceSignRequestBody>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    let now = state.clock.now_unix();
    // Lock ordering invariant: ALWAYS acquire `group_meta_write_lock` BEFORE `audit_log_write_lock`!
    let _group_guard = state.group_meta_write_lock.lock().await;
    let _audit_guard = state.audit_log_write_lock.lock().await;

    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let row = match tx
        .fetch_optional(
            "SELECT author_pubkey, kind, target_slug, tags_json, content, \
                    pin_after_publish, status, expires_at_unix \
             FROM admin_governance_sign_requests WHERE req_id = ?1 LIMIT 1",
            &[BindParam::Text(&req_id)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = tx.rollback().await;
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_SIGN_REQUEST_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let (
        Ok(author_pubkey),
        Ok(stored_kind_i32),
        Ok(stored_target_slug),
        Ok(stored_tags_json),
        Ok(stored_content),
        Ok(pin_after_publish_i32),
        Ok(status),
        Ok(expires_at_unix),
    ) = (
        row.try_get_string("author_pubkey"),
        row.try_get_i32("kind"),
        row.try_get_string("target_slug"),
        row.try_get_string("tags_json"),
        row.try_get_string("content"),
        row.try_get_i32("pin_after_publish"),
        row.try_get_string("status"),
        row.try_get_i64("expires_at_unix"),
    )
    else {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };

    if author_pubkey != admin.pubkey {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_SIGN_REQUEST_FORBIDDEN");
    }
    if status == "expired" {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::GONE, "ADMIN_SIGN_REQUEST_EXPIRED");
    }
    if status != "pending" {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::CONFLICT, "ADMIN_SIGN_REQUEST_NOT_PENDING");
    }
    if expires_at_unix <= now {
        let _ = tx
            .execute(
                "UPDATE admin_governance_sign_requests SET status = 'expired', updated_at_unix = ?1 \
                 WHERE req_id = ?2 AND status = 'pending'",
                &[BindParam::I64(now), BindParam::Text(&req_id)],
            )
            .await;
        let _ = tx.commit().await;
        return admin_json_err(StatusCode::GONE, "ADMIN_SIGN_REQUEST_EXPIRED");
    }

    let Ok(stored_tags) = serde_json::from_str::<Vec<Vec<String>>>(&stored_tags_json) else {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };

    // Byte-for-byte `(kind, tags, content)` match check (`400` on any tamper!)
    if i32::from(req.signed_event.kind) != stored_kind_i32
        || req.signed_event.tags != stored_tags
        || req.signed_event.content != stored_content
    {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_SIGN_REQUEST_TAMPERED");
    }

    let mut next_profile_opt = None;

    let final_target_slug = match req.signed_event.kind {
        1 => {
            if let Err((st, code)) =
                validate_signed_announcement_event(&req.signed_event, &admin.pubkey)
            {
                let _ = tx.rollback().await;
                return admin_json_err(st, code);
            }
            if let Err((st, code)) =
                persist_announcement_event_in_tx(&mut tx, &req.signed_event, now).await
            {
                let _ = tx.rollback().await;
                return admin_json_err(st, code);
            }
            if pin_after_publish_i32 != 0 {
                let mut next_profile = state.effective_community_profile_snapshot();
                next_profile.pinned_announcement_ids = compute_prepended_pins(
                    &next_profile.pinned_announcement_ids,
                    &req.signed_event.id,
                );
                next_profile.updated_by_pubkey = Some(admin.pubkey.clone());
                next_profile.updated_at_unix = Some(now);
                if upsert_community_profile_config_in_tx(&mut tx, &next_profile, &admin.pubkey, now)
                    .await
                    .is_err()
                {
                    let _ = tx.rollback().await;
                    return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
                }
                next_profile_opt = Some(next_profile);
            }
            stored_target_slug
        }
        30078 => {
            let (slug, is_archived) = match validate_signed_community_group_event(
                &state,
                &req.signed_event,
                &admin.pubkey,
                &admin.roles,
                now,
            ) {
                Ok(ok) => ok,
                Err((st, code)) => {
                    let _ = tx.rollback().await;
                    return admin_json_err(st, code);
                }
            };
            let tombstoned = match is_tombstoned_in_tx(
                &mut tx,
                TombstoneArtifactType::Event,
                &req.signed_event.id,
                "admin-gov-phone-group-tombstone",
            )
            .await
            {
                Ok(t) => t,
                Err(_) => {
                    let _ = tx.rollback().await;
                    return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
                }
            };
            if tombstoned {
                let _ = tx.rollback().await;
                return admin_json_err(StatusCode::CONFLICT, "ADMIN_CHAT_GROUP_EVENT_TOMBSTONED");
            }
            let Ok(tags_json) = serde_json::to_string(&req.signed_event.tags) else {
                let _ = tx.rollback().await;
                return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
            };
            if tx
                .execute(
                    "INSERT INTO nostr_events \
                     (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL) \
                     ON CONFLICT (id) DO NOTHING",
                    &[
                        BindParam::Text(&req.signed_event.id),
                        BindParam::Text(&req.signed_event.pubkey),
                        BindParam::I64(req.signed_event.created_at),
                        BindParam::I32(i32::from(req.signed_event.kind)),
                        BindParam::Text(&tags_json),
                        BindParam::Text(&req.signed_event.content),
                        BindParam::Text(&req.signed_event.sig),
                        BindParam::OptText(Some(slug.as_str())),
                    ],
                )
                .await
                .is_err()
            {
                let _ = tx.rollback().await;
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
            if is_archived
                && append_audit_log_in_tx(
                    &mut tx,
                    &admin.pubkey,
                    "GROUP_ARCHIVED_BY_STEWARD",
                    &format!("group:{slug}"),
                    "STEWARD_GROUP_ARCHIVED",
                    now,
                    "admin-gov-phone-group-archive",
                )
                .await
                .is_err()
            {
                let _ = tx.rollback().await;
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
            slug
        }
        _ => {
            let _ = tx.rollback().await;
            return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_GOVERNANCE_INVALID_KIND");
        }
    };

    let updated = match tx
        .execute(
            "UPDATE admin_governance_sign_requests \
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
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if updated != 1 {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::CONFLICT, "ADMIN_SIGN_REQUEST_NOT_PENDING");
    }

    let target_ref = format!(
        "governance:{}:{final_target_slug}",
        req.signed_event.kind
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_GOVERNANCE_PHONE_SIGNED",
        &target_ref,
        "PHONE_SIGNED:AUTH_METHOD_NIP98",
        now,
        "admin-gov-phone-sign",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if let Some(next_profile) = next_profile_opt {
        state.set_effective_community_profile(next_profile);
    }

    if req.signed_event.kind == 30078
        && state
            .refresh_community_groups_and_member_acls_locked("admin-gov-phone-sign")
            .await
            .is_err()
    {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    drop(_audit_guard);
    drop(_group_guard);

    let broadcast_scope = if req.signed_event.kind == 1 {
        "announcements"
    } else {
        final_target_slug.as_str()
    };
    state.subscriptions.broadcast_authorized_event(
        &state.config.community_slug,
        &req.signed_event,
        Some(broadcast_scope),
    );

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "req_id": req_id,
            "status": "completed",
            "event_id": req.signed_event.id,
            "kind": req.signed_event.kind,
            "target_slug": final_target_slug,
        }),
    )
}

/// `DELETE /api/v1/admin/governance/sign-requests/{req_id}` (`Owner | BoardAdmin` ONLY;
/// Admin `NIP-98`, QR `Bearer + X-Kijiji-Csrf`, or Phone `NIP-98`; `author_pubkey == caller_pubkey`; `ADR-0006` §15.4 #6).
pub(super) async fn admin_governance_sign_request_delete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(req_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if !is_valid_governance_sign_req_id(&req_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    if !state.admin_api_writes_enabled() {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "ADMIN_API_WRITES_DISABLED");
    }
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }

    let path = format!("/api/v1/admin/governance/sign-requests/{req_id}");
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

    if !is_owner_or_board(&admin.roles) {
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

    let row = match tx
        .fetch_optional(
            "SELECT author_pubkey, status FROM admin_governance_sign_requests WHERE req_id = ?1 LIMIT 1",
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

    let (Ok(author_pubkey), Ok(status)) = (
        row.try_get_string("author_pubkey"),
        row.try_get_string("status"),
    ) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    if author_pubkey != admin.pubkey {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_SIGN_REQUEST_FORBIDDEN");
    }
    if status != "pending" {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_SIGN_REQUEST_NOT_FOUND");
    }

    let updated = match tx
        .execute(
            "UPDATE admin_governance_sign_requests \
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
