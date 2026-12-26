//! Tier-1 Admin Dashboard Slice 3 — NIP-29 Community Group Chats Management
//! (`services/relay-server/src/admin_api/chats.rs`, `ADR-0006` §15.4).
//!
//! NON-NEGOTIABLE E2EE PRIVACY WALL:
//! - `/api/v1/admin/chats*` MUST NEVER query, list, inspect, or expose `kind:1059` (1-on-1 DMs
//!   or `private_e2ee` groups) or `#board-private`!
//! - Message inspection & removal are STRICTLY restricted to `kind == 9` inside validated
//!   `group-*` community groups (`is_valid_member_group_slug`).
//! - `Moderator` CANNOT restore archived groups (`403`) and CANNOT remove Steward-authored
//!   (`Owner | BoardAdmin | Moderator`) messages (`403`).

use super::{
    admin_json_err, admin_json_ok, authenticate_admin_mutation, authenticate_admin_read,
    avatars::{load_admin_handles_for_pubkeys, load_admin_profiles_for_pubkeys},
    classroom::canonicalize_pinned_classroom_cover_url,
    governance_sign::load_pending_governance_sign_requests_for_author,
    is_owner_or_board,
    profile::{sanitize_audit_reason, validate_profile_text_field},
    reject_non_empty_query,
};
use crate::{
    admission::append_audit_log_in_tx,
    db::BindParam,
    tombstone_ledger::{is_tombstoned_in_tx, record_tombstone_in_tx, TombstoneArtifactType},
    ws_transport::{parse_community_group_meta_event_pub, RelayAppState},
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
};
use core_custody::verify_nostr_event_signature;
use core_protocol_engine::{
    channel_acl::{extract_event_channel_scopes, is_valid_member_group_slug},
    classroom::reject_raw_html_or_script,
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    moderation_and_blossom::sha256_hex,
};
use core_redaction::contains_gps_pattern;
use core_types::{CommunityRole, ErrorCode, NostrEventEnvelope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

const E2EE_BOUNDARY_NOTICE: &str =
    "1-on-1 DMs, private E2EE groups (NIP-17/NIP-59 kind:1059), and #board-private Steward chat are strictly excluded from the Admin Dashboard.";

const OFFICIAL_CHANNELS_METADATA: [(&str, &str, &str); 5] = [
    ("general", "#general", "All community members"),
    (
        "announcements",
        "#announcements",
        "Owner & Board Admins post; all members read",
    ),
    (
        "discounts",
        "#discounts",
        "Verified Merchants & Stewards post; all members read",
    ),
    (
        "program-mothers",
        "#program-mothers",
        "Program Members, Educators & Stewards",
    ),
    (
        "merchants",
        "#merchants",
        "Verified Merchants, Shop Managers & Stewards",
    ),
];

const MAX_GROUP_EVENT_TAGS: usize = 32;

#[derive(Deserialize)]
struct GroupMetaContentCheck {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    about: Option<String>,
}

/// Validates a `kind:30078` official/community group draft BEFORE queueing or direct publish
/// (`ADR-0006` §15.4 #2 & #6). Returns the validated `group-...` slug.
pub(super) fn validate_community_group_draft_tags_and_content(
    caller_pubkey: &str,
    roles: &[CommunityRole],
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
) -> Result<String, (StatusCode, &'static str)> {
    if kind != 30078 {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CHAT_GROUP_INVALID_KIND"));
    }
    if tags.len() > MAX_GROUP_EVENT_TAGS {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"));
    }
    for tag in tags {
        for val in tag.iter().skip(1) {
            if contains_gps_pattern(&val.to_ascii_lowercase()) {
                return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
            }
        }
        if tag.first().map(String::as_str) == Some("g") {
            return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
        }
    }

    if contains_gps_pattern(&content.to_ascii_lowercase()) {
        return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
    }
    if reject_raw_html_or_script(content, "admin-group-content").is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
        ));
    }

    let Ok(meta_check) = serde_json::from_str::<GroupMetaContentCheck>(content) else {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CHAT_GROUP_INVALID_PAYLOAD"));
    };
    if let Some(ref name) = meta_check.name {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.chars().count() > 64
            || trimmed.contains('<')
            || trimmed.contains('>')
            || has_forbidden_control_or_bidi(trimmed, false)
        {
            return Err((StatusCode::BAD_REQUEST, "ADMIN_CHAT_GROUP_INVALID_NAME"));
        }
    }
    for desc in [&meta_check.description, &meta_check.about]
        .into_iter()
        .flatten()
    {
        let trimmed = desc.trim();
        if trimmed.chars().count() > 280
            || trimmed.contains('<')
            || trimmed.contains('>')
            || has_forbidden_control_or_bidi(trimmed, false)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "ADMIN_CHAT_GROUP_INVALID_DESCRIPTION",
            ));
        }
    }

    let is_steward = roles.iter().any(|r| r.is_steward());
    let Some(parsed) =
        parse_community_group_meta_event_pub(caller_pubkey, tags, content, is_steward, true)
    else {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CHAT_GROUP_INVALID_PAYLOAD"));
    };

    Ok(parsed.slug)
}

/// Validates a signed `kind:30078` NIP-29 community group event against BIP-340 sig, Zero-GPS,
/// HTML hygiene, and `RelayAppState::validate_incoming_community_group_event_30078` (`ADR-0006` §15.4 #2).
/// Caller MUST hold `group_meta_write_lock`. Returns `(slug, archived)`.
pub(super) fn validate_signed_community_group_event(
    state: &RelayAppState,
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
    roles: &[CommunityRole],
    now_unix: i64,
) -> Result<(String, bool), (StatusCode, &'static str)> {
    if event.kind != 30078 {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_CHAT_GROUP_INVALID_KIND"));
    }
    if event.pubkey != caller_pubkey {
        return Err((StatusCode::FORBIDDEN, "ADMIN_CHAT_GROUP_PUBKEY_MISMATCH"));
    }
    if verify_nostr_event_signature(event, "admin-chat-group-sig").is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            "ADMIN_CHAT_GROUP_INVALID_SIGNATURE",
        ));
    }
    let _ = validate_community_group_draft_tags_and_content(
        caller_pubkey,
        roles,
        event.kind,
        &event.tags,
        &event.content,
    )?;
    if enforce_zero_gps_on_event(event, "admin-chat-group-gps").is_err() {
        return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
    }
    let (parsed, _) = state
        .validate_incoming_community_group_event_30078_pub(event, roles, now_unix)
        .map_err(|code| {
            let status = if code == ErrorCode::RelayRateLimited {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, code.as_str())
        })?;
    Ok((parsed.slug, parsed.archived))
}

#[derive(Serialize)]
struct OfficialChannelDto {
    slug: String,
    label: String,
    allowed_summary: String,
    message_count: u64,
}

#[derive(Serialize, Deserialize)]
struct AdminCommunityGroupDto {
    slug: String,
    name: String,
    description: String,
    access_mode: String,
    creator_pubkey: String,
    #[serde(default)]
    creator_display_name: Option<String>,
    #[serde(default)]
    creator_handle: Option<String>,
    #[serde(default)]
    creator_avatar_sha256: Option<String>,
    member_count: u64,
    message_count: u64,
    is_archived: bool,
    archived_reason: Option<String>,
    created_at_unix: i64,
    updated_at_unix: i64,
}

/// `GET /api/v1/admin/chats` (`Owner | BoardAdmin | Moderator`; `Educator` `403`; `ADR-0006` §15.4 #1).
/// Strictly excludes `kind:1059` and `#board-private`!
pub(super) async fn admin_chats_get_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/chats").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.chats_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();

    // 1. Official channels metadata + message counts ONLY (explicitly excluding #board-private and kind:1059!)
    let official_count_rows = match state
        .pool
        .fetch_all(
            "SELECT channel_scope, COUNT(*) AS cnt \
             FROM nostr_events \
             WHERE kind IN (1, 9, 30402) \
               AND channel_scope IN ('general', 'announcements', 'discounts', 'program-mothers', 'merchants') \
               AND (expiration_unix IS NULL OR expiration_unix > ?1) \
             GROUP BY channel_scope",
            &[BindParam::I64(now)],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let mut official_counts: BTreeMap<String, u64> = BTreeMap::new();
    for row in official_count_rows {
        if let (Ok(scope), Ok(cnt)) = (
            row.try_get_string("channel_scope"),
            row.try_get_i64("cnt"),
        ) {
            if cnt >= 0 {
                official_counts.insert(scope, cnt as u64);
            }
        }
    }
    let official_channels: Vec<OfficialChannelDto> = OFFICIAL_CHANNELS_METADATA
        .iter()
        .map(|(slug, label, summary)| OfficialChannelDto {
            slug: (*slug).to_string(),
            label: (*label).to_string(),
            allowed_summary: (*summary).to_string(),
            message_count: official_counts.get(*slug).copied().unwrap_or(0),
        })
        .collect();

    // 2. NIP-29 community group `kind:9` message counts (strictly `group-*` slugs!)
    let group_msg_rows = match state
        .pool
        .fetch_all(
            "SELECT channel_scope, COUNT(*) AS cnt \
             FROM nostr_events \
             WHERE kind = 9 \
               AND channel_scope LIKE 'group-%' \
               AND (expiration_unix IS NULL OR expiration_unix > ?1) \
             GROUP BY channel_scope",
            &[BindParam::I64(now)],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let mut group_msg_counts: BTreeMap<String, u64> = BTreeMap::new();
    for row in group_msg_rows {
        if let (Ok(scope), Ok(cnt)) = (
            row.try_get_string("channel_scope"),
            row.try_get_i64("cnt"),
        ) {
            if !scope.starts_with('#') && is_valid_member_group_slug(&scope) && cnt >= 0 {
                group_msg_counts.insert(scope, cnt as u64);
            }
        }
    }

    let mut community_groups: Vec<AdminCommunityGroupDto> = state
        .community_nip29_groups_snapshot()
        .into_iter()
        .filter(|g| !g.slug.starts_with('#') && is_valid_member_group_slug(&g.slug))
        .map(|g| {
            let msg_count = group_msg_counts.get(&g.slug).copied().unwrap_or(0);
            AdminCommunityGroupDto {
                slug: g.slug,
                name: g.name,
                description: g.description,
                access_mode: g.access_mode.to_string(),
                creator_pubkey: g.creator_pubkey,
                creator_display_name: None,
                creator_handle: None,
                creator_avatar_sha256: None,
                member_count: g.member_count,
                message_count: msg_count,
                is_archived: g.is_archived,
                archived_reason: g.archived_reason,
                created_at_unix: g.created_at_unix,
                updated_at_unix: g.updated_at_unix,
            }
        })
        .collect();
    community_groups.sort_by(|a, b| {
        a.is_archived
            .cmp(&b.is_archived)
            .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
            .then_with(|| a.slug.cmp(&b.slug))
    });

    let creator_pubkeys: Vec<String> = community_groups
        .iter()
        .map(|g| g.creator_pubkey.clone())
        .collect();
    let profiles = match load_admin_profiles_for_pubkeys(&state, &creator_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let handles = match load_admin_handles_for_pubkeys(&state, &creator_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    for g in &mut community_groups {
        if let Some(prof) = profiles.get(&g.creator_pubkey) {
            g.creator_display_name = prof.display_name.clone();
            g.creator_avatar_sha256 = prof.avatar_sha256.clone();
        }
        g.creator_handle = handles.get(&g.creator_pubkey).cloned();
    }

    let pending_sign_requests = if admin.capabilities.chats_manage {
        match load_pending_governance_sign_requests_for_author(
            &state,
            &admin.pubkey,
            Some(30078),
            now,
        )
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
            "official_channels": official_channels,
            "community_groups": community_groups,
            "pending_sign_requests": pending_sign_requests,
            "e2ee_boundary_notice": E2EE_BOUNDARY_NOTICE,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminChatsGroupPublishRequest {
    event: NostrEventEnvelope,
}

/// `POST /api/v1/admin/chats/groups/publish` (`Owner | BoardAdmin` ONLY; `<= 16 KiB`;
/// NIP-07 direct publish; `ADR-0006` §15.4 #2).
pub(super) async fn admin_chats_groups_publish_handler(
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
        "/api/v1/admin/chats/groups/publish",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.chats_manage {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminChatsGroupPublishRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    let now = state.clock.now_unix();
    // Lock ordering invariant: ALWAYS acquire `group_meta_write_lock` BEFORE `audit_log_write_lock`!
    let _group_guard = state.group_meta_write_lock.lock().await;
    let _audit_guard = state.audit_log_write_lock.lock().await;

    let (slug, is_archived) = match validate_signed_community_group_event(
        &state,
        &req.event,
        &admin.pubkey,
        &admin.roles,
        now,
    ) {
        Ok(ok) => ok,
        Err((st, code)) => return admin_json_err(st, code),
    };

    let Ok(tags_json) = serde_json::to_string(&req.event.tags) else {
        return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    };

    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let tombstoned = match is_tombstoned_in_tx(
        &mut tx,
        TombstoneArtifactType::Event,
        &req.event.id,
        "admin-chat-group-tombstone",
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

    if tx
        .execute(
            "INSERT INTO nostr_events \
             (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL) \
             ON CONFLICT (id) DO NOTHING",
            &[
                BindParam::Text(&req.event.id),
                BindParam::Text(&req.event.pubkey),
                BindParam::I64(req.event.created_at),
                BindParam::I32(i32::from(req.event.kind)),
                BindParam::Text(&tags_json),
                BindParam::Text(&req.event.content),
                BindParam::Text(&req.event.sig),
                BindParam::OptText(Some(slug.as_str())),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let target_ref = format!("group:{slug}");
    if is_archived
        && append_audit_log_in_tx(
            &mut tx,
            &admin.pubkey,
            "GROUP_ARCHIVED_BY_STEWARD",
            &target_ref,
            "STEWARD_GROUP_ARCHIVED",
            now,
            "admin-chat-group-archive-sync",
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let reason_code = format!("GROUP_PUBLISHED:{}", admin.auth_method.audit_suffix());
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_COMMUNITY_GROUP_PUBLISHED",
        &target_ref,
        &reason_code,
        now,
        "admin-chat-group-publish",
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

    // Fail-closed live ACL refresh!
    if state
        .refresh_community_groups_and_member_acls_locked("admin-chat-group-publish")
        .await
        .is_err()
    {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    drop(_audit_guard);
    drop(_group_guard);

    state.subscriptions.broadcast_authorized_event(
        &state.config.community_slug,
        &req.event,
        Some(slug.as_str()),
    );

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "event_id": req.event.id,
            "slug": slug,
            "created_at": req.event.created_at,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminGroupReasonRequest {
    reason: String,
}

async fn handle_group_archive_or_restore(
    state: Arc<RelayAppState>,
    slug: String,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    archive: bool,
) -> Response {
    if slug.starts_with('#') || !is_valid_member_group_slug(&slug) {
        return admin_json_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied.as_str(),
        );
    }
    let suffix = if archive { "archive" } else { "restore" };
    let path = format!("/api/v1/admin/chats/groups/{slug}/{suffix}");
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

    let allowed = if archive {
        admin.capabilities.chats_moderate
    } else {
        // Restore is Owner | BoardAdmin ONLY -> Moderator gets 403!
        admin.capabilities.chats_manage
    };
    if !allowed {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminGroupReasonRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    let clean_reason = match validate_profile_text_field(&req.reason, 1, 128, false) {
        Ok(r) => r,
        Err((st, code)) => return admin_json_err(st, code),
    };

    let now = state.clock.now_unix();
    let _group_guard = state.group_meta_write_lock.lock().await;
    let _audit_guard = state.audit_log_write_lock.lock().await;

    if !state.community_nip29_group_exists(&slug) {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_GROUP_NOT_FOUND");
    }

    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let action = if archive {
        "GROUP_ARCHIVED_BY_STEWARD"
    } else {
        "GROUP_RESTORED_BY_STEWARD"
    };
    let target_ref = format!("group:{slug}");
    let reason_code = sanitize_audit_reason(&clean_reason, admin.auth_method);
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        action,
        &target_ref,
        &reason_code,
        now,
        if archive {
            "admin-chat-group-archive"
        } else {
            "admin-chat-group-restore"
        },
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

    if state
        .refresh_community_groups_and_member_acls_locked(if archive {
            "admin-chat-group-archive"
        } else {
            "admin-chat-group-restore"
        })
        .await
        .is_err()
    {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    drop(_audit_guard);
    drop(_group_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "slug": slug,
            "is_archived": archive,
            "reason": clean_reason,
        }),
    )
}

/// `POST /api/v1/admin/chats/groups/{slug}/archive` (`Owner | BoardAdmin | Moderator`; `ADR-0006` §15.4 #3).
pub(super) async fn admin_chats_group_archive_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(slug): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_group_archive_or_restore(state, slug, uri, headers, body, true).await
}

/// `POST /api/v1/admin/chats/groups/{slug}/restore` (`Owner | BoardAdmin` ONLY; `Moderator` `403`; `ADR-0006` §15.4 #3).
pub(super) async fn admin_chats_group_restore_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(slug): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_group_archive_or_restore(state, slug, uri, headers, body, false).await
}

fn extract_pinned_imeta_image_url(
    tags: &[Vec<String>],
    active_blossom_host: &str,
) -> Option<String> {
    for tag in tags {
        if tag.first().map(String::as_str) != Some("imeta") {
            continue;
        }
        let mut url_candidate: Option<&str> = None;
        let mut x_digest: Option<&str> = None;
        for part in tag.iter().skip(1) {
            if let Some(u) = part.strip_prefix("url ") {
                url_candidate = Some(u.trim());
            } else if let Some(x) = part.strip_prefix("x ") {
                x_digest = Some(x.trim());
            }
        }
        if let Some(raw_url) = url_candidate {
            if let Some(canonical) =
                canonicalize_pinned_classroom_cover_url(raw_url, active_blossom_host)
            {
                if let Some(x) = x_digest {
                    if !canonical.ends_with(&format!("/blossom/{x}")) {
                        continue;
                    }
                }
                return Some(canonical);
            }
        }
    }
    None
}

#[derive(Serialize, Deserialize)]
struct AdminGroupMessageDto {
    event_id: String,
    pubkey: String,
    created_at: i64,
    content: String,
    image_url: Option<String>,
    #[serde(default)]
    author_display_name: Option<String>,
    #[serde(default)]
    author_handle: Option<String>,
    #[serde(default)]
    author_avatar_sha256: Option<String>,
}

/// `GET /api/v1/admin/chats/groups/{slug}/messages` (`Owner | BoardAdmin | Moderator`; `ADR-0006` §15.4 #4).
/// Strictly enforces `is_valid_member_group_slug(slug)` and `kind == 9` ONLY!
pub(super) async fn admin_chats_group_messages_get_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(slug): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    let path = format!("/api/v1/admin/chats/groups/{slug}/messages");
    let admin = match authenticate_admin_read(&state, &headers, &path).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.chats_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    // Strict E2EE & official-channel boundary: reject board-private, program-mothers, merchants, etc. -> 403!
    if slug.starts_with('#') || !is_valid_member_group_slug(&slug) {
        return admin_json_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied.as_str(),
        );
    }

    let now = state.clock.now_unix();
    let rows = match state
        .pool
        .fetch_all(
            "SELECT id, pubkey, created_at, tags_json, content \
             FROM nostr_events \
             WHERE kind = 9 \
               AND channel_scope = ?1 \
               AND (expiration_unix IS NULL OR expiration_unix > ?2) \
             ORDER BY created_at DESC, id ASC \
             LIMIT 100",
            &[BindParam::Text(&slug), BindParam::I64(now)],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let mut messages = Vec::with_capacity(rows.len());
    let mut author_pubkeys = Vec::with_capacity(rows.len());
    for row in rows {
        let (Ok(id), Ok(pubkey), Ok(created_at), Ok(tags_json), Ok(content)) = (
            row.try_get_string("id"),
            row.try_get_string("pubkey"),
            row.try_get_i64("created_at"),
            row.try_get_string("tags_json"),
            row.try_get_string("content"),
        ) else {
            continue;
        };
        let image_url = serde_json::from_str::<Vec<Vec<String>>>(&tags_json)
            .ok()
            .and_then(|tags| extract_pinned_imeta_image_url(&tags, &state.blossom_host));
        author_pubkeys.push(pubkey.clone());
        messages.push(AdminGroupMessageDto {
            event_id: id,
            pubkey,
            created_at,
            content,
            image_url,
            author_display_name: None,
            author_handle: None,
            author_avatar_sha256: None,
        });
    }

    let profiles = match load_admin_profiles_for_pubkeys(&state, &author_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let handles = match load_admin_handles_for_pubkeys(&state, &author_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    for msg in &mut messages {
        if let Some(prof) = profiles.get(&msg.pubkey) {
            msg.author_display_name = prof.display_name.clone();
            msg.author_avatar_sha256 = prof.avatar_sha256.clone();
        }
        msg.author_handle = handles.get(&msg.pubkey).cloned();
    }

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "slug": slug,
            "messages": messages,
        }),
    )
}

/// `POST /api/v1/admin/chats/messages/{event_id}/remove` (`Owner | BoardAdmin | Moderator`; `ADR-0006` §15.4 #5).
/// Strictly `kind == 9` inside a `group-*` community group; Moderator cannot remove Steward-authored messages (`403`).
pub(super) async fn admin_chats_message_remove_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(event_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_canonical_hex64(&event_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    let path = format!("/api/v1/admin/chats/messages/{event_id}/remove");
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
    if !admin.capabilities.chats_moderate {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminGroupReasonRequest>(&body) else {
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
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_GROUP_MESSAGE_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let (Ok(author_pubkey), Ok(kind_i32), Ok(channel_scope_opt), Ok(tags_json)) = (
        row.try_get_string("pubkey"),
        row.try_get_i32("kind"),
        row.try_get_opt_string("channel_scope"),
        row.try_get_string("tags_json"),
    ) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };

    // Strictly verify kind == 9 AND channel_scope passes is_valid_member_group_slug (`403` on kind:1059 / board-private!)
    let Some(slug) = channel_scope_opt else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied.as_str(),
        );
    };
    if kind_i32 != 9 || slug.starts_with('#') || !is_valid_member_group_slug(&slug) {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied.as_str(),
        );
    }

    // Defense-in-depth: also verify tags_json scopes match ONLY this group-* slug
    let tags_match_slug = serde_json::from_str::<Vec<Vec<String>>>(&tags_json).is_ok_and(|tags| {
        let ev = NostrEventEnvelope {
            id: String::new(),
            pubkey: String::new(),
            created_at: 0,
            kind: 9,
            tags,
            content: String::new(),
            sig: String::new(),
        };
        let scopes = extract_event_channel_scopes(&ev);
        !scopes.is_empty() && scopes.iter().all(|s| *s == slug.as_str())
    });
    if !tags_match_slug {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied.as_str(),
        );
    }

    // Hierarchy check: Moderator cannot remove Owner/BoardAdmin/Steward-authored group messages -> 403!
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
        "ADMIN_GROUP_MESSAGE_REMOVED",
        "admin-chat-msg-remove",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let target_ref = format!("group:{slug}:{event_id}");
    let reason_code = sanitize_audit_reason(&clean_reason, admin.auth_method);
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_GROUP_MESSAGE_REMOVED",
        &target_ref,
        &reason_code,
        now,
        "admin-chat-msg-remove",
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
            "slug": slug,
            "removed": true,
        }),
    )
}
