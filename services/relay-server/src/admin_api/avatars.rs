//! Tier-1 Admin Dashboard Sprint I-1A — Shared `kind:0` Profile/Handle Batch Enrichment &
//! Same-Origin Blossom Avatar Endpoint (`services/relay-server/src/admin_api/avatars.rs`,
//! `ADR-0006` §16 Amendment 9, §§16.1–16.2).
//!
//! Security & Privacy Invariants:
//! - Zero N+1 queries: `load_admin_profiles_for_pubkeys` and `load_admin_handles_for_pubkeys`
//!   deduplicate canonical 64-lower-hex pubkeys, cap input at `<= 500` unique pubkeys per batch,
//!   and execute ONE dual-engine parameterized query (`SQLite` + `PostgreSQL` via `sqlx::QueryBuilder`).
//! - Lenient `kind:0` JSON parsing with strict plain-text sanitization (strips ASCII/Unicode control
//!   chars, Unicode BiDi overrides/isolates/marks, and `<`/`>` HTML angle brackets; collapses/trims
//!   whitespace; clamps `display_name`/`name` to `<= 64` scalar chars and `nip05` to `<= 128` chars).
//! - `avatar_sha256` extracted ONLY when `picture` matches exact canonical
//!   `https://<state.blossom_host>/blossom/<64-lower-hex>` (exact lowercase host equality, zero
//!   port/query/fragment/userinfo/traversal).
//! - `GET /api/v1/admin/avatars/{pubkey}` enforces `reject_non_empty_query`, canonical pubkey check,
//!   `authenticate_admin_read`, fail-closed RBAC isolation (`Owner|BoardAdmin|Moderator` or own pubkey
//!   for admitted members; `Educator` strictly own pubkey or active non-banned `VerifiedMerchant`;
//!   uniform `404 ADMIN_AVATAR_NOT_FOUND` on all unauthorized/missing/ineligible targets),
//!   `storage_class IN ('A', 'B-1')` (NEVER `'B-2'`), `scan_status = 'CLEAN'`, denylist & tombstone
//!   rejection, `sha256_hex(&payload) == expected_sha256`, strict magic-byte MIME (`image/jpeg |
//!   image/png | image/webp` ONLY), and exact 6 security headers.

use super::{admin_json_err, authenticate_admin_read, reject_non_empty_query};
use crate::{
    db::{BindParam, RelayDbPool, RelayRow},
    tombstone_ledger::{is_tombstoned, TombstoneArtifactType},
    ws_transport::RelayAppState,
};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use core_protocol_engine::{
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    moderation_and_blossom::sha256_hex,
};
use core_types::CommunityRole;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Postgres, QueryBuilder, Sqlite};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Maximum deduplicated canonical pubkeys accepted per single admin batch enrichment query (`ADR-0006` §16.1).
pub(super) const MAX_ADMIN_PROFILE_BATCH_PUBKEYS: usize = 500;
/// Maximum byte length served by `GET /api/v1/admin/avatars/{pubkey}` (`2 MiB`, strictly matching
/// `ADR-0006` §16.2 #5 and Admin Web `MAX_COVER_BYTES`, `CR-I1-03` / `SEC-I1-L1`).
pub(super) const ADMIN_AVATAR_MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROFILE_DISPLAY_NAME_CHARS: usize = 64;
const MAX_PROFILE_NIP05_CHARS: usize = 128;

/// Sanitized `kind:0` profile projection attached to Admin Dashboard API responses (`ADR-0006` §16.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct AdminProfileSummary {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub nip05: Option<String>,
    #[serde(default)]
    pub avatar_sha256: Option<String>,
}

fn is_bidi_or_format_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Strictly sanitizes untrusted `kind:0` plain text (`display_name`, `name`, `nip05`):
/// strips ASCII/Unicode control chars, Unicode BiDi overrides/isolates/marks, and `<`/`>` HTML
/// angle brackets; collapses & trims whitespace; clamps to `<= max_chars` Unicode scalar chars.
pub(super) fn sanitize_kind0_plain_text(raw: &str, max_chars: usize) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut count = 0usize;
    let mut pending_space = false;

    for ch in raw.chars() {
        if ch == '<' || ch == '>' || is_bidi_or_format_control(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        if pending_space {
            if count >= max_chars {
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
    }

    let trimmed = out.trim_end();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Extracts canonical 64-lower-hex SHA-256 strictly when `raw_url` matches exact
/// `https://<active_blossom_host>/blossom/<64-lower-hex>` (exact lowercase host equality,
/// zero port/query/fragment/userinfo/traversal/control/BiDi). Returns `None` for any external
/// host or malformed URL (`ADR-0006` §16.1 #1, §16.2 #3).
pub(super) fn extract_pinned_blossom_avatar_sha256(
    raw_url: &str,
    active_blossom_host: &str,
) -> Option<String> {
    let expected_host = active_blossom_host.trim().to_ascii_lowercase();
    if expected_host.is_empty()
        || raw_url.is_empty()
        || raw_url.len() > 2048
        || raw_url.contains('\\')
        || raw_url.contains('@')
        || raw_url.contains('?')
        || raw_url.contains('#')
        || raw_url.contains("..")
        || raw_url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || has_forbidden_control_or_bidi(raw_url, false)
    {
        return None;
    }
    let without_scheme = raw_url.strip_prefix("https://")?;
    let (authority, rest_path) = without_scheme.split_once('/')?;
    if authority != expected_host {
        return None;
    }
    let digest = rest_path.strip_prefix("blossom/")?;
    if !is_canonical_hex64(digest) {
        return None;
    }
    Some(digest.to_string())
}

/// Leniently parses a Nostr `kind:0` metadata JSON object into a sanitized [`AdminProfileSummary`].
/// Malformed JSON or non-object payloads degrade safely to `None` fields without erroring.
pub(super) fn parse_kind0_profile_summary(
    raw_content: &str,
    active_blossom_host: &str,
) -> AdminProfileSummary {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw_content) else {
        return AdminProfileSummary::default();
    };

    let display_name = obj
        .get("display_name")
        .and_then(Value::as_str)
        .and_then(|s| sanitize_kind0_plain_text(s, MAX_PROFILE_DISPLAY_NAME_CHARS))
        .or_else(|| {
            obj.get("name")
                .and_then(Value::as_str)
                .and_then(|s| sanitize_kind0_plain_text(s, MAX_PROFILE_DISPLAY_NAME_CHARS))
        });

    let nip05 = obj
        .get("nip05")
        .and_then(Value::as_str)
        .and_then(|s| sanitize_kind0_plain_text(s, MAX_PROFILE_NIP05_CHARS));

    let avatar_sha256 = obj
        .get("picture")
        .and_then(Value::as_str)
        .and_then(|u| extract_pinned_blossom_avatar_sha256(u, active_blossom_host));

    AdminProfileSummary {
        display_name,
        nip05,
        avatar_sha256,
    }
}

/// Inspects raw image magic bytes strictly permitting `image/jpeg`, `image/png`, or `image/webp`.
/// NEVER trusts client/DB MIME; unconditionally rejects SVG, GIF, HTML, PDF, or unknown bytes.
pub(super) fn detect_avatar_magic_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("image/jpeg");
    }
    if bytes.len() >= 8 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("image/png");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

fn collect_dedup_canonical_pubkeys(pubkeys: &[String]) -> Vec<&str> {
    let mut seen = HashSet::with_capacity(pubkeys.len().min(MAX_ADMIN_PROFILE_BATCH_PUBKEYS));
    let mut unique = Vec::with_capacity(pubkeys.len().min(MAX_ADMIN_PROFILE_BATCH_PUBKEYS));
    for pk in pubkeys {
        if is_canonical_hex64(pk) && seen.insert(pk.as_str()) {
            unique.push(pk.as_str());
            if unique.len() >= MAX_ADMIN_PROFILE_BATCH_PUBKEYS {
                break;
            }
        }
    }
    unique
}

/// Batch-loads the newest non-expired `kind:0` profile summary for up to `500` deduplicated
/// canonical 64-lower-hex pubkeys in ONE parameterized query on BOTH SQLite and PostgreSQL
/// (`ADR-0006` §16.1 #1; deterministic tie-break `ORDER BY created_at DESC, id ASC`).
pub(super) async fn load_admin_profiles_for_pubkeys(
    state: &RelayAppState,
    pubkeys: &[String],
) -> Result<HashMap<String, AdminProfileSummary>, sqlx::Error> {
    let unique = collect_dedup_canonical_pubkeys(pubkeys);
    if unique.is_empty() {
        return Ok(HashMap::new());
    }
    let now = state.clock.now_unix();
    let rows: Vec<RelayRow> = match &state.pool {
        RelayDbPool::Sqlite(sqlite_pool) => {
            let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
                "SELECT pubkey, content \
                 FROM ( \
                     SELECT pubkey, content, \
                            ROW_NUMBER() OVER (PARTITION BY pubkey ORDER BY created_at DESC, id ASC) AS rn \
                     FROM nostr_events \
                     WHERE kind = 0 \
                       AND (expiration_unix IS NULL OR expiration_unix > ",
            );
            qb.push_bind(now);
            qb.push(") AND pubkey IN (");
            let mut sep = qb.separated(", ");
            for &pk in &unique {
                sep.push_bind(pk);
            }
            qb.push(")) AS latest_kind0 WHERE rn = 1");
            let raw_rows = qb.build().fetch_all(sqlite_pool).await?;
            raw_rows.into_iter().map(RelayRow::Sqlite).collect()
        }
        RelayDbPool::Postgres(pg_pool) => {
            let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                "SELECT pubkey, content \
                 FROM ( \
                     SELECT pubkey, content, \
                            ROW_NUMBER() OVER (PARTITION BY pubkey ORDER BY created_at DESC, id ASC) AS rn \
                     FROM nostr_events \
                     WHERE kind = 0 \
                       AND (expiration_unix IS NULL OR expiration_unix > ",
            );
            qb.push_bind(now);
            qb.push(") AND pubkey IN (");
            let mut sep = qb.separated(", ");
            for &pk in &unique {
                sep.push_bind(pk);
            }
            qb.push(")) AS latest_kind0 WHERE rn = 1");
            let raw_rows = qb.build().fetch_all(pg_pool).await?;
            raw_rows.into_iter().map(RelayRow::Postgres).collect()
        }
    };

    let mut out = HashMap::with_capacity(unique.len());
    for row in rows {
        let (Ok(pubkey), Ok(content)) = (
            row.try_get_string("pubkey"),
            row.try_get_string("content"),
        ) else {
            continue;
        };
        out.entry(pubkey)
            .or_insert_with(|| parse_kind0_profile_summary(&content, &state.blossom_host));
    }
    Ok(out)
}

/// Batch-loads active community handles (`status = 'active'`, preferring `profile_slot = 'personal'`
/// over `'shop'`) for up to `500` deduplicated canonical 64-lower-hex pubkeys in ONE parameterized
/// query on BOTH SQLite and PostgreSQL (`ADR-0006` §16.1 #1).
pub(super) async fn load_admin_handles_for_pubkeys(
    state: &RelayAppState,
    pubkeys: &[String],
) -> Result<HashMap<String, String>, sqlx::Error> {
    let unique = collect_dedup_canonical_pubkeys(pubkeys);
    if unique.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<RelayRow> = match &state.pool {
        RelayDbPool::Sqlite(sqlite_pool) => {
            let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
                "SELECT pubkey_hex64, handle_normalized \
                 FROM community_handles \
                 WHERE status = 'active' AND pubkey_hex64 IN (",
            );
            let mut sep = qb.separated(", ");
            for &pk in &unique {
                sep.push_bind(pk);
            }
            qb.push(
                ") ORDER BY CASE WHEN profile_slot = 'personal' THEN 0 ELSE 1 END ASC, \
                            handle_normalized ASC",
            );
            let raw_rows = qb.build().fetch_all(sqlite_pool).await?;
            raw_rows.into_iter().map(RelayRow::Sqlite).collect()
        }
        RelayDbPool::Postgres(pg_pool) => {
            let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                "SELECT pubkey_hex64, handle_normalized \
                 FROM community_handles \
                 WHERE status = 'active' AND pubkey_hex64 IN (",
            );
            let mut sep = qb.separated(", ");
            for &pk in &unique {
                sep.push_bind(pk);
            }
            qb.push(
                ") ORDER BY CASE WHEN profile_slot = 'personal' THEN 0 ELSE 1 END ASC, \
                            handle_normalized ASC",
            );
            let raw_rows = qb.build().fetch_all(pg_pool).await?;
            raw_rows.into_iter().map(RelayRow::Postgres).collect()
        }
    };

    let mut out = HashMap::with_capacity(unique.len());
    for row in rows {
        let (Ok(pubkey), Ok(handle)) = (
            row.try_get_string("pubkey_hex64"),
            row.try_get_string("handle_normalized"),
        ) else {
            continue;
        };
        out.entry(pubkey).or_insert(handle);
    }
    Ok(out)
}

/// `GET /api/v1/admin/avatars/{pubkey}` — Same-Origin Community Blossom Avatar Proxy (`ADR-0006` §16.2).
///
/// Enforces:
/// - `reject_non_empty_query` (`400 ADMIN_QUERY_PARAMS_FORBIDDEN`)
/// - Canonical 64-lower-hex `{pubkey}` (`400 ADMIN_INVALID_PUBKEY`)
/// - `authenticate_admin_read` (Bearer RAM session or fresh single-use `NIP-98` `GET`, CSRF check, live DB RBAC)
/// - RBAC Isolation: `members_read` (`Owner | BoardAdmin | Moderator`) or `caller.pubkey == target_pubkey`
///   for any admitted community member; `Educator` strictly own pubkey or active non-banned `VerifiedMerchant`;
///   uniform `404 ADMIN_AVATAR_NOT_FOUND` for all unauthorized/non-member/missing/ineligible targets
/// - `blossom_blobs` gates: `storage_class IN ('A', 'B-1')` (NEVER `'B-2'`), `scan_status = 'CLEAN'`,
///   not in `blossom_denylist`, not in `backup_tombstone_ledger`, `sha256_hex(&payload) == expected_sha256`,
///   and magic-byte MIME strictly `image/jpeg | image/png | image/webp`
/// - Exact 6 security headers (`Content-Type`, `X-Content-Type-Options`, `Cross-Origin-Resource-Policy`,
///   `Cache-Control`, `Content-Security-Policy`, `Content-Disposition`).
pub(super) async fn admin_avatar_get_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(target_pubkey): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if !is_canonical_hex64(&target_pubkey) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PUBKEY");
    }

    let path = format!("/api/v1/admin/avatars/{target_pubkey}");
    let admin = match authenticate_admin_read(&state, &headers, &path).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    // 1. Target must be an admitted community member (uniform 404 prevents enumeration)
    let target_member_row = match state
        .pool
        .fetch_optional(
            "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&target_pubkey)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND"),
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    // 2. Fail-closed RBAC isolation (`ADR-0006` §16.2 #2)
    let allowed_any_member = admin.capabilities.members_read || admin.pubkey == target_pubkey;
    if !allowed_any_member {
        if !admin.capabilities.merchants_read {
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
        }
        let is_banned = target_member_row.try_get_i32("is_banned").unwrap_or(1) != 0;
        let target_roles: Vec<CommunityRole> = target_member_row
            .try_get_string("roles_json")
            .ok()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default();
        if is_banned || !target_roles.contains(&CommunityRole::VerifiedMerchant) {
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
        }
    }

    // 3. Resolve latest non-expired `kind:0` pinned community Blossom avatar SHA-256
    let now = state.clock.now_unix();
    let kind0_row = match state
        .pool
        .fetch_optional(
            "SELECT content \
             FROM nostr_events \
             WHERE pubkey = ?1 \
               AND kind = 0 \
               AND (expiration_unix IS NULL OR expiration_unix > ?2) \
             ORDER BY created_at DESC, id ASC \
             LIMIT 1",
            &[BindParam::Text(&target_pubkey), BindParam::I64(now)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND"),
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let Ok(kind0_content) = kind0_row.try_get_string("content") else {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    };
    let Some(expected_sha256) =
        parse_kind0_profile_summary(&kind0_content, &state.blossom_host).avatar_sha256
    else {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    };

    // 4. Reject denylisted or tombstoned blobs uniformly with 404
    let denylisted = match state
        .pool
        .fetch_optional(
            "SELECT 1 FROM blossom_denylist WHERE lower(sha256) = ?1 LIMIT 1",
            &[BindParam::Text(&expected_sha256)],
        )
        .await
    {
        Ok(opt) => opt.is_some(),
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    if denylisted {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    }

    let tombstoned = match is_tombstoned(
        &state.pool,
        TombstoneArtifactType::Blob,
        &expected_sha256,
        "admin-avatar-get-tombstone",
    )
    .await
    {
        Ok(t) => t,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    if tombstoned {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    }

    // 5. Load blob enforcing storage_class IN ('A', 'B-1') (NEVER 'B-2'), scan_status = 'CLEAN',
    //    re-verified SHA-256 integrity, and magic-byte image MIME allowlist
    let blob_row = match state
        .pool
        .fetch_optional(
            "SELECT storage_class, scan_status, payload \
             FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
            &[BindParam::Text(&expected_sha256)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND"),
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let (Ok(storage_class), Ok(scan_status), Ok(payload)) = (
        blob_row.try_get_string("storage_class"),
        blob_row.try_get_string("scan_status"),
        blob_row.try_get_bytes("payload"),
    ) else {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };

    if !matches!(storage_class.as_str(), "A" | "B-1") || scan_status != "CLEAN" {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    }
    if payload.is_empty() || payload.len() > ADMIN_AVATAR_MAX_BYTES {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    }
    if sha256_hex(&payload) != expected_sha256 {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    }
    let Some(magic_mime) = detect_avatar_magic_mime(&payload) else {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_AVATAR_NOT_FOUND");
    };

    // 6. Emit exact 6 security headers (`ADR-0006` §16.2 #4)
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(magic_mime));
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
    resp_headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );

    (StatusCode::OK, resp_headers, payload).into_response()
}
