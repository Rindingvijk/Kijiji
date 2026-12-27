//! Tier-1 Admin Dashboard Slice 3 — Community Profile, Live NIP-11 Overlay & CSP-Safe Media Upload
//! (`services/relay-server/src/admin_api/profile.rs`, `ADR-0006` §15.2 Amendment 8).
//!
//! - `GET /api/v1/admin/profile`: `Owner | BoardAdmin | Moderator | Educator` read.
//! - `PUT /api/v1/admin/profile`: `Owner | BoardAdmin` ONLY; validates Zero-GPS, HTML/script,
//!   BCP-47 language, 3..=4-char uppercase currency, `1..=20` unique `market_categories` via
//!   `validate_community_market_categories`, pinned Blossom avatar/banner URLs, upserts singleton
//!   `community_profile_config (id = 1)`, appends `ADMIN_PROFILE_UPDATED`, updates live
//!   `EffectiveCommunityProfileConfig` for `GET /` NIP-11, and refreshes active member WS ACLs
//!   for `tourist_can_post_general`.
//! - `POST /api/v1/admin/profile/media-upload`: `Owner | BoardAdmin` ONLY; route-scoped `2 MiB`
//!   body cap; raw `image/jpeg|image/png|image/webp`; `strip_image_metadata_strict`; Class `A` `CLEAN`;
//!   `ADMIN_PROFILE_MEDIA_UPLOADED`.
//! - `GET /api/v1/admin/profile/media/{sha256}`: `Owner | BoardAdmin | Moderator | Educator`;
//!   Class `A` `CLEAN` only with `Cache-Control: private, no-store`,
//!   `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff`.

use super::{
    admin_json_err, admin_json_ok, authenticate_admin_mutation, authenticate_admin_read,
    classroom::{canonicalize_pinned_classroom_cover_url, parse_allowed_cover_mime},
    reject_non_empty_query, verify_admin_csrf_headers, AdminAuthMethod, MODULE_BOUNDARY,
};
use crate::{
    admission::append_audit_log_in_tx,
    db::{BindParam, RelayDbTx, RelayRow},
    startup_preflight::RelayServerConfig,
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
use core_protocol_engine::{
    classroom::reject_raw_html_or_script,
    commerce::{default_market_listing_categories, validate_community_market_categories},
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    moderation_and_blossom::sha256_hex,
};
use core_redaction::contains_gps_pattern;
use core_types::ErrorCode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Route-scoped body size ceiling for Community Profile avatar/banner uploads (`2 MiB`, `ADR-0006` §15.2 #3).
pub const ADMIN_PROFILE_MEDIA_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Live community profile configuration hydrated from `community_profile_config (id = 1)` on boot
/// (falling back to `RelayServerConfig` defaults) and updated atomically on profile/policy/pin writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveCommunityProfileConfig {
    pub display_name: String,
    pub description: String,
    pub welcome_message: String,
    pub contact: String,
    pub default_language: String,
    pub default_currency: String,
    pub tourist_can_post_general: bool,
    pub market_categories: Vec<String>,
    pub avatar_image_url: Option<String>,
    pub banner_image_url: Option<String>,
    pub pinned_announcement_ids: Vec<String>,
    pub updated_by_pubkey: Option<String>,
    pub updated_at_unix: Option<i64>,
}

impl EffectiveCommunityProfileConfig {
    #[must_use]
    pub fn from_config_fallback(config: &RelayServerConfig) -> Self {
        let default_language = config
            .directory_card
            .supported_languages
            .first()
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "en".to_string());
        Self {
            display_name: config.directory_card.name.clone(),
            description: config.directory_card.welcome_summary.clone(),
            welcome_message: config.directory_card.welcome_summary.clone(),
            contact: String::new(),
            default_language,
            default_currency: config.directory_card.local_currency.clone(),
            tourist_can_post_general: false,
            market_categories: default_market_listing_categories(),
            avatar_image_url: None,
            banner_image_url: None,
            pinned_announcement_ids: Vec::new(),
            updated_by_pubkey: None,
            updated_at_unix: None,
        }
    }

    pub(crate) fn from_db_row(
        row: &RelayRow,
        fallback: &Self,
        active_blossom_host: &str,
    ) -> Option<Self> {
        let display_name = row.try_get_string("display_name").ok()?;
        if display_name.is_empty() || display_name.chars().count() > 64 {
            return None;
        }
        let description = row.try_get_string("description").ok()?;
        let welcome_message = row.try_get_string("welcome_message").ok()?;
        let contact = row.try_get_string("contact").ok()?;
        let default_language = row.try_get_string("default_language").ok()?;
        let default_currency = row.try_get_string("default_currency").ok()?;
        let tourist_can_post_general = row.try_get_i32("tourist_can_post_general").ok()? != 0;
        let market_categories_json = row.try_get_string("market_categories_json").ok()?;
        let raw_cats: Vec<String> = serde_json::from_str(&market_categories_json).unwrap_or_default();
        let market_categories = validate_community_market_categories(&raw_cats, "profile-boot")
            .unwrap_or_else(|_| fallback.market_categories.clone());

        let avatar_image_url = row
            .try_get_opt_string("avatar_image_url")
            .ok()
            .flatten()
            .and_then(|u| canonicalize_pinned_classroom_cover_url(&u, active_blossom_host));
        let banner_image_url = row
            .try_get_opt_string("banner_image_url")
            .ok()
            .flatten()
            .and_then(|u| canonicalize_pinned_classroom_cover_url(&u, active_blossom_host));

        let pinned_json = row.try_get_string("pinned_announcement_ids_json").ok()?;
        let raw_pins: Vec<String> = serde_json::from_str(&pinned_json).unwrap_or_default();
        let mut pinned_announcement_ids = Vec::with_capacity(2);
        for id in raw_pins {
            if is_canonical_hex64(&id)
                && !pinned_announcement_ids.contains(&id)
                && pinned_announcement_ids.len() < 2
            {
                pinned_announcement_ids.push(id);
            }
        }

        let updated_by_pubkey = row
            .try_get_string("updated_by_pubkey")
            .ok()
            .filter(|pk| is_canonical_hex64(pk));
        let updated_at_unix = row.try_get_i64("updated_at_unix").ok();

        Some(Self {
            display_name,
            description,
            welcome_message,
            contact,
            default_language,
            default_currency,
            tourist_can_post_general,
            market_categories,
            avatar_image_url,
            banner_image_url,
            pinned_announcement_ids,
            updated_by_pubkey,
            updated_at_unix,
        })
    }

    /// Produces a single-line `<= 280`-char `directory_card.welcome_summary` guaranteed to satisfy
    /// `core_protocol_engine::directory_and_gps::validate_directory_card` without failing closed.
    #[must_use]
    pub fn directory_card_welcome_summary(&self, fallback_summary: &str) -> String {
        let candidate = if !self.welcome_message.trim().is_empty() {
            self.welcome_message.as_str()
        } else if !self.description.trim().is_empty() {
            self.description.as_str()
        } else {
            fallback_summary
        };
        let single_line: String = candidate
            .chars()
            .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
            .collect();
        let trimmed = single_line.trim();
        if trimmed.is_empty() {
            return fallback_summary.to_string();
        }
        trimmed.chars().take(280).collect()
    }
}

/// Sanitizes an admin moderation reason string into a compact uppercase audit token suffixed
/// with the caller's authentication provenance (`AUTH_METHOD_NIP07` or `AUTH_METHOD_QR_APP`).
pub(super) fn sanitize_audit_reason(raw: &str, auth_method: AdminAuthMethod) -> String {
    let token: String = raw
        .trim()
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    let compact = token.trim_matches('_');
    let prefix = if compact.is_empty() {
        "ADMIN_ACTION"
    } else {
        compact
    };
    format!("{prefix}:{}", auth_method.audit_suffix())
}

/// Validates a plain-text profile or moderation field against length, control/BiDi,
/// raw HTML/script (`<`/`>`), and Zero-GPS invariants (`ADR-0006` §15.2 #2).
pub(crate) fn validate_profile_text_field(
    raw: &str,
    min_chars: usize,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<String, (StatusCode, &'static str)> {
    let trimmed = raw.trim();
    let char_count = trimmed.chars().count();
    if char_count < min_chars || char_count > max_chars {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_PROFILE_INVALID_FIELD"));
    }
    if has_forbidden_control_or_bidi(trimmed, allow_newlines) {
        return Err((StatusCode::BAD_REQUEST, "ADMIN_PROFILE_INVALID_FIELD"));
    }
    if trimmed.contains('<') || trimmed.contains('>') {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
        ));
    }
    if reject_raw_html_or_script(trimmed, "admin-profile-text").is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
        ));
    }
    if contains_gps_pattern(&trimmed.to_ascii_lowercase()) {
        return Err((StatusCode::BAD_REQUEST, ErrorCode::ZeroGpsViolation.as_str()));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_bcp47_language_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if !(2..=16).contains(&bytes.len()) {
        return None;
    }
    if !bytes[0].is_ascii_alphabetic()
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || trimmed.contains("--")
    {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub(crate) fn validate_currency_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if !(3..=4).contains(&bytes.len()) {
        return None;
    }
    if !bytes.iter().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    Some(trimmed.to_string())
}

fn validate_optional_pinned_media_url(
    raw: Option<&str>,
    active_blossom_host: &str,
) -> Result<Option<String>, (StatusCode, &'static str)> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    canonicalize_pinned_classroom_cover_url(trimmed, active_blossom_host)
        .map(Some)
        .ok_or((StatusCode::BAD_REQUEST, ErrorCode::BlossomOriginInsecure.as_str()))
}

/// Upserts singleton `community_profile_config (id = 1)` inside an active write transaction.
pub(super) async fn upsert_community_profile_config_in_tx(
    tx: &mut RelayDbTx<'_>,
    profile: &EffectiveCommunityProfileConfig,
    updated_by_pubkey: &str,
    now_unix: i64,
) -> Result<(), sqlx::Error> {
    let market_categories_json =
        serde_json::to_string(&profile.market_categories).unwrap_or_else(|_| "[]".to_string());
    let pinned_json =
        serde_json::to_string(&profile.pinned_announcement_ids).unwrap_or_else(|_| "[]".to_string());

    tx.execute(
        "INSERT INTO community_profile_config \
         (id, display_name, description, welcome_message, contact, default_language, \
          default_currency, tourist_can_post_general, market_categories_json, \
          avatar_image_url, banner_image_url, pinned_announcement_ids_json, \
          updated_by_pubkey, updated_at_unix) \
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
         ON CONFLICT (id) DO UPDATE SET \
         display_name = excluded.display_name, \
         description = excluded.description, \
         welcome_message = excluded.welcome_message, \
         contact = excluded.contact, \
         default_language = excluded.default_language, \
         default_currency = excluded.default_currency, \
         tourist_can_post_general = excluded.tourist_can_post_general, \
         market_categories_json = excluded.market_categories_json, \
         avatar_image_url = excluded.avatar_image_url, \
         banner_image_url = excluded.banner_image_url, \
         pinned_announcement_ids_json = excluded.pinned_announcement_ids_json, \
         updated_by_pubkey = excluded.updated_by_pubkey, \
         updated_at_unix = excluded.updated_at_unix",
        &[
            BindParam::Text(&profile.display_name),
            BindParam::Text(&profile.description),
            BindParam::Text(&profile.welcome_message),
            BindParam::Text(&profile.contact),
            BindParam::Text(&profile.default_language),
            BindParam::Text(&profile.default_currency),
            BindParam::I32(i32::from(profile.tourist_can_post_general)),
            BindParam::Text(&market_categories_json),
            BindParam::OptText(profile.avatar_image_url.as_deref()),
            BindParam::OptText(profile.banner_image_url.as_deref()),
            BindParam::Text(&pinned_json),
            BindParam::Text(updated_by_pubkey),
            BindParam::I64(now_unix),
        ],
    )
    .await?;
    Ok(())
}

/// `GET /api/v1/admin/profile` (`Owner | BoardAdmin | Moderator | Educator`; `ADR-0006` §15.2 #1).
pub(super) async fn admin_profile_get_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/profile").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.profile_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }
    let profile = state.effective_community_profile_snapshot();
    admin_json_ok(StatusCode::OK, &profile)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminProfilePutRequest {
    display_name: String,
    description: String,
    welcome_message: String,
    contact: String,
    default_language: String,
    default_currency: String,
    tourist_can_post_general: bool,
    market_categories: Vec<String>,
    #[serde(default)]
    avatar_image_url: Option<String>,
    #[serde(default)]
    banner_image_url: Option<String>,
}

/// `PUT /api/v1/admin/profile` (`Owner | BoardAdmin` ONLY; `<= 16 KiB`; `ADR-0006` §15.2 #2).
pub(super) async fn admin_profile_put_handler(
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
        "/api/v1/admin/profile",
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

    let Ok(req) = serde_json::from_slice::<AdminProfilePutRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };

    let display_name = match validate_profile_text_field(&req.display_name, 1, 64, false) {
        Ok(v) => v,
        Err((st, code)) => return admin_json_err(st, code),
    };
    let description = match validate_profile_text_field(&req.description, 0, 500, true) {
        Ok(v) => v,
        Err((st, code)) => return admin_json_err(st, code),
    };
    let welcome_message = match validate_profile_text_field(&req.welcome_message, 0, 500, true) {
        Ok(v) => v,
        Err((st, code)) => return admin_json_err(st, code),
    };
    let contact = match validate_profile_text_field(&req.contact, 0, 128, false) {
        Ok(v) => v,
        Err((st, code)) => return admin_json_err(st, code),
    };
    let Some(default_language) = validate_bcp47_language_tag(&req.default_language) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_PROFILE_INVALID_LANGUAGE");
    };
    let Some(default_currency) = validate_currency_code(&req.default_currency) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_PROFILE_INVALID_CURRENCY");
    };
    let market_categories =
        match validate_community_market_categories(&req.market_categories, "admin-profile-put") {
            Ok(cats) => cats,
            Err(_) => {
                return admin_json_err(
                    StatusCode::BAD_REQUEST,
                    "ADMIN_PROFILE_INVALID_MARKET_CATEGORIES",
                );
            }
        };
    let avatar_image_url =
        match validate_optional_pinned_media_url(req.avatar_image_url.as_deref(), &state.blossom_host)
        {
            Ok(u) => u,
            Err((st, code)) => return admin_json_err(st, code),
        };
    let banner_image_url =
        match validate_optional_pinned_media_url(req.banner_image_url.as_deref(), &state.blossom_host)
        {
            Ok(u) => u,
            Err((st, code)) => return admin_json_err(st, code),
        };

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let current = state.effective_community_profile_snapshot();
    let next_profile = EffectiveCommunityProfileConfig {
        display_name,
        description,
        welcome_message,
        contact,
        default_language,
        default_currency,
        tourist_can_post_general: req.tourist_can_post_general,
        market_categories,
        avatar_image_url,
        banner_image_url,
        pinned_announcement_ids: current.pinned_announcement_ids,
        updated_by_pubkey: Some(admin.pubkey.clone()),
        updated_at_unix: Some(now),
    };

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

    let reason_code = format!("PROFILE_UPDATED:{}", admin.auth_method.audit_suffix());
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_PROFILE_UPDATED",
        "community_profile_config:1",
        &reason_code,
        now,
        "admin-profile-put",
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

    state.set_effective_community_profile(next_profile.clone());
    if state
        .refresh_community_groups_and_member_acls_locked("admin-profile-put")
        .await
        .is_err()
    {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(StatusCode::OK, &next_profile)
}

/// `POST /api/v1/admin/profile/media-upload` (`Owner | BoardAdmin` ONLY; `FF_BLOSSOM_UPLOADS_ENABLED`;
/// route-scoped `<= 2 MiB`; raw `image/jpeg|image/png|image/webp`; `ADR-0006` §15.2 #3).
pub(super) async fn admin_profile_media_upload_handler(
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
    if body.len() > ADMIN_PROFILE_MEDIA_MAX_BYTES {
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
        "/api/v1/admin/profile/media-upload",
        body_sha.as_deref(),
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
    if body.is_empty() {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }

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

    let sanitized =
        match strip_image_metadata_strict(&body, canonical_mime, "admin-profile-media-upload") {
            Ok(res) => res,
            Err(err) => {
                state.metrics.record_error(MODULE_BOUNDARY, err.code);
                return admin_json_err(StatusCode::BAD_REQUEST, err.code.as_str());
            }
        };
    if sanitized.bytes.is_empty() || sanitized.bytes.len() > ADMIN_PROFILE_MEDIA_MAX_BYTES {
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
        .check_blossom_disk_headroom(size_u64, "admin-profile-media-headroom")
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
        "admin-profile-media-tombstone",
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

    let target_ref = format!("profile:media:{sha256}");
    let reason_code = format!(
        "{}:{}",
        if rows_affected == 0 {
            "MEDIA_REUSED"
        } else {
            "MEDIA_UPLOADED"
        },
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_PROFILE_MEDIA_UPLOADED",
        &target_ref,
        &reason_code,
        now,
        "admin-profile-media-upload",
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

/// `GET /api/v1/admin/profile/media/{sha256}` (`Owner | BoardAdmin | Moderator | Educator`; `ADR-0006` §15.2 #4).
/// Serves ONLY Class `A` `CLEAN` non-denylisted/non-tombstoned `image/jpeg|image/png|image/webp` blobs.
pub(super) async fn admin_profile_media_get_handler(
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
    let path = format!("/api/v1/admin/profile/media/{sha256}");
    let admin = match authenticate_admin_read(&state, &headers, &path).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.profile_read {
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
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_PROFILE_MEDIA_NOT_FOUND");
    }

    let tombstoned = match is_tombstoned(
        &state.pool,
        TombstoneArtifactType::Blob,
        &sha256,
        "admin-profile-media-get-tombstone",
    )
    .await
    {
        Ok(t) => t,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    if tombstoned {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_PROFILE_MEDIA_NOT_FOUND");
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
        Ok(None) => return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_PROFILE_MEDIA_NOT_FOUND"),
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
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_PROFILE_MEDIA_NOT_FOUND");
    };
    if storage_class != "A" || scan_status != "CLEAN" {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_PROFILE_MEDIA_NOT_FOUND");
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
