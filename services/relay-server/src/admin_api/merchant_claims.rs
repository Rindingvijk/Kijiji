//! Tier-1 Admin Merchant Shop-Linked Invites & Verification Claim Review Endpoints
//! (`services/relay-server/src/admin_api/merchant_claims.rs`, `ADR-0007` §10 Amendment 2).
//!
//! Strictly gated to active non-banned `Owner` | `BoardAdmin` (`Moderator` & `Educator` DENIED `403`).
//! Enforces `FF_ADMIN_API_WRITES_ENABLED`, zero query params, `Origin` + `Sec-Fetch-Site: same-origin`,
//! dual `NIP-98` or QR `Bearer + X-Kijiji-Csrf`, zero coordinate clamping (`400 MAP_TILE_OUT_OF_BOUNDS`),
//! atomic `audit_log_write_lock` transactions, and hash-chained `moderation_audit_log`.

use super::{
    admin_json_err, admin_json_ok, authenticate_admin_mutation, authenticate_admin_read,
    avatars::{load_admin_handles_for_pubkeys, load_admin_profiles_for_pubkeys},
    MODULE_BOUNDARY,
};
use crate::{
    admission::{
        append_audit_log_in_tx, issue_shop_linked_invite_in_tx, merge_admitted_roles,
        ShopInviteLinkParams, DEFAULT_ADMISSION_INVITE_TTL_SECONDS,
        MAX_ADMISSION_INVITE_TTL_SECONDS, MIN_ADMISSION_INVITE_TTL_SECONDS,
    },
    db::BindParam,
    map_merchants::{
        decode_merchant_claim_row, validate_plain_text_field, validate_shop_category,
        MerchantVerificationClaimDto,
    },
    ws_transport::RelayAppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
};
use core_protocol_engine::moderation_and_blossom::sha256_hex;
use core_types::{CommunityRole, ErrorCode};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

fn is_valid_claim_id(claim_id: &str) -> bool {
    let Some(hex_part) = claim_id.strip_prefix("mcl_") else {
        return false;
    };
    hex_part.len() == 24
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCreateShopInviteRequest {
    #[serde(default)]
    osm_node_id: Option<i64>,
    shop_name: String,
    #[serde(default)]
    shop_category: Option<String>,
    public_shop_lat_e5: i32,
    public_shop_lon_e5: i32,
    landmark_label: String,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

/// `POST /api/v1/admin/merchants/shop-invite` (`Owner`/`BoardAdmin` ONLY; `ADR-0007` §10.2).
/// Issues a single-use (`max_uses = 1`, `target_role = 'verified_merchant'`) invite bound to shop
/// storefront metadata inside ONE atomic transaction with `ADMIN_SHOP_INVITE_ISSUED` audit entry.
pub(super) async fn admin_merchant_shop_invite_handler(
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
        "/api/v1/admin/merchants/shop-invite",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.merchants_write || !admin.capabilities.invites_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminCreateShopInviteRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_PAYLOAD");
    };

    let effective = state.effective_map_config_snapshot();
    let Some(bbox) = effective.bbox else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    };
    if !bbox.contains_e5(req.public_shop_lat_e5, req.public_shop_lon_e5) {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    }

    let Some(shop_name) = validate_plain_text_field(&req.shop_name, 1, 64, true) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_NAME");
    };
    let Some(shop_category) = validate_shop_category(req.shop_category.as_deref()) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_CATEGORY");
    };
    let Some(landmark_label) = validate_plain_text_field(&req.landmark_label, 1, 96, true) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_LABEL");
    };
    if let Some(nid) = req.osm_node_id {
        if nid <= 0 {
            return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_OSM_NODE_ID");
        }
    }

    let ttl_seconds = req
        .ttl_seconds
        .unwrap_or(DEFAULT_ADMISSION_INVITE_TTL_SECONDS);
    if !(MIN_ADMISSION_INVITE_TTL_SECONDS..=MAX_ADMISSION_INVITE_TTL_SECONDS)
        .contains(&ttl_seconds)
    {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMISSION_INVITE_MALFORMED");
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

    let shop_params = ShopInviteLinkParams {
        osm_node_id: req.osm_node_id,
        shop_name: &shop_name,
        shop_category: &shop_category,
        public_shop_lat_e5: req.public_shop_lat_e5,
        public_shop_lon_e5: req.public_shop_lon_e5,
        landmark_label: &landmark_label,
    };
    let reason_code = format!(
        "ADMIN_SHOP_INVITE_ISSUED:{}",
        admin.auth_method.audit_suffix()
    );
    let issued = match issue_shop_linked_invite_in_tx(
        &mut tx,
        &admin.pubkey,
        &state.relay_host,
        ttl_seconds,
        &shop_params,
        &reason_code,
        now,
        state.entropy.as_ref(),
        "admin-shop-invite-create",
    )
    .await
    {
        Ok(out) => out,
        Err(err) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            state.metrics.record_error(MODULE_BOUNDARY, err.code);
            let status = match err.code {
                ErrorCode::MerchantShopAlreadyClaimed => StatusCode::CONFLICT,
                ErrorCode::AdmissionInviteMalformed => StatusCode::BAD_REQUEST,
                ErrorCode::RelayRateLimited => StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::RelayMembershipDenied | ErrorCode::RelayChannelAclDenied => {
                    StatusCode::FORBIDDEN
                }
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            return admin_json_err(status, err.code.as_str());
        }
    };

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    let resp = admin_json_ok(
        StatusCode::CREATED,
        &serde_json::json!({
            "invite_code": issued.invite_code.as_str(),
            "invite_uri": issued.invite_uri.as_str(),
            "code_sha256": issued.code_sha256.as_str(),
            "osm_node_id": req.osm_node_id,
            "shop_name": shop_name,
            "expires_at_unix": issued.expires_at_unix,
        }),
    );
    drop(issued);
    resp
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminMerchantClaimItemDto {
    claim_id: String,
    claimant_pubkey: String,
    osm_node_id: Option<i64>,
    requested_shop_name: String,
    requested_category: String,
    requested_landmark: String,
    requested_lat_e5: Option<i32>,
    requested_lon_e5: Option<i32>,
    steward_note: String,
    status: String,
    reviewed_by_pubkey: Option<String>,
    review_reason: String,
    created_at_unix: i64,
    updated_at_unix: i64,
    #[serde(default)]
    claimant_display_name: Option<String>,
    #[serde(default)]
    claimant_nip05: Option<String>,
    #[serde(default)]
    claimant_avatar_sha256: Option<String>,
    #[serde(default)]
    reviewed_by_display_name: Option<String>,
    #[serde(default)]
    reviewed_by_handle: Option<String>,
    #[serde(default)]
    reviewed_by_avatar_sha256: Option<String>,
}

/// `GET /api/v1/admin/merchants/claims` (`Owner`/`BoardAdmin` ONLY; `ADR-0007` §10.3, `ADR-0006` §16.1).
/// Returns up to 200 merchant verification claims ordered `pending` first (`created_at_unix ASC`),
/// then recently reviewed (`updated_at_unix DESC`), enriched with `kind:0` profile & handle batch data.
pub(super) async fn admin_merchant_claims_list_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin =
        match authenticate_admin_read(&state, &headers, "/api/v1/admin/merchants/claims").await {
            Ok(a) => a,
            Err(resp) => return resp,
        };
    if !admin.capabilities.merchants_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let rows = match state
        .pool
        .fetch_all(
            "SELECT claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                    requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                    reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix \
             FROM merchant_verification_claims \
             ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END ASC, \
                      CASE WHEN status = 'pending' THEN created_at_unix ELSE 0 END ASC, \
                      updated_at_unix DESC \
             LIMIT 200",
            &[],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let raw_claims: Vec<MerchantVerificationClaimDto> =
        rows.iter().filter_map(decode_merchant_claim_row).collect();

    let mut profile_pubkeys: Vec<String> = Vec::with_capacity(raw_claims.len() * 2);
    let mut reviewer_pubkeys: Vec<String> = Vec::with_capacity(raw_claims.len());
    for c in &raw_claims {
        profile_pubkeys.push(c.claimant_pubkey.clone());
        if let Some(ref rev_pk) = c.reviewed_by_pubkey {
            profile_pubkeys.push(rev_pk.clone());
            reviewer_pubkeys.push(rev_pk.clone());
        }
    }

    let profiles = match load_admin_profiles_for_pubkeys(&state, &profile_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let reviewer_handles = match load_admin_handles_for_pubkeys(&state, &reviewer_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let claims: Vec<AdminMerchantClaimItemDto> = raw_claims
        .into_iter()
        .map(|c| {
            let claimant_prof = profiles.get(&c.claimant_pubkey);
            let reviewer_prof = c
                .reviewed_by_pubkey
                .as_deref()
                .and_then(|pk| profiles.get(pk));
            let reviewed_by_handle = c
                .reviewed_by_pubkey
                .as_deref()
                .and_then(|pk| reviewer_handles.get(pk))
                .cloned();
            AdminMerchantClaimItemDto {
                claim_id: c.claim_id,
                claimant_pubkey: c.claimant_pubkey,
                osm_node_id: c.osm_node_id,
                requested_shop_name: c.requested_shop_name,
                requested_category: c.requested_category,
                requested_landmark: c.requested_landmark,
                requested_lat_e5: c.requested_lat_e5,
                requested_lon_e5: c.requested_lon_e5,
                steward_note: c.steward_note,
                status: c.status,
                reviewed_by_pubkey: c.reviewed_by_pubkey,
                review_reason: c.review_reason,
                created_at_unix: c.created_at_unix,
                updated_at_unix: c.updated_at_unix,
                claimant_display_name: claimant_prof.and_then(|p| p.display_name.clone()),
                claimant_nip05: claimant_prof.and_then(|p| p.nip05.clone()),
                claimant_avatar_sha256: claimant_prof.and_then(|p| p.avatar_sha256.clone()),
                reviewed_by_display_name: reviewer_prof.and_then(|p| p.display_name.clone()),
                reviewed_by_handle,
                reviewed_by_avatar_sha256: reviewer_prof.and_then(|p| p.avatar_sha256.clone()),
            }
        })
        .collect();

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "claims": claims }))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminApproveMerchantClaimRequest {
    #[serde(default)]
    public_shop_lat_e5: Option<i32>,
    #[serde(default)]
    public_shop_lon_e5: Option<i32>,
    #[serde(default)]
    shop_name: Option<String>,
    #[serde(default)]
    shop_category: Option<String>,
    #[serde(default)]
    landmark_label: Option<String>,
    #[serde(default)]
    review_reason: Option<String>,
}

/// `POST /api/v1/admin/merchants/claims/{claim_id}/approve` (`Owner`/`BoardAdmin` ONLY; `ADR-0007` §10.3).
/// Atomically verifies standing & unclaimed `osm_node_id`, merges `verified_merchant` role, upserts
/// `verified_merchant_storefronts` (`publish_public_pin = 1`), approves claim, auto-rejects competing
/// `pending` claims for the same `osm_node_id`, commits `MERCHANT_CLAIM_APPROVED` audit entry, and
/// updates live WS subscription ACLs.
pub(super) async fn admin_merchant_claim_approve_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(claim_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_valid_claim_id(&claim_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    let path = format!("/api/v1/admin/merchants/claims/{claim_id}/approve");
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
        &path,
        body_sha.as_deref(),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.merchants_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let req = if body.is_empty() {
        AdminApproveMerchantClaimRequest::default()
    } else {
        match serde_json::from_slice::<AdminApproveMerchantClaimRequest>(&body) {
            Ok(parsed) => parsed,
            Err(_) => return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"),
        }
    };

    let final_review_reason = match req.review_reason.as_deref() {
        None => String::new(),
        Some(raw) if raw.trim().is_empty() => String::new(),
        Some(raw) => match validate_plain_text_field(raw, 1, 280, false) {
            Some(clean) => clean,
            None => return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"),
        },
    };

    let effective = state.effective_map_config_snapshot();
    let Some(bbox) = effective.bbox else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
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

    // 1. Load & verify claim is pending
    let claim_row = match tx
        .fetch_optional(
            "SELECT claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                    requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                    reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix \
             FROM merchant_verification_claims WHERE claim_id = ?1 LIMIT 1",
            &[BindParam::Text(&claim_id)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::NOT_FOUND, "MERCHANT_CLAIM_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let Some(mut claim) = decode_merchant_claim_row(&claim_row) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    if claim.status != "pending" {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::CONFLICT, "MERCHANT_CLAIM_NOT_PENDING");
    }

    // 2. Re-verify claimant is active & non-banned in community_members (`409` if banned/missing)
    let member_row = match tx
        .fetch_optional(
            "SELECT roles_json, enrolled_cohorts_json, is_banned FROM community_members \
             WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&claim.claimant_pubkey)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::CONFLICT, "ADMIN_MEMBER_NOT_ACTIVE");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if member_row.try_get_i32("is_banned").unwrap_or(1) != 0 {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::CONFLICT, "ADMIN_MEMBER_NOT_ACTIVE");
    }
    let existing_roles: Vec<CommunityRole> = member_row
        .try_get_string("roles_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let existing_cohorts: Vec<String> = member_row
        .try_get_string("enrolled_cohorts_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();

    // 3. SEC-SF-02: Zero-overwrite check — abort `409 MERCHANT_SHOP_ALREADY_CLAIMED` if:
    //    (a) claimant already owns ANY row in verified_merchant_storefronts, OR
    //    (b) osm_node_id (when Some) is already claimed by ANY merchant.
    let claimant_already_owns_shop = match tx
        .fetch_optional(
            "SELECT 1 FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1 LIMIT 1",
            &[BindParam::Text(&claim.claimant_pubkey)],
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
    if claimant_already_owns_shop {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::MerchantShopAlreadyClaimed);
        return admin_json_err(
            StatusCode::CONFLICT,
            ErrorCode::MerchantShopAlreadyClaimed.as_str(),
        );
    }

    if let Some(nid) = claim.osm_node_id {
        let existing_owner = match tx
            .fetch_optional(
                "SELECT merchant_pubkey FROM verified_merchant_storefronts WHERE osm_node_id = ?1 LIMIT 1",
                &[BindParam::I64(nid)],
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
        if existing_owner.is_some() {
            let _ = tx.rollback().await;
            drop(_write_guard);
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::MerchantShopAlreadyClaimed);
            return admin_json_err(
                StatusCode::CONFLICT,
                ErrorCode::MerchantShopAlreadyClaimed.as_str(),
            );
        }
    }

    // 4. Resolve & validate final bbox coordinates (zero clamping!) and plain-text fields
    let (Some(final_lat_e5), Some(final_lon_e5)) = (
        req.public_shop_lat_e5.or(claim.requested_lat_e5),
        req.public_shop_lon_e5.or(claim.requested_lon_e5),
    ) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    };
    if !bbox.contains_e5(final_lat_e5, final_lon_e5) {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    }

    let raw_shop_name = req
        .shop_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&claim.requested_shop_name);
    let Some(final_shop_name) = validate_plain_text_field(raw_shop_name, 1, 64, true) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_NAME");
    };
    let raw_cat = req
        .shop_category
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&claim.requested_category);
    let Some(final_shop_category) = validate_shop_category(Some(raw_cat)) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_CATEGORY");
    };
    let raw_landmark = req
        .landmark_label
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&claim.requested_landmark);
    let Some(final_landmark) = validate_plain_text_field(raw_landmark, 1, 96, true) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_LABEL");
    };

    // 5. Merge verified_merchant into community_members.roles_json preserving all existing roles
    let merged_roles = merge_admitted_roles(&existing_roles, CommunityRole::VerifiedMerchant);
    let Ok(merged_roles_json) = serde_json::to_string(&merged_roles) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    };
    let updated_member = match tx
        .execute(
            "UPDATE community_members SET roles_json = ?1, updated_at_unix = ?2 \
             WHERE pubkey_hex64 = ?3 AND is_banned = 0",
            &[
                BindParam::Text(&merged_roles_json),
                BindParam::I64(now),
                BindParam::Text(&claim.claimant_pubkey),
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
    if updated_member != 1 {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::CONFLICT, "ADMIN_MEMBER_NOT_ACTIVE");
    }

    // 6. Insert verified_merchant_storefronts (`publish_public_pin = 1`, `osm_node_id`;
    //    plain INSERT enforces zero silent overwrite or osm_node_id detachment, `SEC-SF-02`)
    if let Err(err) = tx
        .execute(
            "INSERT INTO verified_merchant_storefronts \
             (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, \
              landmark_label, shop_name, shop_category, publish_public_pin, osm_node_id, \
              osm_sync_consent, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, 0, ?9)",
            &[
                BindParam::Text(&claim.claimant_pubkey),
                BindParam::Text(&state.config.community_slug),
                BindParam::I32(final_lat_e5),
                BindParam::I32(final_lon_e5),
                BindParam::Text(&final_landmark),
                BindParam::Text(&final_shop_name),
                BindParam::Text(&final_shop_category),
                BindParam::OptI64(claim.osm_node_id),
                BindParam::I64(now),
            ],
        )
        .await
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        let lower = err.to_string().to_ascii_lowercase();
        if lower.contains("unique") || lower.contains("duplicate") || lower.contains("primary key") {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::MerchantShopAlreadyClaimed);
            return admin_json_err(
                StatusCode::CONFLICT,
                ErrorCode::MerchantShopAlreadyClaimed.as_str(),
            );
        }
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    // 7. Mark claim approved
    let approved_rows = match tx
        .execute(
            "UPDATE merchant_verification_claims \
             SET status = 'approved', reviewed_by_pubkey = ?1, review_reason = ?2, updated_at_unix = ?3 \
             WHERE claim_id = ?4 AND status = 'pending'",
            &[
                BindParam::Text(&admin.pubkey),
                BindParam::Text(&final_review_reason),
                BindParam::I64(now),
                BindParam::Text(&claim_id),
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
    if approved_rows != 1 {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::CONFLICT, "MERCHANT_CLAIM_NOT_PENDING");
    }

    // 8. Auto-reject all competing pending claims for the same osm_node_id (`ADR-0007` §10.3)
    let competing_rejected_count = if let Some(nid) = claim.osm_node_id {
        match tx
            .execute(
                "UPDATE merchant_verification_claims \
                 SET status = 'rejected', reviewed_by_pubkey = ?1, \
                     review_reason = 'Already verified to another owner', updated_at_unix = ?2 \
                 WHERE osm_node_id = ?3 AND claim_id != ?4 AND status = 'pending'",
                &[
                    BindParam::Text(&admin.pubkey),
                    BindParam::I64(now),
                    BindParam::I64(nid),
                    BindParam::Text(&claim_id),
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
        }
    } else {
        0
    };

    // 9. Append MERCHANT_CLAIM_APPROVED to hash-chained moderation_audit_log
    let target_ref = format!("merchant_claim:{claim_id}");
    let reason_code = format!("APPROVED:{}", admin.auth_method.audit_suffix());
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "MERCHANT_CLAIM_APPROVED",
        &target_ref,
        &reason_code,
        now,
        "admin-merchant-claim-approve",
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

    // Update live WS subscription ACLs while still holding `_write_guard`
    let next_policy = state.build_member_channel_acl_policy_pub(
        &claim.claimant_pubkey,
        &merged_roles,
        existing_cohorts,
    );
    let _ = state.subscriptions.apply_member_acl_update(
        &state.config.community_slug,
        &claim.claimant_pubkey,
        Some((merged_roles, next_policy)),
        None,
    );
    state.revoke_tourist(&claim.claimant_pubkey);
    drop(_write_guard);

    claim.status = "approved".to_string();
    claim.reviewed_by_pubkey = Some(admin.pubkey);
    claim.review_reason = final_review_reason;
    claim.updated_at_unix = now;

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "claim": claim,
            "competing_rejected_count": competing_rejected_count,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminRejectMerchantClaimRequest {
    review_reason: String,
}

/// `POST /api/v1/admin/merchants/claims/{claim_id}/reject` (`Owner`/`BoardAdmin` ONLY; `ADR-0007` §10.3).
/// Marks a pending claim `rejected` with sanitized `review_reason` (`1..=280`) and appends
/// `MERCHANT_CLAIM_REJECTED` to hash-chained `moderation_audit_log`.
pub(super) async fn admin_merchant_claim_reject_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(claim_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_valid_claim_id(&claim_id) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    }
    let path = format!("/api/v1/admin/merchants/claims/{claim_id}/reject");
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

    if !admin.capabilities.merchants_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminRejectMerchantClaimRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    let Some(review_reason) = validate_plain_text_field(&req.review_reason, 1, 280, false) else {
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

    let claim_row = match tx
        .fetch_optional(
            "SELECT claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                    requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                    reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix \
             FROM merchant_verification_claims WHERE claim_id = ?1 LIMIT 1",
            &[BindParam::Text(&claim_id)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::NOT_FOUND, "MERCHANT_CLAIM_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let Some(mut claim) = decode_merchant_claim_row(&claim_row) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    if claim.status != "pending" {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::CONFLICT, "MERCHANT_CLAIM_NOT_PENDING");
    }

    let updated = match tx
        .execute(
            "UPDATE merchant_verification_claims \
             SET status = 'rejected', reviewed_by_pubkey = ?1, review_reason = ?2, updated_at_unix = ?3 \
             WHERE claim_id = ?4 AND status = 'pending'",
            &[
                BindParam::Text(&admin.pubkey),
                BindParam::Text(&review_reason),
                BindParam::I64(now),
                BindParam::Text(&claim_id),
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
        return admin_json_err(StatusCode::CONFLICT, "MERCHANT_CLAIM_NOT_PENDING");
    }

    let target_ref = format!("merchant_claim:{claim_id}");
    let reason_code = format!("REJECTED:{}", admin.auth_method.audit_suffix());
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "MERCHANT_CLAIM_REJECTED",
        &target_ref,
        &reason_code,
        now,
        "admin-merchant-claim-reject",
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

    claim.status = "rejected".to_string();
    claim.reviewed_by_pubkey = Some(admin.pubkey);
    claim.review_reason = review_reason;
    claim.updated_at_unix = now;

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "claim": claim }))
}
