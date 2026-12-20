//! Authenticated Merchant Map Directory, Verified-Merchant Storefront API & Regional BTCMap
//! Ingestion (`services/relay-server/src/map_merchants.rs`, `ADR-0007` §§4.3, 4.4, 6.1, 7).
//!
//! Enforces:
//! - `NIP-98` authenticated `GET /api/v1/map/merchants` (active `NIP-43` members + active
//!   `Tourist`; unauthenticated -> `401`, banned/non-member -> `403`).
//! - Strictly typed `#[serde(deny_unknown_fields)]` response DTO (`tile_proxy_enabled`, `bbox`,
//!   `merchants`) with **ZERO `tile_url_template` field (`SEC-ADR07-01`)**.
//! - Verified storefronts strictly SQL-joined with active `CommunityRole::VerifiedMerchant` rows
//!   in `community_members` (revoking or banning a merchant immediately removes their map pin).
//! - Self-service `PUT`/`DELETE /api/v1/merchants/me/storefront` gated strictly to active
//!   `VerifiedMerchant` (`403 MAP_STOREFRONT_ROLE_FORBIDDEN` for all other roles), defaulting
//!   `publish_public_pin` & `osm_sync_consent` to `false`, and returning **strict HTTP `400`**
//!   for any coordinate outside `PCA_MAP_BBOX` (`SEC-ADR07-03` — zero clamping!).
//! - Regional BTCMap ingestion enforcing `<= 2 MiB` payload cap, `<= 500` row cap, HTML/BiDi
//!   sanitization, `verified_by_community = false`, and **strict drop** of out-of-bbox records.

use crate::{
    db::{BindParam, RelayDbPool},
    map_tiles::{
        MapBoundingBox, MapBoundingBoxDto, MAP_LAT_E5_MAX, MAP_LAT_E5_MIN, MAP_LON_E5_MAX,
        MAP_LON_E5_MIN,
    },
    ws_transport::{
        authenticate_nip98_for_map_reader, authenticate_nip98_for_origin_pub,
        record_nip98_auth_err_pub, RelayAppState,
    },
};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use core_protocol_engine::{
    classroom::reject_raw_html_or_script,
    handles_and_profiles::has_forbidden_control_or_bidi,
    moderation_and_blossom::sha256_hex,
};
use core_redaction::scrub_text_value;
use core_types::{CommunityRole, DomainError, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

/// Maximum request body size for `PUT /api/v1/merchants/me/storefront` (`4 KiB`).
pub const MAP_STOREFRONT_MAX_BODY_BYTES: usize = 4 * 1024;
/// Maximum cached regional BTCMap rows per community (`ADR-0007` §4.4 #3).
pub const MAX_BTCMAP_CACHED_MERCHANTS: usize = 500;
/// Maximum raw upstream BTCMap JSON payload size (`2 MiB`, `ADR-0007` §4.4 #3).
pub const MAX_BTCMAP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

const MODULE_BOUNDARY: &str = "relay-server::map_merchants";

/// Trust-separation discriminator between community-verified storefronts and regional BTCMap pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapMerchantSource {
    CommunityVerified,
    BtcmapRegional,
}

/// Canonical merchant pin DTO returned inside `GET /api/v1/map/merchants`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapMerchantPinDto {
    pub id: String,
    pub name: String,
    pub category: String,
    pub landmark_label: String,
    pub lat: f64,
    pub lon: f64,
    pub source: MapMerchantSource,
    pub verified_by_community: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osm_node_id: Option<i64>,
    pub updated_at_unix: i64,
}

/// Strictly typed response for `GET /api/v1/map/merchants` (`ADR-0007` `SEC-ADR07-01`).
/// Deliberately OMITS any `tile_url_template` field and enforces `#[serde(deny_unknown_fields)]`
/// so clients construct tile URLs strictly locally from `tile_proxy_enabled` + pinned host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapMerchantsResponseDto {
    pub tile_proxy_enabled: bool,
    pub bbox: Option<MapBoundingBoxDto>,
    pub merchants: Vec<MapMerchantPinDto>,
}

/// Request payload for `PUT /api/v1/merchants/me/storefront` (`ADR-0007` §4.3, `SEC-ADR07-S1-03`).
/// Both `publish_public_pin` and `osm_sync_consent` default strictly to `false`.
/// Deliberately OMITS `osm_node_id`: admin-managed OSM node bindings cannot be forged or overwritten
/// via merchant self-service (`#[serde(deny_unknown_fields)]` rejects client-supplied `osm_node_id` -> `400`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorefrontPutRequest {
    pub public_shop_lat_e5: i32,
    pub public_shop_lon_e5: i32,
    pub landmark_label: String,
    #[serde(default)]
    pub shop_name: Option<String>,
    #[serde(default)]
    pub shop_category: Option<String>,
    #[serde(default)]
    pub publish_public_pin: bool,
    #[serde(default)]
    pub osm_sync_consent: bool,
}

/// Response payload for `PUT /api/v1/merchants/me/storefront`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorefrontPutResponse {
    pub merchant_pubkey: String,
    pub community_slug: String,
    pub public_shop_lat_e5: i32,
    pub public_shop_lon_e5: i32,
    pub landmark_label: String,
    pub shop_name: String,
    pub shop_category: String,
    pub publish_public_pin: bool,
    pub osm_sync_consent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osm_node_id: Option<i64>,
    pub updated_at_unix: i64,
}

/// Raw external BTCMap regional record before bbox filtering and plain-text sanitization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawBtcMapMerchantRecord {
    pub btcmap_id: String,
    pub name: String,
    pub category: String,
    pub lat: f64,
    pub lon: f64,
    #[serde(default)]
    pub osm_node_id: Option<i64>,
}

/// Validated, in-bbox, plain-text sanitized regional BTCMap cache entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedBtcMapMerchant {
    pub btcmap_id: String,
    pub name: String,
    pub category: String,
    pub lat_e5: i32,
    pub lon_e5: i32,
    pub osm_node_id: Option<i64>,
}

fn json_err(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(serde_json::json!({ "error": code })),
    )
        .into_response()
}

fn validate_plain_text_field(
    raw: &str,
    min_chars: usize,
    max_chars: usize,
    reject_pii: bool,
) -> Option<String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count < min_chars || count > max_chars {
        return None;
    }
    if has_forbidden_control_or_bidi(trimmed, false) {
        return None;
    }
    if reject_raw_html_or_script(trimmed, "map-text").is_err() {
        return None;
    }
    if trimmed.contains('<') || trimmed.contains('>') {
        return None;
    }
    if reject_pii && scrub_text_value(trimmed).had_leak() {
        return None;
    }
    Some(trimmed.to_string())
}

fn validate_shop_category(raw: Option<&str>) -> Option<String> {
    let Some(val) = raw else {
        return Some("merchant".to_string());
    };
    let normalized = val.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 32
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(normalized)
}

/// Fail-closed bounded JSON parser for upstream BTCMap responses (`<= 2 MiB`).
pub fn parse_btcmap_json_payload(
    raw_bytes: &[u8],
    trace_id: &str,
) -> Result<Vec<RawBtcMapMerchantRecord>, DomainError> {
    if raw_bytes.len() > MAX_BTCMAP_RESPONSE_BYTES {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("BTCMap upstream response exceeded 2 MiB ceiling"),
        );
    }
    serde_json::from_slice::<Vec<RawBtcMapMerchantRecord>>(raw_bytes).map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("malformed BTCMap JSON payload")
    })
}

/// Sanitizes external BTCMap merchant records (`SEC-ADR07-03`):
/// - Rounds valid WGS-84 coordinates to 5-decimal fixed-point `lat_e5`/`lon_e5`.
/// - **Strictly drops** any record falling outside `bbox` (NEVER clamping!).
/// - Rejects HTML/script/control/BiDi names or malformed IDs.
/// - Deduplicates by `btcmap_id` and enforces `MAX_BTCMAP_CACHED_MERCHANTS = 500`.
#[must_use]
pub fn sanitize_and_filter_btcmap_records(
    records: &[RawBtcMapMerchantRecord],
    bbox: MapBoundingBox,
) -> Vec<SanitizedBtcMapMerchant> {
    let mut seen_ids = HashSet::new();
    let mut out = Vec::new();

    for rec in records {
        if out.len() >= MAX_BTCMAP_CACHED_MERCHANTS {
            break;
        }
        if !rec.lat.is_finite()
            || !rec.lon.is_finite()
            || !(-85.0511..=85.0511).contains(&rec.lat)
            || !(-180.0..=180.0).contains(&rec.lon)
        {
            continue;
        }
        let lat_e5 = (rec.lat * 100_000.0).round() as i32;
        let lon_e5 = (rec.lon * 100_000.0).round() as i32;
        if !(MAP_LAT_E5_MIN..=MAP_LAT_E5_MAX).contains(&lat_e5)
            || !(MAP_LON_E5_MIN..=MAP_LON_E5_MAX).contains(&lon_e5)
        {
            continue;
        }
        // SEC-ADR07-03: STRICTLY drop out-of-bbox records — NEVER clamp onto box border!
        if !bbox.contains_e5(lat_e5, lon_e5) {
            continue;
        }

        let btcmap_id = rec.btcmap_id.trim();
        if btcmap_id.is_empty()
            || btcmap_id.len() > 64
            || !btcmap_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
        {
            continue;
        }
        if !seen_ids.insert(btcmap_id.to_string()) {
            continue;
        }

        let Some(name) = validate_plain_text_field(&rec.name, 1, 96, false) else {
            continue;
        };
        let category = validate_shop_category(Some(&rec.category))
            .unwrap_or_else(|| "merchant".to_string());
        let osm_node_id = rec.osm_node_id.filter(|&id| id > 0);

        out.push(SanitizedBtcMapMerchant {
            btcmap_id: btcmap_id.to_string(),
            name,
            category,
            lat_e5,
            lon_e5,
            osm_node_id,
        });
    }

    out
}

/// Atomically refreshes `regional_btcmap_merchants` with bbox-filtered sanitized records
/// (`verified_by_community = 0` always; zero partial writes on failure).
pub async fn refresh_regional_btcmap_cache(
    pool: &RelayDbPool,
    records: &[RawBtcMapMerchantRecord],
    bbox: MapBoundingBox,
    now_unix: i64,
    trace_id: &str,
) -> Result<usize, DomainError> {
    let sanitized = sanitize_and_filter_btcmap_records(records, bbox);
    let mut tx = pool.begin_write_tx().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed opening transaction for BTCMap cache refresh")
    })?;

    if tx
        .execute("DELETE FROM regional_btcmap_merchants", &[])
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed clearing stale regional_btcmap_merchants rows"),
        );
    }

    for rec in &sanitized {
        if tx
            .execute(
                "INSERT INTO regional_btcmap_merchants \
                 (btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, verified_by_community, synced_at_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
                &[
                    BindParam::Text(&rec.btcmap_id),
                    BindParam::Text(&rec.name),
                    BindParam::Text(&rec.category),
                    BindParam::I32(rec.lat_e5),
                    BindParam::I32(rec.lon_e5),
                    BindParam::OptI64(rec.osm_node_id),
                    BindParam::I64(now_unix),
                ],
            )
            .await
            .is_err()
        {
            let _ = tx.rollback().await;
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed inserting regional_btcmap_merchants row"),
            );
        }
    }

    tx.commit().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed committing regional_btcmap_merchants refresh")
    })?;

    Ok(sanitized.len())
}

/// Authenticated `GET /api/v1/map/merchants` handler (`ADR-0007` §§4.4, 7 `NEG-24D`).
/// Permits active `NIP-43` members AND active `Tourist` visitors; unauthenticated -> `401`.
/// Emits strictly `MapMerchantsResponseDto` with ZERO `tile_url_template` field (`SEC-ADR07-01`).
pub async fn get_map_merchants_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) =
        authenticate_nip98_for_map_reader(&headers, &state, "GET", "/api/v1/map/merchants").await
    {
        record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
        return err.into_response();
    }

    let mut merchants = Vec::new();
    let mut verified_osm_node_ids: HashSet<i64> = HashSet::new();

    // 1. Verified community storefronts strictly joined against active community_members (`is_banned = 0`)
    let verified_rows = match state
        .pool
        .fetch_all(
            "SELECT s.merchant_pubkey, s.public_shop_lat_e5, s.public_shop_lon_e5, \
                    s.landmark_label, s.shop_name, s.shop_category, s.osm_node_id, \
                    s.updated_at_unix, m.roles_json \
             FROM verified_merchant_storefronts s \
             INNER JOIN community_members m ON m.pubkey_hex64 = s.merchant_pubkey \
             WHERE s.community_slug = ?1 \
               AND s.publish_public_pin = 1 \
               AND m.is_banned = 0 \
             ORDER BY s.merchant_pubkey ASC",
            &[BindParam::Text(&state.config.community_slug)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
        }
    };

    for row in verified_rows {
        let Ok(roles_json) = row.try_get_string("roles_json") else {
            continue;
        };
        let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
            continue;
        };
        // Strictly require active VerifiedMerchant standing (demoted/revoked roles excluded immediately!)
        if !roles.contains(&CommunityRole::VerifiedMerchant) {
            continue;
        }
        let Ok(merchant_pubkey) = row.try_get_string("merchant_pubkey") else {
            continue;
        };
        let Ok(lat_e5) = row.try_get_i32("public_shop_lat_e5") else {
            continue;
        };
        let Ok(lon_e5) = row.try_get_i32("public_shop_lon_e5") else {
            continue;
        };
        if let Some(bbox) = state.map_config.bbox {
            if !bbox.contains_e5(lat_e5, lon_e5) {
                continue;
            }
        }
        let Ok(landmark_label) = row.try_get_string("landmark_label") else {
            continue;
        };
        let shop_name = row.try_get_string("shop_name").unwrap_or_default();
        let display_name = if shop_name.trim().is_empty() {
            landmark_label.clone()
        } else {
            shop_name
        };
        let category = row
            .try_get_string("shop_category")
            .ok()
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| "merchant".to_string());
        let osm_node_id = row.try_get_opt_i64("osm_node_id").ok().flatten();
        if let Some(nid) = osm_node_id {
            verified_osm_node_ids.insert(nid);
        }
        let updated_at_unix = row.try_get_i64("updated_at_unix").unwrap_or(0);

        merchants.push(MapMerchantPinDto {
            id: format!("verified:{merchant_pubkey}"),
            name: display_name,
            category,
            landmark_label,
            lat: f64::from(lat_e5) / 100_000.0,
            lon: f64::from(lon_e5) / 100_000.0,
            source: MapMerchantSource::CommunityVerified,
            verified_by_community: true,
            merchant_pubkey: Some(merchant_pubkey),
            osm_node_id,
            updated_at_unix,
        });
    }

    // 2. Regional BTCMap cached entries (strictly in-bbox, deduplicated on osm_node_id, verified_by_community = false)
    let btcmap_rows = match state
        .pool
        .fetch_all(
            "SELECT btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, synced_at_unix \
             FROM regional_btcmap_merchants \
             ORDER BY btcmap_id ASC \
             LIMIT 500",
            &[],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
        }
    };

    for row in btcmap_rows {
        let Ok(btcmap_id) = row.try_get_string("btcmap_id") else {
            continue;
        };
        let Ok(name) = row.try_get_string("name") else {
            continue;
        };
        let Ok(category) = row.try_get_string("category") else {
            continue;
        };
        let Ok(lat_e5) = row.try_get_i32("lat_e5") else {
            continue;
        };
        let Ok(lon_e5) = row.try_get_i32("lon_e5") else {
            continue;
        };
        // Defense-in-depth bbox gate: strictly drop out-of-bbox rows!
        if let Some(bbox) = state.map_config.bbox {
            if !bbox.contains_e5(lat_e5, lon_e5) {
                continue;
            }
        }
        let osm_node_id = row.try_get_opt_i64("osm_node_id").ok().flatten();
        if osm_node_id.is_some_and(|nid| verified_osm_node_ids.contains(&nid)) {
            continue;
        }
        let synced_at_unix = row.try_get_i64("synced_at_unix").unwrap_or(0);

        merchants.push(MapMerchantPinDto {
            id: format!("btcmap:{btcmap_id}"),
            name,
            category,
            landmark_label: "BTCMap · External listing (not verified by this community)".to_string(),
            lat: f64::from(lat_e5) / 100_000.0,
            lon: f64::from(lon_e5) / 100_000.0,
            source: MapMerchantSource::BtcmapRegional,
            verified_by_community: false,
            merchant_pubkey: None,
            osm_node_id,
            updated_at_unix: synced_at_unix,
        });
    }

    let resp = MapMerchantsResponseDto {
        tile_proxy_enabled: state.map_config.tile_proxy_enabled,
        bbox: state.map_config.bbox.map(|b| b.to_dto()),
        merchants,
    };

    (
        StatusCode::OK,
        [
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(resp),
    )
        .into_response()
}

/// Authenticated `PUT /api/v1/merchants/me/storefront` (`ADR-0007` §4.3, `NEG-24B`, `SEC-ADR07-03`).
/// - Strictly gated to active `CommunityRole::VerifiedMerchant` (`403` for all other roles).
/// - Strictly rejects out-of-bbox coordinates with HTTP `400` (zero clamping!).
/// - Defaults `publish_public_pin` and `osm_sync_consent` to `false`.
pub async fn put_my_storefront_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = sha256_hex(&body);
    let (caller_pk, roles) = match authenticate_nip98_for_origin_pub(
        &headers,
        &state,
        &state.relay_https_origin,
        "PUT",
        "/api/v1/merchants/me/storefront",
        Some(&body_sha),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return err.into_response();
        }
    };

    // Strict RBAC: ONLY active VerifiedMerchant owner (NOT ShopManager, CashierPos, Neighbor, Educator, ProbationMember, Tourist!)
    if !roles.contains(&CommunityRole::VerifiedMerchant) {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayChannelAclDenied);
        return json_err(StatusCode::FORBIDDEN, "MAP_STOREFRONT_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<StorefrontPutRequest>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_PAYLOAD");
    };

    // Strict bbox gate: NEVER clamp out-of-bbox coordinates!
    let Some(bbox) = state.map_config.bbox else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    };
    if !bbox.contains_e5(req.public_shop_lat_e5, req.public_shop_lon_e5) {
        return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    }

    let Some(landmark_label) = validate_plain_text_field(&req.landmark_label, 1, 96, true) else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_LABEL");
    };
    let shop_name = match req.shop_name.as_deref() {
        None => String::new(),
        Some(raw) => match validate_plain_text_field(raw, 1, 64, true) {
            Some(clean) => clean,
            None => return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_NAME"),
        },
    };
    let Some(shop_category) = validate_shop_category(req.shop_category.as_deref()) else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_CATEGORY");
    };

    let now = state.clock.now_unix();
    // SEC-ADR07-S1-03: Self-service creation sets `osm_node_id = NULL`, and updates strictly
    // preserve any server/admin-stored `verified_merchant_storefronts.osm_node_id`.
    let res = state
        .pool
        .execute(
            "INSERT INTO verified_merchant_storefronts \
             (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, \
              landmark_label, shop_name, shop_category, publish_public_pin, osm_node_id, \
              osm_sync_consent, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10) \
             ON CONFLICT(merchant_pubkey) DO UPDATE SET \
             community_slug = excluded.community_slug, \
             public_shop_lat_e5 = excluded.public_shop_lat_e5, \
             public_shop_lon_e5 = excluded.public_shop_lon_e5, \
             landmark_label = excluded.landmark_label, \
             shop_name = excluded.shop_name, \
             shop_category = excluded.shop_category, \
             publish_public_pin = excluded.publish_public_pin, \
             osm_sync_consent = excluded.osm_sync_consent, \
             updated_at_unix = excluded.updated_at_unix",
            &[
                BindParam::Text(&caller_pk),
                BindParam::Text(&state.config.community_slug),
                BindParam::I32(req.public_shop_lat_e5),
                BindParam::I32(req.public_shop_lon_e5),
                BindParam::Text(&landmark_label),
                BindParam::Text(&shop_name),
                BindParam::Text(&shop_category),
                BindParam::I32(i32::from(req.publish_public_pin)),
                BindParam::I32(i32::from(req.osm_sync_consent)),
                BindParam::I64(now),
            ],
        )
        .await;

    if res.is_err() {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    }

    let stored_osm_node_id = match state
        .pool
        .fetch_optional(
            "SELECT osm_node_id FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1 LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(Some(row)) => row.try_get_opt_i64("osm_node_id").ok().flatten(),
        Ok(None) => None,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
        }
    };

    let payload = StorefrontPutResponse {
        merchant_pubkey: caller_pk,
        community_slug: state.config.community_slug.clone(),
        public_shop_lat_e5: req.public_shop_lat_e5,
        public_shop_lon_e5: req.public_shop_lon_e5,
        landmark_label,
        shop_name,
        shop_category,
        publish_public_pin: req.publish_public_pin,
        osm_sync_consent: req.osm_sync_consent,
        osm_node_id: stored_osm_node_id,
        updated_at_unix: now,
    };

    (
        StatusCode::OK,
        [
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(payload),
    )
        .into_response()
}

/// Authenticated `DELETE /api/v1/merchants/me/storefront` (`ADR-0007` §4.3).
pub async fn delete_my_storefront_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let (caller_pk, roles) = match authenticate_nip98_for_origin_pub(
        &headers,
        &state,
        &state.relay_https_origin,
        "DELETE",
        "/api/v1/merchants/me/storefront",
        None,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return err.into_response();
        }
    };

    if !roles.contains(&CommunityRole::VerifiedMerchant) {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayChannelAclDenied);
        return json_err(StatusCode::FORBIDDEN, "MAP_STOREFRONT_ROLE_FORBIDDEN");
    }

    match state
        .pool
        .execute(
            "DELETE FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(affected) => (
            StatusCode::OK,
            [
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            Json(serde_json::json!({ "deleted": affected > 0 }) as Value),
        )
            .into_response(),
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE")
        }
    }
}
