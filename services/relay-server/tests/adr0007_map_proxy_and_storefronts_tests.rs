//! ADR-0007 Slice 1 Deterministic Offline Integration & Security Gate Suite
//! (`NEG-24B`, `NEG-24C`, `NEG-24D`, `SEC-ADR07-01..04`, `QA-ADR07-01`, `QA-ADR07-02`).
//!
//! 100% offline, zero wall-clock sleeps, zero real sockets to external hosts.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::{
    commerce::validate_market_listing_30402,
    directory_and_gps::enforce_zero_gps_on_event,
    moderation_and_blossom::sha256_hex,
    nip42::RelayBootConfig,
};
use core_redaction::RedactionGate;
use core_types::{CommunityRole, DirectoryCard7Fields, ErrorCode, NostrEventEnvelope};
use http_body_util::BodyExt;
use relay_server::{
    db::{init_sqlite_pool, BindParam, RelayDbPool},
    map_merchants::{
        parse_btcmap_json_payload, refresh_regional_btcmap_cache,
        sanitize_and_filter_btcmap_records, MapMerchantSource, MapMerchantsResponseDto,
        RawBtcMapMerchantRecord, MAX_BTCMAP_CACHED_MERCHANTS, MAX_BTCMAP_RESPONSE_BYTES,
    },
    map_tiles::{
        build_upstream_tile_http_request, lat_lon_to_tile_xy, parse_canonical_tile_coords,
        parse_upstream_tile_http_response, validate_tile_png_payload,
        validate_tile_upstream_dial_ips, validate_tile_upstream_url, MapBoundingBox,
        RelayMapConfig, UnavailableTileUpstream, MAP_TILE_CACHE_MIN_TTL_SECONDS,
        MAP_TILE_CLIENT_IP_MAX_REQ_PER_MIN, MAP_TILE_MAX_BYTES, MAP_TILE_MAX_INFLIGHT_KEYS,
        PNG_MAGIC_HEADER,
    },
    startup_preflight::{RelayFeatureFlagsConfig, RelayServerConfig},
    ws_transport::{build_metrics_router, build_router, RelayAppState},
};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use test_doubles::{
    MockTileUpstreamClient, SeededDeterministicRng, VirtualClock, VALID_1X1_TRANSPARENT_PNG,
};
use tokio::sync::Notify;
use tower::ServiceExt;

/// Synthetic Nairobi-area community bounding box (`0.20° × 0.20°`, well under 1.0° cap).
fn nairobi_bbox() -> MapBoundingBox {
    MapBoundingBox::parse_csv("-1.35000,36.75000,-1.15000,36.95000", "t-bbox").unwrap()
}

fn sample_relay_config(owner_pk: &str) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "kimbo-map-test".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: "wss://kimbo.map.example".to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: "https://media.kimbo.map.example".to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "Kimbo Map Test Community".to_string(),
            welcome_summary: "Closed Bitcoin circular economy community.".to_string(),
            approx_member_count: 42,
            verified_merchant_count: 5,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec![],
        },
        lnurl_profile: None,
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    }
}

fn sign_nip98(
    vault: &SeparatedKeyVault,
    origin: &str,
    method: &str,
    path: &str,
    body_sha: Option<&str>,
    nonce: &str,
    now_unix: i64,
) -> String {
    let mut tags = vec![
        vec!["method".to_string(), method.to_string()],
        vec!["u".to_string(), format!("{origin}{path}")],
        vec!["nonce".to_string(), nonce.to_string()],
    ];
    if let Some(sha) = body_sha {
        tags.push(vec!["payload".to_string(), sha.to_string()]);
    }
    let ev = vault
        .sign_nostr_event(now_unix, 27235, tags, String::new(), "t-nip98")
        .unwrap();
    serde_json::to_string(&ev).unwrap()
}

async fn boot_map_state(
    map_config: RelayMapConfig,
    tile_upstream: Arc<dyn core_ports::TileUpstreamPort>,
    trusted_proxy_ip: Option<IpAddr>,
    clock: Arc<VirtualClock>,
    rng: Arc<SeededDeterministicRng>,
) -> (Arc<RelayAppState>, SeparatedKeyVault) {
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let pool = RelayDbPool::Sqlite(init_sqlite_pool("sqlite::memory:").await.unwrap());
    let cfg = sample_relay_config(owner.nostr_pubkey_hex64());
    let state = RelayAppState::try_new_with_ops_and_map(
        pool,
        cfg,
        RelayFeatureFlagsConfig::default(),
        trusted_proxy_ip,
        Arc::new(RedactionGate::new()),
        clock,
        rng,
        map_config,
        tile_upstream,
        "t-map-boot",
    )
    .await
    .unwrap();
    (state, owner)
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let id = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("pca_adr07_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

// =========================================================================
// NEG-24B: Zero-GPS Invariant Preserved & Verified-Merchant Storefront RBAC
// =========================================================================

#[tokio::test]
async fn neg_24b_zero_gps_events_still_rejected_and_storefront_rbac_bbox_revocation_enforced() {
    // 1. Nostr events remain 100% Zero-GPS with ZERO carve-outs!
    for (bad_content, bad_tags) in [
        ("Meet me at -1.29206, 36.82195", vec![vec!["-".to_string()]]),
        ("geo:-1.29206,36.82195", vec![vec!["-".to_string()]]),
        (
            "https://www.openstreetmap.org/#map=16/-1.29206/36.82195",
            vec![vec!["-".to_string()]],
        ),
        (
            "clean text",
            vec![
                vec!["-".to_string()],
                vec!["g".to_string(), "kzf0u12".to_string()],
            ],
        ),
    ] {
        let ev = NostrEventEnvelope {
            id: "a".repeat(64),
            pubkey: "b".repeat(64),
            created_at: 1_700_000_000,
            kind: 1,
            tags: bad_tags,
            content: bad_content.to_string(),
            sig: "c".repeat(128),
        };
        assert_eq!(
            enforce_zero_gps_on_event(&ev, "t-gps").unwrap_err().code,
            ErrorCode::ZeroGpsViolation
        );
    }

    // kind:30402 member_p2p listing pickup_area with coordinates MUST still reject!
    let bad_listing = NostrEventEnvelope {
        id: "d".repeat(64),
        pubkey: "b".repeat(64),
        created_at: 1_700_000_000,
        kind: 30402,
        tags: vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "item-1".to_string()],
            vec!["h".to_string(), "market".to_string()],
            vec!["listing_type".to_string(), "member_p2p".to_string()],
            vec!["title".to_string(), "Bicycle".to_string()],
            vec!["price".to_string(), "5000".to_string(), "SATS".to_string()],
            vec!["pickup_area".to_string(), "-1.29206,36.82195".to_string()],
        ],
        content: "Good condition".to_string(),
        sig: "c".repeat(128),
    };
    assert_eq!(
        validate_market_listing_30402(&bad_listing, None, "t-p2p-gps")
            .unwrap_err()
            .code,
        ErrorCode::ZeroGpsViolation
    );

    // 2. Storefront PUT/DELETE RBAC, strict 400 out-of-bbox rejection, default false opt-in, & live revocation
    let clock = Arc::new(VirtualClock::new(1_700_900_000));
    let rng = Arc::new(SeededDeterministicRng::new(2401));
    let map_cfg = RelayMapConfig {
        tile_proxy_enabled: true,
        bbox: Some(nairobi_bbox()),
        ..RelayMapConfig::default()
    };
    let (state, owner) = boot_map_state(
        map_cfg,
        Arc::new(MockTileUpstreamClient::new_valid_1x1_png()),
        None,
        clock.clone(),
        rng.clone(),
    )
    .await;

    let merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-m").unwrap();
    let shop_mgr = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-mgr").unwrap();
    let cashier = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-pos").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-nb").unwrap();
    let probation = SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-pr").unwrap();
    let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "777777", "t-ed").unwrap();
    let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "888888", "t-tr").unwrap();

    state
        .upsert_member(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-add-m",
        )
        .await
        .unwrap();
    for (vault, role) in [
        (&shop_mgr, CommunityRole::ShopManager),
        (&cashier, CommunityRole::CashierPos),
        (&neighbor, CommunityRole::Neighbor),
        (&probation, CommunityRole::ProbationMember),
        (&educator, CommunityRole::Educator),
    ] {
        state
            .upsert_member(vault.nostr_pubkey_hex64(), &[role], &[], false, "t-add")
            .await
            .unwrap();
    }
    state.register_active_tourist(tourist.nostr_pubkey_hex64());

    let app = build_router(state.clone());

    // Non-VerifiedMerchant roles MUST be rejected 403 (`MAP_STOREFRONT_ROLE_FORBIDDEN`)
    let valid_body = serde_json::json!({
        "public_shop_lat_e5": -129206,
        "public_shop_lon_e5": 3682195,
        "landmark_label": "Kenyatta Market Stall 12",
        "shop_name": "Mama Amina Roasters",
        "shop_category": "cafe",
        "publish_public_pin": true
    })
    .to_string();
    let valid_sha = sha256_hex(valid_body.as_bytes());

    for (idx, forbidden_vault) in [
        &owner,
        &shop_mgr,
        &cashier,
        &neighbor,
        &probation,
        &educator,
        &tourist,
    ]
    .iter()
    .enumerate()
    {
        let auth = sign_nip98(
            forbidden_vault,
            "https://kimbo.map.example",
            "PUT",
            "/api/v1/merchants/me/storefront",
            Some(&valid_sha),
            &format!("forb-{idx}"),
            clock.now_unix(),
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/merchants/me/storefront")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-nostr-auth", auth)
                    .body(Body::from(valid_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "non-VerifiedMerchant actor #{idx} MUST receive 403"
        );
    }

    // Out-of-bbox storefront write MUST return strict HTTP 400 (ZERO clamping, ZERO DB write!)
    let oob_body = serde_json::json!({
        "public_shop_lat_e5": 5237021, // Amsterdam (way outside Nairobi bbox!)
        "public_shop_lon_e5": 489517,
        "landmark_label": "Outside Community Shop",
        "publish_public_pin": true
    })
    .to_string();
    let oob_sha = sha256_hex(oob_body.as_bytes());
    let oob_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/merchants/me/storefront")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &merchant,
                        "https://kimbo.map.example",
                        "PUT",
                        "/api/v1/merchants/me/storefront",
                        Some(&oob_sha),
                        "oob-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(oob_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oob_resp.status(), StatusCode::BAD_REQUEST);
    let oob_json: Value =
        serde_json::from_slice(&oob_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(oob_json["error"], "MAP_TILE_OUT_OF_BOUNDS");
    assert_eq!(
        state
            .pool
            .fetch_scalar_i64("SELECT COUNT(*) FROM verified_merchant_storefronts", &[])
            .await
            .unwrap(),
        0
    );

    // Default opt-in check: omitting publish_public_pin & osm_sync_consent defaults BOTH to false!
    let default_body = serde_json::json!({
        "public_shop_lat_e5": -129206,
        "public_shop_lon_e5": 3682195,
        "landmark_label": "Kenyatta Market Stall 12"
    })
    .to_string();
    let default_sha = sha256_hex(default_body.as_bytes());
    let def_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/merchants/me/storefront")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &merchant,
                        "https://kimbo.map.example",
                        "PUT",
                        "/api/v1/merchants/me/storefront",
                        Some(&default_sha),
                        "def-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(default_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(def_resp.status(), StatusCode::OK);
    let def_json: Value =
        serde_json::from_slice(&def_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(def_json["publish_public_pin"], false);
    assert_eq!(def_json["osm_sync_consent"], false);

    // With publish_public_pin = false, GET /api/v1/map/merchants MUST NOT expose the pin yet
    let get_hidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/map/merchants")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &neighbor,
                        "https://kimbo.map.example",
                        "GET",
                        "/api/v1/map/merchants",
                        None,
                        "get-hid-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_hidden.status(), StatusCode::OK);
    let dto_hidden: MapMerchantsResponseDto =
        serde_json::from_slice(&get_hidden.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(dto_hidden.merchants.is_empty());

    // Now VerifiedMerchant opts into publish_public_pin = true -> visible on GET /api/v1/map/merchants
    let pub_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/merchants/me/storefront")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &merchant,
                        "https://kimbo.map.example",
                        "PUT",
                        "/api/v1/merchants/me/storefront",
                        Some(&valid_sha),
                        "pub-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(valid_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::OK);

    let get_vis = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/map/merchants")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &neighbor,
                        "https://kimbo.map.example",
                        "GET",
                        "/api/v1/map/merchants",
                        None,
                        "get-vis-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_vis.status(), StatusCode::OK);
    let dto_vis: MapMerchantsResponseDto =
        serde_json::from_slice(&get_vis.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(dto_vis.merchants.len(), 1);
    assert_eq!(dto_vis.merchants[0].source, MapMerchantSource::CommunityVerified);
    assert!(dto_vis.merchants[0].verified_by_community);
    assert_eq!(
        dto_vis.merchants[0].merchant_pubkey.as_deref(),
        Some(merchant.nostr_pubkey_hex64())
    );

    // Demoting merchant from VerifiedMerchant -> Neighbor IMMEDIATELY removes pin via live JOIN!
    state
        .upsert_member(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-demote",
        )
        .await
        .unwrap();
    let get_revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/map/merchants")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &neighbor,
                        "https://kimbo.map.example",
                        "GET",
                        "/api/v1/map/merchants",
                        None,
                        "get-rev-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_revoked.status(), StatusCode::OK);
    let dto_revoked: MapMerchantsResponseDto =
        serde_json::from_slice(&get_revoked.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(
        dto_revoked.merchants.is_empty(),
        "demoted merchant storefront pin MUST disappear immediately"
    );

    // Re-promote and test DELETE /api/v1/merchants/me/storefront
    state
        .upsert_member(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-repromote",
        )
        .await
        .unwrap();
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/merchants/me/storefront")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &merchant,
                        "https://kimbo.map.example",
                        "DELETE",
                        "/api/v1/merchants/me/storefront",
                        None,
                        "del-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let del_json: Value =
        serde_json::from_slice(&del_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(del_json["deleted"], true);
}

// =========================================================================
// NEG-24C: BBox Tile Proxy, 20->1 Notify Coalescing, >64 Cap, ClockPort LRU,
//          Outbound Token Bucket / 429 Stale Fallback, IP Limiter & SSRF/PNG
// =========================================================================

#[tokio::test]
async fn neg_24c_tile_proxy_default_disabled_boot_validation_path_bbox_and_ssrf_guards() {
    // 1. Default RelayMapConfig has FF_MAP_TILE_PROXY_ENABLED = false -> returns 404 with 0 upstream calls
    let clock = Arc::new(VirtualClock::new(1_700_910_000));
    let rng = Arc::new(SeededDeterministicRng::new(2402));
    let mock_disabled = Arc::new(MockTileUpstreamClient::new_valid_1x1_png());
    let (disabled_state, _) = boot_map_state(
        RelayMapConfig::default(),
        mock_disabled.clone(),
        None,
        clock.clone(),
        rng.clone(),
    )
    .await;
    assert!(!disabled_state.map_config.tile_proxy_enabled);
    let disabled_app = build_router(disabled_state);
    let (nx, ny) = lat_lon_to_tile_xy(-1.29206, 36.82195, 15).unwrap();
    let resp_off = disabled_app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/tiles/15/{nx}/{ny}.png"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_off.status(), StatusCode::NOT_FOUND);
    assert_eq!(mock_disabled.fetch_count(), 0);

    // 2. Boot env validation fails closed on missing bbox, >1 deg span, bad upstream, or <7d TTL
    assert_eq!(
        RelayMapConfig::from_env_lookup(
            |k| match k {
                "FF_MAP_TILE_PROXY_ENABLED" => Some("true".to_string()),
                _ => None,
            },
            "t-no-bbox"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayFailClosedMisconfigured
    );
    assert_eq!(
        MapBoundingBox::parse_csv("-2.5,36.0,-1.0,36.5", "t-big-span")
            .unwrap_err()
            .code,
        ErrorCode::RelayFailClosedMisconfigured
    );
    assert!(validate_tile_upstream_url("http://tile.openstreetmap.org", "t-http").is_err());
    assert!(validate_tile_upstream_url("https://169.254.169.254", "t-meta").is_err());
    assert!(validate_tile_upstream_url("https://127.0.0.1", "t-lo").is_err());
    assert!(validate_tile_upstream_url("https://tile.openstreetmap.org", "t-ok").is_ok());

    // Mixed DNS RRset [public, private] fails closed!
    let mixed = [
        "151.101.1.91".parse::<IpAddr>().unwrap(),
        "169.254.169.254".parse::<IpAddr>().unwrap(),
    ];
    assert!(validate_tile_upstream_dial_ips(&mixed, "t-rrset").is_err());

    // max_redirects = 0: HTTP 302 fails closed with WalletLnurlSsrfBlocked!
    assert_eq!(
        parse_upstream_tile_http_response(302, None, b"", "t-302")
            .unwrap_err()
            .code,
        ErrorCode::WalletLnurlSsrfBlocked
    );

    // Outbound HTTP request strips client headers & includes identifying User-Agent, zero no-cache
    let req_wire = build_upstream_tile_http_request("tile.openstreetmap.org", 15, nx, ny, None);
    assert!(req_wire.contains("User-Agent: KijijiCommunityRelay/"));
    assert!(!req_wire.to_ascii_lowercase().contains("cookie:"));
    assert!(!req_wire.to_ascii_lowercase().contains("authorization:"));
    assert!(!req_wire.to_ascii_lowercase().contains("x-forwarded-for:"));
    assert!(!req_wire.to_ascii_lowercase().contains("no-cache"));

    // 3. Enabled tile proxy: path hygiene, query 400, method 405, out-of-bbox 404, valid GET/HEAD CORP header
    let mock = Arc::new(MockTileUpstreamClient::new_valid_1x1_png());
    let map_cfg = RelayMapConfig {
        tile_proxy_enabled: true,
        bbox: Some(nairobi_bbox()),
        ..RelayMapConfig::default()
    };
    let (state, _) = boot_map_state(map_cfg, mock.clone(), None, clock, rng).await;
    let app = build_router(state);

    // Non-empty query string -> 400
    let bad_q = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/tiles/15/{nx}/{ny}.png?cb=1"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_q.status(), StatusCode::BAD_REQUEST);

    // POST method -> 405
    let bad_method = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/tiles/15/{nx}/{ny}.png"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_method.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Invalid zooms, leading zeros, non-png, and out-of-bbox coords -> 404 with 0 upstream calls
    let (amst_x, amst_y) = lat_lon_to_tile_xy(52.37021, 4.89517, 15).unwrap();
    for bad_uri in [
        format!("/tiles/9/{nx}/{ny}.png"),
        format!("/tiles/18/{nx}/{ny}.png"),
        format!("/tiles/15/0{nx}/{ny}.png"),
        format!("/tiles/15/{nx}/0{ny}.png"),
        format!("/tiles/15/{nx}/{ny}.jpg"),
        format!("/tiles/15/{amst_x}/{amst_y}.png"), // Out-of-bbox (Amsterdam)
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(&bad_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {bad_uri}"
        );
    }
    assert_eq!(mock.fetch_count(), 0);
    assert!(parse_canonical_tile_coords("15", "001", "2.png").is_none());

    // Valid in-bbox GET -> 200 OK with strict CORP same-origin, nosniff, Cache-Control, PNG bytes
    let ok_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/tiles/15/{nx}/{ny}.png"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_get.status(), StatusCode::OK);
    assert_eq!(
        ok_get.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    assert_eq!(
        ok_get.headers().get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert_eq!(
        ok_get.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert!(ok_get
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("max-age=604800"));
    let ok_bytes = ok_get.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(ok_bytes.as_ref(), VALID_1X1_TRANSPARENT_PNG);
    assert_eq!(mock.fetch_count(), 1);

    // HEAD serves from fresh cache (0 additional upstream fetches!) with empty body + CORP header
    let ok_head = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("/tiles/15/{nx}/{ny}.png"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_head.status(), StatusCode::OK);
    assert_eq!(
        ok_head.headers().get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert!(ok_head.into_body().collect().await.unwrap().to_bytes().is_empty());
    assert_eq!(mock.fetch_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neg_24c_single_flight_coalesces_20_concurrent_requests_into_1_upstream_fetch_via_notify() {
    let clock = Arc::new(VirtualClock::new(1_700_920_000));
    let rng = Arc::new(SeededDeterministicRng::new(2403));

    // Injectable tokio::sync::Notify barrier (ZERO sleeps!)
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let released_flag = Arc::new(AtomicBool::new(false));
    let entered_c = entered.clone();
    let release_c = release.clone();
    let released_flag_c = released_flag.clone();
    let handle = tokio::runtime::Handle::current();

    let mock = Arc::new(MockTileUpstreamClient::new_valid_1x1_png().with_before_fetch_hook(
        Arc::new(move |_z, _x, _y| {
            entered_c.notify_one();
            handle.block_on(async {
                while !released_flag_c.load(Ordering::SeqCst) {
                    release_c.notified().await;
                }
            });
        }),
    ));

    let map_cfg = RelayMapConfig {
        tile_proxy_enabled: true,
        bbox: Some(nairobi_bbox()),
        ..RelayMapConfig::default()
    };
    let (state, _) = boot_map_state(map_cfg, mock.clone(), None, clock, rng).await;
    let app = build_router(state.clone());
    let (nx, ny) = lat_lon_to_tile_xy(-1.29206, 36.82195, 15).unwrap();
    let uri = format!("/tiles/15/{nx}/{ny}.png");

    let waiter_notify = state.map_tile_proxy.waiter_joined_notify();
    let mut tasks = Vec::with_capacity(20);
    for _ in 0..20 {
        let app_c = app.clone();
        let uri_c = uri.clone();
        tasks.push(tokio::spawn(async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(&uri_c)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let corp = resp
                .headers()
                .get("cross-origin-resource-policy")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (status, corp, bytes)
        }));
    }

    // Wait deterministically for leader to enter upstream fetch AND all 19 followers to coalesce!
    entered.notified().await;
    while state.map_tile_proxy.waiter_count_for(15, nx, ny) < 19 {
        waiter_notify.notified().await;
    }
    assert_eq!(mock.fetch_count(), 1);
    assert_eq!(state.map_tile_proxy.inflight_count(), 1);

    // Release the single upstream fetch!
    released_flag.store(true, Ordering::SeqCst);
    release.notify_waiters();

    for task in tasks {
        let (status, corp, bytes) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(corp, "same-origin");
        assert_eq!(bytes.as_ref(), VALID_1X1_TRANSPARENT_PNG);
    }

    assert_eq!(
        mock.fetch_count(),
        1,
        "20 concurrent identical tile requests MUST coalesce into strictly 1 upstream fetch"
    );
    assert_eq!(state.map_tile_proxy.inflight_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neg_24c_inflight_cap_over_64_distinct_keys_fails_fast_with_503() {
    let clock = Arc::new(VirtualClock::new(1_700_925_000));
    let rng = Arc::new(SeededDeterministicRng::new(2404));

    let release = Arc::new(Notify::new());
    let released_flag = Arc::new(AtomicBool::new(false));
    let release_c = release.clone();
    let released_flag_c = released_flag.clone();
    let handle = tokio::runtime::Handle::current();

    let mock = Arc::new(MockTileUpstreamClient::new_valid_1x1_png().with_before_fetch_hook(
        Arc::new(move |_z, _x, _y| {
            handle.block_on(async {
                while !released_flag_c.load(Ordering::SeqCst) {
                    release_c.notified().await;
                }
            });
        }),
    ));

    let bbox = nairobi_bbox();
    // Zoom 17 over 0.20°×0.20° yields >70×70 = 4,900 valid in-bbox tiles -> plenty for 65 distinct keys!
    let (x_lo, x_hi, y_lo, y_hi) = bbox.tile_bounds_for_zoom(17).unwrap();
    assert!((x_hi - x_lo + 1) * (y_hi - y_lo + 1) >= 65);

    let map_cfg = RelayMapConfig {
        tile_proxy_enabled: true,
        bbox: Some(bbox),
        ..RelayMapConfig::default()
    };
    let (state, _) = boot_map_state(map_cfg, mock.clone(), None, clock, rng).await;
    let app = build_router(state.clone());

    let inflight_notify = state.map_tile_proxy.inflight_changed_notify();
    let mut coords = Vec::with_capacity(65);
    'outer: for x in x_lo..=x_hi {
        for y in y_lo..=y_hi {
            coords.push((x, y));
            if coords.len() == 65 {
                break 'outer;
            }
        }
    }

    let mut handles = Vec::with_capacity(MAP_TILE_MAX_INFLIGHT_KEYS);
    for &(x, y) in &coords[..MAP_TILE_MAX_INFLIGHT_KEYS] {
        let app_c = app.clone();
        handles.push(tokio::spawn(async move {
            app_c
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!("/tiles/17/{x}/{y}.png"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }));
    }

    // Deterministically await all 64 distinct keys entering the single-flight map (0 sleeps!)
    while state.map_tile_proxy.inflight_count() < MAP_TILE_MAX_INFLIGHT_KEYS {
        inflight_notify.notified().await;
    }
    assert_eq!(
        state.map_tile_proxy.inflight_count(),
        MAP_TILE_MAX_INFLIGHT_KEYS
    );

    // 65th distinct key MUST fail fast with 503 Service Unavailable!
    let (x65, y65) = coords[64];
    let overflow_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/tiles/17/{x65}/{y65}.png"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(overflow_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(state.map_tile_proxy.inflight_rejected_total(), 1);

    // Release barrier so all 64 spawned tasks finish cleanly
    released_flag.store(true, Ordering::SeqCst);
    release.notify_waiters();
    for h in handles {
        let _ = h.await.unwrap();
    }
    assert_eq!(state.map_tile_proxy.inflight_count(), 0);
}

#[tokio::test]
async fn neg_24c_clockport_lru_ttl_eviction_token_bucket_429_stale_fallback_and_payload_rejection() {
    let clock = Arc::new(VirtualClock::new(1_700_930_000));
    let rng = Arc::new(SeededDeterministicRng::new(2405));
    let tmp_cache = TempDirGuard::new("lru_disk");
    let bbox = nairobi_bbox();
    let (x_lo, _, y_lo, _) = bbox.tile_bounds_for_zoom(15).unwrap();

    // 1. Deterministic ClockPort LRU + ascending (z, x, y) tie-breaker + disk persistence
    // Cap at 3 tiles worth of bytes (3 * 67 = 201 bytes) AND max_files = 3
    let mock = Arc::new(MockTileUpstreamClient::new_valid_1x1_png());
    let map_cfg = RelayMapConfig {
        tile_proxy_enabled: true,
        bbox: Some(bbox),
        tile_cache_dir: Some(tmp_cache.0.clone()),
        tile_cache_max_bytes: (VALID_1X1_TRANSPARENT_PNG.len() * 3) as u64,
        tile_cache_max_files: 3,
        tile_cache_ttl_secs: MAP_TILE_CACHE_MIN_TTL_SECONDS,
        ..RelayMapConfig::default()
    };
    let (state, _) = boot_map_state(map_cfg, mock.clone(), None, clock.clone(), rng.clone()).await;
    let app = build_router(state.clone());

    // Fetch 3 tiles at identical ClockPort timestamp t = 1_700_930_000
    for dx in 0..3u32 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tiles/15/{}/{}.png", x_lo + dx, y_lo))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    assert_eq!(state.map_tile_proxy.cache_entry_count(), 3);
    assert_eq!(mock.fetch_count(), 3);

    // Advance ClockPort +10s and touch tile 0 (x_lo) so its last_accessed_at_unix becomes newer;
    // tiles 1 and 2 remain tied at t0 -> ascending (z, x, y) tie-breaker MUST evict tile 1 first!
    clock.advance_seconds(10);
    let hit0 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/15/{x_lo}/{y_lo}.png"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hit0.status(), StatusCode::OK);
    assert_eq!(mock.fetch_count(), 3, "tile 0 must be a fresh cache hit");

    // Fetch tile 3 (x_lo + 3) at t0 + 20 -> triggers LRU eviction of tile 1 (NOT tile 0, NOT tile 2!)
    clock.advance_seconds(10);
    let miss3 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/15/{}/{}.png", x_lo + 3, y_lo))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(miss3.status(), StatusCode::OK);
    assert_eq!(state.map_tile_proxy.cache_entry_count(), 3);
    assert_eq!(
        state.map_tile_proxy.cached_keys(),
        vec![(15, x_lo, y_lo), (15, x_lo + 2, y_lo), (15, x_lo + 3, y_lo)],
        "ClockPort LRU with ascending (z, x, y) tie-breaker MUST evict (15, x_lo+1, y_lo)"
    );
    assert!(
        !tmp_cache
            .0
            .join("15")
            .join((x_lo + 1).to_string())
            .join(format!("{y_lo}.png"))
            .exists(),
        "evicted tile file must be removed from disk cache"
    );

    // 2. TTL expiry + HTTP 429 Retry-After cooldown -> serves stale cached tile cleanly!
    clock.advance_seconds(MAP_TILE_CACHE_MIN_TTL_SECONDS + 1);
    mock.set_retry_after_429(120);
    let stale_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/15/{x_lo}/{y_lo}.png"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_ok.status(), StatusCode::OK);
    assert_eq!(
        stale_ok.into_body().collect().await.unwrap().to_bytes().as_ref(),
        VALID_1X1_TRANSPARENT_PNG
    );
    assert_eq!(state.map_tile_proxy.upstream_429_total(), 1);
    let fetches_at_429 = mock.fetch_count();

    // During 120s Retry-After cooldown, uncached tile fails without hitting upstream!
    let uncached_during_cd = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/15/{}/{}.png", x_lo + 4, y_lo))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(uncached_during_cd.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        mock.fetch_count(),
        fetches_at_429,
        "upstream MUST NOT be called while Retry-After cooldown is active"
    );

    // Advance VirtualClock past 120s cooldown & restore valid PNG -> upstream resumes!
    clock.advance_seconds(121);
    mock.set_response_bytes(VALID_1X1_TRANSPARENT_PNG.to_vec());
    let recovered = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/15/{}/{}.png", x_lo + 4, y_lo))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);

    // 3. Non-PNG HTML/SVG and >256 KiB oversized upstream payloads rejected (502, 0 cached!)
    mock.set_response_bytes(b"<html><body>spoofed error page</body></html>".to_vec());
    let bad_html = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/15/{}/{}.png", x_lo + 5, y_lo))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_html.status(), StatusCode::BAD_GATEWAY);
    assert!(!state
        .map_tile_proxy
        .cached_keys()
        .contains(&(15, x_lo + 5, y_lo)));

    let mut oversized = Vec::with_capacity(MAP_TILE_MAX_BYTES + 1);
    oversized.extend_from_slice(&PNG_MAGIC_HEADER);
    oversized.resize(MAP_TILE_MAX_BYTES + 1, 0xAA);
    assert!(validate_tile_png_payload(&oversized, "t-ovf").is_err());
    mock.set_response_bytes(oversized);
    let bad_size = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/15/{}/{}.png", x_lo + 6, y_lo))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_size.status(), StatusCode::BAD_GATEWAY);
    assert!(!state
        .map_tile_proxy
        .cached_keys()
        .contains(&(15, x_lo + 6, y_lo)));

    // 4. Outbound ClockPort token bucket (burst 8, sustained <= 2 req/s) & per-client-IP rate limiter
    let clock2 = Arc::new(VirtualClock::new(1_700_940_000));
    let mock2 = Arc::new(MockTileUpstreamClient::new_valid_1x1_png());
    let map_cfg2 = RelayMapConfig {
        tile_proxy_enabled: true,
        bbox: Some(bbox),
        ..RelayMapConfig::default()
    };
    let (state2, _) = boot_map_state(map_cfg2, mock2.clone(), None, clock2.clone(), rng).await;
    let app2 = build_router(state2.clone());
    let (x17_lo, _, y17_lo, _) = bbox.tile_bounds_for_zoom(17).unwrap();

    // First 8 distinct misses succeed at t=0 (consuming burst=8)
    for i in 0..8u32 {
        let r = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tiles/17/{}/{}.png", x17_lo + i, y17_lo))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "burst request #{i} must pass");
    }
    // 9th distinct miss at same second t=0 rejected by outbound token bucket (0 upstream call!)
    let ninth = app2
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/17/{}/{}.png", x17_lo + 8, y17_lo))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ninth.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mock2.fetch_count(), 8);

    // Advance VirtualClock by +1 second -> refills 2 tokens (<= 2 req/s)!
    clock2.advance_seconds(1);
    for i in 8..10u32 {
        let r = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tiles/17/{}/{}.png", x17_lo + i, y17_lo))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let third_after_1s = app2
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tiles/17/{}/{}.png", x17_lo + 10, y17_lo))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(third_after_1s.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mock2.fetch_count(), 10);

    // Untrusted direct peer spoofing X-Forwarded-For CANNOT bypass 120 req/min IP limit!
    let direct_peer: SocketAddr = "198.51.100.77:54321".parse().unwrap();
    for req_idx in 0..MAP_TILE_CLIENT_IP_MAX_REQ_PER_MIN {
        let mut req = Request::builder()
            .uri(format!("/tiles/17/{x17_lo}/{y17_lo}.png")) // cached tile -> fast
            .header("x-forwarded-for", format!("203.0.113.{}", (req_idx % 200) + 1))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(direct_peer));
        let r = app2.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let mut over_req = Request::builder()
        .uri(format!("/tiles/17/{x17_lo}/{y17_lo}.png"))
        .header("x-forwarded-for", "203.0.113.250")
        .body(Body::empty())
        .unwrap();
    over_req.extensions_mut().insert(ConnectInfo(direct_peer));
    let over_resp = app2.clone().oneshot(over_req).await.unwrap();
    assert_eq!(
        over_resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "untrusted spoofed X-Forwarded-For MUST NOT bypass 120 req/min tile IP limiter"
    );

    // Metrics endpoint exports static-label ADR-0007 gauges/counters cleanly
    let metrics_app = build_metrics_router(state2);
    let m_resp = metrics_app
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(m_resp.status(), StatusCode::OK);
    let m_text = String::from_utf8(
        m_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(m_text.contains("pca_map_tile_cache_bytes"));
    assert!(m_text.contains("pca_map_tile_cache_files"));
    assert!(m_text.contains("pca_map_tile_hits_total"));
    assert!(m_text.contains("pca_map_tile_misses_total"));
}

// =========================================================================
// NEG-24D: GET /api/v1/map/merchants Auth (401 Unauth, Tourist Allowed),
//          Zero `tile_url_template`, Out-of-BBox BTCMap Drop, & 0004 Parity
// =========================================================================

#[tokio::test]
async fn neg_24d_map_merchants_auth_tourist_zero_tile_url_template_and_btcmap_strict_bbox_drop() {
    let clock = Arc::new(VirtualClock::new(1_700_950_000));
    let rng = Arc::new(SeededDeterministicRng::new(2406));
    let bbox = nairobi_bbox();
    let map_cfg = RelayMapConfig {
        tile_proxy_enabled: true,
        btcmap_sync_enabled: true,
        bbox: Some(bbox),
        ..RelayMapConfig::default()
    };
    let (state, _) = boot_map_state(
        map_cfg,
        Arc::new(UnavailableTileUpstream),
        None,
        clock.clone(),
        rng.clone(),
    )
    .await;

    let merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "121212", "t-vm").unwrap();
    let tourist_mem = SeparatedKeyVault::generate_new(rng.as_ref(), "232323", "t-tm").unwrap();
    let tourist_db = SeparatedKeyVault::generate_new(rng.as_ref(), "343434", "t-tdb").unwrap();
    let outsider = SeparatedKeyVault::generate_new(rng.as_ref(), "454545", "t-out").unwrap();
    let banned = SeparatedKeyVault::generate_new(rng.as_ref(), "565656", "t-ban").unwrap();

    state
        .upsert_member(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-vm-add",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            banned.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            true,
            "t-ban-add",
        )
        .await
        .unwrap();
    state.register_active_tourist(tourist_mem.nostr_pubkey_hex64());

    // Also insert a DB-persisted `["tourist"]` row to prove SQL tourist resolution works
    state
        .pool
        .execute(
            "INSERT INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, '[\"tourist\"]', '[]', ?2, ?2, 0)",
            &[
                BindParam::Text(tourist_db.nostr_pubkey_hex64()),
                BindParam::I64(clock.now_unix()),
            ],
        )
        .await
        .unwrap();

    // Seed 1 verified storefront via self-service PUT (NO client-supplied `osm_node_id` permitted!)
    let app = build_router(state.clone());

    // SEC-ADR07-S1-03 (a): Client-supplied `osm_node_id` in self-service PUT MUST return HTTP 400!
    let forged_osm_body = serde_json::json!({
        "public_shop_lat_e5": -128500,
        "public_shop_lon_e5": 3682000,
        "landmark_label": "Kilimani Bitcoin Bakery",
        "osm_node_id": 12345,
        "publish_public_pin": true
    })
    .to_string();
    let forged_osm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/merchants/me/storefront")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &merchant,
                        "https://kimbo.map.example",
                        "PUT",
                        "/api/v1/merchants/me/storefront",
                        Some(&sha256_hex(forged_osm_body.as_bytes())),
                        "sf-forged-osm",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(forged_osm_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        forged_osm_resp.status(),
        StatusCode::BAD_REQUEST,
        "SEC-ADR07-S1-03: client-supplied osm_node_id MUST be rejected with HTTP 400"
    );

    let sf_body = serde_json::json!({
        "public_shop_lat_e5": -128500,
        "public_shop_lon_e5": 3682000,
        "landmark_label": "Kilimani Bitcoin Bakery",
        "shop_name": "Kilimani Bakery",
        "shop_category": "bakery",
        "publish_public_pin": true,
        "osm_sync_consent": true
    })
    .to_string();
    let sf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/merchants/me/storefront")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &merchant,
                        "https://kimbo.map.example",
                        "PUT",
                        "/api/v1/merchants/me/storefront",
                        Some(&sha256_hex(sf_body.as_bytes())),
                        "sf-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(sf_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_resp.status(), StatusCode::OK);
    let sf_json_initial: Value =
        serde_json::from_slice(&sf_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        sf_json_initial.get("osm_node_id").is_none() || sf_json_initial["osm_node_id"].is_null(),
        "initial self-service storefront creation MUST store osm_node_id = NULL"
    );

    // Simulate admin OSM publish setting server-owned osm_node_id = 999001
    state
        .pool
        .execute(
            "UPDATE verified_merchant_storefronts SET osm_node_id = 999001 WHERE merchant_pubkey = ?1",
            &[BindParam::Text(merchant.nostr_pubkey_hex64())],
        )
        .await
        .unwrap();

    // SEC-ADR07-S1-03 (b): Self-service PUT update MUST preserve pre-existing admin-stored osm_node_id!
    let sf_update_body = serde_json::json!({
        "public_shop_lat_e5": -128510,
        "public_shop_lon_e5": 3682010,
        "landmark_label": "Kilimani Bitcoin Bakery Updated",
        "shop_name": "Kilimani Bakery",
        "shop_category": "bakery",
        "publish_public_pin": true,
        "osm_sync_consent": true
    })
    .to_string();
    let sf_update_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/merchants/me/storefront")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &merchant,
                        "https://kimbo.map.example",
                        "PUT",
                        "/api/v1/merchants/me/storefront",
                        Some(&sha256_hex(sf_update_body.as_bytes())),
                        "sf-2-preserve-osm",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(sf_update_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_update_resp.status(), StatusCode::OK);
    let sf_update_json: Value =
        serde_json::from_slice(&sf_update_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        sf_update_json["osm_node_id"], 999001,
        "SEC-ADR07-S1-03: self-service PUT update MUST preserve server-stored osm_node_id"
    );

    // Seed regional BTCMap records:
    // - 1 valid in-bbox independent merchant (kept!)
    // - 1 valid in-bbox duplicate osm_node_id=999001 (deduplicated against verified storefront!)
    // - 1 out-of-bbox merchant in Mombasa (STRICTLY DROPPED — never clamped!)
    // - 1 malicious HTML/XSS name merchant (STRICTLY DROPPED!)
    let raw_btcmap = vec![
        RawBtcMapMerchantRecord {
            btcmap_id: "node:1001".to_string(),
            name: "Westlands Coffee Roasters".to_string(),
            category: "cafe".to_string(),
            lat: -1.26470,
            lon: 36.80410,
            osm_node_id: Some(1001),
        },
        RawBtcMapMerchantRecord {
            btcmap_id: "node:999001".to_string(),
            name: "Duplicate Kilimani Bakery".to_string(),
            category: "bakery".to_string(),
            lat: -1.28500,
            lon: 36.82000,
            osm_node_id: Some(999001),
        },
        RawBtcMapMerchantRecord {
            btcmap_id: "node:mombasa-oob".to_string(),
            name: "Mombasa Out Of Bounds Shop".to_string(),
            category: "shop".to_string(),
            lat: -4.04348,
            lon: 39.66821,
            osm_node_id: Some(555002),
        },
        RawBtcMapMerchantRecord {
            btcmap_id: "node:xss".to_string(),
            name: "<script>alert(1)</script>".to_string(),
            category: "cafe".to_string(),
            lat: -1.27000,
            lon: 36.81000,
            osm_node_id: Some(555003),
        },
    ];
    let stored_count = refresh_regional_btcmap_cache(
        &state.pool,
        &raw_btcmap,
        bbox,
        clock.now_unix(),
        "t-btc-sync",
    )
    .await
    .unwrap();
    assert_eq!(
        stored_count, 2,
        "out-of-bbox Mombasa & XSS records MUST be strictly dropped (never clamped)"
    );

    // 2 MiB payload cap & 500 row cap checks
    let too_large = vec![b' '; MAX_BTCMAP_RESPONSE_BYTES + 1];
    assert_eq!(
        parse_btcmap_json_payload(&too_large, "t-2mb")
            .unwrap_err()
            .code,
        ErrorCode::BlossomQuotaExceeded
    );
    let many: Vec<RawBtcMapMerchantRecord> = (0..600)
        .map(|i| RawBtcMapMerchantRecord {
            btcmap_id: format!("node:{i}"),
            name: format!("Shop {i}"),
            category: "shop".to_string(),
            lat: -1.25000,
            lon: 36.82000,
            osm_node_id: None,
        })
        .collect();
    assert_eq!(
        sanitize_and_filter_btcmap_records(&many, bbox).len(),
        MAX_BTCMAP_CACHED_MERCHANTS
    );

    // 1. Unauthenticated GET /api/v1/map/merchants -> 401 Unauthorized
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/map/merchants")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Outsider and banned member -> 403 Forbidden
    for (tag, denied_vault) in [("outsider", &outsider), ("banned", &banned)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/map/merchants")
                    .header(
                        "x-nostr-auth",
                        sign_nip98(
                            denied_vault,
                            "https://kimbo.map.example",
                            "GET",
                            "/api/v1/map/merchants",
                            None,
                            tag,
                            clock.now_unix(),
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{tag} must be 403");
    }

    // 3. Active Tourist (both in-memory and DB row!) -> 200 OK with ZERO `tile_url_template`!
    for (tag, allowed_vault) in [("tourist-mem", &tourist_mem), ("tourist-db", &tourist_db)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/map/merchants")
                    .header(
                        "x-nostr-auth",
                        sign_nip98(
                            allowed_vault,
                            "https://kimbo.map.example",
                            "GET",
                            "/api/v1/map/merchants",
                            None,
                            tag,
                            clock.now_unix(),
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{tag} must be allowed");
        let raw_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let raw_str = std::str::from_utf8(&raw_bytes).unwrap();
        assert!(
            !raw_str.contains("tile_url_template"),
            "SEC-ADR07-01: GET /api/v1/map/merchants MUST NEVER emit tile_url_template!"
        );
        let dto: MapMerchantsResponseDto = serde_json::from_str(raw_str).unwrap();
        assert!(dto.tile_proxy_enabled);
        assert!(dto.bbox.is_some());
        // 1 verified community storefront + 1 deduplicated in-bbox regional BTCMap merchant = 2!
        assert_eq!(dto.merchants.len(), 2);
        assert_eq!(dto.merchants[0].source, MapMerchantSource::CommunityVerified);
        assert!(dto.merchants[0].verified_by_community);
        assert_eq!(dto.merchants[1].source, MapMerchantSource::BtcmapRegional);
        assert!(!dto.merchants[1].verified_by_community);
        assert_eq!(dto.merchants[1].name, "Westlands Coffee Roasters");
    }

    // SEC-ADR07-01: #[serde(deny_unknown_fields)] MUST reject any forged `tile_url_template` field!
    let forged = r#"{"tile_proxy_enabled":true,"bbox":null,"merchants":[],"tile_url_template":"https://evil.example/{z}/{x}/{y}.png"}"#;
    assert!(serde_json::from_str::<MapMerchantsResponseDto>(forged).is_err());

    // SEC-ADR07-S1-01 + CR-ADR07-02: Banning an active tourist MUST evict in-memory standing AND
    // return HTTP 403 immediately on GET /api/v1/map/merchants (including raw DB is_banned = 1)!
    state
        .revoke_member_access_live(
            tourist_mem.nostr_pubkey_hex64(),
            &[],
            &[],
            true,
            None,
            "t-ban-tourist-mem",
        )
        .await
        .unwrap();
    let banned_t1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/map/merchants")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &tourist_mem,
                        "https://kimbo.map.example",
                        "GET",
                        "/api/v1/map/merchants",
                        None,
                        "t-ban-t1-req",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        banned_t1.status(),
        StatusCode::FORBIDDEN,
        "SEC-ADR07-S1-01: banned in-memory tourist MUST return HTTP 403"
    );

    // Even if an active tourist is still registered in RAM and banned directly in SQL,
    // is_active_tourist() MUST check DB is_banned first and return HTTP 403!
    state.register_active_tourist(tourist_db.nostr_pubkey_hex64());
    state
        .pool
        .execute(
            "UPDATE community_members SET is_banned = 1 WHERE pubkey_hex64 = ?1",
            &[BindParam::Text(tourist_db.nostr_pubkey_hex64())],
        )
        .await
        .unwrap();
    let banned_t2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/map/merchants")
                .header(
                    "x-nostr-auth",
                    sign_nip98(
                        &tourist_db,
                        "https://kimbo.map.example",
                        "GET",
                        "/api/v1/map/merchants",
                        None,
                        "t-ban-t2-req",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        banned_t2.status(),
        StatusCode::FORBIDDEN,
        "SEC-ADR07-S1-01: DB-banned tourist MUST fail closed with HTTP 403 even if cached in RAM"
    );
}

#[tokio::test]
async fn round2_remediation_osm_publish_boot_gate_max_files_eviction_ttl_floor_and_schema_default() {
    // 1. SEC-ADR07-S1-05 + CR-ADR07-04: FF_MAP_OSM_PUBLISH_ENABLED=true boot policy fail-closed checks
    let valid_bbox = "-1.35000,36.75000,-1.15000,36.95000";
    let valid_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let secret_canary = "SECRET_OSM_KEY_CANARY_DO_NOT_ECHO_999999999999999999999999999999";

    // Missing client_id
    assert_eq!(
        RelayMapConfig::from_env_lookup(
            |k| match k {
                "FF_MAP_OSM_PUBLISH_ENABLED" => Some("true".to_string()),
                "PCA_MAP_BBOX" => Some(valid_bbox.to_string()),
                "PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX" => Some(valid_key.to_string()),
                _ => None,
            },
            "t-osm-no-cid"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayFailClosedMisconfigured
    );

    // Empty / whitespace client_id
    for bad_cid in ["", "   ", "client with space", "cid\nnewline"] {
        assert_eq!(
            RelayMapConfig::from_env_lookup(
                |k| match k {
                    "FF_MAP_OSM_PUBLISH_ENABLED" => Some("true".to_string()),
                    "PCA_MAP_BBOX" => Some(valid_bbox.to_string()),
                    "PCA_OSM_CLIENT_ID" => Some(bad_cid.to_string()),
                    "PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX" => Some(valid_key.to_string()),
                    _ => None,
                },
                "t-osm-bad-cid"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
    }

    // Missing, all-zero, short, uppercase, or non-hex encryption key (ZERO secret echo!)
    let zero_key = "0".repeat(64);
    for bad_key in [
        None,
        Some(""),
        Some(zero_key.as_str()),
        Some("abcdef"),
        Some("ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"),
        Some(secret_canary),
    ] {
        let err = RelayMapConfig::from_env_lookup(
            |k| match k {
                "FF_MAP_OSM_PUBLISH_ENABLED" => Some("true".to_string()),
                "PCA_MAP_BBOX" => Some(valid_bbox.to_string()),
                "PCA_OSM_CLIENT_ID" => Some("kijiji-community-client-1".to_string()),
                "PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX" => bad_key.map(ToString::to_string),
                _ => None,
            },
            "t-osm-bad-key",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
        let detail = err.safe_detail.as_deref().unwrap_or("");
        assert!(!detail.contains(secret_canary) && !err.to_string().contains(secret_canary));
    }

    // Valid OSM publish config passes AND Debug output strictly redacts encryption key!
    let ok_osm_cfg = RelayMapConfig::from_env_lookup(
        |k| match k {
            "FF_MAP_OSM_PUBLISH_ENABLED" => Some("true".to_string()),
            "PCA_MAP_BBOX" => Some(valid_bbox.to_string()),
            "PCA_OSM_CLIENT_ID" => Some("kijiji-community-client-1".to_string()),
            "PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX" => Some(valid_key.to_string()),
            _ => None,
        },
        "t-osm-ok",
    )
    .unwrap();
    assert!(ok_osm_cfg.osm_publish_enabled);
    let dbg_str = format!("{ok_osm_cfg:?}");
    assert!(
        !dbg_str.contains(valid_key),
        "RelayMapConfig Debug MUST NEVER print raw PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX"
    );
    assert!(dbg_str.contains("<REDACTED_R3_3>"));

    // 2. PCA_TILE_CACHE_TTL_SECONDS < 604_800 env-rejection test (7-day OSM floor!)
    assert_eq!(
        RelayMapConfig::from_env_lookup(
            |k| match k {
                "PCA_TILE_CACHE_TTL_SECONDS" => Some("604799".to_string()),
                _ => None,
            },
            "t-ttl-low"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayFailClosedMisconfigured
    );
    let ok_ttl = RelayMapConfig::from_env_lookup(
        |k| match k {
            "PCA_TILE_CACHE_TTL_SECONDS" => Some("604800".to_string()),
            _ => None,
        },
        "t-ttl-ok",
    )
    .unwrap();
    assert_eq!(ok_ttl.tile_cache_ttl_secs, 604_800);

    // 3. max_files-only LRU eviction test (high 50 MiB byte cap, tile_cache_max_files = 2)
    let clock = Arc::new(VirtualClock::new(1_700_960_000));
    let rng = Arc::new(SeededDeterministicRng::new(2407));
    let bbox = nairobi_bbox();
    let (x_lo, _, y_lo, _) = bbox.tile_bounds_for_zoom(15).unwrap();
    let mock = Arc::new(MockTileUpstreamClient::new_valid_1x1_png());
    let map_cfg = RelayMapConfig {
        tile_proxy_enabled: true,
        bbox: Some(bbox),
        tile_cache_max_bytes: 50 * 1024 * 1024, // 50 MiB -> NEVER reached!
        tile_cache_max_files: 2,                // STRICTLY triggers file-count eviction!
        ..RelayMapConfig::default()
    };
    let (state, _) = boot_map_state(map_cfg, mock.clone(), None, clock.clone(), rng).await;
    let app = build_router(state.clone());

    for dx in 0..3u32 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tiles/15/{}/{}.png", x_lo + dx, y_lo))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        clock.advance_seconds(1);
    }
    assert_eq!(
        state.map_tile_proxy.cache_entry_count(),
        2,
        "max_files=2 MUST evict oldest tile even when byte budget is far below 50 MiB"
    );
    assert_eq!(
        state.map_tile_proxy.cached_keys(),
        vec![(15, x_lo + 1, y_lo), (15, x_lo + 2, y_lo)]
    );

    // 4. SEC-ADR07-S1-02: Verify DB default `publish_public_pin = 0` when omitted on SQL insert!
    let pk_def = "7".repeat(64);
    state
        .pool
        .execute(
            "INSERT INTO verified_merchant_storefronts \
             (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, landmark_label, updated_at_unix) \
             VALUES (?1, 'kimbo-map-test', -128500, 3682000, 'Unpublished Shop', 1700960000)",
            &[BindParam::Text(&pk_def)],
        )
        .await
        .unwrap();
    let def_pin_flag = state
        .pool
        .fetch_scalar_i32(
            "SELECT publish_public_pin FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1",
            &[BindParam::Text(&pk_def)],
        )
        .await
        .unwrap();
    assert_eq!(
        def_pin_flag, 0,
        "SEC-ADR07-S1-02: verified_merchant_storefronts.publish_public_pin MUST default to 0"
    );

    // 5. SEC-ADR07-S1-04 + SEC-ADR07-S1-07: Caddyfiles omit tile Cache-Control override & use (?i) + "' regex
    let root = repo_root();
    for rel in ["infra/caddy/Caddyfile", "infra/caddy/Caddyfile.local"] {
        let text = std::fs::read_to_string(root.join(rel)).unwrap();
        assert!(
            !text.contains("Cache-Control \"public, max-age=604800\""),
            "{rel} MUST NOT override relay-server per-status Cache-Control on /tiles/*"
        );
        assert!(
            text.contains(r#"(?i)/admin/osm-callback\\?[^\\s\"'<>]+"#),
            "{rel} MUST enforce case-insensitive quote-safe /admin/osm-callback query redaction"
        );
    }
}

#[tokio::test]
async fn adr0007_migration_0004_rollback_drill_and_two_stage_otel_parity() {
    let root = repo_root();
    let up_0004 =
        std::fs::read_to_string(root.join("migrations/relay_sqlite/0004_merchant_storefronts.sql"))
            .unwrap();
    let down_0004 = std::fs::read_to_string(
        root.join("migrations/relay_sqlite/0004_merchant_storefronts.down.sql"),
    )
    .unwrap();
    let pg_up_0004 = std::fs::read_to_string(
        root.join("migrations/relay_postgres/0004_merchant_storefronts.sql"),
    )
    .unwrap();
    let pg_down_0004 = std::fs::read_to_string(
        root.join("migrations/relay_postgres/0004_merchant_storefronts.down.sql"),
    )
    .unwrap();
    assert!(pg_up_0004.contains("verified_merchant_storefronts"));
    assert!(pg_up_0004.contains("regional_btcmap_merchants"));
    assert!(pg_down_0004.contains("DROP TABLE IF EXISTS regional_btcmap_merchants"));
    assert!(pg_down_0004.contains("DROP TABLE IF EXISTS verified_merchant_storefronts"));

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    // 0004 tables exist after init_sqlite_pool; apply down -> tables gone -> re-apply up -> back cleanly!
    for stmt in down_0004.split(';') {
        let s = stmt.trim();
        if !s.is_empty() && !s.starts_with("--") {
            sqlx::query(s).execute(&pool).await.unwrap();
        }
    }
    let after_down: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('verified_merchant_storefronts', 'regional_btcmap_merchants')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_down, 0);

    for stmt in up_0004.split(';') {
        let trimmed: String = stmt
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        let s = trimmed.trim();
        if !s.is_empty() {
            sqlx::query(s).execute(&pool).await.unwrap();
        }
    }
    let after_up: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('verified_merchant_storefronts', 'regional_btcmap_merchants')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_up, 2);

    // Stage-2 OTel collector parity check: ALL 15 ADR-0007 keys & OSM callback URI scrubber present!
    let otel_yaml = std::fs::read_to_string(root.join("infra/compose/otel-collector.yaml")).unwrap();
    for key in [
        "osm_access_token",
        "osm_refresh_token",
        "osm_oauth_code",
        "osm_oauth_state",
        "osm_code_verifier",
        "osm_client_secret",
        "pca_osm_token_encryption_key_hex",
        "token_ciphertext_b64",
        "token_nonce_b64",
        "public_shop_lat",
        "public_shop_lon",
        "public_shop_lat_e5",
        "public_shop_lon_e5",
        "lat_e5",
        "lon_e5",
    ] {
        assert!(
            otel_yaml.contains(key),
            "Stage-2 otel-collector.yaml missing ADR-0007 redaction key: {key}"
        );
    }
    assert!(otel_yaml.contains("/admin/osm-callback"));
    assert!(otel_yaml.contains("<REDACTED_OAUTH_CALLBACK>"));
}
