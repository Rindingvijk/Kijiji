//! Phase 4 Slice 5 Negative Security Regression Suite (`NEG-15`):
//! Wallet-Bound Lightning Addresses (`lud16`), Handle Anti-Squatting, Zero-Enumeration `nostr.json`,
//! NIP-57 `kind: 9734`/`9735` Multi-Element Relay Bypass Defense, `#program-mothers` Channel-Scope
//! Isolation (Live + REQ + Sovereign Export/Import), `payment_hash` Replay Defense, Self-Attested
//! Signer Rejection, and Mode A Publisher Isolation (`SEC-P4S5-01`..`SEC-P4S5-10`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode},
};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::{
    handles_and_profiles::{confusable_skeleton, handle_skeleton, normalize_and_validate_handle},
    moderation_and_blossom::sha256_hex,
    nip42::RelayBootConfig,
    nip57::{
        encode_deterministic_bolt11_for_nip57, validate_local_zap_request_9734,
        verify_local_zap_receipt_envelope,
    },
    scope_firewall::validate_outbound_scope,
};
use core_types::{
    CommunityLnurlMode, CommunityLnurlProfileV1, CommunityRole, DirectoryCard7Fields, ErrorCode,
    RelayScope, DEFAULT_HANDLE_RESERVATION_TTL_SECONDS, PRIVILEGED_HANDLE_COOLDOWN_SECONDS,
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use relay_server::{
    sovereign_export::{export_community_bundle, import_community_bundle_into_fresh_db},
    startup_preflight::RelayServerConfig,
    ws_transport::{build_router, init_sqlite_pool, RelayAppState},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};
use tower::ServiceExt;

fn make_mode_a_config(
    owner_pk: &str,
    lnurl_signer_pk: &str,
    expose_public_nip05: bool,
) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "kimbo-ruiru".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: "wss://kimbo.bitcoinbabies.org".to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: "https://media.kimbo.bitcoinbabies.org".to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "Bitcoin Babies Kimbo".to_string(),
            welcome_summary: "Closed Bitcoin circular economy community.".to_string(),
            approx_member_count: 150,
            verified_merchant_count: 18,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec![],
        },
        lnurl_profile: Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::SelfHostedCommunityLnurl,
            lnurl_domain: "kimbo.bitcoinbabies.org".to_string(),
            nip05_domain: Some("kimbo.bitcoinbabies.org".to_string()),
            authoritative_lnurl_nostr_pubkey: lnurl_signer_pk.to_string(),
            zap_receipt_publisher_pubkey: Some(lnurl_signer_pk.to_string()),
            expose_public_nip05,
            allow_custom_byo_lud16: true,
        }),
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    }
}

fn sign_relay_nip98(
    vault: &SeparatedKeyVault,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    nonce: &str,
    now_unix: i64,
) -> String {
    let ev = vault
        .sign_nostr_event(
            now_unix,
            27235,
            vec![
                vec!["method".to_string(), method.to_string()],
                vec![
                    "u".to_string(),
                    format!("https://kimbo.bitcoinbabies.org{path}"),
                ],
                vec!["payload".to_string(), sha256_hex(body_bytes)],
                vec!["nonce".to_string(), nonce.to_string()],
            ],
            String::new(),
            "t-nip98-handle",
        )
        .unwrap();
    serde_json::to_string(&ev).unwrap()
}

async fn put_handle(
    app: &axum::Router,
    vault: &SeparatedKeyVault,
    slot: &str,
    handle: &str,
    status: &str,
    nonce: &str,
    now_unix: i64,
) -> (StatusCode, Value) {
    let path = format!("/api/v1/handles/{slot}");
    let body = serde_json::json!({ "handle": handle, "status": status }).to_string();
    let auth = sign_relay_nip98(vault, "PUT", &path, body.as_bytes(), nonce, now_unix);
    let req = Request::builder()
        .method(Method::PUT)
        .uri(&path)
        .header("content-type", "application/json")
        .header("x-nostr-auth", auth)
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let code = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (code, json)
}

#[tokio::test]
async fn neg_15_handle_reservation_404_squatting_rename_caps_cooldowns_and_zero_enum_nostr_json() {
    let rng = Arc::new(SeededDeterministicRng::new(1515));
    let clock = Arc::new(VirtualClock::new(1_700_700_000));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl_signer = SeparatedKeyVault::generate_new(rng.as_ref(), "999999", "t-lnurl").unwrap();
    let merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-mer").unwrap();
    let manager = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-mgr").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-nb").unwrap();
    let probation = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-prob").unwrap();

    // 1. Default `expose_public_nip05 == false` ALWAYS returns `200 {"names":{}}`!
    let pool_priv = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state_priv = RelayAppState::try_new(
        pool_priv,
        make_mode_a_config(
            owner.nostr_pubkey_hex64(),
            lnurl_signer.nostr_pubkey_hex64(),
            false,
        ),
        clock.clone(),
        rng.clone(),
        "t-priv-boot",
    )
    .await
    .unwrap();
    state_priv
        .upsert_member(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-adm-m",
        )
        .await
        .unwrap();
    let app_priv = build_router(state_priv);
    let (st, _) = put_handle(
        &app_priv,
        &merchant,
        "personal",
        "grace",
        "active",
        "n-priv-1",
        clock.now_unix(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let resp = app_priv
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/nostr.json?name=grace")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body, serde_json::json!({ "names": {} }));

    // 2. Opt-in `expose_public_nip05 == true` still enforces active-only, zero-enum, and LNURL 404 while reserved!
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(
        pool.clone(),
        make_mode_a_config(
            owner.nostr_pubkey_hex64(),
            lnurl_signer.nostr_pubkey_hex64(),
            true,
        ),
        clock.clone(),
        rng.clone(),
        "t-pub-boot",
    )
    .await
    .unwrap();
    state
        .upsert_member(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-m1",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            manager.nostr_pubkey_hex64(),
            &[CommunityRole::ShopManager],
            &[],
            false,
            "t-m2",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            neighbor.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-m3",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            probation.nostr_pubkey_hex64(),
            &[CommunityRole::ProbationMember],
            &[],
            false,
            "t-m4",
        )
        .await
        .unwrap();
    let app = build_router(state.clone());

    // Blossom-origin NIP-98 token MUST fail on relay-origin PUT /api/v1/handles/personal!
    let bad_body = serde_json::json!({ "handle": "grace", "status": "active" }).to_string();
    let blossom_ev = merchant
        .sign_nostr_event(
            clock.now_unix(),
            27235,
            vec![
                vec!["method".to_string(), "PUT".to_string()],
                vec![
                    "u".to_string(),
                    "https://media.kimbo.bitcoinbabies.org/api/v1/handles/personal".to_string(),
                ],
                vec!["payload".to_string(), sha256_hex(bad_body.as_bytes())],
            ],
            String::new(),
            "t-bad-orig",
        )
        .unwrap();
    let bad_orig_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/handles/personal")
                .header("x-nostr-auth", serde_json::to_string(&blossom_ev).unwrap())
                .body(Body::from(bad_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_orig_resp.status(), StatusCode::UNAUTHORIZED);

    // Reserve while LockedUnbacked -> BOTH /.well-known/lnurlp/grace (404) AND nostr.json ({"names":{}}) hide it!
    let (code, body) = put_handle(
        &app,
        &merchant,
        "shop",
        "mamagrace",
        "reserved_pending_backup",
        "n1",
        clock.now_unix(),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert!(body["lud16"].is_null());

    let lnurl_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/lnurlp/mamagrace")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lnurl_res.status(), StatusCode::NOT_FOUND);

    let nip05_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/nostr.json?name=mamagrace")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nip05_res.status(), StatusCode::OK);
    let nip05_body: Value =
        serde_json::from_slice(&nip05_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(nip05_body, serde_json::json!({ "names": {} }));

    // Activate Shop handle -> BOTH /.well-known/lnurlp/mamagrace (200 allowsNostr+nostrPubkey) AND nostr.json resolve!
    let (code, body) = put_handle(
        &app,
        &merchant,
        "shop",
        "mamagrace",
        "active",
        "n2",
        clock.now_unix(),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["lud16"], "mamagrace@kimbo.bitcoinbabies.org");

    // CR-P4S5-05: Idempotent PUT /api/v1/handles/shop with same active handle MUST NOT bump payout_target_updated_at_unix!
    let initial_pin_ts: Option<i64> = sqlx::query_scalar(
        "SELECT payout_target_updated_at_unix FROM community_members WHERE pubkey_hex64 = ?1",
    )
    .bind(merchant.nostr_pubkey_hex64())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(initial_pin_ts, Some(clock.now_unix()));
    clock.advance_seconds(120);
    let (idem_code, _) = put_handle(
        &app,
        &merchant,
        "shop",
        "mamagrace",
        "active",
        "n2-idem",
        clock.now_unix(),
    )
    .await;
    assert_eq!(idem_code, StatusCode::OK);
    let after_idem_pin_ts: Option<i64> = sqlx::query_scalar(
        "SELECT payout_target_updated_at_unix FROM community_members WHERE pubkey_hex64 = ?1",
    )
    .bind(merchant.nostr_pubkey_hex64())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_idem_pin_ts, initial_pin_ts);

    // SEC-P4S5-CODE-04: Reject active -> reserved_pending_backup downgrade (prevents 30d cooldown bypass!)
    let (downgrade_code, downgrade_json) = put_handle(
        &app,
        &merchant,
        "shop",
        "mamagrace",
        "reserved_pending_backup",
        "n2-downgrade",
        clock.now_unix(),
    )
    .await;
    assert_eq!(downgrade_code, StatusCode::CONFLICT);
    assert_eq!(
        downgrade_json["error"],
        ErrorCode::HandleFormatInvalid.as_str()
    );

    // QA-P4S5-02: PUT /api/v1/handles/{slot} rejects unknown field `"lnurl_nostr_pubkey"` (`400 HANDLE_FORMAT_INVALID`)!
    let evil_body = serde_json::json!({
        "handle": "evil_inject",
        "status": "active",
        "lnurl_nostr_pubkey": neighbor.nostr_pubkey_hex64(),
    })
    .to_string();
    let evil_auth = sign_relay_nip98(
        &neighbor,
        "PUT",
        "/api/v1/handles/personal",
        evil_body.as_bytes(),
        "n-evil-lnurl-pk",
        clock.now_unix(),
    );
    let evil_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/handles/personal")
                .header("content-type", "application/json")
                .header("x-nostr-auth", evil_auth)
                .body(Body::from(evil_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evil_resp.status(), StatusCode::BAD_REQUEST);
    let evil_json: Value = serde_json::from_slice(
        &evil_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(evil_json["error"], ErrorCode::HandleFormatInvalid.as_str());

    let lnurl_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/lnurlp/mamagrace")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lnurl_ok.status(), StatusCode::OK);
    let lnurl_json: Value =
        serde_json::from_slice(&lnurl_ok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(lnurl_json["allowsNostr"], true);
    assert_eq!(lnurl_json["nostrPubkey"], lnurl_signer.nostr_pubkey_hex64());

    // Missing ?name= returns uniform 200 {"names":{}} (zero roster enumeration!)
    let no_name = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/nostr.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_name.status(), StatusCode::OK);
    let no_name_json: Value =
        serde_json::from_slice(&no_name.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(no_name_json, serde_json::json!({ "names": {} }));

    // ShopManager CANNOT mutate /api/v1/handles/shop (`MERCHANT_MANAGER_PAYOUT_EDIT_FORBIDDEN`)!
    let (mgr_code, mgr_json) = put_handle(
        &app,
        &manager,
        "shop",
        "hijackshop",
        "active",
        "n-mgr",
        clock.now_unix(),
    )
    .await;
    assert_eq!(mgr_code, StatusCode::FORBIDDEN);
    assert_eq!(
        mgr_json["error"],
        ErrorCode::MerchantManagerPayoutEditForbidden.as_str()
    );

    // Squatting & confusable lookalikes (`mama.grace`, `m4magrace`, `adm1n`) fail closed!
    assert_eq!(handle_skeleton("mama.grace"), "mamagrace");
    assert_eq!(confusable_skeleton("m4magrace"), "mamagrace");
    assert_eq!(
        normalize_and_validate_handle("adm1n", "t-adm1n").unwrap_err().code,
        ErrorCode::HandleReservedOrImpersonation
    );
    let (c_skel, j_skel) = put_handle(
        &app,
        &neighbor,
        "personal",
        "mama.grace",
        "active",
        "n-skel",
        clock.now_unix(),
    )
    .await;
    assert_eq!(c_skel, StatusCode::CONFLICT);
    assert_eq!(j_skel["error"], ErrorCode::HandleAlreadyTaken.as_str());

    let (c_conf, j_conf) = put_handle(
        &app,
        &neighbor,
        "personal",
        "m4magrace",
        "active",
        "n-conf",
        clock.now_unix(),
    )
    .await;
    assert_eq!(c_conf, StatusCode::CONFLICT);
    assert_eq!(
        j_conf["error"],
        ErrorCode::HandleReservedOrImpersonation.as_str()
    );

    // ProbationMember gets 1 initial reserve, 0 renames (`RELAY_RATE_LIMITED`)!
    let (p1, _) = put_handle(
        &app,
        &probation,
        "personal",
        "newcomer_a",
        "reserved_pending_backup",
        "n-p1",
        clock.now_unix(),
    )
    .await;
    assert_eq!(p1, StatusCode::OK);
    let (p2, j_p2) = put_handle(
        &app,
        &probation,
        "personal",
        "newcomer_b",
        "reserved_pending_backup",
        "n-p2",
        clock.now_unix(),
    )
    .await;
    assert_eq!(p2, StatusCode::FORBIDDEN);
    assert_eq!(j_p2["error"], ErrorCode::RelayRateLimited.as_str());

    // Neighbor gets max 2 renames / 30 days (3rd rename -> 429 RELAY_RATE_LIMITED)
    assert_eq!(
        put_handle(&app, &neighbor, "personal", "nb_one", "active", "n-r0", clock.now_unix())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        put_handle(&app, &neighbor, "personal", "nb_two", "active", "n-r1", clock.now_unix())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        put_handle(&app, &neighbor, "personal", "nb_three", "active", "n-r2", clock.now_unix())
            .await
            .0,
        StatusCode::OK
    );
    let (r3_code, r3_json) = put_handle(
        &app,
        &neighbor,
        "personal",
        "nb_four",
        "active",
        "n-r3",
        clock.now_unix(),
    )
    .await;
    assert_eq!(r3_code, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r3_json["error"], ErrorCode::RelayRateLimited.as_str());

    // Merchant renames `mamagrace` -> `mamagrace_two`: `mamagrace` (and confusable `m4magrac3`) enters 30-day cooldown!
    assert_eq!(
        put_handle(
            &app,
            &merchant,
            "shop",
            "mamagrace_two",
            "active",
            "n-mren",
            clock.now_unix(),
        )
        .await
        .0,
        StatusCode::OK
    );

    // QA-P4S5-02: Ordinary `neighbor` is BLOCKED (`409 HANDLE_RESERVED_OR_IMPERSONATION`) on BOTH
    // `mamagrace` AND confusable `m4magrac3` during the 30d cooldown!
    let (nb_cd_code, nb_cd_json) = put_handle(
        &app,
        &neighbor,
        "personal",
        "mamagrace",
        "active",
        "n-nb-cd-exact",
        clock.now_unix() + 10,
    )
    .await;
    assert_eq!(nb_cd_code, StatusCode::CONFLICT);
    assert_eq!(
        nb_cd_json["error"],
        ErrorCode::HandleReservedOrImpersonation.as_str()
    );
    let (nb_conf_code, nb_conf_json) = put_handle(
        &app,
        &neighbor,
        "personal",
        "m4magrac3",
        "active",
        "n-nb-cd-conf",
        clock.now_unix() + 11,
    )
    .await;
    assert_eq!(nb_conf_code, StatusCode::CONFLICT);
    assert_eq!(
        nb_conf_json["error"],
        ErrorCode::HandleReservedOrImpersonation.as_str()
    );

    // Merchant releases a second handle (`mamagrace_two` -> `mamagrace_three`) to prove Owner/BoardAdmin bypass works during cooldown
    assert_eq!(
        put_handle(
            &app,
            &merchant,
            "shop",
            "mamagrace_three",
            "active",
            "n-mren-2",
            clock.now_unix() + 12,
        )
        .await
        .0,
        StatusCode::OK
    );
    let (cd_code, cd_json) = put_handle(
        &app,
        &owner,
        "personal",
        "mamagrace_two",
        "active",
        "n-own-ok",
        clock.now_unix() + 13,
    )
    .await;
    assert_eq!(cd_code, StatusCode::OK, "owner bypass failed: {cd_json}");

    // Atomic eviction of expired 7-day `reserved_pending_backup` handle (`QA-P4S5-02`):
    // `probation` still holds `newcomer_a` as `reserved_pending_backup` (7-day TTL).
    // Before 7 days, `manager` gets 409 HANDLE_ALREADY_TAKEN; after 7d + 1s, `manager` claims `newcomer_a` cleanly!
    let (pre_exp_code, pre_exp_json) = put_handle(
        &app,
        &manager,
        "personal",
        "newcomer_a",
        "active",
        "n-pre-exp",
        clock.now_unix() + 20,
    )
    .await;
    assert_eq!(pre_exp_code, StatusCode::CONFLICT);
    assert_eq!(pre_exp_json["error"], ErrorCode::HandleAlreadyTaken.as_str());

    clock.advance_seconds(DEFAULT_HANDLE_RESERVATION_TTL_SECONDS as i64 + 1);
    let (post_exp_code, post_exp_json) = put_handle(
        &app,
        &manager,
        "personal",
        "newcomer_a",
        "active",
        "n-post-exp",
        clock.now_unix(),
    )
    .await;
    assert_eq!(
        post_exp_code,
        StatusCode::OK,
        "expired reserved handle eviction failed: {post_exp_json}"
    );

    // Advance past full 30-day privileged cooldown -> `neighbor` IS now ALLOWED to claim `mamagrace`!
    clock.advance_seconds(PRIVILEGED_HANDLE_COOLDOWN_SECONDS as i64 + 1);
    let (after_cd_code, after_cd_json) = put_handle(
        &app,
        &neighbor,
        "personal",
        "mamagrace",
        "active",
        "n-nb-after-cd",
        clock.now_unix(),
    )
    .await;
    assert_eq!(
        after_cd_code,
        StatusCode::OK,
        "expected neighbor allowed after 30d cooldown expiry: {after_cd_json}"
    );

    // Loopback-only X-Forwarded-For check: non-loopback peer spoofing XFF cannot bypass per-IP rate limit
    let spoofed_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 44321);
    for i in 0..60 {
        let mut req = Request::builder()
            .uri("/.well-known/nostr.json?name=nb_three")
            .header("x-forwarded-for", format!("198.51.100.{i}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(spoofed_peer));
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let mut blocked_req = Request::builder()
        .uri("/.well-known/nostr.json?name=nb_three")
        .header("x-forwarded-for", "198.51.100.250")
        .body(Body::empty())
        .unwrap();
    blocked_req
        .extensions_mut()
        .insert(ConnectInfo(spoofed_peer));
    let blocked_resp = app.clone().oneshot(blocked_req).await.unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // Banning merchant immediately evicts them from /.well-known/lnurlp/{handle} (404) & nostr.json ({"names":{}})!
    state
        .revoke_member_access_live(
            merchant.nostr_pubkey_hex64(),
            &[],
            &[],
            true,
            None,
            "t-ban-mer",
        )
        .await
        .unwrap();
    let banned_lnurl = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/lnurlp/mamagrace_three")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(banned_lnurl.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn neg_15_nip57_multi_relays_channel_scope_payment_hash_replay_self_signed_and_export_crosscheck()
{
    let rng = Arc::new(SeededDeterministicRng::new(9735));
    let clock = Arc::new(VirtualClock::new(1_700_800_000));
    let canonical_wss = "wss://kimbo.bitcoinbabies.org";

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl_signer = SeparatedKeyVault::generate_new(rng.as_ref(), "999999", "t-lnurl").unwrap();
    let mother = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-mom").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-nb").unwrap();

    // 1. Multi-element `relays` smuggling rejected in BOTH `nip57` AND `scope_firewall` (`NEG-01`)
    let smuggled_9734 = owner
        .sign_nostr_event(
            clock.now_unix(),
            9734,
            vec![
                vec!["-".to_string()],
                vec![
                    "relays".to_string(),
                    canonical_wss.to_string(),
                    "wss://relay.damus.io".to_string(),
                ],
                vec!["p".to_string(), mother.nostr_pubkey_hex64().to_string()],
            ],
            String::new(),
            "t-smug-9734",
        )
        .unwrap();
    assert_eq!(
        validate_local_zap_request_9734(&smuggled_9734, canonical_wss, false, true, "t-smug")
            .unwrap_err()
            .code,
        ErrorCode::RelayScopeLeakBlocked
    );
    let smuggled_desc = serde_json::to_string(&smuggled_9734).unwrap();
    let smuggled_9735 = lnurl_signer
        .sign_nostr_event(
            clock.now_unix(),
            9735,
            vec![
                vec!["p".to_string(), mother.nostr_pubkey_hex64().to_string()],
                vec!["description".to_string(), smuggled_desc],
            ],
            String::new(),
            "t-smug-9735",
        )
        .unwrap();
    assert_eq!(
        validate_outbound_scope(
            &smuggled_9735,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            "t-smug-fw",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    // 2. Boot live Mode A relay & connect Owner, Mother, Neighbor, and ModeAZapPublisher
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(
        pool.clone(),
        make_mode_a_config(
            owner.nostr_pubkey_hex64(),
            lnurl_signer.nostr_pubkey_hex64(),
            false,
        ),
        clock.clone(),
        rng.clone(),
        "t-z-boot",
    )
    .await
    .unwrap();
    state
        .upsert_member(
            mother.nostr_pubkey_hex64(),
            &[CommunityRole::ProgramMember],
            &[],
            false,
            "t-z-mom",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            neighbor.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-z-nb",
        )
        .await
        .unwrap();

    // Non-human LNURL signer CANNOT be inserted into community_members (`SEC-P4S5-01`/`02`)!
    assert_eq!(
        state
            .upsert_member(
                lnurl_signer.nostr_pubkey_hex64(),
                &[CommunityRole::Neighbor],
                &[],
                false,
                "t-z-col",
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://{addr}/ws");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    async fn authed_ws(
        ws_url: &str,
        canonical_wss: &str,
        vault: &SeparatedKeyVault,
        now_unix: i64,
    ) -> tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    > {
        let (mut ws, _) = connect_async(ws_url).await.unwrap();
        let auth_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let parsed: Vec<Value> = serde_json::from_str(&auth_frame).unwrap();
        assert_eq!(parsed[0], "AUTH");
        let challenge = parsed[1].as_str().unwrap();
        let auth_ev = vault
            .sign_nip42_auth_with_trace(canonical_wss, canonical_wss, challenge, now_unix, "t-auth")
            .unwrap();
        ws.send(WsMessage::Text(
            serde_json::json!(["AUTH", auth_ev]).to_string().into(),
        ))
        .await
        .unwrap();
        let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let ok_parsed: Vec<Value> = serde_json::from_str(&ok_frame).unwrap();
        assert_eq!(ok_parsed[2], true, "AUTH failed: {ok_frame}");
        ws
    }

    let mut mom_ws = authed_ws(&ws_url, canonical_wss, &mother, clock.now_unix()).await;
    let mut nb_ws = authed_ws(&ws_url, canonical_wss, &neighbor, clock.now_unix()).await;
    let mut pub_ws = authed_ws(&ws_url, canonical_wss, &lnurl_signer, clock.now_unix()).await;

    // 3. ModeAZapPublisher hard-rejects REQ and kind != 9735 (`SEC-P4S5-01`)!
    pub_ws
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "pub-sub", {}]).to_string().into(),
        ))
        .await
        .unwrap();
    let pub_req_resp: Vec<Value> =
        serde_json::from_str(&pub_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(pub_req_resp[0], "CLOSED");
    assert!(pub_req_resp[2]
        .as_str()
        .unwrap()
        .contains(ErrorCode::RelayChannelAclDenied.as_str()));

    let pub_note = lnurl_signer
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "forbidden note from publisher".to_string(),
            "t-pub-note",
        )
        .unwrap();
    pub_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", pub_note]).to_string().into(),
        ))
        .await
        .unwrap();
    let pub_ev_resp: Vec<Value> =
        serde_json::from_str(&pub_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(pub_ev_resp[2], false);
    assert!(pub_ev_resp[3]
        .as_str()
        .unwrap()
        .contains(ErrorCode::RelayKindUnsupported.as_str()));

    // 4. Mother publishes a `#program-mothers` post; Neighbor subscribes wildcard `{}`
    nb_ws
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "nb-wild", {}]).to_string().into(),
        ))
        .await
        .unwrap();
    let eose: Vec<Value> =
        serde_json::from_str(&nb_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(eose[0], "EOSE");

    let mothers_post = mother
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "program-mothers".to_string()],
            ],
            "Maternal savings circle check-in".to_string(),
            "t-mpost",
        )
        .unwrap();
    mom_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", mothers_post]).to_string().into(),
        ))
        .await
        .unwrap();
    let mp_ok: Vec<Value> =
        serde_json::from_str(&mom_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(mp_ok[2], true);

    // 5. Build valid kind:9735 targeting `#program-mothers` post + test self-attested rejection!
    let zap_9734 = owner
        .sign_nostr_event(
            clock.now_unix(),
            9734,
            vec![
                vec!["-".to_string()],
                vec!["relays".to_string(), canonical_wss.to_string()],
                vec!["p".to_string(), mother.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), mothers_post.id.clone()],
                vec!["amount".to_string(), "21000".to_string()],
            ],
            "Support mothers!".to_string(),
            "t-z9734",
        )
        .unwrap();
    let desc_raw = serde_json::to_string(&zap_9734).unwrap();
    let desc_hash: [u8; 32] = Sha256::digest(desc_raw.as_bytes()).into();
    let preimage = [0x99u8; 32];
    let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
    let bolt11 = encode_deterministic_bolt11_for_nip57(
        Some(21_000),
        clock.now_unix() as u64,
        3600,
        &payment_hash,
        &desc_hash,
        &[0x44u8; 65],
    );

    // Self-attested fake kind:9735 signed by Mother (instead of pinned lnurl_signer) -> REJECTED (`SEC-P4S5-02`)!
    let self_signed_9735 = mother
        .sign_nostr_event(
            clock.now_unix(),
            9735,
            vec![
                vec!["p".to_string(), mother.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), mothers_post.id.clone()],
                vec!["bolt11".to_string(), bolt11.clone()],
                vec!["description".to_string(), desc_raw.clone()],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            String::new(),
            "t-self-9735",
        )
        .unwrap();
    assert_eq!(
        verify_local_zap_receipt_envelope(
            &self_signed_9735,
            lnurl_signer.nostr_pubkey_hex64(),
            canonical_wss,
            true,
            false,
            "t-self-ver",
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletZapReceiptInvalid
    );
    mom_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", self_signed_9735])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let self_resp: Vec<Value> =
        serde_json::from_str(&mom_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(self_resp[2], false);
    assert!(self_resp[3]
        .as_str()
        .unwrap()
        .contains(ErrorCode::WalletZapReceiptInvalid.as_str()));

    // Genuine Mode A published kind:9735 succeeds!
    let real_9735 = lnurl_signer
        .sign_nostr_event(
            clock.now_unix(),
            9735,
            vec![
                vec!["p".to_string(), mother.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), mothers_post.id.clone()],
                vec!["P".to_string(), owner.nostr_pubkey_hex64().to_string()],
                vec!["bolt11".to_string(), bolt11.clone()],
                vec!["description".to_string(), desc_raw.clone()],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            String::new(),
            "t-real-9735",
        )
        .unwrap();
    pub_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", real_9735]).to_string().into(),
        ))
        .await
        .unwrap();
    let real_ok: Vec<Value> =
        serde_json::from_str(&pub_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(real_ok[2], true, "expected genuine 9735 OK: {real_ok:?}");

    // Idempotent re-submission of identical ev.id succeeds (`OK: true`)
    mom_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", real_9735]).to_string().into(),
        ))
        .await
        .unwrap();
    let idem_ok: Vec<Value> =
        serde_json::from_str(&mom_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(idem_ok[2], true);

    // 6. payment_hash replay with a DIFFERENT ev.id (timestamp + 1) -> REJECTED (`WALLET_ZAP_RECEIPT_INVALID`)!
    let replay_9735 = lnurl_signer
        .sign_nostr_event(
            clock.now_unix() + 1,
            9735,
            vec![
                vec!["p".to_string(), mother.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), mothers_post.id.clone()],
                vec!["P".to_string(), owner.nostr_pubkey_hex64().to_string()],
                vec!["bolt11".to_string(), bolt11],
                vec!["description".to_string(), desc_raw],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            String::new(),
            "t-replay-9735",
        )
        .unwrap();
    assert_ne!(replay_9735.id, real_9735.id);
    pub_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", replay_9735])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let replay_resp: Vec<Value> =
        serde_json::from_str(&pub_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(replay_resp[2], false);
    assert!(replay_resp[3]
        .as_str()
        .unwrap()
        .contains(ErrorCode::WalletZapReceiptInvalid.as_str()));

    // 7. Sentinel proof: Neighbor publishes `#general` sentinel and receives ONLY sentinel (ZERO `#program-mothers` 9735 leak!)
    let sentinel = neighbor
        .sign_nostr_event(
            clock.now_unix() + 2,
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
            ],
            "sentinel-check".to_string(),
            "t-sent",
        )
        .unwrap();
    nb_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", sentinel]).to_string().into(),
        ))
        .await
        .unwrap();
    let mut saw_sentinel = false;
    for _ in 0..4 {
        let txt = nb_ws.next().await.unwrap().unwrap().into_text().unwrap();
        let fr: Vec<Value> = serde_json::from_str(&txt).unwrap();
        if fr[0] == "EVENT" {
            let ev_id = fr[2]["id"].as_str().unwrap();
            assert_ne!(
                ev_id, real_9735.id,
                "NEG-13 BREACH: neighbor received #program-mothers kind:9735 live!"
            );
            assert_ne!(ev_id, mothers_post.id);
            if ev_id == sentinel.id {
                saw_sentinel = true;
                break;
            }
        }
    }
    assert!(saw_sentinel);

    // 8. Sovereign Export -> Fresh DB Import preserves inherited `#program-mothers` channel_scope on kind:9735
    //    AND rejects a tampered bundle stripping kind:9735's channel_scope (`SEC-P4S5-01`, `SEC-P4S5-10`)!
    let bundle = export_community_bundle(
        &pool,
        "kimbo-ruiru",
        canonical_wss,
        &owner,
        clock.now_unix() + 10,
        "t-exp-z",
    )
    .await
    .unwrap();
    assert_eq!(
        bundle.payload.event_channel_scopes.get(&real_9735.id).map(String::as_str),
        Some("program-mothers")
    );
    assert_eq!(bundle.payload.zap_receipt_payments.len(), 1);

    let fresh_pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    import_community_bundle_into_fresh_db(
        &fresh_pool,
        &bundle,
        owner.nostr_pubkey_hex64(),
        "t-imp-z",
    )
    .await
    .unwrap();

    // Verify imported kind:9735 retains `channel_scope = 'program-mothers'` in fresh DB!
    let imported_scope: Option<String> = sqlx::query_scalar(
        "SELECT channel_scope FROM nostr_events WHERE id = ?1",
    )
    .bind(&real_9735.id)
    .fetch_one(&fresh_pool)
    .await
    .unwrap();
    assert_eq!(imported_scope.as_deref(), Some("program-mothers"));

    // Tampered bundle stripping kind:9735's channel_scope (even if re-signed by Owner!) fails cross-check!
    let mut tampered = bundle.clone();
    tampered.payload.event_channel_scopes.remove(&real_9735.id);
    let new_hash = sha256_hex(&serde_json::to_vec(&tampered.payload).unwrap());
    tampered.manifest_sha256 = new_hash.clone();
    tampered.manifest_event = owner
        .sign_nostr_event(
            clock.now_unix() + 11,
            30078,
            vec![
                vec!["d".to_string(), "sovereign-export:kimbo-ruiru".to_string()],
                vec!["manifest_sha256".to_string(), new_hash],
            ],
            "sovereign-exit-manifest-v1".to_string(),
            "t-tamp-sign",
        )
        .unwrap();
    let fresh_pool2 = init_sqlite_pool("sqlite::memory:").await.unwrap();
    assert_eq!(
        import_community_bundle_into_fresh_db(
            &fresh_pool2,
            &tampered,
            owner.nostr_pubkey_hex64(),
            "t-imp-tamp",
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // SEC-P4S5-CODE-07 #5: Tampered Sovereign Export where `kind: 9735`'s inner `kind: 9734`
    // carries a different community relay URL (`wss://other.community.example`) than `bundle.payload.canonical_wss_url`
    // fails closed with `ExportBundleIntegrityFailed`!
    let mut wrong_relay_bundle = bundle.clone();
    wrong_relay_bundle.payload.canonical_wss_url = "wss://other.community.example".to_string();
    let wrong_relay_hash = sha256_hex(&serde_json::to_vec(&wrong_relay_bundle.payload).unwrap());
    wrong_relay_bundle.manifest_sha256 = wrong_relay_hash.clone();
    wrong_relay_bundle.manifest_event = owner
        .sign_nostr_event(
            clock.now_unix() + 12,
            30078,
            vec![
                vec!["d".to_string(), "sovereign-export:kimbo-ruiru".to_string()],
                vec!["manifest_sha256".to_string(), wrong_relay_hash],
            ],
            "sovereign-exit-manifest-v1".to_string(),
            "t-tamp-relay-sign",
        )
        .unwrap();
    let fresh_pool3 = init_sqlite_pool("sqlite::memory:").await.unwrap();
    assert_eq!(
        import_community_bundle_into_fresh_db(
            &fresh_pool3,
            &wrong_relay_bundle,
            owner.nostr_pubkey_hex64(),
            "t-imp-wrong-relay",
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // QA-P4S5-02: Non-zappable target `kind: 1059` (NIP-59 gift wrap) AND `kind: 30024` (draft)
    // MUST be rejected on `kind: 9735` with `WALLET_ZAP_RECEIPT_INVALID`!
    let dm_1059 = owner
        .sign_nostr_event(
            clock.now_unix() + 20,
            1059,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), mother.nostr_pubkey_hex64().to_string()],
            ],
            "nip44v2:sealed:dm".to_string(),
            "t-nz-1059",
        )
        .unwrap();
    let draft_30024 = owner
        .sign_nostr_event(
            clock.now_unix() + 21,
            30024,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "draft-lesson".to_string()],
                vec!["h".to_string(), "general".to_string()],
            ],
            "Unpublished draft content".to_string(),
            "t-nz-30024",
        )
        .unwrap();
    let mut owner_ws = authed_ws(&ws_url, canonical_wss, &owner, clock.now_unix() + 20).await;
    for (idx, non_zap_ev) in [&dm_1059, &draft_30024].iter().enumerate() {
        let pub_ws_conn = if idx == 0 { &mut mom_ws } else { &mut owner_ws };
        pub_ws_conn
            .send(WsMessage::Text(
                serde_json::json!(["EVENT", non_zap_ev]).to_string().into(),
            ))
            .await
            .unwrap();
        let nz_pub_ok: Vec<Value> = serde_json::from_str(
            &pub_ws_conn.next().await.unwrap().unwrap().into_text().unwrap(),
        )
        .unwrap();
        assert_eq!(nz_pub_ok[2], true, "target kind {} failed to publish: {nz_pub_ok:?}", non_zap_ev.kind);

        let (zap_sender, zap_recipient_pk) = if idx == 0 {
            (&owner, mother.nostr_pubkey_hex64())
        } else {
            (&mother, owner.nostr_pubkey_hex64())
        };
        let nz_9734 = zap_sender
            .sign_nostr_event(
                clock.now_unix() + 22 + idx as i64,
                9734,
                vec![
                    vec!["-".to_string()],
                    vec!["relays".to_string(), canonical_wss.to_string()],
                    vec!["p".to_string(), zap_recipient_pk.to_string()],
                    vec!["e".to_string(), non_zap_ev.id.clone()],
                    vec!["amount".to_string(), "5000".to_string()],
                ],
                String::new(),
                "t-nz-9734",
            )
            .unwrap();
        let nz_desc = serde_json::to_string(&nz_9734).unwrap();
        let nz_desc_hash: [u8; 32] = Sha256::digest(nz_desc.as_bytes()).into();
        let nz_preimage = [0xA0u8 + idx as u8; 32];
        let nz_pay_hash: [u8; 32] = Sha256::digest(nz_preimage).into();
        let nz_bolt11 = encode_deterministic_bolt11_for_nip57(
            Some(5_000),
            (clock.now_unix() + 22) as u64,
            3600,
            &nz_pay_hash,
            &nz_desc_hash,
            &[0x55u8; 65],
        );
        let nz_9735 = lnurl_signer
            .sign_nostr_event(
                clock.now_unix() + 22 + idx as i64,
                9735,
                vec![
                    vec!["p".to_string(), zap_recipient_pk.to_string()],
                    vec!["e".to_string(), non_zap_ev.id.clone()],
                    vec!["P".to_string(), zap_sender.nostr_pubkey_hex64().to_string()],
                    vec!["bolt11".to_string(), nz_bolt11],
                    vec!["description".to_string(), nz_desc],
                    vec!["preimage".to_string(), hex::encode(nz_preimage)],
                ],
                String::new(),
                "t-nz-9735",
            )
            .unwrap();
        pub_ws
            .send(WsMessage::Text(
                serde_json::json!(["EVENT", nz_9735]).to_string().into(),
            ))
            .await
            .unwrap();
        let nz_resp: Vec<Value> = serde_json::from_str(
            &pub_ws.next().await.unwrap().unwrap().into_text().unwrap(),
        )
        .unwrap();
        assert_eq!(nz_resp[2], false, "non-zappable kind {} MUST be rejected!", non_zap_ev.kind);
        assert!(nz_resp[3]
            .as_str()
            .unwrap()
            .contains(ErrorCode::WalletZapReceiptInvalid.as_str()));
    }

    // SEC-P4S5-CODE-04 & QA-P4S5-02: `kind: 0` rejects non-null `lud16` matching a
    // `reserved_pending_backup` handle (`WALLET_BACKUP_REQUIRED`) AND rejects stale backdated `kind: 0`!
    let app_http = build_router(state.clone());
    let (res_code, _) = put_handle(
        &app_http,
        &mother,
        "personal",
        "mama_pending",
        "reserved_pending_backup",
        "n-k0-res",
        clock.now_unix() + 30,
    )
    .await;
    assert_eq!(res_code, StatusCode::OK);

    let unbacked_k0 = mother
        .sign_nostr_event(
            clock.now_unix() + 31,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "mama_pending",
                "display_name": "Mama Pending",
                "about": "Unbacked handle attempt",
                "lud16": "Mama_Pending@Kimbo.BitcoinBabies.org"
            })
            .to_string(),
            "t-k0-unbacked",
        )
        .unwrap();
    mom_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", unbacked_k0]).to_string().into(),
        ))
        .await
        .unwrap();
    let k0_unbacked_resp: Vec<Value> = serde_json::from_str(
        &mom_ws.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(k0_unbacked_resp[2], false);
    assert_eq!(
        k0_unbacked_resp[3],
        format!("error: {}", ErrorCode::WalletBackupRequired.as_str())
    );

    // Valid newer kind:0 (lud16 == null) succeeds, then older backdated kind:0 is rejected as stale!
    let fresh_k0 = mother
        .sign_nostr_event(
            clock.now_unix() + 40,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "mama_pending",
                "display_name": "Mama Grace",
                "about": "Valid profile without unbacked lud16"
            })
            .to_string(),
            "t-k0-fresh",
        )
        .unwrap();
    mom_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", fresh_k0]).to_string().into(),
        ))
        .await
        .unwrap();
    let k0_fresh_resp: Vec<Value> = serde_json::from_str(
        &mom_ws.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(k0_fresh_resp[2], true);

    let stale_k0 = mother
        .sign_nostr_event(
            clock.now_unix() + 35,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "mama_pending",
                "display_name": "Stale Rollback",
                "about": "Backdated profile"
            })
            .to_string(),
            "t-k0-stale",
        )
        .unwrap();
    mom_ws
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", stale_k0]).to_string().into(),
        ))
        .await
        .unwrap();
    let k0_stale_resp: Vec<Value> = serde_json::from_str(
        &mom_ws.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(k0_stale_resp[2], false);
    assert!(k0_stale_resp[3].as_str().unwrap().contains("stale"));

    server.abort();
}

#[tokio::test]
async fn neg_15_rightmost_xff_loopback_and_real_tcp_connect_info_rate_limit() {
    let rng = Arc::new(SeededDeterministicRng::new(1501));
    let clock = Arc::new(VirtualClock::new(1_700_900_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-xff-own").unwrap();
    let lnurl_signer =
        SeparatedKeyVault::generate_new(rng.as_ref(), "999999", "t-xff-lnurl").unwrap();

    // Part A: Loopback ConnectInfo(127.0.0.1) parses RIGHTMOST X-Forwarded-For hop (`SEC-P4S5-CODE-01`)
    // Attacker spoofing 61 distinct left hops (`198.51.100.<i%250>, 203.0.113.55`) MUST hit 429 on #61
    // with strictly `1` entry in the bounded RAM limiter table!
    let pool_a = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state_a = RelayAppState::try_new(
        pool_a,
        make_mode_a_config(
            owner.nostr_pubkey_hex64(),
            lnurl_signer.nostr_pubkey_hex64(),
            true,
        ),
        clock.clone(),
        rng.clone(),
        "t-xff-a",
    )
    .await
    .unwrap();
    let app_a = build_router(state_a.clone());
    let loopback_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51234);

    for i in 0..60usize {
        let mut req = Request::builder()
            .uri("/.well-known/nostr.json?name=grace")
            .header(
                "x-forwarded-for",
                format!("198.51.100.{}, 203.0.113.55", i % 250),
            )
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(loopback_peer));
        let resp = app_a.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "request #{i} unexpectedly rejected");
    }
    let mut req61 = Request::builder()
        .uri("/.well-known/nostr.json?name=grace")
        .header("x-forwarded-for", "198.51.100.60, 203.0.113.55")
        .body(Body::empty())
        .unwrap();
    req61.extensions_mut().insert(ConnectInfo(loopback_peer));
    let resp61 = app_a.clone().oneshot(req61).await.unwrap();
    assert_eq!(resp61.status(), StatusCode::TOO_MANY_REQUESTS);
    let body61: Value =
        serde_json::from_slice(&resp61.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body61["error"], ErrorCode::RelayRateLimited.as_str());
    assert_eq!(
        state_a.public_discovery_ip_limiter_len(),
        1,
        "spoofed left-side XFF hops MUST NOT inflate the bounded 24h IP limiter table"
    );

    // Part B: Real TcpListener served with `into_make_service_with_connect_info::<SocketAddr>()`
    // proves live TCP ConnectInfo<SocketAddr> extraction + rightmost XFF enforcement on the wire!
    let pool_b = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state_b = RelayAppState::try_new(
        pool_b,
        make_mode_a_config(
            owner.nostr_pubkey_hex64(),
            lnurl_signer.nostr_pubkey_hex64(),
            true,
        ),
        clock.clone(),
        rng.clone(),
        "t-xff-b",
    )
    .await
    .unwrap();
    let app_b = build_router(state_b.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app_b.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    async fn send_raw_get(addr: SocketAddr, xff: Option<&str>) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = match xff {
            Some(val) => format!(
                "GET /.well-known/nostr.json?name=grace HTTP/1.1\r\nHost: {addr}\r\nX-Forwarded-For: {val}\r\nConnection: close\r\n\r\n"
            ),
            None => format!(
                "GET /.well-known/nostr.json?name=grace HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            ),
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.unwrap();
        buf
    }

    // 1 direct request without XFF -> recorded under real TCP loopback peer `127.0.0.1`
    let direct_resp = send_raw_get(addr, None).await;
    assert!(direct_resp.starts_with("HTTP/1.1 200 "));
    assert_eq!(state_b.public_discovery_ip_limiter_len(), 1);

    // 60 requests with varying attacker-spoofed left hops and real rightmost client IP `203.0.113.77` -> 200 OK
    for i in 0..60usize {
        let xff = format!("198.51.100.{}, 203.0.113.77", i % 250);
        let resp = send_raw_get(addr, Some(&xff)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 "),
            "real TCP request #{i} expected 200, got: {resp}"
        );
    }
    // 61st request MUST return 429 RELAY_RATE_LIMITED with exactly 2 limiter entries (`127.0.0.1` + `203.0.113.77`)!
    let blocked_tcp = send_raw_get(addr, Some("198.51.100.251, 203.0.113.77")).await;
    assert!(
        blocked_tcp.starts_with("HTTP/1.1 429 "),
        "expected HTTP 429 on 61st real TCP request, got: {blocked_tcp}"
    );
    assert!(blocked_tcp.contains(ErrorCode::RelayRateLimited.as_str()));
    assert_eq!(state_b.public_discovery_ip_limiter_len(), 2);

    server.abort();
}
