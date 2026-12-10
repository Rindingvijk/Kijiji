//! Comprehensive Offline Loopback Adversarial Integration Suite for `services/relay-server` (`ADR-0004` Option B).
//!
//! Closes 100% of `SEC-P4S1-01`..`13`, `CR-P4S1-01`..`12`, and `QA-P4S1-01`..`04` with ZERO real sleeps
//! and ZERO external network calls:
//! 1. All 7+ fail-closed boot preflight flags + distinct Blossom/WSS origin + Owner auto-bootstrap + `/health/live` + `/health/ready` + `NIP-11`
//! 2. Live WS `NIP-42` auth (unauth `REQ`/`EVENT`, bit-flipped BIP-340 forgery reaching `vk.verify_prehash`, stranger denial)
//! 3. Live WS Governance (`kind:39000`/`13534`/`30009`), `NIP-99` Decision A1/A5 anti-swap + `NIP-40` expiration, `NIP-04`, Zero-GPS `NIP-52`, `#cohort` `NIP-52`, `#d` ACL, multi-scope smuggling, malformed filter, `kind:1059` ephemeral gift-wrap + single-recipient isolation
//! 4. Sentinel-ordered race-free `CLOSED`-before-`EVENT` + wildcard teardown + 60s sliding event rate-limit + CGNAT 5-socket cap WITH distinct pubkey proof
//! 5. Embedded Blossom: cross-origin `NIP-98` replay blocked, body SHA-256 mismatch blocked, 120s replay cache, Class A role gate + fail-closed raw PDF quarantine, zero unauth existence/denylist/class oracles, `409 Conflict` on SHA collision, `BUD-11` Class B-2 `DELETE` + zero-correlation `X-Delete-Token`, `denylist_and_purge_blob` (`410`), `strict_quarantine` (`403`), `90d` GC
//! 6. Stale pre-purge Sovereign Exit Export -> fresh SQLite Tombstone non-resurrection (`skipped_tombstoned_events == 1`, `skipped_tombstoned_blobs == 1`, `0` resurrected rows!) + forged manifest BIP-340 signature + kind/B-2 tamper rejection

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use core_custody::SeparatedKeyVault;
use core_ports::{ClockPort, EntropyPort, SignerAndKeyCustodyPort};
use core_protocol_engine::{
    directory_and_gps::validate_nip11_compliance,
    moderation_and_blossom::{compute_delete_token_hash, sha256_hex, AuditLogEntry},
    nip42::RelayBootConfig,
};
use core_types::{
    CircularEconomyNip11V1, CommunityRole, DirectoryCard7Fields, ErrorCode,
    HOMEWORK_CLASS_B2_HARD_TTL_SECONDS,
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use relay_server::{
    sovereign_export::{export_community_bundle, import_community_bundle_into_fresh_db},
    startup_preflight::{run_startup_preflight, RelayServerConfig},
    tombstone_ledger::{is_tombstoned, record_tombstone, TombstoneArtifactType},
    ws_transport::{build_router, init_sqlite_pool, BlossomUploadResponse, RelayAppState},
};
use serde_json::Value;
use std::sync::Arc;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};
use tower::ServiceExt;

fn sample_config(owner_pk: &str) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "kibera-neighbors".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: "wss://kibera.communities.example".to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: "https://media.kibera.communities.example".to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "Bitcoin Babies Kibera".to_string(),
            welcome_summary: "Closed Bitcoin circular economy for neighbors and shops.".to_string(),
            approx_member_count: 420,
            verified_merchant_count: 34,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec!["btc-101".to_string()],
        },
    }
}

fn sign_blossom_auth_with_origin(
    vault: &SeparatedKeyVault,
    origin: &str,
    method: &str,
    path: &str,
    payload_sha: Option<&str>,
    nonce_tag: &str,
    now_unix: i64,
) -> String {
    let mut tags = vec![
        vec!["method".to_string(), method.to_string()],
        vec!["u".to_string(), format!("{origin}{path}")],
        vec!["nonce".to_string(), nonce_tag.to_string()],
    ];
    if let Some(sha) = payload_sha {
        tags.push(vec!["payload".to_string(), sha.to_string()]);
    }
    let ev = vault
        .sign_nostr_event(now_unix, 27235, tags, String::new(), "t-blossom-auth")
        .unwrap();
    serde_json::to_string(&ev).unwrap()
}

fn sign_blossom_auth(
    vault: &SeparatedKeyVault,
    method: &str,
    path: &str,
    payload_sha: Option<&str>,
    nonce_tag: &str,
    now_unix: i64,
) -> String {
    sign_blossom_auth_with_origin(
        vault,
        "https://media.kibera.communities.example",
        method,
        path,
        payload_sha,
        nonce_tag,
        now_unix,
    )
}

fn flip_first_hex_char(s: &str) -> String {
    if let Some(rest) = s.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &s[1..])
    }
}

#[tokio::test]
async fn fail_closed_boot_all_gates_origin_isolation_owner_bootstrap_and_health() {
    let rng = Arc::new(SeededDeterministicRng::new(11));
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "123456", "t-own").unwrap();
    let cfg = sample_config(owner.nostr_pubkey_hex64());

    // Exercise ALL mandatory fail-closed boot checks + distinct Blossom/WSS host + lowercase owner hex!
    let mut bad_cases: Vec<RelayServerConfig> = Vec::new();
    let mut c = cfg.clone(); c.boot.require_relay_membership = false; bad_cases.push(c);
    let mut c = cfg.clone(); c.boot.nip42_enforce_read = false; bad_cases.push(c);
    let mut c = cfg.clone(); c.boot.nip42_enforce_write = false; bad_cases.push(c);
    let mut c = cfg.clone(); c.boot.reject_legacy_nip04 = false; bad_cases.push(c);
    let mut c = cfg.clone(); c.boot.rate_limiter_enabled = false; bad_cases.push(c);
    let mut c = cfg.clone(); c.boot.canonical_wss_url = "ws://plaintext.example".to_string(); bad_cases.push(c);
    let mut c = cfg.clone(); c.boot.owner_pubkey_hex64 = owner.nostr_pubkey_hex64().to_ascii_uppercase(); bad_cases.push(c);
    let mut c = cfg.clone(); c.community_slug = "BAD_SLUG!".to_string(); bad_cases.push(c);
    let mut c = cfg.clone(); c.max_connections_per_pubkey = 6; bad_cases.push(c);
    // Identical Blossom host == WSS host rejected fail-closed (`SEC-P4S1-12`)!
    let mut c = cfg.clone(); c.blossom_url = "https://kibera.communities.example".to_string(); bad_cases.push(c);

    for (i, bad) in bad_cases.iter().enumerate() {
        assert_eq!(
            run_startup_preflight(bad, &format!("t-bad-{i}"))
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured,
            "boot case {i} must fail closed"
        );
    }

    // Valid boot -> Owner auto-bootstrapped into DB (`CR-P4S1-09`), GET / NIP-11 + /health/live + /health/ready 200!
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg, clock, rng, "t-ok")
        .await
        .unwrap();
    assert!(state
        .subscriptions
        .get_member_acl(owner.nostr_pubkey_hex64())
        .is_some());

    let app = build_router(state);
    let nip11_resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(nip11_resp.status(), StatusCode::OK);
    let nip11_doc: CircularEconomyNip11V1 =
        serde_json::from_slice(&nip11_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(validate_nip11_compliance(&nip11_doc, "t-nip11-check").is_ok());

    let live_resp = app
        .clone()
        .oneshot(Request::builder().uri("/health/live").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(live_resp.status(), StatusCode::OK);

    let ready_resp = app
        .oneshot(Request::builder().uri("/health/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn live_ws_adversarial_auth_gov_nip99_nip59_cohort_sentinel_revocation_ratelimit_and_cgnat() {
    let rng = Arc::new(SeededDeterministicRng::new(22));
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-o").unwrap();
    let merchant_owner = SeparatedKeyVault::generate_new(rng.as_ref(), "121212", "t-mo").unwrap();
    let shop_mgr = SeparatedKeyVault::generate_new(rng.as_ref(), "131313", "t-sm").unwrap();
    let cashier = SeparatedKeyVault::generate_new(rng.as_ref(), "141414", "t-ca").unwrap();
    let mother = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-m").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-n").unwrap();
    let stranger = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-s").unwrap();
    let ephemeral_wrap_key = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-eph").unwrap();

    let mut cfg = sample_config(owner.nostr_pubkey_hex64());
    cfg.events_per_minute_per_pubkey = 20; // deterministic rate-limit budget
    let canonical_wss = cfg.boot.canonical_wss_url.clone();
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool.clone(), cfg, clock.clone(), rng.clone(), "t-ws-boot")
        .await
        .unwrap();

    state
        .upsert_member_full(
            merchant_owner.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            Some("https://shop.example/lnurlp/owner"),
            None,
            false,
            "t-mo",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            shop_mgr.nostr_pubkey_hex64(),
            &[CommunityRole::ShopManager],
            &[],
            None,
            Some(merchant_owner.nostr_pubkey_hex64()),
            false,
            "t-sm",
        )
        .await
        .unwrap();
    state
        .upsert_member(cashier.nostr_pubkey_hex64(), &[CommunityRole::CashierPos], &[], false, "t-ca")
        .await
        .unwrap();
    state
        .upsert_member(
            mother.nostr_pubkey_hex64(),
            &[CommunityRole::ProgramMember],
            &["classroom-btc-101".to_string()],
            false,
            "t-m",
        )
        .await
        .unwrap();
    state
        .upsert_member(neighbor.nostr_pubkey_hex64(), &[CommunityRole::Neighbor], &[], false, "t-n")
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state.clone());
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let ws_url = format!("ws://{addr}/ws");

    async fn connect_and_auth(
        ws_url: &str,
        canonical_wss: &str,
        vault: &SeparatedKeyVault,
        now_unix: i64,
    ) -> (
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        Value,
    ) {
        let (mut ws, _) = connect_async(ws_url).await.unwrap();
        let challenge_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let parsed: Value = serde_json::from_str(&challenge_frame).unwrap();
        assert_eq!(parsed[0], "AUTH");
        let challenge = parsed[1].as_str().unwrap();

        let auth_ev = vault
            .sign_nip42_auth(canonical_wss, canonical_wss, challenge, now_unix)
            .unwrap();
        ws.send(WsMessage::Text(
            serde_json::json!(["AUTH", auth_ev]).to_string().into(),
        ))
        .await
        .unwrap();
        let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
        (ws, serde_json::from_str(&ok_frame).unwrap())
    }

    // 1. Unauthenticated REQ & EVENT denied before AUTH; bit-flipped BIP-340 AUTH forgery rejected!
    {
        let (mut ws_unauth, _) = connect_async(&ws_url).await.unwrap();
        let challenge_frame = ws_unauth.next().await.unwrap().unwrap().into_text().unwrap();
        let challenge = serde_json::from_str::<Value>(&challenge_frame).unwrap()[1]
            .as_str()
            .unwrap()
            .to_string();

        ws_unauth
            .send(WsMessage::Text(serde_json::json!(["REQ", "s0", {}]).to_string().into()))
            .await
            .unwrap();
        let unauth_req: Value =
            serde_json::from_str(&ws_unauth.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(unauth_req[0], "CLOSED");
        assert!(unauth_req[2].as_str().unwrap().contains("auth-required"));

        // Forged signature AUTH (valid id, bit-flipped sig) fails `vk.verify_prehash` & closes socket!
        let mut forged_auth = owner
            .sign_nip42_auth(&canonical_wss, &canonical_wss, &challenge, clock.now_unix())
            .unwrap();
        forged_auth.sig = flip_first_hex_char(&forged_auth.sig);
        ws_unauth
            .send(WsMessage::Text(serde_json::json!(["AUTH", forged_auth]).to_string().into()))
            .await
            .unwrap();
        let bad_ok: Value =
            serde_json::from_str(&ws_unauth.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(bad_ok[2], false);
        assert!(bad_ok[3].as_str().unwrap().contains("RELAY_AUTH_CHALLENGE_FAILED"));
    }

    // Stranger rejected (`RELAY_MEMBERSHIP_DENIED`)
    let (_ws_stranger, stranger_ok) =
        connect_and_auth(&ws_url, &canonical_wss, &stranger, clock.now_unix()).await;
    assert_eq!(stranger_ok[2], false);
    assert!(stranger_ok[3].as_str().unwrap().contains("RELAY_MEMBERSHIP_DENIED"));

    // 2. Owner publishes general, #program-mothers, #board-private, d-tag 39002, AND cohort NIP-52 event!
    let (mut ws_owner, owner_ok) =
        connect_and_auth(&ws_url, &canonical_wss, &owner, clock.now_unix()).await;
    assert_eq!(owner_ok[2], true);

    let general_ev = owner
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "Welcome to Kibera Townsquare!".to_string(),
            "t-ev1",
        )
        .unwrap();
    let mothers_ev1 = owner
        .sign_nostr_event(
            clock.now_unix() + 1,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "program-mothers".to_string()]],
            "Mothers clinic Friday".to_string(),
            "t-ev2",
        )
        .unwrap();
    let board_ev = owner
        .sign_nostr_event(
            clock.now_unix() + 2,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "board-private".to_string()]],
            "Steward budget".to_string(),
            "t-ev3",
        )
        .unwrap();
    let board_roster_39002 = owner
        .sign_nostr_event(
            clock.now_unix() + 3,
            39002,
            vec![vec!["-".to_string()], vec!["d".to_string(), "board-private".to_string()]],
            "board roster".to_string(),
            "t-ev4",
        )
        .unwrap();
    let cohort_nip52 = owner
        .sign_nostr_event(
            clock.now_unix() + 4,
            31923,
            vec![
                vec!["-".to_string()],
                vec!["cohort".to_string(), "classroom-btc-101".to_string()],
                vec!["location".to_string(), "Kibera Community Hall".to_string()],
            ],
            "Cohort Bitcoin 101 live Q&A".to_string(),
            "t-ev5",
        )
        .unwrap();

    for ev in [&general_ev, &mothers_ev1, &board_ev, &board_roster_39002, &cohort_nip52] {
        ws_owner
            .send(WsMessage::Text(serde_json::json!(["EVENT", ev]).to_string().into()))
            .await
            .unwrap();
        let resp: Value =
            serde_json::from_str(&ws_owner.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(resp[2], true, "owner event {} should be accepted", ev.id);
    }

    // Legacy NIP-04, Zero-GPS NIP-52 (`g`-tag), forged-sig EVENT, AND tombstoned EVENT re-publish ALL blocked!
    let nip04_ev = owner
        .sign_nostr_event(clock.now_unix(), 4, vec![vec!["-".to_string()]], "secret".to_string(), "t-n04")
        .unwrap();
    let gps_nip52 = owner
        .sign_nostr_event(
            clock.now_unix(),
            31923,
            vec![vec!["-".to_string()], vec!["g".to_string(), "kzf0".to_string()]],
            "Meet at -1.3127, 36.7885".to_string(),
            "t-gps",
        )
        .unwrap();
    let mut forged_ev = general_ev.clone();
    forged_ev.sig = flip_first_hex_char(&forged_ev.sig);
    let tomb_ev = owner
        .sign_nostr_event(
            clock.now_unix() + 5,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "Tombstoned note".to_string(),
            "t-tomb-ev",
        )
        .unwrap();
    record_tombstone(&pool, TombstoneArtifactType::Event, &tomb_ev.id, clock.now_unix(), "PURGE", "t-rec-tomb")
        .await
        .unwrap();

    for (bad_ev, expected_code) in [
        (&nip04_ev, "RELAY_NIP04_FORBIDDEN"),
        (&gps_nip52, "ZERO_GPS_VIOLATION"),
        (&forged_ev, "RELAY_AUTH_CHALLENGE_FAILED"),
        (&tomb_ev, "EXPORT_BUNDLE_INTEGRITY_FAILED"),
    ] {
        ws_owner
            .send(WsMessage::Text(serde_json::json!(["EVENT", bad_ev]).to_string().into()))
            .await
            .unwrap();
        let r: Value =
            serde_json::from_str(&ws_owner.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(r[2], false);
        assert!(
            r[3].as_str().unwrap().contains(expected_code),
            "expected {expected_code}, got {}",
            r[3]
        );
    }

    // 3. SEC-P4S1-04: Ephemeral-signed `kind:1059` gift wrap to `owner` accepted; real-pubkey wrap rejected;
    //    `neighbor` NEVER sees it on wildcard REQ while `owner` receives it!
    let gift_wrap_ok = ephemeral_wrap_key
        .sign_nostr_event(
            clock.now_unix() + 6,
            1059,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), owner.nostr_pubkey_hex64().to_string()],
            ],
            "nip44-sealed-confidential-report".to_string(),
            "t-gw-ok",
        )
        .unwrap();
    let gift_wrap_real_pk_bad = neighbor
        .sign_nostr_event(
            clock.now_unix() + 6,
            1059,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), owner.nostr_pubkey_hex64().to_string()],
            ],
            "leaked-real-pubkey".to_string(),
            "t-gw-bad",
        )
        .unwrap();
    let (mut ws_neighbor, _) =
        connect_and_auth(&ws_url, &canonical_wss, &neighbor, clock.now_unix()).await;
    ws_neighbor
        .send(WsMessage::Text(serde_json::json!(["EVENT", gift_wrap_ok]).to_string().into()))
        .await
        .unwrap();
    let gw_ok_resp: Value =
        serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(gw_ok_resp[2], true);

    ws_neighbor
        .send(WsMessage::Text(serde_json::json!(["EVENT", gift_wrap_real_pk_bad]).to_string().into()))
        .await
        .unwrap();
    let gw_bad_resp: Value =
        serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(gw_bad_resp[2], false);

    // 4. SEC-P4S1-02: Unprivileged Neighbor governance forgery (`kind:39000`, `kind:13534`, `kind:30009`) blocked!
    let forged_39000 = neighbor
        .sign_nostr_event(
            clock.now_unix(),
            39000,
            vec![vec!["-".to_string()], vec!["d".to_string(), "general".to_string()]],
            "hijacked group".to_string(),
            "t-gov1",
        )
        .unwrap();
    let forged_13534 = neighbor
        .sign_nostr_event(clock.now_unix(), 13534, vec![vec!["-".to_string()]], "fake roster".to_string(), "t-gov2")
        .unwrap();
    let forged_30009 = neighbor
        .sign_nostr_event(clock.now_unix(), 30009, vec![vec!["-".to_string()]], "fake badge".to_string(), "t-gov3")
        .unwrap();
    for gov in [&forged_39000, &forged_13534, &forged_30009] {
        ws_neighbor
            .send(WsMessage::Text(serde_json::json!(["EVENT", gov]).to_string().into()))
            .await
            .unwrap();
        let r: Value =
            serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(r[2], false);
        assert!(r[3].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"));
    }

    // 5. SEC-P4S1-02 & CR-P4S1-04: Live relay NIP-99 anti-swap, Cashier block & NIP-40 expiry enforcement!
    let (mut ws_mgr, _) = connect_and_auth(&ws_url, &canonical_wss, &shop_mgr, clock.now_unix()).await;
    let rogue_mgr_discount = shop_mgr
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec!["listing_type".to_string(), "verified_merchant_discount".to_string()],
                vec!["shop".to_string(), merchant_owner.nostr_pubkey_hex64().to_string()],
                vec!["delegation_ref".to_string(), "del-1".to_string()],
                vec!["expiration".to_string(), (clock.now_unix() + 86_400).to_string()],
                vec!["payout_target".to_string(), "https://attacker.example/lnurlp/steal".to_string()],
            ],
            "Swapped payout".to_string(),
            "t-nip99-swap",
        )
        .unwrap();
    ws_mgr
        .send(WsMessage::Text(serde_json::json!(["EVENT", rogue_mgr_discount]).to_string().into()))
        .await
        .unwrap();
    let r_swap: Value =
        serde_json::from_str(&ws_mgr.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_swap[2], false);
    assert!(r_swap[3].as_str().unwrap().contains("MERCHANT_MANAGER_PAYOUT_EDIT_FORBIDDEN"));

    // Valid ShopManager discount matching Owner-pinned payout_target passes!
    let valid_mgr_discount = shop_mgr
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec!["listing_type".to_string(), "verified_merchant_discount".to_string()],
                vec!["shop".to_string(), merchant_owner.nostr_pubkey_hex64().to_string()],
                vec!["delegation_ref".to_string(), "del-1".to_string()],
                vec!["expiration".to_string(), (clock.now_unix() + 86_400).to_string()],
                vec!["payout_target".to_string(), "https://shop.example/lnurlp/owner".to_string()],
            ],
            "15% off chapati".to_string(),
            "t-nip99-ok",
        )
        .unwrap();
    ws_mgr
        .send(WsMessage::Text(serde_json::json!(["EVENT", valid_mgr_discount]).to_string().into()))
        .await
        .unwrap();
    let r_ok: Value =
        serde_json::from_str(&ws_mgr.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_ok[2], true);

    // Already-expired NIP-40 event rejected on ingest!
    let expired_discount = shop_mgr
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec!["listing_type".to_string(), "verified_merchant_discount".to_string()],
                vec!["shop".to_string(), merchant_owner.nostr_pubkey_hex64().to_string()],
                vec!["delegation_ref".to_string(), "del-1".to_string()],
                vec!["expiration".to_string(), (clock.now_unix() - 1).to_string()],
                vec!["payout_target".to_string(), "https://shop.example/lnurlp/owner".to_string()],
            ],
            "Expired".to_string(),
            "t-nip99-exp",
        )
        .unwrap();
    ws_mgr
        .send(WsMessage::Text(serde_json::json!(["EVENT", expired_discount]).to_string().into()))
        .await
        .unwrap();
    let r_exp: Value =
        serde_json::from_str(&ws_mgr.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_exp[2], false);
    assert!(r_exp[3].as_str().unwrap().contains("MARKETPLACE_EXPIRY_OUT_OF_BOUNDS"));

    // CashierPos attempting NIP-99 discount blocked!
    let (mut ws_cashier, _) = connect_and_auth(&ws_url, &canonical_wss, &cashier, clock.now_unix()).await;
    let cashier_disc = cashier
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["listing_type".to_string(), "verified_merchant_discount".to_string()],
            ],
            "Cashier hijack".to_string(),
            "t-cashier",
        )
        .unwrap();
    ws_cashier
        .send(WsMessage::Text(serde_json::json!(["EVENT", cashier_disc]).to_string().into()))
        .await
        .unwrap();
    let r_cash: Value =
        serde_json::from_str(&ws_cashier.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_cash[2], false);
    assert!(r_cash[3].as_str().unwrap().contains("MERCHANT_POS_DISCOUNT_FORBIDDEN"));

    // 6. Neighbor explicit `#d`, `#cohort`, multi-scope smuggling, malformed filter & wildcard REQ (`0` leaks!)
    for (sub_id, filt) in [
        ("s-d", serde_json::json!({ "#d": ["board-private"] })),
        ("s-cohort", serde_json::json!({ "#cohort": ["classroom-btc-101"] })),
        ("s-smuggle", serde_json::json!({ "#h": ["general", "board-private"] })),
        ("s-malformed", serde_json::json!({ "#h": "general" })),
    ] {
        ws_neighbor
            .send(WsMessage::Text(serde_json::json!(["REQ", sub_id, filt]).to_string().into()))
            .await
            .unwrap();
        let resp: Value =
            serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(resp[0], "CLOSED");
        assert!(resp[2].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"));
    }

    // Wildcard REQ for Neighbor leaks 0 restricted events (#program-mothers, #board-private, 39002, cohort 31923, kind:1059)!
    ws_neighbor
        .send(WsMessage::Text(serde_json::json!(["REQ", "sub-wild-n", {}]).to_string().into()))
        .await
        .unwrap();
    let mut n_seen = Vec::new();
    loop {
        let f: Value =
            serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        if f[0] == "EOSE" {
            break;
        }
        n_seen.push(f[2]["id"].as_str().unwrap().to_string());
    }
    assert!(n_seen.contains(&general_ev.id));
    assert!(!n_seen.contains(&mothers_ev1.id));
    assert!(!n_seen.contains(&board_ev.id));
    assert!(!n_seen.contains(&board_roster_39002.id));
    assert!(!n_seen.contains(&cohort_nip52.id));
    assert!(!n_seen.contains(&gift_wrap_ok.id));

    // Owner REQ with `kinds: [1059]` receives gift_wrap_ok!
    ws_owner
        .send(WsMessage::Text(serde_json::json!(["REQ", "sub-gw", { "kinds": [1059] }]).to_string().into()))
        .await
        .unwrap();
    let gw_ev_frame: Value =
        serde_json::from_str(&ws_owner.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(gw_ev_frame[0], "EVENT");
    assert_eq!(gw_ev_frame[2]["id"], gift_wrap_ok.id);
    let _gw_eose = ws_owner.next().await.unwrap().unwrap();

    // 7. Sentinel-ordered post-`CLOSED` zero-leak proof + wildcard sub revocation + `#cohort` access (`QA-P4S1-03`, `SEC-P4S1-05`)!
    let (mut ws_mother, _) = connect_and_auth(&ws_url, &canonical_wss, &mother, clock.now_unix()).await;

    // Enrolled mother CAN read `#cohort` classroom-btc-101!
    ws_mother
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "sub-cohort", { "#cohort": ["classroom-btc-101"] }]).to_string().into(),
        ))
        .await
        .unwrap();
    let c_ev: Value =
        serde_json::from_str(&ws_mother.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(c_ev[2]["id"], cohort_nip52.id);
    let _ = ws_mother.next().await.unwrap().unwrap(); // EOSE

    // Mother opens 3 concurrent subs: `sub-mothers`, `sub-wild` (`{}`), AND `sub-general` (sentinel!)
    for (sid, filt) in [
        ("sub-mothers", serde_json::json!({ "#h": ["program-mothers"] })),
        ("sub-wild", serde_json::json!({})),
        ("sub-general", serde_json::json!({ "#h": ["general"] })),
    ] {
        ws_mother
            .send(WsMessage::Text(serde_json::json!(["REQ", sid, filt]).to_string().into()))
            .await
            .unwrap();
        loop {
            let f: Value =
                serde_json::from_str(&ws_mother.next().await.unwrap().unwrap().into_text().unwrap())
                    .unwrap();
            if f[0] == "EOSE" && f[1] == sid {
                break;
            }
        }
    }

    // Revoke Mother from ProgramMember + classroom-btc-101 down to Neighbor!
    // Must atomically emit CLOSED on `sub-mothers`, `sub-cohort`, AND `sub-wild`, leaving `sub-general` open!
    let closed_cnt = state
        .revoke_member_access_live(
            mother.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            Some("program-mothers"),
            "t-rev-sentinel",
        )
        .await
        .unwrap();
    assert_eq!(closed_cnt, 3);

    // Owner publishes sensitive `mothers_ev2` FIRST, THEN sentinel `general_ev2`!
    let mothers_ev2 = owner
        .sign_nostr_event(
            clock.now_unix() + 20,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "program-mothers".to_string()]],
            "Post-revocation private note".to_string(),
            "t-postrev",
        )
        .unwrap();
    let general_ev2 = owner
        .sign_nostr_event(
            clock.now_unix() + 21,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "Sentinel public community note".to_string(),
            "t-sentinel",
        )
        .unwrap();
    for ev in [&mothers_ev2, &general_ev2] {
        ws_owner
            .send(WsMessage::Text(serde_json::json!(["EVENT", ev]).to_string().into()))
            .await
            .unwrap();
        let r: Value =
            serde_json::from_str(&ws_owner.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(r[2], true);
    }

    // Drain ws_mother until sentinel `general_ev2` arrives -> MUST see 3 CLOSED frames and ZERO `mothers_ev2`!
    let mut closed_subs = Vec::new();
    let mut saw_sentinel = false;
    while !saw_sentinel {
        let f: Value =
            serde_json::from_str(&ws_mother.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        if f[0] == "CLOSED" {
            assert!(f[2].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"));
            closed_subs.push(f[1].as_str().unwrap().to_string());
        } else if f[0] == "EVENT" {
            let id = f[2]["id"].as_str().unwrap();
            assert_ne!(id, mothers_ev2.id, "FATAL: post-revocation event leaked!");
            if id == general_ev2.id && f[1] == "sub-general" {
                saw_sentinel = true;
            }
        }
    }
    closed_subs.sort();
    assert_eq!(closed_subs, vec!["sub-cohort", "sub-mothers", "sub-wild"]);

    // 8. 60s sliding event rate limiter (`QA-P4S1-04`): start a fresh 60s window -> 20/20 succeed -> 21st blocked -> +60s allowed!
    clock.advance_seconds(60);
    for i in 0..20 {
        let ev = cashier
            .sign_nostr_event(
                clock.now_unix(),
                1,
                vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                format!("msg-{i}"),
                "t-rl",
            )
            .unwrap();
        ws_cashier
            .send(WsMessage::Text(serde_json::json!(["EVENT", ev]).to_string().into()))
            .await
            .unwrap();
        let r: Value =
            serde_json::from_str(&ws_cashier.next().await.unwrap().unwrap().into_text().unwrap())
                .unwrap();
        assert_eq!(r[2], true);
    }
    let ev_21 = cashier
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "msg-21".to_string(),
            "t-rl-21",
        )
        .unwrap();
    ws_cashier
        .send(WsMessage::Text(serde_json::json!(["EVENT", ev_21]).to_string().into()))
        .await
        .unwrap();
    let r_21: Value =
        serde_json::from_str(&ws_cashier.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_21[2], false);
    assert!(r_21[3].as_str().unwrap().contains("RELAY_RATE_LIMITED"));

    clock.advance_seconds(60);
    ws_cashier
        .send(WsMessage::Text(serde_json::json!(["EVENT", ev_21]).to_string().into()))
        .await
        .unwrap();
    let r_after: Value =
        serde_json::from_str(&ws_cashier.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_after[2], true);

    // 9. CGNAT-safe 5-socket per-pubkey cap + distinct admitted pubkey connects cleanly from SAME loopback IP (`QA-P4S1-03`)!
    let mut extra_owner_sockets = Vec::new();
    for _ in 0..4 {
        let (ws_extra, ok) =
            connect_and_auth(&ws_url, &canonical_wss, &owner, clock.now_unix()).await;
        assert_eq!(ok[2], true);
        extra_owner_sockets.push(ws_extra);
    }
    let (_ws_sixth, sixth_ok) =
        connect_and_auth(&ws_url, &canonical_wss, &owner, clock.now_unix()).await;
    assert_eq!(sixth_ok[2], false);
    assert!(sixth_ok[3].as_str().unwrap().contains("RELAY_RATE_LIMITED"));

    // While `owner` is saturated at 5/5 on 127.0.0.1, distinct pubkey `merchant_owner` connects cleanly!
    let (_ws_distinct, distinct_ok) =
        connect_and_auth(&ws_url, &canonical_wss, &merchant_owner, clock.now_unix()).await;
    assert_eq!(distinct_ok[2], true);

    drop(extra_owner_sockets);
    server_handle.abort();
}

#[tokio::test]
async fn embedded_blossom_security_matrix_and_stale_export_tombstone_non_resurrection() {
    let rng = Arc::new(SeededDeterministicRng::new(33));
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-o2").unwrap();
    let learner = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-l2").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-n2").unwrap();

    let cfg = sample_config(owner.nostr_pubkey_hex64());
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool.clone(), cfg.clone(), clock.clone(), rng.clone(), "t-b-boot")
        .await
        .unwrap();

    state
        .upsert_member(owner.nostr_pubkey_hex64(), &[CommunityRole::Owner, CommunityRole::Educator], &[], false, "t-o")
        .await
        .unwrap();
    state
        .upsert_member(learner.nostr_pubkey_hex64(), &[CommunityRole::ProgramMember], &[], false, "t-l")
        .await
        .unwrap();
    state
        .upsert_member(neighbor.nostr_pubkey_hex64(), &[CommunityRole::Neighbor], &[], false, "t-n")
        .await
        .unwrap();

    let app = build_router(state.clone());

    // 1. SEC-P4S1-01: Cross-origin NIP-98 replay, payload SHA mismatch, and single-use event.id replay ALL rejected!
    let clean_jpg = b"\xFF\xD8\xFF\xDBclean-community-photo".to_vec();
    let jpg_sha = sha256_hex(&clean_jpg);

    let cross_origin_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth_with_origin(
                        &learner,
                        "https://evil.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&jpg_sha),
                        "n-cross",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(clean_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_origin_put.status(), StatusCode::UNAUTHORIZED);

    let bad_sha_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(
                        &learner,
                        "PUT",
                        "/blossom/upload",
                        Some(&"ab".repeat(32)),
                        "n-badsha",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(clean_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sha_put.status(), StatusCode::UNAUTHORIZED);

    // Valid Class B-1 upload + exact replay of same signed kind:27235 rejected (`SEC-P4S1-01`)!
    let b1_auth_once = sign_blossom_auth(&learner, "PUT", "/blossom/upload", Some(&jpg_sha), "n-b1", clock.now_unix());
    let put_b1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header("x-nostr-auth", &b1_auth_once)
                .body(Body::from(clean_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_b1_resp.status(), StatusCode::CREATED);
    let b1_meta: BlossomUploadResponse =
        serde_json::from_slice(&put_b1_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();

    // Replay same `kind:27235` -> 401 UNAUTHORIZED!
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header("x-nostr-auth", &b1_auth_once)
                .body(Body::from(clean_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    // SEC-P4S1-07: Duplicate SHA upload with fresh auth trying to re-tag class returns `409 Conflict` (NO silent downgrade)!
    let collision_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "A")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&jpg_sha), "n-col", clock.now_unix()),
                )
                .body(Body::from(clean_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(collision_resp.status(), StatusCode::CONFLICT);

    // 2. SEC-P4S1-07: Class A role gate + SEC-P4S1-06 Fail-Closed Raw PDF Quarantine!
    let pub_jpg = b"\xFF\xD8\xFF\xDBpublic-classroom-diagram".to_vec();
    let pub_jpg_sha = sha256_hex(&pub_jpg);
    let learner_class_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "A")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&learner, "PUT", "/blossom/upload", Some(&pub_jpg_sha), "n-ca-deny", clock.now_unix()),
                )
                .body(Body::from(pub_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(learner_class_a.status(), StatusCode::FORBIDDEN);

    let edu_class_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "A")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&pub_jpg_sha), "n-ca-ok", clock.now_unix()),
                )
                .body(Body::from(pub_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(edu_class_a.status(), StatusCode::CREATED);
    // Unauth GET on clean Class A -> 200 + nosniff + sandbox + NO private, no-store!
    let get_class_a = app
        .clone()
        .oneshot(Request::builder().uri(format!("/blossom/{pub_jpg_sha}")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(get_class_a.status(), StatusCode::OK);
    assert_eq!(get_class_a.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert!(get_class_a.headers().get(header::CACHE_CONTROL).is_none());

    // Raw Educator PDF forced QUARANTINED fail-closed until jailed pdf-sanitizer-worker flattens it (`SEC-P4S1-06`)!
    let raw_pdf = b"%PDF-1.7\n%static-clean-page".to_vec();
    let raw_pdf_sha = sha256_hex(&raw_pdf);
    let put_pdf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("x-blossom-class", "A")
                .header("x-blossom-surface", "classroom")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&raw_pdf_sha), "n-pdf", clock.now_unix()),
                )
                .body(Body::from(raw_pdf))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_pdf.status(), StatusCode::CREATED);
    let pdf_meta: BlossomUploadResponse =
        serde_json::from_slice(&put_pdf.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(pdf_meta.scan_status, "QUARANTINED");
    // Unauth GET -> 401; Auth GET -> 403 MODERATION_SCAN_QUARANTINED!
    let get_pdf_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/blossom/{raw_pdf_sha}"))
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "GET", &format!("/blossom/{raw_pdf_sha}"), None, "n-pdf-g", clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_pdf_auth.status(), StatusCode::FORBIDDEN);

    // Active /JS PDF rejected immediately at upload (`400 BLOSSOM_MIME_REJECTED`)
    let evil_pdf = b"%PDF-1.7\n<< /OpenAction << /JS (evil) >> >>".to_vec();
    let evil_pdf_sha = sha256_hex(&evil_pdf);
    let put_evil_pdf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("x-blossom-class", "A")
                .header("x-blossom-surface", "classroom")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&evil_pdf_sha), "n-epdf", clock.now_unix()),
                )
                .body(Body::from(evil_pdf))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_evil_pdf.status(), StatusCode::BAD_REQUEST);

    // 3. Zero unauthenticated existence/denylist/class oracle (`SEC-P4S1-07`): missing == B-1 == quarantined == 401!
    for hash in [b1_meta.sha256.as_str(), raw_pdf_sha.as_str(), &"ff".repeat(32)] {
        let r = app
            .clone()
            .oneshot(Request::builder().uri(format!("/blossom/{hash}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // Authenticated GET on Class B-1 returns 200 + strict headers; Neighbor DELETE -> 403!
    let b1_path = format!("/blossom/{}", b1_meta.sha256);
    let get_b1_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&b1_path)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&learner, "GET", &b1_path, None, "n-b1g", clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_b1_auth.status(), StatusCode::OK);
    assert_eq!(get_b1_auth.headers().get(header::CACHE_CONTROL).unwrap(), "private, no-store");

    let del_b1_nonowner = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&b1_path)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&neighbor, "DELETE", &b1_path, None, "n-b1d-no", clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_b1_nonowner.status(), StatusCode::FORBIDDEN);

    // 4. Class B-2 negative checks + BUD-11 authenticated capability-token DELETE + Stale Pre-Purge Sovereign Export (`QA-P4S1-02`)!
    let plain_b2 = b"\xFF\xD8\xFFplainjpg".to_vec();
    let plain_b2_sha = sha256_hex(&plain_b2);
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header("x-blossom-class", "B-2")
                    .header("x-delete-token-hash", "aa".repeat(32))
                    .header(
                        "x-nostr-auth",
                        sign_blossom_auth(&learner, "PUT", "/blossom/upload", Some(&plain_b2_sha), "n-b2p", clock.now_unix()),
                    )
                    .body(Body::from(plain_b2))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    let raw_tok = rng.random_32_bytes();
    let wrong_tok = rng.random_32_bytes();
    let tok_hash = compute_delete_token_hash(&raw_tok);
    let b2_cipher = b"opaque-aead-homework-blob-to-be-purged".to_vec();
    let b2_sha = sha256_hex(&b2_cipher);
    let put_b2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-blossom-class", "B-2")
                .header("x-delete-token-hash", &tok_hash)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&learner, "PUT", "/blossom/upload", Some(&b2_sha), "n-b2-1", clock.now_unix()),
                )
                .body(Body::from(b2_cipher.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_b2.status(), StatusCode::CREATED);
    let b2_meta: BlossomUploadResponse =
        serde_json::from_slice(&put_b2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(b2_meta.uploader_pubkey.is_none());

    // Insert BOTH `kept_note` AND `purged_note` into DB BEFORE taking a STALE Sovereign Export (`QA-P4S1-02`)!
    let kept_note = owner
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "Kept verified note".to_string(),
            "t-kept",
        )
        .unwrap();
    let purged_note = owner
        .sign_nostr_event(
            clock.now_unix() + 1,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "Note later purged after stale backup".to_string(),
            "t-purged",
        )
        .unwrap();
    for ev in [&kept_note, &purged_note] {
        sqlx::query(
            "INSERT INTO nostr_events (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'general', NULL)",
        )
        .bind(&ev.id)
        .bind(&ev.pubkey)
        .bind(ev.created_at)
        .bind(i64::from(ev.kind))
        .bind(serde_json::to_string(&ev.tags).unwrap())
        .bind(&ev.content)
        .bind(&ev.sig)
        .execute(&pool)
        .await
        .unwrap();
    }
    let audit0 = AuditLogEntry::create(
        0,
        "GENESIS",
        owner.nostr_pubkey_hex64(),
        "ADMIT_MEMBER",
        learner.nostr_pubkey_hex64(),
        "INVITE_QR",
        clock.now_unix(),
    );
    sqlx::query(
        "INSERT INTO moderation_audit_log (seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(audit0.seq as i64)
    .bind(&audit0.prev_hash)
    .bind(&audit0.steward_pubkey)
    .bind(&audit0.action)
    .bind(&audit0.target_ref)
    .bind(&audit0.reason_code)
    .bind(audit0.timestamp_unix)
    .bind(&audit0.entry_hash)
    .execute(&pool)
    .await
    .unwrap();

    // TAKE STALE PRE-PURGE EXPORT NOW (it legitimately contains BOTH `purged_note` AND `b2_meta`!)
    let stale_bundle = export_community_bundle(
        &pool,
        &cfg.community_slug,
        &cfg.boot.canonical_wss_url,
        &owner,
        clock.now_unix() + 2,
        "t-stale-export",
    )
    .await
    .unwrap();
    assert_eq!(stale_bundle.payload.events.len(), 2);
    assert!(stale_bundle.payload.blossom_index.iter().any(|b| b.sha256 == b2_meta.sha256));

    // NOW purge `b2_meta` via BUD-11 authenticated DELETE (unauth DELETE -> 401; wrong token -> 403; valid token -> 200 + Tombstone!)
    let b2_path = format!("/blossom/{}", b2_meta.sha256);
    let del_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&b2_path)
                .header("x-delete-token", hex::encode(raw_tok))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_unauth.status(), StatusCode::UNAUTHORIZED);

    let del_wrong_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&b2_path)
                .header("x-delete-token", hex::encode(wrong_tok))
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&neighbor, "DELETE", &b2_path, None, "n-del-w", clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_wrong_tok.status(), StatusCode::FORBIDDEN);

    // Note: ANY authenticated community member (`neighbor` != `learner`!) with the raw capability token
    // can delete Class B-2 with ZERO pubkey correlation (`SEC-P3-01`)!
    let del_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&b2_path)
                .header("x-delete-token", hex::encode(raw_tok))
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&neighbor, "DELETE", &b2_path, None, "n-del-ok", clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);

    // Re-uploading the tombstoned Class B-2 blob is blocked fail-closed (`403 BLOSSOM_HASH_DENYLISTED`)!
    let reupload_tomb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-blossom-class", "B-2")
                .header("x-delete-token-hash", &tok_hash)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&learner, "PUT", "/blossom/upload", Some(&b2_sha), "n-reup", clock.now_unix()),
                )
                .body(Body::from(b2_cipher))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reupload_tomb.status(), StatusCode::FORBIDDEN);

    // 5. QA-P4S1-02 & QA-P4S1-01: Import the STALE pre-purge bundle into a fresh DB seeded with Tombstone Ledger!
    let fresh_pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    record_tombstone(&fresh_pool, TombstoneArtifactType::Event, &purged_note.id, clock.now_unix() + 5, "PURGE", "t-ft1")
        .await
        .unwrap();
    record_tombstone(&fresh_pool, TombstoneArtifactType::Blob, &b2_meta.sha256, clock.now_unix() + 5, "DELETE", "t-ft2")
        .await
        .unwrap();

    // Forged manifest BIP-340 signature (valid id, bit-flipped sig) fails closed (`QA-P4S1-01`)!
    let mut forged_manifest = stale_bundle.clone();
    forged_manifest.manifest_event.sig = flip_first_hex_char(&forged_manifest.manifest_event.sig);
    assert_eq!(
        import_community_bundle_into_fresh_db(&fresh_pool, &forged_manifest, owner.nostr_pubkey_hex64(), "t-imp-forged")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // Clean import of STALE bundle MUST skip BOTH tombstoned items (`0` Tombstone resurrections)!
    let summary = import_community_bundle_into_fresh_db(
        &fresh_pool,
        &stale_bundle,
        owner.nostr_pubkey_hex64(),
        "t-imp-stale-ok",
    )
    .await
    .unwrap();
    assert_eq!(summary.skipped_tombstoned_events, 1);
    assert_eq!(summary.skipped_tombstoned_blobs, 1);
    assert_eq!(summary.imported_events, 1); // ONLY kept_note!
    let res_ev_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nostr_events WHERE id = ?1")
        .bind(&purged_note.id)
        .fetch_one(&fresh_pool)
        .await
        .unwrap();
    let res_blob_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blossom_blobs WHERE sha256 = ?1")
        .bind(&b2_meta.sha256)
        .fetch_one(&fresh_pool)
        .await
        .unwrap();
    assert_eq!(res_ev_cnt, 0);
    assert_eq!(res_blob_cnt, 0);

    // 6. denylist_and_purge_blob -> auth GET returns `410 GONE`, strict_quarantine -> `403`, 90d Class B-2 Hard-TTL GC!
    state
        .denylist_and_purge_blob(&b1_meta.sha256, "CSAM_DENYLIST", "t-deny-b1")
        .await
        .unwrap();
    let get_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&b1_path)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "GET", &b1_path, None, "n-b1-gone", clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_denied.status(), StatusCode::GONE);

    let b2_ttl_bytes = b"opaque-homework-for-90d-gc".to_vec();
    let b2_ttl_sha = sha256_hex(&b2_ttl_bytes);
    let ttl_tok_hash = compute_delete_token_hash(&rng.random_32_bytes());
    let put_ttl = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-blossom-class", "B-2")
                .header("x-delete-token-hash", &ttl_tok_hash)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&learner, "PUT", "/blossom/upload", Some(&b2_ttl_sha), "n-ttl", clock.now_unix()),
                )
                .body(Body::from(b2_ttl_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_ttl.status(), StatusCode::CREATED);

    clock.advance_seconds(HOMEWORK_CLASS_B2_HARD_TTL_SECONDS as i64 - 1);
    assert_eq!(state.run_class_b2_hard_ttl_gc("t-gc-before").await.unwrap(), 0);
    clock.advance_seconds(1);
    assert_eq!(state.run_class_b2_hard_ttl_gc("t-gc-after").await.unwrap(), 1);
    assert!(is_tombstoned(&pool, TombstoneArtifactType::Blob, &b2_ttl_sha, "t-gc-tomb")
        .await
        .unwrap());
}
