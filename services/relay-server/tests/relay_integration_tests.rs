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
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
};
use core_custody::SeparatedKeyVault;
use core_ports::{
    ClockPort, EntropyPort, SignerAndKeyCustodyPort, StructuredTelemetryRecord,
    TelemetryAndRedactionPort, TelemetryLevel,
};
use core_protocol_engine::{
    directory_and_gps::validate_nip11_compliance,
    moderation_and_blossom::{compute_delete_token_hash, sha256_hex, AuditLogEntry},
    nip42::RelayBootConfig,
};
use core_redaction::{scrub_text_value, RedactionGate};
use core_types::{
    CircularEconomyNip11V1, CommunityRole, DirectoryCard7Fields, ErrorCode,
    HOMEWORK_CLASS_B2_HARD_TTL_SECONDS,
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use relay_server::{
    sovereign_export::{export_community_bundle, import_community_bundle_into_fresh_db},
    startup_preflight::{run_startup_preflight, RelayFeatureFlagsConfig, RelayServerConfig},
    tombstone_ledger::{is_tombstoned, record_tombstone, TombstoneArtifactType},
    ws_transport::{
        build_metrics_router, build_router, init_sqlite_pool, BlossomUploadResponse, RelayAppState,
    },
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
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
        lnurl_profile: None,
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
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

/// Builds a structurally valid minimal JPEG (`img-parts` compliant), optionally carrying an `APP1` EXIF GPS segment.
fn build_valid_test_jpeg(pixel_seed: u8, with_exif_gps: bool) -> Vec<u8> {
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 JFIF
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    if with_exif_gps {
        let payload = b"Exif\0\0GPS=-1.3125,36.7875";
        let seg_len = (payload.len() + 2) as u16;
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&seg_len.to_be_bytes());
        out.extend_from_slice(payload);
    }
    // SOF0 (1x1 grayscale)
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]);
    // SOS + 1 byte entropy + EOI
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, pixel_seed]);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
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
    let mut c = cfg.clone(); c.pre_auth_timeout_secs = 0; bad_cases.push(c);
    let mut c = cfg.clone(); c.pre_auth_timeout_secs = 61; bad_cases.push(c);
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
    let clean_jpg = build_valid_test_jpeg(0x11, false);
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
    let pub_jpg = build_valid_test_jpeg(0x22, false);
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

#[tokio::test]
async fn slice2_followups_shop_tag_host_header_exif_guard_replay_acl_and_pdf_promotion() {
    let rng = Arc::new(SeededDeterministicRng::new(909));
    let clock = Arc::new(VirtualClock::new(1_700_050_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-s2-own").unwrap();
    let merchant_a = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-s2-ma").unwrap();
    let merchant_b = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-s2-mb").unwrap();
    let manager_a = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-s2-mgr").unwrap();
    let stranger = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-s2-str").unwrap();

    let mut cfg = sample_config(owner.nostr_pubkey_hex64());
    cfg.enforce_blossom_host_header = true;
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg.clone(), clock.clone(), rng.clone(), "t-s2-boot")
        .await
        .unwrap();

    state
        .upsert_member(
            owner.nostr_pubkey_hex64(),
            &[CommunityRole::Owner, CommunityRole::Educator],
            &[],
            false,
            "t-s2-o",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            merchant_a.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            Some("https://pay.merchant-a.example/lnurl"),
            None,
            false,
            "t-s2-ma-up",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            merchant_b.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            Some("https://pay.merchant-b.example/lnurl"),
            None,
            false,
            "t-s2-mb-up",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            manager_a.nostr_pubkey_hex64(),
            &[CommunityRole::ShopManager],
            &[],
            None,
            Some(merchant_a.nostr_pubkey_hex64()),
            false,
            "t-s2-mgr-up",
        )
        .await
        .unwrap();

    let app = build_router(state.clone());

    // 1. SEC-P4S1-FU3: Host-header isolation on `/blossom/*` rejects relay WSS host (`421 Misdirected Request`)!
    let clean_jpg = build_valid_test_jpeg(0x44, false);
    let clean_sha = sha256_hex(&clean_jpg);
    let wrong_host_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::HOST, "kibera.communities.example")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&clean_sha), "n-wh", clock.now_unix()),
                )
                .body(Body::from(clean_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_host_resp.status(), StatusCode::MISDIRECTED_REQUEST);

    // 2. SEC-P4S1-FU2: Stranger `x-nostr-auth` rejected BEFORE inserting into `blossom_auth_replay` (`0` cache pollution!)
    let stranger_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::HOST, "media.kibera.communities.example")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&stranger, "PUT", "/blossom/upload", Some(&clean_sha), "n-str", clock.now_unix()),
                )
                .body(Body::from(clean_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stranger_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(state.blossom_auth_replay_len(), 0);

    // 3. SEC-P4S1-FU3 & NEG-05: Unstripped EXIF/GPS JPEG rejected with `400 BLOSSOM_EXIF_STRIP_FAILED`; stripped JPEG accepted `201`!
    let dirty_jpg = build_valid_test_jpeg(0x55, true);
    let dirty_sha = sha256_hex(&dirty_jpg);
    let dirty_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::HOST, "media.kibera.communities.example")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&dirty_sha), "n-dirty", clock.now_unix()),
                )
                .body(Body::from(dirty_jpg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dirty_resp.status(), StatusCode::BAD_REQUEST);
    let dirty_body = dirty_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&dirty_body).contains(ErrorCode::BlossomExifStripFailed.as_str()));

    let stripped = adapter_blossom_security::strip_image_metadata_strict(&dirty_jpg, "image/jpeg", "t-s2-strip").unwrap();
    let stripped_sha = sha256_hex(&stripped.bytes);
    let stripped_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::HOST, "media.kibera.communities.example")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&stripped_sha), "n-clean", clock.now_unix()),
                )
                .body(Body::from(stripped.bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stripped_resp.status(), StatusCode::CREATED);

    // 4. SEC-P4S1-FU3: Raw Educator PDF -> QUARANTINED -> `promote_sanitized_pdf_to_clean` -> `200 OK` + `Content-Disposition: attachment`!
    let raw_pdf = b"%PDF-1.7\n%raw-educator-handout".to_vec();
    let raw_pdf_sha = sha256_hex(&raw_pdf);
    let put_pdf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::HOST, "media.kibera.communities.example")
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("x-blossom-class", "A")
                .header("x-blossom-surface", "classroom")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&raw_pdf_sha), "n-pdf-raw", clock.now_unix()),
                )
                .body(Body::from(raw_pdf))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_pdf.status(), StatusCode::CREATED);
    let sanitized_pdf = b"%PDF-1.5\n%flattened-clean-by-jailed-worker".to_vec();
    let promoted_sha = state
        .promote_sanitized_pdf_to_clean(&raw_pdf_sha, &sanitized_pdf, "t-s2-promote")
        .await
        .unwrap();
    let get_clean_pdf = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/blossom/{promoted_sha}"))
                .header(header::HOST, "media.kibera.communities.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_clean_pdf.status(), StatusCode::OK);
    assert_eq!(
        get_clean_pdf.headers().get(header::CONTENT_DISPOSITION).unwrap(),
        "attachment"
    );
    assert_eq!(
        get_clean_pdf.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );

    // 5. SEC-P4S1-FU1 & SEC-P4S1-FU2: Live WS ShopManager cross-merchant `shop` tag forgery blocked + `unauth_socket_count == 0`!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app_srv = app.clone();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app_srv).await;
    });

    let (mut ws, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let challenge = match ws.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str::<Vec<Value>>(&t).unwrap()[1].as_str().unwrap().to_string(),
        other => panic!("expected AUTH, got {other:?}"),
    };
    let auth_ev = manager_a
        .sign_nip42_auth_with_trace(
            &cfg.boot.canonical_wss_url,
            &cfg.boot.canonical_wss_url,
            &challenge,
            clock.now_unix(),
            "t-s2-ws-auth",
        )
        .unwrap();
    ws.send(WsMessage::Text(serde_json::json!(["AUTH", auth_ev]).to_string().into()))
        .await
        .unwrap();
    let ok_auth: Vec<Value> = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ok_auth[2], Value::Bool(true));

    // Forged `["shop", merchant_b]` by manager_a MUST be blocked with `MERCHANT_DELEGATION_REVOKED`!
    let forged_shop_ev = manager_a
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec!["listing_type".to_string(), "verified_merchant_discount".to_string()],
                vec!["shop".to_string(), merchant_b.nostr_pubkey_hex64().to_string()],
                vec!["delegation_ref".to_string(), "del-01".to_string()],
                vec!["payout_target".to_string(), "https://pay.merchant-a.example/lnurl".to_string()],
                vec!["expiration".to_string(), (clock.now_unix() + 3600).to_string()],
            ],
            "Forged cross-merchant listing".to_string(),
            "t-s2-forged-shop",
        )
        .unwrap();
    ws.send(WsMessage::Text(serde_json::json!(["EVENT", forged_shop_ev]).to_string().into()))
        .await
        .unwrap();
    let forged_resp: Vec<Value> = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(forged_resp[2], Value::Bool(false));
    assert!(forged_resp[3].as_str().unwrap().contains(ErrorCode::MerchantDelegationRevoked.as_str()));

    // Matching `["shop", merchant_a]` with merchant_a's pinned payout_target succeeds!
    let valid_shop_ev = manager_a
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec!["listing_type".to_string(), "verified_merchant_discount".to_string()],
                vec!["shop".to_string(), merchant_a.nostr_pubkey_hex64().to_string()],
                vec!["delegation_ref".to_string(), "del-01".to_string()],
                vec!["payout_target".to_string(), "https://pay.merchant-a.example/lnurl".to_string()],
                vec!["expiration".to_string(), (clock.now_unix() + 3600).to_string()],
            ],
            "Valid delegated listing".to_string(),
            "t-s2-valid-shop",
        )
        .unwrap();
    ws.send(WsMessage::Text(serde_json::json!(["EVENT", valid_shop_ev]).to_string().into()))
        .await
        .unwrap();
    let valid_resp: Vec<Value> = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(valid_resp[2], Value::Bool(true));

    assert_eq!(state.unauth_socket_count(), 0);
    let _ = ws.close(None).await;

    // 6. SEC-P4S2-02 & CR-P4S2-01: Tombstone non-resurrection, strict_quarantine promotion block & superseded raw row deletion!
    // Verify raw_pdf_sha was removed upon promotion (`404 NOT_FOUND` when authenticated)
    let get_old_raw = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/blossom/{raw_pdf_sha}"))
                .header(header::HOST, "media.kibera.communities.example")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "GET", &format!("/blossom/{raw_pdf_sha}"), None, "n-old-raw", clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_old_raw.status(), StatusCode::NOT_FOUND);

    // Upload a fresh raw PDF, tombstone its target sanitized hash, and assert promotion is BLOCKED (`BlossomHashDenylisted`)!
    let raw_pdf_2 = b"%PDF-1.7\n%raw-pdf-for-tombstone-check".to_vec();
    let raw_pdf_2_sha = sha256_hex(&raw_pdf_2);
    let put_pdf_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::HOST, "media.kibera.communities.example")
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("x-blossom-class", "A")
                .header("x-blossom-surface", "classroom")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(&owner, "PUT", "/blossom/upload", Some(&raw_pdf_2_sha), "n-pdf2", clock.now_unix()),
                )
                .body(Body::from(raw_pdf_2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_pdf_2.status(), StatusCode::CREATED);

    let tomb_target_bytes = b"%PDF-1.5\n%previously-deleted-tombstoned-pdf".to_vec();
    let tomb_target_sha = sha256_hex(&tomb_target_bytes);
    record_tombstone(&state.pool, TombstoneArtifactType::Blob, &tomb_target_sha, clock.now_unix(), "DELETE", "t-s2-tb")
        .await
        .unwrap();
    assert_eq!(
        state
            .promote_sanitized_pdf_to_clean(&raw_pdf_2_sha, &tomb_target_bytes, "t-s2-prom-tomb")
            .await
            .unwrap_err()
            .code,
        ErrorCode::BlossomHashDenylisted
    );

    // Strict quarantine (`FF_INT06_STRICT_QUARANTINE`) blocks promotion to CLEAN (`ModerationScanQuarantined`)!
    state.set_strict_quarantine(true);
    let fresh_sanitized = b"%PDF-1.5\n%fresh-clean-pdf".to_vec();
    assert_eq!(
        state
            .promote_sanitized_pdf_to_clean(&raw_pdf_2_sha, &fresh_sanitized, "t-s2-prom-quar")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ModerationScanQuarantined
    );
    state.set_strict_quarantine(false);

    // 7. SEC-P4S2-09: Multi-Host header & malformed `:port` on `/blossom/*` rejected `421 Misdirected Request`!
    let mut bad_host_req = Request::builder()
        .uri(format!("/blossom/{promoted_sha}"))
        .header(header::HOST, "media.kibera.communities.example:notaport")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad_host_req).await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    bad_host_req = Request::builder()
        .uri(format!("/blossom/{promoted_sha}"))
        .header(header::HOST, "media.kibera.communities.example")
        .header(header::HOST, "evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad_host_req).await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 8. SEC-P4S2-09: `VerifiedMerchant` forging `["shop", merchant_b]` on discount MUST be blocked!
    let (mut ws_ma, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let ch_ma = match ws_ma.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str::<Vec<Value>>(&t).unwrap()[1].as_str().unwrap().to_string(),
        other => panic!("expected AUTH, got {other:?}"),
    };
    let auth_ma = merchant_a
        .sign_nip42_auth_with_trace(&cfg.boot.canonical_wss_url, &cfg.boot.canonical_wss_url, &ch_ma, clock.now_unix(), "t-ma-a")
        .unwrap();
    ws_ma.send(WsMessage::Text(serde_json::json!(["AUTH", auth_ma]).to_string().into())).await.unwrap();
    let _ = ws_ma.next().await.unwrap().unwrap();
    let forged_by_merchant = merchant_a
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec!["listing_type".to_string(), "verified_merchant_discount".to_string()],
                vec!["shop".to_string(), merchant_b.nostr_pubkey_hex64().to_string()],
                vec!["payout_target".to_string(), "https://pay.merchant-a.example/lnurl".to_string()],
                vec!["expiration".to_string(), (clock.now_unix() + 3600).to_string()],
            ],
            "Merchant A impersonating Merchant B shop tag".to_string(),
            "t-ma-forge",
        )
        .unwrap();
    ws_ma.send(WsMessage::Text(serde_json::json!(["EVENT", forged_by_merchant]).to_string().into())).await.unwrap();
    let forged_ma_resp: Vec<Value> = serde_json::from_str(ws_ma.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(forged_ma_resp[2], Value::Bool(false));
    assert!(forged_ma_resp[3].as_str().unwrap().contains(ErrorCode::MerchantDelegationRevoked.as_str()));

    // Verify REQ SQL WHERE pushdown (`authors` + `since` + `until`) returns exact valid_shop_ev!
    ws_ma
        .send(WsMessage::Text(
            serde_json::json!([
                "REQ",
                "sub-pushdown",
                {
                    "#h": ["discounts"],
                    "authors": [manager_a.nostr_pubkey_hex64()],
                    "since": clock.now_unix() - 10,
                    "until": clock.now_unix() + 10
                }
            ])
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let push_ev: Vec<Value> = serde_json::from_str(ws_ma.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(push_ev[0], Value::String("EVENT".to_string()));
    assert_eq!(push_ev[2]["id"], Value::String(valid_shop_ev.id.clone()));
    let push_eose: Vec<Value> = serde_json::from_str(ws_ma.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(push_eose[0], Value::String("EOSE".to_string()));
    let _ = ws_ma.close(None).await;

    // 9. SEC-P4S2-05: Unauthenticated WS spamming > 4 frames before AUTH is forcibly terminated & slot drops to 0!
    let (mut ws_spam, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let _ = ws_spam.next().await.unwrap().unwrap(); // AUTH challenge
    for _ in 0..6 {
        let _ = ws_spam.send(WsMessage::Text("[]".to_string().into())).await;
    }
    // Drain until server closes the abusive pre-AUTH connection
    while let Some(Ok(_)) = ws_spam.next().await {}
    // Briefly yield to allow Drop guard to execute
    tokio::task::yield_now().await;
    assert_eq!(state.unauth_socket_count(), 0);

    server_handle.abort();
}

#[tokio::test]
async fn phase5_slice51_healthz_readyz_loopback_metrics_redaction_halt_and_live_kill_switches() {
    let rng = Arc::new(SeededDeterministicRng::new(5151));
    let clock = Arc::new(VirtualClock::new(1_700_500_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-p5-own").unwrap();
    let merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-p5-m").unwrap();
    let learner = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-p5-l").unwrap();

    let cfg = sample_config(owner.nostr_pubkey_hex64());
    let relay_origin = "https://kibera.communities.example";
    let canonical_wss = cfg.boot.canonical_wss_url.clone();
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool.clone(), cfg, clock.clone(), rng.clone(), "t-p5-boot")
        .await
        .unwrap();

    state
        .upsert_member(
            owner.nostr_pubkey_hex64(),
            &[CommunityRole::Owner, CommunityRole::Educator],
            &[],
            false,
            "t-p5-o",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            Some("https://pay.kibera.example/lnurlp/shop"),
            None,
            false,
            "t-p5-m-up",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            learner.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-p5-l-up",
        )
        .await
        .unwrap();

    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state.clone());

    // 1. /healthz + /readyz healthy JSON (zero PII/slug/secrets) & /metrics 404 on main router!
    let healthz_resp = app
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(healthz_resp.status(), StatusCode::OK);
    let healthz_json: Value =
        serde_json::from_slice(&healthz_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(healthz_json["status"], "live");

    let readyz_resp = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(readyz_resp.status(), StatusCode::OK);
    let readyz_bytes = readyz_resp.into_body().collect().await.unwrap().to_bytes();
    let readyz_text = std::str::from_utf8(&readyz_bytes).unwrap();
    let readyz_json: Value = serde_json::from_str(readyz_text).unwrap();
    assert_eq!(readyz_json["status"], "ready");
    assert_eq!(readyz_json["redaction_halt"], false);
    assert_eq!(readyz_json["flags_active_count"], 6);
    assert_eq!(readyz_json["db_backend"], "sqlite");
    assert!(!readyz_text.contains("kibera"));
    assert!(!readyz_text.contains(owner.nostr_pubkey_hex64()));

    // Primary public router MUST NEVER serve /metrics!
    let main_metrics_resp = app
        .clone()
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(main_metrics_resp.status(), StatusCode::NOT_FOUND);

    // Dedicated loopback metrics router serves Prometheus 0.0.4 with 0 PII
    let fetch_metrics = || {
        let m_app = metrics_app.clone();
        async move {
            let resp = m_app
                .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/plain; version=0.0.4; charset=utf-8"
            );
            assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(bytes.to_vec()).unwrap()
        }
    };

    let m0 = fetch_metrics().await;
    assert!(m0.contains("pca_telemetry_redaction_halt 0\n"));
    assert!(m0.contains("pca_ws_active_connections 0\n"));
    assert!(m0.contains("pca_ws_unauth_connections 0\n"));
    assert!(m0.contains("pca_ws_active_subscriptions 0\n"));
    assert!(m0.contains("pca_pos_display_active_sessions 0\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_BLOSSOM_UPLOADS_ENABLED\"} 1\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_INT06_STRICT_QUARANTINE\"} 0\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_POS_DISPLAY_ENABLED\"} 1\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_MERCHANT_DISCOUNT_PUBLISH\"} 1\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_PUSH_BRIDGE_ENABLED\"} 1\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_CLASSROOM_FEDERATED_SYNC\"} 1\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_MANAGED_TENANT_PROVISIONING\"} 0\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_PUBLIC_NOSTR_SCOPE_ENABLED\"} 1\n"));
    assert!(m0.contains("pca_feature_flag_enabled{flag=\"FF_FIAT_RATE_SECONDARY_ONLY\"} 0\n"));
    assert!(m0.contains("pca_build_info{db_backend=\"sqlite\"} 1\n"));

    // 2. Kill-Switch #1: FF_BLOSSOM_UPLOADS_ENABLED blocks PUT /blossom/upload (503) while GET remains 200!
    let existing_jpg = build_valid_test_jpeg(0x11, false);
    let existing_sha = sha256_hex(&existing_jpg);
    let put_ok = app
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
                        Some(&existing_sha),
                        "n-p5-up1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(existing_jpg))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_ok.status(), StatusCode::CREATED);

    state.feature_flags.set_blossom_uploads_enabled(false);
    let blocked_jpg = build_valid_test_jpeg(0x22, false);
    let blocked_sha = sha256_hex(&blocked_jpg);
    let put_503 = app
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
                        Some(&blocked_sha),
                        "n-p5-up2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(blocked_jpg))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    let put_503_json: Value =
        serde_json::from_slice(&put_503.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(put_503_json["error"], ErrorCode::BlossomQuotaExceeded.as_str());

    // Reads MUST remain 200 OK while uploads are frozen!
    let get_existing = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/blossom/{existing_sha}"))
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(
                        &learner,
                        "GET",
                        &format!("/blossom/{existing_sha}"),
                        None,
                        "n-p5-get1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_existing.status(), StatusCode::OK);
    state.feature_flags.set_blossom_uploads_enabled(true);

    // 3. Kill-Switch #2: FF_INT06_STRICT_QUARANTINE quarantines Class A & B-1 (GET != 200), keeps Class B-2 opaque E2EE!
    state.feature_flags.set_int06_strict_quarantine(true);

    let qa_jpg = build_valid_test_jpeg(0x33, false);
    let qa_sha = sha256_hex(&qa_jpg);
    let put_qa = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "A")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(
                        &owner,
                        "PUT",
                        "/blossom/upload",
                        Some(&qa_sha),
                        "n-p5-qa",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(qa_jpg))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_qa.status(), StatusCode::CREATED);
    let qa_meta: BlossomUploadResponse =
        serde_json::from_slice(&put_qa.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(qa_meta.scan_status, "QUARANTINED");
    // Unauth GET on quarantined Class A returns 401 (zero oracle), authed GET returns 403!
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/blossom/{qa_sha}"))
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/blossom/{qa_sha}"))
                    .header(
                        "x-nostr-auth",
                        sign_blossom_auth(
                            &owner,
                            "GET",
                            &format!("/blossom/{qa_sha}"),
                            None,
                            "n-p5-qa-g",
                            clock.now_unix(),
                        ),
                    )
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    let qb1_jpg = build_valid_test_jpeg(0x44, false);
    let qb1_sha = sha256_hex(&qb1_jpg);
    let put_qb1 = app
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
                        Some(&qb1_sha),
                        "n-p5-qb1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(qb1_jpg))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_qb1.status(), StatusCode::CREATED);
    let qb1_meta: BlossomUploadResponse =
        serde_json::from_slice(&put_qb1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(qb1_meta.scan_status, "QUARANTINED");
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/blossom/{qb1_sha}"))
                    .header(
                        "x-nostr-auth",
                        sign_blossom_auth(
                            &learner,
                            "GET",
                            &format!("/blossom/{qb1_sha}"),
                            None,
                            "n-p5-qb1-g",
                            clock.now_unix(),
                        ),
                    )
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Class B-2 stays opaque E2EE (`CLEAN`, `uploader_pubkey: None`, authed GET 200)!
    let b2_cipher = b"opaque-aead-homework-under-strict-quarantine".to_vec();
    let b2_sha = sha256_hex(&b2_cipher);
    let b2_tok_hash = compute_delete_token_hash(&rng.random_32_bytes());
    let put_b2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-blossom-class", "B-2")
                .header("x-delete-token-hash", &b2_tok_hash)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth(
                        &learner,
                        "PUT",
                        "/blossom/upload",
                        Some(&b2_sha),
                        "n-p5-b2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(b2_cipher))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_b2.status(), StatusCode::CREATED);
    let b2_meta: BlossomUploadResponse =
        serde_json::from_slice(&put_b2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(b2_meta.scan_status, "CLEAN");
    assert!(b2_meta.uploader_pubkey.is_none());
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/blossom/{b2_sha}"))
                    .header(
                        "x-nostr-auth",
                        sign_blossom_auth(
                            &learner,
                            "GET",
                            &format!("/blossom/{b2_sha}"),
                            None,
                            "n-p5-b2-g",
                            clock.now_unix(),
                        ),
                    )
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    state.feature_flags.set_int06_strict_quarantine(false);

    // 4. Kill-Switch #3: FF_POS_DISPLAY_ENABLED gates all /api/v1/pos-display/** endpoints with 503 + tracks gauge!
    let pos_create_body = serde_json::json!({
        "amount_sats": 1000,
        "invoice": "spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "ttl_seconds": 120,
        "shop_name": "Kibera Bakery"
    })
    .to_string();
    let pos_create_sha = sha256_hex(pos_create_body.as_bytes());
    let pos_create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth_with_origin(
                        &merchant,
                        relay_origin,
                        "POST",
                        "/api/v1/pos-display/sessions",
                        Some(&pos_create_sha),
                        "n-p5-pos-c1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(pos_create_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_create_resp.status(), StatusCode::CREATED);
    let pos_created: Value =
        serde_json::from_slice(&pos_create_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let pos_token = pos_created["token"].as_str().unwrap().to_string();
    assert!(fetch_metrics()
        .await
        .contains("pca_pos_display_active_sessions 1\n"));

    state.feature_flags.set_pos_display_enabled(false);
    // All 4 POS display routes return 503 cleanly when FF_POS_DISPLAY_ENABLED == false
    for req in [
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/pos-display/sessions")
            .body(Body::from(pos_create_body.clone()))
            .unwrap(),
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/pos-display/sessions/{pos_token}"))
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/pos-display/sessions/{pos_token}/settle"))
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/pos-display/sessions/{pos_token}"))
            .body(Body::empty())
            .unwrap(),
    ] {
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }
    state.feature_flags.set_pos_display_enabled(true);

    // Delete POS session -> gauge returns to 0
    let del_path = format!("/api/v1/pos-display/sessions/{pos_token}");
    let del_pos_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&del_path)
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth_with_origin(
                        &merchant,
                        relay_origin,
                        "DELETE",
                        &del_path,
                        None,
                        "n-p5-pos-del",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_pos_resp.status(), StatusCode::NO_CONTENT);
    assert!(fetch_metrics()
        .await
        .contains("pca_pos_display_active_sessions 0\n"));

    // 5. Live WS gauges + Kill-Switch #4: FF_MERCHANT_DISCOUNT_PUBLISH blocks verified_merchant_discount ONLY!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_app = build_router(state.clone());
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, ws_app).await;
    });
    let ws_url = format!("ws://{addr}/ws");

    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    let challenge_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let challenge = serde_json::from_str::<Value>(&challenge_frame).unwrap()[1]
        .as_str()
        .unwrap()
        .to_string();

    // Unauthenticated connection visible on gauges
    let m_unauth = fetch_metrics().await;
    assert!(m_unauth.contains("pca_ws_active_connections 1\n"));
    assert!(m_unauth.contains("pca_ws_unauth_connections 1\n"));

    // Authenticate merchant
    let auth_ev = merchant
        .sign_nip42_auth(&canonical_wss, &canonical_wss, &challenge, clock.now_unix())
        .unwrap();
    ws.send(WsMessage::Text(
        serde_json::json!(["AUTH", auth_ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let auth_ok: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(auth_ok[2], true);

    // Subscribe -> active_subscriptions == 1, unauth == 0
    ws.send(WsMessage::Text(
        serde_json::json!(["REQ", "sub-m", { "#h": ["general"] }])
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let _eose = ws.next().await.unwrap().unwrap();
    let m_authed = fetch_metrics().await;
    assert!(m_authed.contains("pca_ws_active_connections 1\n"));
    assert!(m_authed.contains("pca_ws_unauth_connections 0\n"));
    assert!(m_authed.contains("pca_ws_active_subscriptions 1\n"));

    // Disable FF_MERCHANT_DISCOUNT_PUBLISH: discount blocked with "restricted: ...", normal post & merchant_product succeed!
    state.feature_flags.set_merchant_discount_publish(false);
    let discount_ev = merchant
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "chapati-deal".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec![
                    "payout_target".to_string(),
                    "https://pay.kibera.example/lnurlp/shop".to_string(),
                ],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 3_600).to_string(),
                ],
                vec!["title".to_string(), "Fresh Chapati Deal".to_string()],
                vec!["price".to_string(), "500".to_string(), "SATS".to_string()],
            ],
            "10% off chapati".to_string(),
            "t-p5-disc",
        )
        .unwrap();
    ws.send(WsMessage::Text(
        serde_json::json!(["EVENT", discount_ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let disc_blocked: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(disc_blocked[0], "OK");
    assert_eq!(disc_blocked[1], discount_ev.id);
    assert_eq!(disc_blocked[2], false);
    assert!(
        disc_blocked[3].as_str().unwrap().starts_with("restricted: "),
        "expected restricted OK message, got {}",
        disc_blocked[3]
    );

    // Normal kind:1 post still succeeds while FF_MERCHANT_DISCOUNT_PUBLISH == false
    let normal_post = merchant
        .sign_nostr_event(
            clock.now_unix() + 1,
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
            ],
            "Shop open today!".to_string(),
            "t-p5-post",
        )
        .unwrap();
    ws.send(WsMessage::Text(
        serde_json::json!(["EVENT", normal_post]).to_string().into(),
    ))
    .await
    .unwrap();
    // Drain until we get OK for normal_post (subscription sub-m may also receive EVENT broadcast)
    let mut saw_normal_ok = false;
    while !saw_normal_ok {
        let f: Value =
            serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
        if f[0] == "OK" && f[1] == normal_post.id {
            assert_eq!(f[2], true);
            saw_normal_ok = true;
        }
    }

    // Non-discount `member_p2p` market listing still succeeds while FF_MERCHANT_DISCOUNT_PUBLISH == false
    let product_ev = merchant
        .sign_nostr_event(
            clock.now_unix() + 2,
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "bread-loaf".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["listing_type".to_string(), "member_p2p".to_string()],
                vec!["title".to_string(), "Fresh Loaf".to_string()],
                vec!["summary".to_string(), "Freshly baked sourdough loaf".to_string()],
                vec!["price".to_string(), "800".to_string(), "SAT".to_string()],
                vec!["sats".to_string(), "800".to_string()],
                vec!["t".to_string(), "Food & Groceries".to_string()],
            ],
            "Freshly baked bread".to_string(),
            "t-p5-prod",
        )
        .unwrap();
    ws.send(WsMessage::Text(
        serde_json::json!(["EVENT", product_ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let mut saw_prod_ok = false;
    while !saw_prod_ok {
        let f: Value =
            serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
        if f[0] == "OK" && f[1] == product_ev.id {
            assert_eq!(f[2], true, "member_p2p listing failed: {f}");
            saw_prod_ok = true;
        }
    }

    // POS display still works while FF_MERCHANT_DISCOUNT_PUBLISH == false!
    let pos_while_disc_off = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_blossom_auth_with_origin(
                        &merchant,
                        relay_origin,
                        "POST",
                        "/api/v1/pos-display/sessions",
                        Some(&pos_create_sha),
                        "n-p5-pos-c2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(pos_create_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_while_disc_off.status(), StatusCode::CREATED);
    let pos2_tok = serde_json::from_slice::<Value>(
        &pos_while_disc_off.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let del2_path = format!("/api/v1/pos-display/sessions/{pos2_tok}");
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(&del2_path)
                    .header(
                        "x-nostr-auth",
                        sign_blossom_auth_with_origin(
                            &merchant,
                            relay_origin,
                            "DELETE",
                            &del2_path,
                            None,
                            "n-p5-pos-d2",
                            clock.now_unix(),
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );

    // Re-enable FF_MERCHANT_DISCOUNT_PUBLISH -> discount publish succeeds!
    state.feature_flags.set_merchant_discount_publish(true);
    ws.send(WsMessage::Text(
        serde_json::json!(["EVENT", discount_ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let mut saw_disc_ok = false;
    while !saw_disc_ok {
        let f: Value =
            serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
        if f[0] == "OK" && f[1] == discount_ev.id {
            assert_eq!(f[2], true, "re-enabled discount publish failed: {f}");
            saw_disc_ok = true;
        }
    }

    // CLOSE subscription & disconnect -> gauges cleanly return to 0!
    ws.send(WsMessage::Text(
        serde_json::json!(["CLOSE", "sub-m"]).to_string().into(),
    ))
    .await
    .unwrap();
    let _ = ws.close(None).await;
    drop(ws);
    for _ in 0..200 {
        if state.metrics.ws_active_connections() == 0
            && state.subscriptions.active_subscription_count() == 0
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let m_after_ws = fetch_metrics().await;
    assert!(m_after_ws.contains("pca_ws_active_connections 0\n"));
    assert!(m_after_ws.contains("pca_ws_unauth_connections 0\n"));
    assert!(m_after_ws.contains("pca_ws_active_subscriptions 0\n"));
    server_handle.abort();

    // 6. Trip Pillar R3.3 RedactionGate with a synthetic decoy -> /readyz becomes 503 AND /metrics flips 0 -> 1!
    let mut bad_ctx = BTreeMap::new();
    bad_ctx.insert(
        "synthetic_probe".to_string(),
        "leaked nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq999999".to_string(),
    );
    let breach_err = state
        .redaction_gate
        .emit(StructuredTelemetryRecord {
            timestamp_unix: clock.now_unix(),
            level: TelemetryLevel::Error,
            module_boundary: "relay-server::test".to_string(),
            trace_id: "t-p5-breach".to_string(),
            error_code: None,
            build_commit_sha: "test".to_string(),
            component: "relay-server".to_string(),
            sanitized_context: bad_ctx,
        })
        .unwrap_err();
    assert_eq!(breach_err.code, ErrorCode::TelemetryRedactionBreach);
    assert!(state.is_redaction_halt_tripped());

    let readyz_503 = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(readyz_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    let readyz_503_json: Value =
        serde_json::from_slice(&readyz_503.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(readyz_503_json["status"], "not_ready");
    assert_eq!(readyz_503_json["redaction_halt"], true);
    assert_eq!(readyz_503_json["db_backend"], "sqlite");

    // Verify /metrics flipped pca_telemetry_redaction_halt 0 -> 1, has static error counters, and ZERO PII!
    let m_halted = fetch_metrics().await;
    assert!(m_halted.contains("pca_telemetry_redaction_halt 1\n"));
    assert!(m_halted.contains(
        "pca_errors_total{module_boundary=\"relay-server::blossom\",error_code=\"BLOSSOM_QUOTA_EXCEEDED\"} 1\n"
    ));
    assert!(m_halted.contains(
        "pca_errors_total{module_boundary=\"relay-server::pos_display\",error_code=\"RELAY_UNREACHABLE\"} 4\n"
    ));
    assert!(m_halted.contains(
        "pca_errors_total{module_boundary=\"relay-server::ws_transport\",error_code=\"RELAY_CHANNEL_ACL_DENIED\"} 1\n"
    ));
    assert!(m_halted.contains(
        "pca_errors_total{module_boundary=\"relay-server::health\",error_code=\"TELEMETRY_REDACTION_BREACH\"} 1\n"
    ));
    assert!(!m_halted.contains(owner.nostr_pubkey_hex64()));
    assert!(!m_halted.contains(merchant.nostr_pubkey_hex64()));
    assert!(!m_halted.contains(learner.nostr_pubkey_hex64()));
    assert!(!m_halted.contains("nsec1"));
    assert!(!m_halted.contains("127.0.0.1"));
    assert!(!m_halted.contains("kibera"));
    assert!(
        !scrub_text_value(&m_halted).had_leak(),
        "Prometheus /metrics output MUST pass R3.3 zero-PII scrubber cleanly"
    );
}

#[tokio::test]
async fn phase5_slice51_ops_constructor_trusted_proxy_xff_isolation_and_error_metrics_fidelity() {
    let rng = Arc::new(SeededDeterministicRng::new(5152));
    let clock = Arc::new(VirtualClock::new(1_700_600_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-p5-ops-own").unwrap();
    let cfg = sample_config(owner.nostr_pubkey_hex64());

    // 1. try_new_with_ops rejects wildcard, public, and IPv4-mapped IPv6 trusted_proxy_ip fail-closed
    for bad_proxy in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap()),
    ] {
        let pool_bad = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let err = RelayAppState::try_new_with_ops(
            pool_bad,
            cfg.clone(),
            RelayFeatureFlagsConfig::default(),
            Some(bad_proxy),
            Arc::new(RedactionGate::new()),
            clock.clone(),
            rng.clone(),
            "t-p5-ops-bad",
        )
        .await
        .err()
        .expect("disallowed trusted_proxy_ip must fail closed");
        assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
    }

    // 2. Boot via try_new_with_ops with non-default RelayFeatureFlagsConfig AND pinned Caddy proxy 172.29.0.2
    let non_default_flags = RelayFeatureFlagsConfig {
        blossom_uploads_enabled: false,
        int06_strict_quarantine: true,
        pos_display_enabled: false,
        merchant_discount_publish: false,
        push_bridge_enabled: false,
        classroom_federated_sync: false,
        managed_tenant_provisioning: true,
        public_nostr_scope_enabled: false,
        fiat_rate_secondary_only: true,
    };
    let pinned_proxy_ip = IpAddr::V4(Ipv4Addr::new(172, 29, 0, 2));
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new_with_ops(
        pool,
        cfg,
        non_default_flags.clone(),
        Some(pinned_proxy_ip),
        Arc::new(RedactionGate::new()),
        clock.clone(),
        rng.clone(),
        "t-p5-ops-ok",
    )
    .await
    .unwrap();
    assert_eq!(state.feature_flags.snapshot(), non_default_flags);
    assert_eq!(state.trusted_proxy_ip, Some(pinned_proxy_ip));

    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state.clone());

    // Verify non-default boot flags are immediately active on endpoints AND /metrics
    let pos_disabled = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/pos-display/sessions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_disabled.status(), StatusCode::SERVICE_UNAVAILABLE);

    let m_boot_bytes = metrics_app
        .clone()
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let m_boot = String::from_utf8(m_boot_bytes.to_vec()).unwrap();
    assert!(m_boot.contains("pca_feature_flag_enabled{flag=\"FF_BLOSSOM_UPLOADS_ENABLED\"} 0\n"));
    assert!(m_boot.contains("pca_feature_flag_enabled{flag=\"FF_INT06_STRICT_QUARANTINE\"} 1\n"));
    assert!(m_boot.contains("pca_feature_flag_enabled{flag=\"FF_POS_DISPLAY_ENABLED\"} 0\n"));
    assert!(
        m_boot.contains("pca_feature_flag_enabled{flag=\"FF_MERCHANT_DISCOUNT_PUBLISH\"} 0\n")
    );
    assert!(
        m_boot.contains("pca_feature_flag_enabled{flag=\"FF_MANAGED_TENANT_PROVISIONING\"} 1\n")
    );
    assert!(m_boot.contains("pca_feature_flag_enabled{flag=\"FF_FIAT_RATE_SECONDARY_ONLY\"} 1\n"));

    // 3. SEC-P5S1-02 & OPS-P5S1-04: Pinned proxy 172.29.0.2 separates per-client XFF buckets (rightmost hop!)
    let pinned_peer = SocketAddr::new(pinned_proxy_ip, 51002);
    for i in 0..60 {
        let mut req = Request::builder()
            .uri("/.well-known/nostr.json?name=alice")
            .header("x-forwarded-for", format!("203.0.113.{}, 198.51.100.10", i % 250))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(pinned_peer));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "client A request #{i} failed");
    }
    // 61st request for client A (198.51.100.10) hits 429 even with new spoofed left hop
    let mut client_a_61 = Request::builder()
        .uri("/.well-known/nostr.json?name=alice")
        .header("x-forwarded-for", "203.0.113.249, 198.51.100.10")
        .body(Body::empty())
        .unwrap();
    client_a_61.extensions_mut().insert(ConnectInfo(pinned_peer));
    assert_eq!(
        app.clone().oneshot(client_a_61).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Distinct client B (198.51.100.20) through the SAME pinned proxy 172.29.0.2 gets its OWN bucket (200 OK!)
    let mut client_b_1 = Request::builder()
        .uri("/.well-known/nostr.json?name=alice")
        .header("x-forwarded-for", "198.51.100.20")
        .body(Body::empty())
        .unwrap();
    client_b_1.extensions_mut().insert(ConnectInfo(pinned_peer));
    assert_eq!(
        app.clone().oneshot(client_b_1).await.unwrap().status(),
        StatusCode::OK
    );

    // 4. Unpinned RFC1918 peer 172.29.0.99 MUST ignore spoofed XFF and collapse onto 172.29.0.99 (`SEC-P4S5-CODE-01`!)
    let unpinned_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 29, 0, 99)), 51099);
    for i in 0..60 {
        let mut req = Request::builder()
            .uri("/.well-known/nostr.json?name=alice")
            .header("x-forwarded-for", format!("198.51.100.{}", 100 + i))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(unpinned_peer));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "unpinned request #{i} failed");
    }
    let mut unpinned_61 = Request::builder()
        .uri("/.well-known/nostr.json?name=alice")
        .header("x-forwarded-for", "198.51.100.250")
        .body(Body::empty())
        .unwrap();
    unpinned_61.extensions_mut().insert(ConnectInfo(unpinned_peer));
    assert_eq!(
        app.clone().oneshot(unpinned_61).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // 5. CR-P5S1-08 metrics fidelity: blossom_delete_handler & handle_put_handler record static error counters
    let del_bad_sha = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/blossom/not-a-valid-sha")
                .header(header::HOST, "media.kibera.communities.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_bad_sha.status(), StatusCode::BAD_REQUEST);

    let handle_bad_slot = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/handles/invalid-slot")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(handle_bad_slot.status(), StatusCode::BAD_REQUEST);

    let m_final_bytes = metrics_app
        .clone()
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let m_final = String::from_utf8(m_final_bytes.to_vec()).unwrap();
    assert!(m_final.contains(
        "pca_errors_total{module_boundary=\"relay-server::discovery\",error_code=\"RELAY_RATE_LIMITED\"} 2\n"
    ));
    assert!(m_final.contains(
        "pca_errors_total{module_boundary=\"relay-server::blossom\",error_code=\"BLOSSOM_HASH_MISMATCH\"} 1\n"
    ));
    assert!(m_final.contains(
        "pca_errors_total{module_boundary=\"relay-server::handles\",error_code=\"HANDLE_FORMAT_INVALID\"} 1\n"
    ));
    assert!(
        !scrub_text_value(&m_final).had_leak(),
        "Prometheus /metrics output MUST remain 100% zero-PII"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Stage 6 BYOR 500-WS live revocation p99 < 100ms benchmark"]
#[allow(clippy::print_stdout)]
async fn stage6_byor_500_ws_live_revocation_closed_p99_under_100ms() {
    let rng = Arc::new(SeededDeterministicRng::new(54));
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let now_unix = clock.now_unix();
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-s6-own").unwrap();

    let cfg = sample_config(owner.nostr_pubkey_hex64());
    let canonical_wss = cfg.boot.canonical_wss_url.clone();
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg, clock, rng.clone(), "t-s6-boot")
        .await
        .unwrap();

    // Provision 100 distinct admitted ProgramMember vaults (100 pubkeys x 5 sockets = 500 live WS).
    let mut members: Vec<SeparatedKeyVault> = Vec::with_capacity(100);
    for idx in 0..100 {
        let vault = SeparatedKeyVault::generate_new(
            rng.as_ref(),
            "222222",
            &format!("t-s6-m-{idx}"),
        )
        .unwrap();
        state
            .upsert_member(
                vault.nostr_pubkey_hex64(),
                &[CommunityRole::ProgramMember],
                &[],
                false,
                &format!("t-s6-up-{idx}"),
            )
            .await
            .unwrap();
        members.push(vault);
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state.clone());
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let ws_url = format!("ws://{addr}/ws");

    let mut member_sockets = Vec::with_capacity(100);

    // Open 500 concurrent TCP loopback WebSockets in waves of 50 (10 members x 5 sockets)
    // to respect MAX_UNAUTH_SOCKETS = 100 while maintaining all 500 authenticated sockets open.
    for wave_members in members.chunks(10) {
        let wave_futs = wave_members.iter().map(|vault| {
            let ws_url_ref = ws_url.as_str();
            let canonical_wss_ref = canonical_wss.as_str();
            async move {
                let per_member_futs = (0..5).map(|_| async move {
                    let (mut ws, _) = connect_async(ws_url_ref).await.unwrap();
                    let challenge_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
                    let parsed: Value = serde_json::from_str(&challenge_frame).unwrap();
                    assert_eq!(parsed[0], "AUTH");
                    let challenge = parsed[1].as_str().unwrap();

                    let auth_ev = vault
                        .sign_nip42_auth(canonical_wss_ref, canonical_wss_ref, challenge, now_unix)
                        .unwrap();
                    ws.send(WsMessage::Text(
                        serde_json::json!(["AUTH", auth_ev]).to_string().into(),
                    ))
                    .await
                    .unwrap();
                    let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
                    let ok_val: Value = serde_json::from_str(&ok_frame).unwrap();
                    assert_eq!(ok_val[0], "OK");
                    assert_eq!(ok_val[2], true);

                    ws.send(WsMessage::Text(
                        serde_json::json!(["REQ", "sub", {"kinds": [1], "#h": ["general"]}])
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
                    loop {
                        let frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
                        let val: Value = serde_json::from_str(&frame).unwrap();
                        if val[0] == "EOSE" && val[1] == "sub" {
                            break;
                        }
                    }
                    ws
                });
                futures_util::future::join_all(per_member_futs).await
            }
        });
        let wave_results = futures_util::future::join_all(wave_futs).await;
        member_sockets.extend(wave_results);
    }
    assert_eq!(member_sockets.len(), 100);
    assert_eq!(member_sockets.iter().map(Vec::len).sum::<usize>(), 500);

    // Measure wall-clock revocation-to-CLOSED latency across 25 live member bans (125 CLOSED frames)
    // while ~400-500 authenticated WebSockets remain concurrently open.
    let mut latencies_ms: Vec<f64> = Vec::with_capacity(25);
    let mut total_closed_frames: usize = 0;
    let mut revoked_sockets = Vec::with_capacity(25);

    for (m_idx, (member, sockets_slot)) in members
        .iter()
        .zip(member_sockets.iter_mut())
        .take(25)
        .enumerate()
    {
        let mut sockets = std::mem::take(sockets_slot);
        assert_eq!(sockets.len(), 5);

        let start = std::time::Instant::now();
        let closed_cnt = state
            .revoke_member_access_live(
                member.nostr_pubkey_hex64(),
                &[],
                &[],
                true,
                None,
                &format!("t-s6-rev-{m_idx}"),
            )
            .await
            .unwrap();
        assert_eq!(closed_cnt, 5);

        let recv_futs = sockets.iter_mut().map(|ws| async move {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let msg = ws.next().await.unwrap().unwrap();
                    if let WsMessage::Text(txt) = msg {
                        let f: Value = serde_json::from_str(txt.as_str()).unwrap();
                        if f[0] == "CLOSED" && f[1] == "sub" {
                            break;
                        }
                    }
                }
            })
            .await
            .expect("timed out awaiting CLOSED frame after live revocation");
        });
        futures_util::future::join_all(recv_futs).await;

        latencies_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        total_closed_frames += closed_cnt;
        revoked_sockets.push(sockets);
    }

    assert_eq!(total_closed_frames, 125);
    latencies_ms.sort_by(f64::total_cmp);
    let pct = |p: f64| -> f64 {
        let n = latencies_ms.len();
        let rank = ((p * (n as f64)).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        latencies_ms[rank]
    };
    let p50 = pct(0.50);
    let p95 = pct(0.95);
    let p99 = pct(0.99);

    println!(
        "PASS [stage6_500_ws_live_revocation_closed] open_ws=500 revoked_members=25 closed_frames={total_closed_frames} p50={p50:.2}ms p95={p95:.2}ms p99={p99:.2}ms (SLO < 100ms)"
    );
    assert!(
        p99 < 100.0,
        "Stage 6 500-WS live revocation p99 {p99:.2}ms exceeded 100ms SLO"
    );

    drop(revoked_sockets);
    drop(member_sockets);
    server_handle.abort();
}

#[tokio::test]
async fn m23_t3_relay_dual_domain_zap_receipt_signer_pinning() {
    use core_protocol_engine::nip57::encode_deterministic_bolt11_for_nip57;
    use core_types::{CommunityLnurlMode, CommunityLnurlProfileV1};
    use sha2::{Digest, Sha256};

    let clock = Arc::new(VirtualClock::new(1_735_500_000));
    let rng = Arc::new(SeededDeterministicRng::new(2303));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-t3-own").unwrap();
    let comm_signer =
        SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-t3-comm").unwrap();
    let plat_signer =
        SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-t3-plat").unwrap();
    let recipient = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-t3-rec").unwrap();
    let sender = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-t3-snd").unwrap();
    let rogue_signer =
        SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-t3-rog").unwrap();

    let mut cfg = sample_config(owner.nostr_pubkey_hex64());
    cfg.lnurl_profile = Some(CommunityLnurlProfileV1 {
        mode: CommunityLnurlMode::SelfHostedCommunityLnurl,
        lnurl_domain: "kibera.circular.example".to_string(),
        nip05_domain: Some("kibera.circular.example".to_string()),
        authoritative_lnurl_nostr_pubkey: comm_signer.nostr_pubkey_hex64().to_string(),
        zap_receipt_publisher_pubkey: Some(comm_signer.nostr_pubkey_hex64().to_string()),
        expose_public_nip05: false,
        allow_custom_byo_lud16: true,
    });
    cfg.platform_lnurl_nostr_pubkey = Some(plat_signer.nostr_pubkey_hex64().to_string());

    let canonical_wss = cfg.boot.canonical_wss_url.clone();
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-t3-boot")
        .await
        .unwrap();

    for member in [&recipient, &sender] {
        state
            .upsert_member(
                member.nostr_pubkey_hex64(),
                &[CommunityRole::ProgramMember, CommunityRole::Neighbor],
                &[],
                false,
                "t-t3-admit",
            )
            .await
            .unwrap();
    }

    // SEC-M23-03: platform_lnurl_nostr_pubkey MUST be rejected as a human community_members pubkey!
    let plat_member_err = state
        .upsert_member(
            plat_signer.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-t3-plat-deny",
        )
        .await
        .unwrap_err();
    assert_eq!(plat_member_err.code, ErrorCode::RelayMembershipDenied);

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let ws_url = format!("ws://{addr}/");
    let (mut ws_sender, _) = connect_async(&ws_url).await.unwrap();
    let auth_frame: Value = serde_json::from_str(
        &ws_sender.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(auth_frame[0], "AUTH");
    let challenge = auth_frame[1].as_str().unwrap();
    let auth_ev = sender
        .sign_nip42_auth(&canonical_wss, &canonical_wss, challenge, clock.now_unix())
        .unwrap();
    ws_sender
        .send(WsMessage::Text(
            serde_json::json!(["AUTH", auth_ev]).to_string().into(),
        ))
        .await
        .unwrap();
    let auth_ok: Value = serde_json::from_str(
        &ws_sender.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(auth_ok[2], true);

    // Post a restricted-channel note in `#program-mothers` authored by recipient
    let (mut ws_rec, _) = connect_async(&ws_url).await.unwrap();
    let rec_auth_f: Value = serde_json::from_str(
        &ws_rec.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    let rec_auth_ev = recipient
        .sign_nip42_auth(
            &canonical_wss,
            &canonical_wss,
            rec_auth_f[1].as_str().unwrap(),
            clock.now_unix(),
        )
        .unwrap();
    ws_rec
        .send(WsMessage::Text(
            serde_json::json!(["AUTH", rec_auth_ev]).to_string().into(),
        ))
        .await
        .unwrap();
    let _ = ws_rec.next().await.unwrap().unwrap();

    let restricted_note = recipient
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "program-mothers".to_string()],
            ],
            "Mothers circle update".to_string(),
            "t-t3-note",
        )
        .unwrap();
    ws_rec
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", restricted_note]).to_string().into(),
        ))
        .await
        .unwrap();
    let note_ok: Value = serde_json::from_str(
        &ws_rec.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(note_ok[2], true);

    let build_zap_9735 = |signer: &SeparatedKeyVault, comment: &str, preimage_byte: u8| {
        let zap_9734 = sender
            .sign_nostr_event(
                clock.now_unix(),
                9734,
                vec![
                    vec!["-".to_string()],
                    vec!["relays".to_string(), canonical_wss.clone()],
                    vec!["p".to_string(), recipient.nostr_pubkey_hex64().to_string()],
                    vec!["e".to_string(), restricted_note.id.clone()],
                    vec!["amount".to_string(), "21000".to_string()],
                ],
                comment.to_string(),
                "t-t3-9734",
            )
            .unwrap();
        let desc_raw = serde_json::to_string(&zap_9734).unwrap();
        let desc_hash: [u8; 32] = Sha256::digest(desc_raw.as_bytes()).into();
        let preimage = [preimage_byte; 32];
        let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
        let bolt11 = encode_deterministic_bolt11_for_nip57(
            Some(21_000),
            clock.now_unix() as u64,
            3_600,
            &payment_hash,
            &desc_hash,
            &[0x44u8; 65],
        );
        signer
            .sign_nostr_event(
                clock.now_unix(),
                9735,
                vec![
                    vec!["p".to_string(), recipient.nostr_pubkey_hex64().to_string()],
                    vec!["e".to_string(), restricted_note.id.clone()],
                    vec!["P".to_string(), sender.nostr_pubkey_hex64().to_string()],
                    vec!["bolt11".to_string(), bolt11],
                    vec!["description".to_string(), desc_raw],
                    vec!["preimage".to_string(), hex::encode(preimage)],
                ],
                String::new(),
                "t-t3-9735",
            )
            .unwrap()
    };

    // (a) Platform Kijiji signer with NON-EMPTY comment on restricted channel MUST FAIL CLOSED (`is_external_lnurl = true`!)
    let plat_bad_comment = build_zap_9735(&plat_signer, "Leaked restricted comment", 0x11);
    ws_sender
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", plat_bad_comment])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let r_plat_bad: Value = serde_json::from_str(
        &ws_sender.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(r_plat_bad[2], false);
    assert_eq!(r_plat_bad[3], "blocked: WALLET_ZAP_RECEIPT_INVALID");

    // (b) Platform Kijiji signer with EMPTY comment on restricted channel ACCEPTED via Path 1 client relay!
    let plat_ok = build_zap_9735(&plat_signer, "", 0x22);
    ws_sender
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", plat_ok]).to_string().into(),
        ))
        .await
        .unwrap();
    let r_plat_ok: Value = serde_json::from_str(
        &ws_sender.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(r_plat_ok[2], true, "Platform Kijiji 9735 rejected: {r_plat_ok:?}");

    // (c) Mode A Community Alias signer ACCEPTED (even with restricted-channel comment since Mode A is self-hosted!)
    let comm_ok = build_zap_9735(&comm_signer, "Great workshop!", 0x33);
    ws_sender
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", comm_ok]).to_string().into(),
        ))
        .await
        .unwrap();
    let r_comm_ok: Value = serde_json::from_str(
        &ws_sender.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert_eq!(r_comm_ok[2], true, "Community Mode A 9735 rejected: {r_comm_ok:?}");

    // (d) Unpinned rogue signer & self-signed 9735 MUST FAIL CLOSED with uniform WALLET_ZAP_RECEIPT_INVALID
    for (bad_signer, pbyte) in [(&rogue_signer, 0x44u8), (&sender, 0x55u8)] {
        let bad_9735 = build_zap_9735(bad_signer, "", pbyte);
        ws_sender
            .send(WsMessage::Text(
                serde_json::json!(["EVENT", bad_9735]).to_string().into(),
            ))
            .await
            .unwrap();
        let r_bad: Value = serde_json::from_str(
            &ws_sender.next().await.unwrap().unwrap().into_text().unwrap(),
        )
        .unwrap();
        assert_eq!(r_bad[2], false);
        assert_eq!(r_bad[3], "blocked: WALLET_ZAP_RECEIPT_INVALID");
    }

    server_handle.abort();
}
