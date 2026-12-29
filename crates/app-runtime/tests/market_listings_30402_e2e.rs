//! End-to-End Offline Loopback Tests for Phase 4 Finetune Round 2 (`NOSTR_MARKET_LISTINGS_30402.md` §2.5):
//! - Signed BIP-340 `kind: 30402` Market Listing round-trip via `AppRuntimeRelaySyncBridge` <-> live Axum `relay-server`
//! - Parameterized replaceability on `(pubkey, kind = 30402, d-tag)`, stale & identical-`ev.id` rejection, cross-author isolation
//! - `NEG-01` Dual-Scope Firewall (`PublicRelayGuard`)
//! - Adversarial `kind: 30402` rejection on BOTH `AppRuntime` and `relay-server`
//! - `NEG-13` / `SEC-FT2-02` multi-filter `#d` + empty-`kinds` + `39000..=39003` + overflow fail-closed ACL isolation
//! - Decision A5 `d`-tag replacement spam guard (`merchant_promo_broadcasts_24h` + `member_p2p` non-interference)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_relay_sync::{AppRuntimeRelaySyncBridge, PublicRelayGuard};
use app_runtime::{queries::MarketListingDto, AppRuntime, RuntimeCommand, RuntimeCommandResponse};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::nip42::RelayBootConfig;
use core_types::{
    CommunityRole, DirectoryCard7Fields, ErrorCode, ListingType, MarketFulfillmentMode,
    MarketListingStatus, MarketPaymentPreference, MarketStockMode, NostrEventEnvelope, ProfileSlot,
    RelayScope, DEFAULT_MARKET_P2P_EXPIRY_DAYS, SECONDS_PER_DAY,
};
use futures_util::{SinkExt, StreamExt};
use relay_server::{
    startup_preflight::RelayServerConfig,
    ws_transport::{build_router, init_sqlite_pool, RelayAppState},
};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const CANONICAL_WSS: &str = "wss://kimbo.bitcoinbabies.org";
const BLOSSOM_URL: &str = "https://media.kimbo.bitcoinbabies.org";

fn build_relay_cfg(owner_pk: &str) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "kimbo-ruiru".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: CANONICAL_WSS.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: BLOSSOM_URL.to_string(),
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
        lnurl_profile: None,
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    }
}

async fn start_test_relay(
    clock: Arc<VirtualClock>,
    rng: Arc<SeededDeterministicRng>,
    owner_pk: &str,
) -> (Arc<RelayAppState>, String, tokio::task::JoinHandle<()>) {
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let cfg = build_relay_cfg(owner_pk);
    let state = RelayAppState::try_new(pool, cfg, clock, rng, "t-30402-boot")
        .await
        .unwrap();
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://{addr}/ws");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, ws_url, handle)
}

async fn connect_raw_authed_ws(
    ws_url: &str,
    vault: &SeparatedKeyVault,
    now_unix: i64,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let (mut ws, _) = connect_async(ws_url).await.unwrap();
    let challenge = match ws.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => {
            let v: Vec<Value> = serde_json::from_str(&t).unwrap();
            assert_eq!(v[0], "AUTH");
            v[1].as_str().unwrap().to_string()
        }
        other => panic!("expected AUTH frame, got {other:?}"),
    };
    let auth_ev = vault
        .sign_nip42_auth_with_trace(CANONICAL_WSS, CANONICAL_WSS, &challenge, now_unix, "t-auth")
        .unwrap();
    ws.send(WsMessage::Text(
        serde_json::json!(["AUTH", auth_ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let ok_frame: Vec<Value> =
        serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ok_frame[0], "OK");
    assert_eq!(ok_frame[2], Value::Bool(true));
    ws
}

async fn send_raw_event_and_read_ok(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    ev: &NostrEventEnvelope,
) -> (bool, String) {
    ws.send(WsMessage::Text(
        serde_json::json!(["EVENT", ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let frame: Vec<Value> =
        serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(frame[0], "OK");
    (
        frame[2].as_bool().unwrap_or(false),
        frame[3].as_str().unwrap_or("").to_string(),
    )
}

fn publish_p2p_via_runtime(
    rt: &AppRuntime,
    listing_id: Option<&str>,
    title: &str,
    description: &str,
    price_sats: u64,
    price_amount_str: Option<&str>,
    currency: Option<&str>,
) -> MarketListingDto {
    match rt.execute_command(
        RuntimeCommand::PublishMarketListing {
            listing_id: listing_id.map(ToString::to_string),
            slot: Some(ProfileSlot::Personal),
            title: title.to_string(),
            description: description.to_string(),
            price_sats,
            price_amount_str: price_amount_str.map(ToString::to_string),
            currency: currency.map(ToString::to_string),
            category: Some("Food & Groceries".to_string()),
            discount_label: Some("-10% Sats Deal".to_string()),
            image_ref: Some(format!("blossom://{}", "a".repeat(64))),
            image_refs: vec![],
            clear_images: false,
            tags: vec![],
            stock_mode: None,
            fulfillment_mode: None,
            payment_preference: None,
            pickup_area: None,
        },
        "t-pub-30402",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok MarketListingDto, got {other:?}"),
    }
}

#[tokio::test]
async fn e2e_30402_publish_replace_stale_cross_author_and_neg01() {
    let rng = Arc::new(SeededDeterministicRng::new(7101));
    let clock = Arc::new(VirtualClock::new(1_700_600_000));
    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();

    let (state, ws_url, server) =
        start_test_relay(clock.clone(), rng.clone(), owner_vault.nostr_pubkey_hex64()).await;

    let alice_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
    let alice_pk = alice_rt
        .provision_native_account(rng.as_ref(), "222222", "t-alice")
        .unwrap();
    let bob_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
    let bob_pk = bob_rt
        .provision_native_account(rng.as_ref(), "333333", "t-bob")
        .unwrap();

    state
        .upsert_member(&alice_pk, &[CommunityRole::Neighbor], &[], false, "t-admit-a")
        .await
        .unwrap();
    state
        .upsert_member(&bob_pk, &[CommunityRole::Neighbor], &[], false, "t-admit-b")
        .await
        .unwrap();

    // 1. Alice publishes BIP-340 signed kind:30402 listing over live NIP-42 WS
    let listing_v1 = publish_p2p_via_runtime(
        &alice_rt,
        None,
        "Fresh Hass Avocados (6 pcs)",
        "Picked this morning at Kimbo Stall #4.",
        3_000,
        Some("300"),
        Some("KES"),
    );
    assert_eq!(listing_v1.event.kind, 30402);
    assert!(listing_v1.listing_id.starts_with("lst_"));

    // NEG-01: Dual-Scope Firewall blocks kind:30402 from PublicRelayPool (`0` frames sent)
    assert_eq!(
        PublicRelayGuard::validate_before_public_publish(
            &listing_v1.event,
            RelayScope::LocalCommunity,
            &[CANONICAL_WSS],
            "wss://nos.lol",
            "t-neg01-30402",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    let mut alice_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        CANONICAL_WSS,
        |conn, decl, chal| alice_rt.security().sign_nip42_auth(conn, decl, chal, "t-a-auth"),
        IO_TIMEOUT,
        "t-a-conn",
    )
    .await
    .unwrap();

    let (ok1, msg1) = alice_bridge
        .publish_signed_event(&listing_v1.event, IO_TIMEOUT, "t-pub-v1")
        .await
        .unwrap();
    assert!(ok1, "expected OK for v1, got {msg1}");

    // 2. REQ by kinds:[30402] AND REQ by kinds:[30402] + #d:[listing_id] return exact verified event
    let all_v1 = alice_bridge
        .fetch_events(
            "sub-all-1",
            serde_json::json!({ "kinds": [30402] }),
            IO_TIMEOUT,
            "t-req-all-1",
        )
        .await
        .unwrap();
    assert_eq!(all_v1.len(), 1);
    assert_eq!(all_v1[0].id, listing_v1.event.id);

    let by_d = alice_bridge
        .fetch_events(
            "sub-d-1",
            serde_json::json!({ "kinds": [30402], "#d": [listing_v1.listing_id] }),
            IO_TIMEOUT,
            "t-req-d-1",
        )
        .await
        .unwrap();
    assert_eq!(by_d.len(), 1);
    assert_eq!(by_d[0].id, listing_v1.event.id);

    let wrong_d = alice_bridge
        .fetch_events(
            "sub-d-miss",
            serde_json::json!({ "kinds": [30402], "#d": ["lst_does_not_exist"] }),
            IO_TIMEOUT,
            "t-req-d-miss",
        )
        .await
        .unwrap();
    assert!(wrong_d.is_empty());

    // 3. Advance VirtualClock +10s and publish updated price with SAME listing_id -> replaces atomically!
    clock.advance_seconds(10);
    let listing_v2 = publish_p2p_via_runtime(
        &alice_rt,
        Some(&listing_v1.listing_id),
        "Fresh Hass Avocados (6 pcs)",
        "Afternoon special price!",
        2_500,
        Some("250"),
        Some("KES"),
    );
    assert_eq!(listing_v2.listing_id, listing_v1.listing_id);
    assert_ne!(listing_v2.event.id, listing_v1.event.id);

    let (ok2, msg2) = alice_bridge
        .publish_signed_event(&listing_v2.event, IO_TIMEOUT, "t-pub-v2")
        .await
        .unwrap();
    assert!(ok2, "expected OK for v2 replacement, got {msg2}");

    let all_v2 = alice_bridge
        .fetch_events(
            "sub-all-2",
            serde_json::json!({ "kinds": [30402] }),
            IO_TIMEOUT,
            "t-req-all-2",
        )
        .await
        .unwrap();
    assert_eq!(all_v2.len(), 1, "superseded revision must be replaced");
    assert_eq!(all_v2[0].id, listing_v2.event.id);
    assert_eq!(all_v2[0].first_tag_value("sats"), Some("2500"));

    // 4. Stale older created_at AND identical ev.id MUST be rejected fail-closed!
    let (ok_stale, msg_stale) = alice_bridge
        .publish_signed_event(&listing_v1.event, IO_TIMEOUT, "t-stale")
        .await
        .unwrap();
    assert!(!ok_stale);
    assert!(
        msg_stale.contains("duplicate: stale replaceable kind:30402 ignored"),
        "unexpected stale msg: {msg_stale}"
    );

    let (ok_dup, msg_dup) = alice_bridge
        .publish_signed_event(&listing_v2.event, IO_TIMEOUT, "t-dup")
        .await
        .unwrap();
    assert!(!ok_dup);
    assert!(
        msg_dup.contains("duplicate: stale replaceable kind:30402 ignored"),
        "unexpected duplicate msg: {msg_dup}"
    );

    // 5. Cross-author isolation (`AND pubkey = ?`): Bob publishing SAME d-tag does NOT overwrite Alice!
    clock.advance_seconds(5);
    let bob_listing = publish_p2p_via_runtime(
        &bob_rt,
        Some(&listing_v1.listing_id),
        "Bob's Avocados",
        "Different stall, same slug.",
        2_800,
        Some("280"),
        Some("KES"),
    );
    let mut bob_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        CANONICAL_WSS,
        |conn, decl, chal| bob_rt.security().sign_nip42_auth(conn, decl, chal, "t-b-auth"),
        IO_TIMEOUT,
        "t-b-conn",
    )
    .await
    .unwrap();
    let (ok_bob, msg_bob) = bob_bridge
        .publish_signed_event(&bob_listing.event, IO_TIMEOUT, "t-pub-bob")
        .await
        .unwrap();
    assert!(ok_bob, "expected OK for Bob, got {msg_bob}");

    let both = alice_bridge
        .fetch_events(
            "sub-both",
            serde_json::json!({ "kinds": [30402], "#d": [listing_v1.listing_id] }),
            IO_TIMEOUT,
            "t-req-both",
        )
        .await
        .unwrap();
    assert_eq!(both.len(), 2);
    assert!(both.iter().any(|e| e.pubkey == alice_pk && e.id == listing_v2.event.id));
    assert!(both.iter().any(|e| e.pubkey == bob_pk && e.id == bob_listing.event.id));

    alice_bridge.close().await;
    bob_bridge.close().await;
    server.abort();
}

#[tokio::test]
async fn e2e_adversarial_30402_rejected_fail_closed_on_app_runtime_and_relay() {
    let rng = Arc::new(SeededDeterministicRng::new(7102));
    let clock = Arc::new(VirtualClock::new(1_700_610_000));
    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let member_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-mem").unwrap();

    let (state, ws_url, server) =
        start_test_relay(clock.clone(), rng.clone(), owner_vault.nostr_pubkey_hex64()).await;
    state
        .upsert_member(
            member_vault.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-admit-mem",
        )
        .await
        .unwrap();

    // A. AppRuntime pre-sign rejection checks
    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
    let _ = rt.provision_native_account(rng.as_ref(), "444444", "t-rt-prov").unwrap();

    for (label, title, desc, disc, img, expected_code) in [
        (
            "script-tag",
            "<script>alert(1)</script>",
            "ok",
            None,
            None,
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "bidi-202e",
            "Fresh \u{202E}Avocados",
            "ok",
            None,
            None,
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "bidi-061c",
            "Fresh \u{061C}Avocados",
            "ok",
            None,
            None,
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "word-joiner-2060",
            "Fresh \u{2060}Avocados",
            "ok",
            None,
            None,
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "soft-hyphen-00ad",
            "Fresh \u{00AD}Avocados",
            "ok",
            None,
            None,
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "gps-coords",
            "Fresh Avocados",
            "Find me at -1.2921, 36.8219",
            None,
            None,
            ErrorCode::ZeroGpsViolation,
        ),
        (
            "data-uri-image",
            "Fresh Avocados",
            "ok",
            None,
            Some("data:image/png;base64,iVBORw0KGgo="),
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "js-image",
            "Fresh Avocados",
            "ok",
            None,
            Some("javascript:alert(1)"),
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "unpinned-https-image",
            "Fresh Avocados",
            "ok",
            None,
            Some("https://evil.example/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "impersonation-verified",
            "Fresh Avocados",
            "ok",
            Some("VERIFIED Deal"),
            None,
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
        (
            "impersonation-admin",
            "Fresh Avocados",
            "ok",
            Some("Admin Special"),
            None,
            ErrorCode::MarketplaceListingTypeInvalid,
        ),
    ] {
        let resp = rt.execute_command(
            RuntimeCommand::PublishMarketListing {
                listing_id: Some("lst_adv".to_string()),
                slot: Some(ProfileSlot::Personal),
                title: title.to_string(),
                description: desc.to_string(),
                price_sats: 1_000,
                price_amount_str: Some("1000".to_string()),
                currency: Some("SAT".to_string()),
                category: Some("Goods".to_string()),
                discount_label: disc.map(ToString::to_string),
                image_ref: img.map(ToString::to_string),
                image_refs: vec![],
                clear_images: false,
                tags: vec![],
                stock_mode: None,
                fulfillment_mode: None,
                payment_preference: None,
                pickup_area: None,
            },
            label,
        );
        match resp {
            RuntimeCommandResponse::Err { error } => assert_eq!(
                error.code, expected_code,
                "AppRuntime case {label}: expected {expected_code:?}, got {:?}",
                error.code
            ),
            other => panic!("AppRuntime case {label}: expected Err, got {other:?}"),
        }
    }

    // B. Direct live Relay Server WS ingestion rejection checks
    let mut ws = connect_raw_authed_ws(&ws_url, &member_vault, clock.now_unix()).await;
    let base_tags = || {
        vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "lst_relay_adv".to_string()],
            vec!["listing_type".to_string(), "member_p2p".to_string()],
            vec!["title".to_string(), "Fresh Mangoes".to_string()],
            vec!["summary".to_string(), "Sweet mangoes".to_string()],
            vec!["price".to_string(), "1000".to_string(), "SAT".to_string()],
            vec!["sats".to_string(), "1000".to_string()],
        ]
    };

    let cases: Vec<(&str, Vec<Vec<String>>, &str, &str)> = vec![
        (
            "missing-nip70",
            base_tags().into_iter().skip(1).collect(),
            "Sweet mangoes",
            "RELAY_SCOPE_LEAK_BLOCKED",
        ),
        (
            "junk-nip70",
            {
                let mut t = base_tags();
                t[0] = vec!["-".to_string(), "junk".to_string()];
                t
            },
            "Sweet mangoes",
            "RELAY_SCOPE_LEAK_BLOCKED",
        ),
        (
            "dup-nip70",
            {
                let mut t = base_tags();
                t.push(vec!["-".to_string()]);
                t
            },
            "Sweet mangoes",
            "RELAY_SCOPE_LEAK_BLOCKED",
        ),
        (
            "coarse-g-tag",
            {
                let mut t = base_tags();
                t.push(vec!["g".to_string(), "kzf".to_string()]);
                t
            },
            "Sweet mangoes",
            "ZERO_GPS_VIOLATION",
        ),
        (
            "script-content",
            base_tags(),
            "<script>alert(1)</script>",
            "MARKETPLACE_LISTING_TYPE_INVALID",
        ),
        (
            "bidi-061c-title",
            {
                let mut t = base_tags();
                t[3][1] = "Mangoes\u{061C}Deal".to_string();
                t
            },
            "Sweet mangoes",
            "MARKETPLACE_LISTING_TYPE_INVALID",
        ),
        (
            "data-uri-img",
            {
                let mut t = base_tags();
                t.push(vec![
                    "image".to_string(),
                    "data:image/png;base64,AAAA".to_string(),
                ]);
                t
            },
            "Sweet mangoes",
            "MARKETPLACE_LISTING_TYPE_INVALID",
        ),
        (
            "external-https-img",
            {
                let mut t = base_tags();
                t.push(vec![
                    "image".to_string(),
                    format!("https://tracker.evil.example/blossom/{}", "b".repeat(64)),
                ]);
                t
            },
            "Sweet mangoes",
            "MARKETPLACE_LISTING_TYPE_INVALID",
        ),
        (
            "member-p2p-steward-discount",
            {
                let mut t = base_tags();
                t.push(vec!["discount".to_string(), "Official Steward Pick".to_string()]);
                t
            },
            "Sweet mangoes",
            "MARKETPLACE_LISTING_TYPE_INVALID",
        ),
        (
            "duplicate-d-tag",
            {
                let mut t = base_tags();
                t.push(vec!["d".to_string(), "lst_second".to_string()]);
                t
            },
            "Sweet mangoes",
            "MARKETPLACE_LISTING_TYPE_INVALID",
        ),
    ];

    for (label, tags, content, expected_err) in cases {
        let ev = member_vault
            .sign_nostr_event(clock.now_unix(), 30402, tags, content.to_string(), label)
            .unwrap();
        let (ok, msg) = send_raw_event_and_read_ok(&mut ws, &ev).await;
        assert!(!ok, "relay case {label} should have failed closed");
        assert!(
            msg.contains(expected_err),
            "relay case {label}: expected {expected_err}, got {msg}"
        );
    }

    let _ = ws.close(None).await;
    server.abort();
}

#[tokio::test]
async fn e2e_multi_filter_d_tag_acl_and_empty_kinds_fail_closed_neg13() {
    let rng = Arc::new(SeededDeterministicRng::new(7103));
    let clock = Arc::new(VirtualClock::new(1_700_620_000));
    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let neighbor_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-nb").unwrap();

    let (state, ws_url, server) =
        start_test_relay(clock.clone(), rng.clone(), owner_vault.nostr_pubkey_hex64()).await;
    state
        .upsert_member(
            neighbor_vault.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-admit-nb",
        )
        .await
        .unwrap();

    // Owner publishes a private #stewards-scoped kind:30402 with d-tag "stewards"
    let mut ws_owner = connect_raw_authed_ws(&ws_url, &owner_vault, clock.now_unix()).await;
    let private_stewards_listing = owner_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "stewards".to_string()],
                vec!["d".to_string(), "stewards".to_string()],
                vec!["listing_type".to_string(), "member_p2p".to_string()],
                vec!["title".to_string(), "Internal Steward Equipment".to_string()],
                vec!["summary".to_string(), "Private steward-only inventory".to_string()],
                vec!["price".to_string(), "5000".to_string(), "SAT".to_string()],
                vec!["sats".to_string(), "5000".to_string()],
            ],
            "Private steward-only inventory".to_string(),
            "t-stew-priv",
        )
        .unwrap();
    let (ok_priv, msg_priv) =
        send_raw_event_and_read_ok(&mut ws_owner, &private_stewards_listing).await;
    assert!(ok_priv, "owner private steward listing failed: {msg_priv}");

    let mut ws_nb = connect_raw_authed_ws(&ws_url, &neighbor_vault, clock.now_unix()).await;

    // All multi-filter / missing-kinds / empty-kinds / NIP-29 #d probes MUST fail closed!
    let denied_reqs: Vec<Value> = vec![
        serde_json::json!(["REQ", "s-multi", { "kinds": [30402], "#d": ["stewards"] }, {}]),
        serde_json::json!(["REQ", "s-bare-d", { "#d": ["stewards"] }]),
        serde_json::json!(["REQ", "s-nip29", { "kinds": [39000], "#d": ["stewards"] }]),
        serde_json::json!(["REQ", "s-mix-nip29", { "kinds": [30402, 39001], "#d": ["stewards"] }]),
        serde_json::json!(["REQ", "s-empty-kinds", { "kinds": [] }]),
        serde_json::json!(["REQ", "s-bad-kind", { "kinds": ["30402"] }]),
        serde_json::json!(["REQ", "s-empty-filters"]),
    ];
    for req in denied_reqs {
        ws_nb
            .send(WsMessage::Text(req.to_string().into()))
            .await
            .unwrap();
        let resp: Vec<Value> =
            serde_json::from_str(ws_nb.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(resp[0], "CLOSED", "expected CLOSED for {req}");
        assert!(
            resp[2].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"),
            "expected RELAY_CHANNEL_ACL_DENIED for {req}, got {:?}",
            resp[2]
        );
    }

    // Overflow (> 256 #d items) fails closed with RELAY_RATE_LIMITED
    let too_many_d: Vec<String> = (0..257).map(|i| format!("lst_{i}")).collect();
    ws_nb
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "s-d-cap", { "kinds": [30402], "#d": too_many_d }])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let cap_resp: Vec<Value> =
        serde_json::from_str(ws_nb.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(cap_resp[0], "CLOSED");
    assert!(cap_resp[2].as_str().unwrap().contains("RELAY_RATE_LIMITED"));

    // Explicit kinds:[30402] + #d:["stewards"] is allowed to query, yet MUST leak 0 #stewards events!
    ws_nb
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "s-clean-d", { "kinds": [30402], "#d": ["stewards"] }])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let eose: Vec<Value> =
        serde_json::from_str(ws_nb.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(
        eose[0], "EOSE",
        "neighbor must receive immediate EOSE with 0 leaked #stewards events, got {eose:?}"
    );

    let _ = ws_owner.close(None).await;
    let _ = ws_nb.close(None).await;
    server.abort();
}

#[tokio::test]
async fn e2e_decision_a5_d_tag_replacement_cannot_bypass_merchant_promo_24h_cap() {
    let rng = Arc::new(SeededDeterministicRng::new(7104));
    let clock = Arc::new(VirtualClock::new(1_700_630_000));
    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let merchant_vault =
        SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-merch").unwrap();

    let (state, ws_url, server) =
        start_test_relay(clock.clone(), rng.clone(), owner_vault.nostr_pubkey_hex64()).await;
    let pinned_target = "https://shop.kimbo.example/lnurlp/grace";
    state
        .upsert_member_full(
            merchant_vault.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant, CommunityRole::Neighbor],
            &[],
            Some(pinned_target),
            None,
            false,
            "t-admit-merch",
        )
        .await
        .unwrap();

    let mut ws = connect_raw_authed_ws(&ws_url, &merchant_vault, clock.now_unix()).await;

    // 1. VerifiedMerchant publishes 4 member_p2p catalog items — MUST NOT burn Decision A5 discount/promo caps!
    for i in 0..4 {
        let p2p_ev = merchant_vault
            .sign_nostr_event(
                clock.now_unix(),
                30402,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("lst_cat_{i}")],
                    vec!["listing_type".to_string(), "member_p2p".to_string()],
                    vec!["title".to_string(), format!("Catalog Item {i}")],
                    vec!["summary".to_string(), "Fresh daily produce".to_string()],
                    vec!["price".to_string(), "1500".to_string(), "SAT".to_string()],
                    vec!["sats".to_string(), "1500".to_string()],
                ],
                "Fresh daily produce".to_string(),
                &format!("t-p2p-{i}"),
            )
            .unwrap();
        let (ok, msg) = send_raw_event_and_read_ok(&mut ws, &p2p_ev).await;
        assert!(ok, "member_p2p #{i} should pass, got {msg}");
    }

    // 2. First verified_merchant_discount #discounts promo succeeds!
    let promo_1 = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal_promo_1".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 86_400 * 7).to_string(),
                ],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "15% off today".to_string(),
            "t-promo-1",
        )
        .unwrap();
    let (ok_p1, msg_p1) = send_raw_event_and_read_ok(&mut ws, &promo_1).await;
    assert!(ok_p1, "first promo should pass, got {msg_p1}");

    // 3. Replacing SAME d-tag with a non-promo verified_merchant_discount succeeds & removes the #discounts SQL row
    clock.advance_seconds(10);
    let non_promo_replace = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal_promo_1".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 86_400 * 7).to_string(),
                ],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "Quietly updated offer".to_string(),
            "t-nonpromo-rep",
        )
        .unwrap();
    let (ok_np, msg_np) = send_raw_event_and_read_ok(&mut ws, &non_promo_replace).await;
    assert!(ok_np, "same-d non-promo update should pass, got {msg_np}");

    // 4. Attempting to re-broadcast #discounts promo with SAME d-tag within 24h MUST be BLOCKED by volatile tracker!
    clock.advance_seconds(10);
    let promo_spam_bypass_attempt = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal_promo_1".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 86_400 * 7).to_string(),
                ],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "Second #discounts ping via d-tag replace!".to_string(),
            "t-promo-spam",
        )
        .unwrap();
    let (ok_spam, msg_spam) = send_raw_event_and_read_ok(&mut ws, &promo_spam_bypass_attempt).await;
    assert!(!ok_spam, "d-tag replace spam must NOT bypass 24h cap");
    assert!(
        msg_spam.contains("RELAY_RATE_LIMITED"),
        "expected RELAY_RATE_LIMITED, got {msg_spam}"
    );

    // 5. After advancing VirtualClock past 24h (+86_401s), next day's promo succeeds!
    clock.advance_seconds(86_401);
    let promo_next_day = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal_promo_1".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 86_400 * 7).to_string(),
                ],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "Tomorrow's 15% off!".to_string(),
            "t-promo-day2",
        )
        .unwrap();
    let (ok_day2, msg_day2) = send_raw_event_and_read_ok(&mut ws, &promo_next_day).await;
    assert!(ok_day2, "promo after 24h should succeed, got {msg_day2}");

    let _ = ws.close(None).await;
    server.abort();
}

#[tokio::test]
async fn e2e_cr_ft2_04_and_low_sec_ft2_03_kind30403_isolation_and_legacy_replay_dedup() {
    let rng = Arc::new(SeededDeterministicRng::new(7105));
    let clock = Arc::new(VirtualClock::new(1_700_640_000));
    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let merchant_vault =
        SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-merch").unwrap();
    let subscriber_vault =
        SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-sub").unwrap();

    let (state, ws_url, server) =
        start_test_relay(clock.clone(), rng.clone(), owner_vault.nostr_pubkey_hex64()).await;
    let pinned_target = "https://shop.kimbo.example/lnurlp/grace";
    state
        .upsert_member_full(
            merchant_vault.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant, CommunityRole::Neighbor],
            &[],
            Some(pinned_target),
            None,
            false,
            "t-admit-merch",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            subscriber_vault.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-admit-sub",
        )
        .await
        .unwrap();

    let mut ws_m = connect_raw_authed_ws(&ws_url, &merchant_vault, clock.now_unix()).await;
    let mut ws_sub = connect_raw_authed_ws(&ws_url, &subscriber_vault, clock.now_unix()).await;

    // Subscribe to live kind:30402 broadcasts and drain initial EOSE
    ws_sub
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "sub-live-30402", { "kinds": [30402] }])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let eose: Vec<Value> =
        serde_json::from_str(ws_sub.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(eose[0], "EOSE");

    let exp_7d = (clock.now_unix() + 86_400 * 7).to_string();

    // --- Part A (`LOW-SEC-FT2-03`): Legacy non-`d` kind:30402 replay does NOT re-broadcast or double-count! ---
    let legacy_promo = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["expiration".to_string(), exp_7d.clone()],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "Legacy day-1 promo without d tag".to_string(),
            "t-leg-1",
        )
        .unwrap();
    let (ok_leg1, msg_leg1) = send_raw_event_and_read_ok(&mut ws_m, &legacy_promo).await;
    assert!(ok_leg1, "legacy promo 1 failed: {msg_leg1}");

    // Subscriber receives exactly 1 live EVENT for legacy_promo
    let ev_frame1: Vec<Value> =
        serde_json::from_str(ws_sub.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ev_frame1[0], "EVENT");
    assert_eq!(ev_frame1[2]["id"], legacy_promo.id);

    // Advance clock past 24h so legacy_promo ages out of 24h promo window, then replay EXACT SAME ev.id!
    clock.advance_seconds(86_401);
    let (ok_replay, msg_replay) = send_raw_event_and_read_ok(&mut ws_m, &legacy_promo).await;
    assert!(
        ok_replay,
        "idempotent replay of legacy non-d kind:30402 should return OK true: {msg_replay}"
    );

    // Immediately publish a brand-new day-2 #discounts promo (with d-tag "deal_2").
    // If the replay above had double-counted `record_merchant_promo_broadcast`, this would fail with RELAY_RATE_LIMITED!
    let day2_promo = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal_2".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["expiration".to_string(), exp_7d.clone()],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "Day-2 promo after duplicate replay".to_string(),
            "t-day2",
        )
        .unwrap();
    let (ok_d2, msg_d2) = send_raw_event_and_read_ok(&mut ws_m, &day2_promo).await;
    assert!(
        ok_d2,
        "day-2 promo must NOT be blocked by duplicate replay double-count: {msg_d2}"
    );

    // The VERY NEXT frame received by subscriber MUST be day2_promo (proving 0 duplicate broadcast from replay!)
    let ev_frame2: Vec<Value> =
        serde_json::from_str(ws_sub.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ev_frame2[0], "EVENT");
    assert_eq!(
        ev_frame2[2]["id"], day2_promo.id,
        "duplicate non-d replay must NOT emit a broadcast frame before day2_promo"
    );

    // --- Part B (`CR-FT2-04`): Existing `kind: 30403` row with same `d` tag is NEVER excluded from `active_cnt`! ---
    // Active count is now 2 (legacy_promo + deal_2). Publish a 3rd active discount as `kind: 30403` with d="shared_d".
    let draft_30403 = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30403,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "shared_d".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["expiration".to_string(), exp_7d.clone()],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "3rd active discount as kind:30403".to_string(),
            "t-30403",
        )
        .unwrap();
    let (ok_30403, msg_30403) = send_raw_event_and_read_ok(&mut ws_m, &draft_30403).await;
    assert!(ok_30403, "3rd active discount (kind:30403) failed: {msg_30403}");

    // Active count is now 3 (== MERCHANT_MAX_ACTIVE_DISCOUNTS). Publishing a NEW `kind: 30402` with
    // the SAME `d="shared_d"` MUST NOT treat the `kind: 30403` row as a same-d replacement -> BLOCKED!
    clock.advance_seconds(10);
    let collision_30402 = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "shared_d".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["expiration".to_string(), exp_7d.clone()],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "Attempted 4th active discount colliding with kind:30403 d-tag".to_string(),
            "t-collide",
        )
        .unwrap();
    let (ok_col, msg_col) = send_raw_event_and_read_ok(&mut ws_m, &collision_30402).await;
    assert!(
        !ok_col,
        "kind:30402 matching a kind:30403 d-tag must NOT bypass MERCHANT_MAX_ACTIVE_DISCOUNTS"
    );
    assert!(
        msg_col.contains("RELAY_RATE_LIMITED"),
        "expected RELAY_RATE_LIMITED, got {msg_col}"
    );

    // Updating the EXISTING `kind: 30402` row (`d="deal_2"`, non-promo) at cap STILL succeeds!
    clock.advance_seconds(10);
    let update_30402 = merchant_vault
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal_2".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["expiration".to_string(), exp_7d],
                vec!["payout_target".to_string(), pinned_target.to_string()],
            ],
            "Legitimate update to existing kind:30402 deal_2".to_string(),
            "t-upd-30402",
        )
        .unwrap();
    let (ok_upd, msg_upd) = send_raw_event_and_read_ok(&mut ws_m, &update_30402).await;
    assert!(
        ok_upd,
        "updating existing kind:30402 with same d-tag at cap must still succeed: {msg_upd}"
    );

    let _ = ws_m.close(None).await;
    let _ = ws_sub.close(None).await;
    server.abort();
}

#[tokio::test]
async fn e2e_market_redesign_lifecycle_photos_tags_status_expiry_renew_delete_and_shop_slot() {
    let rng = Arc::new(SeededDeterministicRng::new(7201));
    let start_unix = 1_700_700_000i64;
    let clock = Arc::new(VirtualClock::new(start_unix));
    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();

    let (state, ws_url, server) =
        start_test_relay(clock.clone(), rng.clone(), owner_vault.nostr_pubkey_hex64()).await;

    let alice_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
    let alice_pk = alice_rt
        .provision_native_account(rng.as_ref(), "222222", "t-alice")
        .unwrap();
    let bob_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
    let bob_pk = bob_rt
        .provision_native_account(rng.as_ref(), "333333", "t-bob")
        .unwrap();

    state
        .upsert_member(&alice_pk, &[CommunityRole::Neighbor], &[], false, "t-admit-a")
        .await
        .unwrap();
    state
        .upsert_member(&bob_pk, &[CommunityRole::Neighbor], &[], false, "t-admit-b")
        .await
        .unwrap();

    // 1. Personal P2P listing with 4 photos, 5 tags, stock/fulfillment/payment, pickup_area, default 30d expiry
    let photos = vec![
        format!("blossom://{}", "1".repeat(64)),
        format!("blossom://{}", "2".repeat(64)),
        format!("blossom://{}", "3".repeat(64)),
        format!("blossom://{}", "4".repeat(64)),
    ];
    let tags = vec![
        "organic".to_string(),
        "avocado".to_string(),
        "farm-fresh".to_string(),
        "kimbo".to_string(),
        "harvest".to_string(),
    ];
    let p2p_dto: MarketListingDto = match alice_rt.execute_command(
        RuntimeCommand::PublishMarketListing {
            listing_id: Some("lst_p2p_full".to_string()),
            slot: Some(ProfileSlot::Personal),
            title: "Organic Hass Avocados".to_string(),
            description: "Fresh crate from our garden.".to_string(),
            price_sats: 3_000,
            price_amount_str: Some("300".to_string()),
            currency: Some("KES".to_string()),
            category: Some("Food & Groceries".to_string()),
            discount_label: None,
            image_ref: None,
            image_refs: photos.clone(),
            clear_images: false,
            tags: tags.clone(),
            stock_mode: Some(MarketStockMode::InStock),
            fulfillment_mode: Some(MarketFulfillmentMode::PickupOrDelivery),
            payment_preference: Some(MarketPaymentPreference::Both),
            pickup_area: Some("Kimbo Stage Market".to_string()),
        },
        "t-p2p-full",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok MarketListingDto, got {other:?}"),
    };
    assert_eq!(p2p_dto.listing_type, ListingType::MemberP2p);
    assert_eq!(p2p_dto.author_slot, ProfileSlot::Personal);
    assert_eq!(p2p_dto.image_refs, photos);
    assert_eq!(p2p_dto.image_ref.as_deref(), Some(photos[0].as_str()));
    assert_eq!(p2p_dto.tags, tags);
    assert_eq!(p2p_dto.stock_mode, MarketStockMode::InStock);
    assert_eq!(
        p2p_dto.fulfillment_mode,
        MarketFulfillmentMode::PickupOrDelivery
    );
    assert_eq!(p2p_dto.payment_preference, MarketPaymentPreference::Both);
    assert_eq!(p2p_dto.status, MarketListingStatus::Available);
    assert_eq!(p2p_dto.pickup_area.as_deref(), Some("Kimbo Stage Market"));
    let expected_exp =
        start_unix + i64::from(DEFAULT_MARKET_P2P_EXPIRY_DAYS) * (SECONDS_PER_DAY as i64);
    assert_eq!(p2p_dto.expires_at_unix, Some(expected_exp));

    // Relay accepts the rich multi-photo/multi-tag kind:30402 event natively!
    let mut alice_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        CANONICAL_WSS,
        |conn, decl, chal| alice_rt.security().sign_nip42_auth(conn, decl, chal, "t-a-auth"),
        IO_TIMEOUT,
        "t-a-conn",
    )
    .await
    .unwrap();
    let (ok_p2p, msg_p2p) = alice_bridge
        .publish_signed_event(&p2p_dto.event, IO_TIMEOUT, "t-pub-rich")
        .await
        .unwrap();
    assert!(ok_p2p, "relay rejected rich kind:30402: {msg_p2p}");

    // Zero-GPS hard-rejection on pickup_area
    match alice_rt.execute_command(
        RuntimeCommand::PublishMarketListing {
            listing_id: Some("lst_gps_fail".to_string()),
            slot: Some(ProfileSlot::Personal),
            title: "Solar Lantern".to_string(),
            description: "Bright LED".to_string(),
            price_sats: 4_000,
            price_amount_str: Some("4000".to_string()),
            currency: Some("SAT".to_string()),
            category: Some("Electronics".to_string()),
            discount_label: None,
            image_ref: None,
            image_refs: vec![],
            clear_images: false,
            tags: vec!["solar".to_string()],
            stock_mode: None,
            fulfillment_mode: None,
            payment_preference: None,
            pickup_area: Some("Corner -1.2921, 36.8219".to_string()),
        },
        "t-gps-pickup",
    ) {
        RuntimeCommandResponse::Err { error } => assert_eq!(error.code, ErrorCode::ZeroGpsViolation),
        other => panic!("expected ZeroGpsViolation, got {other:?}"),
    }

    // 2. Status transitions: available -> reserved -> sold (strictly owner-only)
    clock.advance_seconds(10);
    let reserved_dto: MarketListingDto = match alice_rt.execute_command(
        RuntimeCommand::UpdateMarketListingStatus {
            listing_id: "lst_p2p_full".to_string(),
            status: MarketListingStatus::Reserved,
        },
        "t-status-res",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok reserved dto, got {other:?}"),
    };
    assert_eq!(reserved_dto.status, MarketListingStatus::Reserved);
    assert_eq!(
        reserved_dto.event.first_tag_value("status"),
        Some("reserved")
    );
    let (ok_res, msg_res) = alice_bridge
        .publish_signed_event(&reserved_dto.event, IO_TIMEOUT, "t-pub-res")
        .await
        .unwrap();
    assert!(ok_res, "relay rejected reserved update: {msg_res}");

    // C2 Edit Preservation: editing text/price of a Reserved listing with empty image_refs
    // preserves existing image_refs, Reserved status, and original P2P expires_at_unix!
    clock.advance_seconds(5);
    let edited_reserved_dto: MarketListingDto = match alice_rt.execute_command(
        RuntimeCommand::PublishMarketListing {
            listing_id: Some("lst_p2p_full".to_string()),
            slot: Some(ProfileSlot::Personal),
            title: "Organic Hass Avocados (Updated)".to_string(),
            description: "Fresh crate from our garden — price updated.".to_string(),
            price_sats: 2_800,
            price_amount_str: Some("280".to_string()),
            currency: Some("KES".to_string()),
            category: Some("Food & Groceries".to_string()),
            discount_label: None,
            image_ref: None,
            image_refs: vec![],
            clear_images: false,
            tags: tags.clone(),
            stock_mode: Some(MarketStockMode::InStock),
            fulfillment_mode: Some(MarketFulfillmentMode::PickupOrDelivery),
            payment_preference: Some(MarketPaymentPreference::Both),
            pickup_area: Some("Kimbo Stage Market".to_string()),
        },
        "t-edit-preserve",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok edited reserved dto, got {other:?}"),
    };
    assert_eq!(edited_reserved_dto.image_refs, photos);
    assert_eq!(
        edited_reserved_dto.image_ref.as_deref(),
        Some(photos[0].as_str())
    );
    assert_eq!(edited_reserved_dto.status, MarketListingStatus::Reserved);
    assert_eq!(edited_reserved_dto.expires_at_unix, Some(expected_exp));
    assert_eq!(edited_reserved_dto.price_sats, 2_800);

    clock.advance_seconds(10);
    let sold_dto: MarketListingDto = match alice_rt.execute_command(
        RuntimeCommand::UpdateMarketListingStatus {
            listing_id: "lst_p2p_full".to_string(),
            status: MarketListingStatus::Sold,
        },
        "t-status-sold",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok sold dto, got {other:?}"),
    };
    assert_eq!(sold_dto.status, MarketListingStatus::Sold);
    // Owner still sees their own Sold listing in query_market_listings (for My Listings / Relist)
    assert_eq!(alice_rt.query_market_listings().len(), 1);
    assert_eq!(
        alice_rt.query_market_listings()[0].status,
        MarketListingStatus::Sold
    );

    // 3. Advance clock past 30-day expiry and RenewMarketListing
    clock.advance_seconds(31 * (SECONDS_PER_DAY as i64));
    // Owner still sees own expired listing in query_market_listings!
    let expired_mine = alice_rt.query_market_listings();
    assert_eq!(expired_mine.len(), 1);
    assert!(expired_mine[0].expires_at_unix.unwrap() <= clock.now_unix());

    let renewed_dto: MarketListingDto = match alice_rt.execute_command(
        RuntimeCommand::RenewMarketListing {
            listing_id: "lst_p2p_full".to_string(),
        },
        "t-renew",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok renewed dto, got {other:?}"),
    };
    let expected_renewed_exp = clock.now_unix()
        + i64::from(DEFAULT_MARKET_P2P_EXPIRY_DAYS) * (SECONDS_PER_DAY as i64);
    assert_eq!(renewed_dto.expires_at_unix, Some(expected_renewed_exp));
    assert_eq!(
        renewed_dto.event.first_tag_value("expiration"),
        Some(expected_renewed_exp.to_string().as_str())
    );

    // 4. Shop slot publishing: requires provisioned Shop vault, signs with Shop key, sets VerifiedMerchant & permanent (None expiry)
    // Before Shop vault is provisioned, author_slot:"shop" fails closed!
    let shop_json_raw = r#"{"command":"publish_market_listing","author_slot":"shop","listing_id":"lst_shop_1","title":"Fresh Chapati Pack","description":"6 warm chapatis","price_sats":2000,"price_amount_str":"200","currency":"KES","category":"Food & Groceries","stock_mode":"in_stock","fulfillment_mode":"pickup","payment_preference":"instant_bitcoin","tags":["chapati","warm"]}"#;
    let shop_json_cmd_1: RuntimeCommand = serde_json::from_str(shop_json_raw).unwrap();
    match alice_rt.execute_command(shop_json_cmd_1, "t-shop-unprov") {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::KeystoreUnavailable)
        }
        other => panic!("expected KeystoreUnavailable before shop provision, got {other:?}"),
    }

    // Provision Shop vault on Alice's runtime, admit shop pubkey as VerifiedMerchant on relay
    let shop_pk = alice_rt
        .provision_shop_account(rng.as_ref(), "222222", "t-shop-prov")
        .unwrap();
    assert_ne!(shop_pk, alice_pk);
    state
        .upsert_member(
            &shop_pk,
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-admit-shop",
        )
        .await
        .unwrap();

    let shop_json_cmd_2: RuntimeCommand = serde_json::from_str(shop_json_raw).unwrap();
    let shop_dto: MarketListingDto = match alice_rt.execute_command(shop_json_cmd_2, "t-shop-pub") {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok shop listing, got {other:?}"),
    };
    assert_eq!(shop_dto.author_slot, ProfileSlot::Shop);
    assert_eq!(shop_dto.author_pubkey, shop_pk);
    assert_eq!(shop_dto.listing_type, ListingType::VerifiedMerchant);
    assert_eq!(shop_dto.expires_at_unix, None);
    assert!(shop_dto.event.first_tag_value("expiration").is_none());

    // Permanent Shop listing cannot be renewed (fails closed cleanly)
    match alice_rt.execute_command(
        RuntimeCommand::RenewMarketListing {
            listing_id: "lst_shop_1".to_string(),
        },
        "t-renew-shop-deny",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::MarketplaceListingTypeInvalid)
        }
        other => panic!("expected MarketplaceListingTypeInvalid for shop renew, got {other:?}"),
    }

    // 5. DeleteMarketListing publishes NIP-09 kind:5 and removes listing from active local state
    let del_json_cmd: RuntimeCommand = serde_json::from_str(
        r#"{"command":"delete_market_listing","listing_id":"lst_p2p_full"}"#,
    )
    .unwrap();
    let del_payload: Value = match alice_rt.execute_command(del_json_cmd, "t-del-p2p") {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok delete response, got {other:?}"),
    };
    assert_eq!(del_payload["deleted"], Value::Bool(true));
    assert_eq!(del_payload["listing_id"], "lst_p2p_full");
    assert_eq!(del_payload["event"]["kind"], 5);
    assert_eq!(del_payload["event"]["pubkey"], alice_pk);
    // Only the shop listing remains on Alice's runtime!
    let remaining = alice_rt.query_market_listings();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].listing_id, "lst_shop_1");

    // 6. Non-owner visibility & ownership guard on Bob's runtime:
    // Bob cannot update/renew/delete a listing he doesn't own
    match bob_rt.execute_command(
        RuntimeCommand::UpdateMarketListingStatus {
            listing_id: "lst_shop_1".to_string(),
            status: MarketListingStatus::Sold,
        },
        "t-bob-unowned",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::MarketplaceListingTypeInvalid)
        }
        other => panic!("expected Err on missing/unowned listing, got {other:?}"),
    }

    alice_bridge.close().await;
    server.abort();
}
