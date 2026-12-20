//! End-to-End Offline Loopback Tests for `crates/adapter-relay-sync` against real `services/relay-server`
//! (`ADR-0004`, `INT-01`, `NEG-01`, `NEG-02`, `NEG-13`, `SEC-P4S2-01`, `SEC-P4S2-07`, `CR-P4S2-03`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_relay_sync::{CommunityRelayClient, PublicRelayGuard, RelayInboundFrame};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::nip42::RelayBootConfig;
use core_types::{CommunityRole, DirectoryCard7Fields, ErrorCode, RelayScope};
use relay_server::{
    startup_preflight::RelayServerConfig,
    ws_transport::{build_router, init_sqlite_pool, RelayAppState},
};
use std::sync::Arc;
use std::time::Duration;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::net::TcpListener;

const TEST_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn dual_scope_client_authenticates_publishes_streams_live_closed_and_blocks_public_leak() {
    let rng = Arc::new(SeededDeterministicRng::new(777));
    let clock = Arc::new(VirtualClock::new(1_700_100_000));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-rs-own").unwrap();
    let mother = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-rs-mom").unwrap();
    let stranger = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-rs-str").unwrap();

    let canonical_wss = "wss://kibera.communities.example";
    let cfg = RelayServerConfig {
        community_slug: "kibera-neighbors".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: canonical_wss.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
        },
        blossom_url: "https://media.kibera.communities.example".to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "Bitcoin Babies Kibera".to_string(),
            welcome_summary: "Closed Bitcoin circular economy community.".to_string(),
            approx_member_count: 100,
            verified_merchant_count: 12,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec!["btc-101".to_string()],
        },
        lnurl_profile: None,
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    };

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-rs-boot")
        .await
        .unwrap();
    state
        .upsert_member(
            mother.nostr_pubkey_hex64(),
            &[CommunityRole::ProgramMember],
            &["cohort-2026".to_string()],
            false,
            "t-rs-admit",
        )
        .await
        .unwrap();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://{addr}/ws");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 0. SEC-P4S2-01 / CR-P4S2-03: Production API rejects plaintext `ws://` & loopback connector rejects non-loopback `ws://`!
    assert_eq!(
        CommunityRelayClient::connect_and_authenticate(
            "ws://evil.relay.example/ws",
            &owner,
            clock.now_unix(),
            TEST_IO_TIMEOUT,
            "t-rs-prod-ws",
        )
        .await
        .err()
        .unwrap()
        .code,
        ErrorCode::SignerRelayUrlMismatch
    );
    assert_eq!(
        CommunityRelayClient::connect_and_authenticate_loopback(
            "ws://evil.relay.example/ws",
            canonical_wss,
            &owner,
            clock.now_unix(),
            TEST_IO_TIMEOUT,
            "t-rs-bad-loop",
        )
        .await
        .err()
        .unwrap()
        .code,
        ErrorCode::SignerRelayUrlMismatch
    );

    // 1. Stranger fails closed with `RELAY_MEMBERSHIP_DENIED`
    let stranger_err = CommunityRelayClient::connect_and_authenticate_loopback(
        &ws_url,
        canonical_wss,
        &stranger,
        clock.now_unix(),
        TEST_IO_TIMEOUT,
        "t-rs-str-auth",
    )
    .await
    .err()
    .unwrap();
    assert_eq!(stranger_err.code, ErrorCode::RelayMembershipDenied);

    // 2. Owner and Mother connect & authenticate via real NIP-42 handshake
    let mut owner_client = CommunityRelayClient::connect_and_authenticate_loopback(
        &ws_url,
        canonical_wss,
        &owner,
        clock.now_unix(),
        TEST_IO_TIMEOUT,
        "t-rs-own-auth",
    )
    .await
    .unwrap();
    let mut mother_client = CommunityRelayClient::connect_and_authenticate_loopback(
        &ws_url,
        canonical_wss,
        &mother,
        clock.now_unix(),
        TEST_IO_TIMEOUT,
        "t-rs-mom-auth",
    )
    .await
    .unwrap();

    // 3. Local pre-send guard blocks missing `["-"]` tag & legacy `NIP-04` (`kind:4`) BEFORE transmitting!
    let unprotected_local = owner
        .sign_nostr_event(clock.now_unix(), 1, vec![], "Missing NIP-70 tag".to_string(), "t-no-nip70")
        .unwrap();
    assert_eq!(
        owner_client
            .publish_local_event(&unprotected_local, TEST_IO_TIMEOUT, "t-no-nip70-pub")
            .await
            .unwrap_err()
            .code,
        ErrorCode::RelayScopeLeakBlocked
    );
    let nip04_ev = owner
        .sign_nostr_event(
            clock.now_unix(),
            4,
            vec![vec!["-".to_string()]],
            "legacy-nip04".to_string(),
            "t-nip04",
        )
        .unwrap();
    assert_eq!(
        owner_client
            .publish_local_event(&nip04_ev, TEST_IO_TIMEOUT, "t-nip04-pub")
            .await
            .unwrap_err()
            .code,
        ErrorCode::RelayNip04Forbidden
    );

    // 4. Mother subscribes to `#program-mothers` and observes EOSE
    mother_client
        .subscribe_channel("sub-m", "program-mothers", Some(&[1]), TEST_IO_TIMEOUT, "t-sub")
        .await
        .unwrap();
    assert_eq!(
        mother_client.next_frame(TEST_IO_TIMEOUT, "t-eose").await.unwrap(),
        RelayInboundFrame::Eose {
            sub_id: "sub-m".to_string(),
        }
    );

    // 5. Owner publishes NIP-70 protected note -> Mother receives live verified EVENT!
    let local_note = owner
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "program-mothers".to_string()],
            ],
            "Saturday savings circle starts at 10:00".to_string(),
            "t-rs-note",
        )
        .unwrap();
    let (accepted, _) = owner_client
        .publish_local_event(&local_note, TEST_IO_TIMEOUT, "t-rs-pub")
        .await
        .unwrap();
    assert!(accepted);

    match mother_client.next_frame(TEST_IO_TIMEOUT, "t-live-ev").await.unwrap() {
        RelayInboundFrame::Event { sub_id, event } => {
            assert_eq!(sub_id, "sub-m");
            assert_eq!(event.id, local_note.id);
        }
        other => panic!("expected live EVENT, got {other:?}"),
    }

    // 6. NEG-01 & SEC-P4S2-07: PublicRelayGuard blocks `["-"]` leak, `ws://`, and ALL normalized URL variants
    //    (trailing `/`, `/ws`, `:443`, trailing `.`, uppercase host) of private community relays!
    assert_eq!(
        PublicRelayGuard::validate_before_public_publish(
            &local_note,
            RelayScope::LocalCommunity,
            &[canonical_wss],
            "wss://nos.lol",
            "t-rs-leak",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    let public_note = owner
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![],
            "Hello global Bitcoin circular economies!".to_string(),
            "t-rs-pubnote",
        )
        .unwrap();
    assert_eq!(
        PublicRelayGuard::validate_before_public_publish(
            &public_note,
            RelayScope::PublicInternational,
            &[canonical_wss],
            "ws://nos.lol",
            "t-rs-ws-public",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayFailClosedMisconfigured
    );
    for private_bypass_variant in [
        "wss://kibera.communities.example",
        "wss://kibera.communities.example/",
        "wss://kibera.communities.example/ws",
        "wss://kibera.communities.example:443/ws",
        "wss://KIBERA.COMMUNITIES.EXAMPLE.:443/",
    ] {
        assert_eq!(
            PublicRelayGuard::validate_before_public_publish(
                &public_note,
                RelayScope::PublicInternational,
                &[canonical_wss],
                private_bypass_variant,
                "t-rs-priv-variant",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked,
            "variant {private_bypass_variant} MUST be blocked"
        );
    }
    PublicRelayGuard::validate_before_public_publish(
        &public_note,
        RelayScope::PublicInternational,
        &[canonical_wss],
        "wss://nos.lol",
        "t-rs-pub-ok",
    )
    .unwrap();

    // 7. NEG-13: Server revokes Mother's `ProgramMember` role -> live client immediately observes `CLOSED`!
    let closed_count = state
        .revoke_member_access_live(
            mother.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            Some("program-mothers"),
            "t-rs-revoke",
        )
        .await
        .unwrap();
    assert_eq!(closed_count, 1);

    match mother_client.next_frame(TEST_IO_TIMEOUT, "t-closed").await.unwrap() {
        RelayInboundFrame::Closed { sub_id, reason } => {
            assert_eq!(sub_id, "sub-m");
            assert!(reason.contains(ErrorCode::RelayChannelAclDenied.as_str()));
        }
        other => panic!("expected live CLOSED on role revocation, got {other:?}"),
    }

    owner_client
        .close_subscription("sub-none", TEST_IO_TIMEOUT, "t-close-sub")
        .await
        .unwrap();
    owner_client.close().await;
    mother_client.close().await;
    server.abort();
}
