//! End-to-End Offline Loopback Integration Tests for `AppRuntimeRelaySyncBridge`
//! (`AppRuntime` -> `adapter-relay-sync` -> live Axum WebSocket + SQLite WAL `services/relay-server`).
//!
//! Proves that `AppRuntime`-signed Townsquare posts (`kind: 1`), unified profiles (`kind: 0`),
//! NIP-17 gift-wrapped DMs (`kind: 1059`), and 7-point-verified NIP-57 Zap Receipts (`kind: 9735`)
//! transmit over live `NIP-42` WebSockets, persist across disconnect/reconnect, and strictly enforce
//! `NEG-01` & `NEG-13` (including inherited `#program-mothers` `channel_scope` on `kind: 9735`!).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_relay_sync::{AppRuntimeRelaySyncBridge, PublicRelayGuard, RelayInboundFrame};
use app_runtime::{queries::PrivateDmRecordDto, AppRuntime, RuntimeCommand, RuntimeCommandResponse};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::{
    nip42::RelayBootConfig,
    nip57::encode_deterministic_bolt11_for_nip57,
};
use core_types::{
    CommunityLnurlMode, CommunityLnurlProfileV1, CommunityRole, DirectoryCard7Fields, ErrorCode,
    NostrEventEnvelope, ProfileSlot, RelayScope,
};
use relay_server::{
    startup_preflight::RelayServerConfig,
    ws_transport::{build_router, init_sqlite_pool, RelayAppState},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::net::TcpListener;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn app_runtime_relay_sync_bridge_transmits_posts_profiles_dms_and_zaps_with_reconnect_and_neg01_neg13()
{
    let rng = Arc::new(SeededDeterministicRng::new(5050));
    let clock = Arc::new(VirtualClock::new(1_700_500_000));

    // Separate identities: Owner, LNURL Signer (non-human), Mother (AppRuntime A), Neighbor (AppRuntime B)
    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl_signer = SeparatedKeyVault::generate_new(rng.as_ref(), "999999", "t-lnurl").unwrap();

    let mother_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
    let mother_pk = mother_rt
        .provision_native_account(rng.as_ref(), "222222", "t-mom-prov")
        .unwrap();
    let mother_words = mother_rt
        .security()
        .wallet_words_for_backup("t-mom-words")
        .unwrap()
        .words()
        .to_vec();
    mother_rt
        .complete_backup_quiz(
            [0, 5, 11],
            [&mother_words[0], &mother_words[5], &mother_words[11]],
            "t-mom-quiz",
        )
        .unwrap();

    let neighbor_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
    let neighbor_pk = neighbor_rt
        .provision_native_account(rng.as_ref(), "333333", "t-nb-prov")
        .unwrap();

    let canonical_wss = "wss://relay.kijiji.example";
    let blossom_url = "https://media.kijiji.example";
    let cfg = RelayServerConfig {
        community_slug: "kijiji-local".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: canonical_wss.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_vault.nostr_pubkey_hex64().to_string(),
        },
        blossom_url: blossom_url.to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "Kijiji Community".to_string(),
            welcome_summary: "Closed Bitcoin circular economy community.".to_string(),
            approx_member_count: 150,
            verified_merchant_count: 18,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec![],
        },
        lnurl_profile: Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::SelfHostedCommunityLnurl,
            lnurl_domain: "relay.kijiji.example".to_string(),
            nip05_domain: Some("relay.kijiji.example".to_string()),
            authoritative_lnurl_nostr_pubkey: lnurl_signer.nostr_pubkey_hex64().to_string(),
            zap_receipt_publisher_pubkey: Some(lnurl_signer.nostr_pubkey_hex64().to_string()),
            expose_public_nip05: false,
            allow_custom_byo_lud16: true,
        }),
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    };

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-boot")
        .await
        .unwrap();
    state
        .upsert_member(
            &mother_pk,
            &[CommunityRole::ProgramMember, CommunityRole::Neighbor],
            &[],
            false,
            "t-admit-mom",
        )
        .await
        .unwrap();
    state
        .upsert_member(&neighbor_pk, &[CommunityRole::Neighbor], &[], false, "t-admit-nb")
        .await
        .unwrap();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://{addr}/ws");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Mother uses AppRuntime to reserve handle, publish kind:0 profile, publish #general & #program-mothers posts, and send NIP-17 DM to Owner!
    assert!(matches!(
        mother_rt.execute_command(
            RuntimeCommand::ReserveLightningHandle {
                slot: ProfileSlot::Personal,
                handle: "grace".to_string(),
            },
            "t-mom-handle",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let profile_ev: NostrEventEnvelope = match mother_rt.execute_command(
        RuntimeCommand::PublishProfileMetadata {
            slot: ProfileSlot::Personal,
            display_name: "Grace Wanjiku".to_string(),
            about: "Kimbo Savings Circle Coordinator".to_string(),
            picture_url: Some(format!("{blossom_url}/blossom/{}", "a".repeat(64))),
            banner_url: None,
            public_picture_url: None,
            public_banner_url: None,
            clear_picture: false,
            clear_banner: false,
            website: Some("https://relay.kijiji.example/grace".to_string()),
            neighborhood_label: Some("Kimbo Center, Ruiru".to_string()),
            linked_shop_pubkey: None,
            linked_owner_pubkey: None,
        },
        "t-mom-prof",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok kind:0 envelope, got {other:?}"),
    };
    assert_eq!(profile_ev.kind, 0);

    // Promote mother_rt's authoritative local role to ProgramMember matching relay-server (`ADR-0006` §10 ACL).
    let mom_role_invite = mother_rt
        .issue_community_invite(
            canonical_wss,
            &mother_pk,
            CommunityRole::ProgramMember,
            1,
            "t-mom-role-inv",
        )
        .unwrap();
    assert!(matches!(
        mother_rt.execute_command(
            RuntimeCommand::JoinCommunityWithInvite {
                relay_url: canonical_wss.to_string(),
                invite_code: mom_role_invite,
            },
            "t-mom-role-join",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let general_post: NostrEventEnvelope = match mother_rt.execute_command(
        RuntimeCommand::PublishTownsquarePost {
            scope: RelayScope::LocalCommunity,
            channel_h: "general".to_string(),
            content: "Fresh sukuma wiki available today at Kimbo market!".to_string(),
            discount_percent: None,
            origin_scope: None,
            post_kind: None,
            author_slot: None,
            image_refs: Vec::new(),
            linked_listing_id: None,
            discount_expires_at_unix: None,
            event_title: None,
            event_start_unix: None,
            event_location_label: None,
            pin_announcement: false,
            reply_to_post_id: None,
            reply_to_author_pubkey: None,
        },
        "t-mom-gen",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok kind:1 #general, got {other:?}"),
    };

    let mothers_post: NostrEventEnvelope = match mother_rt.execute_command(
        RuntimeCommand::PublishTownsquarePost {
            scope: RelayScope::LocalCommunity,
            channel_h: "program-mothers".to_string(),
            content: "Private maternal nutrition check-in this Thursday.".to_string(),
            discount_percent: None,
            origin_scope: None,
            post_kind: None,
            author_slot: None,
            image_refs: Vec::new(),
            linked_listing_id: None,
            discount_expires_at_unix: None,
            event_title: None,
            event_start_unix: None,
            event_location_label: None,
            pin_announcement: false,
            reply_to_post_id: None,
            reply_to_author_pubkey: None,
        },
        "t-mom-priv",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok kind:1 #program-mothers, got {other:?}"),
    };

    // NIP-04 rejected locally by AppRuntime (`NEG-01`)
    assert!(matches!(
        mother_rt.execute_command(
            RuntimeCommand::SendPrivateDm {
                recipient_pubkey: owner_vault.nostr_pubkey_hex64().to_string(),
                content: "legacy dm".to_string(),
                protocol: "nip04".to_string(),
            },
            "t-nip04-ban",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayNip04Forbidden
    ));

    let dm_rec: PrivateDmRecordDto = match mother_rt.execute_command(
        RuntimeCommand::SendPrivateDm {
            recipient_pubkey: owner_vault.nostr_pubkey_hex64().to_string(),
            content: "Confirmed receipt of clinic supplies.".to_string(),
            protocol: "nip17".to_string(),
        },
        "t-mom-dm",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok NIP-17 DM, got {other:?}"),
    };
    assert_eq!(dm_rec.gift_wrap_event.kind, 1059);

    // 2. Connect Mother's AppRuntimeRelaySyncBridge using AppRuntime's NIP-42 signer (zero key export!)
    let mut mother_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        canonical_wss,
        |conn, decl, chal| mother_rt.security().sign_nip42_auth(conn, decl, chal, "t-mom-auth"),
        IO_TIMEOUT,
        "t-mom-conn",
    )
    .await
    .unwrap();

    for ev in [&profile_ev, &general_post, &mothers_post, &dm_rec.gift_wrap_event] {
        let (ok, msg) = mother_bridge
            .publish_signed_event(ev, IO_TIMEOUT, "t-mom-pub")
            .await
            .unwrap();
        assert!(ok, "expected OK for kind {} (msg={msg})", ev.kind);
    }

    // 3. Build a real 7-point-verified kind:9735 Zap Receipt targeting Mother's `#program-mothers` post!
    let zap_req_9734 = owner_vault
        .sign_nostr_event(
            clock.now_unix(),
            9734,
            vec![
                vec!["-".to_string()],
                vec!["relays".to_string(), canonical_wss.to_string()],
                vec!["p".to_string(), mother_pk.clone()],
                vec!["e".to_string(), mothers_post.id.clone()],
                vec!["amount".to_string(), "50000".to_string()],
            ],
            "Thank you Grace!".to_string(),
            "t-zap-9734",
        )
        .unwrap();
    let desc_raw = serde_json::to_string(&zap_req_9734).unwrap();
    let desc_hash: [u8; 32] = Sha256::digest(desc_raw.as_bytes()).into();
    let preimage = [0x77u8; 32];
    let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
    let bolt11 = encode_deterministic_bolt11_for_nip57(
        Some(50_000),
        clock.now_unix() as u64,
        3600,
        &payment_hash,
        &desc_hash,
        &[0x33u8; 65],
    );
    let zap_receipt_9735 = lnurl_signer
        .sign_nostr_event(
            clock.now_unix(),
            9735,
            vec![
                vec!["p".to_string(), mother_pk.clone()],
                vec!["e".to_string(), mothers_post.id.clone()],
                vec!["P".to_string(), owner_vault.nostr_pubkey_hex64().to_string()],
                vec!["bolt11".to_string(), bolt11],
                vec!["description".to_string(), desc_raw],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            String::new(),
            "t-zap-9735",
        )
        .unwrap();

    // NEG-01: PublicRelayGuard strictly blocks publishing the community kind:9735 or kind:0 to public relays!
    assert_eq!(
        PublicRelayGuard::validate_before_public_publish(
            &zap_receipt_9735,
            RelayScope::LocalCommunity,
            &[canonical_wss],
            "wss://nos.lol",
            "t-neg01-zap",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    // Client-relayed kind:9735 over Mother's authenticated bridge succeeds!
    let (zap_ok, zap_msg) = mother_bridge
        .publish_signed_event(&zap_receipt_9735, IO_TIMEOUT, "t-mom-zap-pub")
        .await
        .unwrap();
    assert!(zap_ok, "expected OK for kind:9735 (msg={zap_msg})");

    // 4. Disconnect Mother & reconnect fresh bridge -> all events persist across reconnect!
    mother_bridge.close().await;

    let mut mother_reconnected = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        canonical_wss,
        |conn, decl, chal| {
            mother_rt
                .security()
                .sign_nip42_auth(conn, decl, chal, "t-mom-reauth")
        },
        IO_TIMEOUT,
        "t-mom-reconn",
    )
    .await
    .unwrap();
    let mother_events = mother_reconnected
        .fetch_events("sub-all-mom", serde_json::json!({}), IO_TIMEOUT, "t-mom-fetch")
        .await
        .unwrap();
    let mother_ids: Vec<&str> = mother_events.iter().map(|e| e.id.as_str()).collect();
    assert!(mother_ids.contains(&profile_ev.id.as_str()));
    assert!(mother_ids.contains(&general_post.id.as_str()));
    assert!(mother_ids.contains(&mothers_post.id.as_str()));
    assert!(mother_ids.contains(&zap_receipt_9735.id.as_str()));
    // Mother cannot read kind:1059 addressed to Owner!
    assert!(!mother_ids.contains(&dm_rec.gift_wrap_event.id.as_str()));

    // 5. NEG-13: Unauthorized Neighbor connects -> sees #general & kind:0, ZERO #program-mothers post, ZERO #program-mothers kind:9735, ZERO Owner DM!
    let mut neighbor_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        canonical_wss,
        |conn, decl, chal| {
            neighbor_rt
                .security()
                .sign_nip42_auth(conn, decl, chal, "t-nb-auth")
        },
        IO_TIMEOUT,
        "t-nb-conn",
    )
    .await
    .unwrap();
    let nb_events = neighbor_bridge
        .fetch_events("sub-all-nb", serde_json::json!({}), IO_TIMEOUT, "t-nb-fetch")
        .await
        .unwrap();
    let nb_ids: Vec<&str> = nb_events.iter().map(|e| e.id.as_str()).collect();
    assert!(nb_ids.contains(&profile_ev.id.as_str()));
    assert!(nb_ids.contains(&general_post.id.as_str()));
    assert!(
        !nb_ids.contains(&mothers_post.id.as_str()),
        "NEG-13 BREACH: neighbor saw #program-mothers post"
    );
    assert!(
        !nb_ids.contains(&zap_receipt_9735.id.as_str()),
        "NEG-13 BREACH: neighbor saw #program-mothers kind:9735 zap receipt!"
    );
    assert!(
        !nb_ids.contains(&dm_rec.gift_wrap_event.id.as_str()),
        "NEG-13 BREACH: neighbor saw Owner's NIP-17 DM!"
    );

    // Owner reconnects and receives Mother's NIP-17 DM gift wrap!
    let mut owner_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        canonical_wss,
        |conn, decl, chal| {
            owner_vault.sign_nip42_auth_with_trace(conn, decl, chal, clock.now_unix(), "t-own-auth")
        },
        IO_TIMEOUT,
        "t-own-conn",
    )
    .await
    .unwrap();
    let owner_dms = owner_bridge
        .fetch_events(
            "sub-own-dm",
            serde_json::json!({"kinds": [1059]}),
            IO_TIMEOUT,
            "t-own-dm",
        )
        .await
        .unwrap();
    assert_eq!(owner_dms.len(), 1);
    assert_eq!(owner_dms[0].id, dm_rec.gift_wrap_event.id);

    mother_reconnected.close().await;
    neighbor_bridge.close().await;
    owner_bridge.close().await;
    server.abort();
}

#[tokio::test]
async fn app_runtime_relay_sync_bridge_live_mid_stream_neg13_closed_before_event_on_revocation() {
    let rng = Arc::new(SeededDeterministicRng::new(1313));
    let clock = Arc::new(VirtualClock::new(1_700_550_000));
    let canonical_wss = "wss://relay.kijiji.example";

    let owner_vault = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-n13-own").unwrap();
    let mother_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
    let mother_pk = mother_rt
        .provision_native_account(rng.as_ref(), "222222", "t-n13-mom")
        .unwrap();

    let cfg = RelayServerConfig {
        community_slug: "kijiji-local".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: canonical_wss.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_vault.nostr_pubkey_hex64().to_string(),
        },
        blossom_url: "https://media.kijiji.example".to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "Kijiji Community".to_string(),
            welcome_summary: "Closed Bitcoin circular economy community.".to_string(),
            approx_member_count: 150,
            verified_merchant_count: 18,
            supported_languages: vec!["en".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec![],
        },
        lnurl_profile: None,
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    };

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-n13-boot")
        .await
        .unwrap();
    state
        .upsert_member(
            owner_vault.nostr_pubkey_hex64(),
            &[CommunityRole::Owner, CommunityRole::ProgramMember],
            &[],
            false,
            "t-n13-admit-own",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            &mother_pk,
            &[CommunityRole::ProgramMember, CommunityRole::Neighbor],
            &[],
            false,
            "t-n13-admit-mom",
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

    let mut mother_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        canonical_wss,
        |conn, decl, chal| mother_rt.security().sign_nip42_auth(conn, decl, chal, "t-n13-mauth"),
        IO_TIMEOUT,
        "t-n13-mconn",
    )
    .await
    .unwrap();
    let mut owner_bridge = AppRuntimeRelaySyncBridge::connect_loopback_with_signer(
        &ws_url,
        canonical_wss,
        |conn, decl, chal| {
            owner_vault.sign_nip42_auth_with_trace(conn, decl, chal, clock.now_unix(), "t-n13-oauth")
        },
        IO_TIMEOUT,
        "t-n13-oconn",
    )
    .await
    .unwrap();

    // 1. Mother holds an open live `#program-mothers` subscription on AppRuntimeRelaySyncBridge
    mother_bridge
        .subscribe_channel("sub-live-mothers", "program-mothers", None, IO_TIMEOUT, "t-n13-sub")
        .await
        .unwrap();
    assert_eq!(
        mother_bridge.next_frame(IO_TIMEOUT, "t-n13-eose").await.unwrap(),
        RelayInboundFrame::Eose {
            sub_id: "sub-live-mothers".to_string(),
        }
    );

    // Pre-revocation event IS delivered live to Mother
    let pre_rev_ev = owner_vault
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "program-mothers".to_string()],
            ],
            "Pre-revocation mothers update".to_string(),
            "t-n13-pre",
        )
        .unwrap();
    let (ok_pre, _) = owner_bridge
        .publish_signed_event(&pre_rev_ev, IO_TIMEOUT, "t-n13-pub-pre")
        .await
        .unwrap();
    assert!(ok_pre);
    match mother_bridge.next_frame(IO_TIMEOUT, "t-n13-recv-pre").await.unwrap() {
        RelayInboundFrame::Event { sub_id, event } => {
            assert_eq!(sub_id, "sub-live-mothers");
            assert_eq!(event.id, pre_rev_ev.id);
        }
        other => panic!("expected pre-revocation EVENT, got {other:?}"),
    }

    // 2. Live mid-stream revocation removes `ProgramMember` role -> relay MUST emit CLOSED BEFORE any post-revocation EVENT!
    state
        .revoke_member_access_live(
            &mother_pk,
            &[CommunityRole::Neighbor],
            &[],
            false,
            None,
            "t-n13-revoke",
        )
        .await
        .unwrap();

    let post_rev_ev = owner_vault
        .sign_nostr_event(
            clock.now_unix() + 1,
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "program-mothers".to_string()],
            ],
            "Confidential post-revocation mothers update — MUST NOT LEAK!".to_string(),
            "t-n13-post",
        )
        .unwrap();
    let (ok_post, _) = owner_bridge
        .publish_signed_event(&post_rev_ev, IO_TIMEOUT, "t-n13-pub-post")
        .await
        .unwrap();
    assert!(ok_post);

    match mother_bridge.next_frame(IO_TIMEOUT, "t-n13-closed").await.unwrap() {
        RelayInboundFrame::Closed { sub_id, reason } => {
            assert_eq!(sub_id, "sub-live-mothers");
            assert!(
                reason.contains(ErrorCode::RelayChannelAclDenied.as_str()),
                "expected RELAY_CHANNEL_ACL_DENIED in CLOSED reason, got: {reason}"
            );
        }
        other => panic!("NEG-13 BREACH: expected CLOSED before any post-revocation EVENT, got {other:?}"),
    }

    // 3. Re-subscribing `#program-mothers` immediately fails closed, while `#general` remains readable with 0 leaked events!
    assert_eq!(
        mother_bridge
            .fetch_events(
                "sub-retry-mothers",
                serde_json::json!({"#h": ["program-mothers"]}),
                IO_TIMEOUT,
                "t-n13-retry",
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::RelayChannelAclDenied
    );
    let general_ev = owner_vault
        .sign_nostr_event(
            clock.now_unix() + 2,
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
            ],
            "Public community general notice".to_string(),
            "t-n13-gen",
        )
        .unwrap();
    assert!(owner_bridge
        .publish_signed_event(&general_ev, IO_TIMEOUT, "t-n13-pub-gen")
        .await
        .unwrap()
        .0);
    let visible = mother_bridge
        .fetch_events("sub-after-gen", serde_json::json!({}), IO_TIMEOUT, "t-n13-gen-fetch")
        .await
        .unwrap();
    let vis_ids: Vec<&str> = visible.iter().map(|e| e.id.as_str()).collect();
    assert!(vis_ids.contains(&general_ev.id.as_str()));
    assert!(!vis_ids.contains(&post_rev_ev.id.as_str()));
    assert!(!vis_ids.contains(&pre_rev_ev.id.as_str()));

    mother_bridge.close().await;
    owner_bridge.close().await;
    server.abort();
}
