//! Phase 4 Slice 6 End-to-End Negative Security & R3 Readiness Suite (`NEG-15`..`NEG-18`):
//! - `NEG-15`: `SendNip57Zap` Shop vs Personal slot vault/wallet/PIN isolation, Mode B/C restricted-channel
//!   comment stripping, `origin_scope` cross-scope block (`LocalCommunity -> PublicInternational`),
//!   anti-self-sign & NIP-11 pubkey pinning, pre-HTTP 120s duplicate guard (`SEC-P4S5-CODE-06 (a)`).
//! - `NEG-16`: Customer-side persistent `last_seen_target` 72h anti-swap check (unified `lud16`/`https`
//!   canonicalization, target-bound single-use `confirmed_target_sha256` blocking TOCTOU target-B swap
//!   & replay, durable native pin survival across `LockAndWipeSession` & cold restart, ephemeral BOLT11
//!   separation, corrupt row fail-closed — `SEC-P4S5-CODE-06 (b)`).
//! - `NEG-17`: Canonical SSRF validator & `PinnedLnurlHttpsClient` (`http://`, `.onion`, RFC1918/loopback/
//!   CG-NAT/IPv6 `3fff::/20`, mixed DNS RRset, `max_redirects=0`, non-200, non-JSON, `> 32 KiB`,
//!   `DisabledLiveTlsConnector`, zero attacker `reason` echo) + `relay-server` `PCA_LNURL_*` boot
//!   fail-closed checks + config-driven `minSendable`/`maxSendable` + 9-table/9-index SQLite↔Postgres
//!   `0001`+`0002` DDL parity (`SEC-P4S5-CODE-06 (c)(d)`, `CR-P4S5-09`).
//! - `NEG-18`: Live loopback `relay-server` 2nd-screen POS read-only session channel (`POST` rejecting
//!   `lntb`/amount-mismatched BOLT11/non-merchant `Owner`/`BoardAdmin`/revoked staff, `GET` uniform `404`
//!   immediately after staff or shop revocation + `Cache-Control: no-store` + zero wildcard CORS +
//!   `PosDisplayIpRateLimiter` `429`, `settle` clearing invoice, cross-shop `DELETE`/`settle` returning
//!   uniform `404` with zero oracle, and `core-redaction` scrubbing `pos_<32hex>` tokens & keys).
//!
//! Runs 100% offline with zero external network calls (`VirtualClock` + `SeededDeterministicRng`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_wallet_spark::lnurl_http::{
    fetch_lnurl_pay_metadata, DnsResolver, PinnedLnurlHttpsClient, PinnedTlsConnector,
};
use app_runtime::{
    AppRuntime, RedactedPin, RuntimeCommand, RuntimeCommandResponse, SendNip57ZapReceiptDto,
};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
};
use core_custody::{verify_nostr_event_signature, SeparatedKeyVault};
use core_ports::{
    ClockPort, LnurlHttpClientPort, LocalPersistencePort, StructuredTelemetryRecord,
    TelemetryAndRedactionPort, TelemetryLevel,
};
use core_protocol_engine::{
    commerce::NS_MERCHANT_PAYOUT_PINS,
    moderation_and_blossom::sha256_hex,
    nip42::RelayBootConfig,
    nip57::encode_deterministic_bolt11_for_nip57,
    ssrf::{
        is_forbidden_ssrf_ip, is_valid_public_fqdn, validate_lnurl_https_url,
        validate_resolved_dial_ips_with_code,
    },
};
use core_redaction::{
    classify_forbidden_key, scrub_text_value, RedactionClass, RedactionGate, REDACTED_TOKEN,
};
use core_types::{
    CommunityLnurlMode, CommunityLnurlProfileV1, CommunityRole, DirectoryCard7Fields, ErrorCode,
    ProfileSlot, RelayScope, MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS,
};
use http_body_util::BodyExt;
use relay_server::{
    startup_preflight::{
        parse_lnurl_env_config, run_startup_preflight, ParsedLnurlEnv, RelayServerConfig,
        DEFAULT_LNURL_MAX_SENDABLE_MSATS, DEFAULT_LNURL_MIN_SENDABLE_MSATS,
    },
    ws_transport::{build_router, init_sqlite_pool, RelayAppState},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use test_doubles::{
    InMemoryLocalPersistence, MockLnurlHttpClient, MockNip57EndpointConfig, SeededDeterministicRng,
    VirtualClock,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

const TEST_RELAY_WSS: &str = "wss://kimbo.bitcoinbabies.org";
const TEST_RELAY_HTTPS: &str = "https://kimbo.bitcoinbabies.org";
const TEST_BLOSSOM_HTTPS: &str = "https://media.kimbo.bitcoinbabies.org";

fn activate_personal_vault(rt: &AppRuntime, rng: &SeededDeterministicRng, pin: &str) -> String {
    let pk = rt.provision_native_account(rng, pin, "t-p-prov").unwrap();
    let words = rt
        .security()
        .wallet_words_for_backup("t-p-words")
        .unwrap()
        .words()
        .to_vec();
    rt.complete_backup_quiz([0, 4, 8], [&words[0], &words[4], &words[8]], "t-p-quiz")
        .unwrap();
    pk
}

fn activate_shop_vault(rt: &AppRuntime, rng: &SeededDeterministicRng, pin: &str) -> String {
    let pk = rt.provision_shop_account(rng, pin, "t-s-prov").unwrap();
    let words = rt
        .security()
        .shop_wallet_words_for_backup("t-s-words")
        .unwrap()
        .words()
        .to_vec();
    rt.complete_shop_backup_quiz([1, 5, 9], [&words[1], &words[5], &words[9]], "t-s-quiz")
        .unwrap();
    pk
}

fn make_relay_cfg(
    owner_pk: &str,
    lnurl_profile: Option<CommunityLnurlProfileV1>,
    min_msats: u64,
    max_msats: u64,
) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "kimbo-ruiru".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: TEST_RELAY_WSS.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: TEST_BLOSSOM_HTTPS.to_string(),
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
        lnurl_profile,
        lnurl_min_sendable_msats: min_msats,
        lnurl_max_sendable_msats: max_msats,
        platform_lnurl_nostr_pubkey: None,
    }
}

fn sign_nip98_relay(
    vault: &SeparatedKeyVault,
    method: &str,
    path: &str,
    body_bytes: Option<&[u8]>,
    nonce: &str,
    now_unix: i64,
) -> String {
    let mut tags = vec![
        vec!["method".to_string(), method.to_string()],
        vec!["u".to_string(), format!("{TEST_RELAY_HTTPS}{path}")],
        vec!["nonce".to_string(), nonce.to_string()],
    ];
    if let Some(bytes) = body_bytes {
        tags.push(vec!["payload".to_string(), sha256_hex(bytes)]);
    }
    let ev = vault
        .sign_nostr_event(now_unix, 27235, tags, String::new(), "t-neg18-nip98")
        .unwrap();
    serde_json::to_string(&ev).unwrap()
}

fn make_valid_bolt11_sats(amount_sats: u64, seed_byte: u8) -> String {
    encode_deterministic_bolt11_for_nip57(
        Some(amount_sats * 1_000),
        1_700_900_000,
        600,
        &[seed_byte; 32],
        &[seed_byte.wrapping_add(1); 32],
        &[seed_byte.wrapping_add(2); 65],
    )
}

fn assert_pos_security_headers(headers: &axum::http::HeaderMap) {
    assert!(
        headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
        "wildcard or cross-origin ACAO header FORBIDDEN on /api/v1/pos-display/sessions*"
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers.get(header::PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
}

// =========================================================================
// NEG-15: SendNip57Zap Slot Isolation, Mode B/C Comment Strip, Dual-Scope
//         Firewall, Anti-Self-Sign, NIP-11 Pinning & Pre-HTTP 120s Dup Guard
// =========================================================================

#[test]
fn neg_15_send_nip57_zap_slot_isolation_mode_bc_strip_scope_firewall_and_dup_guard() {
    let clock = Arc::new(VirtualClock::new(1_700_800_000));
    let rng = Arc::new(SeededDeterministicRng::new(1501));
    let persistence = Arc::new(InMemoryLocalPersistence::new());
    let lnurl = Arc::new(MockLnurlHttpClient::new());
    let rt = AppRuntime::new_with_ports(
        false,
        clock.clone(),
        rng.clone(),
        persistence.clone(),
        lnurl.clone(),
    );

    let _personal_pk = activate_personal_vault(&rt, &rng, "246810");
    rt.credit_settled_receive("neg15-p-seed", "Personal Seed", 50_000, "t-n15-p-in")
        .unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-n15-pin-p",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let recipient_pk = "d".repeat(64);
    let lnurl_signer_pk = "e".repeat(64);
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://kijiji.app/.well-known/lnurlp/grace".to_string(),
        callback_url: "https://kijiji.app/lnurlp/grace/callback".to_string(),
        nostr_pubkey: lnurl_signer_pk.clone(),
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_800_000,
        invoice_expiry_seconds: 600,
        override_bolt11_amount_msat: None,
        tamper_description_hash: false,
    });

    // 1a. Shop vault NOT provisioned + Personal PIN unlocked -> Shop zap fails closed (KeystoreUnavailable, 0 HTTP)
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "n15-shop-missing".to_string(),
                slot: ProfileSlot::Shop,
                recipient_pubkey: recipient_pk.clone(),
                recipient_lud16: "grace@kijiji.app".to_string(),
                amount_sats: 1_000,
                scope: RelayScope::LocalCommunity,
                origin_scope: None,
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec![],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                max_fee_sats: None,
            },
            "t-n15-shop-missing",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert_eq!(lnurl.request_count(), 0);
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 50_000);

    // 1b. Provision & fund Shop vault, keep Shop Spend PIN LOCKED -> Shop zap fails closed (PinLockedCooldown, 0 HTTP)
    let shop_pk = activate_shop_vault(&rt, &rng, "135790");
    rt.credit_settled_receive_for_slot(
        ProfileSlot::Shop,
        "neg15-s-seed",
        "Shop Seed",
        30_000,
        "t-n15-s-in",
    )
    .unwrap();
    let shop_cmd_redaction_check = RuntimeCommand::SendNip57Zap {
        idempotency_key: "n15-shop-locked".to_string(),
        slot: ProfileSlot::Shop,
        recipient_pubkey: recipient_pk.clone(),
        recipient_lud16: "grace@kijiji.app".to_string(),
        amount_sats: 1_000,
        scope: RelayScope::LocalCommunity,
        origin_scope: None,
        target_event_id: None,
        target_address: None,
        comment: "Private cohort maternal note".to_string(),
        is_restricted_channel: true,
        public_relays: vec![],
        confirmed_target_sha256: None,
        relay_payout_target_updated_at_unix: None,
        max_fee_sats: None,
    };
    let dbg_cmd = format!("{shop_cmd_redaction_check:?}");
    assert!(dbg_cmd.contains("<REDACTED_PUBKEY>"));
    assert!(dbg_cmd.contains("<REDACTED_LUD16>"));
    assert!(dbg_cmd.contains("<REDACTED_COMMENT>"));
    assert!(!dbg_cmd.contains("grace@kijiji.app"));
    assert!(!dbg_cmd.contains("Private cohort maternal note"));

    assert!(matches!(
        rt.execute_command(shop_cmd_redaction_check, "t-n15-shop-locked"),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));
    assert_eq!(lnurl.request_count(), 0);

    // 1c. Unlock Shop Spend PIN -> Shop zap signs with shop_pk, debits ONLY shop_wallet, AND strips
    //     restricted-channel comment in Mode C (`SEC-P4S6-SPEC-02`, `SEC-P4S6-SPEC-03`)!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockShopSpendPin {
                pin: RedactedPin::from("135790"),
            },
            "t-n15-pin-s",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let mode_c_dto: SendNip57ZapReceiptDto = match rt.execute_command(
        RuntimeCommand::SendNip57Zap {
            idempotency_key: "n15-shop-modec".to_string(),
            slot: ProfileSlot::Shop,
            recipient_pubkey: recipient_pk.clone(),
            recipient_lud16: "grace@kijiji.app".to_string(),
            amount_sats: 1_000,
            scope: RelayScope::LocalCommunity,
            origin_scope: None,
            target_event_id: None,
            target_address: None,
            comment: "Sensitive #program-mothers context".to_string(),
            is_restricted_channel: true,
            public_relays: vec![],
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
            max_fee_sats: None,
        },
        "t-n15-shop-modec",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        RuntimeCommandResponse::Err { error } => panic!("unexpected shop zap error: {error}"),
    };
    verify_nostr_event_signature(&mode_c_dto.zap_request_event, "t-n15-sig").unwrap();
    assert_eq!(mode_c_dto.zap_request_event.pubkey, shop_pk);
    assert!(mode_c_dto.zap_request_event.has_nip70_protected_tag());
    assert!(mode_c_dto.zap_request_event.content.is_empty());
    assert!(
        !lnurl
            .captured_nostr_requests()
            .last()
            .unwrap()
            .contains("Sensitive #program-mothers context"),
        "Mode C restricted-channel comment MUST NEVER reach external LNURL"
    );
    assert_eq!(
        rt.query_wallet_snapshot_for_slot(ProfileSlot::Shop).balance_sats,
        29_000
    );
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 50_000);
    assert_eq!(rt.query_wallet_snapshot().activities.len(), 1);
    let dto_dbg = format!("{mode_c_dto:?}");
    assert!(dto_dbg.contains("<REDACTED_ZAP_REQUEST_EVENT>"));
    assert!(dto_dbg.contains("<REDACTED_PAYMENT_HASH>"));
    assert!(!dto_dbg.contains(&mode_c_dto.bolt11_payment_hash));

    // 2. Pre-HTTP 120s duplicate guard blocks immediate repeat with DIFFERENT idempotency_key (0 HTTP calls)!
    let reqs_before_dup = lnurl.request_count();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "n15-shop-modec-dup2".to_string(),
                slot: ProfileSlot::Shop,
                recipient_pubkey: recipient_pk.clone(),
                recipient_lud16: "grace@kijiji.app".to_string(),
                amount_sats: 1_000,
                scope: RelayScope::LocalCommunity,
                origin_scope: None,
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec![],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                max_fee_sats: None,
            },
            "t-n15-dup",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletDuplicatePaymentGuard
    ));
    assert_eq!(lnurl.request_count(), reqs_before_dup);

    // 3. Mode B (`BreezManagedCustomDomain`) EVEN ON SAME community `lnurl_domain` MUST STILL strip
    //    restricted-channel comment AND enforce NIP-11 `authoritative_lnurl_nostr_pubkey` pin (`SEC-P4S6-SPEC-03`)!
    let mode_b_pin = "b".repeat(64);
    let mode_b_recipient = "c".repeat(64);
    rt.configure_active_community_lnurl_profile(
        CommunityLnurlMode::BreezManagedCustomDomain,
        "kimbo.circular.example",
        Some(mode_b_pin.clone()),
        "t-n15-modeb-cfg",
    )
    .unwrap();
    // Wrong NIP-11 pubkey -> WalletZapReceiptInvalid
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://kimbo.circular.example/.well-known/lnurlp/breezshop".to_string(),
        callback_url: "https://kimbo.circular.example/lnurlp/breezshop/callback".to_string(),
        nostr_pubkey: "9".repeat(64),
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_800_000,
        invoice_expiry_seconds: 600,
        override_bolt11_amount_msat: None,
        tamper_description_hash: false,
    });
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "n15-modeb-badpin".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: mode_b_recipient.clone(),
                recipient_lud16: "breezshop@kimbo.circular.example".to_string(),
                amount_sats: 1_200,
                scope: RelayScope::LocalCommunity,
                origin_scope: None,
                target_event_id: None,
                target_address: None,
                comment: "Private board discussion".to_string(),
                is_restricted_channel: true,
                public_relays: vec![],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                max_fee_sats: None,
            },
            "t-n15-modeb-badpin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletZapReceiptInvalid
    ));
    // Correct NIP-11 pubkey -> succeeds, AND Mode B strips restricted comment to ""!
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://kimbo.circular.example/.well-known/lnurlp/breezshop".to_string(),
        callback_url: "https://kimbo.circular.example/lnurlp/breezshop/callback".to_string(),
        nostr_pubkey: mode_b_pin,
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_800_000,
        invoice_expiry_seconds: 600,
        override_bolt11_amount_msat: None,
        tamper_description_hash: false,
    });
    let mode_b_dto: SendNip57ZapReceiptDto = match rt.execute_command(
        RuntimeCommand::SendNip57Zap {
            idempotency_key: "n15-modeb-ok".to_string(),
            slot: ProfileSlot::Personal,
            recipient_pubkey: mode_b_recipient,
            recipient_lud16: "breezshop@kimbo.circular.example".to_string(),
            amount_sats: 1_200,
            scope: RelayScope::LocalCommunity,
            origin_scope: None,
            target_event_id: None,
            target_address: None,
            comment: "Private board discussion".to_string(),
            is_restricted_channel: true,
            public_relays: vec![],
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
            max_fee_sats: None,
        },
        "t-n15-modeb-ok",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        RuntimeCommandResponse::Err { error } => panic!("unexpected Mode B zap error: {error}"),
    };
    assert!(
        mode_b_dto.zap_request_event.content.is_empty(),
        "Mode B MUST strip restricted-channel comment even on community custom domain"
    );
    assert!(
        !lnurl
            .captured_nostr_requests()
            .last()
            .unwrap()
            .contains("Private board discussion")
    );

    // 4. Dual-Scope Firewall: LocalCommunity -> PublicInternational blocked (0 HTTP calls),
    //    AND smuggling private relay/blossom URLs or passing public_relays on LocalCommunity blocked!
    let reqs_before_fw = lnurl.request_count();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "n15-cross-scope".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: recipient_pk.clone(),
                recipient_lud16: "grace@kijiji.app".to_string(),
                amount_sats: 500,
                scope: RelayScope::PublicInternational,
                origin_scope: Some(RelayScope::LocalCommunity),
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec!["wss://relay.damus.io".to_string()],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                max_fee_sats: None,
            },
            "t-n15-cross",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayScopeLeakBlocked
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "n15-local-pubrelays".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: recipient_pk,
                recipient_lud16: "grace@kijiji.app".to_string(),
                amount_sats: 500,
                scope: RelayScope::LocalCommunity,
                origin_scope: None,
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec!["wss://relay.damus.io".to_string()],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                max_fee_sats: None,
            },
            "t-n15-loc-pub",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayScopeLeakBlocked
    ));
    assert_eq!(lnurl.request_count(), reqs_before_fw);

    // 5. Anti-self-sign: LNURL `nostrPubkey == recipient_pubkey` rejected fail-closed!
    let self_pk = "7".repeat(64);
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://pay.example.org/.well-known/lnurlp/selfsigner".to_string(),
        callback_url: "https://pay.example.org/cb/selfsigner".to_string(),
        nostr_pubkey: self_pk.clone(),
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_800_000,
        invoice_expiry_seconds: 600,
        override_bolt11_amount_msat: None,
        tamper_description_hash: false,
    });
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "n15-selfsign".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: self_pk,
                recipient_lud16: "selfsigner@pay.example.org".to_string(),
                amount_sats: 500,
                scope: RelayScope::PublicInternational,
                origin_scope: Some(RelayScope::PublicInternational),
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec!["wss://relay.damus.io".to_string()],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                max_fee_sats: None,
            },
            "t-n15-self",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletZapReceiptInvalid
    ));
    persistence.assert_zero_secret_bytes("t-n15-pii").unwrap();
}

// =========================================================================
// NEG-16: Customer-Side Persistent `last_seen_target` 72h Anti-Swap Check
// =========================================================================

#[test]
fn neg_16_persistent_72h_anti_swap_canonicalization_toctou_replay_wipe_and_bolt11_separation() {
    let clock = Arc::new(VirtualClock::new(1_700_900_000));
    let rng = Arc::new(SeededDeterministicRng::new(1601));
    let persistence = Arc::new(InMemoryLocalPersistence::new());
    let lnurl = Arc::new(MockLnurlHttpClient::new());
    let rt = AppRuntime::new_with_ports(
        false,
        clock.clone(),
        rng.clone(),
        persistence.clone(),
        lnurl.clone(),
    );

    let _ = activate_personal_vault(&rt, &rng, "246810");
    rt.credit_settled_receive("n16-seed", "Seed", 100_000, "t-n16-seed")
        .unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-n16-pin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let merchant_pk = "a".repeat(64);
    let signer_pk = "e".repeat(64);
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://kijiji.app/.well-known/lnurlp/mamagrace".to_string(),
        callback_url: "https://kijiji.app/lnurlp/mamagrace/callback".to_string(),
        nostr_pubkey: signer_pk,
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_900_000,
        invoice_expiry_seconds: 3_600,
        override_bolt11_amount_msat: None,
        tamper_description_hash: false,
    });

    // 1. First sighting of `mamagrace@kijiji.app` pins zero-PII SHA-256 digest!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "n16-pay-1".to_string(),
                target: "mamagrace@kijiji.app".to_string(),
                amount_sats: 1_000,
                label: "Groceries".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                max_fee_sats: None,
                confirmed_dust_exit_warning: false,
            },
            "t-n16-1",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    persistence.assert_zero_secret_bytes("t-n16-pii1").unwrap();

    // 2. Equivalent `https://KIJIJI.APP:443/.well-known/lnurlp/MAMAGRACE/` canonicalizes identically!
    clock.advance_seconds(125);
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "n16-pay-2".to_string(),
                target: "https://KIJIJI.APP:443/.well-known/lnurlp/MAMAGRACE/".to_string(),
                amount_sats: 1_100,
                label: "Groceries HTTPS".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                max_fee_sats: None,
                confirmed_dust_exit_warning: false,
            },
            "t-n16-2",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // 3. Ephemeral mainnet BOLT11 enforces 72h relay warning WITHOUT overwriting `merchant_payout_pins`!
    let pin_before_b11 = persistence
        .get(NS_MERCHANT_PAYOUT_PINS, &merchant_pk)
        .unwrap()
        .unwrap();
    let ephemeral_inv = match rt.execute_command(
        RuntimeCommand::CreateReceiveInvoice {
            amount_sats: 1_200,
            slot: ProfileSlot::Personal,
        },
        "t-n16-inv",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        other => panic!("expected BOLT11 invoice, got {other:?}"),
    };
    let b11_warn = match rt.execute_command(
        RuntimeCommand::ExecuteSendPayment {
            idempotency_key: "n16-b11-1".to_string(),
            target: ephemeral_inv.clone(),
            amount_sats: 1_200,
            label: "POS".to_string(),
            merchant_pubkey: Some(merchant_pk.clone()),
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: Some(clock.now_unix() - 30),
            slot: ProfileSlot::Personal,
            confirmed_shop_wallet: false,
            max_fee_sats: None,
            confirmed_dust_exit_warning: false,
        },
        "t-n16-b11-w",
    ) {
        RuntimeCommandResponse::Err { error } => error,
        other => panic!("expected 72h warning on ephemeral BOLT11, got {other:?}"),
    };
    assert_eq!(b11_warn.code, ErrorCode::WalletPayoutTargetRecentlyChanged);
    let b11_sha = b11_warn
        .safe_detail
        .as_deref()
        .unwrap()
        .strip_prefix("confirm_target_sha256=")
        .unwrap()
        .to_string();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "n16-b11-2".to_string(),
                target: ephemeral_inv,
                amount_sats: 1_200,
                label: "POS".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(b11_sha),
                relay_payout_target_updated_at_unix: Some(clock.now_unix() - 30),
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                max_fee_sats: None,
                confirmed_dust_exit_warning: false,
            },
            "t-n16-b11-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert_eq!(
        persistence
            .get(NS_MERCHANT_PAYOUT_PINS, &merchant_pk)
            .unwrap()
            .unwrap(),
        pin_before_b11,
        "ephemeral BOLT11 MUST NEVER overwrite merchant_payout_pins"
    );

    // 4. `LockAndWipeSession` preserves durable native `merchant_payout_pins`, AND survives cold restart!
    assert!(matches!(
        rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-n16-wipe"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(persistence
        .get(NS_MERCHANT_PAYOUT_PINS, &merchant_pk)
        .unwrap()
        .is_some());

    let restarted_persistence = Arc::new(persistence.reload_from_snapshot());
    let rt2 = AppRuntime::new_with_ports(
        false,
        clock.clone(),
        rng.clone(),
        restarted_persistence.clone(),
        lnurl.clone(),
    );
    let _ = activate_personal_vault(&rt2, &rng, "246810");
    rt2.credit_settled_receive("n16-seed2", "Seed2", 100_000, "t-n16-seed2")
        .unwrap();
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-n16-pin2",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // 5. Silent target swap on `SendNip57Zap` aborts BEFORE any outbound LNURL HTTP call!
    let reqs_before_swap_zap = lnurl.request_count();
    let zap_swap_err = match rt2.execute_command(
        RuntimeCommand::SendNip57Zap {
            idempotency_key: "n16-zap-swap".to_string(),
            slot: ProfileSlot::Personal,
            recipient_pubkey: merchant_pk.clone(),
            recipient_lud16: "attacker@evil.example".to_string(),
            amount_sats: 1_500,
            scope: RelayScope::LocalCommunity,
            origin_scope: None,
            target_event_id: None,
            target_address: None,
            comment: String::new(),
            is_restricted_channel: false,
            public_relays: vec![],
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
            max_fee_sats: None,
        },
        "t-n16-zap-swap",
    ) {
        RuntimeCommandResponse::Err { error } => error,
        other => panic!("expected swap block on SendNip57Zap, got {other:?}"),
    };
    assert_eq!(zap_swap_err.code, ErrorCode::WalletPayoutTargetRecentlyChanged);
    assert_eq!(
        lnurl.request_count(),
        reqs_before_swap_zap,
        "anti-swap block MUST fire before any outbound LNURL HTTP call"
    );
    let swap_hash = zap_swap_err
        .safe_detail
        .as_deref()
        .unwrap()
        .strip_prefix("confirm_target_sha256=")
        .unwrap()
        .to_string();

    // 6. TOCTOU target-B swap (using attacker-A's digest against evil-B!) -> BLOCKED!
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "n16-toctou".to_string(),
                target: "evilb@evil.example".to_string(),
                amount_sats: 1_500,
                label: "TOCTOU".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(swap_hash.clone()),
                relay_payout_target_updated_at_unix: None,
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                max_fee_sats: None,
                confirmed_dust_exit_warning: false,
            },
            "t-n16-toctou",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPayoutTargetRecentlyChanged
    ));

    // Confirming exact `swap_hash` for `attacker@evil.example` succeeds & consumes single-use challenge!
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "n16-swap-confirm".to_string(),
                target: "attacker@evil.example".to_string(),
                amount_sats: 1_500,
                label: "Confirmed".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(swap_hash.clone()),
                relay_payout_target_updated_at_unix: None,
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                max_fee_sats: None,
                confirmed_dust_exit_warning: false,
            },
            "t-n16-confirm",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Replaying exact same single-use `swap_hash` within 72h -> BLOCKED!
    clock.advance_seconds(125);
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "n16-swap-replay".to_string(),
                target: "attacker@evil.example".to_string(),
                amount_sats: 1_600,
                label: "Replay".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(swap_hash),
                relay_payout_target_updated_at_unix: None,
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                max_fee_sats: None,
                confirmed_dust_exit_warning: false,
            },
            "t-n16-replay",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPayoutTargetRecentlyChanged
    ));

    // After > 72h elapses, newly pinned target pays cleanly without warning!
    clock.advance_seconds(MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS as i64 + 10);
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-n16-pin3",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "n16-after-72h".to_string(),
                target: "attacker@evil.example".to_string(),
                amount_sats: 1_700,
                label: "Post72h".to_string(),
                merchant_pubkey: Some(merchant_pk),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                max_fee_sats: None,
                confirmed_dust_exit_warning: false,
            },
            "t-n16-post72h",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    restarted_persistence
        .assert_zero_secret_bytes("t-n16-pii-final")
        .unwrap();
}

// =========================================================================
// NEG-17: SSRF Validator, PinnedLnurlHttpsClient, Relay PCA_LNURL_* Fail-Closed
//         Boot & 9-Table / 9-Index SQLite <-> Postgres 0001+0002 DDL Parity
// =========================================================================

struct StaticDnsResolver(Vec<IpAddr>);

impl DnsResolver for StaticDnsResolver {
    fn resolve<'a>(
        &'a self,
        _fqdn: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        let ips = self.0.clone();
        Box::pin(async move { Ok(ips) })
    }
}

struct LoopbackPinnedTestConnector {
    local_addr: SocketAddr,
    expected_pinned_addr: SocketAddr,
    expected_fqdn: String,
    connect_calls: Arc<AtomicUsize>,
}

impl PinnedTlsConnector for LoopbackPinnedTestConnector {
    type Stream = TcpStream;

    fn connect_pinned<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        verified_fqdn: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + 'a>> {
        let local = self.local_addr;
        let exp_addr = self.expected_pinned_addr;
        let exp_fqdn = self.expected_fqdn.clone();
        let counter = self.connect_calls.clone();
        let actual_fqdn = verified_fqdn.to_string();
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            if pinned_addr != exp_addr || actual_fqdn != exp_fqdn {
                return Err("pinned addr or SNI fqdn mismatch".to_string());
            }
            TcpStream::connect(local)
                .await
                .map_err(|_| "loopback connect failed".to_string())
        })
    }
}

async fn spawn_raw_http_once(raw_response: Vec<u8>) -> (SocketAddr, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(String::new()));
    let cap_clone = captured.clone();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            if let Ok(n) = stream.read(&mut buf).await {
                if let Ok(mut guard) = cap_clone.lock() {
                    *guard = String::from_utf8_lossy(&buf[..n]).to_string();
                }
            }
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
        }
    });
    (addr, captured)
}

#[tokio::test]
async fn neg_17_ssrf_pinned_lnurl_http_relay_lnurl_env_boot_and_postgres_ddl_parity() {
    // Part A: Pure SSRF URL, FQDN, IPv4, IPv6 (`3fff::/20`) & mixed RRset validation
    assert_eq!(
        validate_lnurl_https_url("http://pay.example.org/.well-known/lnurlp/alice", "t-n17-http")
            .unwrap_err()
            .code,
        ErrorCode::WalletPlaintextHttpLnurlBlocked
    );
    for bad_fqdn in [
        "hidden.onion",
        "api.local",
        "relay.internal",
        "corp.intranet",
        "billing.corp",
        "127.0.0.1",
        "xn--bcher-kva.example",
    ] {
        assert!(!is_valid_public_fqdn(bad_fqdn), "expected reject {bad_fqdn}");
        let url = format!("https://{bad_fqdn}/.well-known/lnurlp/alice");
        assert_eq!(
            validate_lnurl_https_url(&url, "t-n17-url").unwrap_err().code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
    }
    for blocked_ip in [
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "3fff::1",
        "3fff:0fff::1",
    ] {
        assert!(
            is_forbidden_ssrf_ip(blocked_ip.parse::<IpAddr>().unwrap()),
            "expected SSRF block for {blocked_ip}"
        );
    }
    let mixed_rrset = [
        "93.184.216.34".parse::<IpAddr>().unwrap(),
        "127.0.0.1".parse::<IpAddr>().unwrap(),
    ];
    assert_eq!(
        validate_resolved_dial_ips_with_code(
            &mixed_rrset,
            ErrorCode::WalletLnurlSsrfBlocked,
            "neg-17",
            "t-n17-mix"
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletLnurlSsrfBlocked
    );

    // Part B: DisabledLiveTlsConnector fails closed with WalletSspUnreachable (zero plaintext fallback)
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let disabled_client = PinnedLnurlHttpsClient::new(
        StaticDnsResolver(vec![public_ip]),
        adapter_wallet_spark::lnurl_http::DisabledLiveTlsConnector,
    );
    assert_eq!(
        disabled_client
            .get_https_json_async(
                "https://pay.example.org/.well-known/lnurlp/alice",
                "t-n17-dis"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::WalletSspUnreachable
    );

    // Mixed DNS RRset on PinnedLnurlHttpsClient aborts BEFORE connector is even called!
    let calls_mixed = Arc::new(AtomicUsize::new(0));
    let mixed_client = PinnedLnurlHttpsClient::new(
        StaticDnsResolver(mixed_rrset.to_vec()),
        LoopbackPinnedTestConnector {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 1)),
            expected_pinned_addr: SocketAddr::new(public_ip, 443),
            expected_fqdn: "pay.example.org".to_string(),
            connect_calls: calls_mixed.clone(),
        },
    );
    assert_eq!(
        mixed_client
            .get_https_json_async(
                "https://pay.example.org/.well-known/lnurlp/alice",
                "t-n17-mix-cli"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::WalletLnurlSsrfBlocked
    );
    assert_eq!(calls_mixed.load(Ordering::SeqCst), 0);

    // Part C: Real loopback HTTP/1.1 checks — max_redirects=0, non-200, non-JSON, >32KiB chunked,
    //         attacker `reason` suppression, AND panic-free sync `get_https_json` inside `#[tokio::test]`!
    let pinned_target = SocketAddr::new(public_ip, 443);

    // C1. 302 redirect -> WalletLnurlSsrfBlocked
    let (addr_redir, _) = spawn_raw_http_once(
        b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/cb\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    )
    .await;
    let redir_client = PinnedLnurlHttpsClient::new(
        StaticDnsResolver(vec![public_ip]),
        LoopbackPinnedTestConnector {
            local_addr: addr_redir,
            expected_pinned_addr: pinned_target,
            expected_fqdn: "pay.example.org".to_string(),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    assert_eq!(
        redir_client
            .get_https_json_async(
                "https://pay.example.org/.well-known/lnurlp/alice",
                "t-n17-redir"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::WalletLnurlSsrfBlocked
    );

    // C2. Non-200 (500) -> WalletSspUnreachable
    let (addr_500, _) = spawn_raw_http_once(
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
            .to_vec(),
    )
    .await;
    let err500_client = PinnedLnurlHttpsClient::new(
        StaticDnsResolver(vec![public_ip]),
        LoopbackPinnedTestConnector {
            local_addr: addr_500,
            expected_pinned_addr: pinned_target,
            expected_fqdn: "pay.example.org".to_string(),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    assert_eq!(
        err500_client
            .get_https_json_async(
                "https://pay.example.org/.well-known/lnurlp/alice",
                "t-n17-500"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::WalletSspUnreachable
    );

    // C3. Non-JSON Content-Type: text/html -> WalletLnurlSsrfBlocked
    let (addr_html, _) = spawn_raw_http_once(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>"
            .to_vec(),
    )
    .await;
    let html_client = PinnedLnurlHttpsClient::new(
        StaticDnsResolver(vec![public_ip]),
        LoopbackPinnedTestConnector {
            local_addr: addr_html,
            expected_pinned_addr: pinned_target,
            expected_fqdn: "pay.example.org".to_string(),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    assert_eq!(
        html_client
            .get_https_json_async(
                "https://pay.example.org/.well-known/lnurlp/alice",
                "t-n17-html"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::WalletLnurlSsrfBlocked
    );

    // C4. > 32 KiB chunked body (32_769 bytes without Content-Length!) -> WalletLnurlSsrfBlocked
    let mut big_chunked =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n8001\r\n"
            .to_vec();
    big_chunked.extend(std::iter::repeat_n(b'a', 32_769));
    big_chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let (addr_big, _) = spawn_raw_http_once(big_chunked).await;
    let big_client = PinnedLnurlHttpsClient::new(
        StaticDnsResolver(vec![public_ip]),
        LoopbackPinnedTestConnector {
            local_addr: addr_big,
            expected_pinned_addr: pinned_target,
            expected_fqdn: "pay.example.org".to_string(),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    assert_eq!(
        big_client
            .get_https_json_async(
                "https://pay.example.org/.well-known/lnurlp/alice",
                "t-n17-big"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::WalletLnurlSsrfBlocked
    );

    // C5. Attacker `{"status":"ERROR","reason":"<CANARY>"}` NEVER echoed via sync `get_https_json`
    //     inside single-threaded `#[tokio::test]`! Serve mock HTTP on a dedicated OS thread so the
    //     single-threaded Tokio test thread can block inside `std::thread::scope` without starving
    //     the mock server.
    let attacker_canary = "ATTACKER_INJECTED_REASON_CANARY_999";
    let err_json = format!(r#"{{"status":"ERROR","reason":"{attacker_canary}"}}"#);
    let raw_err_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        err_json.len(),
        err_json
    )
    .into_bytes();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_errjson = std_listener.local_addr().unwrap();
    let captured_req = Arc::new(Mutex::new(String::new()));
    let cap_clone = captured_req.clone();
    let server_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut stream, _)) = std_listener.accept() {
            let mut buf = [0u8; 4096];
            if let Ok(n) = stream.read(&mut buf) {
                if let Ok(mut guard) = cap_clone.lock() {
                    *guard = String::from_utf8_lossy(&buf[..n]).to_string();
                }
            }
            let _ = stream.write_all(&raw_err_resp);
            let _ = stream.flush();
        }
    });
    let errjson_client = PinnedLnurlHttpsClient::new(
        StaticDnsResolver(vec![public_ip]),
        LoopbackPinnedTestConnector {
            local_addr: addr_errjson,
            expected_pinned_addr: pinned_target,
            expected_fqdn: "pay.example.org".to_string(),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    // Sync trait call inside single-threaded `#[tokio::test]` proves panic-free scoped-thread bridge!
    let meta_err = fetch_lnurl_pay_metadata(
        &errjson_client as &dyn LnurlHttpClientPort,
        "https://pay.example.org/.well-known/lnurlp/alice",
        "t-n17-canary",
    )
    .unwrap_err();
    server_thread.join().unwrap();
    assert_eq!(meta_err.code, ErrorCode::WalletSspUnreachable);
    assert_eq!(
        meta_err.safe_detail.as_deref(),
        Some("LNURL payRequest server returned error status"),
        "expected parsed LNURL ERROR status (not timeout) with static safe_detail"
    );
    assert!(
        !meta_err
            .safe_detail
            .as_deref()
            .unwrap_or("")
            .contains(attacker_canary),
        "attacker LNURL error reason MUST NEVER echo into DomainError.safe_detail"
    );
    assert!(captured_req
        .lock()
        .unwrap()
        .contains("Host: pay.example.org\r\n"));

    // Part D: `relay-server` `PCA_LNURL_*` fail-closed boot + config-driven `minSendable`/`maxSendable`
    //         + non-human LNURL pubkey non-collision against human `community_members`!
    let owner_pk = "a".repeat(64);
    let signer_pk = "b".repeat(64);
    let env_secret_canary = "RAW_ENV_OPERATOR_TYPO_SECRET_777";
    let partial_env: BTreeMap<&str, String> = [("PCA_LNURL_MODE", env_secret_canary.to_string())]
        .into_iter()
        .collect();
    let env_err =
        parse_lnurl_env_config(|k| partial_env.get(k).cloned(), "t-n17-env-bad").unwrap_err();
    assert_eq!(env_err.code, ErrorCode::RelayFailClosedMisconfigured);
    assert!(!env_err
        .safe_detail
        .as_deref()
        .unwrap_or("")
        .contains(env_secret_canary));

    // Mode A with custom whole-sat sendable bounds (5_000 .. 250_000_000 msat)
    let mode_a_env: BTreeMap<&str, String> = [
        ("PCA_LNURL_MODE", "mode_a"),
        ("PCA_LNURL_DOMAIN", "kimbo.bitcoinbabies.org"),
        ("PCA_LNURL_NOSTR_PUBKEY", signer_pk.as_str()),
        ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", signer_pk.as_str()),
        ("PCA_LNURL_MIN_SENDABLE_MSATS", "5000"),
        ("PCA_LNURL_MAX_SENDABLE_MSATS", "250000000"),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.to_string()))
    .collect();
    let parsed_a: ParsedLnurlEnv =
        parse_lnurl_env_config(|k| mode_a_env.get(k).cloned(), "t-n17-modea").unwrap();
    let cfg_a = make_relay_cfg(
        &owner_pk,
        parsed_a.profile.clone(),
        parsed_a.min_sendable_msats,
        parsed_a.max_sendable_msats,
    );
    run_startup_preflight(&cfg_a, "t-n17-pf-ok").unwrap();

    // Mode A lnurl_domain == blossom_host fails preflight!
    let mut cfg_blossom_collision = cfg_a.clone();
    cfg_blossom_collision
        .lnurl_profile
        .as_mut()
        .unwrap()
        .lnurl_domain = "media.kimbo.bitcoinbabies.org".to_string();
    assert_eq!(
        run_startup_preflight(&cfg_blossom_collision, "t-n17-blos")
            .unwrap_err()
            .code,
        ErrorCode::RelayFailClosedMisconfigured
    );

    // Boot live router & verify `GET /.well-known/lnurlp/{handle}` serves configured bounds + non-collision!
    let clock = Arc::new(VirtualClock::new(1_700_950_000));
    let rng = Arc::new(SeededDeterministicRng::new(1701));
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, cfg_a, clock.clone(), rng.clone(), "t-n17-boot")
        .await
        .unwrap();
    // Non-human LNURL pubkey MUST NOT be admitted as human community_members!
    assert_eq!(
        state
            .upsert_member(&signer_pk, &[CommunityRole::Neighbor], &[], false, "t-n17-col")
            .await
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );
    assert_eq!(
        state
            .revoke_member_access_live(
                &signer_pk,
                &[CommunityRole::Neighbor],
                &[],
                false,
                None,
                "t-n17-col2"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );
    // Admit a member, register an active handle via PUT /api/v1/handles/personal, and verify lnurlp bounds
    let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-n17-alice").unwrap();
    state
        .upsert_member(
            alice.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-n17-admit",
        )
        .await
        .unwrap();
    let app = build_router(state);
    let put_body = br#"{"handle":"alice","status":"active"}"#;
    let put_auth = sign_nip98_relay(
        &alice,
        "PUT",
        "/api/v1/handles/personal",
        Some(put_body),
        "n17-h1",
        clock.now_unix(),
    );
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/handles/personal")
                .header("x-nostr-auth", put_auth)
                .body(Body::from(put_body.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    let lnurlp_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/lnurlp/alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lnurlp_resp.status(), StatusCode::OK);
    let lnurlp_bytes = lnurlp_resp.into_body().collect().await.unwrap().to_bytes();
    let lnurlp_json: Value = serde_json::from_slice(&lnurlp_bytes).unwrap();
    assert_eq!(lnurlp_json["minSendable"].as_u64(), Some(5_000));
    assert_eq!(lnurlp_json["maxSendable"].as_u64(), Some(250_000_000));
    assert_eq!(lnurlp_json["nostrPubkey"].as_str(), Some(signer_pk.as_str()));

    // Part E: 9-Table & 9-Index SQLite <-> PostgreSQL `0001`+`0002` DDL Parity (`CR-P4S5-09`)
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let sqlite_sql = format!(
        "{}\n{}",
        std::fs::read_to_string(repo_root.join("migrations/relay_sqlite/0001_initial_schema.sql"))
            .unwrap(),
        std::fs::read_to_string(
            repo_root.join("migrations/relay_sqlite/0002_handles_profiles_and_zaps.sql")
        )
        .unwrap()
    );
    let pg_sql = format!(
        "{}\n{}",
        std::fs::read_to_string(
            repo_root.join("migrations/relay_postgres/0001_initial_schema.sql")
        )
        .unwrap(),
        std::fs::read_to_string(
            repo_root.join("migrations/relay_postgres/0002_handles_profiles_and_zaps.sql")
        )
        .unwrap()
    );
    let (sqlite_tables, sqlite_indexes) = extract_tables_and_indexes(&sqlite_sql);
    let (pg_tables, pg_indexes) = extract_tables_and_indexes(&pg_sql);
    assert_eq!(sqlite_tables.len(), 9);
    assert_eq!(sqlite_indexes.len(), 9);
    assert_eq!(sqlite_tables, pg_tables);
    assert_eq!(sqlite_indexes, pg_indexes);
    let pg_clean = strip_sql_line_comments(&pg_sql);
    let mut pg_no_strings = String::with_capacity(pg_clean.len());
    let mut in_single_quote = false;
    for ch in pg_clean.chars() {
        if ch == '\'' {
            in_single_quote = !in_single_quote;
            pg_no_strings.push(' ');
        } else if !in_single_quote {
            pg_no_strings.push(ch);
        }
    }
    let pg_tokens: Vec<&str> = pg_no_strings
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect();
    for forbidden in ["BLOB", "AUTOINCREMENT", "PRAGMA"] {
        assert!(
            !pg_tokens.iter().any(|t| t.eq_ignore_ascii_case(forbidden)),
            "forbidden SQLite token {forbidden} found in relay_postgres migrations"
        );
    }
    let pg_norm = pg_clean.split_whitespace().collect::<Vec<_>>().join(" ");
    for must_have in [
        "CHECK (kind NOT IN (22242, 27235))",
        "CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL)",
        "CHECK (is_banned IN (0, 1))",
        "CHECK (size_bytes >= 0)",
        "CHECK (artifact_type IN ('event', 'blob'))",
        "PRIMARY KEY (artifact_type, artifact_id)",
        "payload BYTEA NOT NULL",
    ] {
        assert!(pg_norm.contains(must_have), "missing PG clause: {must_have}");
    }
}

fn strip_sql_line_comments(sql: &str) -> String {
    sql.lines()
        .map(|l| match l.find("--") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_tables_and_indexes(sql: &str) -> (BTreeMap<String, Vec<String>>, BTreeSet<String>) {
    let cleaned = strip_sql_line_comments(sql);
    let mut tables: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut indexes: BTreeSet<String> = BTreeSet::new();
    for raw_stmt in cleaned.split(';') {
        let stmt = raw_stmt.trim();
        let upper = stmt.to_ascii_uppercase();
        if upper.starts_with("CREATE TABLE") {
            let open = stmt.find('(').unwrap();
            let close = stmt.rfind(')').unwrap();
            let tbl = stmt[..open]
                .split_whitespace()
                .last()
                .unwrap()
                .to_ascii_lowercase();
            let mut cols = Vec::new();
            let mut cur = String::new();
            let mut depth = 0usize;
            for ch in stmt[open + 1..close].chars() {
                match ch {
                    '(' => {
                        depth += 1;
                        cur.push(ch);
                    }
                    ')' => {
                        depth = depth.saturating_sub(1);
                        cur.push(ch);
                    }
                    ',' if depth == 0 => {
                        let item = cur.trim();
                        let iu = item.to_ascii_uppercase();
                        if !item.is_empty()
                            && !iu.starts_with("PRIMARY KEY")
                            && !iu.starts_with("UNIQUE")
                            && !iu.starts_with("FOREIGN KEY")
                            && !iu.starts_with("CHECK")
                        {
                            cols.push(item.split_whitespace().next().unwrap().to_ascii_lowercase());
                        }
                        cur.clear();
                    }
                    _ => cur.push(ch),
                }
            }
            let item = cur.trim();
            let iu = item.to_ascii_uppercase();
            if !item.is_empty()
                && !iu.starts_with("PRIMARY KEY")
                && !iu.starts_with("UNIQUE")
                && !iu.starts_with("FOREIGN KEY")
                && !iu.starts_with("CHECK")
            {
                cols.push(item.split_whitespace().next().unwrap().to_ascii_lowercase());
            }
            tables.insert(tbl, cols);
        } else if upper.starts_with("ALTER TABLE") {
            let toks: Vec<&str> = stmt.split_whitespace().collect();
            let tbl = toks[2].to_ascii_lowercase();
            let col_kw = toks
                .iter()
                .position(|t| t.eq_ignore_ascii_case("COLUMN"))
                .unwrap();
            let mut idx = col_kw + 1;
            if toks.get(idx).is_some_and(|t| t.eq_ignore_ascii_case("IF")) {
                idx += 3;
            }
            tables
                .entry(tbl)
                .or_default()
                .push(toks[idx].to_ascii_lowercase());
        } else if upper.starts_with("CREATE INDEX") {
            let toks: Vec<&str> = stmt.split_whitespace().collect();
            let on_idx = toks
                .iter()
                .position(|t| t.eq_ignore_ascii_case("ON"))
                .unwrap();
            indexes.insert(toks[on_idx - 1].to_ascii_lowercase());
        }
    }
    (tables, indexes)
}

// =========================================================================
// NEG-18: Live Loopback 2nd-Screen POS Read-Only Session Channel &
//         R3.3 Class 7 `pos_<32hex>` Token Redaction
// =========================================================================

#[tokio::test]
async fn neg_18_live_loopback_pos_display_sessions_revocation_rate_limit_oracle_and_redaction() {
    let clock = Arc::new(VirtualClock::new(1_700_960_000));
    let rng = Arc::new(SeededDeterministicRng::new(1801));
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-18-own").unwrap();
    let board = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-18-brd").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-18-nbr").unwrap();
    let shop_a = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-18-sha").unwrap();
    let shop_b = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-18-shb").unwrap();
    let cashier_a = SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-18-csh").unwrap();
    let manager_a = SeparatedKeyVault::generate_new(rng.as_ref(), "777777", "t-18-mgr").unwrap();
    let rogue_staff = SeparatedKeyVault::generate_new(rng.as_ref(), "888888", "t-18-rog").unwrap();

    let cfg = make_relay_cfg(
        owner.nostr_pubkey_hex64(),
        None,
        DEFAULT_LNURL_MIN_SENDABLE_MSATS,
        DEFAULT_LNURL_MAX_SENDABLE_MSATS,
    );
    let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-18-boot")
        .await
        .unwrap();

    state
        .upsert_member(
            board.nostr_pubkey_hex64(),
            &[CommunityRole::BoardAdmin],
            &[],
            false,
            "t-18-m1",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            neighbor.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-18-m2",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            shop_a.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-18-m3",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            shop_b.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            false,
            "t-18-m4",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            cashier_a.nostr_pubkey_hex64(),
            &[CommunityRole::CashierPos],
            &[],
            None,
            Some(shop_a.nostr_pubkey_hex64()),
            false,
            "t-18-m5",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            manager_a.nostr_pubkey_hex64(),
            &[CommunityRole::ShopManager],
            &[],
            None,
            Some(shop_a.nostr_pubkey_hex64()),
            false,
            "t-18-m6",
        )
        .await
        .unwrap();
    // Staff without delegated_shop_pubkey -> MUST fail closed with MerchantDelegationRevoked!
    state
        .upsert_member_full(
            rogue_staff.nostr_pubkey_hex64(),
            &[CommunityRole::CashierPos],
            &[],
            None,
            None,
            false,
            "t-18-m7",
        )
        .await
        .unwrap();

    let app = build_router(state.clone());

    // Bind live loopback TCP server with ConnectInfo to prove real wire HTTP behavior too!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let live_router = app.clone();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            live_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let valid_b11 = make_valid_bolt11_sats(12_500, 0x42);
    let valid_payload = serde_json::json!({
        "amount_sats": 12_500,
        "invoice": valid_b11,
        "ttl_seconds": 300,
        "shop_name": "Mama Grace Groceries",
        "fiat_currency": "KES",
        "fiat_major": 1450
    });
    let valid_bytes = serde_json::to_vec(&valid_payload).unwrap();

    // 1. Non-merchant Owner, BoardAdmin, and Neighbor receive 403 RELAY_MEMBERSHIP_DENIED!
    for (idx, non_merch) in [&owner, &board, &neighbor].iter().enumerate() {
        let auth = sign_nip98_relay(
            non_merch,
            "POST",
            "/api/v1/pos-display/sessions",
            Some(&valid_bytes),
            &format!("nm-{idx}"),
            clock.now_unix(),
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/pos-display/sessions")
                    .header("x-nostr-auth", auth)
                    .body(Body::from(valid_bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_pos_security_headers(resp.headers());
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["error_code"].as_str(), Some("RELAY_MEMBERSHIP_DENIED"));
    }

    // Staff with missing delegation fails with 403 MERCHANT_DELEGATION_REVOKED!
    let rogue_auth = sign_nip98_relay(
        &rogue_staff,
        "POST",
        "/api/v1/pos-display/sessions",
        Some(&valid_bytes),
        "rog-1",
        clock.now_unix(),
    );
    let rogue_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header("x-nostr-auth", rogue_auth)
                .body(Body::from(valid_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rogue_resp.status(), StatusCode::FORBIDDEN);
    assert_pos_security_headers(rogue_resp.headers());
    let rogue_json: Value =
        serde_json::from_slice(&rogue_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        rogue_json["error_code"].as_str(),
        Some("MERCHANT_DELEGATION_REVOKED")
    );

    // 2. Reject testnet `lntb`, regtest `lnbcrt`, amountless BOLT11, amount-mismatched BOLT11,
    //    invalid Spark URI, ttl > 300, and GPS/HTML in shop_name!
    let amountless_b11 = encode_deterministic_bolt11_for_nip57(
        None,
        1_700_900_000,
        600,
        &[0x11; 32],
        &[0x22; 32],
        &[0x33; 65],
    );
    let mismatched_b11 = make_valid_bolt11_sats(99_999, 0x55);
    let bad_bodies: Vec<(Value, &str)> = vec![
        (
            serde_json::json!({"amount_sats": 12_500, "invoice": "lntb125u1qqqqqqqqqqqqqqqqqqqqqqqqqq"}),
            "WALLET_INVOICE_MALFORMED",
        ),
        (
            serde_json::json!({"amount_sats": 12_500, "invoice": "lnbcrt125u1qqqqqqqqqqqqqqqqqqqqqqq"}),
            "WALLET_INVOICE_MALFORMED",
        ),
        (
            serde_json::json!({"amount_sats": 12_500, "invoice": amountless_b11}),
            "WALLET_INVOICE_MALFORMED",
        ),
        (
            serde_json::json!({"amount_sats": 12_500, "invoice": mismatched_b11}),
            "WALLET_PAYMENT_TARGET_MISMATCH",
        ),
        (
            serde_json::json!({"amount_sats": 12_500, "invoice": "spark:pay?amt=12500"}),
            "WALLET_INVOICE_MALFORMED",
        ),
        (
            serde_json::json!({"amount_sats": 12_500, "invoice": valid_b11, "ttl_seconds": 301}),
            "WALLET_INVOICE_MALFORMED",
        ),
        (
            serde_json::json!({"amount_sats": 12_500, "invoice": valid_b11, "shop_name": "<script>alert(1)</script>"}),
            "WALLET_INVOICE_MALFORMED",
        ),
    ];
    for (idx, (payload, expected_code)) in bad_bodies.iter().enumerate() {
        let bytes = serde_json::to_vec(payload).unwrap();
        let auth = sign_nip98_relay(
            &shop_a,
            "POST",
            "/api/v1/pos-display/sessions",
            Some(&bytes),
            &format!("bad-{idx}"),
            clock.now_unix(),
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/pos-display/sessions")
                    .header("x-nostr-auth", auth)
                    .body(Body::from(bytes))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "idx={idx}");
        assert_pos_security_headers(resp.headers());
        let json: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(json["error_code"].as_str(), Some(*expected_code));
    }

    // 3. Delegated `CashierPos` creates a valid mainnet BOLT11 session -> 201 Created!
    let csh_auth = sign_nip98_relay(
        &cashier_a,
        "POST",
        "/api/v1/pos-display/sessions",
        Some(&valid_bytes),
        "csh-create-1",
        clock.now_unix(),
    );
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header("x-nostr-auth", csh_auth.clone())
                .body(Body::from(valid_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    assert_pos_security_headers(create_resp.headers());
    let created_json: Value =
        serde_json::from_slice(&create_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let token_a = created_json["token"].as_str().unwrap().to_string();
    assert!(token_a.starts_with("pos_") && token_a.len() == 36);
    assert_eq!(created_json["status"].as_str(), Some("pending"));

    // Replaying exact same single-use NIP-98 auth fails with 401!
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header("x-nostr-auth", csh_auth)
                .body(Body::from(valid_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
    assert_pos_security_headers(replay_resp.headers());

    // 4. Live TCP loopback `GET /api/v1/pos-display/sessions/{token}` proves real wire headers & JSON!
    let mut tcp = TcpStream::connect(server_addr).await.unwrap();
    let req_wire = format!(
        "GET /api/v1/pos-display/sessions/{token_a} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(req_wire.as_bytes()).await.unwrap();
    let mut raw_resp = String::new();
    tcp.read_to_string(&mut raw_resp).await.unwrap();
    assert!(raw_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    let lower_wire = raw_resp.to_ascii_lowercase();
    assert!(lower_wire.contains("cache-control: no-store"));
    assert!(lower_wire.contains("referrer-policy: no-referrer"));
    assert!(!lower_wire.contains("access-control-allow-origin"));
    let body_part = raw_resp.split_once("\r\n\r\n").unwrap().1;
    let polled: Value = serde_json::from_str(body_part).unwrap();
    assert_eq!(polled["status"].as_str(), Some("pending"));
    assert_eq!(polled["amount_sats"].as_u64(), Some(12_500));
    assert_eq!(polled["fiat_major"].as_u64(), Some(1450));
    assert_eq!(polled["fiat_currency"].as_str(), Some("KES"));
    assert_eq!(polled["shop_name"].as_str(), Some("Mama Grace Groceries"));
    assert_eq!(polled["invoice"].as_str(), Some(valid_b11.as_str()));
    assert!(polled.get("creator_pubkey").is_none());
    assert!(polled.get("shop_pubkey").is_none());

    // 5. Cross-shop `POST .../settle` AND `DELETE` by Shop B return UNIFORM 404 (NEVER 403 oracle!),
    //    and leave Shop A's session completely untouched!
    let settle_path = format!("/api/v1/pos-display/sessions/{token_a}/settle");
    let del_path = format!("/api/v1/pos-display/sessions/{token_a}");
    let shop_b_settle_auth = sign_nip98_relay(
        &shop_b,
        "POST",
        &settle_path,
        Some(b""),
        "shb-settle-1",
        clock.now_unix(),
    );
    let cross_settle = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(&settle_path)
                .header("x-nostr-auth", shop_b_settle_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_settle.status(), StatusCode::NOT_FOUND);
    assert_pos_security_headers(cross_settle.headers());
    let cross_settle_body: Value =
        serde_json::from_slice(&cross_settle.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        cross_settle_body["error_code"].as_str(),
        Some("WALLET_INVOICE_EXPIRED")
    );

    let shop_b_del_auth = sign_nip98_relay(
        &shop_b,
        "DELETE",
        &del_path,
        None,
        "shb-del-1",
        clock.now_unix(),
    );
    let cross_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&del_path)
                .header("x-nostr-auth", shop_b_del_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_del.status(), StatusCode::NOT_FOUND);
    assert_pos_security_headers(cross_del.headers());
    assert_eq!(state.pos_display_session_count(), 1);

    // 6. Shop A Owner (`shop_pubkey`) settles Cashier A's session -> invoice cleared immediately!
    let owner_settle_auth = sign_nip98_relay(
        &shop_a,
        "POST",
        &settle_path,
        Some(b""),
        "sha-settle-1",
        clock.now_unix(),
    );
    let settled_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(&settle_path)
                .header("x-nostr-auth", owner_settle_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settled_resp.status(), StatusCode::OK);
    assert_pos_security_headers(settled_resp.headers());

    let after_settle_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&del_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_settle_get.status(), StatusCode::OK);
    let after_settle_json: Value = serde_json::from_slice(
        &after_settle_get
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(after_settle_json["status"].as_str(), Some("paid"));
    assert!(
        after_settle_json["invoice"].is_null(),
        "paid session MUST clear invoice immediately"
    );

    // After +15s grace, paid session auto-evicts -> uniform 404!
    clock.advance_seconds(15);
    let post_grace = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&del_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_grace.status(), StatusCode::NOT_FOUND);
    assert_eq!(state.pos_display_session_count(), 0);

    // 7. Immediate revocation of Cashier A causes uniform `404` on next `GET` & purges RAM!
    let spark_payload = serde_json::to_vec(&serde_json::json!({
        "amount_sats": 5_000,
        "invoice": "spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "shop_name": "Mama Grace Groceries"
    }))
    .unwrap();
    let csh_auth2 = sign_nip98_relay(
        &cashier_a,
        "POST",
        "/api/v1/pos-display/sessions",
        Some(&spark_payload),
        "csh-create-2",
        clock.now_unix(),
    );
    let create2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header("x-nostr-auth", csh_auth2)
                .body(Body::from(spark_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create2.status(), StatusCode::CREATED);
    let tok_cashier = serde_json::from_slice::<Value>(
        &create2.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Revoke Cashier A -> demote to Neighbor
    state
        .revoke_member_access_live(
            cashier_a.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            None,
            "t-18-rev-csh",
        )
        .await
        .unwrap();
    let revoked_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/pos-display/sessions/{tok_cashier}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_get.status(), StatusCode::NOT_FOUND);
    assert_pos_security_headers(revoked_get.headers());
    assert_eq!(state.pos_display_session_count(), 0);

    // 8. ShopManager creates session, Shop A owner is banned -> next `GET` returns uniform `404`!
    let mgr_auth = sign_nip98_relay(
        &manager_a,
        "POST",
        "/api/v1/pos-display/sessions",
        Some(&valid_bytes),
        "mgr-create-1",
        clock.now_unix(),
    );
    let mgr_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header("x-nostr-auth", mgr_auth)
                .body(Body::from(valid_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mgr_create.status(), StatusCode::CREATED);
    let tok_mgr = serde_json::from_slice::<Value>(
        &mgr_create.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Ban Shop A -> Manager's counter session immediately returns uniform 404!
    state
        .revoke_member_access_live(
            shop_a.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            true,
            None,
            "t-18-ban-shop",
        )
        .await
        .unwrap();
    let banned_shop_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/pos-display/sessions/{tok_mgr}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(banned_shop_get.status(), StatusCode::NOT_FOUND);
    assert_eq!(state.pos_display_session_count(), 0);

    // 9. `PosDisplayIpRateLimiter` (`120 req/min`, loopback-only rightmost XFF) + `DELETE` 204!
    let shb_auth = sign_nip98_relay(
        &shop_b,
        "POST",
        "/api/v1/pos-display/sessions",
        Some(&valid_bytes),
        "shb-create-1",
        clock.now_unix(),
    );
    let shb_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header("x-nostr-auth", shb_auth)
                .body(Body::from(valid_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shb_create.status(), StatusCode::CREATED);
    let tok_b = serde_json::from_slice::<Value>(
        &shb_create.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let loopback_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44_321);
    for i in 0..120usize {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/pos-display/sessions/{tok_b}"))
            .header(
                "x-forwarded-for",
                format!("198.51.100.{}, 203.0.113.77", i % 250),
            )
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(loopback_peer));
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "poll #{i} failed");
    }
    let mut req_121 = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/pos-display/sessions/{tok_b}"))
        .header("x-forwarded-for", "198.51.100.251, 203.0.113.77")
        .body(Body::empty())
        .unwrap();
    req_121.extensions_mut().insert(ConnectInfo(loopback_peer));
    let resp_121 = app.clone().oneshot(req_121).await.unwrap();
    assert_eq!(resp_121.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_pos_security_headers(resp_121.headers());

    // Owner DELETE removes session immediately (204 No Content)
    let shb_del_auth = sign_nip98_relay(
        &shop_b,
        "DELETE",
        &format!("/api/v1/pos-display/sessions/{tok_b}"),
        None,
        "shb-del-own",
        clock.now_unix(),
    );
    let shb_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/pos-display/sessions/{tok_b}"))
                .header("x-nostr-auth", shb_del_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shb_del.status(), StatusCode::NO_CONTENT);
    assert_pos_security_headers(shb_del.headers());
    assert_eq!(state.pos_display_session_count(), 0);

    server_task.abort();

    // 10. R3.3 Class 7 Redaction of `pos_<32hex>` tokens & forbidden POS display keys (`SEC-P4S6-SPEC-10`)!
    for key in ["pos_display_token", "pos_session_token", "pos_display_url"] {
        assert_eq!(
            classify_forbidden_key(key),
            Some(RedactionClass::InviteOrPosPairingCode),
            "expected InviteOrPosPairingCode for key {key}"
        );
    }
    let tok_upper = tok_b.to_ascii_uppercase();
    let leaked_samples = [
        tok_b.clone(),
        tok_upper,
        format!("https://kimbo.bitcoinbabies.org/?pos_display={tok_b}"),
        format!(r#"{{"token":"{tok_b}","status":"pending"}}"#),
    ];
    for leaked in &leaked_samples {
        let outcome = scrub_text_value(leaked);
        assert!(outcome.had_leak(), "expected redaction for {leaked}");
        assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
        assert!(outcome
            .matched_classes
            .contains(&RedactionClass::InviteOrPosPairingCode));

        let gate = RedactionGate::new();
        let mut ctx = BTreeMap::new();
        ctx.insert("detail".to_string(), leaked.clone());
        let err = gate
            .emit(StructuredTelemetryRecord {
                timestamp_unix: 1_700_960_000,
                level: TelemetryLevel::Error,
                module_boundary: "relay-server::ws_transport".to_string(),
                trace_id: "t-18-red".to_string(),
                error_code: None,
                build_commit_sha: "abc1234".to_string(),
                component: "pos-display".to_string(),
                sanitized_context: ctx,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
        assert!(gate.is_redaction_halt_tripped());
        assert!(gate.assert_zero_deny_list_leaks().is_ok());
    }
    // Normal prose must NOT false-positive
    for benign in ["position_0123456789abcdef0123456789abcdef", "pos_ok"] {
        assert!(!scrub_text_value(benign).had_leak());
    }
}

/// NEG-19 (Fase C — `ADR-0003` §4.1 #2 Rev-2 & `ADR-0006` §18):
/// Verifies:
/// - `SEC-FC-03`: All 5 Breez API key & proxy shared-secret markers are scrubbed at BOTH key and value level.
/// - `SEC-FC-08`: `validate_spark_lnurl_domain` rejects `breez.tips`, `*.breez.tips`, `.example`, `.test`,
///   `.invalid`, `example.{com,net,org}`, `\` and trailing `.` while accepting `getkijiji.com`.
/// - `SEC-FC-06`: `evaluate_payment_fee_guard` rejects unapproved L1 `None` cap, `> 20%` L1 fee ratio, and `estimated_fee > cap`.
/// - `SEC-FC-13`: `parse_bolt11_for_nip57_for_network` strictly separates Mainnet (`lnbc`) vs Regtest (`lnbcrt`).
#[test]
fn neg19_fase_c_redaction_lnurl_domain_fee_guard_and_nip57_network_isolation() {
    use adapter_wallet_spark::{
        evaluate_payment_fee_guard, validate_spark_lnurl_domain, PaymentQuoteRail,
    };
    use core_protocol_engine::nip57::{
        encode_deterministic_bolt11_for_nip57_for_network, parse_bolt11_for_nip57_for_network,
    };
    use core_types::{BitcoinNetwork, DEFAULT_FALLBACK_LNURL_DOMAIN, DEFAULT_PLATFORM_LNURL_DOMAIN};

    assert_eq!(DEFAULT_FALLBACK_LNURL_DOMAIN, "getkijiji.com");
    assert_eq!(DEFAULT_PLATFORM_LNURL_DOMAIN, "getkijiji.com");

    // 1. SEC-FC-03: Key + value redaction for all 5 Breez secret markers
    let markers = [
        "breez_api_key",
        "pca_breez_api_key",
        "breez_proxy_shared_secret",
        "x_breez_reverse_proxy_shared_secret",
        "x-breez-reverse-proxy-shared-secret",
    ];
    for m in markers {
        assert_eq!(
            classify_forbidden_key(m),
            Some(RedactionClass::NostrSecretOrPin),
            "expected Class 3 key classification for {m}"
        );
        let free_text = format!("header {m}: synthetic_secret_value_000");
        let outcome = scrub_text_value(&free_text);
        assert!(outcome.had_leak(), "expected value-level redaction for {m}");
        assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
    }

    // 2. SEC-FC-08: Hardened Spark lnurl_domain validator
    assert_eq!(
        validate_spark_lnurl_domain("getkijiji.com", "t-n19-dom-ok").unwrap(),
        "getkijiji.com"
    );
    for forbidden in [
        "breez.tips",
        "sub.breez.tips",
        "relay.kijiji.example",
        "foo.test",
        "bad.invalid",
        "example.com",
        "sub.example.org",
        "getkijiji.com.",
        "getkijiji.com\\evil",
        "127.0.0.1",
    ] {
        let err = validate_spark_lnurl_domain(forbidden, "t-n19-dom-bad").unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::WalletLnurlSsrfBlocked,
            "expected WalletLnurlSsrfBlocked for {forbidden}"
        );
    }

    // 3. SEC-FC-06: Fee cap & L1 >20% cooperative-exit fail-closed guards
    assert_eq!(
        evaluate_payment_fee_guard(
            PaymentQuoteRail::OnchainL1,
            10_000,
            500,
            50_000,
            None,
            false,
            "t-n19-l1-nocap"
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletFeeExceedsCap
    );
    assert_eq!(
        evaluate_payment_fee_guard(
            PaymentQuoteRail::OnchainL1,
            1_000,
            250,
            50_000,
            Some(400),
            false,
            "t-n19-l1-dust"
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletDustExitWarning
    );
    assert_eq!(
        evaluate_payment_fee_guard(
            PaymentQuoteRail::Lightning,
            1_000,
            60,
            50_000,
            Some(40),
            false,
            "t-n19-ln-cap"
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletFeeExceedsCap
    );

    // 4. SEC-FC-13: Network-aware NIP-57 BOLT11 strict separation (`lnbc` vs `lnbcrt`)
    let desc = [0x11u8; 32];
    let pay = [0x22u8; 32];
    let sig65 = [0x33u8; 65];
    let mainnet_inv = encode_deterministic_bolt11_for_nip57_for_network(
        BitcoinNetwork::Mainnet,
        Some(21_000),
        1_750_000_000,
        3_600,
        &pay,
        &desc,
        &sig65,
    );
    let regtest_inv = encode_deterministic_bolt11_for_nip57_for_network(
        BitcoinNetwork::Regtest,
        Some(21_000),
        1_750_000_000,
        3_600,
        &pay,
        &desc,
        &sig65,
    );
    assert!(parse_bolt11_for_nip57_for_network(&mainnet_inv, BitcoinNetwork::Mainnet, "t-n19-m").is_ok());
    assert!(parse_bolt11_for_nip57_for_network(&regtest_inv, BitcoinNetwork::Regtest, "t-n19-r").is_ok());
    assert!(parse_bolt11_for_nip57_for_network(&regtest_inv, BitcoinNetwork::Mainnet, "t-n19-cross1").is_err());
    assert!(parse_bolt11_for_nip57_for_network(&mainnet_inv, BitcoinNetwork::Regtest, "t-n19-cross2").is_err());
}
