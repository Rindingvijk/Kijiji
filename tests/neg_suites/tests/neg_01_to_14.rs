//! Deterministic Tier-1 Negative Security Verification Suites (`NEG-01` through `NEG-14`)
//! Plus Pillar R3.3 16-Class Neutral-Key Fuzz, `SEC-P3-01/02/05`, `SEC-P4S0-01`..`08`, `CR-S0-03/04`, `QA-S0-02/03/04`.
//! Runs 100% offline with zero wall-clock sleeps (`VirtualClock` + `SeededDeterministicRng`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_push_allowlist::{
    check_http_redirect_forbidden, validate_outbound_blind_wake_json, validate_resolved_dial_ip,
    validate_resolved_dial_ips, validate_unifiedpush_url,
};
use core_ports::{
    AiAssistantPort, AiAssistantRequest, ClockPort, EntropyPort, ExchangeRateSnapshot,
    LocalPersistencePort, MediaBlobPort, MediaScanVerdict, ModerationSafetyPort,
    PushNotificationPort, StructuredTelemetryRecord, TelemetryAndRedactionPort, TelemetryLevel,
    WalletPaymentPort,
};
use core_protocol_engine::{
    channel_acl::{check_channel_write, check_news_and_calendar_write, ChannelAclPolicy},
    classroom::{
        detect_upstream_lesson_update, evaluate_quiz_v1, validate_classroom_event,
        validate_homework_recipients, DripClockFloor,
    },
    commerce::{
        can_owner_override_staff_listing, check_merchant_payout_target_change,
        check_merchant_staff_operation, classify_rate_freshness, convert_sats_to_fiat_minor,
        evaluate_l1_withdraw_safety, format_chunked_l1_address, is_dust_exit_warning,
        requires_spend_pin, select_rate_with_divergence_guard, validate_l1_address_network,
        validate_nip99_marketplace_event, MerchantOperation,
    },
    directory_and_gps::{
        enforce_zero_gps_on_event, parse_and_validate_directory_card, validate_nip11_compliance,
    },
    moderation_and_blossom::{
        assert_class_b2_anonymous_descriptor, assert_reporter_blind_wire_json,
        check_homework_upload_quotas, check_tools_sandbox_bridge_call, compute_delete_token_hash,
        validate_tools_sandbox_url, verify_audit_chain, AuditLogEntry,
    },
    nip42::{
        validate_relay_boot_preflight, verify_client_nip42_relay_match, verify_nip42_auth_event,
        RelayBootConfig,
    },
    scope_firewall::{validate_encrypted_transport_version, validate_outbound_scope},
};
use core_redaction::{scrub_text_value, RedactionClass, RedactionGate, REDACTED_TOKEN};
use core_types::{
    AiContextRef, BitcoinNetwork, BoardPolicySummary, CircularEconomyNip11V1,
    CircularEconomyProfileV1, CommunityRole, DirectoryCard7Fields, ErrorCode, ListingType,
    MediaClass, Nip11Limitation, NostrEventEnvelope, PaymentStatus, QuizChoice, QuizQuestion,
    QuizSchemaV1, RateFreshnessBand, RelayScope, ReportCategory, WalletBackupState,
    HOMEWORK_AUDIO_MAX_BYTES, HOMEWORK_CLASS_B2_HARD_TTL_SECONDS,
    HOMEWORK_LEARNER_ACTIVE_CAP_BYTES, HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION,
    HOMEWORK_MAX_SUBMISSION_TOTAL_BYTES, HOMEWORK_PHOTO_MAX_BYTES,
    HOMEWORK_UPLOAD_RATE_CAP_PER_24H, MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS,
    MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS, NIP42_MAX_SKEW_SECONDS,
    PUSH_BURST_COALESCE_SECONDS, PUSH_TOKEN_TTL_SECONDS, REQUIRED_SUPPORTED_NIPS, SECONDS_PER_WEEK,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use test_doubles::{
    DeterministicMockWalletRail, InMemoryBlossomStore, InMemoryFakeRelay,
    InMemoryLocalPersistence, MockAiAssistantAdapter, MockModerationSafetyAdapter,
    MockPushBridgeAdapter, RelayServerFrame, SeededDeterministicRng, VirtualClock, WalletFaultMode,
};

fn mk_event(
    id: &str,
    pubkey: &str,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<&str>>,
    content: &str,
) -> NostrEventEnvelope {
    NostrEventEnvelope {
        id: id.to_string(),
        pubkey: pubkey.to_string(),
        created_at,
        kind,
        tags: tags
            .into_iter()
            .map(|t| t.into_iter().map(ToString::to_string).collect())
            .collect(),
        content: content.to_string(),
        sig: "00".repeat(64),
    }
}

#[test]
fn cr_s0_03_serde_wire_names_match_as_str_for_digit_variants() {
    let variants = [
        ErrorCode::ExchangeRateSuppressed24h,
        ErrorCode::RelayNip04Forbidden,
        ErrorCode::RelayNip11NonCompliant,
        ErrorCode::BlossomClassB2PlaintextBlocked,
    ];
    for code in variants {
        let serialized = serde_json::to_string(&code).unwrap();
        assert_eq!(serialized, format!("\"{}\"", code.as_str()));
    }
    assert_eq!(
        serde_json::to_string(&RateFreshnessBand::SuppressedSatsOnly24h).unwrap(),
        "\"SUPPRESSED_SATS_ONLY_24H\""
    );
}

#[test]
fn neg_01_dual_scope_nip70_firewall_and_nip04_ban() {
    let relay = InMemoryFakeRelay::new("wss://kibera.communities.example");
    let local_note = mk_event(
        "ev1",
        "alice",
        1_700_000_000,
        1,
        vec![vec!["-"], vec!["h", "general"]],
        "Local meetup at market",
    );

    // 1. LOCAL_COMMUNITY event targeting PublicRelayPool fails closed with 0 wire frames
    let err = relay
        .publish(
            RelayScope::LocalCommunity,
            RelayScope::PublicInternational,
            local_note,
            "t-neg01-a",
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RelayScopeLeakBlocked);
    assert!(relay.public_egress_frames().is_empty());

    // 2. LocalCommunity event missing NIP-70 ["-"] fails closed
    let missing_nip70 = mk_event("ev_no70", "alice", 1_700_000_000, 1, vec![], "Missing dash");
    assert_eq!(
        validate_outbound_scope(
            &missing_nip70,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            "t-neg01-no70"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    // 3. Clean public international note passes; community-only kind & private relay in kind:10002/kind:3 blocked
    let public_ok = mk_event("ev_pub", "alice", 1_700_000_000, 1, vec![], "Hello world!");
    assert!(relay
        .publish(
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            public_ok,
            "t-neg01-ok"
        )
        .is_ok());
    assert_eq!(relay.public_egress_frames().len(), 1);

    let leaky_nip65 = mk_event(
        "ev2",
        "alice",
        1_700_000_000,
        10002,
        vec![vec!["r", "wss://kibera.communities.example/"]],
        "",
    );
    assert_eq!(
        validate_outbound_scope(
            &leaky_nip65,
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            &["wss://kibera.communities.example"],
            "t-neg01-b",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    let leaky_kind3 = mk_event(
        "ev_k3",
        "alice",
        1_700_000_000,
        3,
        vec![],
        r#"{"wss://kibera.communities.example":{"read":true}}"#,
    );
    assert_eq!(
        validate_outbound_scope(
            &leaky_kind3,
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            &["wss://kibera.communities.example"],
            "t-neg01-k3",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    let roster_leak = mk_event("ev_roster", "alice", 1_700_000_000, 13534, vec![], "");
    assert_eq!(
        validate_outbound_scope(
            &roster_leak,
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            &[],
            "t-neg01-roster",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    // 4. Legacy NIP-04 kind:4 AND legacy NIP-04 NWC/NIP-46 unconditionally rejected
    let nip04 = mk_event("ev3", "alice", 1_700_000_000, 4, vec![vec!["-"]], "secret");
    assert_eq!(
        validate_outbound_scope(
            &nip04,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            "t-neg01-c",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayNip04Forbidden
    );
    assert_eq!(
        validate_encrypted_transport_version("nip04", "t-neg01-d")
            .unwrap_err()
            .code,
        ErrorCode::RelayNip04Forbidden
    );
    assert!(validate_encrypted_transport_version("nip44_v2", "t-neg01-e").is_ok());
}

#[test]
fn neg_02_nip42_auth_skew_overflow_replay_url_mismatch_and_fail_closed_boot() {
    let clock = VirtualClock::new(1_700_000_000);
    let url = "wss://kibera.communities.example";
    let challenge = "0123456789abcdef0123456789abcdef";

    // Exact boundaries +300s and -300s pass
    for delta in [NIP42_MAX_SKEW_SECONDS, -NIP42_MAX_SKEW_SECONDS] {
        let ok_auth = mk_event(
            "a1",
            "alice",
            clock.now_unix() + delta,
            22242,
            vec![vec!["relay", url], vec!["challenge", challenge]],
            "",
        );
        assert!(verify_nip42_auth_event(&ok_auth, url, challenge, false, clock.now_unix(), "t1").is_ok());
    }

    // Skew +301s, -301s, AND extreme overflow edge cases (i64::MIN, i64::MAX, wrapping bypass — `SEC-P4S0-02`)!
    for bad_ts in [
        clock.now_unix() + NIP42_MAX_SKEW_SECONDS + 1,
        clock.now_unix() - NIP42_MAX_SKEW_SECONDS - 1,
        i64::MIN,
        i64::MAX,
        i64::MIN.wrapping_add(clock.now_unix()),
    ] {
        let bad_auth = mk_event(
            "a_bad",
            "alice",
            bad_ts,
            22242,
            vec![vec!["relay", url], vec!["challenge", challenge]],
            "",
        );
        assert_eq!(
            verify_nip42_auth_event(&bad_auth, url, challenge, false, clock.now_unix(), "t2")
                .unwrap_err()
                .code,
            ErrorCode::RelayAuthChallengeFailed
        );
    }

    // Replayed challenge rejected
    let ok_auth = mk_event(
        "a_ok",
        "alice",
        clock.now_unix(),
        22242,
        vec![vec!["relay", url], vec!["challenge", challenge]],
        "",
    );
    assert_eq!(
        verify_nip42_auth_event(&ok_auth, url, challenge, true, clock.now_unix(), "t3")
            .unwrap_err()
            .code,
        ErrorCode::RelayAuthChallengeFailed
    );

    // Client refuses to sign mismatched relay URL
    assert_eq!(
        verify_client_nip42_relay_match(url, "wss://evil.example", "t4")
            .unwrap_err()
            .code,
        ErrorCode::SignerRelayUrlMismatch
    );

    // Unjoined member REQ & EVENT rejected
    let relay = InMemoryFakeRelay::new(url);
    assert_eq!(
        relay
            .subscribe("stranger", "sub1", Some("general"), "t5")
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );
    let stranger_ev = mk_event("se", "stranger", 100, 1, vec![vec!["-"], vec!["h", "general"]], "hi");
    assert_eq!(
        relay
            .publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, stranger_ev, "t5b")
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );

    // 7-point fail-closed boot preflight: valid passes, disabling any flag fails closed
    let good_boot = RelayBootConfig {
        require_relay_membership: true,
        nip42_enforce_read: true,
        nip42_enforce_write: true,
        reject_legacy_nip04: true,
        canonical_wss_url: url.to_string(),
        rate_limiter_enabled: true,
        owner_pubkey_hex64: "ab".repeat(32),
    };
    assert!(validate_relay_boot_preflight(&good_boot, "t6-ok").is_ok());

    let mut bad_boot = good_boot;
    bad_boot.nip42_enforce_read = false;
    assert_eq!(
        validate_relay_boot_preflight(&bad_boot, "t6-bad")
            .unwrap_err()
            .code,
        ErrorCode::RelayFailClosedMisconfigured
    );
}

#[test]
fn neg_03_anti_swap_plaintext_http_lnurl_and_fiat_rate_guards() {
    let clock = VirtualClock::new(1_700_000_000);
    let persistence = InMemoryLocalPersistence::new();
    let wallet = DeterministicMockWalletRail::new(WalletBackupState::Active, 50_000, &persistence);

    // 1. Plaintext http:// LNURL hard-blocked
    let err = wallet
        .execute_payment(
            "idem-http",
            "http://shop.example/.well-known/lnurlp/mama",
            1_000,
            Some("pin-ok"),
            clock.now_unix(),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::WalletPlaintextHttpLnurlBlocked);

    // 2. Swapped target, <=72h change, future-dated update (`SEC-P4S0-07`), and >72h happy path
    assert_eq!(
        check_merchant_payout_target_change(
            "https://shop.example/lnurlp/owner",
            "https://attacker.example/lnurlp/rogue",
            clock.now_unix() - 300_000,
            clock.now_unix(),
            "t-swap"
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletPaymentTargetMismatch
    );
    assert_eq!(
        check_merchant_payout_target_change(
            "https://shop.example/lnurlp/owner",
            "https://shop.example/lnurlp/owner",
            clock.now_unix() - MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS as i64,
            clock.now_unix(),
            "t-72h-exact"
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletPayoutTargetRecentlyChanged
    );
    assert_eq!(
        check_merchant_payout_target_change(
            "https://shop.example/lnurlp/owner",
            "https://shop.example/lnurlp/owner",
            clock.now_unix() + 60, // future-dated update (backward clock drift) fails safe!
            clock.now_unix(),
            "t-72h-future"
        )
        .unwrap_err()
        .code,
        ErrorCode::WalletPayoutTargetRecentlyChanged
    );
    assert!(check_merchant_payout_target_change(
        "https://shop.example/lnurlp/owner",
        "https://shop.example/lnurlp/owner",
        clock.now_unix() - MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS as i64 - 1,
        clock.now_unix(),
        "t-72h-ok"
    )
    .is_ok());

    // 3. Exchange rate bands & fixed-point math (`1000` x100 = 10.00 sats/KES => 5,000 sats = 500.00 KES = 50,000 minor)
    let snap = ExchangeRateSnapshot {
        currency_code: "KES".to_string(),
        sats_per_major_unit_x100: 1_000,
        fetched_at_unix: clock.now_unix(),
        divergence_guard_active: false,
    };
    let (minor, band) = convert_sats_to_fiat_minor(5_000, &snap, snap.fetched_at_unix + 3_600, "t-ok").unwrap();
    assert_eq!(minor, 50_000);
    assert_eq!(band, RateFreshnessBand::Fresh);
    assert_eq!(
        classify_rate_freshness(snap.fetched_at_unix, snap.fetched_at_unix + 3_601),
        RateFreshnessBand::StaleAmberWarn
    );
    assert_eq!(
        classify_rate_freshness(snap.fetched_at_unix, snap.fetched_at_unix + 86_400),
        RateFreshnessBand::StaleAmberWarn
    );
    assert_eq!(
        convert_sats_to_fiat_minor(5_000, &snap, snap.fetched_at_unix + 86_401, "t-24h")
            .unwrap_err()
            .code,
        ErrorCode::ExchangeRateSuppressed24h
    );

    // 4. Multi-source divergence guard (> 5% holds prior median; exact 5.0% accepted)
    assert_eq!(
        select_rate_with_divergence_guard(1_000, 1_050, 999, "t-5pct").unwrap(),
        1_025
    );
    let (code, held, _) = select_rate_with_divergence_guard(1_000, 1_051, 999, "t-5.1pct").unwrap_err();
    assert_eq!(code, ErrorCode::ExchangeRateDivergenceGuard);
    assert_eq!(held, 999);
}

#[test]
fn neg_04a_spoofed_classroom_raw_html_and_draft_isolation() {
    let trusted = ["educator_alice"];

    // Clean trusted lesson passes
    let clean = mk_event("l0", "educator_alice", 100, 30023, vec![vec!["d", "btc-101"]], "Sound money basics.");
    assert!(validate_classroom_event(&clean, &trusted, false, "t0").is_ok());

    // Spoofed non-allowlisted publisher rejected
    let spoofed = mk_event("l1", "impostor_bob", 100, 30023, vec![vec!["d", "btc-101"]], "Fake lesson");
    assert_eq!(
        validate_classroom_event(&spoofed, &trusted, false, "t1")
            .unwrap_err()
            .code,
        ErrorCode::ClassroomUntrustedEducator
    );

    // Draft kind:30024 isolated from learners
    let draft = mk_event("l2", "educator_alice", 100, 30024, vec![vec!["d", "week-4"]], "Embargoed draft");
    assert_eq!(
        validate_classroom_event(&draft, &trusted, false, "t2")
            .unwrap_err()
            .code,
        ErrorCode::ClassroomDraftLeakBlocked
    );
    assert!(validate_classroom_event(&draft, &trusted, true, "t2b").is_ok());

    // Raw HTML / SVG / javascript: / onerror= rejected
    for payload in [
        "Hello <script>alert(1)</script>",
        "Icon <svg onload=alert(1)>",
        "Click javascript:alert(1)",
        "<img src=x onerror=alert(1)>",
    ] {
        let xss = mk_event("l3", "educator_alice", 100, 30023, vec![vec!["d", "l1"]], payload);
        assert_eq!(
            validate_classroom_event(&xss, &trusted, false, "t3")
                .unwrap_err()
                .code,
            ErrorCode::ClassroomRawHtmlRejected
        );
    }
}

#[test]
fn neg_04b_and_neg_05_blossom_exif_pdf_class_b_and_zero_gps() {
    let clock = VirtualClock::new(1_700_000_000);
    let rng = SeededDeterministicRng::new(42);
    let blossom = InMemoryBlossomStore::new();
    blossom.admit_member("member_a");

    // 1. Disallowed SVG, active PDF (/JS, /AcroForm), bad audio magic, non-educator PDF rejected
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassA, b"<svg onload=alert(1)></svg>", "image/svg+xml", "educator_a", true, true, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassA, b"%PDF-1.7\n<< /OpenAction << /JS (evil) >> >>", "application/pdf", "educator_a", true, true, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassA, b"%PDF-1.7\n<< /AcroForm 1 0 R >>", "application/pdf", "educator_a", true, true, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassA, b"NOT_OGG_BYTES", "audio/ogg", "educator_a", true, true, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );
    assert!(blossom
        .upload_blob(MediaClass::ClassA, b"OggS\x00\x02opus-audio-frame", "audio/ogg", "educator_a", true, true, None, clock.now_unix())
        .is_ok());

    // Non-educator or non-classroom PDF rejected
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassA, b"%PDF-1.7\n%clean", "application/pdf", "neighbor_a", true, false, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );
    let pdf_desc = blossom
        .upload_blob(MediaClass::ClassA, b"%PDF-1.7\n%static-clean-page", "application/pdf", "educator_a", true, true, None, clock.now_unix())
        .unwrap();

    // 2. Hash mismatch & deny-list
    blossom.corrupt_stored_bytes_for_test(&pdf_desc.sha256);
    assert_eq!(
        blossom.fetch_blob(&pdf_desc.sha256, MediaClass::ClassA, None).unwrap_err().code,
        ErrorCode::BlossomHashMismatch
    );
    blossom.purge_and_denylist(&pdf_desc.sha256).unwrap();
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassA, b"%PDF-1.7\n%static-clean-page", "application/pdf", "educator_a", true, true, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomHashDenylisted
    );

    // 3. EXIF JPEG rejected (`NEG-05`); Class B-1 unauthenticated GET denied EVEN if caller claims ClassA (`QA-S0-03`)!
    let mut dirty_jpg = b"\xFF\xD8\xFF\xE1\x00\x16Exif\0\0GPSLatitude".to_vec();
    dirty_jpg.extend_from_slice(b"pixeldata");
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassB1, &dirty_jpg, "image/jpeg", "member_a", false, false, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );
    let b1_desc = blossom
        .upload_blob(MediaClass::ClassB1, b"\xFF\xD8\xFF\xDBcleanpixels", "image/jpeg", "member_a", false, false, None, clock.now_unix())
        .unwrap();
    assert_eq!(
        blossom.fetch_blob(&b1_desc.sha256, MediaClass::ClassA, None).unwrap_err().code,
        ErrorCode::RelayMembershipDenied
    );
    assert!(blossom.fetch_blob(&b1_desc.sha256, MediaClass::ClassB1, Some("member_a")).is_ok());
    assert_eq!(
        blossom.request_bud04_mirror(&b1_desc.sha256, "t-mirror").unwrap_err().code,
        ErrorCode::BlossomPrivateMirrorBlocked
    );

    // 4. Class B-2 plaintext blocked (`QA-S0-04`), anonymous descriptor, BUD-04 mirror block, delete_token_hash, 90d TTL
    assert_eq!(
        blossom
            .upload_blob(MediaClass::ClassB2, b"\xFF\xD8\xFFplainjpg", "application/octet-stream", "learner", true, false, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::BlossomClassB2PlaintextBlocked
    );
    let token = rng.random_32_bytes();
    let wrong_token = rng.random_32_bytes();
    let token_hash = compute_delete_token_hash(&token);
    let b2_desc = blossom
        .upload_blob(MediaClass::ClassB2, b"opaque-nip44-aead-ciphertext-blob", "application/octet-stream", "learner_pk", true, false, Some(&token_hash), clock.now_unix())
        .unwrap();
    assert!(b2_desc.uploader_pubkey.is_none());
    assert!(assert_class_b2_anonymous_descriptor(&b2_desc, "t-b2-anon").is_ok());
    assert_eq!(
        blossom.request_bud04_mirror(&b2_desc.sha256, "t-b2-mirror").unwrap_err().code,
        ErrorCode::BlossomPrivateMirrorBlocked
    );
    assert_eq!(
        blossom.delete_class_b2_with_token(&b2_desc.sha256, &wrong_token).unwrap_err().code,
        ErrorCode::BlossomDeleteTokenInvalid
    );
    assert!(blossom.delete_class_b2_with_token(&b2_desc.sha256, &token).is_ok());
    assert!(!blossom.has_blob(&b2_desc.sha256));

    // 90-day server hard-TTL GC
    let b2_ttl = blossom
        .upload_blob(MediaClass::ClassB2, b"second-ciphertext-blob", "application/octet-stream", "learner_pk", true, false, Some(&token_hash), clock.now_unix())
        .unwrap();
    assert_eq!(blossom.run_class_b2_hard_ttl_gc(clock.now_unix() + HOMEWORK_CLASS_B2_HARD_TTL_SECONDS as i64 - 1), 0);
    assert_eq!(blossom.run_class_b2_hard_ttl_gc(clock.now_unix() + HOMEWORK_CLASS_B2_HARD_TTL_SECONDS as i64), 1);
    assert!(!blossom.has_blob(&b2_ttl.sha256));

    // All 5 canonical Homework quotas (`SEC-P3-01` + `QA-S0-04`)
    assert!(check_homework_upload_quotas(false, 1_000, 1, 1_000, 0, 0, "t-hq-ok").is_ok());
    assert_eq!(check_homework_upload_quotas(false, HOMEWORK_PHOTO_MAX_BYTES + 1, 1, 100, 0, 0, "t-hq1").unwrap_err().code, ErrorCode::BlossomQuotaExceeded);
    assert_eq!(check_homework_upload_quotas(true, HOMEWORK_AUDIO_MAX_BYTES + 1, 1, 100, 0, 0, "t-hq2").unwrap_err().code, ErrorCode::BlossomQuotaExceeded);
    assert_eq!(check_homework_upload_quotas(false, 1_000, HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION + 1, 3_000, 0, 0, "t-hq3").unwrap_err().code, ErrorCode::BlossomQuotaExceeded);
    assert_eq!(check_homework_upload_quotas(false, 1_000, 2, HOMEWORK_MAX_SUBMISSION_TOTAL_BYTES + 1, 0, 0, "t-hq4").unwrap_err().code, ErrorCode::BlossomQuotaExceeded);
    assert_eq!(check_homework_upload_quotas(false, 1_000, 1, 1_000, HOMEWORK_LEARNER_ACTIVE_CAP_BYTES, 0, "t-hq5").unwrap_err().code, ErrorCode::BlossomQuotaExceeded);
    assert_eq!(check_homework_upload_quotas(false, 1_000, 1, 1_000, 0, HOMEWORK_UPLOAD_RATE_CAP_PER_24H, "t-hq6").unwrap_err().code, ErrorCode::BlossomQuotaExceeded);

    // Fail-safe FF_INT06_STRICT_QUARANTINE
    blossom.set_strict_quarantine(true);
    let q_desc = blossom
        .upload_blob(MediaClass::ClassB1, b"\xFF\xD8\xFF\xDBquarantined", "image/jpeg", "member_a", false, false, None, clock.now_unix())
        .unwrap();
    assert_eq!(blossom.fetch_blob(&q_desc.sha256, MediaClass::ClassB1, Some("member_a")).unwrap_err().code, ErrorCode::ModerationScanQuarantined);

    // Zero-GPS & 7-Field Directory PII checks
    let valid_dir = r#"{"name":"Kibera","welcome_summary":"Local circle","approx_member_count":50,"verified_merchant_count":5,"supported_languages":["en"],"local_currency":"KES"}"#;
    assert!(parse_and_validate_directory_card(valid_dir, "t-dir-ok").is_ok());
    let pii_dir = r#"{"name":"Kibera","welcome_summary":"Hi","approx_member_count":50,"verified_merchant_count":5,"supported_languages":["en"],"local_currency":"KES","member_pubkeys":["abc"]}"#;
    assert_eq!(parse_and_validate_directory_card(pii_dir, "t-dir-pii").unwrap_err().code, ErrorCode::DirectoryPiiSchemaViolation);
    let gps_dir = r#"{"name":"Kibera","welcome_summary":"Hi","approx_member_count":50,"verified_merchant_count":5,"supported_languages":["en"],"local_currency":"KES","lat":-1.3127,"lon":36.7885}"#;
    assert_eq!(parse_and_validate_directory_card(gps_dir, "t-gps1").unwrap_err().code, ErrorCode::ZeroGpsViolation);
    let nip52_geo = mk_event("cal1", "owner_a", 100, 31923, vec![vec!["-"], vec!["g", "kzf0"], vec!["location", "https://maps.google.com/?q=-1.31,36.78"]], "Meetup");
    assert_eq!(enforce_zero_gps_on_event(&nip52_geo, "t-gps2").unwrap_err().code, ErrorCode::ZeroGpsViolation);
}

#[test]
fn neg_06_and_neg_08_merchant_staff_isolation_and_owner_override() {
    let clock = VirtualClock::new(1_700_000_000);
    assert!(check_merchant_staff_operation(CommunityRole::CashierPos, true, MerchantOperation::GeneratePosInvoice, "t1").is_ok());
    assert_eq!(check_merchant_staff_operation(CommunityRole::CashierPos, true, MerchantOperation::SpendTreasury, "t2").unwrap_err().code, ErrorCode::MerchantPosSpendForbidden);
    assert_eq!(check_merchant_staff_operation(CommunityRole::CashierPos, true, MerchantOperation::EditPayoutTarget, "t3").unwrap_err().code, ErrorCode::MerchantPosPayoutEditForbidden);
    assert_eq!(check_merchant_staff_operation(CommunityRole::CashierPos, true, MerchantOperation::PublishDiscount, "t4").unwrap_err().code, ErrorCode::MerchantPosDiscountForbidden);

    assert_eq!(check_merchant_staff_operation(CommunityRole::ShopManager, true, MerchantOperation::SpendTreasury, "t5").unwrap_err().code, ErrorCode::MerchantManagerSpendForbidden);
    assert_eq!(check_merchant_staff_operation(CommunityRole::ShopManager, true, MerchantOperation::ManageStaff, "t6").unwrap_err().code, ErrorCode::MerchantManagerStaffMgmtForbidden);

    // Positive delegated shop_manager discount with matching Owner-pinned target passes
    let ok_mgr_discount = mk_event(
        "d_ok",
        "manager_pk",
        clock.now_unix(),
        30402,
        vec![
            vec!["-"],
            vec!["listing_type", "verified_merchant_discount"],
            vec!["shop", "shop_owner_pk"],
            vec!["delegation_ref", "del_evt_1"],
            vec!["expiration", "1700086400"],
            vec!["payout_target", "https://shop.example/lnurlp/owner"],
        ],
        "15% off bananas",
    );
    assert_eq!(
        validate_nip99_marketplace_event(&ok_mgr_discount, &[CommunityRole::ShopManager], Some("https://shop.example/lnurlp/owner"), true, 0, 0, false, clock.now_unix(), "t-mgr-ok").unwrap(),
        ListingType::VerifiedMerchantDiscount
    );

    // SEC-P4S0-07: shop_manager with owner_pinned_payout_target == None fails closed!
    assert_eq!(
        validate_nip99_marketplace_event(&ok_mgr_discount, &[CommunityRole::ShopManager], None, true, 0, 0, false, clock.now_unix(), "t-mgr-none")
            .unwrap_err()
            .code,
        ErrorCode::MerchantManagerPayoutEditForbidden
    );

    // Duplicate payout_target tag fails closed (`SEC-P4S0-07`)
    let dup_target = mk_event(
        "d_dup",
        "manager_pk",
        clock.now_unix(),
        30402,
        vec![
            vec!["-"],
            vec!["listing_type", "verified_merchant_discount"],
            vec!["shop", "shop_owner_pk"],
            vec!["delegation_ref", "del_evt_1"],
            vec!["expiration", "1700086400"],
            vec!["payout_target", "https://shop.example/lnurlp/owner"],
            vec!["payout_target", "https://rogue.example/lnurlp/steal"],
        ],
        "Dup target",
    );
    assert_eq!(
        validate_nip99_marketplace_event(&dup_target, &[CommunityRole::ShopManager], Some("https://shop.example/lnurlp/owner"), true, 0, 0, false, clock.now_unix(), "t-dup-target")
            .unwrap_err()
            .code,
        ErrorCode::MerchantManagerPayoutEditForbidden
    );

    // Defense-in-depth (`SEC-P2-004`) + Owner override + Cashier NIP-99 block + revocation
    let rogue_discount = mk_event(
        "d1",
        "manager_pk",
        clock.now_unix(),
        30402,
        vec![
            vec!["-"],
            vec!["listing_type", "verified_merchant_discount"],
            vec!["shop", "shop_owner_pk"],
            vec!["delegation_ref", "del_evt_1"],
            vec!["expiration", "1700086400"],
            vec!["payout_target", "https://rogue-manager.example/lnurlp/steal"],
        ],
        "20% off",
    );
    assert_eq!(
        validate_nip99_marketplace_event(&rogue_discount, &[CommunityRole::ShopManager], Some("https://shop.example/lnurlp/owner"), true, 0, 0, false, clock.now_unix(), "t-sec-p2-004")
            .unwrap_err()
            .code,
        ErrorCode::MerchantManagerPayoutEditForbidden
    );
    assert_eq!(
        validate_nip99_marketplace_event(&ok_mgr_discount, &[CommunityRole::CashierPos], Some("https://shop.example/lnurlp/owner"), true, 0, 0, false, clock.now_unix(), "t-cashier-nip99")
            .unwrap_err()
            .code,
        ErrorCode::MerchantPosDiscountForbidden
    );
    assert!(can_owner_override_staff_listing("shop_owner_pk", &rogue_discount));
    assert!(!can_owner_override_staff_listing("other_shop_pk", &rogue_discount));
    assert_eq!(
        check_merchant_staff_operation(CommunityRole::ShopManager, false, MerchantOperation::PublishDiscount, "t-revoked")
            .unwrap_err()
            .code,
        ErrorCode::MerchantDelegationRevoked
    );
}

#[test]
fn neg_07_pending_verification_crash_restart_fail_and_duplicate_guard() {
    let clock = VirtualClock::new(1_700_000_000);
    let persistence = InMemoryLocalPersistence::new();
    let wallet = DeterministicMockWalletRail::new(WalletBackupState::Active, 10_000, &persistence);
    wallet.set_fault_mode(WalletFaultMode::MidFlightDropThenSettle);

    let pending = wallet.execute_payment("idem-1", "mama_grace", 2_500, Some("pin"), clock.now_unix()).unwrap();
    assert_eq!(pending.status, PaymentStatus::PendingVerification);
    assert_eq!(wallet.balance_sats(), 10_000);

    // Same idempotency_key returns existing record cleanly; different key within 120s triggers duplicate guard
    let retry_same = wallet.execute_payment("idem-1", "mama_grace", 2_500, Some("pin"), clock.now_unix() + 10).unwrap();
    assert_eq!(retry_same.status, PaymentStatus::PendingVerification);
    assert_eq!(
        wallet.execute_payment("idem-2", "mama_grace", 2_500, Some("pin"), clock.now_unix() + 120).unwrap_err().code,
        ErrorCode::WalletDuplicatePaymentGuard
    );

    // Cold restart -> reconcile settles ONCE
    let restarted_store = persistence.reload_from_snapshot();
    assert!(restarted_store.assert_zero_secret_bytes("t-zero-sec").is_ok());
    let restarted_wallet = DeterministicMockWalletRail::new(WalletBackupState::Active, 10_000, &restarted_store);
    assert_eq!(restarted_wallet.reconcile_pending_payment("idem-1").unwrap().status, PaymentStatus::Settled);
    assert_eq!(restarted_wallet.balance_sats(), 7_500);
    assert_eq!(restarted_wallet.reconcile_pending_payment("idem-1").unwrap().status, PaymentStatus::Settled);
    assert_eq!(restarted_wallet.balance_sats(), 7_500);

    // MidFlightDropThenFail reconciles to DefinitelyFailed with balance unchanged (`QA-S0-04`)
    restarted_wallet.set_fault_mode(WalletFaultMode::MidFlightDropThenFail);
    let fail_p = restarted_wallet.execute_payment("idem-fail", "mama_grace", 2_500, Some("pin"), clock.now_unix() + 121).unwrap();
    assert_eq!(fail_p.status, PaymentStatus::PendingVerification);
    let failed = restarted_wallet.reconcile_pending_payment("idem-fail").unwrap();
    assert_eq!(failed.status, PaymentStatus::DefinitelyFailed);
    assert_eq!(restarted_wallet.balance_sats(), 7_500);

    // Binary-safe Forbidden-Storage Secret Spy catches embedded nsec inside non-UTF-8 blob (`QA-S0-03`)
    let mut bad_blob = vec![0xff, 0xfe, 0x00];
    bad_blob.extend_from_slice(b"nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222");
    restarted_store.put("cache", "corrupt", bad_blob).unwrap();
    assert_eq!(
        restarted_store.assert_zero_secret_bytes("t-bin-sec").unwrap_err().code,
        ErrorCode::TelemetryRedactionBreach
    );
}

#[test]
fn neg_09_decision_a2_hard_backup_gate_pin_cap_and_l1_dust_prefix_checks() {
    let clock = VirtualClock::new(1_700_000_000);
    let persistence = InMemoryLocalPersistence::new();
    let locked_wallet = DeterministicMockWalletRail::new(WalletBackupState::LockedUnbacked, 0, &persistence);

    assert_eq!(locked_wallet.create_receive_invoice(1_000, clock.now_unix()).unwrap_err().code, ErrorCode::WalletBackupRequired);
    assert_eq!(locked_wallet.execute_payment("idem-a2", "shop", 1_000, Some("pin"), clock.now_unix()).unwrap_err().code, ErrorCode::WalletBackupRequired);

    // Quick-Zap Spend PIN policy (`QA-S0-04`)
    assert!(!requires_spend_pin(1_000, true, false, None));
    assert!(requires_spend_pin(1_001, true, false, None));
    assert!(requires_spend_pin(500, false, false, None));
    assert!(requires_spend_pin(500, true, true, None));
    assert!(requires_spend_pin(100, true, false, Some(0)));

    // Dust-exit warning & L1 validation
    assert!(!is_dust_exit_warning(10_000, 2_000));
    assert!(is_dust_exit_warning(10_000, 2_001));
    assert!(is_dust_exit_warning(1_000, 500));

    assert_eq!(
        validate_l1_address_network("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", BitcoinNetwork::Mainnet, "t-l1").unwrap_err().code,
        ErrorCode::WalletOnchainAddressInvalid
    );
    let mainnet_addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    assert!(validate_l1_address_network(mainnet_addr, BitcoinNetwork::Mainnet, "t-l1-ok").is_ok());
    assert_eq!(format_chunked_l1_address(mainnet_addr), "bc1q w508 d6qe jxtd g4y5 r3za rvar y0c5 xw7k v8f3 t4");

    assert_eq!(evaluate_l1_withdraw_safety(10_000, 545, 500, true, "t-dust").unwrap_err().code, ErrorCode::WalletOnchainDustBelowMin);
    assert_eq!(evaluate_l1_withdraw_safety(10_000, 2_000, 500, false, "t-pin").unwrap_err().code, ErrorCode::PinLockedCooldown);
    assert_eq!(evaluate_l1_withdraw_safety(1_000, 900, 500, true, "t-bal").unwrap_err().code, ErrorCode::WalletInsufficientBalance);
    assert!(!evaluate_l1_withdraw_safety(10_000, 546, 500, true, "t-ok").unwrap());
}

#[test]
fn neg_10_federated_classroom_upstream_translation_alert() {
    let canonical_v2 = mk_event("canon_id_v2", "canon_educator_pk", 1_700_005_000, 30023, vec![vec!["d", "safe-seed-backups"]], "v2");
    let swahili_stale = mk_event(
        "sw_id_v1",
        "local_educator_pk",
        1_700_001_000,
        30023,
        vec![
            vec!["d", "safe-seed-backups-sw"],
            vec!["l", "sw", "ISO-639-1"],
            vec!["a", "30023:canon_educator_pk:safe-seed-backups"],
            vec!["upstream_event_id", "canon_id_v1"],
            vec!["upstream_created_at", "1700000000"],
        ],
        "Tafsiri ya Kiswahili",
    );
    let swahili_fresh = mk_event(
        "sw_id_v2",
        "local_educator_pk",
        1_700_006_000,
        30023,
        vec![
            vec!["d", "safe-seed-backups-sw"],
            vec!["a", "30023:canon_educator_pk:safe-seed-backups"],
            vec!["upstream_event_id", "canon_id_v2"],
            vec!["upstream_created_at", "1700005000"],
        ],
        "Tafsiri mpya",
    );
    assert!(detect_upstream_lesson_update(&canonical_v2, &swahili_stale, "t-neg10").unwrap());
    assert!(!detect_upstream_lesson_update(&canonical_v2, &swahili_fresh, "t-neg10-fresh").unwrap());
}

#[test]
fn neg_11_nip99_quotas_nip11_compliance_migrating_and_tombstone_non_resurrection() {
    let clock = VirtualClock::new(1_700_000_000);
    let deal = mk_event(
        "deal1",
        "merchant_pk",
        clock.now_unix(),
        30402,
        vec![
            vec!["-"],
            vec!["listing_type", "verified_merchant_discount"],
            vec!["expiration", "1700086400"],
            vec!["payout_target", "https://shop.example/lnurlp/m"],
        ],
        "10% off",
    );
    assert_eq!(validate_nip99_marketplace_event(&deal, &[CommunityRole::Neighbor], None, true, 0, 0, false, clock.now_unix(), "t1").unwrap_err().code, ErrorCode::RelayMembershipDenied);
    assert_eq!(validate_nip99_marketplace_event(&deal, &[CommunityRole::VerifiedMerchant], Some("https://shop.example/lnurlp/m"), true, 3, 0, false, clock.now_unix(), "t2").unwrap_err().code, ErrorCode::RelayRateLimited);
    // 2nd Townsquare promo broadcast in 24h rejected (`QA-S0-04`)
    assert_eq!(validate_nip99_marketplace_event(&deal, &[CommunityRole::VerifiedMerchant], Some("https://shop.example/lnurlp/m"), true, 0, 1, true, clock.now_unix(), "t2b").unwrap_err().code, ErrorCode::RelayRateLimited);

    let over_30d_exp = (clock.now_unix() + MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS as i64 + 1).to_string();
    let bad_exp = mk_event("deal2", "merchant_pk", clock.now_unix(), 30402, vec![vec!["-"], vec!["listing_type", "verified_merchant_discount"], vec!["expiration", &over_30d_exp], vec!["payout_target", "https://shop.example/lnurlp/m"]], "Too long");
    assert_eq!(validate_nip99_marketplace_event(&bad_exp, &[CommunityRole::VerifiedMerchant], Some("https://shop.example/lnurlp/m"), true, 0, 0, false, clock.now_unix(), "t3").unwrap_err().code, ErrorCode::MarketplaceExpiryOutOfBounds);

    let p2p = mk_event("p2p1", "neighbor_pk", clock.now_unix(), 30402, vec![vec!["-"], vec!["listing_type", "member_p2p"]], "Used bicycle");
    assert_eq!(validate_nip99_marketplace_event(&p2p, &[CommunityRole::Neighbor], None, false, 0, 0, false, clock.now_unix(), "t-p2p").unwrap(), ListingType::MemberP2p);

    // NIP-11 compliance positive + negative tests (`QA-S0-04`)
    let mut nip11 = CircularEconomyNip11V1 {
        supported_nips: REQUIRED_SUPPORTED_NIPS.to_vec(),
        limitation: Nip11Limitation { auth_required: true, restricted_writes: true },
        circular_economy_profile: CircularEconomyProfileV1 {
            version: "1.0".to_string(),
            relay_auth_mode: "closed_nip42_req_event".to_string(),
            nip42_max_skew_seconds: NIP42_MAX_SKEW_SECONDS,
            admission_modes: vec!["invite_qr".to_string(), "wot_vouch".to_string()],
            blossom_url: "https://media.kibera.example".to_string(),
            blossom_private_class: "hybrid_b1_b2".to_string(),
            steward_report_delivery: "multi_steward_fanout_nip59".to_string(),
            directory_card: DirectoryCard7Fields {
                name: "Kibera Neighbors".to_string(),
                welcome_summary: "Daily sats for local merchants".to_string(),
                approx_member_count: 420,
                verified_merchant_count: 34,
                supported_languages: vec!["en".to_string(), "sw".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            board_policy_summary: BoardPolicySummary {
                merchant_max_active_discounts: 3,
                merchant_broadcast_max_per_24h: 1,
                merchant_discount_max_expiry_seconds: MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS,
            },
            lnurl_profile: None,
        },
    };
    assert!(validate_nip11_compliance(&nip11, "t-nip11").is_ok());

    nip11.limitation.auth_required = false;
    assert_eq!(validate_nip11_compliance(&nip11, "t-n1").unwrap_err().code, ErrorCode::RelayNip11NonCompliant);
    nip11.limitation.auth_required = true;
    nip11.circular_economy_profile.blossom_url = "http://insecure.example".to_string();
    assert_eq!(validate_nip11_compliance(&nip11, "t-n2").unwrap_err().code, ErrorCode::BlossomOriginInsecure);
    nip11.circular_economy_profile.blossom_url = "https://media.kibera.example".to_string();
    nip11.circular_economy_profile.admission_modes = vec!["gps_geofence".to_string()];
    assert_eq!(validate_nip11_compliance(&nip11, "t-n3").unwrap_err().code, ErrorCode::ZeroGpsViolation);

    // RELAY_MIGRATING + Immutable Backup Tombstone Non-Resurrection
    let relay = InMemoryFakeRelay::new("wss://kibera.communities.example");
    relay.set_member_roles("alice", vec![CommunityRole::Neighbor], ChannelAclPolicy::default());
    let ev_bad = mk_event("ev_purged", "alice", 100, 1, vec![vec!["-"], vec!["h", "general"]], "bad");
    let ev_good = mk_event("ev_good", "alice", 101, 1, vec![vec!["-"], vec!["h", "general"]], "good");
    relay.publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, ev_bad.clone(), "t-p1").unwrap();
    relay.publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, ev_good.clone(), "t-p2").unwrap();
    relay.purge_and_tombstone_event("ev_purged");
    relay.restore_backup_events(vec![ev_bad, ev_good]);
    assert_eq!(relay.stored_community_events().into_iter().map(|e| e.id).collect::<Vec<_>>(), vec!["ev_good".to_string()]);

    relay.set_migrating_read_only(true);
    let ev_during_mig = mk_event("ev_m", "alice", 102, 1, vec![vec!["-"], vec!["h", "general"]], "draft");
    assert_eq!(relay.publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, ev_during_mig, "t-mig").unwrap_err().code, ErrorCode::RelayMigrating);
}

#[test]
fn neg_12_multi_steward_report_audit_chain_push_ssrf_and_16_class_r33_fuzz() {
    let clock = VirtualClock::new(1_700_000_000);
    let rng = SeededDeterministicRng::new(99);

    // 1. Multi-Steward Fan-Out, Forward Secrecy, Double-Ephemeral Zero-Leak & Virtual-Hour Rate Reset
    let mod_adapter = MockModerationSafetyAdapter::new(&rng);
    assert_eq!(assert_reporter_blind_wire_json("{}", "", "t-empty").unwrap_err().code, ErrorCode::TelemetryRedactionBreach);
    let stewards_v1 = vec!["steward_a".to_string(), "steward_b".to_string()];
    let report = mod_adapter.submit_confidential_report("reporter_real_pk_secret", &stewards_v1, ReportCategory::ScamPayment, "ev_scam_1", clock.now_unix()).unwrap();
    assert!(report.category.is_p0_urgent());
    assert_eq!(report.gift_wrap_recipient_pubkeys.len(), 2);
    assert!(!report.raw_wire_json.contains("reporter_real_pk_secret"));

    let stewards_v2 = vec!["steward_a".to_string()];
    let report2 = mod_adapter.submit_confidential_report("reporter_real_pk_secret", &stewards_v2, ReportCategory::IllegalCsam, "ev_csam_1", clock.now_unix()).unwrap();
    assert_eq!(report2.gift_wrap_recipient_pubkeys, vec!["steward_a".to_string()]);

    for i in 0..3 {
        mod_adapter.submit_confidential_report("reporter_real_pk_secret", &stewards_v2, ReportCategory::Spam, &format!("ev_{i}"), clock.now_unix()).unwrap();
    }
    assert_eq!(mod_adapter.submit_confidential_report("reporter_real_pk_secret", &stewards_v2, ReportCategory::Spam, "ev_6th", clock.now_unix()).unwrap_err().code, ErrorCode::RelayRateLimited);
    // Advancing VirtualClock +3600s resets hourly bucket cleanly (`QA-S0-03`)
    assert!(mod_adapter.submit_confidential_report("reporter_real_pk_secret", &stewards_v2, ReportCategory::Spam, "ev_next_hr", clock.now_unix() + 3600).is_ok());

    mod_adapter.set_scan_verdict(MediaScanVerdict::MatchBlocked);
    assert_eq!(mod_adapter.scan_blob("abc", MediaClass::ClassB1).unwrap(), MediaScanVerdict::MatchBlocked);

    // 2. SHA-256 Hash-Chained Audit Log tamper detection
    let e0 = AuditLogEntry::create(0, "GENESIS", "steward_a", "hide_event", "ev1", "spam", 100);
    let mut e1 = AuditLogEntry::create(1, &e0.entry_hash, "steward_a", "ban_member", "mallory", "scam", 200);
    assert!(verify_audit_chain(&[e0.clone(), e1.clone()], "t-aud-ok").is_ok());
    e1.reason_code = "tampered".to_string();
    assert_eq!(verify_audit_chain(&[e0, e1], "t-aud-bad").unwrap_err().code, ErrorCode::ModerationAuditChainBroken);

    // 3. Blind Push 3-Field Allowlist, Redirect Block & Hardened UnifiedPush SSRF (`SEC-P3-02` + `SEC-P4S0-05`)
    assert_eq!(validate_outbound_blind_wake_json(r#"{"type":"wake","wake_id":"abc","issued_at_bucket":1700000040,"community_hash":"leak"}"#, "t-p1").unwrap_err().code, ErrorCode::PushPayloadPiiViolation);
    assert_eq!(validate_outbound_blind_wake_json(r#"{"type":"wake","wake_id":"bad id!","issued_at_bucket":1700000040}"#, "t-p2").unwrap_err().code, ErrorCode::PushPayloadPiiViolation);
    assert_eq!(check_http_redirect_forbidden(302, "t-redir").unwrap_err().code, ErrorCode::PushSsrfBlocked);

    for bad_url in [
        "http://ntfy.example/topic",
        "https://ntfy.example:8443/topic",
        "https://169.254.169.254?x=1",
        "https://127.0.0.1#frag",
        "https://169.254.169.254\\path",
        "https://localhost./topic",
        "https://user@ntfy.example/topic",
    ] {
        assert_eq!(validate_unifiedpush_url(bad_url, "s-url").unwrap_err().code, ErrorCode::PushSsrfBlocked, "expected SSRF block for {bad_url}");
    }

    let forbidden_ips: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::127.0.0.1".parse().unwrap()),       // IPv4-compatible `::/96` (`SEC-P4S0-05`)
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),  // IPv4-mapped `::ffff:0:0/96`
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
        IpAddr::V6("64:ff9b::10.0.0.1".parse().unwrap()), // NAT64
        IpAddr::V6("2002:7f00:0001::1".parse().unwrap()), // 6to4 tunneling 127.0.0.1 (`SEC-P4S0-05`)
        IpAddr::V6("2001:db8::1".parse().unwrap()),       // Doc range
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),          // RFC 5737 TEST-NET-1 (`SEC-P4S1-13`)
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),      // RFC 5737 TEST-NET-2 (`SEC-P4S1-13`)
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),        // RFC 5737 TEST-NET-3 (`SEC-P4S1-13`)
        IpAddr::V6("::".parse().unwrap()),
        IpAddr::V6("ff02::1".parse().unwrap()),
    ];
    for ip in forbidden_ips {
        assert_eq!(validate_resolved_dial_ip(ip, "s-ip").unwrap_err().code, ErrorCode::PushSsrfBlocked, "expected SSRF block for {ip}");
    }
    // IPv6 zone-ID smuggling & unbracketed IPv6 blocked (`SEC-P4S1-13` / `CR-P4S1-12`)
    assert_eq!(validate_unifiedpush_url("https://[fe80::1%25eth0]/up", "s-zone").unwrap_err().code, ErrorCode::PushSsrfBlocked);
    // Mixed DNS resolution set (1 public + 1 private) fails closed!
    assert_eq!(
        validate_resolved_dial_ips(
            &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
            "s-mixed"
        ).unwrap_err().code,
        ErrorCode::PushSsrfBlocked
    );

    let push = MockPushBridgeAdapter::new(&rng);
    push.mock_dns("ntfy.community.example", vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    push.register_endpoint("alice", "https://ntfy.community.example/up-topic", clock.now_unix()).unwrap();
    assert!(push.enqueue_blind_wake("alice", "bob", clock.now_unix()).unwrap().is_some());
    assert!(push.enqueue_blind_wake("alice", "bob", clock.now_unix() + 45).unwrap().is_none());
    assert!(push.enqueue_blind_wake("alice", "bob", clock.now_unix() + PUSH_BURST_COALESCE_SECONDS as i64 + 1).unwrap().is_some());
    assert_eq!(push.captured_wire_frames().len(), 2);
    for raw in push.captured_wire_frames() {
        assert!(validate_outbound_blind_wake_json(&raw, "t-spy").is_ok());
    }
    let dials_before = push.dial_attempt_count();
    push.mock_dns("ntfy.community.example", vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]);
    assert_eq!(push.enqueue_blind_wake("alice", "bob", clock.now_unix() + 180).unwrap_err().code, ErrorCode::PushSsrfBlocked);
    assert_eq!(push.dial_attempt_count(), dials_before);
    push.mock_dns("ntfy.community.example", vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    push.simulate_upstream_410_gone("alice");
    assert!(!push.has_binding("alice"));
    push.register_endpoint("carol", "https://ntfy.community.example/carol", clock.now_unix()).unwrap();
    assert!(push.enqueue_blind_wake("carol", "bob", clock.now_unix() + PUSH_TOKEN_TTL_SECONDS as i64 + 1).unwrap().is_none());
    assert!(!push.has_binding("carol"));

    // 4. Pillar R3.3 16-Class Neutral-Key Value Fuzz + Clean Positive Control + Enforced Halt Breaker (`SEC-P4S0-04` + `QA-S0-02`)
    let clean_gate = RedactionGate::new();
    let mut clean_ctx = BTreeMap::new();
    clean_ctx.insert("status".to_string(), "sync_ok".to_string());
    clean_ctx.insert("relay_count".to_string(), "3".to_string());
    assert!(clean_gate.emit(StructuredTelemetryRecord {
        timestamp_unix: clock.now_unix(),
        level: TelemetryLevel::Info,
        module_boundary: "relay-sync".to_string(),
        trace_id: "trace-clean-1".to_string(),
        error_code: None,
        build_commit_sha: "slice0".to_string(),
        component: "client".to_string(),
        sanitized_context: clean_ctx.clone(),
    }).is_ok());
    assert!(!clean_gate.is_redaction_halt_tripped());

    // All 16 classes tested strictly via neutral key `"detail"` asserting exact RedactionClass match!
    let value_vectors: [(RedactionClass, &str); 16] = [
        (RedactionClass::Bip39MnemonicOrSeed, "wallet backup failed: ABANDON ability able about above absent absorb abstract absurd abuse access accident"),
        (RedactionClass::SparkKeyShareOrRecoveryBundle, "err spark_recovery_bundle_ciphertext_001"),
        (RedactionClass::NostrSecretOrPin, "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222"),
        (RedactionClass::Nip42OrNip98Auth, "Authorization: Nostr eyJraW5kIjoyNzIzNX0="),
        (RedactionClass::Bolt11OrPreimageOrMemo, "lnbc2500n1pj9x7pp5qqqqqqqqqqqqqqqqqqqqqqqqqqqq"),
        (RedactionClass::LnurlSecret, "lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcen"),
        (RedactionClass::InviteOrPosPairingCode, "nostr+community://kibera.example?invite=secret999"),
        (RedactionClass::PushDeviceToken, "fcm_token:opaque-device-token-abc123"),
        (RedactionClass::GpsOrFineGeohash, "geohash=kzf0u12"),
        (RedactionClass::MediaExifMetadata, "header=Exif\0\0GPSLatitude"),
        (RedactionClass::Nip17OrNip59Dm, r#"{"kind": 14, "content":"dm_secret"}"#),
        (RedactionClass::Nip78LearnerProgress, r#"{"kind":30078,"content":"lesson_progress"}"#),
        (RedactionClass::Nip56ReporterOrHmacKey, r#"{"kind":1984,"note":"abuse"}"#),
        (RedactionClass::MemberPersonalPii, "email=mama.amina@example.org"),
        (RedactionClass::IpAddress, "https://203.0.113.42/ws and ip=2001:db8::1"),
        (RedactionClass::Nip47NwcSecret, "nostr+walletconnect://b889ff?relay=wss://r.example&secret=abcd1234"),
    ];
    for (expected_class, payload) in value_vectors {
        let out = scrub_text_value(payload);
        assert!(out.matched_classes.contains(&expected_class), "expected {expected_class:?} for `{payload}`, got {:?}", out.matched_classes);
        assert_eq!(out.scrubbed, REDACTED_TOKEN);
    }

    // Trigger TELEMETRY_REDACTION_HALT on clean_gate and verify subsequent clean records are actively BLOCKED (`SEC-P4S0-04`)!
    let mut bad_ctx = BTreeMap::new();
    bad_ctx.insert("detail".to_string(), "peer=203.0.113.42".to_string());
    assert_eq!(clean_gate.emit(StructuredTelemetryRecord {
        timestamp_unix: clock.now_unix(),
        level: TelemetryLevel::Error,
        module_boundary: "fuzz-suite".to_string(),
        trace_id: "trace-breach".to_string(),
        error_code: None,
        build_commit_sha: "slice0".to_string(),
        component: "client".to_string(),
        sanitized_context: bad_ctx,
    }).unwrap_err().code, ErrorCode::TelemetryRedactionBreach);
    assert!(clean_gate.is_redaction_halt_tripped());
    assert_eq!(clean_gate.emit(StructuredTelemetryRecord {
        timestamp_unix: clock.now_unix(),
        level: TelemetryLevel::Info,
        module_boundary: "relay-sync".to_string(),
        trace_id: "trace-after-halt".to_string(),
        error_code: None,
        build_commit_sha: "slice0".to_string(),
        component: "client".to_string(),
        sanitized_context: clean_ctx,
    }).unwrap_err().code, ErrorCode::TelemetryRedactionBreach);
    assert!(clean_gate.assert_zero_deny_list_leaks().is_ok());
}

#[test]
fn neg_13_role_gated_nip29_h_and_d_acls_multi_tag_spoof_live_closed_and_drip_isolation() {
    let clock = VirtualClock::new(1_700_000_000);
    let relay = InMemoryFakeRelay::new("wss://kibera.communities.example");

    relay.set_member_roles("neighbor_n", vec![CommunityRole::Neighbor], ChannelAclPolicy::default());
    relay.set_member_roles("mother_m", vec![CommunityRole::ProgramMember], ChannelAclPolicy::default());
    relay.set_member_roles("merchant_v", vec![CommunityRole::VerifiedMerchant], ChannelAclPolicy::default());
    relay.set_member_roles("steward_s", vec![CommunityRole::Owner], ChannelAclPolicy::default());

    let ev_gen = mk_event("e_gen", "neighbor_n", 100, 1, vec![vec!["-"], vec!["h", "general"]], "Hello!");
    let ev_mom = mk_event("e_mom", "mother_m", 101, 1, vec![vec!["-"], vec!["h", "program-mothers"]], "Cohort note");
    let ev_mer = mk_event("e_mer", "merchant_v", 102, 1, vec![vec!["-"], vec!["h", "merchants"]], "Shop note");
    let ev_brd = mk_event("e_brd", "steward_s", 103, 1, vec![vec!["-"], vec!["h", "board-private"]], "Board note");
    let ev_d_meta = mk_event("e_meta_mom", "steward_s", 104, 39000, vec![vec!["-"], vec!["d", "program-mothers"]], "Group meta");
    let ev_cohort_cal = mk_event("e_cal_mom", "steward_s", 105, 31923, vec![vec!["-"], vec!["cohort", "program-mothers"]], "Cohort event");

    for ev in [ev_gen, ev_mom, ev_mer, ev_brd, ev_d_meta, ev_cohort_cal] {
        relay.publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, ev, "t-pub").unwrap();
    }

    // SEC-P4S0-01 regression: multi-tag channel spoofing (["h","general"] + ["h"|"d","board-private"]) blocked fail-closed!
    let spoof_multi_h = mk_event("e_spoof1", "neighbor_n", 106, 1, vec![vec!["-"], vec!["h", "general"], vec!["h", "board-private"]], "Spoof");
    let spoof_h_plus_d = mk_event("e_spoof2", "neighbor_n", 106, 39000, vec![vec!["-"], vec!["h", "general"], vec!["d", "board-private"]], "Spoof meta");
    assert_eq!(relay.publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, spoof_multi_h, "t-sp1").unwrap_err().code, ErrorCode::RelayChannelAclDenied);
    assert_eq!(relay.publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, spoof_h_plus_d, "t-sp2").unwrap_err().code, ErrorCode::RelayChannelAclDenied);

    // Explicit & wildcard REQ checks + #merchants allow_shop_manager_in_merchants toggle (`QA-S0-04`)
    for forbidden in ["program-mothers", "merchants", "board-private", "classroom-btc-101"] {
        assert_eq!(relay.subscribe("neighbor_n", "s_deny", Some(forbidden), "t-deny").unwrap_err().code, ErrorCode::RelayChannelAclDenied);
    }
    let wildcard = relay.subscribe("neighbor_n", "s_wild", None, "t-wild").unwrap();
    assert_eq!(wildcard.len(), 1);
    assert_eq!(wildcard[0].id, "e_gen");

    let denied_policy = ChannelAclPolicy { allow_shop_manager_in_merchants: false, enrolled_cohort_channels: vec![], ..ChannelAclPolicy::default() };
    assert_eq!(check_channel_write("merchants", &[CommunityRole::ShopManager], &denied_policy, "t-sm-deny").unwrap_err().code, ErrorCode::RelayChannelAclDenied);
    assert!(check_channel_write("merchants", &[CommunityRole::ShopManager], &ChannelAclPolicy::default(), "t-sm-ok").is_ok());

    // Community news write gate + HTML reject + kind:31924 calendar write gate
    let bad_news = mk_event("n1", "neighbor_n", 106, 30023, vec![vec!["-"], vec!["t", "Community-News"]], "Fake news");
    assert_eq!(check_news_and_calendar_write(&bad_news, &[CommunityRole::Neighbor], "t-news").unwrap_err().code, ErrorCode::RelayNewsWriteDenied);
    let xss_news = mk_event("n2", "steward_s", 106, 30023, vec![vec!["-"], vec!["t", "community-news"]], "<script>evil()</script>");
    assert_eq!(check_news_and_calendar_write(&xss_news, &[CommunityRole::Owner], "t-news-xss").unwrap_err().code, ErrorCode::ClassroomRawHtmlRejected);
    let bad_cal = mk_event("c1", "merchant_v", 106, 31924, vec![vec!["-"]], "Cal");
    assert_eq!(check_news_and_calendar_write(&bad_cal, &[CommunityRole::VerifiedMerchant], "t-cal").unwrap_err().code, ErrorCode::RelayChannelAclDenied);

    // Synchronous CLOSED-before-EVENT live revocation proof (`SEC-EXP-01`, 0 sleeps!)
    assert!(!relay.subscribe("mother_m", "sub_mom", Some("program-mothers"), "t-sub-mom").unwrap().is_empty());
    relay.revoke_member_roles_live("mother_m", vec![CommunityRole::Neighbor], ChannelAclPolicy::default());
    let ev_after = mk_event("e_mom_after", "steward_s", 107, 1, vec![vec!["-"], vec!["h", "program-mothers"]], "Secret after revoke");
    relay.publish(RelayScope::LocalCommunity, RelayScope::LocalCommunity, ev_after, "t-after").unwrap();
    assert_eq!(
        relay.frames_for_subscriber("mother_m"),
        vec![RelayServerFrame::Closed {
            sub_id: "sub_mom".to_string(),
            reason: "restricted: RELAY_CHANNEL_ACL_DENIED".to_string(),
        }]
    );

    // Quiz HTML reject + deterministic grading (`QA-S0-04`)
    let html_quiz = QuizSchemaV1 {
        schema_version: "1".to_string(),
        quiz_id: "q_xss".to_string(),
        pass_threshold_pct: 100,
        questions: vec![QuizQuestion {
            id: "q1".to_string(),
            prompt_plain_text: "<script>alert(1)</script>".to_string(),
            choices: vec![
                QuizChoice { id: "a".to_string(), text_plain_text: "Yes".to_string() },
                QuizChoice { id: "b".to_string(), text_plain_text: "No".to_string() },
            ],
            correct_choice_id: "a".to_string(),
            explanation_plain_text: None,
        }],
    };
    assert_eq!(evaluate_quiz_v1(&html_quiz, &BTreeMap::new(), "t-qxss").unwrap_err().code, ErrorCode::ClassroomRawHtmlRejected);

    let valid_quiz = QuizSchemaV1 {
        schema_version: "1".to_string(),
        quiz_id: "q1".to_string(),
        pass_threshold_pct: 100,
        questions: vec![QuizQuestion {
            id: "q1_1".to_string(),
            prompt_plain_text: "Where should you store your 12 recovery words?".to_string(),
            choices: vec![
                QuizChoice { id: "a".to_string(), text_plain_text: "Screenshot".to_string() },
                QuizChoice { id: "b".to_string(), text_plain_text: "Offline on paper".to_string() },
            ],
            correct_choice_id: "b".to_string(),
            explanation_plain_text: None,
        }],
    };
    let mut ans = BTreeMap::new();
    ans.insert("q1_1".to_string(), "b".to_string());
    assert!(evaluate_quiz_v1(&valid_quiz, &ans, "t-quiz").unwrap().passed);

    // Homework recipient verification (`OQ-EXP-03`)
    assert!(validate_homework_recipients(&["educator_a".to_string()], &["educator_a".to_string()], "t-hw-ok").is_ok());
    assert_eq!(validate_homework_recipients(&["untrusted_pk".to_string()], &["educator_a".to_string()], "t-hw").unwrap_err().code, ErrorCode::ClassroomHomeworkRecipientInvalid);

    // DripClockFloor (`SEC-P3-05`): backward clock safe + overflow-safe + isolated from NIP-42
    let cohort_start = 1_700_000_000i64;
    let mut drip_floor = DripClockFloor::new(cohort_start);
    assert_eq!(drip_floor.check_lesson_unlocked(cohort_start + 100, cohort_start, 1, None, false, "t-drip1").unwrap_err().code, ErrorCode::ClassroomDripLocked);
    assert_eq!(drip_floor.check_lesson_unlocked(cohort_start + 100, cohort_start, u64::MAX, None, false, "t-drip-ovf").unwrap_err().code, ErrorCode::ClassroomDripLocked);
    drip_floor.observe_authenticated_relay_time(cohort_start + SECONDS_PER_WEEK as i64);
    assert!(drip_floor.check_lesson_unlocked(cohort_start - 500, cohort_start, 1, None, false, "t-drip2").is_ok());

    let skewed_auth = mk_event(
        "a_skew",
        "alice",
        drip_floor.effective_drip_now_unix(clock.now_unix()),
        22242,
        vec![vec!["relay", "wss://kibera.communities.example"], vec!["challenge", "0123456789abcdef0123456789abcdef"]],
        "",
    );
    assert_eq!(verify_nip42_auth_event(&skewed_auth, "wss://kibera.communities.example", "0123456789abcdef0123456789abcdef", false, clock.now_unix(), "t-sec-p3-05").unwrap_err().code, ErrorCode::RelayAuthChallengeFailed);
}

#[test]
fn neg_14_ai_privacy_firewall_and_tools_sandbox_isolation() {
    let ai = MockAiAssistantAdapter::new();

    // 1. Prompt containing nsec, npub1, or kind:31925 RSVP blocked with 0 wire egress (`SEC-P4S0-06`)
    for bad_prompt in [
        "Decode nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222",
        "Who is npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222?",
        r#"Summarize {"kind": 31925, "status":"accepted"}"#,
    ] {
        let req = AiAssistantRequest {
            trace_id: "t-ai-bad".to_string(),
            language_code: "en".to_string(),
            user_prompt: bad_prompt.to_string(),
            opt_in_context_refs: vec![],
            max_tokens: 256,
        };
        assert_eq!(ai.query_community_assistant(&req).unwrap_err().code, ErrorCode::AiPrivacyFirewallBlocked);
    }
    assert_eq!(ai.egress_count(), 0);

    // 2. Cohort-private calendar event OR npub inside context categories blocked (`SEC-P4S0-06`)
    let cohort_req = AiAssistantRequest {
        trace_id: "t-ai-2".to_string(),
        language_code: "sw".to_string(),
        user_prompt: "Summarize upcoming meetings".to_string(),
        opt_in_context_refs: vec![AiContextRef::CommunityCalendarEvent {
            event_id: "cal_priv".to_string(),
            sanitized_summary: "Mothers circle private meetup".to_string(),
            is_cohort_private: true,
        }],
        max_tokens: 256,
    };
    assert_eq!(ai.query_community_assistant(&cohort_req).unwrap_err().code, ErrorCode::AiPrivacyFirewallBlocked);

    let npub_ctx_req = AiAssistantRequest {
        trace_id: "t-ai-npub-ctx".to_string(),
        language_code: "en".to_string(),
        user_prompt: "List shops".to_string(),
        opt_in_context_refs: vec![AiContextRef::VerifiedMerchantDirectoryEntry {
            shop_name: "Mama Grace".to_string(),
            coarse_area_label: "Kibera".to_string(),
            categories: vec!["npub1membersecret".to_string()],
        }],
        max_tokens: 256,
    };
    assert_eq!(ai.query_community_assistant(&npub_ctx_req).unwrap_err().code, ErrorCode::AiPrivacyFirewallBlocked);
    assert_eq!(ai.egress_count(), 0);

    // 3. Clean sanitized public Classroom lesson succeeds
    let clean_req = AiAssistantRequest {
        trace_id: "t-ai-3".to_string(),
        language_code: "en".to_string(),
        user_prompt: "Explain why 12 recovery words stay offline".to_string(),
        opt_in_context_refs: vec![AiContextRef::PublicClassroomLesson {
            addressable_coord: "30023:canon:safe-seed-backups".to_string(),
            sanitized_text: "Write recovery words offline on paper.".to_string(),
        }],
        max_tokens: 256,
    };
    assert!(ai.query_community_assistant(&clean_req).is_ok());
    assert_eq!(ai.egress_count(), 1);

    // 4. Hardened Sandboxed Tools Hub URL + bridge checks (`CR-S0-06`)
    assert!(validate_tools_sandbox_url("https://btcmap.org/map", &["btcmap.org"], "t-tb1").is_ok());
    assert!(validate_tools_sandbox_url("https://btcmap.org?area=nairobi", &["btcmap.org"], "t-tb1q").is_ok());
    for bad_tool_url in [
        "http://btcmap.org/map",
        "https://evil.example/phish",
        "https://btcmap.org@evil.example/map",
        "https://btcmap.org:8443/map",
        "https://btcmap.org\\evil",
    ] {
        assert_eq!(validate_tools_sandbox_url(bad_tool_url, &["btcmap.org"], "t-tb-bad").unwrap_err().code, ErrorCode::ToolsSandboxBridgeDenied);
    }
    assert_eq!(check_tools_sandbox_bridge_call("window.nostr.signEvent", "t-tb4").unwrap_err().code, ErrorCode::ToolsSandboxBridgeDenied);
    assert_eq!(check_tools_sandbox_bridge_call("navigator.geolocation.getCurrentPosition", "t-tb5").unwrap_err().code, ErrorCode::ZeroGpsViolation);
}
