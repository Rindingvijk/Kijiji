//! Tier-1/Tier-2 AppRuntime Facade & Rust<->Flutter Parity Tests (`crates/app-runtime`, `SEC-P4S1-03`, `SEC-P4S1-08`, `CR-P4S1-10`, `QA-P4S1-04`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(feature = "test-ffi-harness")]
use adapter_wallet_spark::SparkSettlementMode;
use app_runtime::{
    queries::CityWeatherCode, security::RuntimeWebAuthMode, AppRuntime, RedactedPin,
    RuntimeCommand, RuntimeCommandResponse, SendNip57ZapReceiptDto,
};
use core_custody::{verify_nostr_event_signature, SeparatedKeyVault};
use core_ports::{ActivityDirection, ClockPort, LocalPersistencePort, PaymentReceipt};
use core_protocol_engine::commerce::NS_MERCHANT_PAYOUT_PINS;
use core_types::{
    CommunityLnurlMode, CommunityRole, ErrorCode, NostrEventEnvelope, PaymentStatus, ProfileSlot,
    RateFreshnessBand, RelayScope, WalletBackupState, MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS,
};
use std::sync::Arc;
use test_doubles::{
    InMemoryLocalPersistence, MockLnurlHttpClient, MockNip57EndpointConfig, SeededDeterministicRng,
    VirtualClock,
};

#[test]
fn native_runtime_enforces_clockport_decision_a2_pin_gated_seed_and_home_snapshot_parity() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let rng = SeededDeterministicRng::new(99);
    let rt = AppRuntime::new(false, clock.clone());

    let pk = rt
        .provision_native_account(&rng, "258014", "t-rt-init")
        .unwrap();
    assert_eq!(pk.len(), 64);
    assert!(rt.security().has_loaded_vault());

    // Zero sats amount rejected cleanly (`QA-P4S1-04`)
    assert!(matches!(
        rt.execute_command(RuntimeCommand::RequestReceiveInvoice { amount_sats: 0 }, "t-zero"),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletInvoiceMalformed
    ));

    // Decision A2 blocks Receive AND Send while LockedUnbacked
    let recv_resp = rt.execute_command(
        RuntimeCommand::RequestReceiveInvoice { amount_sats: 1_000 },
        "t-recv-lock",
    );
    // Verify JSON serde round-trip on RuntimeCommand & RuntimeCommandResponse (`QA-P4S1-04`)
    let cmd_json = serde_json::to_string(&RuntimeCommand::RequestReceiveInvoice {
        amount_sats: 1_000,
    })
    .unwrap();
    assert_eq!(
        serde_json::from_str::<RuntimeCommand>(&cmd_json).unwrap(),
        RuntimeCommand::RequestReceiveInvoice { amount_sats: 1_000 }
    );
    let resp_json = serde_json::to_string(&recv_resp).unwrap();
    assert_eq!(
        serde_json::from_str::<RuntimeCommandResponse>(&resp_json).unwrap(),
        recv_resp
    );
    assert!(matches!(
        recv_resp,
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletBackupRequired && error.trace_id == "t-recv-lock"
    ));

    // Onboarding seed reveal returns redacted WalletMnemonicWords; complete 3-word quiz -> Active
    let words_wrap = rt.security().wallet_words_for_backup("t-words").unwrap();
    assert_eq!(
        format!("{words_wrap:?}"),
        "WalletMnemonicWords(<REDACTED_MNEMONIC>)"
    );
    let words = words_wrap.words().to_vec();
    let st = rt
        .complete_backup_quiz([0, 5, 11], [&words[0], &words[5], &words[11]], "t-quiz")
        .unwrap();
    assert_eq!(st, WalletBackupState::Active);

    // Once Active: seed reveal & Send strictly require Spend PIN (`SEC-P4S1-08`)!
    assert_eq!(
        rt.security()
            .wallet_words_for_backup("t-post-act-nopin")
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::RequestReceiveInvoice { amount_sats: 1_000 },
            "t-recv-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::RequestSendPayment { amount_sats: 5_000 },
            "t-send-nopin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));

    // Unlock Spend PIN -> Send & seed reveal succeed until +300s (`ClockPort` internal to runtime!)
    let unlock_cmd = RuntimeCommand::UnlockSpendPin {
        pin: RedactedPin::from("258014"),
    };
    let unlock_dbg = format!("{unlock_cmd:?}");
    assert!(unlock_dbg.contains("<REDACTED_PIN>"));
    assert!(!unlock_dbg.contains("258014"));
    assert!(matches!(
        rt.execute_command(unlock_cmd, "t-pin-ok"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(rt.security().wallet_words_for_backup("t-pin-seed").is_ok());
    clock.advance_seconds(299);
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::RequestSendPayment { amount_sats: 5_000 },
            "t-send-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    clock.advance_seconds(1);
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::RequestSendPayment { amount_sats: 5_000 },
            "t-send-expired",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));

    // HomeSnapshotDto parity covering ALL 3 freshness bands: Fresh, StaleAmberWarn (>60m), SuppressedSatsOnly24h (>24h)!
    let fetched_at = clock.now_unix();
    let fresh = rt
        .query_home_snapshot(
            "Bitcoin Babies Kibera",
            124_500,
            "KES",
            1_000,
            fetched_at,
            true,
            "Mama Grace Groceries",
            "Saturday Market",
            "Swahili Guide",
            "t-home-fresh",
        )
        .unwrap();
    assert_eq!(fresh.rate_freshness, RateFreshnessBand::Fresh);
    assert_eq!(fresh.fiat_minor_for_balance, Some(1_245_000));

    clock.advance_seconds(3_601);
    let amber = rt
        .query_home_snapshot(
            "Bitcoin Babies Kibera",
            124_500,
            "KES",
            1_000,
            fetched_at,
            true,
            "Mama Grace Groceries",
            "Saturday Market",
            "Swahili Guide",
            "t-home-amber",
        )
        .unwrap();
    assert_eq!(amber.rate_freshness, RateFreshnessBand::StaleAmberWarn);
    assert_eq!(amber.fiat_minor_for_balance, Some(1_245_000));

    clock.advance_seconds(82_800); // total +86_401s (> 24h)
    let suppressed = rt
        .query_home_snapshot(
            "Bitcoin Babies Kibera",
            124_500,
            "KES",
            1_000,
            fetched_at,
            true,
            "Mama Grace Groceries",
            "Saturday Market",
            "Swahili Guide",
            "t-home-24h",
        )
        .unwrap();
    assert_eq!(
        suppressed.rate_freshness,
        RateFreshnessBand::SuppressedSatsOnly24h
    );
    assert_eq!(suppressed.fiat_minor_for_balance, None);

    // Pre-sign Scope Firewall + R3.3 telemetry halt
    assert_eq!(
        rt.security()
            .sign_and_validate_egress_event(
                RelayScope::LocalCommunity,
                RelayScope::PublicInternational,
                &[],
                1,
                vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                "private note".to_string(),
                &rng,
                "t-scope-leak",
            )
            .unwrap_err()
            .code,
        ErrorCode::RelayScopeLeakBlocked
    );
    assert_eq!(
        rt.security()
            .guard_telemetry_text(
                "leaked nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222",
                "t-red"
            )
            .unwrap_err()
            .code,
        ErrorCode::TelemetryRedactionBreach
    );

    // Explicit lock & wipe drops/zeroizes vault and closes all subsequent vault calls (`QA-P4S1-04`)!
    rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-wipe");
    assert!(!rt.security().has_loaded_vault());
    assert_eq!(
        rt.security().wallet_backup_state(),
        WalletBackupState::LockedUnbacked
    );
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::RequestSendPayment { amount_sats: 1_000 },
            "t-post-wipe-send",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletBackupRequired
    ));
}

#[test]
fn web_companion_runtime_enforces_dart_parity_and_forbids_seeds_and_nip04() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let rng = SeededDeterministicRng::new(101);
    let web_rt = AppRuntime::new(true, clock);
    assert!(web_rt.is_web_surface());
    assert_eq!(web_rt.web_auth_mode(), RuntimeWebAuthMode::UnauthenticatedGate);

    // Zero browser seed custody + receive/send refused on Web (`OQ-008` / `DAG-04`)
    assert_eq!(
        web_rt
            .provision_native_account(&rng, "123456", "t-web-seed")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::RequestReceiveInvoice { amount_sats: 1_000 },
            "t-web-recv",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::RequestSendPayment { amount_sats: 1_000 },
            "t-web-send",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));

    // NIP-04 bunker rejected fail-closed; NIP-44 accepted
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::PairWebNip46 {
                encryption_scheme: "nip04".to_string()
            },
            "t-web-nip04",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayNip04Forbidden
    ));
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::PairWebNip46 {
                encryption_scheme: "nip44_v2".to_string()
            },
            "t-web-nip44",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert_eq!(
        web_rt.web_auth_mode(),
        RuntimeWebAuthMode::Nip46MobileCompanion
    );

    // Lock & wipe immediately returns Web Companion to UnauthenticatedGate
    web_rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-web-wipe");
    assert_eq!(web_rt.web_auth_mode(), RuntimeWebAuthMode::UnauthenticatedGate);

    // NIP-07 extension present -> Nip07BrowserExtension -> wipe -> UnauthenticatedGate; absent -> UnauthenticatedGate
    web_rt.execute_command(
        RuntimeCommand::ConnectWebNip07 {
            extension_present: true,
        },
        "t-nip07-present",
    );
    assert_eq!(
        web_rt.web_auth_mode(),
        RuntimeWebAuthMode::Nip07BrowserExtension
    );
    web_rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-nip07-wipe");
    assert_eq!(web_rt.web_auth_mode(), RuntimeWebAuthMode::UnauthenticatedGate);
    web_rt.execute_command(
        RuntimeCommand::ConnectWebNip07 {
            extension_present: false,
        },
        "t-nip07-absent",
    );
    assert_eq!(web_rt.web_auth_mode(), RuntimeWebAuthMode::UnauthenticatedGate);

    // Slice 3 Spark Wallet commands also strictly fail closed on Web Companion (`KeystoreUnavailable`)
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::CreateReceiveInvoice { amount_sats: 1_000 },
            "t-web-spark-recv",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-web-send".to_string(),
                target: "mama@kibera.example".to_string(),
                amount_sats: 1_000,
                label: "Web Attempt".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-web-spark-send",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::ReconcilePendingPayment {
                idempotency_key: "idem-web-rec".to_string(),
            },
            "t-web-spark-rec",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert_eq!(
        web_rt
            .credit_settled_receive("idem-web-in", "Web Credit", 500, "t-web-in")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );
}

#[test]
fn spark_wallet_runtime_end_to_end_backup_pin_send_duplicate_guard_reconcile_and_wipe() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let rng = SeededDeterministicRng::new(2026);
    let rt = AppRuntime::new(false, clock.clone());

    // 1. Provision native vault; initial snapshot is LockedUnbacked with 0 sats and Zero-GPS city_weather_code
    let pk = rt
        .provision_native_account(&rng, "369258", "t-s3-prov")
        .unwrap();
    assert_eq!(pk.len(), 64);

    let init_snap = rt.query_wallet_snapshot();
    assert_eq!(init_snap.backup_state, WalletBackupState::LockedUnbacked);
    assert_eq!(init_snap.balance_sats, 0);
    assert_eq!(init_snap.available_balance_sats, 0);
    assert_eq!(init_snap.rate_fetched_at_unix, 1_700_000_000);
    assert_eq!(init_snap.now_unix, 1_700_000_000);
    assert_eq!(init_snap.city_weather_code, CityWeatherCode::Rainy);
    assert!(init_snap.activities.is_empty());
    let snap_val: serde_json::Value = serde_json::to_value(&init_snap).unwrap();
    assert_eq!(snap_val["backup_state"], "LOCKED_UNBACKED");
    assert_eq!(snap_val["available_balance_sats"], 0);
    assert_eq!(snap_val["rate_fetched_at_unix"], 1_700_000_000);
    assert_eq!(snap_val["now_unix"], 1_700_000_000);
    assert_eq!(snap_val["city_weather_code"], "rainy");

    // 2. Decision A2 blocks CreateReceiveInvoice, ExecuteSendPayment, ReconcilePendingPayment & incoming credit
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::CreateReceiveInvoice { amount_sats: 2_500 },
            "t-s3-a2-recv",
        ),
        RuntimeCommandResponse::Err { error }
            if error.code == ErrorCode::WalletBackupRequired && error.trace_id == "t-s3-a2-recv"
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-a2".to_string(),
                target: "mama.grace@kibera.example".to_string(),
                amount_sats: 1_000,
                label: "Groceries".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-a2-send",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletBackupRequired
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ReconcilePendingPayment {
                idempotency_key: "idem-a2".to_string(),
            },
            "t-s3-a2-rec",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletBackupRequired
    ));
    assert_eq!(
        rt.credit_settled_receive("in-a2", "Blocked", 1_000, "t-s3-a2-in")
            .unwrap_err()
            .code,
        ErrorCode::WalletBackupRequired
    );

    // 3. Complete 3-word Decision A2 backup quiz -> Active
    let words = rt
        .security()
        .wallet_words_for_backup("t-s3-words")
        .unwrap()
        .words()
        .to_vec();
    let active = rt
        .complete_backup_quiz([1, 4, 9], [&words[1], &words[4], &words[9]], "t-s3-quiz")
        .unwrap();
    assert_eq!(active, WalletBackupState::Active);

    // 4. CreateReceiveInvoice succeeds and returns deterministic mainnet BOLT11 invoice
    let create_cmd = RuntimeCommand::CreateReceiveInvoice { amount_sats: 4_200 };
    let cmd_json = serde_json::to_string(&create_cmd).unwrap();
    assert_eq!(
        serde_json::from_str::<RuntimeCommand>(&cmd_json).unwrap(),
        create_cmd
    );
    let inv_resp = rt.execute_command(create_cmd, "t-s3-recv-ok");
    let invoice = match inv_resp {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected error: {error}"),
    };
    assert!(invoice.starts_with("lnbc42000n1p"));

    // Credit settled incoming sats (simulating confirmed Lightning/Spark receive)
    let credit = rt
        .credit_settled_receive("in-seed-1", "Kibera Market Settlement", 124_500, "t-s3-in")
        .unwrap();
    assert_eq!(credit.status, PaymentStatus::Settled);
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 124_500);

    // 5. ExecuteSendPayment strictly blocked until Spend PIN unlocked (`PinLockedCooldown`)
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-send-nopin".to_string(),
                target: "mama.grace@kibera.example".to_string(),
                amount_sats: 2_500,
                label: "Mama Grace Groceries".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-send-nopin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));

    // 6. Unlock Spend PIN -> ExecuteSendPayment succeeds & updates balance + activity ledger
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("369258"),
            },
            "t-s3-pin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let send_cmd = RuntimeCommand::ExecuteSendPayment {
        idempotency_key: "idem-send-1".to_string(),
        target: "mama.grace@kibera.example".to_string(),
        amount_sats: 2_500,
        label: "Mama Grace Groceries".to_string(),
        merchant_pubkey: None,
        confirmed_target_sha256: None,
        relay_payout_target_updated_at_unix: None,
    };
    let send_dbg = format!("{send_cmd:?}");
    assert!(send_dbg.contains("<REDACTED_TARGET>"));
    assert!(send_dbg.contains("<REDACTED_LABEL>"));
    assert!(!send_dbg.contains("mama.grace@kibera.example"));
    assert!(!send_dbg.contains("Mama Grace Groceries"));
    let send_resp = rt.execute_command(send_cmd, "t-s3-send-1");
    let receipt_json = match send_resp {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected send error: {error}"),
    };
    let receipt: PaymentReceipt = serde_json::from_str(&receipt_json).unwrap();
    assert_eq!(receipt.idempotency_key, "idem-send-1");
    assert_eq!(receipt.status, PaymentStatus::Settled);
    assert_eq!(receipt.amount_sats, 2_500);

    let snap_after_send = rt.query_wallet_snapshot();
    assert_eq!(snap_after_send.balance_sats, 122_000);
    assert_eq!(snap_after_send.activities.len(), 2);
    assert_eq!(snap_after_send.activities[0].direction, ActivityDirection::Send);
    assert_eq!(snap_after_send.activities[0].label, "Mama Grace Groceries");
    assert_eq!(snap_after_send.activities[1].direction, ActivityDirection::Receive);

    // 7. 120s duplicate guard blocks accidental double-tap send with different idempotency_key!
    clock.advance_seconds(30);
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-send-double-tap".to_string(),
                target: "mama.grace@kibera.example".to_string(),
                amount_sats: 2_500,
                label: "Mama Grace Groceries".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-dup",
        ),
        RuntimeCommandResponse::Err { error }
            if error.code == ErrorCode::WalletDuplicatePaymentGuard && error.trace_id == "t-s3-dup"
    ));
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 122_000);

    // Idempotent replay on identical idempotency_key returns existing receipt with zero double-debit
    let replay_resp = rt.execute_command(
        RuntimeCommand::ExecuteSendPayment {
            idempotency_key: "idem-send-1".to_string(),
            target: "mama.grace@kibera.example".to_string(),
            amount_sats: 2_500,
            label: "Mama Grace Groceries".to_string(),
            merchant_pubkey: None,
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
        },
        "t-s3-replay",
    );
    assert!(matches!(replay_resp, RuntimeCommandResponse::Ok { .. }));
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 122_000);

    // 8. `:pending` magic suffix MUST fail closed across all rails (`SEC-P4S3-01`) and authoritative ClockPort moves now_unix!
    assert_eq!(rt.query_wallet_snapshot().rate_fetched_at_unix, 1_700_000_000);
    assert_eq!(rt.query_wallet_snapshot().now_unix, 1_700_000_030);
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-bad-pending-spark".to_string(),
                target: "spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l:pending".to_string(),
                amount_sats: 5_000,
                label: "Magic Suffix Attempt".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-pend-spark",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletInvoiceMalformed
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-bad-pending-l1".to_string(),
                target: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4:pending".to_string(),
                amount_sats: 5_000,
                label: "Magic L1 Suffix Attempt".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-pend-l1",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletOnchainAddressInvalid
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ReconcilePendingPayment {
                idempotency_key: "idem-unknown-key".to_string(),
            },
            "t-s3-rec-unknown",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletInvoiceMalformed
    ));
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 122_000);
    assert_eq!(rt.query_wallet_snapshot().available_balance_sats, 122_000);

    // 9. Bitcoin-only guardrails enforced end-to-end through AppRuntime
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-bad-http".to_string(),
                target: "http://evil.example/lnurlp".to_string(),
                amount_sats: 1_000,
                label: "Insecure".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-http",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPlaintextHttpLnurlBlocked
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-bad-dust".to_string(),
                target: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
                amount_sats: 545,
                label: "Dust".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-dust",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletOnchainDustBelowMin
    ));

    // 10. LockAndWipeSession wipes BOTH vault & volatile wallet state and blocks subsequent sends!
    assert!(matches!(
        rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-s3-wipe"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(!rt.security().has_loaded_vault());
    let post_wipe_snap = rt.query_wallet_snapshot();
    assert_eq!(post_wipe_snap.backup_state, WalletBackupState::LockedUnbacked);
    assert_eq!(post_wipe_snap.balance_sats, 0);
    assert!(post_wipe_snap.activities.is_empty());

    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-post-wipe".to_string(),
                target: "mama.grace@kibera.example".to_string(),
                amount_sats: 1_000,
                label: "Post Wipe".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s3-post-wipe",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletBackupRequired
    ));
}

#[cfg(feature = "test-ffi-harness")]
#[test]
fn spark_wallet_test_harness_pending_settlement_mode_and_reconcile_parity() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let rng = SeededDeterministicRng::new(777);
    let rt = AppRuntime::new(false, clock.clone());

    rt.provision_native_account(&rng, "246810", "t-pend-prov")
        .unwrap();
    let words = rt
        .security()
        .wallet_words_for_backup("t-pend-words")
        .unwrap()
        .words()
        .to_vec();
    rt.complete_backup_quiz([0, 3, 7], [&words[0], &words[3], &words[7]], "t-pend-quiz")
        .unwrap();
    rt.credit_settled_receive("in-pend-1", "Market Seed", 50_000, "t-pend-in")
        .unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-pend-pin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // PendingThenSettle reserves available_balance_sats and settles idempotently on reconcile
    rt.set_wallet_settlement_mode_for_test(SparkSettlementMode::PendingThenSettle);
    let p_resp = rt.execute_command(
        RuntimeCommand::ExecuteSendPayment {
            idempotency_key: "idem-pend-settle".to_string(),
            target: "spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l".to_string(),
            amount_sats: 12_000,
            label: "Solar Coop".to_string(),
            merchant_pubkey: None,
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
        },
        "t-pend-send-1",
    );
    let p_receipt: PaymentReceipt = match p_resp {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        RuntimeCommandResponse::Err { error } => panic!("unexpected error: {error}"),
    };
    assert_eq!(p_receipt.status, PaymentStatus::PendingVerification);
    let snap_pending = rt.query_wallet_snapshot();
    assert_eq!(snap_pending.balance_sats, 50_000);
    assert_eq!(snap_pending.available_balance_sats, 38_000);

    let r1 = rt.execute_command(
        RuntimeCommand::ReconcilePendingPayment {
            idempotency_key: "idem-pend-settle".to_string(),
        },
        "t-pend-rec-1",
    );
    let r1_receipt: PaymentReceipt = match r1 {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        RuntimeCommandResponse::Err { error } => panic!("unexpected error: {error}"),
    };
    assert_eq!(r1_receipt.status, PaymentStatus::Settled);
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 38_000);
    assert_eq!(rt.query_wallet_snapshot().available_balance_sats, 38_000);

    // Idempotent second reconcile does not double-debit
    let r2 = rt.execute_command(
        RuntimeCommand::ReconcilePendingPayment {
            idempotency_key: "idem-pend-settle".to_string(),
        },
        "t-pend-rec-2",
    );
    assert!(matches!(r2, RuntimeCommandResponse::Ok { .. }));
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 38_000);

    // PendingThenFail releases available_balance_sats with zero debit on reconcile
    rt.set_wallet_settlement_mode_for_test(SparkSettlementMode::PendingThenFail);
    let f_resp = rt.execute_command(
        RuntimeCommand::ExecuteSendPayment {
            idempotency_key: "idem-pend-fail".to_string(),
            target: "mama.grace@kibera.example".to_string(),
            amount_sats: 8_000,
            label: "Timeout Invoice".to_string(),
            merchant_pubkey: None,
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
        },
        "t-pend-fail-send",
    );
    assert!(matches!(f_resp, RuntimeCommandResponse::Ok { .. }));
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 38_000);
    assert_eq!(rt.query_wallet_snapshot().available_balance_sats, 30_000);

    let rf = rt.execute_command(
        RuntimeCommand::ReconcilePendingPayment {
            idempotency_key: "idem-pend-fail".to_string(),
        },
        "t-pend-fail-rec",
    );
    let rf_receipt: PaymentReceipt = match rf {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        RuntimeCommandResponse::Err { error } => panic!("unexpected error: {error}"),
    };
    assert_eq!(rf_receipt.status, PaymentStatus::DefinitelyFailed);
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 38_000);
    assert_eq!(rt.query_wallet_snapshot().available_balance_sats, 38_000);
}

#[test]
fn slice4_backup_quiz_indices_nip49_townsquare_signing_merchant_pos_and_redaction() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let rng = Arc::new(SeededDeterministicRng::new(4040));
    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());

    // 1. Pre-provision: GenerateBackupQuizIndices, ExportNostrBackupCard, PublishTownsquarePost all fail closed!
    assert!(matches!(
        rt.execute_command(RuntimeCommand::GenerateBackupQuizIndices, "t-s4-pre-idx"),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExportNostrBackupCard {
                passphrase: RedactedPin::from("kibera-passphrase-2026"),
            },
            "t-s4-pre-exp",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::LocalCommunity,
                channel_h: "general".to_string(),
                content: "Hello".to_string(),
                discount_percent: None,
                origin_scope: None,
            },
            "t-s4-pre-post",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));

    // Web Companion ALSO fails closed across all new Slice 4 commands (`OQ-008` / `DAG-04`)
    let web_rt = AppRuntime::new_with_entropy(true, clock.clone(), rng.clone());
    assert!(matches!(
        web_rt.execute_command(RuntimeCommand::GenerateBackupQuizIndices, "t-s4-web-idx"),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::ExportNostrBackupCard {
                passphrase: RedactedPin::from("kibera-passphrase-2026"),
            },
            "t-s4-web-exp",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        web_rt.execute_command(
            RuntimeCommand::IssueStaffPairing {
                shop_pubkey: "a".repeat(64),
                role: CommunityRole::CashierPos,
            },
            "t-s4-web-pair",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));

    // 2. Provision native vault -> GenerateBackupQuizIndices -> complete 3-word Decision A2 quiz
    let shop_pk = rt
        .provision_native_account(rng.as_ref(), "246810", "t-s4-prov")
        .unwrap();
    let idx_json = match rt.execute_command(RuntimeCommand::GenerateBackupQuizIndices, "t-s4-idx") {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected error: {error}"),
    };
    let indices: [usize; 3] = serde_json::from_str(&idx_json).unwrap();
    assert!(indices.iter().all(|&i| i < 12));
    assert_ne!(indices[0], indices[1]);
    assert_ne!(indices[1], indices[2]);
    assert_ne!(indices[0], indices[2]);

    let words = rt
        .security()
        .wallet_words_for_backup("t-s4-words")
        .unwrap()
        .words()
        .to_vec();
    let state = rt
        .complete_backup_quiz(
            indices,
            [&words[indices[0]], &words[indices[1]], &words[indices[2]]],
            "t-s4-quiz",
        )
        .unwrap();
    assert_eq!(state, WalletBackupState::Active);

    // 3. ExportNostrBackupCard: PIN-gated once Active, redacts Debug, produces canonical decryptable NIP-49!
    let export_cmd = RuntimeCommand::ExportNostrBackupCard {
        passphrase: RedactedPin::from("kibera-super-secret-pass"),
    };
    let export_dbg = format!("{export_cmd:?}");
    assert!(export_dbg.contains("<REDACTED_PASSPHRASE>"));
    assert!(!export_dbg.contains("kibera-super-secret-pass"));
    assert!(matches!(
        rt.execute_command(export_cmd.clone(), "t-s4-exp-locked"),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));

    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-s4-unlock",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let ncryptsec = match rt.execute_command(export_cmd, "t-s4-exp-ok") {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected export error: {error}"),
    };
    assert!(ncryptsec.starts_with("ncryptsec1"));
    let (_, decrypted_pk) =
        SeparatedKeyVault::decrypt_nostr_card(&ncryptsec, "kibera-super-secret-pass", "t-s4-dec")
            .unwrap();
    assert_eq!(decrypted_pk, shop_pk);

    // 4. PublishTownsquarePost: LocalCommunity (NIP-70 + h + discount) & PublicInternational + Scope Firewall + Zero-GPS!
    // Empty content & out-of-range discount_percent (0 or 91) rejected fail-closed
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::LocalCommunity,
                channel_h: "general".to_string(),
                content: "   ".to_string(),
                discount_percent: None,
                origin_scope: None,
            },
            "t-s4-empty",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletInvoiceMalformed
    ));
    for bad_pct in [0u8, 91u8, 255u8] {
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::PublishTownsquarePost {
                    scope: RelayScope::LocalCommunity,
                    channel_h: "discounts".to_string(),
                    content: "Deal".to_string(),
                    discount_percent: Some(bad_pct),
                    origin_scope: None,
                },
                "t-s4-bad-pct",
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::MarketplaceListingTypeInvalid
        ));
    }

    // Valid LocalCommunity post with discount_percent = 20 -> real BIP-340 Schnorr signature + NIP-70 ["-"] + ["h", "discounts"]
    let post_cmd = RuntimeCommand::PublishTownsquarePost {
        scope: RelayScope::LocalCommunity,
        channel_h: "discounts".to_string(),
        content: "Mama Grace Maize Flour 20% off!".to_string(),
        discount_percent: Some(20),
        origin_scope: None,
    };
    let post_dbg = format!("{post_cmd:?}");
    assert!(post_dbg.contains("<REDACTED_CONTENT>"));
    assert!(!post_dbg.contains("Mama Grace Maize Flour"));
    let local_env_json = match rt.execute_command(post_cmd, "t-s4-local-post") {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected local post error: {error}"),
    };
    let local_env: NostrEventEnvelope = serde_json::from_str(&local_env_json).unwrap();
    verify_nostr_event_signature(&local_env, "t-s4-verify-local").unwrap();
    assert_eq!(local_env.pubkey, shop_pk);
    assert!(local_env.has_nip70_protected_tag());
    assert_eq!(local_env.first_tag_value("h"), Some("discounts"));
    assert_eq!(local_env.first_tag_value("t"), Some("discount"));
    assert_eq!(local_env.first_tag_value("discount_pct"), Some("20"));
    assert!(local_env.first_tag_value("discount_percent").is_none());

    // SEC-P4S4-09: discount_percent strictly rejected on PublicInternational scope!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::PublicInternational,
                channel_h: String::new(),
                content: "Global discount not allowed".to_string(),
                discount_percent: Some(15),
                origin_scope: None,
            },
            "t-s4-pub-discount",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::MarketplaceListingTypeInvalid
    ));

    // Valid PublicInternational post -> NO ["-"] and NO ["h", ...]
    let public_env_json = match rt.execute_command(
        RuntimeCommand::PublishTownsquarePost {
            scope: RelayScope::PublicInternational,
            channel_h: String::new(),
            content: "Bitcoin circular economy report from Ruiru".to_string(),
            discount_percent: None,
            origin_scope: None,
        },
        "t-s4-pub-post",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected public post error: {error}"),
    };
    let public_env: NostrEventEnvelope = serde_json::from_str(&public_env_json).unwrap();
    verify_nostr_event_signature(&public_env, "t-s4-verify-pub").unwrap();
    assert!(!public_env.has_nip70_protected_tag());
    assert!(public_env.first_tag_value("h").is_none());

    // Cross-scope leak attempt (origin = LocalCommunity -> target = PublicInternational) BLOCKED fail-closed (`NEG-01`)!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::PublicInternational,
                channel_h: String::new(),
                content: "Leaked private community note".to_string(),
                discount_percent: None,
                origin_scope: Some(RelayScope::LocalCommunity),
            },
            "t-s4-leak",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayScopeLeakBlocked
    ));

    // Zero-GPS check blocks coordinate leakage in Townsquare posts (`NEG-05`)
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::PublicInternational,
                channel_h: String::new(),
                content: "Meet at -1.2921, 36.8219 right now".to_string(),
                discount_percent: None,
                origin_scope: None,
            },
            "t-s4-gps",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ZeroGpsViolation
    ));

    assert_eq!(rt.query_townsquare_feed(RelayScope::LocalCommunity).len(), 1);
    assert_eq!(
        rt.query_townsquare_feed(RelayScope::PublicInternational).len(),
        1
    );

    // 5. Merchant Staff Delegation + CreatePosInvoice + auto_pause_offers + instant NEG-08 revocation!
    let manager_pk = "e".repeat(64);
    let pairing_code = match rt.execute_command(
        RuntimeCommand::IssueStaffPairing {
            shop_pubkey: shop_pk.clone(),
            role: CommunityRole::ShopManager,
        },
        "t-s4-issue",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected issue error: {error}"),
    };
    assert!(pairing_code.starts_with("pair_"));
    assert_eq!(pairing_code.len(), "pair_".len() + 32);

    let claim_cmd = RuntimeCommand::ClaimStaffPairing {
        pairing_code: pairing_code.clone(),
        staff_pubkey: manager_pk.clone(),
    };
    let claim_dbg = format!("{claim_cmd:?}");
    assert!(claim_dbg.contains("<REDACTED_PAIRING_CODE>"));
    assert!(!claim_dbg.contains(&pairing_code));
    let del_token = match rt.execute_command(claim_cmd, "t-s4-claim") {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected claim error: {error}"),
    };
    assert!(del_token.starts_with("del_"));
    assert_eq!(del_token.len(), "del_".len() + 32);

    // Register 2 active offers for ShopManager via guarded runtime API and create a POS invoice
    assert_eq!(
        rt.register_active_staff_offer(&shop_pk, &manager_pk, "t-s4-offer-1")
            .unwrap(),
        1
    );
    assert_eq!(
        rt.register_active_staff_offer(&shop_pk, &manager_pk, "t-s4-offer-2")
            .unwrap(),
        2
    );

    let pos_inv = match rt.execute_command(
        RuntimeCommand::CreatePosInvoice {
            shop_pubkey: shop_pk.clone(),
            actor_role: CommunityRole::ShopManager,
            staff_pubkey: Some(manager_pk.clone()),
            amount_sats: 1_500,
        },
        "t-s4-pos-ok",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected pos error: {error}"),
    };
    assert!(pos_inv.starts_with("lnbc15000n1p"));

    // Revoke with auto_pause_offers = true pauses 2 offers and IMMEDIATELY blocks CreatePosInvoice!
    let paused = match rt.execute_command(
        RuntimeCommand::RevokeStaffDelegation {
            shop_pubkey: shop_pk.clone(),
            staff_pubkey: manager_pk.clone(),
            auto_pause_offers: true,
        },
        "t-s4-revoke",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected revoke error: {error}"),
    };
    assert_eq!(paused, "2");

    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::CreatePosInvoice {
                shop_pubkey: shop_pk.clone(),
                actor_role: CommunityRole::ShopManager,
                staff_pubkey: Some(manager_pk.clone()),
                amount_sats: 1_500,
            },
            "t-s4-pos-revoked",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::MerchantDelegationRevoked
    ));

    // VerifiedMerchant owner can still generate POS invoice without staff_pubkey
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::CreatePosInvoice {
                shop_pubkey: shop_pk.clone(),
                actor_role: CommunityRole::VerifiedMerchant,
                staff_pubkey: None,
                amount_sats: 2_000,
            },
            "t-s4-pos-owner",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // 6. Base58Check L1 mainnet withdrawal works end-to-end through AppRuntime ExecuteSendPayment!
    rt.credit_settled_receive("in-s4-l1", "Seed", 10_000, "t-s4-l1-in")
        .unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-s4-b58".to_string(),
                target: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
                amount_sats: 1_000,
                label: "L1 Cold Storage".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s4-b58-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "idem-s4-b58-testnet".to_string(),
                target: "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn".to_string(),
                amount_sats: 1_000,
                label: "Testnet Rejected".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s4-b58-testnet",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletOnchainAddressInvalid
    ));

    // 7. LockAndWipeSession wipes feed, delegations, wallet, and vault!
    assert!(matches!(
        rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-s4-wipe"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(rt
        .query_townsquare_feed(RelayScope::LocalCommunity)
        .is_empty());
    assert!(rt
        .query_townsquare_feed(RelayScope::PublicInternational)
        .is_empty());
    assert!(rt
        .merchant_delegation_snapshot(&shop_pk, &manager_pk)
        .is_none());
}

#[test]
fn slice4_sec_p4s4_02_caller_vault_ownership_blocks_spoofing_and_cross_actor_claims() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let rng = Arc::new(SeededDeterministicRng::new(9090));
    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());

    // 1. Provision & activate Shop Owner vault (`shop_pk`)
    let shop_pk = rt
        .provision_native_account(rng.as_ref(), "246810", "t-sec02-owner-prov")
        .unwrap();
    let owner_words = rt
        .security()
        .wallet_words_for_backup("t-sec02-owner-words")
        .unwrap()
        .words()
        .to_vec();
    rt.complete_backup_quiz(
        [0, 4, 8],
        [&owner_words[0], &owner_words[4], &owner_words[8]],
        "t-sec02-owner-quiz",
    )
    .unwrap();

    // Owner pairs an active ShopManager (`manager_pk`) AND issues a second unclaimed pairing code (`unclaimed_code`)
    let manager_pk = "e".repeat(64);
    let mgr_code = match rt.execute_command(
        RuntimeCommand::IssueStaffPairing {
            shop_pubkey: shop_pk.clone(),
            role: CommunityRole::ShopManager,
        },
        "t-sec02-issue-mgr",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected issue error: {error}"),
    };
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ClaimStaffPairing {
                pairing_code: mgr_code,
                staff_pubkey: manager_pk.clone(),
            },
            "t-sec02-claim-mgr",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let unclaimed_code = match rt.execute_command(
        RuntimeCommand::IssueStaffPairing {
            shop_pubkey: shop_pk.clone(),
            role: CommunityRole::CashierPos,
        },
        "t-sec02-issue-cashier",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        RuntimeCommandResponse::Err { error } => panic!("unexpected issue error: {error}"),
    };

    // 2. Switch loaded vault to an independent non-owner member (`other_pk != shop_pk`) and activate it
    let other_rng = SeededDeterministicRng::new(9191);
    let other_pk = rt
        .provision_native_account(&other_rng, "135790", "t-sec02-other-prov")
        .unwrap();
    assert_ne!(other_pk, shop_pk);
    assert_ne!(other_pk, manager_pk);
    let other_words = rt
        .security()
        .wallet_words_for_backup("t-sec02-other-words")
        .unwrap()
        .words()
        .to_vec();
    rt.complete_backup_quiz(
        [1, 5, 9],
        [&other_words[1], &other_words[5], &other_words[9]],
        "t-sec02-other-quiz",
    )
    .unwrap();

    // 2a. Non-owner CANNOT spoof `merchant_owner` (`VerifiedMerchant`) for `shop_pk`!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::CreatePosInvoice {
                shop_pubkey: shop_pk.clone(),
                actor_role: CommunityRole::VerifiedMerchant,
                staff_pubkey: None,
                amount_sats: 2_500,
            },
            "t-sec02-spoof-owner",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayMembershipDenied
    ));

    // 2b. Non-owner CANNOT call IssueStaffPairing for `shop_pk`!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::IssueStaffPairing {
                shop_pubkey: shop_pk.clone(),
                role: CommunityRole::CashierPos,
            },
            "t-sec02-spoof-issue",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayMembershipDenied
    ));

    // 2c. Non-owner CANNOT call RevokeStaffDelegation for `shop_pk`!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::RevokeStaffDelegation {
                shop_pubkey: shop_pk.clone(),
                staff_pubkey: manager_pk.clone(),
                auto_pause_offers: true,
            },
            "t-sec02-spoof-revoke",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayMembershipDenied
    ));

    // 2d. Non-owner CANNOT spoof active `manager_pk` horizontally in CreatePosInvoice!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::CreatePosInvoice {
                shop_pubkey: shop_pk.clone(),
                actor_role: CommunityRole::ShopManager,
                staff_pubkey: Some(manager_pk.clone()),
                amount_sats: 1_500,
            },
            "t-sec02-spoof-staff",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayMembershipDenied
    ));

    // 2e. Non-owner CANNOT register offers for `(shop_pk, manager_pk)`!
    assert_eq!(
        rt.register_active_staff_offer(&shop_pk, &manager_pk, "t-sec02-spoof-offer")
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );

    // 2f. Third-party CANNOT claim `unclaimed_code` on behalf of another `staff_pubkey` (`manager_pk`)
    // AND the pairing code MUST NOT be burned!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ClaimStaffPairing {
                pairing_code: unclaimed_code.clone(),
                staff_pubkey: manager_pk.clone(),
            },
            "t-sec02-spoof-claim",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayMembershipDenied
    ));

    // 3. When `other_pk` claims `unclaimed_code` for ITSELF (`caller_pk == staff_pubkey`),
    // it succeeds (proving the code was not burned) and can generate CashierPos invoices for itself!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ClaimStaffPairing {
                pairing_code: unclaimed_code,
                staff_pubkey: other_pk.clone(),
            },
            "t-sec02-self-claim",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(rt
        .merchant_delegation_snapshot(&shop_pk, &other_pk)
        .is_some_and(|s| s.active && s.role == CommunityRole::CashierPos));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::CreatePosInvoice {
                shop_pubkey: shop_pk.clone(),
                actor_role: CommunityRole::CashierPos,
                staff_pubkey: Some(other_pk),
                amount_sats: 1_200,
            },
            "t-sec02-self-pos-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
}

#[test]
fn slice5_dual_vault_handles_profiles_communities_nip17_dms_reports_and_redacted_debug() {
    use app_runtime::DEFAULT_KILIFI_INVITE_CODE;
    use core_types::{LightningAddressState, ProfileSlot};

    let clock = Arc::new(VirtualClock::new(1_700_600_000));
    let rng = Arc::new(SeededDeterministicRng::new(909));
    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());

    let personal_pk = rt
        .provision_native_account(rng.as_ref(), "135790", "t-s5-pers")
        .unwrap();
    let shop_pk = rt
        .provision_shop_account(rng.as_ref(), "246801", "t-s5-shop")
        .unwrap();
    assert_ne!(personal_pk, shop_pk);

    // 1. Reserve Personal handle while LockedUnbacked -> RESERVED_PENDING_BACKUP, lud16 == null
    let reserve_cmd = RuntimeCommand::ReserveLightningHandle {
        slot: ProfileSlot::Personal,
        handle: "Grace_Kimbo".to_string(),
    };
    let dbg_res = format!("{reserve_cmd:?}");
    assert!(dbg_res.contains("<REDACTED_HANDLE>"));
    assert!(!dbg_res.contains("Grace_Kimbo"));

    let res_json: serde_json::Value = match rt.execute_command(reserve_cmd, "t-s5-res") {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Ok reservation, got {other:?}"),
    };
    assert_eq!(res_json["slot"], "personal");
    assert_eq!(res_json["handle"], "grace_kimbo");
    assert_eq!(res_json["domain"], "rindingvijk.com");
    assert_eq!(res_json["lud16"], "grace_kimbo@rindingvijk.com");
    assert!(res_json["active_lud16"].is_null());
    assert_eq!(res_json["state"], "RESERVED_PENDING_BACKUP");
    assert_eq!(res_json["address_rail_mode"], "shared_fallback_domain");
    // Decision A2: active snapshot lud16 MUST remain None while LockedUnbacked!
    let pre_quiz_snap = rt.query_profile_state();
    assert!(pre_quiz_snap.personal_profile.lud16.is_none());
    assert_eq!(
        pre_quiz_snap.personal_profile.reserved_lud16.as_deref(),
        Some("grace_kimbo@rindingvijk.com")
    );
    assert_eq!(
        pre_quiz_snap.personal_profile.lud16_state,
        LightningAddressState::ReservedPendingBackup
    );

    // 2. Decision A2 blocks BYO lud16 while LockedUnbacked
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SetCustomByoLightningAddress {
                slot: ProfileSlot::Personal,
                lud16: "grace@alby.example".to_string(),
            },
            "t-s5-byo-lock",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletBackupRequired
    ));

    // 3. Complete Personal backup quiz -> automatically promotes reserved handle to ACTIVE_SPARK_BOUND!
    let p_words = rt
        .security()
        .wallet_words_for_backup("t-s5-pwords")
        .unwrap()
        .words()
        .to_vec();
    assert_eq!(
        rt.complete_backup_quiz([0, 4, 11], [&p_words[0], &p_words[4], &p_words[11]], "t-s5-pquiz")
            .unwrap(),
        WalletBackupState::Active
    );
    let prof_snap = rt.query_profile_state();
    assert_eq!(
        prof_snap.personal_profile.address_state,
        LightningAddressState::ActiveSparkBound
    );
    assert_eq!(
        prof_snap.personal_profile.lud16.as_deref(),
        Some("grace_kimbo@rindingvijk.com")
    );

    // 4. Dual-Vault Spend PIN Isolation (`SEC-P4S5-05`):
    //    Unlocking Personal Spend PIN NEVER unlocks Shop BYO lud16 when Shop vault is provisioned!
    let s_words = rt
        .security()
        .shop_wallet_words_for_backup("t-s5-swords")
        .unwrap()
        .words()
        .to_vec();
    assert_eq!(
        rt.complete_shop_backup_quiz(
            [1, 6, 10],
            [&s_words[1], &s_words[6], &s_words[10]],
            "t-s5-squiz"
        )
        .unwrap(),
        WalletBackupState::Active
    );
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("135790"),
            },
            "t-s5-ppin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SetCustomByoLightningAddress {
                slot: ProfileSlot::Shop,
                lud16: "mamagrace@pay.kimbo.example".to_string(),
            },
            "t-s5-shop-nopin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));
    // Unlocking dedicated Shop Spend PIN succeeds and stamps 72h anti-swap warning!
    rt.unlock_shop_spend_pin("246801", "t-s5-spin").unwrap();
    let shop_byo: serde_json::Value = match rt.execute_command(
        RuntimeCommand::SetCustomByoLightningAddress {
            slot: ProfileSlot::Shop,
            lud16: "mamagrace@pay.kimbo.example".to_string(),
        },
        "t-s5-shop-byo",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Shop BYO Ok, got {other:?}"),
    };
    assert_eq!(shop_byo["state"], "ACTIVE_BYO_OVERRIDE");
    assert_eq!(shop_byo["payout_target_changed_recently"], true);

    // 5. Publish kind:0 profiles for Personal and Shop (signed by their distinct vaults!)
    let p_ev: NostrEventEnvelope = match rt.execute_command(
        RuntimeCommand::PublishProfileMetadata {
            slot: ProfileSlot::Personal,
            display_name: "Grace W.".to_string(),
            about: "Kimbo neighbor".to_string(),
            picture_url: None,
            banner_url: None,
            website: Some("https://kimbo.bitcoinbabies.org".to_string()),
            neighborhood_label: Some("Kimbo Center".to_string()),
            linked_shop_pubkey: Some(shop_pk.clone()),
            linked_owner_pubkey: None,
        },
        "t-s5-pub-p",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected kind:0 personal, got {other:?}"),
    };
    assert_eq!(p_ev.pubkey, personal_pk);
    verify_nostr_event_signature(&p_ev, "t-s5-ver-p").unwrap();

    let s_ev: NostrEventEnvelope = match rt.execute_command(
        RuntimeCommand::PublishProfileMetadata {
            slot: ProfileSlot::Shop,
            display_name: "Mama Grace Stall".to_string(),
            about: "Organic greens".to_string(),
            picture_url: None,
            banner_url: None,
            website: None,
            neighborhood_label: Some("Stall #4".to_string()),
            linked_shop_pubkey: None,
            linked_owner_pubkey: Some(personal_pk.clone()),
        },
        "t-s5-pub-s",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected kind:0 shop, got {other:?}"),
    };
    assert_eq!(s_ev.pubkey, shop_pk);
    verify_nostr_event_signature(&s_ev, "t-s5-ver-s").unwrap();

    // 6. Join 2nd community (`kilifi-coast`) with seeded invite & switch communities
    let join_cmd = RuntimeCommand::JoinCommunityWithInvite {
        relay_url: "wss://kilifi.circular.example".to_string(),
        invite_code: DEFAULT_KILIFI_INVITE_CODE.to_string(),
    };
    let dbg_join = format!("{join_cmd:?}");
    assert!(!dbg_join.contains(DEFAULT_KILIFI_INVITE_CODE));
    let joined: serde_json::Value = match rt.execute_command(join_cmd, "t-s5-join") {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected join Ok, got {other:?}"),
    };
    assert_eq!(joined["community_id"], "kilifi-coast");
    assert_eq!(joined["lnurl_domain"], "kilifi.circular.example");
    assert_eq!(rt.query_wallet_snapshot().community_name, "Kilifi Circular Economy");

    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SwitchActiveCommunity {
                community_id: "kijiji-local".to_string(),
            },
            "t-s5-sw",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert_eq!(
        rt.query_wallet_snapshot().community_name,
        "Kijiji Community"
    );

    // 7. Send NIP-17 DM (NIP-04 rejected!) & Submit double-ephemeral confidential report (0 reporter pubkey!)
    let peer_pk = "d".repeat(64);
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendPrivateDm {
                recipient_pubkey: peer_pk.clone(),
                content: "Secret note".to_string(),
                protocol: "nip04".to_string(),
            },
            "t-s5-dm04",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayNip04Forbidden
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendPrivateDm {
                recipient_pubkey: peer_pk,
                content: "See you at the stall!".to_string(),
                protocol: "nip17".to_string(),
            },
            "t-s5-dm17",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert_eq!(rt.query_private_dms().len(), 1);

    let report_json = match rt.execute_command(
        RuntimeCommand::SubmitConfidentialReport {
            category: "scam_or_phishing".to_string(),
            target_ref: "ev_fake_123".to_string(),
        },
        "t-s5-rep",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        other => panic!("expected report Ok, got {other:?}"),
    };
    assert!(!report_json.contains(&personal_pk));
    let rep_val: serde_json::Value = serde_json::from_str(&report_json).unwrap();
    assert_eq!(rep_val["report_id"], rep_val["report_nonce"]);
    assert_eq!(rep_val["is_p0_urgent"], true);
    assert_eq!(rep_val["outer_kind"], 1059);
    assert_eq!(rep_val["inner_kind"], 1984);

    // 8. LockAndWipeSession wipes BOTH vaults, handles, profiles, and DMs!
    assert!(matches!(
        rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-s5-wipe"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(!rt.security().has_loaded_vault());
    assert!(!rt.security().has_loaded_shop_vault());
    assert!(rt.query_private_dms().is_empty());
    assert_eq!(
        rt.query_profile_state().personal_profile.address_state,
        LightningAddressState::Unclaimed
    );
}

#[test]
fn slice5_remediation_shop_vault_strict_fail_closed_pin_isolation_cross_slot_and_guards() {
    use core_types::{LightningAddressState, ProfileSlot};

    let clock = Arc::new(VirtualClock::new(1_700_650_000));
    let rng = Arc::new(SeededDeterministicRng::new(5505));
    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());

    // 0. Unloaded native runtime & Web runtime fail closed on `issue_community_invite` (`SEC-P4S5-CODE-05`)
    assert_eq!(
        rt.issue_community_invite(
            "wss://fresh.community.example",
            &"a".repeat(64),
            CommunityRole::Neighbor,
            1,
            "t-inv-unloaded",
        )
        .unwrap_err()
        .code,
        ErrorCode::KeystoreUnavailable
    );
    let web_rt = AppRuntime::new_with_entropy(true, clock.clone(), rng.clone());
    assert_eq!(
        web_rt
            .provision_shop_account(rng.as_ref(), "246801", "t-web-shop")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );
    assert_eq!(
        web_rt
            .issue_community_invite(
                "wss://fresh.community.example",
                &"a".repeat(64),
                CommunityRole::Neighbor,
                1,
                "t-inv-web",
            )
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );

    // 1. Provision ONLY Personal vault, activate it, and unlock Personal Spend PIN!
    let personal_pk = rt
        .provision_native_account(rng.as_ref(), "135790", "t-r5-pers")
        .unwrap();
    let p_words = rt
        .security()
        .wallet_words_for_backup("t-r5-pwords")
        .unwrap()
        .words()
        .to_vec();
    assert_eq!(
        rt.complete_backup_quiz([0, 5, 11], [&p_words[0], &p_words[5], &p_words[11]], "t-r5-pquiz")
            .unwrap(),
        WalletBackupState::Active
    );
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("135790"),
            },
            "t-r5-ppin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // SEC-P4S5-CODE-03: With shop_vault == None, EVERY Shop security boundary MUST fail closed (0 Personal fallback!)
    assert_eq!(
        rt.security().slot_backup_state(ProfileSlot::Shop),
        WalletBackupState::LockedUnbacked
    );
    assert_eq!(
        rt.security()
            .guard_slot_spend_pin(ProfileSlot::Shop, "t-r5-shop-pin-none")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );
    assert_eq!(
        rt.security()
            .sign_and_validate_egress_event_for_slot(
                ProfileSlot::Shop,
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &[],
                0,
                vec![vec!["-".to_string()]],
                "{}".to_string(),
                rng.as_ref(),
                "t-r5-shop-sign-none",
            )
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );
    let snap_no_shop = rt.query_profile_state();
    assert_eq!(snap_no_shop.personal_profile.pubkey_hex64.as_deref(), Some(personal_pk.as_str()));
    assert!(snap_no_shop.shop_profile.pubkey_hex64.is_none());
    assert!(snap_no_shop.shop_profile.pubkey.is_none());

    // Shop handle reserve, Shop BYO, and Shop kind:0 ALL fail closed with KEYSTORE_UNAVAILABLE!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ReserveLightningHandle {
                slot: ProfileSlot::Shop,
                handle: "mama_stall".to_string(),
            },
            "t-r5-shop-res-none",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SetCustomByoLightningAddress {
                slot: ProfileSlot::Shop,
                lud16: "shop@pay.kimbo.example".to_string(),
            },
            "t-r5-shop-byo-none",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishProfileMetadata {
                slot: ProfileSlot::Shop,
                display_name: "Unprovisioned Shop".to_string(),
                about: "Should fail".to_string(),
                picture_url: None,
                banner_url: None,
                website: None,
                neighborhood_label: None,
                linked_shop_pubkey: None,
                linked_owner_pubkey: Some(personal_pk.clone()),
            },
            "t-r5-shop-k0-none",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
    ));

    // Cross-slot link misuse on Personal (`linked_owner_pubkey.is_some()`) rejected!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishProfileMetadata {
                slot: ProfileSlot::Personal,
                display_name: "Grace".to_string(),
                about: "Neighbor".to_string(),
                picture_url: None,
                banner_url: None,
                website: None,
                neighborhood_label: None,
                linked_shop_pubkey: None,
                linked_owner_pubkey: Some("b".repeat(64)),
            },
            "t-r5-cross-pers",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ProfileMetadataInvalid
    ));

    // 2. Provision independent Shop vault -> Personal backup quiz NEVER promotes Shop reserved handle!
    let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
    let p2 = rt2
        .provision_native_account(rng.as_ref(), "111222", "t-r5-p2")
        .unwrap();
    let s2 = rt2
        .provision_shop_account(rng.as_ref(), "333444", "t-r5-s2")
        .unwrap();
    assert_ne!(p2, s2);
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ReserveLightningHandle {
                slot: ProfileSlot::Personal,
                handle: "pers_handle".to_string(),
            },
            "t-r5-p2-res",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ReserveLightningHandle {
                slot: ProfileSlot::Shop,
                handle: "shop_handle".to_string(),
            },
            "t-r5-s2-res",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let p2_words = rt2
        .security()
        .wallet_words_for_backup("t-r5-p2w")
        .unwrap()
        .words()
        .to_vec();
    assert_eq!(
        rt2.complete_backup_quiz([0, 3, 9], [&p2_words[0], &p2_words[3], &p2_words[9]], "t-r5-p2q")
            .unwrap(),
        WalletBackupState::Active
    );
    let mid_snap = rt2.query_profile_state();
    assert_eq!(
        mid_snap.personal_profile.address_state,
        LightningAddressState::ActiveSparkBound
    );
    assert_eq!(
        mid_snap.shop_profile.address_state,
        LightningAddressState::ReservedPendingBackup
    );
    assert!(mid_snap.shop_profile.lud16.is_none());

    // 3. Complete Shop 3-word backup quiz -> promotes Shop reserved handle; Personal PIN NEVER authorizes Shop!
    let s2_words = rt2
        .security()
        .shop_wallet_words_for_backup("t-r5-s2w")
        .unwrap()
        .words()
        .to_vec();
    assert_eq!(
        rt2.complete_shop_backup_quiz(
            [1, 6, 10],
            [&s2_words[1], &s2_words[6], &s2_words[10]],
            "t-r5-s2q",
        )
        .unwrap(),
        WalletBackupState::Active
    );
    let after_shop_quiz = rt2.query_profile_state();
    assert_eq!(
        after_shop_quiz.shop_profile.address_state,
        LightningAddressState::ActiveSparkBound
    );
    assert_eq!(
        after_shop_quiz.shop_profile.lud16.as_deref(),
        Some("shop_handle@rindingvijk.com")
    );

    // Unlock Personal PIN -> active Shop handle rename (`CR-P4S5-02`) AND Shop BYO MUST STILL fail with PinLockedCooldown!
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("111222"),
            },
            "t-r5-p2-pin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ReserveLightningHandle {
                slot: ProfileSlot::Shop,
                handle: "shop_renamed".to_string(),
            },
            "t-r5-s2-ren-nopin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::SetCustomByoLightningAddress {
                slot: ProfileSlot::Shop,
                lud16: "stall@pay.kimbo.example".to_string(),
            },
            "t-r5-s2-byo-nopin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));

    // UnlockShopSpendPin redacts Debug, serializes as `"unlock_shop_spend_pin"`, rejects Personal PIN, and unlocks Shop!
    let shop_unlock_cmd = RuntimeCommand::UnlockShopSpendPin {
        pin: RedactedPin::from("333444"),
    };
    let dbg_shop_unlock = format!("{shop_unlock_cmd:?}");
    assert!(dbg_shop_unlock.contains("<REDACTED_PIN>"));
    assert!(!dbg_shop_unlock.contains("333444"));
    let cmd_json = serde_json::to_string(&shop_unlock_cmd).unwrap();
    assert!(cmd_json.contains(r#""command":"unlock_shop_spend_pin""#));
    assert_eq!(
        serde_json::from_str::<RuntimeCommand>(&cmd_json).unwrap(),
        shop_unlock_cmd
    );

    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::UnlockShopSpendPin {
                pin: RedactedPin::from("111222"),
            },
            "t-r5-s2-wrong-pin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));
    // Advance past 1st failed-PIN backoff cooldown before unlocking with the true Shop PIN
    clock.advance_seconds(core_types::SPEND_PIN_BACKOFF_SECONDS[0] as i64 + 1);
    assert!(matches!(
        rt2.execute_command(shop_unlock_cmd, "t-r5-s2-ok-pin"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ReserveLightningHandle {
                slot: ProfileSlot::Shop,
                handle: "shop_renamed".to_string(),
            },
            "t-r5-s2-ren-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::SetCustomByoLightningAddress {
                slot: ProfileSlot::Shop,
                lud16: "stall@pay.kimbo.example".to_string(),
            },
            "t-r5-s2-byo-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Cross-slot link misuse on Shop (`linked_shop_pubkey.is_some()`) rejected!
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::PublishProfileMetadata {
                slot: ProfileSlot::Shop,
                display_name: "Stall".to_string(),
                about: "Greens".to_string(),
                picture_url: None,
                banner_url: None,
                website: None,
                neighborhood_label: None,
                linked_shop_pubkey: Some(s2),
                linked_owner_pubkey: None,
            },
            "t-r5-cross-shop",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ProfileMetadataInvalid
    ));

    // 4. `issue_community_invite` rejects spoofed issuer_pubkey & succeeds for loaded vault owner (`SEC-P4S5-CODE-05`)
    assert_eq!(
        rt.issue_community_invite(
            "wss://fresh.community.example",
            &"f".repeat(64),
            CommunityRole::Neighbor,
            1,
            "t-inv-spoof",
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayMembershipDenied
    );
    let issued_code = rt
        .issue_community_invite(
            "wss://fresh.community.example",
            &personal_pk,
            CommunityRole::Neighbor,
            1,
            "t-inv-ok",
        )
        .unwrap();
    assert!(issued_code.starts_with("inv_") && issued_code.len() == 36);

    // 5. `submit_confidential_report` enforces Zero-GPS on `seal_ev` (`SEC-P4S5-CODE-07` #4)
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SubmitConfidentialReport {
                category: "physical_safety".to_string(),
                target_ref: "incident at -1.2921, 36.8219".to_string(),
            },
            "t-rep-gps",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ZeroGpsViolation
    ));
}

fn activate_personal_and_shop(
    rt: &AppRuntime,
    rng: &SeededDeterministicRng,
    personal_pin: &str,
    shop_pin: &str,
) -> (String, String) {
    let p_pk = rt
        .provision_native_account(rng, personal_pin, "t-s6-p-prov")
        .unwrap();
    let p_words = rt
        .security()
        .wallet_words_for_backup("t-s6-p-words")
        .unwrap()
        .words()
        .to_vec();
    rt.complete_backup_quiz(
        [0, 4, 8],
        [&p_words[0], &p_words[4], &p_words[8]],
        "t-s6-p-quiz",
    )
    .unwrap();

    let s_pk = rt
        .provision_shop_account(rng, shop_pin, "t-s6-s-prov")
        .unwrap();
    let s_words = rt
        .security()
        .shop_wallet_words_for_backup("t-s6-s-words")
        .unwrap()
        .words()
        .to_vec();
    rt.complete_shop_backup_quiz(
        [1, 5, 9],
        [&s_words[1], &s_words[5], &s_words[9]],
        "t-s6-s-quiz",
    )
    .unwrap();

    (p_pk, s_pk)
}

#[test]
fn slice6_send_nip57_zap_local_public_slot_isolation_comment_strip_dup_guard_and_step6_validation() {
    let clock = Arc::new(VirtualClock::new(1_700_800_000));
    let rng = Arc::new(SeededDeterministicRng::new(6001));
    let persistence = Arc::new(InMemoryLocalPersistence::new());
    let lnurl = Arc::new(MockLnurlHttpClient::new());
    let rt = AppRuntime::new_with_ports(
        false,
        clock.clone(),
        rng.clone(),
        persistence.clone(),
        lnurl.clone(),
    );

    let (_personal_pk, shop_pk) = activate_personal_and_shop(&rt, &rng, "246810", "135790");
    rt.credit_settled_receive("in-s6-p", "Personal Seed", 50_000, "t-s6-p-in")
        .unwrap();
    rt.credit_settled_receive_for_slot(
        ProfileSlot::Shop,
        "in-s6-s",
        "Shop Seed",
        30_000,
        "t-s6-s-in",
    )
    .unwrap();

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

    // 1. Unlock ONLY Personal Spend PIN -> Shop slot zap MUST fail closed (`PinLockedCooldown`), 0 HTTP calls!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-s6-pin-p",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let shop_zap_cmd = RuntimeCommand::SendNip57Zap {
        idempotency_key: "zap-shop-locked".to_string(),
        slot: ProfileSlot::Shop,
        recipient_pubkey: recipient_pk.clone(),
        recipient_lud16: "grace@kijiji.app".to_string(),
        amount_sats: 1_000,
        scope: RelayScope::LocalCommunity,
        origin_scope: None,
        target_event_id: None,
        target_address: None,
        comment: "Secret note".to_string(),
        is_restricted_channel: false,
        public_relays: vec![],
        confirmed_target_sha256: None,
        relay_payout_target_updated_at_unix: None,
    };
    // Redacted Debug check (`SEC-P4S6-SPEC-11`)
    let dbg_str = format!("{shop_zap_cmd:?}");
    assert!(dbg_str.contains("<REDACTED_PUBKEY>"));
    assert!(dbg_str.contains("<REDACTED_LUD16>"));
    assert!(dbg_str.contains("<REDACTED_COMMENT>"));
    assert!(!dbg_str.contains(&recipient_pk));
    assert!(!dbg_str.contains("grace@kijiji.app"));
    assert!(!dbg_str.contains("Secret note"));

    assert!(matches!(
        rt.execute_command(shop_zap_cmd, "t-s6-shop-locked"),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
    ));
    assert_eq!(lnurl.request_count(), 0);
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 50_000);
    assert_eq!(
        rt.query_wallet_snapshot_for_slot(ProfileSlot::Shop).balance_sats,
        30_000
    );

    // 2. Unlock Shop Spend PIN -> Shop slot zap signs with `shop_pk` & debits ONLY `shop_wallet` (`SEC-P4S6-SPEC-02`)!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockShopSpendPin {
                pin: RedactedPin::from("135790"),
            },
            "t-s6-pin-s",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let shop_ok = rt.execute_command(
        RuntimeCommand::SendNip57Zap {
            idempotency_key: "zap-shop-1".to_string(),
            slot: ProfileSlot::Shop,
            recipient_pubkey: recipient_pk.clone(),
            recipient_lud16: "grace@kijiji.app".to_string(),
            amount_sats: 1_000,
            scope: RelayScope::LocalCommunity,
            origin_scope: None,
            target_event_id: None,
            target_address: None,
            comment: "Maternal private context".to_string(),
            is_restricted_channel: true, // Mode C -> MUST strip comment to ""!
            public_relays: vec![],
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
        },
        "t-s6-shop-ok",
    );
    let shop_dto: SendNip57ZapReceiptDto = match shop_ok {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        RuntimeCommandResponse::Err { error } => panic!("unexpected shop zap error: {error}"),
    };
    verify_nostr_event_signature(&shop_dto.zap_request_event, "t-s6-sig").unwrap();
    assert_eq!(shop_dto.zap_request_event.pubkey, shop_pk);
    assert!(shop_dto.zap_request_event.has_nip70_protected_tag());
    // SEC-P4S6-SPEC-03: restricted channel on Mode C strips comment BEFORE signing/HTTP!
    assert!(shop_dto.zap_request_event.content.is_empty());
    let sent_nostr = lnurl.captured_nostr_requests();
    assert!(!sent_nostr.last().unwrap().contains("Maternal private context"));
    // Shop wallet debited ONLY; Personal wallet & activities untouched!
    assert_eq!(
        rt.query_wallet_snapshot_for_slot(ProfileSlot::Shop).balance_sats,
        29_000
    );
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 50_000);
    assert_eq!(rt.query_wallet_snapshot().activities.len(), 1); // only seed credit
    let shop_acts = rt.query_wallet_snapshot_for_slot(ProfileSlot::Shop).activities;
    assert_eq!(shop_acts[0].label, format!("Zap · {}", &recipient_pk[..8]));
    assert!(!shop_acts[0].label.contains("grace@kijiji.app"));
    // DTO Debug redacts zap_request_event & bolt11_payment_hash (`SEC-P4S6-SPEC-11`)
    let dto_dbg = format!("{shop_dto:?}");
    assert!(dto_dbg.contains("<REDACTED_ZAP_REQUEST_EVENT>"));
    assert!(dto_dbg.contains("<REDACTED_PAYMENT_HASH>"));
    assert!(!dto_dbg.contains(&shop_dto.bolt11_payment_hash));

    // 3. Pre-HTTP 120s duplicate guard blocks immediate repeat with 0 additional HTTP calls!
    let reqs_before_dup = lnurl.request_count();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "zap-shop-dup-different-key".to_string(),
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
            },
            "t-s6-dup",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletDuplicatePaymentGuard
    ));
    assert_eq!(lnurl.request_count(), reqs_before_dup);

    // 4. Dual-Scope Firewall: LocalCommunity origin -> PublicInternational zap blocked (0 HTTP calls)!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "zap-cross-scope".to_string(),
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
            },
            "t-s6-cross",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayScopeLeakBlocked
    ));
    assert_eq!(lnurl.request_count(), reqs_before_dup);

    // Smuggling catalog community relay (Kilifi) or Blossom host into PublicInternational fails closed!
    for smuggled in [
        "wss://kilifi.circular.example",
        "wss://media.kijiji.example",
    ] {
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SendNip57Zap {
                    idempotency_key: format!("zap-smug-{smuggled}"),
                    slot: ProfileSlot::Personal,
                    recipient_pubkey: recipient_pk.clone(),
                    recipient_lud16: "grace@kijiji.app".to_string(),
                    amount_sats: 500,
                    scope: RelayScope::PublicInternational,
                    origin_scope: Some(RelayScope::PublicInternational),
                    target_event_id: None,
                    target_address: None,
                    comment: String::new(),
                    is_restricted_channel: false,
                    public_relays: vec![smuggled.to_string()],
                    confirmed_target_sha256: None,
                    relay_payout_target_updated_at_unix: None,
                },
                "t-s6-smug",
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayScopeLeakBlocked
        ));
    }
    assert_eq!(lnurl.request_count(), reqs_before_dup);

    // 5. Mode A self-hosted LNURL preserves restricted-channel comment & enforces authoritative NIP-11 pubkey pin!
    let mode_a_pk = "f".repeat(64);
    rt.configure_active_community_lnurl_profile(
        CommunityLnurlMode::SelfHostedCommunityLnurl,
        "kimbo.circular.example",
        Some(mode_a_pk.clone()),
        "t-s6-modea",
    )
    .unwrap();
    let mode_a_recipient = "c".repeat(64);
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://kimbo.circular.example/.well-known/lnurlp/amina".to_string(),
        callback_url: "https://kimbo.circular.example/lnurlp/amina/callback".to_string(),
        nostr_pubkey: "9".repeat(64), // WRONG pubkey vs NIP-11 pin -> MUST fail!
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
                idempotency_key: "zap-modea-badpin".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: mode_a_recipient.clone(),
                recipient_lud16: "amina@kimbo.circular.example".to_string(),
                amount_sats: 1_500,
                scope: RelayScope::LocalCommunity,
                origin_scope: None,
                target_event_id: None,
                target_address: None,
                comment: "Mode A self-hosted note".to_string(),
                is_restricted_channel: true,
                public_relays: vec![],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s6-badpin",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletZapReceiptInvalid
    ));
    // Step 6 deterministic failure released the pre-HTTP guard -> fixing NIP-11 pubkey allows immediate retry!
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://kimbo.circular.example/.well-known/lnurlp/amina".to_string(),
        callback_url: "https://kimbo.circular.example/lnurlp/amina/callback".to_string(),
        nostr_pubkey: mode_a_pk,
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_800_000,
        invoice_expiry_seconds: 600,
        override_bolt11_amount_msat: None,
        tamper_description_hash: false,
    });
    let mode_a_ok = rt.execute_command(
        RuntimeCommand::SendNip57Zap {
            idempotency_key: "zap-modea-ok".to_string(),
            slot: ProfileSlot::Personal,
            recipient_pubkey: mode_a_recipient,
            recipient_lud16: "amina@kimbo.circular.example".to_string(),
            amount_sats: 1_500,
            scope: RelayScope::LocalCommunity,
            origin_scope: None,
            target_event_id: None,
            target_address: None,
            comment: "Mode A self-hosted note".to_string(),
            is_restricted_channel: true,
            public_relays: vec![],
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
        },
        "t-s6-modea-ok",
    );
    let mode_a_dto: SendNip57ZapReceiptDto = match mode_a_ok {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        RuntimeCommandResponse::Err { error } => panic!("unexpected Mode A zap error: {error}"),
    };
    assert_eq!(mode_a_dto.zap_request_event.content, "Mode A self-hosted note");
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 48_500);

    // 6. Anti-self-sign, tampered amount, tampered description_hash, and expired BOLT11 fail closed!
    let self_sign_recipient = "8".repeat(64);
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://pay.example.org/.well-known/lnurlp/self".to_string(),
        callback_url: "https://pay.example.org/cb/self".to_string(),
        nostr_pubkey: self_sign_recipient.clone(), // == recipient_pubkey!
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
                idempotency_key: "zap-selfsign".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: self_sign_recipient,
                recipient_lud16: "self@pay.example.org".to_string(),
                amount_sats: 1_000,
                scope: RelayScope::PublicInternational,
                origin_scope: Some(RelayScope::PublicInternational),
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec!["wss://relay.damus.io".to_string()],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s6-self",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletZapReceiptInvalid
    ));

    let fault_recipient = "7".repeat(64);
    // Tampered BOLT11 amount -> WalletPaymentTargetMismatch
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://pay.example.org/.well-known/lnurlp/fault".to_string(),
        callback_url: "https://pay.example.org/cb/fault".to_string(),
        nostr_pubkey: lnurl_signer_pk.clone(),
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_800_000,
        invoice_expiry_seconds: 600,
        override_bolt11_amount_msat: Some(Some(9_999_000)),
        tamper_description_hash: false,
    });
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "zap-badamt".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: fault_recipient.clone(),
                recipient_lud16: "fault@pay.example.org".to_string(),
                amount_sats: 1_000,
                scope: RelayScope::PublicInternational,
                origin_scope: Some(RelayScope::PublicInternational),
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec!["wss://relay.damus.io".to_string()],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s6-badamt",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPaymentTargetMismatch
    ));

    // Tampered description_hash -> WalletPaymentTargetMismatch
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://pay.example.org/.well-known/lnurlp/fault".to_string(),
        callback_url: "https://pay.example.org/cb/fault".to_string(),
        nostr_pubkey: lnurl_signer_pk.clone(),
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_800_000,
        invoice_expiry_seconds: 600,
        override_bolt11_amount_msat: None,
        tamper_description_hash: true,
    });
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "zap-baddh".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: fault_recipient.clone(),
                recipient_lud16: "fault@pay.example.org".to_string(),
                amount_sats: 1_000,
                scope: RelayScope::PublicInternational,
                origin_scope: Some(RelayScope::PublicInternational),
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec!["wss://relay.damus.io".to_string()],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s6-baddh",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPaymentTargetMismatch
    ));

    // Expired BOLT11 via ClockPort -> WalletInvoiceExpired
    lnurl.register_nip57_endpoint(MockNip57EndpointConfig {
        lnurlp_url: "https://pay.example.org/.well-known/lnurlp/fault".to_string(),
        callback_url: "https://pay.example.org/cb/fault".to_string(),
        nostr_pubkey: lnurl_signer_pk,
        min_sendable_msat: 1_000,
        max_sendable_msat: 10_000_000_000,
        comment_allowed: Some(140),
        invoice_timestamp_unix: 1_700_799_000,
        invoice_expiry_seconds: 600, // expired at 1_700_799_600 < now 1_700_800_000
        override_bolt11_amount_msat: None,
        tamper_description_hash: false,
    });
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SendNip57Zap {
                idempotency_key: "zap-expired".to_string(),
                slot: ProfileSlot::Personal,
                recipient_pubkey: fault_recipient,
                recipient_lud16: "fault@pay.example.org".to_string(),
                amount_sats: 1_000,
                scope: RelayScope::PublicInternational,
                origin_scope: Some(RelayScope::PublicInternational),
                target_event_id: None,
                target_address: None,
                comment: String::new(),
                is_restricted_channel: false,
                public_relays: vec!["wss://relay.damus.io".to_string()],
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-s6-exp",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletInvoiceExpired
    ));
    assert_eq!(rt.query_wallet_snapshot().balance_sats, 48_500);
    // Zero secret/PII bytes persisted into LocalPersistencePort!
    persistence.assert_zero_secret_bytes("t-s6-zero-pii").unwrap();
}

#[test]
fn slice6_customer_side_72h_anti_swap_pin_persistence_toctou_replay_wipe_restart_and_bolt11_separation() {
    let clock = Arc::new(VirtualClock::new(1_700_900_000));
    let rng = Arc::new(SeededDeterministicRng::new(6002));
    let persistence = Arc::new(InMemoryLocalPersistence::new());
    let lnurl = Arc::new(MockLnurlHttpClient::new());
    let rt = AppRuntime::new_with_ports(
        false,
        clock.clone(),
        rng.clone(),
        persistence.clone(),
        lnurl.clone(),
    );

    let (_p_pk, _s_pk) = activate_personal_and_shop(&rt, &rng, "246810", "135790");
    rt.credit_settled_receive("in-s6-as", "Seed", 100_000, "t-as-in")
        .unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-as-pin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let merchant_pk = "a".repeat(64);

    // 1. First sighting of `mama@kijiji.app` succeeds & stores ONLY zero-PII SHA-256 pin!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-pay-1".to_string(),
                target: "mama@kijiji.app".to_string(),
                amount_sats: 1_000,
                label: "Groceries".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-1",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    persistence.assert_zero_secret_bytes("t-as-pii-1").unwrap();

    // 2. Representation toggle to equivalent `https://KIJIJI.APP:443/.well-known/lnurlp/MAMA/`
    //    hashes identically -> zero false positive!
    clock.advance_seconds(125);
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-pay-2".to_string(),
                target: "https://KIJIJI.APP:443/.well-known/lnurlp/MAMA/".to_string(),
                amount_sats: 1_100,
                label: "Groceries 2".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-2",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // 3. Ephemeral BOLT11 invoice with recent relay_ts warns WITHOUT overwriting `merchant_payout_pins[merchant_pk]`!
    let bolt11_inv = match rt.execute_command(
        RuntimeCommand::CreateReceiveInvoice { amount_sats: 1_200 },
        "t-as-inv",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        other => panic!("expected invoice, got {other:?}"),
    };
    let pin_before_bolt11 = persistence
        .get(NS_MERCHANT_PAYOUT_PINS, &merchant_pk)
        .unwrap()
        .unwrap();
    let b11_err = match rt.execute_command(
        RuntimeCommand::ExecuteSendPayment {
            idempotency_key: "as-pay-b11-1".to_string(),
            target: bolt11_inv.clone(),
            amount_sats: 1_200,
            label: "Counter Invoice".to_string(),
            merchant_pubkey: Some(merchant_pk.clone()),
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: Some(clock.now_unix() - 60),
        },
        "t-as-b11-warn",
    ) {
        RuntimeCommandResponse::Err { error } => error,
        other => panic!("expected 72h warning on ephemeral BOLT11, got {other:?}"),
    };
    assert_eq!(b11_err.code, ErrorCode::WalletPayoutTargetRecentlyChanged);
    let b11_hash = b11_err
        .safe_detail
        .as_deref()
        .unwrap()
        .strip_prefix("confirm_target_sha256=")
        .unwrap()
        .to_string();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-pay-b11-2".to_string(),
                target: bolt11_inv,
                amount_sats: 1_200,
                label: "Counter Invoice".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(b11_hash),
                relay_payout_target_updated_at_unix: Some(clock.now_unix() - 60),
            },
            "t-as-b11-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert_eq!(
        persistence
            .get(NS_MERCHANT_PAYOUT_PINS, &merchant_pk)
            .unwrap()
            .unwrap(),
        pin_before_bolt11,
        "ephemeral BOLT11 MUST NEVER overwrite pinned merchant target!"
    );

    // 4. `merchant_pubkey: None` STILL enforces 72h warning when `relay_payout_target_updated_at_unix` is recent!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-none-pk".to_string(),
                target: "other@kijiji.app".to_string(),
                amount_sats: 1_000,
                label: "Anon".to_string(),
                merchant_pubkey: None,
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: Some(clock.now_unix() - 10),
            },
            "t-as-none-pk",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPayoutTargetRecentlyChanged
    ));

    // Malformed `merchant_pubkey` fails closed with `ProfileMetadataInvalid` (never skips pinning!)
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-bad-pk".to_string(),
                target: "mama@kijiji.app".to_string(),
                amount_sats: 1_000,
                label: "Bad PK".to_string(),
                merchant_pubkey: Some("not-hex64".to_string()),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-bad-pk",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ProfileMetadataInvalid
    ));

    // 5. `LockAndWipeSession` (`wipe_all_volatile_state`) MUST PRESERVE durable `merchant_payout_pins`,
    //    AND cold restart via `reload_from_snapshot()` MUST retain the pin!
    assert!(matches!(
        rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-as-wipe"),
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
    let (_p2, _s2) = activate_personal_and_shop(&rt2, &rng, "246810", "135790");
    rt2.credit_settled_receive("in-s6-as2", "Seed2", 100_000, "t-as2-in")
        .unwrap();
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-as2-pin",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // 6. Silent swap to `attacker@evil.example` (even with `relay_ts: None`!) -> BLOCKED!
    let swap_err = match rt2.execute_command(
        RuntimeCommand::ExecuteSendPayment {
            idempotency_key: "as-swap-1".to_string(),
            target: "attacker@evil.example".to_string(),
            amount_sats: 2_000,
            label: "Swapped".to_string(),
            merchant_pubkey: Some(merchant_pk.clone()),
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
        },
        "t-as-swap-blk",
    ) {
        RuntimeCommandResponse::Err { error } => error,
        other => panic!("expected swap block after restart, got {other:?}"),
    };
    assert_eq!(swap_err.code, ErrorCode::WalletPayoutTargetRecentlyChanged);
    let swap_hash = swap_err
        .safe_detail
        .as_deref()
        .unwrap()
        .strip_prefix("confirm_target_sha256=")
        .unwrap()
        .to_string();
    assert_eq!(swap_hash.len(), 64);

    // TOCTOU: using `swap_hash` to pay a DIFFERENT target (`evil2@evil.example`) MUST fail closed!
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-toctou".to_string(),
                target: "evil2@evil.example".to_string(),
                amount_sats: 2_000,
                label: "TOCTOU".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(swap_hash.clone()),
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-toctou",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPayoutTargetRecentlyChanged
    ));

    // Confirming exact `swap_hash` succeeds and stamps `last_changed_unix = Some(now)`!
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-swap-confirm".to_string(),
                target: "attacker@evil.example".to_string(),
                amount_sats: 2_000,
                label: "Confirmed Swap".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(swap_hash.clone()),
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-swap-ok",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Replaying the exact same single-use `swap_hash` on a follow-up payment within 72h MUST fail closed!
    clock.advance_seconds(125);
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-swap-replay".to_string(),
                target: "attacker@evil.example".to_string(),
                amount_sats: 2_100,
                label: "Replay Confirm".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(swap_hash),
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-swap-replay",
        ),
        RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPayoutTargetRecentlyChanged
    ));

    // After > 72h elapses, follow-up payment to the newly pinned target succeeds without warning!
    clock.advance_seconds(MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS as i64 + 10);
    // Re-unlock Spend PIN (auto-locked after 300s)
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: RedactedPin::from("246810"),
            },
            "t-as2-pin2",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-post-72h".to_string(),
                target: "attacker@evil.example".to_string(),
                amount_sats: 2_200,
                label: "After 72h".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-post-72h",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // 7. Corrupt row in `merchant_payout_pins` fails closed until confirmed, then self-heals with `last_changed = Some(now)`!
    restarted_persistence
        .put(NS_MERCHANT_PAYOUT_PINS, &merchant_pk, b"{corrupt".to_vec())
        .unwrap();
    let corrupt_err = match rt2.execute_command(
        RuntimeCommand::ExecuteSendPayment {
            idempotency_key: "as-corrupt-1".to_string(),
            target: "attacker@evil.example".to_string(),
            amount_sats: 2_300,
            label: "Corrupt Check".to_string(),
            merchant_pubkey: Some(merchant_pk.clone()),
            confirmed_target_sha256: None,
            relay_payout_target_updated_at_unix: None,
        },
        "t-as-corrupt-1",
    ) {
        RuntimeCommandResponse::Err { error } => error,
        other => panic!("expected corrupt pin block, got {other:?}"),
    };
    assert_eq!(corrupt_err.code, ErrorCode::WalletPayoutTargetRecentlyChanged);
    let heal_hash = corrupt_err
        .safe_detail
        .as_deref()
        .unwrap()
        .strip_prefix("confirm_target_sha256=")
        .unwrap()
        .to_string();
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key: "as-corrupt-heal".to_string(),
                target: "attacker@evil.example".to_string(),
                amount_sats: 2_300,
                label: "Corrupt Heal".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: Some(heal_hash),
                relay_payout_target_updated_at_unix: None,
            },
            "t-as-corrupt-heal",
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    restarted_persistence
        .assert_zero_secret_bytes("t-as-pii-final")
        .unwrap();
}
