//! Tier-1/Tier-2 AppRuntime Facade & Rust<->Flutter Parity Tests (`crates/app-runtime`, `SEC-P4S1-03`, `SEC-P4S1-08`, `CR-P4S1-10`, `QA-P4S1-04`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(feature = "test-ffi-harness")]
use adapter_wallet_spark::SparkSettlementMode;
use app_runtime::{
    queries::CityWeatherCode, security::RuntimeWebAuthMode, AppRuntime, RedactedPin,
    RuntimeCommand, RuntimeCommandResponse,
};
use core_ports::{ActivityDirection, ClockPort, PaymentReceipt};
use core_types::{ErrorCode, PaymentStatus, RateFreshnessBand, RelayScope, WalletBackupState};
use std::sync::Arc;
use test_doubles::{SeededDeterministicRng, VirtualClock};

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
    assert!(invoice.starts_with("lnbc4200n1p"));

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
