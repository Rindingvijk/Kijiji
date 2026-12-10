//! Tier-1/Tier-2 AppRuntime Facade & Rust<->Flutter Parity Tests (`crates/app-runtime`, `SEC-P4S1-03`, `SEC-P4S1-08`, `CR-P4S1-10`, `QA-P4S1-04`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use app_runtime::{
    security::RuntimeWebAuthMode, AppRuntime, RuntimeCommand, RuntimeCommandResponse,
};
use core_ports::ClockPort;
use core_types::{ErrorCode, RateFreshnessBand, RelayScope, WalletBackupState};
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
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: "258014".to_string(),
            },
            "t-pin-ok",
        ),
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
}
