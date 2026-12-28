//! Tier-1 Non-Custodial Bitcoin-Only Spark Wallet Adapter Tests (`crates/adapter-wallet-spark`, `BC-03`, `SEC-P3-05`, `NEG-03`, `NEG-07`, `NEG-09`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_wallet_spark::{
    is_l1_fee_warning, validate_bitcoin_payment_target, ActivityDirection, PaymentTargetKind,
    SparkSettlementMode, SparkWalletAdapter,
};
use core_ports::{ClockPort, WalletPaymentPort};
use core_types::{ErrorCode, PaymentStatus, L1_DUST_MIN_SATS, PAYMENT_DUPLICATE_WINDOW_SECONDS};
use test_doubles::VirtualClock;

const VALID_SPARK: &str = "spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const VALID_LNURL: &str = "https://shop.kibera.example/.well-known/lnurlp/mama";
const VALID_LNADDR: &str = "mama.grace@kibera.example";
const VALID_L1_BECH32: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const VALID_L1_BECH32_P2WSH: &str =
    "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
const VALID_L1_TAPROOT: &str = "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297";

#[test]
fn receive_invoice_generation_is_deterministic_and_validates_inputs() {
    let clock = VirtualClock::new(1_700_000_000);
    let w1 = SparkWalletAdapter::new(0);
    let w2 = SparkWalletAdapter::new(0);

    // Zero sats & non-positive timestamps rejected fail-closed
    assert_eq!(
        w1.create_receive_invoice(0, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::WalletInvoiceMalformed
    );
    assert_eq!(
        w1.create_receive_invoice(1_000, 0).unwrap_err().code,
        ErrorCode::WalletInvoiceMalformed
    );
    assert_eq!(
        w1.create_receive_invoice(1_000, -10).unwrap_err().code,
        ErrorCode::WalletInvoiceMalformed
    );

    let inv1 = w1.create_receive_invoice(2_500, clock.now_unix()).unwrap();
    let inv2 = w2.create_receive_invoice(2_500, clock.now_unix()).unwrap();
    assert_eq!(inv1, inv2);
    assert!(inv1.starts_with("lnbc25000n1p"));
    assert_eq!(w1.pending_invoices().len(), 1);
    assert_eq!(w1.pending_invoices()[0].amount_sats, 2_500);
    assert_eq!(w1.pending_invoices()[0].created_at_unix, clock.now_unix());

    // Subsequent invoice increments sequence deterministically
    let inv3 = w1.create_receive_invoice(2_500, clock.now_unix()).unwrap();
    assert_ne!(inv1, inv3);
    assert_eq!(w1.pending_invoices().len(), 2);

    // Generated invoice is itself a valid mainnet BOLT11 target
    let parsed = validate_bitcoin_payment_target(&inv1, 2_500, "t-gen-valid").unwrap();
    assert_eq!(parsed.kind, PaymentTargetKind::Bolt11Mainnet);
}

#[test]
fn settled_send_debits_balance_supports_all_bitcoin_rails_and_idempotency_replay() {
    let clock = VirtualClock::new(1_700_000_000);
    let wallet = SparkWalletAdapter::new(50_000);
    let valid_bolt11_owned = SparkWalletAdapter::new(0)
        .create_receive_invoice(2_500, clock.now_unix())
        .unwrap();
    let valid_bolt11 = valid_bolt11_owned.as_str();

    // Zero-amount execute_payment & credit_incoming_payment rejected fail-closed (`QA-P4S3-02`)
    assert_eq!(
        wallet
            .execute_payment("idem-zero-send", valid_bolt11, 0, Some("auth-ok"), clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::WalletInvoiceMalformed
    );
    assert_eq!(
        wallet
            .credit_incoming_payment("idem-zero-credit", "Zero Credit", 0, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::WalletInvoiceMalformed
    );

    // Missing or empty spend auth token rejected fail-closed
    assert_eq!(
        wallet
            .execute_payment("idem-notok", valid_bolt11, 1_000, None, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );
    assert_eq!(
        wallet
            .execute_payment(
                "idem-blanktok",
                valid_bolt11,
                1_000,
                Some("   "),
                clock.now_unix()
            )
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );

    // Valid payments across all 5 Bitcoin-only rails
    let r1 = wallet
        .execute_payment_with_label(
            "idem-bolt11",
            valid_bolt11,
            2_500,
            "Mama Grace Produce",
            Some("spend-token-secret-xyz"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(r1.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 47_500);

    let r2 = wallet
        .execute_payment(
            "idem-spark",
            VALID_SPARK,
            1_500,
            Some("spend-token-secret-xyz"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(r2.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 46_000);

    let r3 = wallet
        .execute_payment(
            "idem-lnurl",
            VALID_LNURL,
            2_000,
            Some("spend-token-secret-xyz"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(r3.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 44_000);

    let r4 = wallet
        .execute_payment(
            "idem-lnaddr",
            VALID_LNADDR,
            1_000,
            Some("spend-token-secret-xyz"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(r4.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 43_000);

    let r5 = wallet
        .execute_payment(
            "idem-l1-v0",
            VALID_L1_BECH32,
            L1_DUST_MIN_SATS,
            Some("spend-token-secret-xyz"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(r5.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 43_000 - L1_DUST_MIN_SATS);

    let r6 = wallet
        .execute_payment(
            "idem-l1-v1",
            VALID_L1_TAPROOT,
            1_000,
            Some("spend-token-secret-xyz"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(r6.status, PaymentStatus::Settled);
    let expected_bal = 43_000 - L1_DUST_MIN_SATS - 1_000;
    assert_eq!(wallet.balance_sats(), expected_bal);

    // Idempotent replay with identical key + target + amount returns existing receipt with ZERO double-debit!
    let replay = wallet
        .execute_payment(
            "idem-bolt11",
            valid_bolt11,
            2_500,
            Some("spend-token-secret-xyz"),
            clock.now_unix() + 5,
        )
        .unwrap();
    assert_eq!(replay, r1);
    assert_eq!(wallet.balance_sats(), expected_bal);

    // Reusing an existing idempotency_key with a DIFFERENT target or amount fails closed!
    assert_eq!(
        wallet
            .execute_payment(
                "idem-bolt11",
                VALID_SPARK,
                2_500,
                Some("spend-token-secret-xyz"),
                clock.now_unix() + 5
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletPaymentTargetMismatch
    );
    assert_eq!(
        wallet
            .execute_payment(
                "idem-bolt11",
                valid_bolt11,
                9_999,
                Some("spend-token-secret-xyz"),
                clock.now_unix() + 5
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletPaymentTargetMismatch
    );

    // Activity ledger returns newest-first with exact metadata
    let acts = wallet.activities();
    assert_eq!(acts.len(), 6);
    assert_eq!(acts[0].idempotency_key, "idem-l1-v1");
    assert_eq!(acts[5].idempotency_key, "idem-bolt11");
    assert_eq!(acts[5].label, "Mama Grace Produce");
    assert_eq!(acts[5].direction, ActivityDirection::Send);
}

#[test]
fn duplicate_payment_guard_blocks_within_120s_and_allows_after_121s() {
    let clock = VirtualClock::new(1_700_000_000);
    let wallet = SparkWalletAdapter::new(25_000);

    let first = wallet
        .execute_payment(
            "idem-dup-1",
            VALID_LNADDR,
            3_000,
            Some("auth-ok"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(first.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 22_000);

    // Different idempotency_key for identical (target, amount) at +0s, +120s, uppercase variant, and backward drift -> BLOCKED!
    assert_eq!(
        wallet
            .execute_payment(
                "idem-dup-2",
                VALID_LNADDR,
                3_000,
                Some("auth-ok"),
                clock.now_unix() + PAYMENT_DUPLICATE_WINDOW_SECONDS as i64
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletDuplicatePaymentGuard
    );
    assert_eq!(
        wallet
            .execute_payment(
                "idem-dup-upper",
                "MAMA.GRACE@KIBERA.EXAMPLE",
                3_000,
                Some("auth-ok"),
                clock.now_unix() + 10
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletDuplicatePaymentGuard
    );
    assert_eq!(
        wallet
            .execute_payment(
                "idem-dup-drift",
                VALID_LNADDR,
                3_000,
                Some("auth-ok"),
                clock.now_unix() - 5
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletDuplicatePaymentGuard
    );
    assert_eq!(wallet.balance_sats(), 22_000);

    // Trailing slash on bare HTTPS LNURL host canonicalizes identically for NEG-07 duplicate guard!
    let url_first = wallet
        .execute_payment(
            "idem-url-bare-1",
            "https://shop.kibera.example/",
            1_200,
            Some("auth-ok"),
            clock.now_unix() + 2,
        )
        .unwrap();
    assert_eq!(url_first.status, PaymentStatus::Settled);
    assert_eq!(
        wallet
            .execute_payment(
                "idem-url-bare-2",
                "https://shop.kibera.example",
                1_200,
                Some("auth-ok"),
                clock.now_unix() + 3,
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletDuplicatePaymentGuard
    );
    assert_eq!(wallet.balance_sats(), 20_800);

    // Different amount to same target IS allowed immediately
    assert!(wallet
        .execute_payment(
            "idem-diff-amt",
            VALID_LNADDR,
            3_001,
            Some("auth-ok"),
            clock.now_unix() + 5
        )
        .is_ok());
    assert_eq!(wallet.balance_sats(), 17_799);

    // Identical (target, amount) at +121s IS allowed
    assert!(wallet
        .execute_payment(
            "idem-after-window",
            VALID_LNADDR,
            3_000,
            Some("auth-ok"),
            clock.now_unix() + PAYMENT_DUPLICATE_WINDOW_SECONDS as i64 + 1
        )
        .is_ok());
    assert_eq!(wallet.balance_sats(), 14_799);
}

#[test]
fn pending_verification_reserves_available_balance_and_reconciles_idempotently() {
    let clock = VirtualClock::new(1_700_000_000);
    let wallet = SparkWalletAdapter::new(10_000);

    // 1. Explicit PendingThenSettle test mode enters PendingVerification without debiting settled balance yet
    wallet.set_settlement_mode(SparkSettlementMode::PendingThenSettle);
    let p1 = wallet
        .execute_payment_with_label(
            "idem-pend-1",
            VALID_SPARK,
            6_000,
            "Pending Market Stall",
            Some("auth-ok"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(p1.status, PaymentStatus::PendingVerification);
    assert_eq!(wallet.balance_sats(), 10_000);
    assert_eq!(wallet.available_balance_sats(), 4_000);

    // Concurrent send exceeding available balance (10_000 - 6_000 = 4_000) is blocked!
    assert_eq!(
        wallet
            .execute_payment(
                "idem-overdraft",
                VALID_LNADDR,
                5_000,
                Some("auth-ok"),
                clock.now_unix() + 1
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletInsufficientBalance
    );

    // Reconcile transitions PendingVerification -> Settled and debits ONCE
    let s1 = wallet.reconcile_pending_payment("idem-pend-1").unwrap();
    assert_eq!(s1.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 4_000);
    assert_eq!(wallet.available_balance_sats(), 4_000);
    assert_eq!(wallet.activities()[0].status, PaymentStatus::Settled);

    // Second reconcile is idempotent (zero double-debit!)
    let s2 = wallet.reconcile_pending_payment("idem-pend-1").unwrap();
    assert_eq!(s2.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 4_000);

    // 2. Explicit PendingThenFail mode reconciles to DefinitelyFailed with zero balance debit
    wallet.set_settlement_mode(SparkSettlementMode::PendingThenFail);
    let p_fail = wallet
        .execute_payment(
            "idem-pend-fail",
            VALID_LNADDR,
            2_000,
            Some("auth-ok"),
            clock.now_unix() + 2,
        )
        .unwrap();
    assert_eq!(p_fail.status, PaymentStatus::PendingVerification);
    assert_eq!(wallet.available_balance_sats(), 2_000);

    let failed = wallet.reconcile_pending_payment("idem-pend-fail").unwrap();
    assert_eq!(failed.status, PaymentStatus::DefinitelyFailed);
    assert_eq!(wallet.balance_sats(), 4_000);
    assert_eq!(wallet.available_balance_sats(), 4_000);
    assert_eq!(
        wallet.activities()[0].status,
        PaymentStatus::DefinitelyFailed
    );

    // After DefinitelyFailed, a new idempotency_key to the SAME (target, amount) is permitted immediately!
    wallet.set_settlement_mode(SparkSettlementMode::Immediate);
    let retry_after_fail = wallet
        .execute_payment(
            "idem-retry-ok",
            VALID_LNADDR,
            2_000,
            Some("auth-ok"),
            clock.now_unix() + 3,
        )
        .unwrap();
    assert_eq!(retry_after_fail.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 2_000);

    // Unknown idempotency_key fails closed
    assert_eq!(
        wallet
            .reconcile_pending_payment("does-not-exist")
            .unwrap_err()
            .code,
        ErrorCode::WalletInvoiceMalformed
    );
}

#[test]
fn bitcoin_only_target_validation_rejects_http_testnet_dust_altcoins_and_checks_l1_fee_warning() {
    let clock = VirtualClock::new(1_700_000_000);
    let wallet = SparkWalletAdapter::new(100_000);

    // Plaintext http:// LNURL strictly blocked
    assert_eq!(
        wallet
            .execute_payment(
                "idem-http",
                "http://shop.kibera.example/.well-known/lnurlp/mama",
                1_000,
                Some("auth-ok"),
                clock.now_unix()
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletPlaintextHttpLnurlBlocked
    );

    // Valid SegWit v0 32-byte P2WSH mainnet address accepted
    let p2wsh = validate_bitcoin_payment_target(VALID_L1_BECH32_P2WSH, 2_000, "t-p2wsh").unwrap();
    assert_eq!(p2wsh.kind, PaymentTargetKind::BitcoinL1Mainnet);

    // Testnet / Regtest L1 prefixes, bad Bech32/Bech32m checksums, wrong witness v1 length, and :pending suffix strictly rejected
    let invalid_v1_20byte = bech32::segwit::encode_v1(bech32::hrp::BC, &[0x11u8; 20]).unwrap();
    for bad_l1 in [
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "bc1qshort",
        "bc1z508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", // bad Bech32 checksum
        "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3298", // bad Bech32m checksum
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4:pending", // removed magic :pending suffix
        "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297:pending",
        invalid_v1_20byte.as_str(), // v1 Taproot requires strictly 32-byte witness program
    ] {
        assert_eq!(
            wallet
                .execute_payment(
                    "idem-bad-l1",
                    bad_l1,
                    2_000,
                    Some("auth-ok"),
                    clock.now_unix()
                )
                .unwrap_err()
                .code,
            ErrorCode::WalletOnchainAddressInvalid,
            "expected WalletOnchainAddressInvalid for {bad_l1}"
        );
    }

    // L1 on-chain dust (< 546 sats) strictly rejected
    assert_eq!(
        wallet
            .execute_payment(
                "idem-dust",
                VALID_L1_BECH32,
                545,
                Some("auth-ok"),
                clock.now_unix()
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletOnchainDustBelowMin
    );

    // Testnet/Regtest/Signet BOLT11, non-mainnet Spark, SSRF hosts, #fragments, dot-trick usernames, :pending suffix, altcoins, and malformed targets rejected
    for bad_target in [
        "",
        "   ",
        ":pending",
        "spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l:pending",
        "lnbc2500n1p0123456789abcdef0123456789abcdef:pending",
        "mama.grace@kibera.example:pending",
        "lntb2500n1p0123456789abcdef0123456789abcdef",
        "lnbcrt2500n1p0123456789abcdef0123456789abcdef",
        "lntbs2500n1p0123456789abcdef0123456789abcdef",
        "Lnbc2500n1p0123456789abcdef0123456789abcdef",
        "lnbc1000x1p0123456789abcdef0123456789abcdef",
        "sparkt1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "sparkrt1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "https://localhost/.well-known/lnurlp/a",
        "https://127.0.0.1/.well-known/lnurlp/a",
        "https://user:pass@shop.kibera.example/lnurlp",
        "https://shop.kibera.example:8443/lnurlp",
        "https://shop.kibera.example/.well-known/lnurlp/mama#frag",
        "https://shop.kibera.example/#",
        "https://shop.kibera.example#frag",
        "alice@localhost",
        "alice@shop.local",
        ".@shop.example",
        "..@shop.example",
        ".alice@shop.example",
        "alice.@shop.example",
        "alice..bob@shop.example",
        "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
        "ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    ] {
        assert_eq!(
            wallet
                .execute_payment(
                    "idem-bad-target",
                    bad_target,
                    1_000,
                    Some("auth-ok"),
                    clock.now_unix()
                )
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed,
            "expected WalletInvoiceMalformed for {bad_target}"
        );
    }

    // L1 fee warning helper (`> 20%` strict inequality, overflow-safe)
    assert!(!is_l1_fee_warning(0, 500));
    assert!(!is_l1_fee_warning(10_000, 2_000)); // exact 20.00% -> false
    assert!(is_l1_fee_warning(10_000, 2_001)); // 20.01% -> true
    assert!(is_l1_fee_warning(1_000, 250)); // 25% -> true
    assert!(is_l1_fee_warning(u64::MAX, u64::MAX)); // zero u64 overflow
}

#[test]
fn insufficient_funds_checked_credit_redacted_debug_and_session_wipe() {
    let clock = VirtualClock::new(1_700_000_000);
    let wallet = SparkWalletAdapter::new(500);

    // Insufficient balance rejected
    assert_eq!(
        wallet
            .execute_payment(
                "idem-insuff",
                VALID_SPARK,
                501,
                Some("super-secret-pin-token-999"),
                clock.now_unix()
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletInsufficientBalance
    );

    // Incoming credit is idempotent and overflow-checked
    let c1 = wallet
        .credit_incoming_payment("in-1", "Community Zaps", 1_500, clock.now_unix())
        .unwrap();
    assert_eq!(c1.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 2_000);
    let c1_replay = wallet
        .credit_incoming_payment("in-1", "Community Zaps", 1_500, clock.now_unix())
        .unwrap();
    assert_eq!(c1_replay, c1);
    assert_eq!(wallet.balance_sats(), 2_000);
    assert_eq!(
        wallet
            .credit_incoming_payment("in-ovf", "Overflow", u64::MAX, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::WalletInvoiceMalformed
    );

    // Create invoice and execute send, then verify Debug output leaks ZERO secrets/targets/invoices
    let inv = wallet.create_receive_invoice(750, clock.now_unix()).unwrap();
    wallet
        .execute_payment_with_label(
            "out-1",
            VALID_SPARK,
            750,
            "Private Merchant Label",
            Some("super-secret-pin-token-999"),
            clock.now_unix(),
        )
        .unwrap();
    let dbg = format!("{wallet:?}");
    assert!(dbg.contains("<REDACTED_WALLET_ADAPTER>"));
    assert!(!dbg.contains("super-secret-pin-token-999"));
    assert!(!dbg.contains(VALID_SPARK));
    assert!(!dbg.contains(&inv));
    assert!(!dbg.contains("Private Merchant Label"));

    // Session wipe zeroes balance, invoices, and activity history
    wallet.wipe_session_state();
    assert_eq!(wallet.balance_sats(), 0);
    assert!(wallet.pending_invoices().is_empty());
    assert!(wallet.activities().is_empty());
}

#[test]
fn base58check_mainnet_l1_p2pkh_and_p2sh_validation_rejects_corrupt_testnet_and_dust() {
    let clock = VirtualClock::new(1_700_000_000);
    let wallet = SparkWalletAdapter::new(50_000);

    // Canonical Bitcoin mainnet P2PKH (version 0x00, 1...) and P2SH (version 0x05, 3...) vectors
    const MAINNET_P2PKH: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    const MAINNET_P2SH: &str = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    const MAINNET_P2PKH_ALL_ZERO_HASH: &str = "1111111111111111111114oLvT2";

    let p2pkh = validate_bitcoin_payment_target(MAINNET_P2PKH, L1_DUST_MIN_SATS, "t-b58-p2pkh")
        .unwrap();
    assert_eq!(p2pkh.kind, PaymentTargetKind::BitcoinL1Mainnet);
    assert_eq!(p2pkh.canonical_target, MAINNET_P2PKH);

    let p2sh = validate_bitcoin_payment_target(MAINNET_P2SH, 2_000, "t-b58-p2sh").unwrap();
    assert_eq!(p2sh.kind, PaymentTargetKind::BitcoinL1Mainnet);
    assert_eq!(p2sh.canonical_target, MAINNET_P2SH);

    let zero_hash =
        validate_bitcoin_payment_target(MAINNET_P2PKH_ALL_ZERO_HASH, 1_000, "t-b58-zero").unwrap();
    assert_eq!(zero_hash.kind, PaymentTargetKind::BitcoinL1Mainnet);
    assert_eq!(zero_hash.canonical_target, MAINNET_P2PKH_ALL_ZERO_HASH);

    // Execute real settlements against both P2PKH & P2SH mainnet addresses
    let r_p2pkh = wallet
        .execute_payment(
            "idem-b58-1",
            MAINNET_P2PKH,
            1_000,
            Some("spend-auth-ok"),
            clock.now_unix(),
        )
        .unwrap();
    assert_eq!(r_p2pkh.status, PaymentStatus::Settled);
    let r_p2sh = wallet
        .execute_payment(
            "idem-b58-2",
            MAINNET_P2SH,
            2_000,
            Some("spend-auth-ok"),
            clock.now_unix() + 1,
        )
        .unwrap();
    assert_eq!(r_p2sh.status, PaymentStatus::Settled);
    assert_eq!(wallet.balance_sats(), 47_000);

    // Dust (< 546 sats) strictly rejected with WalletOnchainDustBelowMin on both 1... and 3...
    for valid_addr in [MAINNET_P2PKH, MAINNET_P2SH] {
        assert_eq!(
            validate_bitcoin_payment_target(valid_addr, L1_DUST_MIN_SATS - 1, "t-b58-dust")
                .unwrap_err()
                .code,
            ErrorCode::WalletOnchainDustBelowMin,
            "expected dust rejection for {valid_addr}"
        );
    }

    // Corrupt checksums, testnet Base58Check (0x6f m/n, 0xc4 2...), invalid lengths (>64, >90),
    // forbidden Base58 chars (0, O, I, l), and :pending suffixes strictly rejected with WalletOnchainAddressInvalid! (`QA-P4S4-01`)
    let oversized_65 = "1".repeat(65);
    let oversized_91 = "1".repeat(91);
    let oversized_p2sh_95 = format!("3{}", "a".repeat(94));
    for invalid_b58 in [
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", // corrupted checksum (last char flipped)
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz", // corrupted P2SH checksum
        "1a1zp1ep5qgefi2dmptftl5slmv7divfna", // lowercased breaks checksum
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa:pending", // forbidden suffix
        "1short",                              // too short
        "111111111111111111111111111111111111", // wrong decoded byte length
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7Div0Na", // forbidden '0' in Base58
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivONa", // forbidden 'O' in Base58
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivINa", // forbidden 'I' in Base58
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivlNa", // forbidden 'l' in Base58
        oversized_65.as_str(),                 // oversized (> 64 chars)
        oversized_91.as_str(),                 // oversized (> 90 chars)
        oversized_p2sh_95.as_str(),            // oversized P2SH (> 90 chars)
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", // canonical testnet P2PKH (version 0x6f, m...)
        "n3GNqMveyvaPvUbH469vDRadqpJMPc84JA", // canonical testnet P2PKH (version 0x6f, n...)
        "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc", // canonical testnet P2SH (version 0xc4, 2...)
    ] {
        assert_eq!(
            validate_bitcoin_payment_target(invalid_b58, 2_000, "t-b58-invalid")
                .unwrap_err()
                .code,
            ErrorCode::WalletOnchainAddressInvalid,
            "expected WalletOnchainAddressInvalid for {invalid_b58}"
        );
    }
}

#[test]
fn wallet_bound_lightning_handle_reservation_promotion_byo_gate_and_wipe() {
    use core_types::{
        CommunityLnurlMode, LightningAddressState, ProfileSlot, WalletBackupState,
        DEFAULT_FALLBACK_LNURL_DOMAIN, DEFAULT_HANDLE_RESERVATION_TTL_SECONDS,
    };

    let clock = VirtualClock::new(1_700_000_000);
    let wallet = SparkWalletAdapter::new(0);

    // 1. While LockedUnbacked, handle enters ReservedPendingBackup with 7-day TTL
    let res = wallet
        .reserve_lightning_handle(
            ProfileSlot::Personal,
            "Grace_W",
            DEFAULT_FALLBACK_LNURL_DOMAIN,
            CommunityLnurlMode::SharedFallbackDomain,
            clock.now_unix(),
            WalletBackupState::LockedUnbacked,
            "t-res-1",
        )
        .unwrap();
    assert_eq!(res.handle, "grace_w");
    assert_eq!(res.domain, "getkijiji.com");
    assert_eq!(res.lud16, "grace_w@getkijiji.com");
    assert_eq!(res.state, LightningAddressState::ReservedPendingBackup);
    assert_eq!(
        res.reserved_until_unix,
        Some(clock.now_unix() + DEFAULT_HANDLE_RESERVATION_TTL_SECONDS as i64)
    );

    // 2. Decision A2 blocks BYO override while LockedUnbacked
    assert_eq!(
        wallet
            .set_byo_lightning_address(
                ProfileSlot::Personal,
                "grace@alby.example",
                WalletBackupState::LockedUnbacked,
                clock.now_unix(),
                "t-byo-lock",
            )
            .unwrap_err()
            .code,
        ErrorCode::WalletBackupRequired
    );

    // 3. Backup quiz activation promotes reserved handle automatically to ActiveSparkBound
    let promoted = wallet.promote_reserved_handles_on_backup_active(clock.now_unix() + 60);
    assert_eq!(promoted.len(), 1);
    assert_eq!(promoted[0].state, LightningAddressState::ActiveSparkBound);
    assert_eq!(promoted[0].reserved_until_unix, None);

    // 4. Shop BYO override succeeds when Active and stamps payout_target_changed_at_unix (72h anti-swap!)
    let shop_byo = wallet
        .set_byo_lightning_address(
            ProfileSlot::Shop,
            "mamagrace@pay.kimbo.example",
            WalletBackupState::Active,
            clock.now_unix() + 120,
            "t-byo-shop",
        )
        .unwrap();
    assert_eq!(shop_byo.state, LightningAddressState::ActiveByoOverride);
    assert_eq!(
        shop_byo.payout_target_changed_at_unix,
        Some(clock.now_unix() + 120)
    );

    // 5. Private/IDN domains (.lan, .home, .arpa, xn--) rejected fail-closed (`SEC-P4S5-03`)
    for bad_addr in [
        "grace@router.lan",
        "grace@printer.home",
        "grace@1.0.0.127.in-addr.arpa",
        "grace@xn--bcher-kva.example",
    ] {
        assert_eq!(
            wallet
                .set_byo_lightning_address(
                    ProfileSlot::Personal,
                    bad_addr,
                    WalletBackupState::Active,
                    clock.now_unix() + 130,
                    "t-byo-bad",
                )
                .unwrap_err()
                .code,
            ErrorCode::ProfileMetadataInvalid
        );
    }

    // 6. Session wipe clears all bound handles cleanly
    wallet.wipe_session_state();
    assert!(wallet.bound_address(ProfileSlot::Personal).is_none());
    assert!(wallet.bound_address(ProfileSlot::Shop).is_none());
}

#[test]
fn sec_fc_10_shop_automatic_safe_fallback_stamps_payout_target_changed_at_unix() {
    use core_types::{
        ActiveLightningAddressSource, CommunityLnurlMode, ProfileSlot, WalletBackupState,
        DEFAULT_PLATFORM_LNURL_DOMAIN,
    };

    let wallet = SparkWalletAdapter::new(0);
    let now = 1_700_500_000;
    let _ = wallet
        .reserve_lightning_handle(
            ProfileSlot::Shop,
            "kibera_stall",
            DEFAULT_PLATFORM_LNURL_DOMAIN,
            CommunityLnurlMode::SharedFallbackDomain,
            now,
            WalletBackupState::Active,
            "t-fc10-perm",
        )
        .unwrap();
    let alias = wallet
        .claim_community_lnurl_alias(
            ProfileSlot::Shop,
            "kibera_stall",
            "pay.bitcoinbabies.org",
            CommunityLnurlMode::BreezManagedCustomDomain,
            true,
            WalletBackupState::Active,
            now + 100,
            "t-fc10-alias",
        )
        .unwrap();
    assert_eq!(
        alias.active_address_source,
        ActiveLightningAddressSource::CommunityAlias
    );
    assert_eq!(alias.payout_target_changed_at_unix, Some(now + 100));

    // Community switch/leave triggers automatic safe fallback AND stamps a fresh 72h Shop timestamp!
    let restored = wallet
        .apply_automatic_safe_fallback_if_needed(ProfileSlot::Shop, None, now + 500)
        .expect("expected Shop automatic safe fallback");
    assert_eq!(
        restored.active_address_source,
        ActiveLightningAddressSource::PermanentKijiji
    );
    assert_eq!(restored.lud16, "kibera_stall@getkijiji.com");
    assert_eq!(restored.payout_target_changed_at_unix, Some(now + 500));
    assert!(restored.fallback_notice.is_some());
}
