//! Tier-1 Merchant Staff Delegation Adapter Tests (`crates/adapter-merchant-delegation`, Decision A1, `NEG-06`, `NEG-08`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_merchant_delegation::{
    MerchantDelegationAdapter, MerchantOperation, FAILED_CLAIM_WINDOW_SECONDS,
    MAX_FAILED_CLAIMS_PER_WINDOW, MAX_PAIRING_RECORDS, PAIRING_CODE_TTL_SECONDS,
};
use core_ports::{ClockPort, MerchantDelegationPort};
use core_types::{CommunityRole, ErrorCode, MERCHANT_POS_PAIRING_TTL_SECONDS};
use std::sync::Arc;
use test_doubles::{SeededDeterministicRng, VirtualClock};

fn new_adapter(seed: u64) -> MerchantDelegationAdapter {
    MerchantDelegationAdapter::new(Arc::new(SeededDeterministicRng::new(seed)))
}

fn shop_pk() -> String {
    "a".repeat(64)
}

fn cashier_pk() -> String {
    "b".repeat(64)
}

fn manager_pk() -> String {
    "c".repeat(64)
}

#[test]
fn issue_and_claim_validates_inputs_roles_ttl_backward_drift_and_single_use_replay() {
    let clock = VirtualClock::new(1_700_000_000);
    let adapter = new_adapter(100);
    let shop = shop_pk();
    let cashier = cashier_pk();

    assert_eq!(PAIRING_CODE_TTL_SECONDS, MERCHANT_POS_PAIRING_TTL_SECONDS as i64);

    // Invalid timestamp rejected fail-closed
    assert_eq!(
        adapter
            .issue_staff_pairing(&shop, CommunityRole::CashierPos, 0)
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeExpired
    );
    assert_eq!(
        adapter
            .issue_staff_pairing(&shop, CommunityRole::CashierPos, -10)
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeExpired
    );

    // Malformed shop pubkeys (empty, short, uppercase, non-hex) rejected fail-closed
    for bad_pk in ["", "short", &"A".repeat(64), &"g".repeat(64)] {
        assert_eq!(
            adapter
                .issue_staff_pairing(bad_pk, CommunityRole::CashierPos, clock.now_unix())
                .unwrap_err()
                .code,
            ErrorCode::RelayMembershipDenied
        );
    }

    // Cannot issue staff pairing for non-staff roles (VerifiedMerchant, Owner, BoardAdmin, Neighbor, etc.)
    for forbidden_role in [
        CommunityRole::VerifiedMerchant,
        CommunityRole::Owner,
        CommunityRole::BoardAdmin,
        CommunityRole::Moderator,
        CommunityRole::Educator,
        CommunityRole::ProgramMember,
        CommunityRole::Neighbor,
        CommunityRole::ProbationMember,
    ] {
        assert_eq!(
            adapter
                .issue_staff_pairing(&shop, forbidden_role, clock.now_unix())
                .unwrap_err()
                .code,
            ErrorCode::RelayMembershipDenied,
            "role {forbidden_role:?} must be refused for staff pairing"
        );
    }

    // Deterministic pairing code generation under identical seed & 128-bit (`pair_<32hex>`) length (`SEC-P4S4-01`)
    let a1 = new_adapter(777);
    let a2 = new_adapter(777);
    let c1 = a1
        .issue_staff_pairing(&shop, CommunityRole::CashierPos, clock.now_unix())
        .unwrap();
    let c2 = a2
        .issue_staff_pairing(&shop, CommunityRole::CashierPos, clock.now_unix())
        .unwrap();
    assert_eq!(c1, c2);
    assert!(c1.starts_with("pair_"));
    assert_eq!(c1.len(), "pair_".len() + 32);

    // Claim rejects backward clock drift (< issued_at) and invalid staff pubkeys
    let code = adapter
        .issue_staff_pairing(&shop, CommunityRole::CashierPos, clock.now_unix())
        .unwrap();
    assert_eq!(
        adapter
            .claim_staff_pairing(&code, &cashier, clock.now_unix() - 1)
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeExpired
    );
    assert_eq!(
        adapter
            .claim_staff_pairing(&code, "not-a-hex-pubkey", clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );
    assert_eq!(
        adapter
            .claim_staff_pairing(
                "pair_00000000000000000000000000000000",
                &cashier,
                clock.now_unix()
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeExpired
    );

    // Claim succeeds at exact upper TTL boundary (issued_at + PAIRING_CODE_TTL_SECONDS)
    let del_token = adapter
        .claim_staff_pairing(&code, &cashier, clock.now_unix() + PAIRING_CODE_TTL_SECONDS)
        .unwrap();
    assert!(del_token.starts_with("del_"));
    assert_eq!(del_token.len(), "del_".len() + 32);

    // Single-use replay strictly rejected with MerchantPairingCodeReplayed!
    assert_eq!(
        adapter
            .claim_staff_pairing(&code, &manager_pk(), clock.now_unix() + 10)
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeReplayed
    );

    // Expiry strictly rejected at issued_at + PAIRING_CODE_TTL_SECONDS + 1 (301s)
    let expiring_code = adapter
        .issue_staff_pairing(&shop, CommunityRole::ShopManager, clock.now_unix())
        .unwrap();
    assert_eq!(
        adapter
            .claim_staff_pairing(
                &expiring_code,
                &manager_pk(),
                clock.now_unix() + PAIRING_CODE_TTL_SECONDS + 1
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeExpired
    );
}

#[test]
fn decision_a1_capability_matrix_cashier_receive_only_and_manager_discount_only() {
    let clock = VirtualClock::new(1_700_000_000);
    let adapter = new_adapter(200);
    let shop = shop_pk();
    let cashier = cashier_pk();
    let manager = manager_pk();

    // Owner (VerifiedMerchant) passes all operations directly without staff delegation
    for op in [
        MerchantOperation::GeneratePosInvoice,
        MerchantOperation::PublishDiscount,
        MerchantOperation::EditPayoutTarget,
        MerchantOperation::SpendTreasury,
        MerchantOperation::ManageStaff,
    ] {
        assert!(adapter
            .authorize_pos_operation(&shop, CommunityRole::VerifiedMerchant, None, op, "t-owner")
            .is_ok());
    }

    // Non-merchant role fails closed
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::Neighbor,
                None,
                MerchantOperation::GeneratePosInvoice,
                "t-neighbor"
            )
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );

    // Unpaired staff fails closed before claim
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::CashierPos,
                Some(&cashier),
                MerchantOperation::GeneratePosInvoice,
                "t-unpaired"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantDelegationRevoked
    );

    // Pair CashierPos
    let cashier_code = adapter
        .issue_staff_pairing(&shop, CommunityRole::CashierPos, clock.now_unix())
        .unwrap();
    adapter
        .claim_staff_pairing(&cashier_code, &cashier, clock.now_unix() + 5)
        .unwrap();

    // CashierPos: strictly Receive-Only POS (`NEG-06`)
    assert!(adapter
        .authorize_pos_operation(
            &shop,
            CommunityRole::CashierPos,
            Some(&cashier),
            MerchantOperation::GeneratePosInvoice,
            "t-cashier-pos"
        )
        .is_ok());
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::CashierPos,
                Some(&cashier),
                MerchantOperation::SpendTreasury,
                "t-cashier-spend"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantPosSpendForbidden
    );
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::CashierPos,
                Some(&cashier),
                MerchantOperation::EditPayoutTarget,
                "t-cashier-payout"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantPosPayoutEditForbidden
    );
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::CashierPos,
                Some(&cashier),
                MerchantOperation::PublishDiscount,
                "t-cashier-discount"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantPosDiscountForbidden
    );
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::CashierPos,
                Some(&cashier),
                MerchantOperation::ManageStaff,
                "t-cashier-staff"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantPosDiscountForbidden
    );
    // Role escalation attempt: cashier claiming to act as ShopManager fails closed!
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::ShopManager,
                Some(&cashier),
                MerchantOperation::PublishDiscount,
                "t-cashier-escalate"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantDelegationRevoked
    );
    // CashierPos cannot register offers
    assert_eq!(
        adapter.register_staff_offer(&shop, &cashier).unwrap_err().code,
        ErrorCode::MerchantPosDiscountForbidden
    );

    // Pair ShopManager
    let mgr_code = adapter
        .issue_staff_pairing(&shop, CommunityRole::ShopManager, clock.now_unix() + 10)
        .unwrap();
    adapter
        .claim_staff_pairing(&mgr_code, &manager, clock.now_unix() + 15)
        .unwrap();

    // ShopManager: POS invoice + Discount allowed; Spend/Payout/ManageStaff strictly DENIED!
    assert!(adapter
        .authorize_pos_operation(
            &shop,
            CommunityRole::ShopManager,
            Some(&manager),
            MerchantOperation::GeneratePosInvoice,
            "t-mgr-pos"
        )
        .is_ok());
    assert!(adapter
        .authorize_pos_operation(
            &shop,
            CommunityRole::ShopManager,
            Some(&manager),
            MerchantOperation::PublishDiscount,
            "t-mgr-disc"
        )
        .is_ok());
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::ShopManager,
                Some(&manager),
                MerchantOperation::SpendTreasury,
                "t-mgr-spend"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantManagerSpendForbidden
    );
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::ShopManager,
                Some(&manager),
                MerchantOperation::EditPayoutTarget,
                "t-mgr-payout"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantManagerPayoutEditForbidden
    );
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::ShopManager,
                Some(&manager),
                MerchantOperation::ManageStaff,
                "t-mgr-staff"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantManagerStaffMgmtForbidden
    );
}

#[test]
fn instant_revocation_auto_pauses_offers_redacts_debug_and_wipes_session() {
    let clock = VirtualClock::new(1_700_000_000);
    let adapter = new_adapter(300);
    let shop = shop_pk();
    let manager = manager_pk();

    let code = adapter
        .issue_staff_pairing(&shop, CommunityRole::ShopManager, clock.now_unix())
        .unwrap();
    let token = adapter
        .claim_staff_pairing(&code, &manager, clock.now_unix() + 2)
        .unwrap();

    // Register 2 active discount offers under ShopManager
    assert_eq!(adapter.register_staff_offer(&shop, &manager).unwrap(), 1);
    assert_eq!(adapter.register_staff_offer(&shop, &manager).unwrap(), 2);
    assert_eq!(adapter.active_staff_offer_count(&shop, &manager), 2);

    // Debug output leaks ZERO pubkeys, pairing codes, or delegation tokens (`DAG-05`)
    let dbg = format!("{adapter:?}");
    assert!(dbg.contains("<REDACTED_MERCHANT_DELEGATION>"));
    assert!(!dbg.contains(&shop));
    assert!(!dbg.contains(&manager));
    assert!(!dbg.contains(&code));
    assert!(!dbg.contains(&token));

    // Revoke with auto_pause_offers = false preserves offer count but IMMEDIATELY blocks POS & new offers (`NEG-08`)
    let paused_false = adapter
        .revoke_staff_delegation(&shop, &manager, false)
        .unwrap();
    assert_eq!(paused_false, 0);
    assert_eq!(adapter.active_staff_offer_count(&shop, &manager), 2);
    assert!(!adapter.delegation_snapshot(&shop, &manager).unwrap().active);
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::ShopManager,
                Some(&manager),
                MerchantOperation::GeneratePosInvoice,
                "t-revoked-pos"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantDelegationRevoked
    );
    assert_eq!(
        adapter.register_staff_offer(&shop, &manager).unwrap_err().code,
        ErrorCode::MerchantDelegationRevoked
    );

    // Revoke with auto_pause_offers = true atomically pauses all 2 offers and returns exact count!
    let paused_true = adapter
        .revoke_staff_delegation(&shop, &manager, true)
        .unwrap();
    assert_eq!(paused_true, 2);
    assert_eq!(adapter.active_staff_offer_count(&shop, &manager), 0);

    // Re-pair and verify wipe_session_state clears all pairings, delegations, and offers
    let code2 = adapter
        .issue_staff_pairing(&shop, CommunityRole::ShopManager, clock.now_unix() + 50)
        .unwrap();
    adapter
        .claim_staff_pairing(&code2, &manager, clock.now_unix() + 55)
        .unwrap();
    assert_eq!(adapter.register_staff_offer(&shop, &manager).unwrap(), 1);
    assert!(adapter.delegation_snapshot(&shop, &manager).unwrap().active);

    adapter.wipe_session_state();
    assert!(adapter.delegation_snapshot(&shop, &manager).is_none());
    assert_eq!(adapter.active_staff_offer_count(&shop, &manager), 0);
    assert_eq!(
        adapter
            .authorize_pos_operation(
                &shop,
                CommunityRole::ShopManager,
                Some(&manager),
                MerchantOperation::GeneratePosInvoice,
                "t-wiped-pos"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantDelegationRevoked
    );
}

#[test]
fn csprng_entropy_uniqueness_rate_limit_caller_ownership_cross_shop_and_i64_overflow() {
    let clock = VirtualClock::new(1_700_000_000);
    let shop_a = shop_pk();
    let shop_b = "f".repeat(64);
    let cashier = cashier_pk();
    let manager = manager_pk();
    let outsider = "9".repeat(64);

    // 1. 128-bit entropy uniqueness: two distinct seeds MUST produce distinct pair_<32hex> and del_<32hex>
    // for identical (shop_pubkey, role, staff_pubkey, now_unix) inputs (`SEC-P4S4-01`).
    let a_seed1 = new_adapter(111);
    let a_seed2 = new_adapter(222);
    let p1 = a_seed1
        .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, clock.now_unix())
        .unwrap();
    let p2 = a_seed2
        .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, clock.now_unix())
        .unwrap();
    assert_ne!(p1, p2);
    assert_eq!(p1.len(), "pair_".len() + 32);
    assert_eq!(p2.len(), "pair_".len() + 32);

    let d1 = a_seed1
        .claim_staff_pairing(&p1, &cashier, clock.now_unix() + 1)
        .unwrap();
    let d2 = a_seed2
        .claim_staff_pairing(&p2, &cashier, clock.now_unix() + 1)
        .unwrap();
    assert_ne!(d1, d2);
    assert_eq!(d1.len(), "del_".len() + 32);
    assert_eq!(d2.len(), "del_".len() + 32);

    // 2. i64::MAX timestamp overflow fails closed with MerchantPairingCodeExpired (`QA-P4S4-04`).
    assert_eq!(
        a_seed1
            .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, i64::MAX)
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeExpired
    );
    assert_eq!(
        a_seed1
            .issue_staff_pairing(
                &shop_a,
                CommunityRole::CashierPos,
                i64::MAX - PAIRING_CODE_TTL_SECONDS + 1
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantPairingCodeExpired
    );

    // 3. claim_staff_pairing_checked rejects third-party caller WITHOUT burning the pairing code (`SEC-P4S4-02`).
    let checked_adapter = new_adapter(404);
    let code_for_mgr = checked_adapter
        .issue_staff_pairing(&shop_a, CommunityRole::ShopManager, clock.now_unix())
        .unwrap();
    assert_eq!(
        checked_adapter
            .claim_staff_pairing_checked(&code_for_mgr, &manager, "bad-caller", clock.now_unix() + 5)
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );
    assert_eq!(
        checked_adapter
            .claim_staff_pairing_checked(&code_for_mgr, &manager, &outsider, clock.now_unix() + 5)
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );
    // Code was NOT burned by the third-party attempt: legitimate staff_pubkey claims it cleanly!
    let valid_del = checked_adapter
        .claim_staff_pairing_checked(&code_for_mgr, &manager, &manager, clock.now_unix() + 10)
        .unwrap();
    assert!(valid_del.starts_with("del_"));
    assert_eq!(valid_del.len(), "del_".len() + 32);

    // 4. Cross-shop isolation: manager paired to Shop A CANNOT authorize Shop B POS or offers.
    assert!(checked_adapter
        .authorize_pos_operation(
            &shop_a,
            CommunityRole::ShopManager,
            Some(&manager),
            MerchantOperation::GeneratePosInvoice,
            "t-shop-a-ok"
        )
        .is_ok());
    assert_eq!(
        checked_adapter
            .authorize_pos_operation(
                &shop_b,
                CommunityRole::ShopManager,
                Some(&manager),
                MerchantOperation::GeneratePosInvoice,
                "t-shop-b-denied"
            )
            .unwrap_err()
            .code,
        ErrorCode::MerchantDelegationRevoked
    );
    assert_eq!(
        checked_adapter
            .register_staff_offer(&shop_b, &manager)
            .unwrap_err()
            .code,
        ErrorCode::MerchantDelegationRevoked
    );

    // 5. INT-04 5 failed attempts / 900s rate limit (`SEC-P4S4-06`) & recovery at +901s.
    let rl_adapter = new_adapter(505);
    let valid_code = rl_adapter
        .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, clock.now_unix())
        .unwrap();
    // 5 failed attempts (empty, whitespace, unknown)
    let failures = [
        "",
        "   ",
        "pair_00000000000000000000000000000001",
        "pair_00000000000000000000000000000002",
        "pair_00000000000000000000000000000003",
    ];
    assert_eq!(failures.len(), MAX_FAILED_CLAIMS_PER_WINDOW);
    for bad in failures {
        assert_eq!(
            rl_adapter
                .claim_staff_pairing(bad, &cashier, clock.now_unix() + 1)
                .unwrap_err()
                .code,
            ErrorCode::MerchantPairingCodeExpired
        );
    }
    // 6th attempt fails closed IMMEDIATELY with RelayRateLimited — even with a VALID pairing code!
    assert_eq!(
        rl_adapter
            .claim_staff_pairing(&valid_code, &cashier, clock.now_unix() + 2)
            .unwrap_err()
            .code,
        ErrorCode::RelayRateLimited
    );
    // Backward clock jump cannot bypass the rate limit!
    assert_eq!(
        rl_adapter
            .claim_staff_pairing(&valid_code, &cashier, clock.now_unix() - 10)
            .unwrap_err()
            .code,
        ErrorCode::RelayRateLimited
    );
    // Still rate-limited at exact +900s boundary from the failed attempt timestamp (t+1 + 900 = t+901)
    assert_eq!(
        rl_adapter
            .claim_staff_pairing(
                &valid_code,
                &cashier,
                clock.now_unix() + 1 + FAILED_CLAIM_WINDOW_SECONDS
            )
            .unwrap_err()
            .code,
        ErrorCode::RelayRateLimited
    );
    // After +901s (t+1 + 901 = t+902), rate-limit window expires and a fresh code claims cleanly!
    let recovered_at = clock.now_unix() + 1 + FAILED_CLAIM_WINDOW_SECONDS + 1;
    let fresh_code = rl_adapter
        .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, recovered_at)
        .unwrap();
    let recovered_del = rl_adapter
        .claim_staff_pairing(&fresh_code, &cashier, recovered_at + 5)
        .unwrap();
    assert!(recovered_del.starts_with("del_"));

    // 6. Bounded MAX_PAIRING_RECORDS cap (256) fails closed with RelayRateLimited and prunes expired unclaimed entries!
    let cap_adapter = new_adapter(606);
    for _ in 0..MAX_PAIRING_RECORDS {
        cap_adapter
            .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, clock.now_unix())
            .unwrap();
    }
    assert_eq!(
        cap_adapter
            .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, clock.now_unix() + 10)
            .unwrap_err()
            .code,
        ErrorCode::RelayRateLimited
    );
    // Advancing past PAIRING_CODE_TTL_SECONDS prunes expired unclaimed entries so new issuance succeeds!
    let after_ttl = clock.now_unix() + PAIRING_CODE_TTL_SECONDS + 1;
    assert!(cap_adapter
        .issue_staff_pairing(&shop_a, CommunityRole::CashierPos, after_ttl)
        .is_ok());
}
