//! Comprehensive Tier-1 Admission, Invite-QR & Neighbor WoT Unit Tests (`BC-02`, `INT-01`, `NEG-06`, `NEG-12`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_admission::AdmissionAdapter;
use core_ports::{AdmissionPort, ClockPort};
use core_types::{
    CommunityRole, ErrorCode, ADMISSION_CLAIM_RATE_WINDOW_SECONDS, INVITE_QR_TTL_SECONDS,
    SECONDS_PER_DAY, WOT_ACCOUNTABILITY_PAUSE_DAYS, WOT_NEWCOMER_COOLDOWN_DAYS,
};
use std::sync::Arc;
use test_doubles::{SeededDeterministicRng, VirtualClock};

fn pk(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[test]
fn invite_csprng_ttl_single_use_replay_revocation_rate_limit_and_uniform_error() {
    let rng = Arc::new(SeededDeterministicRng::new(2026));
    let clock = VirtualClock::new(1_700_000_000);
    let adapter = AdmissionAdapter::new(rng);
    let relay = "wss://kimbo.bitcoinbabies.org";
    let steward = pk('a');
    let alice = pk('1');
    let bob = pk('2');
    let eve = pk('e');

    adapter
        .register_community_metadata(
            relay,
            vec![steward.clone()],
            vec!["general".to_string(), "announcements".to_string()],
            "t-meta",
        )
        .unwrap();

    // Issue CSPRNG inv_<32hex> single-use invite
    let code1 = adapter
        .issue_invite_code(relay, &steward, CommunityRole::Neighbor, 1, None, clock.now_unix(), "t-i1")
        .unwrap();
    let code2 = adapter
        .issue_invite_code(relay, &steward, CommunityRole::Neighbor, 1, None, clock.now_unix(), "t-i2")
        .unwrap();
    assert!(code1.starts_with("inv_") && code1.len() == 36);
    assert_ne!(code1, code2);

    // Debug output redacts all invite secrets
    let dbg = format!("{adapter:?}");
    assert!(dbg.contains("<REDACTED_ADMISSION_ADAPTER>"));
    assert!(!dbg.contains(&code1));

    // Wrong relay returns uniform AdmissionInviteInvalid
    assert_eq!(
        adapter
            .redeem_invite("wss://other.example", &alice, &code1, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::AdmissionInviteInvalid
    );

    // Valid claim succeeds
    let res = adapter
        .redeem_invite(relay, &alice, &code1, clock.now_unix())
        .unwrap();
    assert_eq!(res.role, CommunityRole::Neighbor);
    assert_eq!(res.steward_pubkeys, vec![steward.clone()]);

    // Single-use replay fails with uniform AdmissionInviteInvalid
    assert_eq!(
        adapter
            .redeem_invite(relay, &bob, &code1, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::AdmissionInviteInvalid
    );

    // Revoked code fails with uniform AdmissionInviteInvalid
    assert!(adapter.revoke_invite_code(&code2));
    assert_eq!(
        adapter
            .redeem_invite(relay, &bob, &code2, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::AdmissionInviteInvalid
    );

    // Register Steward/Owner on the roster so post-bootstrap `issue_invite_code` enforces Steward/Owner RBAC (`CR-P4S5-07`)
    adapter
        .register_member(relay, &steward, CommunityRole::Owner, clock.now_unix(), "t-steward")
        .unwrap();

    // Non-steward (`alice` Neighbor) and outsider (`eve`) CANNOT issue invites once roster has members!
    assert_eq!(
        adapter
            .issue_invite_code(relay, &alice, CommunityRole::Neighbor, 1, None, clock.now_unix(), "t-non-steward")
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );
    assert_eq!(
        adapter
            .issue_invite_code(relay, &eve, CommunityRole::Neighbor, 1, None, clock.now_unix(), "t-outsider")
            .unwrap_err()
            .code,
        ErrorCode::RelayMembershipDenied
    );

    // Exact +3600s TTL boundary is VALID (`QA-P4S5-02`), while +3601s fails with uniform AdmissionInviteInvalid!
    let code_boundary = adapter
        .issue_invite_code(relay, &steward, CommunityRole::Neighbor, 1, None, clock.now_unix(), "t-ib")
        .unwrap();
    let boundary_res = adapter
        .redeem_invite(
            relay,
            &bob,
            &code_boundary,
            clock.now_unix() + INVITE_QR_TTL_SECONDS as i64,
        )
        .unwrap();
    assert_eq!(boundary_res.role, CommunityRole::Neighbor);

    // Expired code (> 3600s) fails with uniform AdmissionInviteInvalid
    let code3 = adapter
        .issue_invite_code(relay, &steward, CommunityRole::Neighbor, 1, None, clock.now_unix(), "t-i3")
        .unwrap();
    assert_eq!(
        adapter
            .redeem_invite(
                relay,
                &bob,
                &code3,
                clock.now_unix() + INVITE_QR_TTL_SECONDS as i64 + 1
            )
            .unwrap_err()
            .code,
        ErrorCode::AdmissionInviteInvalid
    );

    // 5 failed claims trigger AdmissionRateLimited (backward-clock-drift safe!)
    for _ in 0..5 {
        assert_eq!(
            adapter
                .redeem_invite(relay, &eve, "inv_00000000000000000000000000000000", clock.now_unix())
                .unwrap_err()
                .code,
            ErrorCode::AdmissionInviteInvalid
        );
    }
    assert_eq!(
        adapter
            .redeem_invite(relay, &eve, &code3, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::AdmissionRateLimited
    );
    // Backward clock drift does NOT bypass rate limit
    assert_eq!(
        adapter
            .redeem_invite(relay, &eve, &code3, clock.now_unix() - 60)
            .unwrap_err()
            .code,
        ErrorCode::AdmissionRateLimited
    );
    // Advancing beyond 900s resets window
    assert!(adapter
        .redeem_invite(
            relay,
            &eve,
            &code3,
            clock.now_unix() + ADMISSION_CLAIM_RATE_WINDOW_SECONDS as i64 + 1
        )
        .is_ok());

    adapter.wipe_session_state();
    assert_eq!(adapter.member_role(relay, &alice), None);
}

#[test]
fn wot_vouching_enforces_probation_promotion_cooldown_quota_and_accountability_pause() {
    let rng = Arc::new(SeededDeterministicRng::new(77));
    let clock = VirtualClock::new(1_700_000_000);
    let adapter = AdmissionAdapter::new(rng);
    let relay = "wss://kimbo.bitcoinbabies.org";

    let v1 = pk('1');
    let v2 = pk('2');
    let newbie = pk('3');
    let target = pk('4');
    let t2 = pk('5');
    let t3 = pk('6');
    let t4 = pk('7');

    let veteran_ts = clock.now_unix() - (WOT_NEWCOMER_COOLDOWN_DAYS * SECONDS_PER_DAY) as i64 - 10;
    adapter
        .register_member(relay, &v1, CommunityRole::Neighbor, veteran_ts, "t-v1")
        .unwrap();
    adapter
        .register_member(relay, &v2, CommunityRole::Neighbor, veteran_ts, "t-v2")
        .unwrap();
    adapter
        .register_member(relay, &newbie, CommunityRole::Neighbor, clock.now_unix() - 3600, "t-new")
        .unwrap();

    // 14-day newcomer cooldown blocks newbie vouch
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &newbie, &target, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::VoucherInProbation
    );

    // 1st vouch -> ProbationMember
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &v1, &target, clock.now_unix())
            .unwrap(),
        CommunityRole::ProbationMember
    );
    // Duplicate vouch from v1 rejected
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &v1, &target, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::AdmissionWotQuotaExceeded
    );
    // 2nd distinct vouch -> promoted to Neighbor
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &v2, &target, clock.now_unix())
            .unwrap(),
        CommunityRole::Neighbor
    );
    assert_eq!(adapter.member_role(relay, &target), Some(CommunityRole::Neighbor));

    // Max 3 vouches per 30d on v1 (already used 1)
    assert!(adapter
        .submit_neighbor_vouch(relay, &v1, &t2, clock.now_unix())
        .is_ok());
    assert!(adapter
        .submit_neighbor_vouch(relay, &v1, &t3, clock.now_unix())
        .is_ok());
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &v1, &t4, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::AdmissionWotQuotaExceeded
    );

    // 30-day accountability pause blocks v2 until expiry
    adapter
        .apply_voucher_accountability_pause(relay, &v2, clock.now_unix(), "t-pause")
        .unwrap();
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &v2, &t2, clock.now_unix() + 100)
            .unwrap_err()
            .code,
        ErrorCode::VoucherAccountabilityPaused
    );
    let after_pause =
        clock.now_unix() + (WOT_ACCOUNTABILITY_PAUSE_DAYS * SECONDS_PER_DAY) as i64 + 1;
    assert!(adapter
        .submit_neighbor_vouch(relay, &v2, &t2, after_pause)
        .is_ok());

    // QA-P4S5-02: Self-vouch rejected with AdmissionInviteInvalid
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &v1, &v1, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::AdmissionInviteInvalid
    );

    // QA-P4S5-02: ProbationMember voucher rejected independent of 14-day newcomer cooldown!
    let long_term_probation = pk('8');
    let way_past_cooldown_ts =
        veteran_ts - (30 * SECONDS_PER_DAY) as i64;
    adapter
        .register_member(
            relay,
            &long_term_probation,
            CommunityRole::ProbationMember,
            way_past_cooldown_ts,
            "t-old-prob",
        )
        .unwrap();
    assert_eq!(
        adapter
            .submit_neighbor_vouch(relay, &long_term_probation, &t4, clock.now_unix())
            .unwrap_err()
            .code,
        ErrorCode::VoucherInProbation
    );
}

#[test]
fn register_seeded_invite_code_restricts_to_rfc2606_example_hosts_and_enforces_max_cap() {
    let rng = Arc::new(SeededDeterministicRng::new(404));
    let adapter = AdmissionAdapter::new(rng);

    // Non-.example hosts strictly fail closed with RelayFailClosedMisconfigured (`SEC-P4S5-CODE-05`)
    for bad_relay in [
        "wss://kimbo.bitcoinbabies.org",
        "wss://evil.example.com",
        "wss://example.com",
        "wss://evil.org/kilifi.example",
        "wss://.example",
    ] {
        assert_eq!(
            adapter
                .register_seeded_invite_code(
                    bad_relay,
                    "DEMO-CODE",
                    CommunityRole::Neighbor,
                    1,
                    1,
                    10_000,
                    "t-bad-seed",
                )
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured,
            "expected RelayFailClosedMisconfigured for {bad_relay}"
        );
    }

    // Valid RFC 2606 .example host succeeds up to MAX_ACTIVE_INVITES (512), 513th fails with AdmissionRateLimited
    for i in 0..512 {
        adapter
            .register_seeded_invite_code(
                "wss://kilifi.circular.example",
                &format!("DEMO-{i:04}"),
                CommunityRole::Neighbor,
                1,
                1,
                10_000,
                "t-seed-cap",
            )
            .unwrap();
    }
    assert_eq!(
        adapter
            .register_seeded_invite_code(
                "wss://kilifi.circular.example",
                "DEMO-OVERFLOW",
                CommunityRole::Neighbor,
                1,
                1,
                10_000,
                "t-seed-overflow",
            )
            .unwrap_err()
            .code,
        ErrorCode::AdmissionRateLimited
    );
}
