//! Tier-1 Sovereign Key Custody Adversarial Verification Suite (`crates/core-custody`, `ADR-0003`, `D5`, `SEC-P4S1-03`, `SEC-P4S1-08`, `SEC-P4S1-11`, `CR-P4S1-05`, `QA-P4S1-01`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bech32::{Bech32, Bech32m, Hrp};
use core_custody::{
    verify_nostr_event_signature, SeparatedKeyVault, NIP49_MIN_EXPORT_LOG_N, SCRYPT_MAX_LOG_N,
};
use core_ports::{ClockPort, SignerAndKeyCustodyPort};
use core_types::{
    ErrorCode, WalletBackupState, SPEND_PIN_AUTOLOCK_SECONDS, SPEND_PIN_BACKOFF_SECONDS,
};
use test_doubles::{SeededDeterministicRng, VirtualClock};

#[test]
fn separated_identity_generation_bip39_restore_and_decision_a2_quiz() {
    let rng = SeededDeterministicRng::new(1337);

    // Invalid Spend PIN formats rejected on vault creation (`QA-P4S1-04`)
    for bad_pin in ["123", "1234567890123", "12ab", ""] {
        assert_eq!(
            SeparatedKeyVault::generate_new(&rng, bad_pin, "t-badpin")
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );
    }

    let vault = SeparatedKeyVault::generate_new(&rng, "246810", "t-gen").unwrap();
    assert_eq!(vault.wallet_backup_state(), WalletBackupState::LockedUnbacked);

    // Initial onboarding read allowed while LockedUnbacked; Debug output strictly redacted!
    let words_wrap = vault
        .wallet_words_for_initial_onboarding("t-onboard")
        .unwrap();
    assert_eq!(
        format!("{words_wrap:?}"),
        "WalletMnemonicWords(<REDACTED_MNEMONIC>)"
    );
    let words = words_wrap.words();
    assert_eq!(words.len(), 12);

    // Valid 12-word BIP-39 restore passes; wrong length & invalid checksum fail
    let refs: Vec<&str> = words.iter().map(String::as_str).collect();
    let restored = SeparatedKeyVault::validate_bip39_restore_phrase(&refs, "t-rest").unwrap();
    assert_eq!(restored.words(), words);
    assert_eq!(
        SeparatedKeyVault::validate_bip39_restore_phrase(&refs[..11], "t-len11")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );
    let mut bad_refs = refs.clone();
    bad_refs[11] = if bad_refs[11] == "abandon" {
        "ability"
    } else {
        "abandon"
    };
    assert_eq!(
        SeparatedKeyVault::validate_bip39_restore_phrase(&bad_refs, "t-bad-chk")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );

    // Vault-generated quiz indices produce 3 distinct valid indices in 0..12
    let quiz_idx = SeparatedKeyVault::generate_backup_quiz_indices(&rng);
    assert!(quiz_idx[0] < 12 && quiz_idx[1] < 12 && quiz_idx[2] < 12);
    assert_ne!(quiz_idx[0], quiz_idx[1]);
    assert_ne!(quiz_idx[1], quiz_idx[2]);
    assert_ne!(quiz_idx[0], quiz_idx[2]);

    // Out-of-bounds index (>= 12), duplicate index, or wrong word keep wallet LockedUnbacked
    assert_eq!(
        vault
            .verify_wallet_backup_quiz([0, 4, 12], [&words[0], &words[4], "abandon"])
            .unwrap_err()
            .code,
        ErrorCode::WalletBackupRequired
    );
    assert_eq!(
        vault
            .verify_wallet_backup_quiz([0, 0, 5], [&words[0], &words[0], &words[5]])
            .unwrap_err()
            .code,
        ErrorCode::WalletBackupRequired
    );
    assert_eq!(
        vault
            .verify_wallet_backup_quiz([0, 4, 11], [&words[0], "wrongword", &words[11]])
            .unwrap_err()
            .code,
        ErrorCode::WalletBackupRequired
    );
    assert_eq!(vault.wallet_backup_state(), WalletBackupState::LockedUnbacked);

    // Valid 3-word quiz unlocks LockedUnbacked -> Active; initial onboarding read now blocked!
    let upper = format!("  {}  ", words[quiz_idx[1]].to_ascii_uppercase());
    let next = vault
        .verify_wallet_backup_quiz(
            quiz_idx,
            [&words[quiz_idx[0]], &upper, &words[quiz_idx[2]]],
        )
        .unwrap();
    assert_eq!(next, WalletBackupState::Active);
    assert_eq!(
        vault
            .wallet_words_for_initial_onboarding("t-post-act")
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );
}

#[test]
fn canonical_91_byte_nip49_nfkc_oom_dos_pin_gated_reveal_and_pre_wipe_both_orders() {
    let rng = SeededDeterministicRng::new(2026);
    let clock = VirtualClock::new(1_700_000_000);

    // Order A: Export Part 2 Nostr card BEFORE Part 1 wallet quiz -> pre-wipe still blocked (`QA-P4S1-04`)
    let vault_rev = SeparatedKeyVault::generate_new(&rng, "987654", "t-rev").unwrap();
    let card_rev = vault_rev
        .export_encrypted_nostr_card(
            "kibera-caf\u{00e9}-123",
            &rng,
            NIP49_MIN_EXPORT_LOG_N,
            clock.now_unix(),
            "t-exp-rev",
        )
        .unwrap();
    assert!(card_rev.starts_with("ncryptsec1"));
    assert_eq!(
        vault_rev
            .require_two_part_backup_before_wipe("t-wipe-only-p2")
            .unwrap_err()
            .code,
        ErrorCode::WalletBackupRequired
    );

    // Verify canonical 91-byte NIP-49 Bech32 (NOT Bech32m!) & Unicode NFKC normalization (`CR-P4S1-05`)
    let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32>(&card_rev).unwrap();
    assert_eq!(checked.hrp().as_str(), "ncryptsec");
    let raw_payload: Vec<u8> = checked.byte_iter().collect();
    assert_eq!(raw_payload.len(), 91);
    assert_eq!(raw_payload[0], 0x02); // version
    assert_eq!(raw_payload[42], 0x01); // key_security AAD byte
    assert!(bech32::primitives::decode::CheckedHrpstring::new::<Bech32m>(&card_rev).is_err());

    // NFKC-decomposed passphrase (`e` + combining acute `\u{0301}`) MUST decrypt card encrypted with `\u{00e9}`!
    let (sk, recovered_pk) =
        SeparatedKeyVault::decrypt_nostr_card(&card_rev, "kibera-cafe\u{0301}-123", "t-nfkc")
            .unwrap();
    assert_eq!(recovered_pk, vault_rev.nostr_pubkey_hex64());
    assert_eq!(format!("{sk:?}"), "SecretKeyBytes(<REDACTED_SECRET>)");

    // Tampered key_security AAD byte fails AEAD decryption (`CR-P4S1-05`)
    let mut tampered_aad = raw_payload.clone();
    tampered_aad[42] = 0x02;
    let bad_aad_card =
        bech32::encode::<Bech32>(Hrp::parse("ncryptsec").unwrap(), &tampered_aad).unwrap();
    assert_eq!(
        SeparatedKeyVault::decrypt_nostr_card(&bad_aad_card, "kibera-caf\u{00e9}-123", "t-aad")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );

    // OOM-DoS crafted payload with `log_n = 20` (> SCRYPT_MAX_LOG_N = 18) rejected instantly (`SEC-P4S1-08`)
    let mut dos_payload = raw_payload.clone();
    dos_payload[1] = SCRYPT_MAX_LOG_N + 2;
    let dos_card = bech32::encode::<Bech32>(Hrp::parse("ncryptsec").unwrap(), &dos_payload).unwrap();
    assert_eq!(
        SeparatedKeyVault::decrypt_nostr_card(&dos_card, "kibera-caf\u{00e9}-123", "t-oom")
            .unwrap_err()
            .code,
        ErrorCode::KeystoreUnavailable
    );

    // Order B: Complete Part 1 quiz -> wallet Active -> BOTH seed reveal & card export now PIN-gated (`SEC-P4S1-08`)!
    let vault = SeparatedKeyVault::generate_new(&rng, "987654", "t-gen2").unwrap();
    let words = vault
        .wallet_words_for_initial_onboarding("t-w2")
        .unwrap()
        .words()
        .to_vec();
    vault
        .verify_wallet_backup_quiz([1, 6, 10], [&words[1], &words[6], &words[10]])
        .unwrap();
    assert_eq!(
        vault
            .require_two_part_backup_before_wipe("t-wipe1")
            .unwrap_err()
            .code,
        ErrorCode::WalletBackupRequired
    );
    assert_eq!(
        vault
            .wallet_words_for_backup_display_guarded(clock.now_unix(), "t-nopin-seed")
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );
    assert_eq!(
        vault
            .export_encrypted_nostr_card(
                "kibera-strong-passphrase",
                &rng,
                NIP49_MIN_EXPORT_LOG_N,
                clock.now_unix(),
                "t-nopin-card",
            )
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );

    // Unlock Spend PIN -> seed reveal & card export now succeed, and pre-wipe passes!
    vault.verify_spend_pin("987654", clock.now_unix()).unwrap();
    assert_eq!(
        vault
            .wallet_words_for_backup_display_guarded(clock.now_unix(), "t-pin-seed")
            .unwrap()
            .words(),
        words.as_slice()
    );
    let card = vault
        .export_encrypted_nostr_card(
            "kibera-strong-passphrase",
            &rng,
            NIP49_MIN_EXPORT_LOG_N,
            clock.now_unix(),
            "t-pin-card",
        )
        .unwrap();
    for w in &words {
        assert!(!card.contains(w.as_str()));
    }
    assert!(vault.require_two_part_backup_before_wipe("t-wipe-ok").is_ok());
}

#[test]
fn spend_pin_clock_abuse_backoff_reset_and_real_bip340_schnorr_forgery() {
    let clock = VirtualClock::new(1_700_000_000);
    let rng = SeededDeterministicRng::new(77);
    let vault = SeparatedKeyVault::generate_new(&rng, "135790", "t-pin").unwrap();
    let other_vault = SeparatedKeyVault::generate_new(&rng, "246810", "t-other").unwrap();

    // SEC-P4S1-03: Never-unlocked vault rejects negative/zero/positive clocks!
    assert!(!vault.is_spend_pin_session_active(-1));
    assert!(!vault.is_spend_pin_session_active(0));
    assert!(!vault.is_spend_pin_session_active(clock.now_unix()));
    assert_eq!(
        vault.verify_spend_pin("135790", -100).unwrap_err().code,
        ErrorCode::PinLockedCooldown
    );
    // Overflow attack at i64::MAX fails closed!
    assert_eq!(
        vault.verify_spend_pin("135790", i64::MAX).unwrap_err().code,
        ErrorCode::PinLockedCooldown
    );

    // CR-P4S2-05: Wrong PIN near `i64::MAX` saturates `pin_locked_until = Some(i64::MAX)` and stays
    // permanently locked even when the valid PIN is later supplied at `i64::MAX` or an earlier clock!
    let overflow_vault = SeparatedKeyVault::generate_new(&rng, "987654", "t-ovf").unwrap();
    assert_eq!(
        overflow_vault
            .verify_spend_pin("000000", i64::MAX - 1)
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );
    assert_eq!(
        overflow_vault
            .verify_spend_pin("987654", i64::MAX)
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );
    assert_eq!(
        overflow_vault
            .verify_spend_pin("987654", 1_700_000_000)
            .unwrap_err()
            .code,
        ErrorCode::PinLockedCooldown
    );

    // Verify all 5 exponential backoff steps `[30, 60, 120, 300, 900]` + 6th attempt stays capped at 900s!
    for &expected_backoff in SPEND_PIN_BACKOFF_SECONDS
        .iter()
        .chain(std::iter::once(&900u64))
    {
        let t0 = clock.now_unix();
        assert_eq!(
            vault.verify_spend_pin("000000", t0).unwrap_err().code,
            ErrorCode::PinLockedCooldown
        );
        assert_eq!(
            vault
                .verify_spend_pin("135790", t0 + (expected_backoff as i64) - 1)
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );
        clock.advance_seconds(expected_backoff as i64);
    }

    // Unlock succeeds, backward clock drift fails closed, auto-lock at +300s, and wrong PIN wipes active session!
    let unlock_t = clock.now_unix();
    assert!(vault.verify_spend_pin("135790", unlock_t).is_ok());
    assert!(!vault.is_spend_pin_session_active(unlock_t - 1));
    assert!(vault.is_spend_pin_session_active(unlock_t + SPEND_PIN_AUTOLOCK_SECONDS as i64 - 1));
    assert!(!vault.is_spend_pin_session_active(unlock_t + SPEND_PIN_AUTOLOCK_SECONDS as i64));

    // Wrong PIN on an unlocked vault immediately invalidates session AND resets backoff counter to 30s (`QA-P4S1-04`)!
    assert_eq!(
        vault.verify_spend_pin("999999", unlock_t + 10).unwrap_err().code,
        ErrorCode::PinLockedCooldown
    );
    assert!(!vault.is_spend_pin_session_active(unlock_t + 10));
    assert_eq!(
        vault.verify_spend_pin("135790", unlock_t + 39).unwrap_err().code,
        ErrorCode::PinLockedCooldown
    );
    assert!(vault.verify_spend_pin("135790", unlock_t + 40).is_ok());

    // Real BIP-340 Schnorr signing with aux_rand + REAL signature forgery tests reaching `vk.verify_prehash` (`QA-P4S1-01`)!
    let signed = vault
        .sign_nostr_event_with_aux(
            unlock_t,
            1,
            vec![vec!["-".to_string()]],
            "authentic message".to_string(),
            &rng,
            "t-aux",
        )
        .unwrap();
    assert!(verify_nostr_event_signature(&signed, "t-sig-ok").is_ok());

    // 1. Valid event ID + bit-flipped signature hex MUST reach `vk.verify_prehash` and fail!
    let mut forged_sig = signed.clone();
    let flipped = if forged_sig.sig.starts_with('0') {
        format!("1{}", &forged_sig.sig[1..])
    } else {
        format!("0{}", &forged_sig.sig[1..])
    };
    forged_sig.sig = flipped;
    let err_forged = verify_nostr_event_signature(&forged_sig, "t-forged").unwrap_err();
    assert_eq!(err_forged.code, ErrorCode::RelayAuthChallengeFailed);
    assert_eq!(
        err_forged.safe_detail.as_deref(),
        Some("BIP-340 Schnorr signature verification failed")
    );

    // 2. Valid event ID + signature generated by ANOTHER key MUST fail `vk.verify_prehash`!
    let other_sig = other_vault
        .sign_nostr_event(unlock_t, 1, vec![vec!["-".to_string()]], "other".to_string(), "t-o")
        .unwrap();
    let mut wrong_signer = signed.clone();
    wrong_signer.sig = other_sig.sig;
    assert_eq!(
        verify_nostr_event_signature(&wrong_signer, "t-wrong-signer")
            .unwrap_err()
            .safe_detail
            .as_deref(),
        Some("BIP-340 Schnorr signature verification failed")
    );

    // 3. Uppercase hex in id/pubkey/sig rejected (`SEC-P4S1-11`)!
    let mut upper_pk = signed.clone();
    upper_pk.pubkey = upper_pk.pubkey.to_ascii_uppercase();
    assert_eq!(
        verify_nostr_event_signature(&upper_pk, "t-upper")
            .unwrap_err()
            .code,
        ErrorCode::RelayAuthChallengeFailed
    );
}
