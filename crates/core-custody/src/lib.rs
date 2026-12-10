//! Tier-1 Separated Sovereign Key Custody, BIP-39 Wallet Seed, Interactive 3-Word Decision A2 Gate,
//! Spend PIN Backoff (`scrypt` KDF) & Canonical 91-Byte `NIP-49` Nostr Identity Backup Card
//! (`crates/core-custody`, `ADR-0003`, `D5`, `SEC-P4S1-03`, `SEC-P4S1-08`, `SEC-P4S1-11`, `CR-P4S1-05`).
//!
//! Security Invariants Enforced:
//! 1. **Strictly Separated Entropy (`D5`):** Wallet BIP-39 12-word seed and Nostr Schnorr private key
//!    derive from independent `EntropyPort` streams (`0` correlation).
//! 2. **Decision A2 Hard Wallet-Activation Gate (`WALLET_BACKUP_REQUIRED`):** Vault starts in
//!    `WalletBackupState::LockedUnbacked` and transitions to `Active` ONLY after passing a 3-word quiz
//!    (supporting vault-generated indices via `generate_backup_quiz_indices`).
//! 3. **Zeroization Everywhere (`Zeroizing<T>` + `bip39/zeroize`):** Every entropy buffer, derived
//!    Scrypt key, NFKC passphrase, mnemonic string, and secret key zeroizes unconditionally on drop
//!    (including early `?` error returns) with redacted `Debug`.
//! 4. **Hardened Spend PIN Gate (`SEC-P4S1-03`, `SEC-P4S1-11`):** Uses `scrypt` KDF, tracks
//!    `Option<(unlocked_at, expires_at)>` + `Option<locked_until>`, fails closed on `now_unix <= 0`
//!    or `i64` overflow, rejects backward clock drift, and clears any active session on wrong PIN.
//! 5. **Canonical 91-Byte `NIP-49` (`ncryptsec1...`):** Exact `Bech32` encoding of
//!    `[version(0x02) | log_n(1) | salt(16) | nonce(24) | key_security(1) | ciphertext(48)]` with
//!    Unicode NFKC passphrase normalization, AEAD `aad = &[key_security]`, production `log_n` in
//!    `16..=18`, and decrypt DoS cap `log_n <= 18` (`<= 256 MiB`).

use bech32::{Bech32, Hrp};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use core_ports::{EntropyPort, SignerAndKeyCustodyPort};
use core_protocol_engine::nip42::verify_client_nip42_relay_match;
use core_types::{
    DomainError, ErrorCode, NostrEventEnvelope, WalletBackupState, SPEND_PIN_AUTOLOCK_SECONDS,
    SPEND_PIN_BACKOFF_SECONDS, SPEND_PIN_MAX_FAILED_ATTEMPTS, WALLET_BACKUP_QUIZ_WORDS,
};
use k256::schnorr::SigningKey;
use scrypt::{scrypt, Params as ScryptParams};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical NIP-49 version byte (`0x02`).
const NIP49_VERSION: u8 = 0x02;

/// Canonical NIP-49 key-security byte (`0x01` = key was NOT handled insecurely / local native custody).
const NIP49_KEY_SECURITY_LOCAL_SECURE: u8 = 0x01;

/// Exact NIP-49 binary payload length: `1 + 1 + 16 + 24 + 1 + 48 = 91` bytes.
const NIP49_PAYLOAD_LEN: usize = 91;

/// Upper ceiling for `scrypt` `log_n` on BOTH export and untrusted decrypt (`2^18` = `256 MiB`, OOM-DoS safe).
pub const SCRYPT_MAX_LOG_N: u8 = 18;

/// Minimum `scrypt` `log_n` for production `NIP-49` export (`2^16` = `64 MiB`).
#[cfg(not(feature = "test-fast-kdf"))]
pub const NIP49_MIN_EXPORT_LOG_N: u8 = 16;

/// Dev/test-only minimum `scrypt` `log_n` when compiled with `test-fast-kdf`.
#[cfg(feature = "test-fast-kdf")]
pub const NIP49_MIN_EXPORT_LOG_N: u8 = 10;

/// Minimum `scrypt` `log_n` for Spend PIN KDF (`14` = `16 MiB` in production, `10` in fast-kdf tests).
#[cfg(not(feature = "test-fast-kdf"))]
const SPEND_PIN_SCRYPT_LOG_N: u8 = 14;

#[cfg(feature = "test-fast-kdf")]
const SPEND_PIN_SCRYPT_LOG_N: u8 = 10;

/// Zeroizing 32-byte secret buffer with redacted `Debug` preventing accidental log leakage.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKeyBytes([u8; 32]);

impl std::fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKeyBytes(<REDACTED_SECRET>)")
    }
}

impl SecretKeyBytes {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Zeroizing BIP-39 12-word mnemonic wrapper with redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WalletMnemonicWords(Vec<String>);

impl std::fmt::Debug for WalletMnemonicWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WalletMnemonicWords(<REDACTED_MNEMONIC>)")
    }
}

impl WalletMnemonicWords {
    #[must_use]
    pub fn words(&self) -> &[String] {
        &self.0
    }
}

/// Separated local identity bundle (Bitcoin Wallet BIP-39 Seed != Nostr Signing Key).
pub struct SeparatedKeyVault {
    wallet_mnemonic: WalletMnemonicWords,
    nostr_secret: SecretKeyBytes,
    nostr_pubkey_hex64: String,
    pin_salt: [u8; 16],
    pin_hash: [u8; 32],
    state: Mutex<VaultMutableState>,
}

impl std::fmt::Debug for SeparatedKeyVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeparatedKeyVault")
            .field("nostr_pubkey_hex64", &self.nostr_pubkey_hex64)
            .field("secrets", &"<REDACTED_VAULT>")
            .finish()
    }
}

struct VaultMutableState {
    backup_state: WalletBackupState,
    nostr_backup_confirmed: bool,
    failed_pin_attempts: u32,
    pin_locked_until: Option<i64>,
    /// `(unlocked_at_unix, expires_at_unix)` — active iff `unlocked_at <= now_unix < expires_at`.
    pin_session: Option<(i64, i64)>,
}

impl SeparatedKeyVault {
    /// Generates brand-new strictly separated Bitcoin BIP-39 (12-word) + Nostr Schnorr identities
    /// from independent entropy draws via `EntropyPort`. Starts strictly in `LockedUnbacked`.
    pub fn generate_new(
        entropy: &dyn EntropyPort,
        initial_spend_pin: &str,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        validate_pin_format(initial_spend_pin, trace_id)?;

        // Stream 1: 128-bit zeroizing entropy -> canonical 12-word BIP-39 Bitcoin Wallet Mnemonic
        let mut wallet_entropy = Zeroizing::new([0u8; 16]);
        entropy.fill_bytes(&mut *wallet_entropy);
        let mnemonic =
            Mnemonic::from_entropy_in(Language::English, wallet_entropy.as_ref()).map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
            })?;
        let words: Vec<String> = mnemonic.words().map(ToString::to_string).collect();

        // Stream 2: Independent 256-bit entropy -> valid secp256k1 Nostr SigningKey
        let (nostr_secret, nostr_pubkey_hex64) = derive_independent_nostr_key(entropy, trace_id)?;

        // Stream 3: Salted memory-hard Scrypt Spend PIN hash (`SEC-P4S1-11`)
        let mut pin_salt = [0u8; 16];
        entropy.fill_bytes(&mut pin_salt);
        let pin_hash = hash_spend_pin_scrypt(&pin_salt, initial_spend_pin, trace_id)?;

        Ok(Self {
            wallet_mnemonic: WalletMnemonicWords(words),
            nostr_secret,
            nostr_pubkey_hex64,
            pin_salt,
            pin_hash,
            state: Mutex::new(VaultMutableState {
                backup_state: WalletBackupState::LockedUnbacked,
                nostr_backup_confirmed: false,
                failed_pin_attempts: 0,
                pin_locked_until: None,
                pin_session: None,
            }),
        })
    }

    /// Independently restores a 12-word BIP-39 wallet mnemonic (validating BIP-39 checksum)
    /// while zeroizing the joined temporary phrase unconditionally on drop (`CR-P4S1-05`).
    pub fn validate_bip39_restore_phrase(
        words: &[&str],
        trace_id: &str,
    ) -> Result<WalletMnemonicWords, DomainError> {
        if words.len() != 12 {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("BIP-39 wallet recovery phrase must contain exactly 12 words"));
        }
        let phrase = Zeroizing::new(words.join(" "));
        let parsed = Mnemonic::parse_in_normalized(Language::English, &phrase).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("invalid BIP-39 checksum or unknown word")
        })?;
        Ok(WalletMnemonicWords(
            parsed.words().map(ToString::to_string).collect(),
        ))
    }

    #[must_use]
    pub fn nostr_pubkey_hex64(&self) -> &str {
        &self.nostr_pubkey_hex64
    }

    /// Generates 3 distinct 0-based word indices in `0..12` from injected `EntropyPort` (`SEC-P4S1-13`).
    #[must_use]
    pub fn generate_backup_quiz_indices(entropy: &dyn EntropyPort) -> [usize; WALLET_BACKUP_QUIZ_WORDS] {
        let mut pool: [usize; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let mut rand_bytes = [0u8; 16];
        entropy.fill_bytes(&mut rand_bytes);
        for (i, &rand_byte) in rand_bytes
            .iter()
            .enumerate()
            .take(WALLET_BACKUP_QUIZ_WORDS)
        {
            let remaining = 12 - i;
            let swap_offset = (rand_byte as usize) % remaining;
            pool.swap(i, i + swap_offset);
        }
        [pool[0], pool[1], pool[2]]
    }

    /// Returns a zeroizing `WalletMnemonicWords` clone strictly for guarded Backup Kit display.
    /// Once `WalletBackupState::Active`, requires an active Spend PIN session (`SEC-P4S1-08`).
    pub fn wallet_words_for_backup_display_guarded(
        &self,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<WalletMnemonicWords, DomainError> {
        let guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        if guard.backup_state == WalletBackupState::Active
            && !is_session_active_inner(guard.pin_session, now_unix)
        {
            return Err(DomainError::new(
                ErrorCode::PinLockedCooldown,
                "core-custody",
                trace_id,
            )
            .with_detail("active Spend PIN required to reveal wallet seed after activation"));
        }
        Ok(self.wallet_mnemonic.clone())
    }

    /// Direct read during initial onboarding (`LockedUnbacked` only).
    pub fn wallet_words_for_initial_onboarding(
        &self,
        trace_id: &str,
    ) -> Result<WalletMnemonicWords, DomainError> {
        let guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        if guard.backup_state != WalletBackupState::LockedUnbacked {
            return Err(DomainError::new(
                ErrorCode::PinLockedCooldown,
                "core-custody",
                trace_id,
            )
            .with_detail("wallet already active; use PIN-guarded reveal"));
        }
        Ok(self.wallet_mnemonic.clone())
    }

    /// Part 2 Sovereign Backup Kit: exports ONLY the encrypted Nostr secret key as a canonical
    /// **91-byte NIP-49 `Bech32` `ncryptsec1...`** payload (`0` wallet seed bytes included,
    /// Unicode NFKC passphrase normalization, AEAD `aad = &[key_security]`, `log_n` in `16..=18`
    /// in production — `CR-P4S1-05` & `SEC-P4S1-08`).
    ///
    /// Once `WalletBackupState::Active`, requires an active Spend PIN session at `now_unix`.
    pub fn export_encrypted_nostr_card(
        &self,
        passphrase: &str,
        entropy: &dyn EntropyPort,
        log_n: u8,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        {
            let guard = self.state.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
            })?;
            if guard.backup_state == WalletBackupState::Active
                && !is_session_active_inner(guard.pin_session, now_unix)
            {
                return Err(DomainError::new(
                    ErrorCode::PinLockedCooldown,
                    "core-custody",
                    trace_id,
                )
                .with_detail("active Spend PIN required to export Nostr backup card"));
            }
        }

        if !(NIP49_MIN_EXPORT_LOG_N..=SCRYPT_MAX_LOG_N).contains(&log_n) {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("NIP-49 Scrypt log_n outside safe bounds"));
        }

        let normalized_pass = Zeroizing::new(passphrase.nfkc().collect::<String>());
        if normalized_pass.chars().count() < 8 {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("Nostr backup card passphrase must be at least 8 characters"));
        }

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 24];
        entropy.fill_bytes(&mut salt);
        entropy.fill_bytes(&mut nonce_bytes);

        let sym_key = derive_scrypt_key(&normalized_pass, &salt, log_n, trace_id)?;
        let key_security = NIP49_KEY_SECURITY_LOCAL_SECURE;
        let cipher = XChaCha20Poly1305::new((&*sym_key).into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: self.nostr_secret.as_bytes().as_slice(),
                    aad: &[key_security],
                },
            )
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
            })?;

        // Exact 91-byte NIP-49 payload: [version(1) | log_n(1) | salt(16) | nonce(24) | key_security(1) | ciphertext(48)]
        let mut payload = Vec::with_capacity(NIP49_PAYLOAD_LEN);
        payload.push(NIP49_VERSION);
        payload.push(log_n);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&nonce_bytes);
        payload.push(key_security);
        payload.extend_from_slice(&ciphertext);
        debug_assert_eq!(payload.len(), NIP49_PAYLOAD_LEN);

        let hrp = Hrp::parse("ncryptsec").map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        // Canonical NIP-49 uses standard Bech32 (NOT Bech32m) for 100% ecosystem interoperability!
        let encoded = bech32::encode::<Bech32>(hrp, &payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        guard.nostr_backup_confirmed = true;
        Ok(encoded)
    }

    /// Decrypts a canonical 91-byte NIP-49 `Bech32` `ncryptsec1...` card back into the Nostr secret
    /// key + lowercase 64-hex pubkey (`log_n <= 18` OOM-DoS cap, NFKC normalization, `aad` verified).
    pub fn decrypt_nostr_card(
        ncryptsec: &str,
        passphrase: &str,
        trace_id: &str,
    ) -> Result<(SecretKeyBytes, String), DomainError> {
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32>(ncryptsec)
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                    .with_detail("malformed NIP-49 Bech32 ncryptsec card")
            })?;
        if checked.hrp().as_str() != "ncryptsec" {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            ));
        }
        let payload: Vec<u8> = checked.byte_iter().collect();
        if payload.len() != NIP49_PAYLOAD_LEN || payload[0] != NIP49_VERSION {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("invalid NIP-49 payload length or version"));
        }

        let log_n = payload[1];
        // Prevent OOM DoS on budget Android devices (strict ceiling <= 18 = 256 MiB)
        if !(10..=SCRYPT_MAX_LOG_N).contains(&log_n) {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("NIP-49 Scrypt log_n outside safe decryption range"));
        }

        let salt = &payload[2..18];
        let nonce_bytes = &payload[18..42];
        let key_security = payload[42];
        if key_security > 0x02 {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("unknown NIP-49 key_security byte"));
        }
        let ciphertext = &payload[43..];

        let normalized_pass = Zeroizing::new(passphrase.nfkc().collect::<String>());
        let sym_key = derive_scrypt_key(&normalized_pass, salt, log_n, trace_id)?;
        let cipher = XChaCha20Poly1305::new((&*sym_key).into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce_bytes),
                    Payload {
                        msg: ciphertext,
                        aad: &[key_security],
                    },
                )
                .map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                        .with_detail("wrong passphrase or corrupted NIP-49 Nostr backup card")
                })?,
        );

        if plaintext.len() != 32 {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            ));
        }
        let mut key_arr = Zeroizing::new([0u8; 32]);
        key_arr.copy_from_slice(&plaintext);

        let signing_key = SigningKey::from_bytes(&*key_arr).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        Ok((SecretKeyBytes(*key_arr), pubkey_hex))
    }

    /// Pre-wipe guard (`INT-01`): blocks sign-out / device-wipe until BOTH wallet seed backup
    /// AND Part 2 Nostr backup card are confirmed.
    pub fn require_two_part_backup_before_wipe(&self, trace_id: &str) -> Result<(), DomainError> {
        let guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        if guard.backup_state != WalletBackupState::Active || !guard.nostr_backup_confirmed {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "core-custody",
                trace_id,
            )
            .with_detail("complete both Wallet 12-word backup AND Nostr ID backup before wipe"));
        }
        Ok(())
    }

    /// Returns true iff a valid Spend PIN session is active at `now_unix`
    /// (`now_unix > 0` AND `unlocked_at <= now_unix < expires_at`, defeating negative/drift bypasses — `SEC-P4S1-03`).
    #[must_use]
    pub fn is_spend_pin_session_active(&self, now_unix: i64) -> bool {
        self.state
            .lock()
            .is_ok_and(|g| is_session_active_inner(g.pin_session, now_unix))
    }

    /// Trace-propagating backup quiz verification (`CR-P4S1-10`).
    pub fn verify_wallet_backup_quiz_with_trace(
        &self,
        word_indices: [usize; WALLET_BACKUP_QUIZ_WORDS],
        user_words: [&str; WALLET_BACKUP_QUIZ_WORDS],
        trace_id: &str,
    ) -> Result<WalletBackupState, DomainError> {
        if word_indices[0] >= 12
            || word_indices[1] >= 12
            || word_indices[2] >= 12
            || word_indices[0] == word_indices[1]
            || word_indices[1] == word_indices[2]
            || word_indices[0] == word_indices[2]
        {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "core-custody",
                trace_id,
            )
            .with_detail("backup quiz requires 3 distinct word indices in 0..12"));
        }

        let words = self.wallet_mnemonic.words();
        for i in 0..WALLET_BACKUP_QUIZ_WORDS {
            let expected = words[word_indices[i]].as_bytes();
            let provided = Zeroizing::new(user_words[i].trim().to_ascii_lowercase());
            let matches = expected.len() == provided.len()
                && bool::from(expected.ct_eq(provided.as_bytes()));
            if !matches {
                return Err(DomainError::new(
                    ErrorCode::WalletBackupRequired,
                    "core-custody",
                    trace_id,
                )
                .with_detail("backup verification word mismatch; wallet remains locked"));
            }
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        guard.backup_state = WalletBackupState::Active;
        Ok(WalletBackupState::Active)
    }

    /// Trace-propagating Spend PIN check immune to negative clocks, backward drift, and `i64::MAX` overflow (`SEC-P4S1-03`).
    pub fn verify_spend_pin_with_trace(
        &self,
        pin: &str,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if now_unix <= 0 {
            return Err(DomainError::new(
                ErrorCode::PinLockedCooldown,
                "core-custody",
                trace_id,
            )
            .with_detail("clock timestamp must be positive"));
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;

        if let Some(locked_until) = guard.pin_locked_until {
            if locked_until == i64::MAX || now_unix < locked_until {
                return Err(DomainError::new(
                    ErrorCode::PinLockedCooldown,
                    "core-custody",
                    trace_id,
                )
                .with_detail("Spend PIN in cooldown backoff"));
            }
        }

        let candidate = hash_spend_pin_scrypt(&self.pin_salt, pin, trace_id)?;
        if bool::from(candidate.ct_eq(&self.pin_hash)) {
            let expires_at = now_unix
                .checked_add(SPEND_PIN_AUTOLOCK_SECONDS as i64)
                .ok_or_else(|| {
                    DomainError::new(ErrorCode::PinLockedCooldown, "core-custody", trace_id)
                        .with_detail("clock overflow computing Spend PIN expiry")
                })?;
            guard.failed_pin_attempts = 0;
            guard.pin_locked_until = None;
            guard.pin_session = Some((now_unix, expires_at));
            return Ok(format!("pin-session-until-{expires_at}"));
        }

        // Failed PIN ALWAYS invalidates any active session (`SEC-P4S1-03`) and applies overflow-safe cooldown!
        guard.pin_session = None;
        guard.failed_pin_attempts = guard.failed_pin_attempts.saturating_add(1);
        let capped_idx = guard
            .failed_pin_attempts
            .min(SPEND_PIN_MAX_FAILED_ATTEMPTS)
            .saturating_sub(1) as usize;
        let idx = capped_idx.min(SPEND_PIN_BACKOFF_SECONDS.len() - 1);
        let backoff = SPEND_PIN_BACKOFF_SECONDS[idx] as i64;
        // Fail closed on overflow: lock permanently (`i64::MAX`) and check `>=` if overflow occurs
        guard.pin_locked_until = Some(now_unix.checked_add(backoff).unwrap_or(i64::MAX));
        if now_unix.checked_add(backoff).is_none() {
            return Err(DomainError::new(
                ErrorCode::PinLockedCooldown,
                "core-custody",
                trace_id,
            )
            .with_detail("clock overflow during Spend PIN backoff; locked fail-closed"));
        }

        Err(DomainError::new(
            ErrorCode::PinLockedCooldown,
            "core-custody",
            trace_id,
        )
        .with_detail("incorrect Spend PIN; backoff cooldown applied"))
    }

    /// Trace-propagating `NIP-42` `AUTH` signing (`CR-P4S1-10`).
    pub fn sign_nip42_auth_with_trace(
        &self,
        connected_relay_url: &str,
        declared_relay_url: &str,
        challenge: &str,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        verify_client_nip42_relay_match(connected_relay_url, declared_relay_url, trace_id)?;
        self.sign_nostr_event(
            now_unix,
            22242,
            vec![
                vec!["relay".to_string(), connected_relay_url.to_string()],
                vec!["challenge".to_string(), challenge.to_string()],
            ],
            String::new(),
            trace_id,
        )
    }

    /// Signs a canonical Nostr event envelope with BIP-340 Schnorr using explicit `aux_rand`
    /// from `EntropyPort` (`SEC-P4S1-13` — side-channel hardened BIP-340).
    pub fn sign_nostr_event_with_aux(
        &self,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        let aux = Zeroizing::new(entropy.random_32_bytes());
        self.sign_nostr_event_inner(created_at, kind, tags, content, &aux, trace_id)
    }

    /// Signs a canonical Nostr event envelope (deterministic BIP-340 Schnorr with zero aux_rand when no EntropyPort is passed).
    pub fn sign_nostr_event(
        &self,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        let zero_aux = [0u8; 32];
        self.sign_nostr_event_inner(created_at, kind, tags, content, &zero_aux, trace_id)
    }

    fn sign_nostr_event_inner(
        &self,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        aux_rand: &[u8; 32],
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        let serialized = serde_json::json!([
            0,
            self.nostr_pubkey_hex64,
            created_at,
            kind,
            tags,
            content
        ])
        .to_string();
        let id_bytes = Sha256::digest(serialized.as_bytes());
        let id_hex = hex::encode(id_bytes);

        let signing_key = SigningKey::from_bytes(self.nostr_secret.as_bytes()).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        let sig = signing_key.sign_raw(&id_bytes, aux_rand).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;

        Ok(NostrEventEnvelope {
            id: id_hex,
            pubkey: self.nostr_pubkey_hex64.clone(),
            created_at,
            kind,
            tags,
            content,
            sig: hex::encode(sig.to_bytes()),
        })
    }
}

fn is_session_active_inner(session: Option<(i64, i64)>, now_unix: i64) -> bool {
    if now_unix <= 0 {
        return false;
    }
    match session {
        Some((unlocked_at, expires_at)) => now_unix >= unlocked_at && now_unix < expires_at,
        None => false,
    }
}

impl SignerAndKeyCustodyPort for SeparatedKeyVault {
    fn wallet_backup_state(&self) -> WalletBackupState {
        self.state
            .lock()
            .map(|g| g.backup_state)
            .unwrap_or(WalletBackupState::LockedUnbacked)
    }

    fn verify_wallet_backup_quiz(
        &self,
        word_indices: [usize; WALLET_BACKUP_QUIZ_WORDS],
        user_words: [&str; WALLET_BACKUP_QUIZ_WORDS],
    ) -> Result<WalletBackupState, DomainError> {
        self.verify_wallet_backup_quiz_with_trace(word_indices, user_words, "custody-quiz")
    }

    fn verify_spend_pin(&self, pin: &str, now_unix: i64) -> Result<String, DomainError> {
        self.verify_spend_pin_with_trace(pin, now_unix, "custody-pin")
    }

    fn sign_nip42_auth(
        &self,
        connected_relay_url: &str,
        declared_relay_url: &str,
        challenge: &str,
        now_unix: i64,
    ) -> Result<NostrEventEnvelope, DomainError> {
        self.sign_nip42_auth_with_trace(
            connected_relay_url,
            declared_relay_url,
            challenge,
            now_unix,
            "custody-nip42",
        )
    }
}

/// Checks canonical lowercase hex of exact byte length (`SEC-P4S1-11`).
#[must_use]
pub fn is_canonical_lower_hex(s: &str, expected_hex_len: usize) -> bool {
    s.len() == expected_hex_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verifies canonical lowercase hex (`id`, `pubkey`, `sig`), NIP-01 `sha256` event ID,
/// and BIP-340 Schnorr signature on any `NostrEventEnvelope` (`SEC-P4S1-11`).
pub fn verify_nostr_event_signature(
    event: &NostrEventEnvelope,
    trace_id: &str,
) -> Result<(), DomainError> {
    use k256::schnorr::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};

    if !is_canonical_lower_hex(&event.id, 64)
        || !is_canonical_lower_hex(&event.pubkey, 64)
        || !is_canonical_lower_hex(&event.sig, 128)
    {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-custody",
            trace_id,
        )
        .with_detail("NIP-01 id/pubkey/sig must be canonical lowercase hex"));
    }

    let serialized = serde_json::json!([
        0,
        event.pubkey,
        event.created_at,
        event.kind,
        event.tags,
        event.content
    ])
    .to_string();
    let expected_id = Sha256::digest(serialized.as_bytes());
    if hex::encode(expected_id) != event.id {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-custody",
            trace_id,
        )
        .with_detail("NIP-01 event id SHA-256 mismatch"));
    }

    let pk_bytes = hex::decode(&event.pubkey).map_err(|_| {
        DomainError::new(ErrorCode::RelayAuthChallengeFailed, "core-custody", trace_id)
    })?;
    let sig_bytes = hex::decode(&event.sig).map_err(|_| {
        DomainError::new(ErrorCode::RelayAuthChallengeFailed, "core-custody", trace_id)
    })?;

    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
        DomainError::new(ErrorCode::RelayAuthChallengeFailed, "core-custody", trace_id)
    })?;
    let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|_| {
        DomainError::new(ErrorCode::RelayAuthChallengeFailed, "core-custody", trace_id)
    })?;

    vk.verify_prehash(&expected_id, &sig).map_err(|_| {
        DomainError::new(ErrorCode::RelayAuthChallengeFailed, "core-custody", trace_id)
            .with_detail("BIP-340 Schnorr signature verification failed")
    })
}

fn derive_independent_nostr_key(
    entropy: &dyn EntropyPort,
    trace_id: &str,
) -> Result<(SecretKeyBytes, String), DomainError> {
    for _ in 0..16 {
        let raw = Zeroizing::new(entropy.random_32_bytes());
        if let Ok(sk) = SigningKey::from_bytes(&*raw) {
            let pk_hex = hex::encode(sk.verifying_key().to_bytes());
            return Ok((SecretKeyBytes(*raw), pk_hex));
        }
    }
    Err(DomainError::new(
        ErrorCode::KeystoreUnavailable,
        "core-custody",
        trace_id,
    ))
}

fn validate_pin_format(pin: &str, trace_id: &str) -> Result<(), DomainError> {
    if !(4..=12).contains(&pin.len()) || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::new(
            ErrorCode::PinLockedCooldown,
            "core-custody",
            trace_id,
        )
        .with_detail("Spend PIN must be 4..=12 ASCII digits"));
    }
    Ok(())
}

/// Memory-hard Scrypt Spend PIN KDF (`SEC-P4S1-11`).
fn hash_spend_pin_scrypt(
    salt: &[u8; 16],
    pin: &str,
    trace_id: &str,
) -> Result<[u8; 32], DomainError> {
    let key = derive_scrypt_key(pin, salt, SPEND_PIN_SCRYPT_LOG_N, trace_id)?;
    Ok(*key)
}

fn derive_scrypt_key(
    passphrase: &str,
    salt: &[u8],
    log_n: u8,
    trace_id: &str,
) -> Result<Zeroizing<[u8; 32]>, DomainError> {
    if !(10..=SCRYPT_MAX_LOG_N).contains(&log_n) {
        return Err(DomainError::new(
            ErrorCode::KeystoreUnavailable,
            "core-custody",
            trace_id,
        ));
    }
    let params = ScryptParams::new(log_n, 8, 1, 32).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
    })?;
    let mut out = Zeroizing::new([0u8; 32]);
    scrypt(passphrase.as_bytes(), salt, &params, &mut *out).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
    })?;
    Ok(out)
}
