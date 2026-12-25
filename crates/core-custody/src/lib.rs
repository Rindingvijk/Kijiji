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

pub mod nip44;

pub use nip44::{
    build_unsigned_nip59_rumor, calc_padded_len, compute_nostr_event_id,
    create_double_ephemeral_confidential_report_gift_wrap, nip44_v2_conversation_key,
    nip44_v2_decrypt, nip44_v2_encrypt, nip44_v2_message_keys, pad_nip44_v2,
    random_past_nip59_timestamp, unpad_nip44_v2, Nip44MessageKeys, UnwrappedNip59Rumor,
    NIP44_MAX_B64_LEN, NIP44_MAX_PLAINTEXT_LEN, NIP44_MAX_RAW_PAYLOAD_LEN, NIP44_MIN_B64_LEN,
    NIP44_MIN_PLAINTEXT_LEN, NIP44_MIN_RAW_PAYLOAD_LEN, NIP44_V2_VERSION,
    NIP59_MAX_PAST_JITTER_SECONDS,
};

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
use hmac::{Hmac, Mac};
use k256::schnorr::SigningKey;
use scrypt::{scrypt, Params as ScryptParams};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Canonical HKDF-SHA256 salt for encrypted client SQLite subkey derivation (`ARCH-M2S1-001` §3.1).
pub const STORAGE_HKDF_SALT: &[u8] = b"kijiji:client-storage:v1";

/// Domain-separated HKDF-SHA256 `info` labels for the 4 allowlisted client SQLite namespaces.
pub const STORAGE_HKDF_INFO_VAULT_PERSONAL: &[u8] = b"kijiji:storage:v1:vault_personal";
pub const STORAGE_HKDF_INFO_VAULT_SHOP: &[u8] = b"kijiji:storage:v1:vault_shop";
pub const STORAGE_HKDF_INFO_APP_STATE: &[u8] = b"kijiji:storage:v1:app_state";
pub const STORAGE_HKDF_INFO_MERCHANT_PAYOUT_PINS: &[u8] = b"kijiji:storage:v1:merchant_payout_pins";

/// Canonical schema version for serialized [`PersistedVaultRecord`] payloads.
pub const PERSISTED_VAULT_RECORD_VERSION: u8 = 1;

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

/// Domain-separated 32-byte client storage subkeys derived via RFC 5869 HKDF-SHA256
/// from the hardware-wrapped Master Storage Key (`ARCH-M2S1-001` §3.1).
/// Strictly non-`Clone`, zeroizes unconditionally on drop, and redacts `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StorageSubkeys {
    pub personal_vault_key: [u8; 32],
    pub shop_vault_key: [u8; 32],
    pub app_state_key: [u8; 32],
    pub merchant_payout_pins_key: [u8; 32],
}

impl std::fmt::Debug for StorageSubkeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StorageSubkeys(<REDACTED_SUBKEYS>)")
    }
}

/// Pure-Rust RFC 5869 §2.2 `HKDF-Extract(salt, IKM)` over `HMAC-SHA256`.
#[must_use]
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let mut mac = match <HmacSha256 as hmac::Mac>::new_from_slice(effective_salt) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    mac.update(ikm);
    let digest = mac.finalize().into_bytes();
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(digest.as_slice());
    prk
}

/// Pure-Rust RFC 5869 §2.3 `HKDF-Expand(PRK, info, L)` over `HMAC-SHA256`.
pub fn hkdf_sha256_expand(
    prk: &[u8; 32],
    info: &[u8],
    out: &mut [u8],
    trace_id: &str,
) -> Result<(), DomainError> {
    const HASH_LEN: usize = 32;
    const MAX_OUT_LEN: usize = 255 * HASH_LEN;
    if out.len() > MAX_OUT_LEN {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("HKDF-SHA256 output length exceeds RFC 5869 255*HashLen ceiling"),
        );
    }
    if out.is_empty() {
        return Ok(());
    }
    let mut prev = Zeroizing::new([0u8; HASH_LEN]);
    let mut has_prev = false;
    let mut counter: u8 = 1;
    for chunk in out.chunks_mut(HASH_LEN) {
        let mut mac = match <HmacSha256 as hmac::Mac>::new_from_slice(prk) {
            Ok(m) => m,
            Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
        };
        if has_prev {
            mac.update(prev.as_slice());
        }
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        prev.copy_from_slice(block.as_slice());
        chunk.copy_from_slice(&prev[..chunk.len()]);
        has_prev = true;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// Pure-Rust RFC 5869 `HKDF-SHA256(salt, IKM, info, L)`.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
    trace_id: &str,
) -> Result<(), DomainError> {
    let prk = hkdf_sha256_extract(salt, ikm);
    hkdf_sha256_expand(&prk, info, out, trace_id)
}

fn hkdf_expand_single_block_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut mac = match <HmacSha256 as hmac::Mac>::new_from_slice(prk) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    mac.update(info);
    mac.update(&[1u8]);
    let block = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(block.as_slice());
    out
}

/// Derives strictly domain-separated 32-byte client storage AEAD subkeys from a 32-byte
/// Master Storage Key (`msk`) using RFC 5869 HKDF-SHA256 (`ARCH-M2S1-001` §3.1).
#[must_use]
pub fn derive_storage_subkeys(msk: &[u8; 32]) -> StorageSubkeys {
    let prk = hkdf_sha256_extract(STORAGE_HKDF_SALT, msk);
    StorageSubkeys {
        personal_vault_key: hkdf_expand_single_block_32(&prk, STORAGE_HKDF_INFO_VAULT_PERSONAL),
        shop_vault_key: hkdf_expand_single_block_32(&prk, STORAGE_HKDF_INFO_VAULT_SHOP),
        app_state_key: hkdf_expand_single_block_32(&prk, STORAGE_HKDF_INFO_APP_STATE),
        merchant_payout_pins_key: hkdf_expand_single_block_32(
            &prk,
            STORAGE_HKDF_INFO_MERCHANT_PAYOUT_PINS,
        ),
    }
}

/// Zeroizing, fail-closed persistence envelope for sealing a [`SeparatedKeyVault`] inside
/// encrypted local SQLite (`ARCH-M2S1-001` §1.2). Deliberately omits `pin_session` so hydrated
/// vaults ALWAYS boot strictly LOCKED.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PersistedVaultRecord {
    pub schema_version: u8,
    pub wallet_mnemonic_words: Vec<String>,
    pub nostr_secret_bytes: [u8; 32],
    pub nostr_pubkey_hex64: String,
    pub pin_salt: [u8; 16],
    pub pin_hash: [u8; 32],
    #[zeroize(skip)]
    pub backup_state: WalletBackupState,
    pub nostr_backup_confirmed: bool,
    pub failed_pin_attempts: u32,
    pub pin_locked_until: Option<i64>,
}

impl std::fmt::Debug for PersistedVaultRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedVaultRecord")
            .field("schema_version", &self.schema_version)
            .field("nostr_pubkey_hex64", &self.nostr_pubkey_hex64)
            .field("backup_state", &self.backup_state)
            .field("nostr_backup_confirmed", &self.nostr_backup_confirmed)
            .field("failed_pin_attempts", &self.failed_pin_attempts)
            .field("pin_locked_until", &self.pin_locked_until)
            .field("secrets", &"<REDACTED_VAULT>")
            .finish()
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

impl Drop for SeparatedKeyVault {
    fn drop(&mut self) {
        self.pin_salt.zeroize();
        self.pin_hash.zeroize();
    }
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
    /// Configurable Spend PIN auto-lock timeout clamped to `60..=900` seconds (default `300`).
    auto_lock_seconds: u64,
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
                auto_lock_seconds: SPEND_PIN_AUTOLOCK_SECONDS,
            }),
        })
    }

    /// Imports an existing sovereign Nostr identity (`NIP-49` `ncryptsec1...` + passphrase, OR
    /// `NIP-19` `nsec1...`) alongside either a restored 12-word BIP-39 Bitcoin wallet (`Active`)
    /// or a freshly generated independent 12-word BIP-39 Bitcoin wallet (`LockedUnbacked`),
    /// strictly preserving `ADR-0002` Bitcoin/Nostr key separation.
    pub fn from_imported_keys(
        entropy: &dyn EntropyPort,
        initial_spend_pin: &str,
        nostr_key_input: &str,
        nostr_passphrase: Option<&str>,
        wallet_mnemonic_words: Option<&[&str]>,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        validate_pin_format(initial_spend_pin, trace_id)?;

        let trimmed = nostr_key_input.trim();
        let (nostr_secret, nostr_pubkey_hex64) = if starts_with_ascii_ci(trimmed, "ncryptsec1") {
            let pass = nostr_passphrase
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                        .with_detail("passphrase required for ncryptsec1 import")
                })?;
            Self::decrypt_nostr_card(trimmed, pass, trace_id)?
        } else if starts_with_ascii_ci(trimmed, "nsec1") {
            let key_bytes = decode_nostr_nsec_bech32(trimmed, trace_id)?;
            let signing_key = SigningKey::from_bytes(&*key_bytes).map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                    .with_detail("invalid secp256k1 scalar in nsec1 key")
            })?;
            let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
            (SecretKeyBytes(*key_bytes), pubkey_hex)
        } else if starts_with_ascii_ci(trimmed, "npub1") {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("public npub cannot sign in; import ncryptsec1 or nsec1"));
        } else {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "core-custody",
                trace_id,
            )
            .with_detail("unsupported Nostr key format; expected ncryptsec1 or nsec1"));
        };

        let (wallet_mnemonic, backup_state) = match wallet_mnemonic_words {
            Some(words) => (
                Self::validate_bip39_restore_phrase(words, trace_id)?,
                WalletBackupState::Active,
            ),
            None => {
                // Stream 1: Independent 128-bit zeroizing entropy -> fresh 12-word BIP-39 Bitcoin wallet
                let mut wallet_entropy = Zeroizing::new([0u8; 16]);
                entropy.fill_bytes(&mut *wallet_entropy);
                let mnemonic =
                    Mnemonic::from_entropy_in(Language::English, wallet_entropy.as_ref()).map_err(
                        |_| DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id),
                    )?;
                let words: Vec<String> = mnemonic.words().map(ToString::to_string).collect();
                (WalletMnemonicWords(words), WalletBackupState::LockedUnbacked)
            }
        };

        // Stream 3: Salted memory-hard Scrypt Spend PIN hash (`SEC-P4S1-11`)
        let mut pin_salt = [0u8; 16];
        entropy.fill_bytes(&mut pin_salt);
        let pin_hash = hash_spend_pin_scrypt(&pin_salt, initial_spend_pin, trace_id)?;

        Ok(Self {
            wallet_mnemonic,
            nostr_secret,
            nostr_pubkey_hex64,
            pin_salt,
            pin_hash,
            state: Mutex::new(VaultMutableState {
                backup_state,
                nostr_backup_confirmed: true,
                failed_pin_attempts: 0,
                pin_locked_until: None,
                pin_session: None,
                auto_lock_seconds: SPEND_PIN_AUTOLOCK_SECONDS,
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

    /// Returns whether Part 2 (`NIP-49`) Nostr identity backup card export has been confirmed.
    #[must_use]
    pub fn nostr_backup_confirmed(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|g| g.nostr_backup_confirmed)
    }

    /// Returns persisted failed Spend PIN attempt counter (`SEC-M21-02`).
    #[must_use]
    pub fn failed_pin_attempts(&self) -> u32 {
        self.state.lock().map(|g| g.failed_pin_attempts).unwrap_or(0)
    }

    /// Returns persisted Spend PIN cooldown lock expiry timestamp (`SEC-M21-02`).
    #[must_use]
    pub fn pin_locked_until(&self) -> Option<i64> {
        self.state.lock().ok().and_then(|g| g.pin_locked_until)
    }

    /// Exports a zeroizing [`PersistedVaultRecord`] snapshot for encrypted local SQLite sealing.
    /// Deliberately excludes transient `pin_session`.
    pub fn to_persisted_record(&self) -> Result<PersistedVaultRecord, DomainError> {
        self.to_persisted_record_with_trace("custody-persist")
    }

    /// Trace-propagating variant of [`Self::to_persisted_record`].
    pub fn to_persisted_record_with_trace(
        &self,
        trace_id: &str,
    ) -> Result<PersistedVaultRecord, DomainError> {
        let guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        Ok(PersistedVaultRecord {
            schema_version: PERSISTED_VAULT_RECORD_VERSION,
            wallet_mnemonic_words: self.wallet_mnemonic.words().to_vec(),
            nostr_secret_bytes: *self.nostr_secret.as_bytes(),
            nostr_pubkey_hex64: self.nostr_pubkey_hex64.clone(),
            pin_salt: self.pin_salt,
            pin_hash: self.pin_hash,
            backup_state: guard.backup_state,
            nostr_backup_confirmed: guard.nostr_backup_confirmed,
            failed_pin_attempts: guard.failed_pin_attempts,
            pin_locked_until: guard.pin_locked_until,
        })
    }

    /// Re-hydrates a [`SeparatedKeyVault`] from a decrypted [`PersistedVaultRecord`] enforcing full
    /// fail-closed cryptographic validation (`ARCH-M2S1-001` §1.2):
    /// - `schema_version == 1`
    /// - Valid 12-word English BIP-39 mnemonic checksum
    /// - Valid non-zero secp256k1 `nostr_secret_bytes` deriving exact lowercase `nostr_pubkey_hex64`
    /// - Non-zero Scrypt `pin_salt` and `pin_hash`
    /// - Positive `pin_locked_until` when `Some`
    /// - Forces `pin_session = None` (ALWAYS LOCKED on hydration) while preserving `backup_state`,
    ///   `nostr_backup_confirmed`, `failed_pin_attempts`, and `pin_locked_until`.
    pub fn from_persisted_record(
        record: PersistedVaultRecord,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        if record.schema_version != PERSISTED_VAULT_RECORD_VERSION {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                    .with_detail("unsupported persisted vault record schema_version"),
            );
        }

        let word_refs: Vec<&str> = record
            .wallet_mnemonic_words
            .iter()
            .map(String::as_str)
            .collect();
        let validated_mnemonic = Self::validate_bip39_restore_phrase(&word_refs, trace_id)?;

        if bool::from(record.nostr_secret_bytes.ct_eq(&[0u8; 32])) {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                    .with_detail("persisted nostr_secret_bytes cannot be all zeros"),
            );
        }
        let signing_key = SigningKey::from_bytes(&record.nostr_secret_bytes).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("invalid persisted secp256k1 nostr_secret_bytes")
        })?;
        let derived_pk = hex::encode(signing_key.verifying_key().to_bytes());
        if !is_canonical_lower_hex(&record.nostr_pubkey_hex64, 64)
            || !bool::from(derived_pk.as_bytes().ct_eq(record.nostr_pubkey_hex64.as_bytes()))
        {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                    .with_detail("persisted nostr_pubkey_hex64 does not match derived nostr_secret"),
            );
        }

        if bool::from(record.pin_salt.ct_eq(&[0u8; 16]))
            || bool::from(record.pin_hash.ct_eq(&[0u8; 32]))
        {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                    .with_detail("persisted Scrypt pin_salt and pin_hash must be non-zero"),
            );
        }

        if let Some(locked_until) = record.pin_locked_until {
            if locked_until <= 0 {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "core-custody",
                    trace_id,
                )
                .with_detail("persisted pin_locked_until must be positive"));
            }
        }

        Ok(Self {
            wallet_mnemonic: validated_mnemonic,
            nostr_secret: SecretKeyBytes(record.nostr_secret_bytes),
            nostr_pubkey_hex64: derived_pk,
            pin_salt: record.pin_salt,
            pin_hash: record.pin_hash,
            state: Mutex::new(VaultMutableState {
                backup_state: record.backup_state,
                nostr_backup_confirmed: record.nostr_backup_confirmed,
                failed_pin_attempts: record.failed_pin_attempts,
                pin_locked_until: record.pin_locked_until,
                // ALWAYS LOCKED on hydration (`ARCH-M2S1-001` §1.2)
                pin_session: None,
                auto_lock_seconds: SPEND_PIN_AUTOLOCK_SECONDS,
            }),
        })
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
        if !checked.hrp().as_str().eq_ignore_ascii_case("ncryptsec") {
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
                .checked_add(guard.auto_lock_seconds as i64)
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

    /// Configures the Spend PIN session auto-lock window (clamped strictly to `60..=900` seconds,
    /// defaulting to `SPEND_PIN_AUTOLOCK_SECONDS = 300`, `ADR-0006` §11.2 #1).
    pub fn set_auto_lock_seconds(&mut self, seconds: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.auto_lock_seconds = seconds.clamp(60, 900);
        }
    }

    /// Returns the currently configured Spend PIN auto-lock window in seconds (`60..=900`).
    #[must_use]
    pub fn auto_lock_seconds(&self) -> u64 {
        self.state
            .lock()
            .map(|g| g.auto_lock_seconds)
            .unwrap_or(SPEND_PIN_AUTOLOCK_SECONDS)
    }

    /// Changes the vault's Spend PIN after authenticating `current_pin` through the exact
    /// 5-attempt exponential backoff gate (`SEC-P4S1-03`, `ADR-0006` §11.2 #2):
    /// 1. Calls [`Self::verify_spend_pin_with_trace`] on `current_pin`.
    /// 2. Enforces `4..=12` ASCII digits on `new_pin` and rejects `new_pin == current_pin`.
    /// 3. Generates fresh Scrypt salt from `entropy`, zeroizes prior `pin_salt`/`pin_hash` before
    ///    overwriting, and refreshes the active Spend PIN session using `self.auto_lock_seconds()`.
    pub fn change_spend_pin_with_trace(
        &mut self,
        current_pin: &str,
        new_pin: &str,
        now_unix: i64,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let _ = self.verify_spend_pin_with_trace(current_pin, now_unix, trace_id)?;
        validate_pin_format(new_pin, trace_id)?;

        let identical = new_pin.len() == current_pin.len()
            && bool::from(new_pin.as_bytes().ct_eq(current_pin.as_bytes()));
        if identical {
            return Err(DomainError::new(
                ErrorCode::PinLockedCooldown,
                "core-custody",
                trace_id,
            )
            .with_detail("new Spend PIN must differ from current PIN"));
        }

        let raw_rand = Zeroizing::new(entropy.random_32_bytes());
        let mut new_salt = [0u8; 16];
        new_salt.copy_from_slice(&raw_rand[..16]);
        let new_hash = hash_spend_pin_scrypt(&new_salt, new_pin, trace_id)?;

        self.pin_salt.zeroize();
        self.pin_hash.zeroize();
        self.pin_salt = new_salt;
        self.pin_hash = new_hash;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
        })?;
        let expires_at = now_unix
            .checked_add(guard.auto_lock_seconds as i64)
            .ok_or_else(|| {
                DomainError::new(ErrorCode::PinLockedCooldown, "core-custody", trace_id)
                    .with_detail("clock overflow computing refreshed Spend PIN expiry")
            })?;
        guard.failed_pin_attempts = 0;
        guard.pin_locked_until = None;
        guard.pin_session = Some((now_unix, expires_at));
        Ok(())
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

/// Zero-allocation case-insensitive ASCII prefix check (never duplicates secret strings on the heap).
#[must_use]
fn starts_with_ascii_ci(s: &str, prefix_ascii: &str) -> bool {
    s.len() >= prefix_ascii.len()
        && s.is_char_boundary(prefix_ascii.len())
        && s[..prefix_ascii.len()].eq_ignore_ascii_case(prefix_ascii)
}

/// Encodes a canonical 64-char lowercase hex x-only Nostr public key into NIP-19 Bech32 `npub1...`.
pub fn encode_nostr_npub_bech32(
    pubkey_hex64: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    if !is_canonical_lower_hex(pubkey_hex64, 64) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("pubkey must be canonical 64-char lowercase hex"),
        );
    }
    let pk_bytes = hex::decode(pubkey_hex64).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
            .with_detail("invalid pubkey hex")
    })?;
    let hrp = Hrp::parse("npub").map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
    })?;
    bech32::encode::<Bech32>(hrp, &pk_bytes).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
            .with_detail("failed to encode NIP-19 npub Bech32")
    })
}

/// Encodes a 64-char hex x-only Nostr public key (any ASCII hex case) into lowercase NIP-19
/// Bech32 `npub1...` for blind-report / redaction verification (`SEC-SB-06`).
#[must_use]
pub fn encode_pubkey_hex_to_npub(pubkey_hex: &str) -> Option<String> {
    let lower = pubkey_hex.trim().to_ascii_lowercase();
    encode_nostr_npub_bech32(&lower, "npub-encode").ok()
}

/// Pure, zeroizing NIP-19 Bech32 `nsec1...` decoder:
/// - Trims surrounding whitespace and rejects internal whitespace or invalid Bech32 chars.
/// - Rejects `npub1...` with static detail `"public npub cannot sign in; import ncryptsec1 or nsec1"`.
/// - Validates exact Bech32 HRP `"nsec"`, exact 32-byte payload, non-zero key, and valid secp256k1
///   scalar via `k256::schnorr::SigningKey::from_bytes`.
/// - Zeroizes all intermediate secret byte buffers unconditionally on every exit path.
pub fn decode_nostr_nsec_bech32(
    nsec: &str,
    trace_id: &str,
) -> Result<Zeroizing<[u8; 32]>, DomainError> {
    let trimmed = nsec.trim();
    if trimmed.is_empty() {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("empty Nostr nsec1 secret key"),
        );
    }
    if starts_with_ascii_ci(trimmed, "npub1") {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("public npub cannot sign in; import ncryptsec1 or nsec1"),
        );
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || !c.is_ascii())
    {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("malformed NIP-19 Bech32 nsec1 secret key"),
        );
    }

    let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32>(trimmed).map_err(
        |_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("malformed NIP-19 Bech32 nsec1 secret key")
        },
    )?;
    if !checked.hrp().as_str().eq_ignore_ascii_case("nsec") {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("unexpected Bech32 HRP; expected nsec"),
        );
    }

    let mut key_arr = Zeroizing::new([0u8; 32]);
    let mut count: usize = 0;
    for byte in checked.byte_iter() {
        if count >= 32 {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                    .with_detail("NIP-19 nsec payload must decode to exactly 32 bytes"),
            );
        }
        key_arr[count] = byte;
        count += 1;
    }
    if count != 32 {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("NIP-19 nsec payload must decode to exactly 32 bytes"),
        );
    }
    if bool::from(key_arr.ct_eq(&[0u8; 32])) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
                .with_detail("NIP-19 nsec secret scalar cannot be all zeros"),
        );
    }
    let _ = SigningKey::from_bytes(&*key_arr).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "core-custody", trace_id)
            .with_detail("NIP-19 nsec decoded bytes are not a valid secp256k1 scalar")
    })?;
    Ok(key_arr)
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use test_doubles::SeededDeterministicRng;

    #[test]
    fn rfc5869_hkdf_sha256_test_vectors_and_subkey_domain_separation() {
        // RFC 5869 Appendix A.1 (Test Case 1 — Basic SHA-256)
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm, "t-hkdf-tc1").unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // RFC 5869 Appendix A.3 (Test Case 3 — Zero-length salt & info)
        let prk3 = hkdf_sha256_extract(&[], &ikm);
        assert_eq!(
            hex::encode(*prk3),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        let mut okm3 = [0u8; 42];
        hkdf_sha256(&[], &ikm, &[], &mut okm3, "t-hkdf-tc3").unwrap();
        assert_eq!(
            hex::encode(okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );

        // Exceeding 255 * 32 = 8160 bytes fails closed
        let mut oversized = vec![0u8; 255 * 32 + 1];
        assert_eq!(
            hkdf_sha256_expand(&prk, &info, &mut oversized, "t-hkdf-ovr")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );

        // StorageSubkeys: 4 strictly distinct, non-zero, deterministic, redacted subkeys
        let msk_a = [0x42u8; 32];
        let mut msk_b = [0x42u8; 32];
        msk_b[31] ^= 0x01;
        let sub_a1 = derive_storage_subkeys(&msk_a);
        let sub_a2 = derive_storage_subkeys(&msk_a);
        let sub_b = derive_storage_subkeys(&msk_b);

        assert_eq!(format!("{sub_a1:?}"), "StorageSubkeys(<REDACTED_SUBKEYS>)");
        assert_eq!(sub_a1.personal_vault_key, sub_a2.personal_vault_key);
        assert_eq!(sub_a1.shop_vault_key, sub_a2.shop_vault_key);
        assert_eq!(sub_a1.app_state_key, sub_a2.app_state_key);
        assert_eq!(
            sub_a1.merchant_payout_pins_key,
            sub_a2.merchant_payout_pins_key
        );

        let all_keys = [
            sub_a1.personal_vault_key,
            sub_a1.shop_vault_key,
            sub_a1.app_state_key,
            sub_a1.merchant_payout_pins_key,
        ];
        for i in 0..all_keys.len() {
            assert_ne!(all_keys[i], [0u8; 32]);
            for j in (i + 1)..all_keys.len() {
                assert_ne!(all_keys[i], all_keys[j], "subkeys {i} and {j} must differ");
            }
        }
        assert_ne!(sub_a1.personal_vault_key, sub_b.personal_vault_key);
        assert_ne!(sub_a1.shop_vault_key, sub_b.shop_vault_key);
        assert_ne!(sub_a1.app_state_key, sub_b.app_state_key);
        assert_ne!(
            sub_a1.merchant_payout_pins_key,
            sub_b.merchant_payout_pins_key
        );
    }

    #[test]
    fn persisted_vault_record_round_trip_forces_locked_and_rejects_corruption() {
        let rng = SeededDeterministicRng::new(2101);
        let now = 1_700_000_000i64;
        let vault = SeparatedKeyVault::generate_new(&rng, "246810", "t-pvr-gen").unwrap();
        let words = vault
            .wallet_words_for_initial_onboarding("t-pvr-words")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(
            vault
                .verify_wallet_backup_quiz([0, 5, 11], [&words[0], &words[5], &words[11]])
                .unwrap(),
            WalletBackupState::Active
        );
        // Unlock PIN, export NIP-49 backup card, then simulate 2 failed PIN attempts to test backoff persistence
        vault.verify_spend_pin("246810", now).unwrap();
        assert!(vault.is_spend_pin_session_active(now));
        let card = vault
            .export_encrypted_nostr_card(
                "strong-passphrase-m21",
                &rng,
                NIP49_MIN_EXPORT_LOG_N,
                now,
                "t-pvr-nip49",
            )
            .unwrap();
        assert!(card.starts_with("ncryptsec1"));
        assert!(vault.nostr_backup_confirmed());

        // Round-trip while unlocked MUST hydrate strictly LOCKED (`pin_session = None`)
        let rec_unlocked = vault.to_persisted_record().unwrap();
        let dbg_rec = format!("{rec_unlocked:?}");
        assert_eq!(
            dbg_rec,
            format!(
                "PersistedVaultRecord {{ schema_version: 1, nostr_pubkey_hex64: {:?}, backup_state: Active, nostr_backup_confirmed: true, failed_pin_attempts: 0, pin_locked_until: None, secrets: \"<REDACTED_VAULT>\" }}",
                vault.nostr_pubkey_hex64()
            )
        );
        assert!(!dbg_rec.contains(&words.join(" ")));
        assert!(!dbg_rec.contains("wallet_mnemonic_words"));
        assert!(!dbg_rec.contains("nostr_secret_bytes"));
        assert!(!dbg_rec.contains("pin_hash"));
        assert!(!dbg_rec.contains("pin_salt"));
        assert!(!dbg_rec.contains(&hex::encode(rec_unlocked.nostr_secret_bytes)));
        assert!(!dbg_rec.contains(&hex::encode(rec_unlocked.pin_hash)));
        assert!(!dbg_rec.contains(&hex::encode(rec_unlocked.pin_salt)));
        let json_bytes = serde_json::to_vec(&rec_unlocked).unwrap();
        let parsed_rec: PersistedVaultRecord = serde_json::from_slice(&json_bytes).unwrap();
        let hydrated = SeparatedKeyVault::from_persisted_record(parsed_rec, "t-pvr-hyd").unwrap();
        assert_eq!(hydrated.nostr_pubkey_hex64(), vault.nostr_pubkey_hex64());
        assert_eq!(hydrated.wallet_backup_state(), WalletBackupState::Active);
        assert!(hydrated.nostr_backup_confirmed());
        assert!(
            !hydrated.is_spend_pin_session_active(now),
            "hydrated vault MUST ALWAYS start LOCKED"
        );
        assert_eq!(
            hydrated
                .wallet_words_for_backup_display_guarded(now, "t-pvr-locked")
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );

        // Failed PIN backoff persists across round-trip
        assert_eq!(
            hydrated.verify_spend_pin("000000", now).unwrap_err().code,
            ErrorCode::PinLockedCooldown
        );
        assert_eq!(hydrated.failed_pin_attempts(), 1);
        assert_eq!(hydrated.pin_locked_until(), Some(now + 30));

        let rec_backoff = hydrated.to_persisted_record().unwrap();
        let hydrated_backoff =
            SeparatedKeyVault::from_persisted_record(rec_backoff, "t-pvr-hyd2").unwrap();
        assert_eq!(hydrated_backoff.failed_pin_attempts(), 1);
        assert_eq!(hydrated_backoff.pin_locked_until(), Some(now + 30));
        assert_eq!(
            hydrated_backoff
                .verify_spend_pin("246810", now + 29)
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );
        assert!(hydrated_backoff.verify_spend_pin("246810", now + 30).is_ok());

        // 1. Corrupt BIP-39 mnemonic checksum rejected
        let mut bad_mnemonic = vault.to_persisted_record().unwrap();
        bad_mnemonic.wallet_mnemonic_words[11] = if bad_mnemonic.wallet_mnemonic_words[11] == "abandon" {
            "ability".to_string()
        } else {
            "abandon".to_string()
        };
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(bad_mnemonic, "t-bad-bip39")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );

        // 2. Mismatched nostr_pubkey_hex64 rejected
        let mut bad_pk = vault.to_persisted_record().unwrap();
        bad_pk.nostr_pubkey_hex64 = "a".repeat(64);
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(bad_pk, "t-bad-pk")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );

        // 3. Uppercase nostr_pubkey_hex64 rejected
        let mut upper_pk = vault.to_persisted_record().unwrap();
        upper_pk.nostr_pubkey_hex64 = upper_pk.nostr_pubkey_hex64.to_ascii_uppercase();
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(upper_pk, "t-upper-pk")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );

        // 4. All-zero pin_hash & all-zero pin_salt rejected
        let mut zero_hash = vault.to_persisted_record().unwrap();
        zero_hash.pin_hash = [0u8; 32];
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(zero_hash, "t-zero-hash")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );
        let mut zero_salt = vault.to_persisted_record().unwrap();
        zero_salt.pin_salt = [0u8; 16];
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(zero_salt, "t-zero-salt")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );

        // 5. All-zero nostr_secret_bytes rejected
        let mut zero_sk = vault.to_persisted_record().unwrap();
        zero_sk.nostr_secret_bytes = [0u8; 32];
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(zero_sk, "t-zero-sk")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );

        // 6. Wrong schema_version & non-positive pin_locked_until rejected
        let mut bad_ver = vault.to_persisted_record().unwrap();
        bad_ver.schema_version = 2;
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(bad_ver, "t-bad-ver")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );
        let mut bad_lock = vault.to_persisted_record().unwrap();
        bad_lock.pin_locked_until = Some(0);
        assert_eq!(
            SeparatedKeyVault::from_persisted_record(bad_lock, "t-bad-lock")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );
    }

    #[test]
    fn change_spend_pin_enforces_backoff_format_different_pin_auto_lock_and_rejects_old_pin() {
        let rng = SeededDeterministicRng::new(0x5112_u64);
        let mut vault = SeparatedKeyVault::generate_new(&rng, "123456", "t-cp-gen").unwrap();
        let now = 1_700_000_000_i64;

        // Custom auto_lock_seconds clamping (60..=900)
        vault.set_auto_lock_seconds(10);
        assert_eq!(vault.auto_lock_seconds(), 60);
        vault.set_auto_lock_seconds(5_000);
        assert_eq!(vault.auto_lock_seconds(), 900);
        vault.set_auto_lock_seconds(60);
        assert_eq!(vault.auto_lock_seconds(), 60);

        // Wrong current PIN increments backoff and rejects change
        assert_eq!(
            vault
                .change_spend_pin_with_trace("000000", "654321", now, &rng, "t-cp-wrong")
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );
        assert_eq!(vault.failed_pin_attempts(), 1);
        assert!(vault.pin_locked_until().is_some());

        // Still locked during 30s backoff even with correct PIN
        assert_eq!(
            vault
                .change_spend_pin_with_trace("123456", "654321", now + 10, &rng, "t-cp-cool")
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );

        let after_cooldown = now + 35;
        // Same PIN rejected
        assert_eq!(
            vault
                .change_spend_pin_with_trace("123456", "123456", after_cooldown, &rng, "t-cp-same")
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );
        // Invalid new PIN formats rejected
        for bad_new in ["", "123", "1234567890123", "12ab56"] {
            assert_eq!(
                vault
                    .change_spend_pin_with_trace("123456", bad_new, after_cooldown, &rng, "t-cp-fmt")
                    .unwrap_err()
                    .code,
                ErrorCode::PinLockedCooldown
            );
        }

        // Valid PIN change succeeds, refreshes session for 60s auto_lock_seconds, and invalidates old PIN!
        vault
            .change_spend_pin_with_trace("123456", "654321", after_cooldown, &rng, "t-cp-ok")
            .unwrap();
        assert_eq!(vault.failed_pin_attempts(), 0);
        assert!(vault.is_spend_pin_session_active(after_cooldown + 59));
        assert!(!vault.is_spend_pin_session_active(after_cooldown + 60));

        // Old PIN fails; new PIN succeeds after backoff clears
        assert_eq!(
            vault
                .verify_spend_pin_with_trace("123456", after_cooldown + 65, "t-cp-old")
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );
        assert!(vault
            .verify_spend_pin_with_trace("654321", after_cooldown + 100, "t-cp-new")
            .is_ok());
    }

    #[test]
    fn decode_nsec_and_import_sovereign_account_roundtrip_bip39_separation_and_zero_leak() {
        let rng = SeededDeterministicRng::new(0x7101_u64);
        let now = 1_700_500_000_i64;

        // 1. Construct a known valid secp256k1 secret key -> nsec1 & expected pubkey/npub
        let sk_bytes = [0x19u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes).unwrap();
        let expected_pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let expected_npub = encode_nostr_npub_bech32(&expected_pk_hex, "t-npub").unwrap();
        assert!(expected_npub.starts_with("npub1"));
        let nsec_hrp = Hrp::parse("nsec").unwrap();
        let nsec_bech32 = bech32::encode::<Bech32>(nsec_hrp, &sk_bytes).unwrap();
        assert!(nsec_bech32.starts_with("nsec1"));

        // Direct decode accepts whitespace-padded and uppercase Bech32 forms
        let decoded = decode_nostr_nsec_bech32(&format!("  {nsec_bech32}\n"), "t-dec").unwrap();
        assert_eq!(*decoded, sk_bytes);
        let decoded_upper =
            decode_nostr_nsec_bech32(&nsec_bech32.to_ascii_uppercase(), "t-dec-up").unwrap();
        assert_eq!(*decoded_upper, sk_bytes);

        // npub1 rejected fail-closed with exact static detail
        let err_npub = decode_nostr_nsec_bech32(&expected_npub, "t-npub-rej").unwrap_err();
        assert_eq!(err_npub.code, ErrorCode::KeystoreUnavailable);
        assert_eq!(
            err_npub.safe_detail.as_deref(),
            Some("public npub cannot sign in; import ncryptsec1 or nsec1")
        );
        assert!(!format!("{err_npub:?}").contains(&expected_npub));

        // Malformed / trailing garbage / wrong HRP / short payload / all-zero scalar rejected
        let bad_trailing = format!("{nsec_bech32}zzz");
        let err_trail = decode_nostr_nsec_bech32(&bad_trailing, "t-trail").unwrap_err();
        assert_eq!(err_trail.code, ErrorCode::KeystoreUnavailable);
        assert!(!format!("{err_trail:?}").contains(&nsec_bech32));

        let short_nsec = bech32::encode::<Bech32>(nsec_hrp, &[0x11u8; 16]).unwrap();
        assert!(decode_nostr_nsec_bech32(&short_nsec, "t-short").is_err());
        let long_nsec = bech32::encode::<Bech32>(nsec_hrp, &[0x11u8; 33]).unwrap();
        assert!(decode_nostr_nsec_bech32(&long_nsec, "t-long").is_err());
        let zero_nsec = bech32::encode::<Bech32>(nsec_hrp, &[0x00u8; 32]).unwrap();
        assert!(decode_nostr_nsec_bech32(&zero_nsec, "t-zero").is_err());

        // 2. Import via nsec1 WITHOUT wallet mnemonic -> fresh independent wallet in LockedUnbacked
        let vault_nsec = SeparatedKeyVault::from_imported_keys(
            &rng,
            "246810",
            &nsec_bech32,
            None,
            None,
            "t-imp-nsec",
        )
        .unwrap();
        assert_eq!(vault_nsec.nostr_pubkey_hex64(), expected_pk_hex);
        assert_eq!(
            vault_nsec.wallet_backup_state(),
            WalletBackupState::LockedUnbacked
        );
        assert!(vault_nsec.nostr_backup_confirmed());

        // Signs valid NIP-01 and NIP-42 events verified by real BIP-340 Schnorr verifier
        let signed_note = vault_nsec
            .sign_nostr_event(now, 1, vec![], "Imported sovereign note".to_string(), "t-n1")
            .unwrap();
        verify_nostr_event_signature(&signed_note, "t-v1").unwrap();
        let signed_auth = vault_nsec
            .sign_nip42_auth_with_trace(
                "wss://relay.alpha.example",
                "wss://relay.alpha.example",
                "chal-imported-01",
                now,
                "t-n42",
            )
            .unwrap();
        verify_nostr_event_signature(&signed_auth, "t-v42").unwrap();

        // Capture fresh wallet mnemonic and export NIP-49 ncryptsec1 card
        let wallet_words: Vec<String> = vault_nsec
            .wallet_words_for_initial_onboarding("t-imp-words")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(wallet_words.len(), 12);
        let card_pass = "sovereign-card-pass-2026";
        let ncryptsec = vault_nsec
            .export_encrypted_nostr_card(
                card_pass,
                &rng,
                NIP49_MIN_EXPORT_LOG_N,
                now,
                "t-imp-exp",
            )
            .unwrap();
        assert!(ncryptsec.starts_with("ncryptsec1"));

        // 3. Round-trip ncryptsec1 + passphrase + optional 12-word BIP-39 restore -> Active!
        let word_refs: Vec<&str> = wallet_words.iter().map(String::as_str).collect();
        let vault_restored = SeparatedKeyVault::from_imported_keys(
            &rng,
            "135790",
            &ncryptsec,
            Some(card_pass),
            Some(&word_refs),
            "t-imp-ncrypt",
        )
        .unwrap();
        assert_eq!(vault_restored.nostr_pubkey_hex64(), expected_pk_hex);
        assert_eq!(
            vault_restored.wallet_backup_state(),
            WalletBackupState::Active
        );
        assert!(vault_restored.nostr_backup_confirmed());

        // Also verify uppercase QR-code NCRYPTSEC1... import succeeds cleanly
        let vault_restored_upper = SeparatedKeyVault::from_imported_keys(
            &rng,
            "135790",
            &ncryptsec.to_ascii_uppercase(),
            Some(card_pass),
            None,
            "t-imp-ncrypt-up",
        )
        .unwrap();
        assert_eq!(vault_restored_upper.nostr_pubkey_hex64(), expected_pk_hex);
        assert_eq!(
            vault_restored_upper.wallet_backup_state(),
            WalletBackupState::LockedUnbacked
        );

        // Unlock Spend PIN on restored vault and verify exact restored BIP-39 words match!
        vault_restored
            .verify_spend_pin_with_trace("135790", now, "t-imp-pin")
            .unwrap();
        let restored_words = vault_restored
            .wallet_words_for_backup_display_guarded(now, "t-imp-reveal")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(restored_words, wallet_words);

        // Vault Debug leaks zero secrets
        let dbg_vault = format!("{vault_restored:?}");
        assert!(!dbg_vault.contains(&nsec_bech32));
        assert!(!dbg_vault.contains(&ncryptsec));
        assert!(!dbg_vault.contains(card_pass));
        assert!(!dbg_vault.contains("135790"));
        assert!(!dbg_vault.contains(&wallet_words.join(" ")));

        // 4. Negative fail-closed checks: wrong passphrase, missing passphrase, npub1, unknown format, bad BIP-39
        let err_wrong_pass = SeparatedKeyVault::from_imported_keys(
            &rng,
            "135790",
            &ncryptsec,
            Some("wrong-passphrase-999"),
            None,
            "t-bad-pass",
        )
        .unwrap_err();
        assert_eq!(err_wrong_pass.code, ErrorCode::KeystoreUnavailable);
        assert!(!format!("{err_wrong_pass:?}").contains("wrong-passphrase-999"));
        assert!(!format!("{err_wrong_pass:?}").contains(&ncryptsec));

        let err_missing_pass = SeparatedKeyVault::from_imported_keys(
            &rng,
            "135790",
            &ncryptsec,
            None,
            None,
            "t-no-pass",
        )
        .unwrap_err();
        assert_eq!(
            err_missing_pass.safe_detail.as_deref(),
            Some("passphrase required for ncryptsec1 import")
        );

        let err_imp_npub = SeparatedKeyVault::from_imported_keys(
            &rng,
            "135790",
            &expected_npub,
            None,
            None,
            "t-imp-npub",
        )
        .unwrap_err();
        assert_eq!(
            err_imp_npub.safe_detail.as_deref(),
            Some("public npub cannot sign in; import ncryptsec1 or nsec1")
        );

        let secret_garbage = "hex_super_secret_key_material_do_not_echo_9999";
        let err_unknown = SeparatedKeyVault::from_imported_keys(
            &rng,
            "135790",
            secret_garbage,
            None,
            None,
            "t-imp-unk",
        )
        .unwrap_err();
        assert_eq!(
            err_unknown.safe_detail.as_deref(),
            Some("unsupported Nostr key format; expected ncryptsec1 or nsec1")
        );
        assert!(!format!("{err_unknown:?}").contains(secret_garbage));

        let bad_words = [
            "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
            "abandon", "abandon", "abandon", "abandon",
        ];
        assert_eq!(
            SeparatedKeyVault::from_imported_keys(
                &rng,
                "135790",
                &nsec_bech32,
                None,
                Some(&bad_words),
                "t-imp-bad-bip39",
            )
            .unwrap_err()
            .code,
            ErrorCode::KeystoreUnavailable
        );
    }
}
