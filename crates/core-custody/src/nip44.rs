//! Spec-Compliant `NIP-44 v2` Authenticated Encryption & `NIP-59` Gift Wrap (`kind:13` Seal /
//! `kind:1059` Gift Wrap) (`crates/core-custody/src/nip44.rs`, `ADR-0002`, `ADR-0003`, `ADR-0006`).
//!
//! Cryptographic & Security Invariants:
//! 1. **Exact NIP-44 v2 Primitives:** Unhashed secp256k1 ECDH x-coordinate (`0x02 || xonly_pk`),
//!    `HKDF-Extract(salt = "nip44-v2", ikm = shared_x)`, `HKDF-Expand(prk = conv_key, info = nonce, L = 76)`
//!    -> `(chacha_key[32], chacha_nonce[12], hmac_key[32])`, power-of-two chunk padding (`1..=65_535`),
//!    RFC 8439 ChaCha20, and Encrypt-then-MAC `HMAC-SHA256(hmac_key, nonce || ciphertext)` verified in
//!    constant time (`subtle::ConstantTimeEq`) BEFORE decryption.
//! 2. **Constant-Time Padding Verification & Zeroization:** `unpad_nip44_v2` folds all trailing
//!    padding bytes without early exit; every secret key, ECDH conversation key, message key,
//!    nonce, padded buffer, and decrypted plaintext uses `Zeroizing<T>` to wipe unconditionally.
//! 3. **Past-Only NIP-59 Timestamp Randomization:** `random_past_nip59_timestamp` samples strictly
//!    from `[now_unix - 172_800, now_unix]` (clamped `>= 1`) — NEVER future-dated, so seals and
//!    gift wraps never trip the `+600 s` relay/outbox future-skew firewall.
//! 4. **NIP-59 Anti-Impersonation Gate:** `unwrap_nip59_gift_wrap_with_trace` verifies BIP-340
//!    Schnorr signatures on BOTH `kind:1059` outer wrap AND inner `kind:13` seal, requires empty
//!    seal tags, and enforces `rumor.pubkey == seal.pubkey` fail-closed (`RelayAuthChallengeFailed`).
//! 5. **Double-Ephemeral Confidential Reports:** `create_double_ephemeral_confidential_report_gift_wrap`
//!    uses two independent ephemeral secp256k1 keypairs (`ephemeral_seal_sk != ephemeral_outer_sk`),
//!    guaranteeing zero occurrences of `reporter_real_pk` in outer wrap, seal, and `kind:1984` rumor.

use crate::{
    encode_pubkey_hex_to_npub, is_canonical_lower_hex, verify_nostr_event_signature,
    SeparatedKeyVault,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use core_ports::EntropyPort;
use core_types::{DomainError, ErrorCode, NostrEventEnvelope};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use k256::schnorr::SigningKey;
use k256::{ecdh::diffie_hellman, PublicKey, SecretKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

const MODULE_BOUNDARY: &str = "core-custody::nip44";

/// Canonical `NIP-44 v2` wire payload version byte (`0x02`).
pub const NIP44_V2_VERSION: u8 = 0x02;
/// Minimum valid `NIP-44 v2` plaintext UTF-8 byte length (`1`).
pub const NIP44_MIN_PLAINTEXT_LEN: usize = 1;
/// Maximum valid `NIP-44 v2` plaintext UTF-8 byte length (`65_535`).
pub const NIP44_MAX_PLAINTEXT_LEN: usize = 65_535;
/// Minimum valid raw `NIP-44 v2` binary payload length (`1 + 32 + 2 + 32 + 32 = 99` bytes).
pub const NIP44_MIN_RAW_PAYLOAD_LEN: usize = 99;
/// Maximum valid raw `NIP-44 v2` binary payload length (`1 + 32 + 2 + 65_536 + 32 = 65_603` bytes).
pub const NIP44_MAX_RAW_PAYLOAD_LEN: usize = 65_603;
/// Minimum valid Base64-encoded `NIP-44 v2` payload length (`132` ASCII chars).
pub const NIP44_MIN_B64_LEN: usize = 132;
/// Maximum valid Base64-encoded `NIP-44 v2` payload length (`87_472` ASCII chars).
pub const NIP44_MAX_B64_LEN: usize = 87_472;
/// Maximum past timestamp randomization window for `NIP-59` seals and gift wraps (`48 h` = `172_800 s`).
pub const NIP59_MAX_PAST_JITTER_SECONDS: u64 = 172_800;

const NIP44_V2_HKDF_SALT: &[u8] = b"nip44-v2";
const KIND_NIP59_SEAL: u16 = 13;
const KIND_NIP59_GIFT_WRAP: u16 = 1059;
const KIND_NIP56_REPORT: u16 = 1984;

/// Verified, decrypted output of [`SeparatedKeyVault::unwrap_nip59_gift_wrap_with_trace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrappedNip59Rumor {
    pub rumor: NostrEventEnvelope,
    pub seal_pubkey: String,
    pub outer_pubkey: String,
}

#[derive(Deserialize)]
struct RumorWire {
    id: String,
    pubkey: String,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    #[serde(default)]
    sig: String,
}

/// Computes the exact `NIP-44 v2` padded plaintext byte length for `unpadded_len` (`1..=65_535`).
///
/// Boundary values per `NIP-44`:
/// - `1..=32` -> `32`
/// - `33..=64` -> `64`
/// - `65..=96` -> `96`
/// - `256` -> `256`, `257` -> `320`
/// - `512` -> `512`, `513` -> `640`
/// - `65_535` -> `65_536`
#[must_use]
pub fn calc_padded_len(unpadded_len: usize) -> usize {
    if unpadded_len <= 32 {
        return 32;
    }
    let shift = (unpadded_len - 1).ilog2() + 1;
    let next_power = 1usize.checked_shl(shift).unwrap_or(usize::MAX);
    let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
    chunk.saturating_mul(((unpadded_len - 1) / chunk).saturating_add(1))
}

/// Applies canonical `NIP-44 v2` length-prefixed zero padding:
/// `[u16_be(len) || plaintext_bytes || 0u8 * (padded_len - len)]`.
pub fn pad_nip44_v2(plaintext: &str, trace_id: &str) -> Result<Zeroizing<Vec<u8>>, DomainError> {
    let bytes = plaintext.as_bytes();
    let unpadded_len = bytes.len();
    if !(NIP44_MIN_PLAINTEXT_LEN..=NIP44_MAX_PLAINTEXT_LEN).contains(&unpadded_len) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 plaintext length must be within 1..=65535 bytes"),
        );
    }
    let len_u16 = u16::try_from(unpadded_len).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("NIP-44 v2 plaintext length overflowed u16")
    })?;
    let padded_len = calc_padded_len(unpadded_len);
    let mut out = Zeroizing::new(vec![0u8; 2 + padded_len]);
    out[0..2].copy_from_slice(&len_u16.to_be_bytes());
    out[2..2 + unpadded_len].copy_from_slice(bytes);
    Ok(out)
}

/// Verifies and removes `NIP-44 v2` padding in constant time (never early-exiting on trailing zeros)
/// and validates UTF-8 cleanly, zeroizing intermediate buffers on every exit path.
pub fn unpad_nip44_v2(padded: &[u8], trace_id: &str) -> Result<Zeroizing<String>, DomainError> {
    if padded.len() < 2 + 32 {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 padded buffer too short"),
        );
    }
    let unpadded_len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if !(NIP44_MIN_PLAINTEXT_LEN..=NIP44_MAX_PLAINTEXT_LEN).contains(&unpadded_len) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 unpadded length prefix out of bounds"),
        );
    }
    let expected_padded_len = calc_padded_len(unpadded_len);
    if padded.len() != 2 + expected_padded_len || 2 + unpadded_len > padded.len() {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 padded length mismatch"),
        );
    }

    // Constant-time OR-fold across ALL trailing padding bytes (never early-exit!)
    let mut non_zero_acc: u8 = 0;
    for &b in &padded[2 + unpadded_len..] {
        non_zero_acc |= b;
    }
    if !bool::from(non_zero_acc.ct_eq(&0u8)) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 non-zero trailing padding rejected"),
        );
    }

    let raw_utf8 = padded[2..2 + unpadded_len].to_vec();
    match String::from_utf8(raw_utf8) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(err) => {
            let mut bad_bytes = err.into_bytes();
            bad_bytes.zeroize();
            Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-44 v2 decrypted plaintext is not valid UTF-8"),
            )
        }
    }
}

/// Derives the 32-byte `NIP-44 v2` symmetric conversation key via unhashed secp256k1 ECDH
/// (`0x02 || recipient_xonly_pubkey`) followed by `HKDF-Extract(salt = "nip44-v2", ikm = shared_x)`.
pub fn nip44_v2_conversation_key(
    sender_secret_bytes: &[u8; 32],
    recipient_xonly_pubkey_hex: &str,
    trace_id: &str,
) -> Result<Zeroizing<[u8; 32]>, DomainError> {
    if !is_canonical_lower_hex(recipient_xonly_pubkey_hex, 64) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 recipient pubkey must be canonical 64-char lowercase hex"),
        );
    }
    let pk_raw = hex::decode(recipient_xonly_pubkey_hex).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("NIP-44 v2 recipient pubkey hex decode failed")
    })?;
    if pk_raw.len() != 32 {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 recipient pubkey must decode to 32 bytes"),
        );
    }

    // Per NIP-44 v2 spec: prepend 0x02 (even-Y compressed secp256k1 point) and fail-closed if not on curve
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02;
    compressed[1..33].copy_from_slice(&pk_raw);
    let recipient_pk = PublicKey::from_sec1_bytes(&compressed).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("NIP-44 v2 recipient pubkey is not a valid secp256k1 point")
    })?;

    let sender_sk = SecretKey::from_slice(sender_secret_bytes).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("NIP-44 v2 sender secret is not a valid secp256k1 scalar")
    })?;

    // Unhashed 32-byte x-coordinate of (sender_sk * recipient_pk)
    let shared_secret = diffie_hellman(sender_sk.to_nonzero_scalar(), recipient_pk.as_affine());
    let (mut prk, _hk) =
        Hkdf::<Sha256>::extract(Some(NIP44_V2_HKDF_SALT), shared_secret.raw_secret_bytes());
    let mut conv_key = Zeroizing::new([0u8; 32]);
    conv_key.copy_from_slice(prk.as_slice());
    prk.zeroize();
    Ok(conv_key)
}

/// Zeroizing `NIP-44 v2` per-message key tuple: `(chacha_key[32], chacha_nonce[12], hmac_key[32])`.
pub type Nip44MessageKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>, Zeroizing<[u8; 32]>);

/// Derives `(chacha_key[32], chacha_nonce[12], hmac_key[32])` via
/// `HKDF-Expand(prk = conversation_key, info = nonce, len = 76)`.
pub fn nip44_v2_message_keys(
    conversation_key: &[u8; 32],
    nonce: &[u8; 32],
    trace_id: &str,
) -> Result<Nip44MessageKeys, DomainError> {
    let hk = Hkdf::<Sha256>::from_prk(conversation_key).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("NIP-44 v2 HKDF-Expand PRK initialization failed")
    })?;
    let mut okm = Zeroizing::new([0u8; 76]);
    hk.expand(nonce, &mut *okm).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("NIP-44 v2 HKDF-Expand failed")
    })?;

    let mut chacha_key = Zeroizing::new([0u8; 32]);
    chacha_key.copy_from_slice(&okm[0..32]);
    let mut chacha_nonce = Zeroizing::new([0u8; 12]);
    chacha_nonce.copy_from_slice(&okm[32..44]);
    let mut hmac_key = Zeroizing::new([0u8; 32]);
    hmac_key.copy_from_slice(&okm[44..76]);
    Ok((chacha_key, chacha_nonce, hmac_key))
}

fn compute_nip44_v2_mac(
    hmac_key: &[u8; 32],
    nonce: &[u8; 32],
    ciphertext: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut mac = match <HmacSha256 as Mac>::new_from_slice(hmac_key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    mac.update(nonce);
    mac.update(ciphertext);
    let mut digest = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(digest.as_slice());
    digest.zeroize();
    out
}

/// Encrypts `plaintext` (`1..=65_535` UTF-8 bytes) under `NIP-44 v2` with the supplied
/// `conversation_key` and 32-byte `nonce`, returning canonical Base64 (`[0x02] || nonce || ciphertext || mac`).
pub fn nip44_v2_encrypt(
    conversation_key: &[u8; 32],
    plaintext: &str,
    nonce: &[u8; 32],
    trace_id: &str,
) -> Result<String, DomainError> {
    let mut buf = pad_nip44_v2(plaintext, trace_id)?;
    let (chacha_key, chacha_nonce, hmac_key) =
        nip44_v2_message_keys(conversation_key, nonce, trace_id)?;

    let mut cipher = ChaCha20::new((&*chacha_key).into(), (&*chacha_nonce).into());
    cipher.apply_keystream(&mut buf);

    let mac = compute_nip44_v2_mac(&hmac_key, nonce, &buf);

    let mut payload = Zeroizing::new(Vec::with_capacity(1 + 32 + buf.len() + 32));
    payload.push(NIP44_V2_VERSION);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&buf);
    payload.extend_from_slice(mac.as_slice());

    Ok(BASE64_STANDARD.encode(&*payload))
}

/// Decrypts and authenticates a Base64 `NIP-44 v2` payload, enforcing Encrypt-then-MAC
/// (`subtle::ConstantTimeEq` BEFORE ChaCha20 decryption), strict version/length/padding checks,
/// and unconditional zeroization of all intermediate buffers.
pub fn nip44_v2_decrypt(
    conversation_key: &[u8; 32],
    payload_b64: &str,
    trace_id: &str,
) -> Result<Zeroizing<String>, DomainError> {
    if payload_b64.is_empty() || payload_b64.starts_with('#') {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 payload empty or unsupported future version"),
        );
    }
    if !(NIP44_MIN_B64_LEN..=NIP44_MAX_B64_LEN).contains(&payload_b64.len()) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 base64 payload length out of bounds"),
        );
    }

    let raw = Zeroizing::new(BASE64_STANDARD.decode(payload_b64).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("NIP-44 v2 payload is not valid canonical base64")
    })?);
    if !(NIP44_MIN_RAW_PAYLOAD_LEN..=NIP44_MAX_RAW_PAYLOAD_LEN).contains(&raw.len()) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 decoded payload length out of bounds"),
        );
    }
    if raw[0] != NIP44_V2_VERSION {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 payload version byte is not v2 (0x02)"),
        );
    }

    let mut nonce = Zeroizing::new([0u8; 32]);
    nonce.copy_from_slice(&raw[1..33]);
    let ciphertext = &raw[33..raw.len() - 32];
    let provided_mac = &raw[raw.len() - 32..];

    let (chacha_key, chacha_nonce, hmac_key) =
        nip44_v2_message_keys(conversation_key, &nonce, trace_id)?;
    let expected_mac = compute_nip44_v2_mac(&hmac_key, &nonce, ciphertext);

    // Strictly verify HMAC-SHA256 in constant time BEFORE decrypting ciphertext!
    if !bool::from(expected_mac.as_slice().ct_eq(provided_mac)) {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("NIP-44 v2 HMAC authentication failed"),
        );
    }

    let mut decrypted = Zeroizing::new(ciphertext.to_vec());
    let mut cipher = ChaCha20::new((&*chacha_key).into(), (&*chacha_nonce).into());
    cipher.apply_keystream(&mut decrypted);

    unpad_nip44_v2(&decrypted, trace_id)
}

/// Samples a uniformly jittered past `NIP-59` timestamp strictly in
/// `[now_unix.saturating_sub(172_800).max(1), now_unix]` (NEVER future-dated, so it never trips
/// the `+600 s` relay/outbox future-skew firewall).
#[must_use]
pub fn random_past_nip59_timestamp(now_unix: i64, entropy: &dyn EntropyPort) -> i64 {
    let rand = Zeroizing::new(entropy.random_32_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&rand[0..8]);
    let offset = (u64::from_be_bytes(bytes) % (NIP59_MAX_PAST_JITTER_SECONDS + 1)) as i64;
    now_unix.saturating_sub(offset).max(1)
}

/// Computes the canonical `NIP-01` lowercase 64-hex SHA-256 event ID.
#[must_use]
pub fn compute_nostr_event_id(
    pubkey_hex64: &str,
    created_at: i64,
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
) -> String {
    let serialized = serde_json::json!([0, pubkey_hex64, created_at, kind, tags, content]).to_string();
    hex::encode(Sha256::digest(serialized.as_bytes()))
}

/// Constructs an unsigned `NIP-59` rumor (`sig: ""`) with canonical `NIP-01` SHA-256 `id`.
#[must_use]
pub fn build_unsigned_nip59_rumor(
    pubkey_hex64: &str,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
) -> NostrEventEnvelope {
    let id = compute_nostr_event_id(pubkey_hex64, created_at, kind, &tags, &content);
    NostrEventEnvelope {
        id,
        pubkey: pubkey_hex64.to_string(),
        created_at,
        kind,
        tags,
        content,
        sig: String::new(),
    }
}

fn generate_ephemeral_nostr_keypair(
    entropy: &dyn EntropyPort,
    excluded_pubkeys: &[&str],
    trace_id: &str,
) -> Result<(Zeroizing<[u8; 32]>, String), DomainError> {
    for _ in 0..32 {
        let candidate = Zeroizing::new(entropy.random_32_bytes());
        if let (Ok(schnorr_sk), Ok(_ecdh_sk)) = (
            SigningKey::from_bytes(&*candidate),
            SecretKey::from_slice(&*candidate),
        ) {
            let pk_hex = hex::encode(schnorr_sk.verifying_key().to_bytes());
            if !excluded_pubkeys.iter().any(|&ex| ex == pk_hex) {
                return Ok((candidate, pk_hex));
            }
        }
    }
    Err(
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed generating distinct ephemeral secp256k1 keypair"),
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_nostr_event_with_raw_secret(
    secret_bytes: &[u8; 32],
    pubkey_hex64: &str,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    aux_rand: &[u8; 32],
    trace_id: &str,
) -> Result<NostrEventEnvelope, DomainError> {
    let serialized = serde_json::json!([0, pubkey_hex64, created_at, kind, tags, content]).to_string();
    let id_bytes = Sha256::digest(serialized.as_bytes());
    let id_hex = hex::encode(id_bytes);

    let signing_key = SigningKey::from_bytes(secret_bytes).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("invalid secp256k1 secret key for BIP-340 signing")
    })?;
    let sig = signing_key.sign_raw(&id_bytes, aux_rand).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("BIP-340 Schnorr signing failed")
    })?;

    Ok(NostrEventEnvelope {
        id: id_hex,
        pubkey: pubkey_hex64.to_string(),
        created_at,
        kind,
        tags,
        content,
        sig: hex::encode(sig.to_bytes()),
    })
}

impl SeparatedKeyVault {
    /// Creates a spec-compliant `NIP-59` Gift Wrap (`kind:1059`) encapsulating a `kind:13` Seal
    /// signed by `self` around an unsigned `rumor` (`rumor.pubkey == self.nostr_pubkey_hex64()` and
    /// `rumor.sig.is_empty()`), encrypted end-to-end with `NIP-44 v2`.
    pub fn create_nip59_gift_wrap_with_trace(
        &self,
        rumor: &NostrEventEnvelope,
        recipient_pubkey: &str,
        now_unix: i64,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-59 now_unix timestamp must be positive"),
            );
        }
        if !is_canonical_lower_hex(recipient_pubkey, 64) {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-59 recipient_pubkey must be canonical 64-char lowercase hex"),
            );
        }
        if rumor.pubkey != self.nostr_pubkey_hex64 {
            return Err(DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-59 rumor.pubkey must match sender vault pubkey"));
        }
        if !rumor.sig.is_empty() {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-59 inner rumor MUST be unsigned (empty sig)"),
            );
        }

        // 1. Serialize unsigned rumor JSON and encrypt under NIP-44 v2 (self_sk, recipient_pk)
        let rumor_json = Zeroizing::new(serde_json::to_string(rumor).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed serializing NIP-59 rumor JSON")
        })?);
        let seal_conv_key =
            nip44_v2_conversation_key(self.nostr_secret.as_bytes(), recipient_pubkey, trace_id)?;
        let seal_nonce = Zeroizing::new(entropy.random_32_bytes());
        let seal_ciphertext =
            nip44_v2_encrypt(&seal_conv_key, &rumor_json, &seal_nonce, trace_id)?;

        // 2. Build & BIP-340 sign kind:13 seal with past-jittered timestamp and empty tags
        let seal_created_at = random_past_nip59_timestamp(now_unix, entropy);
        let seal = self.sign_nostr_event_with_aux(
            seal_created_at,
            KIND_NIP59_SEAL,
            Vec::new(),
            seal_ciphertext,
            entropy,
            trace_id,
        )?;
        let seal_json = Zeroizing::new(serde_json::to_string(&seal).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed serializing NIP-59 seal JSON")
        })?);

        // 3. Generate fresh ephemeral keypair distinct from both sender & recipient
        let (ephemeral_sk, ephemeral_pk) = generate_ephemeral_nostr_keypair(
            entropy,
            &[self.nostr_pubkey_hex64.as_str(), recipient_pubkey],
            trace_id,
        )?;
        let wrap_conv_key =
            nip44_v2_conversation_key(&ephemeral_sk, recipient_pubkey, trace_id)?;
        let wrap_nonce = Zeroizing::new(entropy.random_32_bytes());
        let wrap_ciphertext =
            nip44_v2_encrypt(&wrap_conv_key, &seal_json, &wrap_nonce, trace_id)?;

        // 4. Build & BIP-340 sign kind:1059 gift wrap with ephemeral_sk & past-jittered timestamp
        let wrap_created_at = random_past_nip59_timestamp(now_unix, entropy);
        let wrap_aux = Zeroizing::new(entropy.random_32_bytes());
        sign_nostr_event_with_raw_secret(
            &ephemeral_sk,
            &ephemeral_pk,
            wrap_created_at,
            KIND_NIP59_GIFT_WRAP,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), recipient_pubkey.to_string()],
            ],
            wrap_ciphertext,
            &wrap_aux,
            trace_id,
        )
    }

    /// Unwraps and cryptographically authenticates a `NIP-59` Gift Wrap (`kind:1059`) addressed
    /// to `self`:
    /// 1. Validates `gift_wrap.kind == 1059` and outer BIP-340 Schnorr signature.
    /// 2. Decrypts `gift_wrap.content` with `NIP-44 v2 (self_sk, gift_wrap.pubkey)`.
    /// 3. Validates inner `seal.kind == 13`, empty `seal.tags`, and seal BIP-340 Schnorr signature.
    /// 4. Decrypts `seal.content` with `NIP-44 v2 (self_sk, seal.pubkey)`.
    /// 5. Enforces strict anti-impersonation invariant `rumor.pubkey == seal.pubkey` fail-closed
    ///    with `ErrorCode::RelayAuthChallengeFailed`.
    pub fn unwrap_nip59_gift_wrap_with_trace(
        &self,
        gift_wrap: &NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<UnwrappedNip59Rumor, DomainError> {
        if gift_wrap.kind != KIND_NIP59_GIFT_WRAP {
            return Err(DomainError::new(
                ErrorCode::RelayKindUnsupported,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-59 gift wrap event kind must be 1059"));
        }
        verify_nostr_event_signature(gift_wrap, trace_id)?;

        let wrap_conv_key =
            nip44_v2_conversation_key(self.nostr_secret.as_bytes(), &gift_wrap.pubkey, trace_id)?;
        let seal_json = nip44_v2_decrypt(&wrap_conv_key, &gift_wrap.content, trace_id)?;
        let seal: NostrEventEnvelope = serde_json::from_str(&seal_json).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("decrypted NIP-59 seal JSON is malformed")
        })?;

        if seal.kind != KIND_NIP59_SEAL {
            return Err(DomainError::new(
                ErrorCode::RelayKindUnsupported,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-59 inner seal event kind must be 13"));
        }
        if !seal.tags.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-59 kind:13 seal tags must be empty"));
        }
        verify_nostr_event_signature(&seal, trace_id)?;

        let seal_conv_key =
            nip44_v2_conversation_key(self.nostr_secret.as_bytes(), &seal.pubkey, trace_id)?;
        let rumor_json = nip44_v2_decrypt(&seal_conv_key, &seal.content, trace_id)?;
        let rumor_wire: RumorWire = serde_json::from_str(&rumor_json).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("decrypted NIP-59 rumor JSON is malformed")
        })?;

        // CRITICAL IMPERSONATION CHECK (`NIP-59`): rumor author MUST match authenticated seal signer!
        if rumor_wire.pubkey != seal.pubkey {
            return Err(DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-59 impersonation blocked: rumor.pubkey != seal.pubkey"));
        }
        // SEC-SB-04: Inner rumor MUST be unsigned (`sig` absent or empty) to preserve deniability!
        if !rumor_wire.sig.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-59 inner rumor must be unsigned to preserve deniability"));
        }

        let rumor = NostrEventEnvelope {
            id: rumor_wire.id,
            pubkey: rumor_wire.pubkey,
            created_at: rumor_wire.created_at,
            kind: rumor_wire.kind,
            tags: rumor_wire.tags,
            content: rumor_wire.content,
            sig: rumor_wire.sig,
        };

        Ok(UnwrappedNip59Rumor {
            rumor,
            seal_pubkey: seal.pubkey,
            outer_pubkey: gift_wrap.pubkey.clone(),
        })
    }
}

/// Creates a double-ephemeral `NIP-59` Gift Wrap (`kind:1059` -> `kind:13` -> unsigned `kind:1984`)
/// for confidential steward reporting (`INT-06`), using TWO independent ephemeral secp256k1 keypairs
/// (`ephemeral_seal_sk` and `ephemeral_outer_sk`), guaranteeing zero occurrences of
/// `reporter_real_pk` in outer wrap, seal, and decrypted rumor while remaining decryptable by the
/// steward via [`SeparatedKeyVault::unwrap_nip59_gift_wrap_with_trace`].
#[allow(clippy::too_many_arguments)]
pub fn create_double_ephemeral_confidential_report_gift_wrap(
    category_tag: &str,
    report_nonce: &str,
    target_ref: &str,
    recipient_steward_pubkey: &str,
    reporter_real_pk: &str,
    now_unix: i64,
    entropy: &dyn EntropyPort,
    trace_id: &str,
) -> Result<(NostrEventEnvelope, String, String), DomainError> {
    if now_unix <= 0 {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("confidential report now_unix must be positive"),
        );
    }
    if !is_canonical_lower_hex(recipient_steward_pubkey, 64)
        || !is_canonical_lower_hex(reporter_real_pk, 64)
    {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("steward and reporter pubkeys must be canonical 64-char lowercase hex"),
        );
    }
    if category_tag.trim().is_empty()
        || report_nonce.trim().is_empty()
        || target_ref.trim().is_empty()
    {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("confidential report category, nonce, and target_ref must be non-empty"),
        );
    }
    // SEC-SB-06: Fail closed case-insensitively if any caller-supplied report field embeds the
    // reporter's real pubkey (64-hex in any case) OR its Bech32 `npub1...` encoding!
    let reporter_npub = encode_pubkey_hex_to_npub(reporter_real_pk).ok_or_else(|| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed encoding reporter_real_pk to npub1 for blindness check")
    })?;
    let contains_reporter_identity = |text: &str| -> bool {
        let lower = Zeroizing::new(text.to_ascii_lowercase());
        lower.contains(reporter_real_pk) || lower.contains(reporter_npub.as_str())
    };
    if contains_reporter_identity(category_tag)
        || contains_reporter_identity(report_nonce)
        || contains_reporter_identity(target_ref)
    {
        return Err(DomainError::new(
            ErrorCode::TelemetryRedactionBreach,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("reporter_real_pk or npub1 forbidden inside confidential report fields"));
    }

    // 1. Two independent ephemeral keypairs strictly disjoint from reporter, steward, and each other
    let (ephemeral_seal_sk, ephemeral_seal_pk) = generate_ephemeral_nostr_keypair(
        entropy,
        &[reporter_real_pk, recipient_steward_pubkey],
        trace_id,
    )?;
    let (ephemeral_outer_sk, ephemeral_outer_pk) = generate_ephemeral_nostr_keypair(
        entropy,
        &[
            reporter_real_pk,
            recipient_steward_pubkey,
            ephemeral_seal_pk.as_str(),
        ],
        trace_id,
    )?;

    // 2. Build unsigned kind:1984 rumor authored by ephemeral_seal_pk
    let rumor = build_unsigned_nip59_rumor(
        &ephemeral_seal_pk,
        now_unix,
        KIND_NIP56_REPORT,
        vec![
            vec!["-".to_string()],
            vec!["report_nonce".to_string(), report_nonce.to_string()],
            vec!["target".to_string(), target_ref.to_string()],
            vec!["category".to_string(), category_tag.to_string()],
        ],
        format!("confidential-report:{category_tag}"),
    );
    let rumor_json = Zeroizing::new(serde_json::to_string(&rumor).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed serializing confidential report rumor JSON")
    })?);
    if contains_reporter_identity(&rumor_json) {
        return Err(DomainError::new(
            ErrorCode::TelemetryRedactionBreach,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("reporter identity leaked in confidential report rumor JSON"));
    }

    // 3. Seal (kind:13) signed by ephemeral_seal_sk with NIP-44 v2 encryption to steward
    let seal_conv_key =
        nip44_v2_conversation_key(&ephemeral_seal_sk, recipient_steward_pubkey, trace_id)?;
    let seal_nonce = Zeroizing::new(entropy.random_32_bytes());
    let seal_ciphertext = nip44_v2_encrypt(&seal_conv_key, &rumor_json, &seal_nonce, trace_id)?;
    let seal_created_at = random_past_nip59_timestamp(now_unix, entropy);
    let seal_aux = Zeroizing::new(entropy.random_32_bytes());
    let seal = sign_nostr_event_with_raw_secret(
        &ephemeral_seal_sk,
        &ephemeral_seal_pk,
        seal_created_at,
        KIND_NIP59_SEAL,
        Vec::new(),
        seal_ciphertext,
        &seal_aux,
        trace_id,
    )?;
    let seal_json = Zeroizing::new(serde_json::to_string(&seal).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed serializing confidential report seal JSON")
    })?);
    if contains_reporter_identity(&seal_json) {
        return Err(DomainError::new(
            ErrorCode::TelemetryRedactionBreach,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("reporter identity leaked in confidential report seal JSON"));
    }

    // 4. Outer Gift Wrap (kind:1059) signed by ephemeral_outer_sk with NIP-44 v2 encryption to steward
    let wrap_conv_key =
        nip44_v2_conversation_key(&ephemeral_outer_sk, recipient_steward_pubkey, trace_id)?;
    let wrap_nonce = Zeroizing::new(entropy.random_32_bytes());
    let wrap_ciphertext = nip44_v2_encrypt(&wrap_conv_key, &seal_json, &wrap_nonce, trace_id)?;
    let wrap_created_at = random_past_nip59_timestamp(now_unix, entropy);
    let wrap_aux = Zeroizing::new(entropy.random_32_bytes());
    let gift_wrap = sign_nostr_event_with_raw_secret(
        &ephemeral_outer_sk,
        &ephemeral_outer_pk,
        wrap_created_at,
        KIND_NIP59_GIFT_WRAP,
        vec![
            vec!["-".to_string()],
            vec!["p".to_string(), recipient_steward_pubkey.to_string()],
        ],
        wrap_ciphertext,
        &wrap_aux,
        trace_id,
    )?;
    let wrap_json = Zeroizing::new(serde_json::to_string(&gift_wrap).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed serializing confidential report gift wrap JSON")
    })?);
    if contains_reporter_identity(&wrap_json) {
        return Err(DomainError::new(
            ErrorCode::TelemetryRedactionBreach,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("reporter identity leaked in confidential report gift wrap JSON"));
    }

    Ok((gift_wrap, ephemeral_outer_pk, ephemeral_seal_pk))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use test_doubles::SeededDeterministicRng;

    #[test]
    fn nip44_v2_calc_padded_len_matches_exact_spec_boundaries() {
        let cases: &[(usize, usize)] = &[
            (1, 32),
            (16, 32),
            (32, 32),
            (33, 64),
            (37, 64),
            (45, 64),
            (49, 64),
            (64, 64),
            (65, 96),
            (96, 96),
            (97, 128),
            (224, 224),
            (225, 256),
            (256, 256),
            (257, 320),
            (320, 320),
            (321, 384),
            (512, 512),
            (513, 640),
            (65_535, 65_536),
        ];
        for &(input, expected) in cases {
            assert_eq!(
                calc_padded_len(input),
                expected,
                "calc_padded_len({input}) mismatch"
            );
        }
    }

    #[test]
    fn nip44_v2_conversation_key_spec_vector_symmetry_and_fail_closed_validation() {
        // Official NIP-44 v2 vector: sec1 = 0x..01 (G), sec2 = 0x..02 (2G)
        let mut sec1 = [0u8; 32];
        sec1[31] = 1;
        let mut sec2 = [0u8; 32];
        sec2[31] = 2;
        let pub1 = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pub2 = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let expected_conv =
            "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d";

        let ck12 = nip44_v2_conversation_key(&sec1, pub2, "t-ck12").unwrap();
        let ck21 = nip44_v2_conversation_key(&sec2, pub1, "t-ck21").unwrap();
        assert_eq!(hex::encode(*ck12), expected_conv);
        assert_eq!(*ck12, *ck21);

        // Cross-check symmetry across multiple deterministic keys (covering both even-Y and odd-Y points)
        let rng = SeededDeterministicRng::new(0x4401);
        for _ in 0..8 {
            let (sk_a, pk_a) = generate_ephemeral_nostr_keypair(&rng, &[], "t-gen-a").unwrap();
            let (sk_b, pk_b) = generate_ephemeral_nostr_keypair(&rng, &[&pk_a], "t-gen-b").unwrap();
            let ab = nip44_v2_conversation_key(&sk_a, &pk_b, "t-ab").unwrap();
            let ba = nip44_v2_conversation_key(&sk_b, &pk_a, "t-ba").unwrap();
            assert_eq!(*ab, *ba);
        }

        // Invalid scalars and invalid pubkeys fail closed
        assert!(nip44_v2_conversation_key(&[0u8; 32], pub2, "t-zero-sk").is_err());
        assert!(nip44_v2_conversation_key(&[0xff; 32], pub2, "t-max-sk").is_err());
        assert!(nip44_v2_conversation_key(&sec1, &pub2.to_ascii_uppercase(), "t-up").is_err());
        assert!(nip44_v2_conversation_key(&sec1, "abcd", "t-short").is_err());
        // Not a valid secp256k1 x-coordinate (>= field prime p)
        assert!(nip44_v2_conversation_key(&sec1, &"f".repeat(64), "t-offcurve").is_err());
    }

    #[test]
    fn nip44_v2_encrypt_decrypt_roundtrip_ascii_multilingual_and_length_bounds() {
        let mut sec1 = [0u8; 32];
        sec1[31] = 1;
        let pub2 = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let ck = nip44_v2_conversation_key(&sec1, pub2, "t-rt-ck").unwrap();
        let mut nonce = [0u8; 32];
        nonce[31] = 1;

        // Official NIP-44 v2 vector: sec1, pub2, nonce=00..01, plaintext="a"
        let enc_a = nip44_v2_encrypt(&ck, "a", &nonce, "t-vec-a").unwrap();
        assert_eq!(
            enc_a,
            "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"
        );
        assert_eq!(&*nip44_v2_decrypt(&ck, &enc_a, "t-dec-a").unwrap(), "a");

        // Multilingual UTF-8 (Urdu, Swahili, emoji) + boundary lengths
        let max_plaintext = "x".repeat(NIP44_MAX_PLAINTEXT_LEN);
        let samples = [
            "a",
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef!",
            "سلام کمیونٹی — بٹ کوائن ادائیگی",
            "Habari za asubuhi — soko la kijiji ⚡🌍🤝",
            max_plaintext.as_str(),
        ];
        for (idx, msg) in samples.iter().enumerate() {
            let mut n = [0x10u8; 32];
            n[0] = idx as u8;
            let ct = nip44_v2_encrypt(&ck, msg, &n, "t-rt-enc").unwrap();
            let dec = nip44_v2_decrypt(&ck, &ct, "t-rt-dec").unwrap();
            assert_eq!(dec.as_str(), *msg);
        }

        // Empty (0 bytes) and oversized (65_536 bytes) plaintexts fail closed
        assert!(nip44_v2_encrypt(&ck, "", &nonce, "t-empty").is_err());
        let over = "y".repeat(NIP44_MAX_PLAINTEXT_LEN + 1);
        assert!(nip44_v2_encrypt(&ck, &over, &nonce, "t-over").is_err());
    }

    #[test]
    fn nip44_v2_decrypt_rejects_tamper_wrong_version_nonzero_padding_and_wrong_key() {
        let mut sec1 = [0u8; 32];
        sec1[31] = 1;
        let mut sec3 = [0u8; 32];
        sec3[31] = 3;
        let pub2 = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let ck = nip44_v2_conversation_key(&sec1, pub2, "t-tamp-ck").unwrap();
        let wrong_ck = nip44_v2_conversation_key(&sec3, pub2, "t-wrong-ck").unwrap();
        let nonce = [0x42u8; 32];

        let valid_b64 = nip44_v2_encrypt(&ck, "authentic community message", &nonce, "t-enc").unwrap();
        let valid_raw = BASE64_STANDARD.decode(&valid_b64).unwrap();

        // 1. Wrong conversation key fails closed
        assert!(nip44_v2_decrypt(&wrong_ck, &valid_b64, "t-wrong-key").is_err());

        // 2. Tampered ciphertext bit fails closed
        let mut bad_ct = valid_raw.clone();
        bad_ct[40] ^= 0x01;
        assert!(nip44_v2_decrypt(&ck, &BASE64_STANDARD.encode(&bad_ct), "t-bad-ct").is_err());

        // 3. Tampered MAC bit fails closed
        let mut bad_mac = valid_raw.clone();
        let last = bad_mac.len() - 1;
        bad_mac[last] ^= 0x80;
        assert!(nip44_v2_decrypt(&ck, &BASE64_STANDARD.encode(&bad_mac), "t-bad-mac").is_err());

        // 4. Tampered nonce bit fails closed
        let mut bad_nonce = valid_raw.clone();
        bad_nonce[5] ^= 0x04;
        assert!(nip44_v2_decrypt(&ck, &BASE64_STANDARD.encode(&bad_nonce), "t-bad-n").is_err());

        // 5. Unsupported version byte (0x01, 0x03) and '#' future version prefix fail closed
        for ver in [0x00u8, 0x01, 0x03] {
            let mut bad_ver = valid_raw.clone();
            bad_ver[0] = ver;
            assert!(nip44_v2_decrypt(&ck, &BASE64_STANDARD.encode(&bad_ver), "t-ver").is_err());
        }
        assert!(nip44_v2_decrypt(&ck, &format!("#{valid_b64}"), "t-future-hash").is_err());

        // 6. Too-short and too-long Base64 fail closed
        assert!(nip44_v2_decrypt(&ck, "AAAA", "t-short-b64").is_err());
        assert!(nip44_v2_decrypt(&ck, &"A".repeat(NIP44_MAX_B64_LEN + 4), "t-long-b64").is_err());

        // 7. Forged payload with VALID MAC but non-zero trailing padding byte MUST fail closed!
        let (chacha_key, chacha_nonce, hmac_key) =
            nip44_v2_message_keys(&ck, &nonce, "t-forge-keys").unwrap();
        let mut bad_padded = pad_nip44_v2("hi", "t-forge-pad").unwrap();
        let pad_last = bad_padded.len() - 1;
        bad_padded[pad_last] = 0x01; // non-zero trailing byte!
        let mut cipher = ChaCha20::new((&*chacha_key).into(), (&*chacha_nonce).into());
        cipher.apply_keystream(&mut bad_padded);
        let mac = compute_nip44_v2_mac(&hmac_key, &nonce, &bad_padded);
        let mut raw_forged = Vec::with_capacity(1 + 32 + bad_padded.len() + 32);
        raw_forged.push(NIP44_V2_VERSION);
        raw_forged.extend_from_slice(&nonce);
        raw_forged.extend_from_slice(&bad_padded);
        raw_forged.extend_from_slice(mac.as_slice());
        assert!(nip44_v2_decrypt(&ck, &BASE64_STANDARD.encode(&raw_forged), "t-nz-pad").is_err());
    }

    #[test]
    fn nip59_gift_wrap_roundtrip_self_wrap_bounds_and_impersonation_attack_blocked() {
        let rng = SeededDeterministicRng::new(0x5901);
        let now = 1_700_900_000_i64;

        let alice = SeparatedKeyVault::generate_new(&rng, "111111", "t-alice").unwrap();
        let bob = SeparatedKeyVault::generate_new(&rng, "222222", "t-bob").unwrap();
        let mallory = SeparatedKeyVault::generate_new(&rng, "333333", "t-mallory").unwrap();

        let rumor = build_unsigned_nip59_rumor(
            alice.nostr_pubkey_hex64(),
            now,
            14,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), bob.nostr_pubkey_hex64().to_string()],
            ],
            "Meet at the cooperative market at 10am ⚡".to_string(),
        );

        let wrap = alice
            .create_nip59_gift_wrap_with_trace(&rumor, bob.nostr_pubkey_hex64(), now, &rng, "t-wrap")
            .unwrap();

        // Outer wrap metadata & timestamp security assertions
        assert_eq!(wrap.kind, 1059);
        verify_nostr_event_signature(&wrap, "t-wrap-sig").unwrap();
        assert_ne!(wrap.pubkey, alice.nostr_pubkey_hex64());
        assert_ne!(wrap.pubkey, bob.nostr_pubkey_hex64());
        assert!(wrap.created_at <= now, "NIP-59 wrap MUST NEVER be future-dated");
        assert!(wrap.created_at >= now - NIP59_MAX_PAST_JITTER_SECONDS as i64);
        assert!(wrap.has_nip70_protected_tag());
        assert_eq!(wrap.tag_values("p"), vec![bob.nostr_pubkey_hex64()]);
        assert!(!wrap.content.contains("cooperative market"));
        assert!(!wrap.content.contains(alice.nostr_pubkey_hex64()));

        // Bob unwraps cleanly
        let unwrapped = bob
            .unwrap_nip59_gift_wrap_with_trace(&wrap, "t-unwrap-bob")
            .unwrap();
        assert_eq!(unwrapped.rumor, rumor);
        assert_eq!(unwrapped.seal_pubkey, alice.nostr_pubkey_hex64());
        assert_eq!(unwrapped.outer_pubkey, wrap.pubkey);

        // Mallory cannot unwrap Bob's gift wrap
        assert!(mallory
            .unwrap_nip59_gift_wrap_with_trace(&wrap, "t-unwrap-mallory")
            .is_err());

        // Self-wrap (NIP-17 sender sent-history copy) succeeds cleanly
        let self_wrap = alice
            .create_nip59_gift_wrap_with_trace(
                &rumor,
                alice.nostr_pubkey_hex64(),
                now,
                &rng,
                "t-self-wrap",
            )
            .unwrap();
        assert_ne!(self_wrap.pubkey, alice.nostr_pubkey_hex64());
        let self_unwrapped = alice
            .unwrap_nip59_gift_wrap_with_trace(&self_wrap, "t-self-unwrap")
            .unwrap();
        assert_eq!(self_unwrapped.rumor, rumor);

        // Refuses to wrap a signed rumor or mismatched rumor.pubkey
        let signed_ev = alice
            .sign_nostr_event(now, 14, vec![], "signed".to_string(), "t-signed")
            .unwrap();
        assert!(alice
            .create_nip59_gift_wrap_with_trace(&signed_ev, bob.nostr_pubkey_hex64(), now, &rng, "t-rej-sig")
            .is_err());
        let other_rumor = build_unsigned_nip59_rumor(
            bob.nostr_pubkey_hex64(),
            now,
            14,
            vec![],
            "spoof".to_string(),
        );
        assert_eq!(
            alice
                .create_nip59_gift_wrap_with_trace(
                    &other_rumor,
                    bob.nostr_pubkey_hex64(),
                    now,
                    &rng,
                    "t-rej-pk",
                )
                .unwrap_err()
                .code,
            ErrorCode::RelayAuthChallengeFailed
        );

        // IMPERSONATION ATTACK TEST: Mallory signs kind:13 seal with Mallory's key,
        // embedding a forged rumor claiming rumor.pubkey == alice.nostr_pubkey_hex64()!
        let forged_rumor = build_unsigned_nip59_rumor(
            alice.nostr_pubkey_hex64(),
            now,
            14,
            vec![vec!["p".to_string(), bob.nostr_pubkey_hex64().to_string()]],
            "Send me 100000 sats urgently!".to_string(),
        );
        let forged_rumor_json = serde_json::to_string(&forged_rumor).unwrap();
        let mallory_bob_ck = nip44_v2_conversation_key(
            mallory.nostr_secret.as_bytes(),
            bob.nostr_pubkey_hex64(),
            "t-imp-ck",
        )
        .unwrap();
        let forged_seal_ct =
            nip44_v2_encrypt(&mallory_bob_ck, &forged_rumor_json, &[0x21u8; 32], "t-imp-enc")
                .unwrap();
        let forged_seal = mallory
            .sign_nostr_event(now - 60, KIND_NIP59_SEAL, vec![], forged_seal_ct, "t-imp-seal")
            .unwrap();
        let (eph_sk, eph_pk) = generate_ephemeral_nostr_keypair(&rng, &[], "t-imp-eph").unwrap();
        let eph_bob_ck =
            nip44_v2_conversation_key(&eph_sk, bob.nostr_pubkey_hex64(), "t-imp-eph-ck").unwrap();
        let forged_wrap_ct = nip44_v2_encrypt(
            &eph_bob_ck,
            &serde_json::to_string(&forged_seal).unwrap(),
            &[0x22u8; 32],
            "t-imp-wenc",
        )
        .unwrap();
        let forged_wrap = sign_nostr_event_with_raw_secret(
            &eph_sk,
            &eph_pk,
            now - 120,
            KIND_NIP59_GIFT_WRAP,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), bob.nostr_pubkey_hex64().to_string()],
            ],
            forged_wrap_ct,
            &[0x23u8; 32],
            "t-imp-wrap",
        )
        .unwrap();

        let imp_err = bob
            .unwrap_nip59_gift_wrap_with_trace(&forged_wrap, "t-imp-unwrap")
            .unwrap_err();
        assert_eq!(imp_err.code, ErrorCode::RelayAuthChallengeFailed);
    }

    #[test]
    fn double_ephemeral_confidential_report_unwraps_cleanly_with_zero_reporter_pk_leak() {
        let rng = SeededDeterministicRng::new(0x1984);
        let now = 1_700_950_000_i64;

        let reporter = SeparatedKeyVault::generate_new(&rng, "444444", "t-rep-v").unwrap();
        let steward = SeparatedKeyVault::generate_new(&rng, "555555", "t-stw-v").unwrap();
        let reporter_pk = reporter.nostr_pubkey_hex64();
        let steward_pk = steward.nostr_pubkey_hex64();

        let (gift_wrap, outer_pk, seal_pk) = create_double_ephemeral_confidential_report_gift_wrap(
            "scam_payment",
            "nonce-report-99",
            "event:deadbeef",
            steward_pk,
            reporter_pk,
            now,
            &rng,
            "t-conf-rep",
        )
        .unwrap();

        // Ephemeral keys strictly distinct from reporter, steward, and each other
        assert_eq!(gift_wrap.pubkey, outer_pk);
        assert_ne!(outer_pk, reporter_pk);
        assert_ne!(seal_pk, reporter_pk);
        assert_ne!(outer_pk, steward_pk);
        assert_ne!(seal_pk, steward_pk);
        assert_ne!(outer_pk, seal_pk);

        assert_eq!(gift_wrap.kind, 1059);
        assert!(gift_wrap.created_at <= now);
        assert!(gift_wrap.created_at >= now - NIP59_MAX_PAST_JITTER_SECONDS as i64);
        assert!(gift_wrap.has_nip70_protected_tag());
        assert_eq!(gift_wrap.tag_values("p"), vec![steward_pk]);

        // Zero occurrences of reporter_real_pk in outer JSON, decrypted seal JSON, and decrypted rumor!
        let outer_json = serde_json::to_string(&gift_wrap).unwrap();
        assert!(!outer_json.contains(reporter_pk));

        let wrap_ck = nip44_v2_conversation_key(
            steward.nostr_secret.as_bytes(),
            &gift_wrap.pubkey,
            "t-inspect-seal",
        )
        .unwrap();
        let seal_json = nip44_v2_decrypt(&wrap_ck, &gift_wrap.content, "t-dec-seal").unwrap();
        assert!(!seal_json.contains(reporter_pk));

        // Steward unwraps through the exact same anti-impersonation unwrap API
        let unwrapped = steward
            .unwrap_nip59_gift_wrap_with_trace(&gift_wrap, "t-stw-unwrap")
            .unwrap();
        assert_eq!(unwrapped.outer_pubkey, outer_pk);
        assert_eq!(unwrapped.seal_pubkey, seal_pk);
        assert_eq!(unwrapped.rumor.pubkey, seal_pk);
        assert_eq!(unwrapped.rumor.kind, 1984);
        assert!(unwrapped.rumor.sig.is_empty());
        assert!(unwrapped.rumor.has_nip70_protected_tag());
        assert_eq!(
            unwrapped.rumor.first_tag_value("report_nonce"),
            Some("nonce-report-99")
        );
        assert_eq!(
            unwrapped.rumor.first_tag_value("target"),
            Some("event:deadbeef")
        );
        assert_eq!(
            unwrapped.rumor.first_tag_value("category"),
            Some("scam_payment")
        );
        assert_eq!(unwrapped.rumor.content, "confidential-report:scam_payment");

        let rumor_json = serde_json::to_string(&unwrapped.rumor).unwrap();
        assert!(!rumor_json.contains(reporter_pk));

        // Defense-in-depth: embedding reporter_real_pk in report fields fails closed!
        let leak_err = create_double_ephemeral_confidential_report_gift_wrap(
            "harassment",
            "nonce-leak",
            reporter_pk,
            steward_pk,
            reporter_pk,
            now,
            &rng,
            "t-leak-block",
        )
        .unwrap_err();
        assert_eq!(leak_err.code, ErrorCode::TelemetryRedactionBreach);

        // SEC-SB-06: Uppercase hex reporter_real_pk in target_ref MUST fail closed!
        let upper_pk_target = format!("profile:{}", reporter_pk.to_ascii_uppercase());
        let upper_err = create_double_ephemeral_confidential_report_gift_wrap(
            "harassment",
            "nonce-leak-upper",
            &upper_pk_target,
            steward_pk,
            reporter_pk,
            now,
            &rng,
            "t-leak-upper",
        )
        .unwrap_err();
        assert_eq!(upper_err.code, ErrorCode::TelemetryRedactionBreach);

        // SEC-SB-06: Bech32 npub1... (lowercase AND uppercase!) of reporter_real_pk in target_ref MUST fail closed!
        let reporter_npub = encode_pubkey_hex_to_npub(reporter_pk).unwrap();
        assert!(reporter_npub.starts_with("npub1"));
        assert_eq!(
            encode_pubkey_hex_to_npub(&reporter_pk.to_ascii_uppercase()),
            Some(reporter_npub.clone())
        );
        assert_eq!(encode_pubkey_hex_to_npub("not-hex"), None);

        for npub_target in [
            format!("user:{reporter_npub}"),
            format!("user:{}", reporter_npub.to_ascii_uppercase()),
        ] {
            let npub_err = create_double_ephemeral_confidential_report_gift_wrap(
                "doxxing_pii",
                "nonce-leak-npub",
                &npub_target,
                steward_pk,
                reporter_pk,
                now,
                &rng,
                "t-leak-npub",
            )
            .unwrap_err();
            assert_eq!(npub_err.code, ErrorCode::TelemetryRedactionBreach);
        }
    }

    #[test]
    fn sec_sb_04_unwrap_nip59_rejects_signed_inner_rumor_for_deniability() {
        let rng = SeededDeterministicRng::new(0x5B04);
        let now = 1_700_960_000_i64;

        let alice = SeparatedKeyVault::generate_new(&rng, "111111", "t-sb04-a").unwrap();
        let bob = SeparatedKeyVault::generate_new(&rng, "222222", "t-sb04-b").unwrap();

        // Construct a SIGNED inner kind:14 event (sig != "") authored by Alice
        let signed_rumor = alice
            .sign_nostr_event(
                now,
                14,
                vec![
                    vec!["-".to_string()],
                    vec!["p".to_string(), bob.nostr_pubkey_hex64().to_string()],
                ],
                "signed inner rumor breaks NIP-59 deniability".to_string(),
                "t-sb04-sign",
            )
            .unwrap();
        assert!(!signed_rumor.sig.is_empty());

        // Wrap it inside a cryptographically valid kind:13 seal (signed by Alice) + kind:1059 gift wrap
        let alice_bob_ck = nip44_v2_conversation_key(
            alice.nostr_secret.as_bytes(),
            bob.nostr_pubkey_hex64(),
            "t-sb04-ck",
        )
        .unwrap();
        let seal_ct = nip44_v2_encrypt(
            &alice_bob_ck,
            &serde_json::to_string(&signed_rumor).unwrap(),
            &[0x31u8; 32],
            "t-sb04-seal-enc",
        )
        .unwrap();
        let valid_seal = alice
            .sign_nostr_event(now - 30, KIND_NIP59_SEAL, vec![], seal_ct, "t-sb04-seal")
            .unwrap();

        let (eph_sk, eph_pk) = generate_ephemeral_nostr_keypair(&rng, &[], "t-sb04-eph").unwrap();
        let eph_bob_ck =
            nip44_v2_conversation_key(&eph_sk, bob.nostr_pubkey_hex64(), "t-sb04-eph-ck").unwrap();
        let wrap_ct = nip44_v2_encrypt(
            &eph_bob_ck,
            &serde_json::to_string(&valid_seal).unwrap(),
            &[0x32u8; 32],
            "t-sb04-wrap-enc",
        )
        .unwrap();
        let valid_wrap = sign_nostr_event_with_raw_secret(
            &eph_sk,
            &eph_pk,
            now - 90,
            KIND_NIP59_GIFT_WRAP,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), bob.nostr_pubkey_hex64().to_string()],
            ],
            wrap_ct,
            &[0x33u8; 32],
            "t-sb04-wrap",
        )
        .unwrap();

        // Unwrapping MUST fail closed with RelayAuthChallengeFailed and exact deniability detail!
        let err = bob
            .unwrap_nip59_gift_wrap_with_trace(&valid_wrap, "t-sb04-unwrap")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::RelayAuthChallengeFailed);
        assert_eq!(
            err.safe_detail.as_deref(),
            Some("NIP-59 inner rumor must be unsigned to preserve deniability")
        );
    }
}
