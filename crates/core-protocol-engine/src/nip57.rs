//! Tier-1 Zero-I/O `NIP-57` Zap Request (`kind: 9734`), Hardened Pure-Rust Bech32 Mainnet BOLT11
//! Decoder & 7-Point `kind: 9735` Zap Receipt Verifier (`SEC-P4S5-01`, `SEC-P4S5-02`, `SEC-P4S5-03`).

use crate::{
    classroom::reject_raw_html_or_script,
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    nip42::canonicalize_wss_relay_url,
    ssrf::is_valid_public_fqdn,
};
use core_types::{BitcoinNetwork, DomainError, ErrorCode, NostrEventEnvelope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MODULE_BOUNDARY: &str = "core-protocol-engine::nip57";

pub const KIND_ZAP_REQUEST: u16 = 9734;
pub const KIND_ZAP_RECEIPT: u16 = 9735;
pub const MAX_ZAP_COMMENT_CHARS: usize = 140;
pub const MAX_PUBLIC_ZAP_RELAYS: usize = 8;
pub const MAX_BOLT11_AMOUNT_SATS: u64 = 100_000_000;
pub const DEFAULT_BOLT11_EXPIRY_SECONDS: u64 = 3_600;
const MAX_BOLT11_LEN: usize = 2_048;

/// Positive allowlist of community Nostr event kinds permitted to receive `NIP-57` Zaps (`SEC-P4S5-01`).
/// Explicitly excludes `1059` (DMs/reports/homework), `13534` (`NIP-43`), `30024` (drafts),
/// `30078` (`NIP-78`), `39000..=39003` (`NIP-29` governance), `9734`, and `9735`.
pub const ZAPPABLE_EVENT_KINDS: &[u16] = &[0, 1, 11, 1111, 30023, 30402, 31922, 31923];

/// Addressable (`a`-tag) subset of [`ZAPPABLE_EVENT_KINDS`].
pub const ZAPPABLE_ADDRESSABLE_KINDS: &[u16] = &[30023, 30402, 31922, 31923];

#[must_use]
pub const fn is_zappable_kind(kind: u16) -> bool {
    matches!(kind, 0 | 1 | 11 | 1111 | 30023 | 30402 | 31922 | 31923)
}

#[must_use]
pub const fn is_zappable_addressable_kind(kind: u16) -> bool {
    matches!(kind, 30023 | 30402 | 31922 | 31923)
}

/// Parses a canonical NIP-01 addressable coordinate `<kind>:<64hex_pubkey>:<non_empty_d_slug>`.
#[must_use]
pub fn parse_addressable_coord(coord: &str) -> Option<(u16, &str, &str)> {
    let (kind_str, rest) = coord.split_once(':')?;
    let (pk, d_slug) = rest.split_once(':')?;
    let kind = kind_str.parse::<u16>().ok()?;
    if !is_canonical_hex64(pk) || d_slug.is_empty() {
        return None;
    }
    Some((kind, pk, d_slug))
}

/// Parsed mainnet BOLT11 invoice fields required by the `NIP-57` verifier (`SEC-P4S5-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedBolt11ForNip57 {
    pub amount_msat: Option<u64>,
    pub timestamp_unix: u64,
    pub expiry_seconds: u64,
    pub payment_hash_hex: String,
    pub description_hash_hex: String,
}

impl ParsedBolt11ForNip57 {
    /// Checks invoice expiration strictly against an injected `ClockPort` timestamp (`SEC-P3-05`).
    #[must_use]
    pub fn is_expired_at(&self, clock_now_unix: i64) -> bool {
        if clock_now_unix < 0 {
            return true;
        }
        let expires_at = self.timestamp_unix.saturating_add(self.expiry_seconds);
        (clock_now_unix as u64) >= expires_at
    }
}

/// Cryptographically verified `NIP-57` Zap Receipt summary returned by [`verify_local_zap_receipt_envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedZapReceipt {
    pub payment_hash_hex: String,
    pub amount_msat: u64,
    pub sender_pubkey: String,
    pub recipient_pubkey: String,
    pub target_event_id: Option<String>,
    pub target_address: Option<String>,
}

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

pub(crate) fn bech32_char_to_fe5(b: u8) -> Option<u8> {
    BECH32_CHARSET
        .iter()
        .position(|&c| c == b)
        .and_then(|pos| u8::try_from(pos).ok())
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let bytes = hrp.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 2 + 1);
    for &b in bytes {
        out.push(b >> 5);
    }
    out.push(0);
    for &b in bytes {
        out.push(b & 31);
    }
    out
}

pub(crate) fn bech32_verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    bech32_polymod(&values) == 1
}

fn bech32_create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ 1;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((polymod >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

fn convert_5bit_to_bytes_exact(data: &[u8], expected_bytes: usize) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(expected_bytes);
    for &v in data {
        if v >= 32 {
            return None;
        }
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return None;
    }
    if out.len() != expected_bytes {
        return None;
    }
    Some(out)
}

fn convert_bytes_to_5bit_padded(bytes: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

pub(crate) fn decode_bech32_lnurl_utf8(raw: &str) -> Option<String> {
    if raw.len() < 12 || raw.len() > MAX_BOLT11_LEN || !raw.is_ascii() || !is_uniform_ascii_case(raw)
    {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let (hrp, data_part) = lower.rsplit_once('1')?;
    if hrp != "lnurl" || data_part.len() < 7 {
        return None;
    }
    let mut data_fe5 = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        data_fe5.push(bech32_char_to_fe5(b)?);
    }
    if !bech32_verify_checksum(hrp, &data_fe5) {
        return None;
    }
    let payload = &data_fe5[..data_fe5.len() - 6];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((payload.len() * 5) / 8);
    for &v in payload {
        if v >= 32 {
            return None;
        }
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return None;
    }
    String::from_utf8(out).ok()
}

pub(crate) fn is_uniform_ascii_case(s: &str) -> bool {
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    !(has_upper && has_lower)
}

pub(crate) fn parse_bolt11_amount_msat(amount_str: &str) -> Option<Option<u64>> {
    if amount_str.is_empty() {
        return Some(None);
    }
    let bytes = amount_str.as_bytes();
    let last = *bytes.last()?;
    let (digits_part, mult_opt) = if matches!(last, b'm' | b'u' | b'n' | b'p') {
        (&amount_str[..amount_str.len() - 1], Some(last))
    } else {
        (amount_str, None)
    };
    if digits_part.is_empty()
        || digits_part.starts_with('0')
        || !digits_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let raw_val: u128 = digits_part.parse::<u128>().ok()?;
    let msat_u128 = match mult_opt {
        None => raw_val.checked_mul(100_000_000_000)?,
        Some(b'm') => raw_val.checked_mul(100_000_000)?,
        Some(b'u') => raw_val.checked_mul(100_000)?,
        Some(b'n') => raw_val.checked_mul(100)?,
        Some(b'p') => {
            if raw_val % 10 != 0 {
                return None;
            }
            raw_val / 10
        }
        Some(_) => return None,
    };
    let msat = u64::try_from(msat_u128).ok()?;
    Some(Some(msat))
}

/// Pure-Rust BOLT11 invoice decoder for `NIP-57` (`SEC-P4S5-02`, `SEC-FC-13`):
/// verifies uniform ASCII case, full Bech32 checksum, network-pinned HRP (`lnbc` strictly on
/// `BitcoinNetwork::Mainnet`, `lnbcrt` strictly on `BitcoinNetwork::Regtest`) + `amount_msat`,
/// 35-bit timestamp + `x` expiry, and exact single-occurrence `p` (`payment_hash`, 32B) and
/// `h` (`description_hash`, 32B) tagged fields!
pub fn parse_bolt11_for_nip57_for_network(
    raw: &str,
    network: BitcoinNetwork,
    trace_id: &str,
) -> Result<ParsedBolt11ForNip57, DomainError> {
    let malformed = |detail: &'static str| {
        DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail(detail)
    };

    if raw.is_empty()
        || raw.len() > MAX_BOLT11_LEN
        || !raw.is_ascii()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !is_uniform_ascii_case(raw)
    {
        return Err(malformed("BOLT11 failed case, length, or ASCII hygiene check"));
    }

    let lower = raw.to_ascii_lowercase();
    let Some((hrp, data_part)) = lower.rsplit_once('1') else {
        return Err(malformed("BOLT11 missing Bech32 separator '1'"));
    };

    let amount_part = match network {
        BitcoinNetwork::Mainnet => {
            if hrp.starts_with("lnbcrt") {
                return Err(malformed("BOLT11 regtest lnbcrt HRP rejected on mainnet"));
            }
            hrp.strip_prefix("lnbc")
                .ok_or_else(|| malformed("BOLT11 must use mainnet lnbc HRP"))?
        }
        BitcoinNetwork::Regtest => hrp
            .strip_prefix("lnbcrt")
            .ok_or_else(|| malformed("BOLT11 must use regtest lnbcrt HRP"))?,
        BitcoinNetwork::Testnet | BitcoinNetwork::Signet => {
            return Err(malformed(
                "unsupported Bitcoin network for NIP-57 BOLT11 (only mainnet or regtest allowed)",
            ));
        }
    };

    let amount_msat = parse_bolt11_amount_msat(amount_part)
        .ok_or_else(|| malformed("BOLT11 invalid amount specification"))?;

    // Minimum data: 7 (timestamp) + 104 (65B sig) + 6 (checksum) = 117 5-bit chars
    if data_part.len() < 117 {
        return Err(malformed("BOLT11 payload shorter than minimum timestamp+sig+checksum"));
    }

    let mut data_fe5 = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        data_fe5.push(bech32_char_to_fe5(b).ok_or_else(|| malformed("invalid Bech32 char in BOLT11"))?);
    }

    if !bech32_verify_checksum(hrp, &data_fe5) {
        return Err(malformed("BOLT11 Bech32 checksum verification failed"));
    }

    let payload_end = data_fe5.len() - 6 - 104;
    let payload = &data_fe5[..payload_end];
    if payload.len() < 7 {
        return Err(malformed("BOLT11 missing timestamp"));
    }

    let mut timestamp_unix: u64 = 0;
    for &v in &payload[..7] {
        timestamp_unix = (timestamp_unix << 5) | u64::from(v);
    }

    let fields = &payload[7..];
    let mut idx = 0usize;
    let mut payment_hash_hex: Option<String> = None;
    let mut description_hash_hex: Option<String> = None;
    let mut expiry_seconds: Option<u64> = None;

    while idx < fields.len() {
        if idx + 3 > fields.len() {
            return Err(malformed("BOLT11 truncated tagged field header"));
        }
        let tag = fields[idx];
        let data_len = (usize::from(fields[idx + 1]) << 5) | usize::from(fields[idx + 2]);
        idx += 3;
        if idx + data_len > fields.len() {
            return Err(malformed("BOLT11 truncated tagged field body"));
        }
        let body = &fields[idx..idx + data_len];
        idx += data_len;

        match tag {
            // 'p' = 1 (payment_hash: 32 bytes = 52 fe5)
            1 => {
                if payment_hash_hex.is_some() || data_len != 52 {
                    return Err(malformed("BOLT11 duplicate or invalid 'p' payment_hash tag"));
                }
                let bytes = convert_5bit_to_bytes_exact(body, 32)
                    .ok_or_else(|| malformed("BOLT11 invalid 'p' 5-to-8 bit encoding"))?;
                payment_hash_hex = Some(hex::encode(bytes));
            }
            // 'h' = 23 (description_hash: 32 bytes = 52 fe5)
            23 => {
                if description_hash_hex.is_some() || data_len != 52 {
                    return Err(malformed("BOLT11 duplicate or invalid 'h' description_hash tag"));
                }
                let bytes = convert_5bit_to_bytes_exact(body, 32)
                    .ok_or_else(|| malformed("BOLT11 invalid 'h' 5-to-8 bit encoding"))?;
                description_hash_hex = Some(hex::encode(bytes));
            }
            // 'x' = 6 (expiry seconds)
            6 => {
                if expiry_seconds.is_some() || body.is_empty() || body.len() > 12 {
                    return Err(malformed("BOLT11 duplicate or invalid 'x' expiry tag"));
                }
                let mut exp: u64 = 0;
                for &v in body {
                    exp = exp
                        .checked_shl(5)
                        .and_then(|shifted| shifted.checked_add(u64::from(v)))
                        .ok_or_else(|| malformed("BOLT11 expiry overflow"))?;
                }
                expiry_seconds = Some(exp);
            }
            _ => {}
        }
    }

    let payment_hash_hex =
        payment_hash_hex.ok_or_else(|| malformed("BOLT11 missing required 'p' payment_hash"))?;
    let description_hash_hex = description_hash_hex
        .ok_or_else(|| malformed("BOLT11 missing required 'h' description_hash"))?;

    Ok(ParsedBolt11ForNip57 {
        amount_msat,
        timestamp_unix,
        expiry_seconds: expiry_seconds.unwrap_or(DEFAULT_BOLT11_EXPIRY_SECONDS),
        payment_hash_hex,
        description_hash_hex,
    })
}

/// Pure-Rust BOLT11 mainnet invoice decoder for `NIP-57` (`SEC-P4S5-02`).
/// Strictly enforces `BitcoinNetwork::Mainnet` (`lnbc` HRP); use
/// [`parse_bolt11_for_nip57_for_network`] for explicit Regtest support (`SEC-FC-13`).
pub fn parse_bolt11_for_nip57(
    raw: &str,
    trace_id: &str,
) -> Result<ParsedBolt11ForNip57, DomainError> {
    parse_bolt11_for_nip57_for_network(raw, BitcoinNetwork::Mainnet, trace_id)
}

/// Network-aware Bech32 BOLT11 invoice validator for POS display & payment amount binding
/// (`SEC-P4S6-SPEC-05`, `SEC-FC-01`): accepts strictly `lnbc` on `Mainnet` or `lnbcrt` on `Regtest`.
pub fn validate_bolt11_amount_sats_for_network(
    raw_invoice: &str,
    expected_sats: u64,
    network: BitcoinNetwork,
    trace_id: &str,
) -> Result<u64, DomainError> {
    let malformed = |detail: &'static str| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail(detail)
    };

    if expected_sats == 0 || expected_sats > MAX_BOLT11_AMOUNT_SATS {
        return Err(malformed(
            "expected_sats must be within 1..=100_000_000 sats",
        ));
    }
    if raw_invoice.len() < 20
        || raw_invoice.len() > MAX_BOLT11_LEN
        || !raw_invoice.is_ascii()
        || raw_invoice.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !is_uniform_ascii_case(raw_invoice)
    {
        return Err(malformed(
            "BOLT11 failed length, ASCII hygiene, or uniform-case check",
        ));
    }

    let lower = raw_invoice.to_ascii_lowercase();
    let Some((hrp, data_part)) = lower.rsplit_once('1') else {
        return Err(malformed("BOLT11 missing Bech32 separator '1'"));
    };

    let amount_part = match network {
        BitcoinNetwork::Mainnet => {
            if hrp.starts_with("lnbcrt") {
                return Err(malformed(
                    "BOLT11 must use Bitcoin mainnet lnbc HRP (testnet/regtest rejected)",
                ));
            }
            hrp.strip_prefix("lnbc").ok_or_else(|| {
                malformed("BOLT11 must use Bitcoin mainnet lnbc HRP (testnet/regtest rejected)")
            })?
        }
        BitcoinNetwork::Regtest => hrp.strip_prefix("lnbcrt").ok_or_else(|| {
            malformed("BOLT11 must use Bitcoin regtest lnbcrt HRP (mainnet/testnet rejected)")
        })?,
        BitcoinNetwork::Testnet | BitcoinNetwork::Signet => {
            return Err(malformed(
                "unsupported Bitcoin network for BOLT11 amount verification",
            ));
        }
    };

    if amount_part.is_empty() {
        return Err(malformed(
            "amountless BOLT11 invoice rejected where explicit sats amount is required",
        ));
    }

    // Minimum data: 6 payload chars + 6 checksum chars = 12 Bech32 data chars
    if data_part.len() < 12 {
        return Err(malformed("BOLT11 data payload shorter than minimum length"));
    }

    let mut data_fe5 = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        data_fe5.push(
            bech32_char_to_fe5(b).ok_or_else(|| malformed("invalid Bech32 character in BOLT11"))?,
        );
    }

    if !bech32_verify_checksum(hrp, &data_fe5) {
        return Err(malformed("BOLT11 BIP-173 Bech32 checksum verification failed"));
    }

    let Some(Some(amount_msat)) = parse_bolt11_amount_msat(amount_part) else {
        return Err(malformed("BOLT11 invalid HRP amount specification"));
    };
    if amount_msat < 1_000 || amount_msat % 1_000 != 0 {
        return Err(malformed(
            "BOLT11 sub-satoshi millisatoshi amount rejected (whole satoshis required)",
        ));
    }

    let decoded_sats = amount_msat / 1_000;
    if decoded_sats == 0 || decoded_sats > MAX_BOLT11_AMOUNT_SATS {
        return Err(malformed(
            "BOLT11 decoded satoshis outside 1..=100_000_000 sats bounds",
        ));
    }

    if decoded_sats != expected_sats {
        return Err(DomainError::new(
            ErrorCode::WalletPaymentTargetMismatch,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("BOLT11 decoded amount_sats disagrees with expected_sats"));
    }

    Ok(decoded_sats)
}

/// Validates a mainnet Bech32 BOLT11 invoice for POS display & payment amount binding (`SEC-P4S6-SPEC-05`):
/// enforces uniform ASCII case, length `20..=2048`, full BIP-173 Bech32 checksum, mainnet `lnbc`
/// HRP, non-amountless whole-satoshi amount (`1..=100_000_000` sats), and exact equality
/// `decoded_sats == expected_sats`.
///
/// Hard-rejects `lntb`, `lnbcrt`, amountless `lnbc1...`, sub-satoshi msat, bad Bech32 checksums
/// (`WalletInvoiceMalformed`), and amount mismatches (`WalletPaymentTargetMismatch`).
pub fn validate_mainnet_bolt11_amount_sats(
    raw_invoice: &str,
    expected_sats: u64,
    trace_id: &str,
) -> Result<u64, DomainError> {
    validate_bolt11_amount_sats_for_network(raw_invoice, expected_sats, BitcoinNetwork::Mainnet, trace_id)
}

/// Deterministic Bech32 BOLT11 encoder for `Mainnet` (`lnbc`) or `Regtest` (`lnbcrt`) producing
/// genuine spec-compliant invoices carrying `amount_msat`, `timestamp_unix`, `p` (`payment_hash`),
/// `h` (`description_hash`), `x` (`expiry`), 65-byte signature payload, and valid BIP-173 checksum.
#[must_use]
pub fn encode_deterministic_bolt11_for_nip57_for_network(
    network: BitcoinNetwork,
    amount_msat: Option<u64>,
    timestamp_unix: u64,
    expiry_seconds: u64,
    payment_hash: &[u8; 32],
    description_hash: &[u8; 32],
    sig_bytes: &[u8; 65],
) -> String {
    let prefix = match network {
        BitcoinNetwork::Regtest => "lnbcrt",
        BitcoinNetwork::Testnet => "lntb",
        BitcoinNetwork::Signet => "lntbs",
        BitcoinNetwork::Mainnet => "lnbc",
    };
    let hrp = match amount_msat {
        None => prefix.to_string(),
        Some(msat) if msat % 100 == 0 && msat > 0 => format!("{prefix}{}n", msat / 100),
        Some(msat) => format!("{prefix}{}p", msat.saturating_mul(10)),
    };

    let mut data = Vec::with_capacity(256);
    // 7 x 5-bit big-endian timestamp
    for shift in (0..7).rev() {
        data.push(((timestamp_unix >> (shift * 5)) & 31) as u8);
    }

    // Tag 'p' (1): 52 fe5
    let p_fe5 = convert_bytes_to_5bit_padded(payment_hash);
    debug_assert_eq!(p_fe5.len(), 52);
    data.push(1);
    data.push((p_fe5.len() >> 5) as u8);
    data.push((p_fe5.len() & 31) as u8);
    data.extend_from_slice(&p_fe5);

    // Tag 'h' (23): 52 fe5
    let h_fe5 = convert_bytes_to_5bit_padded(description_hash);
    debug_assert_eq!(h_fe5.len(), 52);
    data.push(23);
    data.push((h_fe5.len() >> 5) as u8);
    data.push((h_fe5.len() & 31) as u8);
    data.extend_from_slice(&h_fe5);

    // Tag 'x' (6): expiry seconds
    let mut exp_fe5 = Vec::new();
    let mut rem = expiry_seconds;
    if rem == 0 {
        exp_fe5.push(0);
    } else {
        while rem > 0 {
            exp_fe5.push((rem & 31) as u8);
            rem >>= 5;
        }
        exp_fe5.reverse();
    }
    data.push(6);
    data.push((exp_fe5.len() >> 5) as u8);
    data.push((exp_fe5.len() & 31) as u8);
    data.extend_from_slice(&exp_fe5);

    // 65-byte signature = 104 fe5
    let sig_fe5 = convert_bytes_to_5bit_padded(sig_bytes);
    debug_assert_eq!(sig_fe5.len(), 104);
    data.extend_from_slice(&sig_fe5);

    let checksum = bech32_create_checksum(&hrp, &data);
    data.extend_from_slice(&checksum);

    let mut out = String::with_capacity(hrp.len() + 1 + data.len());
    out.push_str(&hrp);
    out.push('1');
    for v in data {
        out.push(BECH32_CHARSET[usize::from(v)] as char);
    }
    out
}

/// Deterministic mainnet Bech32 BOLT11 encoder producing genuine spec-compliant invoices carrying
/// `amount_msat`, `timestamp_unix`, `p` (`payment_hash`), `h` (`description_hash`), `x` (`expiry`),
/// 65-byte signature payload, and valid BIP-173 Bech32 checksum (for offline Spark adapter & tests).
#[must_use]
pub fn encode_deterministic_bolt11_for_nip57(
    amount_msat: Option<u64>,
    timestamp_unix: u64,
    expiry_seconds: u64,
    payment_hash: &[u8; 32],
    description_hash: &[u8; 32],
    sig_bytes: &[u8; 65],
) -> String {
    encode_deterministic_bolt11_for_nip57_for_network(
        BitcoinNetwork::Mainnet,
        amount_msat,
        timestamp_unix,
        expiry_seconds,
        payment_hash,
        description_hash,
        sig_bytes,
    )
}

/// Validates a `LocalCommunity` `NIP-57` Zap Request (`kind: 9734`) against `NEG-01` & `SEC-P4S5-02`:
/// - `req.kind == 9734` and mandatory `NIP-70` `["-"]` tag
/// - **Exact single 2-element** `["relays", canonical_community_wss]` (`t.len() == 2`, zero other
///   `relays` tags, scanning ALL `tag.iter().skip(1)` elements!)
/// - Zero `h`, `d`, or `cohort` tags; `p` == 1; `e`/`a`/`P`/`amount` cardinality `<= 1`
/// - Content HTML/BiDi/control-char/Zero-GPS hygiene (`<= 140` chars), forced empty when
///   `is_restricted_channel && is_external_lnurl`.
pub fn validate_local_zap_request_9734(
    req: &NostrEventEnvelope,
    canonical_community_wss: &str,
    is_restricted_channel: bool,
    is_external_lnurl: bool,
    trace_id: &str,
) -> Result<(), DomainError> {
    if req.kind != KIND_ZAP_REQUEST {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("expected kind:9734 zap request"),
        );
    }

    if !req.has_nip70_protected_tag() {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LocalCommunity kind:9734 must carry NIP-70 ['-'] tag"),
        );
    }

    let expected_wss = canonicalize_wss_relay_url(canonical_community_wss, trace_id)?;

    let mut relays_tag_count = 0usize;
    let mut p_count = 0usize;
    let mut e_count = 0usize;
    let mut a_count = 0usize;
    let mut cap_p_count = 0usize;
    let mut amount_count = 0usize;

    for tag in &req.tags {
        let Some(key) = tag.first().map(String::as_str) else {
            continue;
        };
        match key {
            "h" | "d" | "cohort" => {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("private channel h/d/cohort tags forbidden on kind:9734"));
            }
            "relays" => {
                relays_tag_count += 1;
                if relays_tag_count > 1 || tag.len() != 2 {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("LocalCommunity kind:9734 must have exact single 2-element ['relays', wss] tag"));
                }
                for val in tag.iter().skip(1) {
                    let norm = canonicalize_wss_relay_url(val, trace_id).map_err(|_| {
                        DomainError::new(
                            ErrorCode::RelayScopeLeakBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("non-wss relay URL in kind:9734 relays tag")
                    })?;
                    if norm != expected_wss {
                        return Err(DomainError::new(
                            ErrorCode::RelayScopeLeakBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("kind:9734 relays tag must match canonical community wss URL only"));
                    }
                }
            }
            "p" => {
                p_count += 1;
                if tag.len() < 2 || !is_canonical_hex64(&tag[1]) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid p-tag on kind:9734"));
                }
            }
            "e" => {
                e_count += 1;
                if tag.len() < 2 || !is_canonical_hex64(&tag[1]) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid e-tag on kind:9734"));
                }
            }
            "a" => {
                a_count += 1;
                let Some(coord) = tag.get(1).map(String::as_str) else {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    ));
                };
                let Some((a_kind, _, _)) = parse_addressable_coord(coord) else {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid a-tag coordinate on kind:9734"));
                };
                if !is_zappable_addressable_kind(a_kind) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("a-tag kind not in zappable addressable allowlist"));
                }
            }
            "P" => {
                cap_p_count += 1;
                if tag.len() < 2 || !is_canonical_hex64(&tag[1]) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid P-tag on kind:9734"));
                }
            }
            "amount" => {
                amount_count += 1;
                let parsed = tag.get(1).and_then(|v| v.parse::<u64>().ok());
                if parsed.is_none_or(|m| m < 1_000) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("amount tag must be >= 1000 msat"));
                }
            }
            _ => {
                // Scan ALL tag values beyond index 0 for smuggled external relay URLs
                for val in tag.iter().skip(1) {
                    let lower = val.to_ascii_lowercase();
                    if lower.starts_with("wss://") || lower.starts_with("ws://") {
                        let norm = canonicalize_wss_relay_url(val, trace_id).map_err(|_| {
                            DomainError::new(
                                ErrorCode::RelayScopeLeakBlocked,
                                MODULE_BOUNDARY,
                                trace_id,
                            )
                        })?;
                        if norm != expected_wss {
                            return Err(DomainError::new(
                                ErrorCode::RelayScopeLeakBlocked,
                                MODULE_BOUNDARY,
                                trace_id,
                            )
                            .with_detail("external relay URL smuggled inside kind:9734 tag"));
                        }
                    }
                }
            }
        }
    }

    if relays_tag_count != 1 {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LocalCommunity kind:9734 missing single canonical relays tag"),
        );
    }

    if p_count != 1 || e_count > 1 || a_count > 1 || cap_p_count > 1 || amount_count > 1 {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid tag cardinality on kind:9734"),
        );
    }

    if is_restricted_channel && is_external_lnurl && !req.content.is_empty() {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("restricted-channel zap comments forced empty for external LNURL"),
        );
    }

    if req.content.chars().count() > MAX_ZAP_COMMENT_CHARS
        || has_forbidden_control_or_bidi(&req.content, false)
    {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("kind:9734 comment exceeds 140 chars or contains control/BiDi chars"),
        );
    }

    reject_raw_html_or_script(&req.content, trace_id).map_err(|_| {
        DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail("HTML/script rejected in kind:9734 comment")
    })?;

    enforce_zero_gps_on_event(req, trace_id)?;
    Ok(())
}

/// Extracts the normalized lowercase bare host from a `wss://`, `ws://`, `https://`, or `http://` URL.
fn extract_url_host_lower(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .split_once("://")
        .map(|(_, r)| r)?;
    let authority = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host_part = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split_once(']')?.0
    } else if let Some((h, _)) = authority.rsplit_once(':') {
        h
    } else {
        authority
    };
    let host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Validates and canonicalizes a public-FQDN `wss://` relay URL (`SEC-P4S6-SPEC-08`):
/// rejects plaintext `ws://`, control/BiDi/`\`/`#`/`@`, non-443 ports, IP literals, Punycode,
/// and private/local/onion/corp/intranet domains.
pub fn validate_public_wss_relay_url(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("public wss relay URL failed character/length hygiene"),
        );
    }

    let canonical = canonicalize_wss_relay_url(trimmed, trace_id).map_err(|_| {
        DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail("public zap relay must use tls wss://")
    })?;

    let rest = canonical
        .strip_prefix("wss://")
        .ok_or_else(|| {
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
        })?;
    let authority = match rest.find(['/', '?']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("userinfo or IPv6 literal forbidden in public wss relay URL"),
        );
    }
    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("malformed authority in public wss relay URL"));
        }
        let p = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid port in public wss relay URL")
        })?;
        (h, p)
    } else {
        (authority, 443u16)
    };
    if port != 443 || !is_valid_public_fqdn(host_raw) {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("public wss relay URL must use port 443 and a valid public FQDN"),
        );
    }

    Ok(canonical)
}

fn contains_private_relay_or_origin(haystack: &str, known_private_relays: &[&str]) -> bool {
    let lower = haystack.to_ascii_lowercase();
    let haystack_host = extract_url_host_lower(haystack);
    for &priv_raw in known_private_relays {
        let norm_url = priv_raw.trim().trim_end_matches('/').to_ascii_lowercase();
        if !norm_url.is_empty() && lower.contains(&norm_url) {
            return true;
        }
        if let Some(priv_host) = extract_url_host_lower(priv_raw) {
            if haystack_host.as_deref() == Some(priv_host.as_str())
                || (priv_host.contains('.') && lower.contains(&priv_host))
            {
                return true;
            }
        }
    }
    false
}

/// Validates a `PublicInternational` `NIP-57` Zap Request (`kind: 9734`) (`SEC-P4S6-SPEC-08`):
/// - Rejects ANY `["-"]` tag (of any length) and ANY `h`/`d`/`cohort` tag (`RelayScopeLeakBlocked`).
/// - Requires exact single `relays` tag with `1..=8` valid public-FQDN `wss://` relays (port 443,
///   no IP literals, no private/local/onion/corp/intranet domains, zero match with `known_private_relays`).
/// - Rejects smuggled private community relay or Blossom URLs/hosts across ALL tags (`tag.iter().skip(1)`)
///   and `req.content`, and rejects non-public `ws://`/`wss://` URLs in any tag.
/// - Validates `p`/`e`/`a`/`P`/`amount` cardinalities and comment HTML/BiDi/control-char/Zero-GPS hygiene (`<= 140` chars).
pub fn validate_public_zap_request_9734(
    req: &NostrEventEnvelope,
    known_private_relays: &[&str],
    trace_id: &str,
) -> Result<(), DomainError> {
    if req.kind != KIND_ZAP_REQUEST {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("expected kind:9734 zap request"),
        );
    }

    let mut relays_tag_count = 0usize;
    let mut p_count = 0usize;
    let mut e_count = 0usize;
    let mut a_count = 0usize;
    let mut cap_p_count = 0usize;
    let mut amount_count = 0usize;

    for tag in &req.tags {
        let Some(key) = tag.first().map(String::as_str) else {
            continue;
        };

        if key == "-" {
            return Err(
                DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-70 ['-'] tag forbidden on PublicInternational kind:9734"),
            );
        }

        match key {
            "h" | "d" | "cohort" => {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("private channel h/d/cohort tags forbidden on PublicInternational kind:9734"));
            }
            "relays" => {
                relays_tag_count += 1;
                if relays_tag_count > 1 || tag.len() < 2 || tag.len() > 1 + MAX_PUBLIC_ZAP_RELAYS {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "PublicInternational kind:9734 requires single relays tag with 1..=8 public wss URLs",
                    ));
                }
                for val in tag.iter().skip(1) {
                    let canonical = validate_public_wss_relay_url(val, trace_id)?;
                    if contains_private_relay_or_origin(&canonical, known_private_relays)
                        || contains_private_relay_or_origin(val, known_private_relays)
                    {
                        return Err(DomainError::new(
                            ErrorCode::RelayScopeLeakBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail(
                            "private community relay or Blossom URL blocked from PublicInternational kind:9734 relays tag",
                        ));
                    }
                }
            }
            "p" => {
                p_count += 1;
                if tag.len() < 2 || !is_canonical_hex64(&tag[1]) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid p-tag on PublicInternational kind:9734"));
                }
            }
            "e" => {
                e_count += 1;
                if tag.len() < 2 || !is_canonical_hex64(&tag[1]) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid e-tag on PublicInternational kind:9734"));
                }
            }
            "a" => {
                a_count += 1;
                let Some(coord) = tag.get(1).map(String::as_str) else {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    ));
                };
                let Some((a_kind, _, _)) = parse_addressable_coord(coord) else {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid a-tag coordinate on PublicInternational kind:9734"));
                };
                if !is_zappable_addressable_kind(a_kind) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("a-tag kind not in zappable addressable allowlist"));
                }
            }
            "P" => {
                cap_p_count += 1;
                if tag.len() < 2 || !is_canonical_hex64(&tag[1]) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("invalid P-tag on PublicInternational kind:9734"));
                }
            }
            "amount" => {
                amount_count += 1;
                let parsed = tag.get(1).and_then(|v| v.parse::<u64>().ok());
                if parsed.is_none_or(|m| m < 1_000) {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("amount tag must be >= 1000 msat"));
                }
            }
            _ => {}
        }

        // Scan ALL tag values beyond index 0 for smuggled private relay/Blossom URLs or non-public ws/wss relays
        for val in tag.iter().skip(1) {
            if contains_private_relay_or_origin(val, known_private_relays) {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("private community relay or Blossom URL smuggled in kind:9734 tag"));
            }
            let lower = val.to_ascii_lowercase();
            if lower.starts_with("wss://") || lower.starts_with("ws://") {
                let _ = validate_public_wss_relay_url(val, trace_id)?;
            }
        }
    }

    if relays_tag_count != 1 {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("PublicInternational kind:9734 missing single public relays tag"),
        );
    }

    if p_count != 1 || e_count > 1 || a_count > 1 || cap_p_count > 1 || amount_count > 1 {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid tag cardinality on PublicInternational kind:9734"),
        );
    }

    if contains_private_relay_or_origin(&req.content, known_private_relays) {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail(
                    "private community relay or Blossom URL smuggled in PublicInternational kind:9734 content",
                ),
        );
    }

    if req.content.chars().count() > MAX_ZAP_COMMENT_CHARS
        || has_forbidden_control_or_bidi(&req.content, false)
    {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("kind:9734 comment exceeds 140 chars or contains control/BiDi chars"),
        );
    }

    reject_raw_html_or_script(&req.content, trace_id).map_err(|_| {
        DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail("HTML/script rejected in kind:9734 comment")
    })?;

    enforce_zero_gps_on_event(req, trace_id)?;
    Ok(())
}

/// Structural check used by `scope_firewall.rs` to permit outer-`["-"]`-less `kind: 9735`
/// receipts on `RelayScope::LocalCommunity` **STRICTLY** when wrapping a `["-"]`-tagged
/// `kind: 9734` with an exact single 2-element `["relays", wss://...]` tag (`SEC-P4S5-02`).
#[must_use]
pub fn is_valid_local_zap_receipt_wrapper(event: &NostrEventEnvelope) -> bool {
    if event.kind != KIND_ZAP_RECEIPT {
        return false;
    }
    let mut desc_raw: Option<&str> = None;
    let mut desc_count = 0usize;
    for tag in &event.tags {
        let Some(k) = tag.first().map(String::as_str) else {
            continue;
        };
        if matches!(k, "h" | "d" | "cohort") {
            return false;
        }
        if k == "description" {
            desc_count += 1;
            if tag.len() >= 2 {
                desc_raw = Some(tag[1].as_str());
            }
        }
    }
    if desc_count != 1 {
        return false;
    }
    let Some(raw) = desc_raw else {
        return false;
    };
    let Ok(req) = serde_json::from_str::<NostrEventEnvelope>(raw) else {
        return false;
    };
    if req.kind != KIND_ZAP_REQUEST || !req.has_nip70_protected_tag() {
        return false;
    }
    let mut relays_tags = req
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("relays"));
    let Some(first_relays) = relays_tags.next() else {
        return false;
    };
    if relays_tags.next().is_some() || first_relays.len() != 2 {
        return false;
    }
    canonicalize_wss_relay_url(&first_relays[1], "scope-9735").is_ok()
}

/// Verifies the protocol & cryptographic envelope of a `LocalCommunity` `kind: 9735` Zap Receipt
/// (`SEC-P4S5-01`, `SEC-P4S5-02`):
/// - Outer `kind: 9735` pubkey matches server-pinned `pinned_lnurl_nostr_pubkey`
/// - Zero `h`/`d`/`cohort` tags on outer `9735`; exact tag cardinalities
/// - Single `description` parses as `kind: 9734` passing [`validate_local_zap_request_9734`]
/// - Bidirectional exact equality on `p`, `e`, `a`, and optional `P == inner_9734.pubkey`
/// - BOLT11 mainnet Bech32 checksum + exact `amount_msat >= 1000` + `description_hash == SHA256(description_raw)`
/// - Optional `["preimage", hex64]` satisfies `SHA256(preimage) == bolt11.payment_hash`
/// - Zero-GPS enforced on BOTH outer `9735` and inner `9734`
///
/// NOTE: Callers (`relay-server` & `app-runtime`) MUST also run BIP-340 Schnorr signature
/// verification (`core_custody::verify_nostr_event_signature`) on BOTH `receipt` and the returned
/// inner `9734` envelope!
#[allow(clippy::too_many_arguments)]
pub fn verify_local_zap_receipt_envelope(
    receipt: &NostrEventEnvelope,
    pinned_lnurl_nostr_pubkey: &str,
    canonical_community_wss: &str,
    is_restricted_channel: bool,
    is_external_lnurl: bool,
    trace_id: &str,
) -> Result<(VerifiedZapReceipt, NostrEventEnvelope, ParsedBolt11ForNip57), DomainError> {
    verify_local_zap_receipt_envelope_for_network(
        receipt,
        pinned_lnurl_nostr_pubkey,
        canonical_community_wss,
        is_restricted_channel,
        is_external_lnurl,
        BitcoinNetwork::Mainnet,
        trace_id,
    )
}

/// Network-aware `LocalCommunity` `kind: 9735` Zap Receipt verifier (`SEC-P4S5-01`, `SEC-FC-05`, `SEC-FC-13`).
/// Callers MUST also verify BIP-340 Schnorr signatures on BOTH `receipt` and returned `inner_req`!
#[allow(clippy::too_many_arguments)]
pub fn verify_local_zap_receipt_envelope_for_network(
    receipt: &NostrEventEnvelope,
    pinned_lnurl_nostr_pubkey: &str,
    canonical_community_wss: &str,
    is_restricted_channel: bool,
    is_external_lnurl: bool,
    network: BitcoinNetwork,
    trace_id: &str,
) -> Result<(VerifiedZapReceipt, NostrEventEnvelope, ParsedBolt11ForNip57), DomainError> {
    let invalid = |detail: &'static str| {
        DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail(detail)
    };

    if receipt.kind != KIND_ZAP_RECEIPT
        || !is_canonical_hex64(pinned_lnurl_nostr_pubkey)
        || receipt.pubkey != pinned_lnurl_nostr_pubkey
    {
        return Err(invalid("kind:9735 pubkey does not match pinned authoritative LNURL signer"));
    }

    let mut p_tags: Vec<&str> = Vec::new();
    let mut e_tags: Vec<&str> = Vec::new();
    let mut a_tags: Vec<&str> = Vec::new();
    let mut cap_p_tags: Vec<&str> = Vec::new();
    let mut bolt11_tags: Vec<&str> = Vec::new();
    let mut desc_tags: Vec<&str> = Vec::new();
    let mut preimage_tags: Vec<&str> = Vec::new();

    for tag in &receipt.tags {
        let Some(k) = tag.first().map(String::as_str) else {
            continue;
        };
        let val = tag.get(1).map(String::as_str);
        match k {
            "h" | "d" | "cohort" => {
                return Err(invalid("outer kind:9735 must not carry h/d/cohort channel tags"));
            }
            "p" => {
                let v = val.ok_or_else(|| invalid("missing p-tag value"))?;
                p_tags.push(v);
            }
            "e" => {
                let v = val.ok_or_else(|| invalid("missing e-tag value"))?;
                e_tags.push(v);
            }
            "a" => {
                let v = val.ok_or_else(|| invalid("missing a-tag value"))?;
                a_tags.push(v);
            }
            "P" => {
                let v = val.ok_or_else(|| invalid("missing P-tag value"))?;
                cap_p_tags.push(v);
            }
            "bolt11" => {
                let v = val.ok_or_else(|| invalid("missing bolt11 value"))?;
                bolt11_tags.push(v);
            }
            "description" => {
                let v = val.ok_or_else(|| invalid("missing description value"))?;
                desc_tags.push(v);
            }
            "preimage" => {
                let v = val.ok_or_else(|| invalid("missing preimage value"))?;
                preimage_tags.push(v);
            }
            _ => {}
        }
    }

    if p_tags.len() != 1
        || !is_canonical_hex64(p_tags[0])
        || e_tags.len() > 1
        || a_tags.len() > 1
        || cap_p_tags.len() > 1
        || bolt11_tags.len() != 1
        || desc_tags.len() != 1
        || preimage_tags.len() > 1
    {
        return Err(invalid("kind:9735 tag cardinality violation"));
    }

    let description_raw = desc_tags[0];
    let inner_req: NostrEventEnvelope = serde_json::from_str(description_raw)
        .map_err(|_| invalid("kind:9735 description is not valid JSON NostrEventEnvelope"))?;

    validate_local_zap_request_9734(
        &inner_req,
        canonical_community_wss,
        is_restricted_channel,
        is_external_lnurl,
        trace_id,
    )
    .map_err(|_| invalid("embedded kind:9734 failed LocalCommunity NIP-57 validation"))?;

    // Bidirectional exact tag equality between outer 9735 and inner 9734
    if p_tags != inner_req.tag_values("p")
        || e_tags != inner_req.tag_values("e")
        || a_tags != inner_req.tag_values("a")
    {
        return Err(invalid("kind:9735 p/e/a tags disagree with embedded kind:9734"));
    }

    if let Some(&cap_p) = cap_p_tags.first() {
        if cap_p != inner_req.pubkey {
            return Err(invalid("kind:9735 P-tag does not match embedded kind:9734 sender pubkey"));
        }
    }

    let bolt11 = parse_bolt11_for_nip57_for_network(bolt11_tags[0], network, trace_id)?;
    let Some(amount_msat) = bolt11.amount_msat else {
        return Err(invalid("amountless BOLT11 forbidden in NIP-57 zap receipt"));
    };
    if amount_msat < 1_000 {
        return Err(invalid("BOLT11 amount_msat must be >= 1000 (1 sat)"));
    }

    if let Some(req_amt_str) = inner_req.first_tag_value("amount") {
        let req_amt = req_amt_str
            .parse::<u64>()
            .map_err(|_| invalid("malformed amount tag on kind:9734"))?;
        if req_amt != amount_msat {
            return Err(invalid("BOLT11 amount_msat disagrees with kind:9734 amount tag"));
        }
    }

    let expected_desc_hash = hex::encode(Sha256::digest(description_raw.as_bytes()));
    if bolt11.description_hash_hex != expected_desc_hash {
        return Err(invalid("BOLT11 description_hash != SHA256(description)"));
    }

    if let Some(&preimage_hex) = preimage_tags.first() {
        if !is_canonical_hex64(preimage_hex) {
            return Err(invalid("preimage tag must be canonical 64-char lowercase hex"));
        }
        let preimage_bytes = hex::decode(preimage_hex)
            .map_err(|_| invalid("failed decoding preimage hex"))?;
        let computed_payment_hash = hex::encode(Sha256::digest(&preimage_bytes));
        if computed_payment_hash != bolt11.payment_hash_hex {
            return Err(invalid("SHA256(preimage) != BOLT11 payment_hash"));
        }
    }

    enforce_zero_gps_on_event(receipt, trace_id)
        .map_err(|_| invalid("kind:9735 violated Zero-GPS invariant"))?;

    let verified = VerifiedZapReceipt {
        payment_hash_hex: bolt11.payment_hash_hex.clone(),
        amount_msat,
        sender_pubkey: inner_req.pubkey.clone(),
        recipient_pubkey: p_tags[0].to_string(),
        target_event_id: e_tags.first().map(|s| (*s).to_string()),
        target_address: a_tags.first().map(|s| (*s).to_string()),
    };

    Ok((verified, inner_req, bolt11))
}

/// Network-aware `PublicInternational` `kind: 9735` Zap Receipt verifier (`SEC-FC-05`, `SEC-FC-13`):
/// - Rejects outer `["-"]`, `h`, `d`, `cohort` tags (`RelayScope::PublicInternational` purity)
/// - Enforces anti-self-spoofing: `receipt.pubkey != recipient_pubkey && receipt.pubkey != inner_9734.pubkey`
/// - Validates embedded `kind: 9734` via [`validate_public_zap_request_9734`] (zero private relays/hosts)
/// - Enforces bidirectional `p`/`e`/`a`/optional `P == inner_9734.pubkey`
/// - Validates network-aware BOLT11 (`lnbc` on Mainnet, `lnbcrt` on Regtest), `amount_msat >= 1_000`,
///   exact `description_hash == SHA256(description)`, optional `preimage` (`SHA256(preimage) == payment_hash`),
///   and Zero-GPS on BOTH envelopes.
///
/// NOTE: Callers MUST also verify BIP-340 Schnorr signatures on BOTH `receipt` and returned `inner_req`!
pub fn verify_public_zap_receipt_envelope_for_network(
    receipt: &NostrEventEnvelope,
    known_private_relays: &[&str],
    network: BitcoinNetwork,
    trace_id: &str,
) -> Result<(VerifiedZapReceipt, NostrEventEnvelope, ParsedBolt11ForNip57), DomainError> {
    let invalid = |detail: &'static str| {
        DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail(detail)
    };

    if receipt.kind != KIND_ZAP_RECEIPT || !is_canonical_hex64(&receipt.pubkey) {
        return Err(invalid("expected canonical kind:9735 zap receipt"));
    }

    let mut p_tags: Vec<&str> = Vec::new();
    let mut e_tags: Vec<&str> = Vec::new();
    let mut a_tags: Vec<&str> = Vec::new();
    let mut cap_p_tags: Vec<&str> = Vec::new();
    let mut bolt11_tags: Vec<&str> = Vec::new();
    let mut desc_tags: Vec<&str> = Vec::new();
    let mut preimage_tags: Vec<&str> = Vec::new();

    for tag in &receipt.tags {
        let Some(k) = tag.first().map(String::as_str) else {
            continue;
        };
        let val = tag.get(1).map(String::as_str);
        match k {
            "-" | "h" | "d" | "cohort" => {
                return Err(invalid(
                    "outer PublicInternational kind:9735 must not carry '-', h, d, or cohort tags",
                ));
            }
            "p" => {
                let v = val.ok_or_else(|| invalid("missing p-tag value"))?;
                p_tags.push(v);
            }
            "e" => {
                let v = val.ok_or_else(|| invalid("missing e-tag value"))?;
                e_tags.push(v);
            }
            "a" => {
                let v = val.ok_or_else(|| invalid("missing a-tag value"))?;
                a_tags.push(v);
            }
            "P" => {
                let v = val.ok_or_else(|| invalid("missing P-tag value"))?;
                cap_p_tags.push(v);
            }
            "bolt11" => {
                let v = val.ok_or_else(|| invalid("missing bolt11 value"))?;
                bolt11_tags.push(v);
            }
            "description" => {
                let v = val.ok_or_else(|| invalid("missing description value"))?;
                desc_tags.push(v);
            }
            "preimage" => {
                let v = val.ok_or_else(|| invalid("missing preimage value"))?;
                preimage_tags.push(v);
            }
            _ => {}
        }
    }

    if p_tags.len() != 1
        || !is_canonical_hex64(p_tags[0])
        || e_tags.len() > 1
        || a_tags.len() > 1
        || cap_p_tags.len() > 1
        || bolt11_tags.len() != 1
        || desc_tags.len() != 1
        || preimage_tags.len() > 1
    {
        return Err(invalid("PublicInternational kind:9735 tag cardinality violation"));
    }

    let description_raw = desc_tags[0];
    let inner_req: NostrEventEnvelope = serde_json::from_str(description_raw)
        .map_err(|_| invalid("kind:9735 description is not valid JSON NostrEventEnvelope"))?;

    if !is_canonical_hex64(&inner_req.pubkey) {
        return Err(invalid("embedded kind:9734 pubkey is not canonical 64-hex"));
    }

    // SEC-FC-05 anti-self-spoofing: outer receipt signer cannot be recipient or zapper!
    if receipt.pubkey == p_tags[0] || receipt.pubkey == inner_req.pubkey {
        return Err(invalid(
            "PublicInternational kind:9735 signer cannot self-spoof recipient or zapper pubkey",
        ));
    }

    validate_public_zap_request_9734(&inner_req, known_private_relays, trace_id)
        .map_err(|_| invalid("embedded kind:9734 failed PublicInternational NIP-57 validation"))?;

    // Bidirectional exact tag equality between outer 9735 and inner 9734
    if p_tags != inner_req.tag_values("p")
        || e_tags != inner_req.tag_values("e")
        || a_tags != inner_req.tag_values("a")
    {
        return Err(invalid("kind:9735 p/e/a tags disagree with embedded kind:9734"));
    }

    if let Some(&cap_p) = cap_p_tags.first() {
        if cap_p != inner_req.pubkey {
            return Err(invalid("kind:9735 P-tag does not match embedded kind:9734 sender pubkey"));
        }
    }

    let bolt11 = parse_bolt11_for_nip57_for_network(bolt11_tags[0], network, trace_id)?;
    let Some(amount_msat) = bolt11.amount_msat else {
        return Err(invalid("amountless BOLT11 forbidden in NIP-57 zap receipt"));
    };
    if amount_msat < 1_000 {
        return Err(invalid("BOLT11 amount_msat must be >= 1000 (1 sat)"));
    }

    if let Some(req_amt_str) = inner_req.first_tag_value("amount") {
        let req_amt = req_amt_str
            .parse::<u64>()
            .map_err(|_| invalid("malformed amount tag on kind:9734"))?;
        if req_amt != amount_msat {
            return Err(invalid("BOLT11 amount_msat disagrees with kind:9734 amount tag"));
        }
    }

    let expected_desc_hash = hex::encode(Sha256::digest(description_raw.as_bytes()));
    if bolt11.description_hash_hex != expected_desc_hash {
        return Err(invalid("BOLT11 description_hash != SHA256(description)"));
    }

    if let Some(&preimage_hex) = preimage_tags.first() {
        if !is_canonical_hex64(preimage_hex) {
            return Err(invalid("preimage tag must be canonical 64-char lowercase hex"));
        }
        let preimage_bytes = hex::decode(preimage_hex)
            .map_err(|_| invalid("failed decoding preimage hex"))?;
        let computed_payment_hash = hex::encode(Sha256::digest(&preimage_bytes));
        if computed_payment_hash != bolt11.payment_hash_hex {
            return Err(invalid("SHA256(preimage) != BOLT11 payment_hash"));
        }
    }

    enforce_zero_gps_on_event(receipt, trace_id)
        .map_err(|_| invalid("kind:9735 violated Zero-GPS invariant"))?;

    let verified = VerifiedZapReceipt {
        payment_hash_hex: bolt11.payment_hash_hex.clone(),
        amount_msat,
        sender_pubkey: inner_req.pubkey.clone(),
        recipient_pubkey: p_tags[0].to_string(),
        target_event_id: e_tags.first().map(|s| (*s).to_string()),
        target_address: a_tags.first().map(|s| (*s).to_string()),
    };

    Ok((verified, inner_req, bolt11))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn bolt11_encode_decode_roundtrip_expiry_and_checksum_tamper() {
        let preimage = [0x42u8; 32];
        let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
        let desc_hash: [u8; 32] = Sha256::digest(b"sample-9734-json").into();
        let sig = [0x11u8; 65];

        let invoice = encode_deterministic_bolt11_for_nip57(
            Some(21_000),
            1_700_000_000,
            600,
            &payment_hash,
            &desc_hash,
            &sig,
        );
        let parsed = parse_bolt11_for_nip57(&invoice, "t-b11").unwrap();
        assert_eq!(parsed.amount_msat, Some(21_000));
        assert_eq!(parsed.timestamp_unix, 1_700_000_000);
        assert_eq!(parsed.expiry_seconds, 600);
        assert_eq!(parsed.payment_hash_hex, hex::encode(payment_hash));
        assert_eq!(parsed.description_hash_hex, hex::encode(desc_hash));
        assert!(!parsed.is_expired_at(1_700_000_599));
        assert!(parsed.is_expired_at(1_700_000_600));

        // Flip last checksum char -> rejected!
        let mut tampered = invoice.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'q' { 'p' } else { 'q' });
        assert_eq!(
            parse_bolt11_for_nip57(&tampered, "t-tamper").unwrap_err().code,
            ErrorCode::WalletZapReceiptInvalid
        );

        // Mixed ASCII case -> rejected!
        let mixed = format!("LNBC{}", &invoice[4..]);
        assert_eq!(
            parse_bolt11_for_nip57(&mixed, "t-case").unwrap_err().code,
            ErrorCode::WalletZapReceiptInvalid
        );
    }

    #[test]
    fn multi_element_relays_smuggling_and_restricted_channel_comments_fail_closed() {
        let wss = "wss://kimbo.bitcoinbabies.org";
        let sender_pk = "a".repeat(64);
        let recipient_pk = "b".repeat(64);
        let smuggled = NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: sender_pk.clone(),
            created_at: 1_700_000_000,
            kind: 9734,
            tags: vec![
                vec!["-".to_string()],
                vec![
                    "relays".to_string(),
                    wss.to_string(),
                    "wss://relay.damus.io".to_string(),
                ],
                vec!["p".to_string(), recipient_pk.clone()],
            ],
            content: String::new(),
            sig: "0".repeat(128),
        };
        assert_eq!(
            validate_local_zap_request_9734(&smuggled, wss, false, true, "t-smug")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // Restricted channel + external LNURL rejects non-empty comment
        let restricted_comment = NostrEventEnvelope {
            id: "2".repeat(64),
            pubkey: sender_pk,
            created_at: 1_700_000_000,
            kind: 9734,
            tags: vec![
                vec!["-".to_string()],
                vec!["relays".to_string(), wss.to_string()],
                vec!["p".to_string(), recipient_pk],
            ],
            content: "Private maternal note".to_string(),
            sig: "0".repeat(128),
        };
        assert_eq!(
            validate_local_zap_request_9734(&restricted_comment, wss, true, true, "t-rc")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );
        // Mode A self-hosted LNURL allows clean comment
        assert!(validate_local_zap_request_9734(&restricted_comment, wss, true, false, "t-ma").is_ok());
    }

    #[test]
    fn public_zap_request_9734_rejects_nip70_private_relays_ip_literals_and_smuggling() {
        let sender_pk = "a".repeat(64);
        let recipient_pk = "b".repeat(64);
        let priv_relays = [
            "wss://kimbo.bitcoinbabies.org",
            "https://media.kimbo.bitcoinbabies.org",
        ];

        let valid_pub = NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: sender_pk.clone(),
            created_at: 1_700_000_000,
            kind: 9734,
            tags: vec![
                vec!["relays".to_string(), "wss://relay.damus.io".to_string()],
                vec!["amount".to_string(), "21000".to_string()],
                vec!["p".to_string(), recipient_pk.clone()],
            ],
            content: "Great guide!".to_string(),
            sig: "0".repeat(128),
        };
        assert!(validate_public_zap_request_9734(&valid_pub, &priv_relays, "t-pub-ok").is_ok());

        // Rejects ["-"] of any length
        for dash in [vec!["-".to_string()], vec!["-".to_string(), "extra".to_string()]] {
            let mut ev = valid_pub.clone();
            ev.tags.insert(0, dash);
            assert_eq!(
                validate_public_zap_request_9734(&ev, &priv_relays, "t-dash")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayScopeLeakBlocked
            );
        }

        // Rejects h / d / cohort
        for key in ["h", "d", "cohort"] {
            let mut ev = valid_pub.clone();
            ev.tags.push(vec![key.to_string(), "maternal-cohort".to_string()]);
            assert_eq!(
                validate_public_zap_request_9734(&ev, &priv_relays, "t-ch")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayScopeLeakBlocked
            );
        }

        // Rejects IP literal, private TLD, ws://, and known private relay / Blossom smuggling
        for bad_relay in [
            "wss://127.0.0.1",
            "wss://relay.local",
            "wss://hidden.onion",
            "ws://relay.damus.io",
            "wss://kimbo.bitcoinbabies.org",
            "wss://kimbo.bitcoinbabies.org:443/",
            "wss://media.kimbo.bitcoinbabies.org",
        ] {
            let mut ev = valid_pub.clone();
            ev.tags[0] = vec!["relays".to_string(), bad_relay.to_string()];
            assert_eq!(
                validate_public_zap_request_9734(&ev, &priv_relays, "t-bad-r")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayScopeLeakBlocked,
                "expected reject for relay {bad_relay}"
            );
        }

        // Rejects smuggled private relay in non-relays tag AND in content
        let mut smuggled_tag = valid_pub.clone();
        smuggled_tag.tags.push(vec![
            "e".to_string(),
            "c".repeat(64),
            "wss://kimbo.bitcoinbabies.org".to_string(),
        ]);
        assert_eq!(
            validate_public_zap_request_9734(&smuggled_tag, &priv_relays, "t-smug-tag")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        let mut smuggled_content = valid_pub;
        smuggled_content.content =
            "Join https://media.kimbo.bitcoinbabies.org/blossom/abc".to_string();
        assert_eq!(
            validate_public_zap_request_9734(&smuggled_content, &priv_relays, "t-smug-body")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );
    }

    #[test]
    fn validate_mainnet_bolt11_amount_sats_enforces_checksum_mainnet_and_exact_amount() {
        let ph = [0x11u8; 32];
        let dh = [0x22u8; 32];
        let sig = [0x33u8; 65];
        let inv = encode_deterministic_bolt11_for_nip57(Some(12_500_000), 1_700_000_000, 300, &ph, &dh, &sig);
        assert_eq!(
            validate_mainnet_bolt11_amount_sats(&inv, 12_500, "t-ok").unwrap(),
            12_500
        );
        assert_eq!(
            validate_mainnet_bolt11_amount_sats(&inv.to_ascii_uppercase(), 12_500, "t-up").unwrap(),
            12_500
        );
        // Amount mismatch -> WalletPaymentTargetMismatch
        assert_eq!(
            validate_mainnet_bolt11_amount_sats(&inv, 12_501, "t-mis")
                .unwrap_err()
                .code,
            ErrorCode::WalletPaymentTargetMismatch
        );
        // Amountless -> WalletInvoiceMalformed
        let amtless = encode_deterministic_bolt11_for_nip57(None, 1_700_000_000, 300, &ph, &dh, &sig);
        assert_eq!(
            validate_mainnet_bolt11_amount_sats(&amtless, 12_500, "t-amtless")
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );
        // Sub-satoshi (1500 msat = 1.5 sats) -> WalletInvoiceMalformed
        let subsat = encode_deterministic_bolt11_for_nip57(Some(1_500), 1_700_000_000, 300, &ph, &dh, &sig);
        assert_eq!(
            validate_mainnet_bolt11_amount_sats(&subsat, 1, "t-subsat")
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );
        // Testnet HRP & bad checksum -> WalletInvoiceMalformed
        let mut tampered = inv.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'q' { 'p' } else { 'q' });
        assert_eq!(
            validate_mainnet_bolt11_amount_sats(&tampered, 12_500, "t-badck")
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );
        assert_eq!(
            validate_mainnet_bolt11_amount_sats("lntb125u1p000000000000000", 12_500, "t-tb")
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );
    }

    #[test]
    fn sec_fc_13_network_aware_bolt11_for_nip57_mainnet_vs_regtest() {
        let preimage = [0x55u8; 32];
        let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
        let desc_hash: [u8; 32] = Sha256::digest(b"regtest-9734-json").into();
        let sig = [0x22u8; 65];

        let mainnet_inv = encode_deterministic_bolt11_for_nip57_for_network(
            BitcoinNetwork::Mainnet,
            Some(42_000),
            1_700_000_000,
            600,
            &payment_hash,
            &desc_hash,
            &sig,
        );
        let regtest_inv = encode_deterministic_bolt11_for_nip57_for_network(
            BitcoinNetwork::Regtest,
            Some(42_000),
            1_700_000_000,
            600,
            &payment_hash,
            &desc_hash,
            &sig,
        );
        assert!(mainnet_inv.starts_with("lnbc420n1"));
        assert!(regtest_inv.starts_with("lnbcrt420n1"));

        // Default parse_bolt11_for_nip57 stays strictly Mainnet
        let parsed_main = parse_bolt11_for_nip57(&mainnet_inv, "t-fc13-main").unwrap();
        assert_eq!(parsed_main.amount_msat, Some(42_000));
        assert_eq!(
            parse_bolt11_for_nip57(&regtest_inv, "t-fc13-main-rej-rt")
                .unwrap_err()
                .code,
            ErrorCode::WalletZapReceiptInvalid
        );

        // Network-aware Regtest accepts lnbcrt and rejects lnbc
        let parsed_rt =
            parse_bolt11_for_nip57_for_network(&regtest_inv, BitcoinNetwork::Regtest, "t-fc13-rt")
                .unwrap();
        assert_eq!(parsed_rt.amount_msat, Some(42_000));
        assert_eq!(parsed_rt.payment_hash_hex, hex::encode(payment_hash));
        assert_eq!(parsed_rt.description_hash_hex, hex::encode(desc_hash));
        assert_eq!(
            parse_bolt11_for_nip57_for_network(
                &mainnet_inv,
                BitcoinNetwork::Regtest,
                "t-fc13-rt-rej-main"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletZapReceiptInvalid
        );

        // Testnet / Signet fail closed
        assert_eq!(
            parse_bolt11_for_nip57_for_network(
                &regtest_inv,
                BitcoinNetwork::Testnet,
                "t-fc13-testnet"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletZapReceiptInvalid
        );
        assert_eq!(
            parse_bolt11_for_nip57_for_network(
                &mainnet_inv,
                BitcoinNetwork::Signet,
                "t-fc13-signet"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletZapReceiptInvalid
        );

        // POS amount validator works network-aware on both Mainnet and Regtest
        assert_eq!(
            validate_bolt11_amount_sats_for_network(
                &regtest_inv,
                42,
                BitcoinNetwork::Regtest,
                "t-fc13-pos-rt"
            )
            .unwrap(),
            42
        );
        assert_eq!(
            validate_bolt11_amount_sats_for_network(
                &mainnet_inv,
                42,
                BitcoinNetwork::Regtest,
                "t-fc13-pos-cross"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletInvoiceMalformed
        );
    }

    #[test]
    fn sec_fc_05_public_zap_receipt_verifier_blocks_self_spoof_and_enforces_preimage_and_tags() {
        let sender_pk = "a".repeat(64);
        let recipient_pk = "b".repeat(64);
        let lnurl_pk = "c".repeat(64);
        let post_id = "d".repeat(64);
        let preimage = [0x77u8; 32];
        let payment_hash: [u8; 32] = Sha256::digest(preimage).into();

        let inner_9734 = NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: sender_pk.clone(),
            created_at: 1_700_000_000,
            kind: 9734,
            tags: vec![
                vec!["relays".to_string(), "wss://relay.damus.io".to_string()],
                vec!["amount".to_string(), "21000".to_string()],
                vec!["p".to_string(), recipient_pk.clone()],
                vec!["e".to_string(), post_id.clone()],
            ],
            content: "Nice!".to_string(),
            sig: "0".repeat(128),
        };
        let desc_json = serde_json::to_string(&inner_9734).unwrap();
        let desc_hash: [u8; 32] = Sha256::digest(desc_json.as_bytes()).into();
        let bolt11 = encode_deterministic_bolt11_for_nip57_for_network(
            BitcoinNetwork::Regtest,
            Some(21_000),
            1_700_000_000,
            600,
            &payment_hash,
            &desc_hash,
            &[0x33u8; 65],
        );

        let valid_receipt = NostrEventEnvelope {
            id: "2".repeat(64),
            pubkey: lnurl_pk,
            created_at: 1_700_000_001,
            kind: 9735,
            tags: vec![
                vec!["p".to_string(), recipient_pk.clone()],
                vec!["e".to_string(), post_id.clone()],
                vec!["P".to_string(), sender_pk.clone()],
                vec!["bolt11".to_string(), bolt11],
                vec!["description".to_string(), desc_json],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            content: String::new(),
            sig: "0".repeat(128),
        };

        let (verified, _, _) = verify_public_zap_receipt_envelope_for_network(
            &valid_receipt,
            &["wss://kimbo.bitcoinbabies.org"],
            BitcoinNetwork::Regtest,
            "t-pub9735-ok",
        )
        .unwrap();
        assert_eq!(verified.amount_msat, 21_000);
        assert_eq!(verified.target_event_id.as_deref(), Some(post_id.as_str()));

        // Self-spoof by recipient or sender rejected
        let mut spoof_recipient = valid_receipt.clone();
        spoof_recipient.pubkey = recipient_pk;
        assert_eq!(
            verify_public_zap_receipt_envelope_for_network(
                &spoof_recipient,
                &[],
                BitcoinNetwork::Regtest,
                "t-spoof-r"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletZapReceiptInvalid
        );

        let mut spoof_sender = valid_receipt.clone();
        spoof_sender.pubkey = sender_pk;
        assert_eq!(
            verify_public_zap_receipt_envelope_for_network(
                &spoof_sender,
                &[],
                BitcoinNetwork::Regtest,
                "t-spoof-s"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletZapReceiptInvalid
        );

        // Bad preimage rejected
        let mut bad_preimage = valid_receipt;
        bad_preimage.tags[5][1] = "ff".repeat(32);
        assert_eq!(
            verify_public_zap_receipt_envelope_for_network(
                &bad_preimage,
                &[],
                BitcoinNetwork::Regtest,
                "t-bad-pre"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletZapReceiptInvalid
        );
    }
}
