//! Wallet, Merchant Anti-Swap, Decision A1/A5, `SatsFiatCalculator` & L1 Address Guards
//! (`INT-04`, `FE-04`, `SEC-P2-004`, `SEC-EXP-05`, `NEG-03`, `NEG-06`, `NEG-08`, `NEG-09`, `NEG-11`).

use crate::classroom::reject_raw_html_or_script;
use crate::handles_and_profiles::{
    has_forbidden_control_or_bidi, is_canonical_hex64, validate_public_https_url,
};
use crate::nip57::{
    bech32_char_to_fe5, bech32_verify_checksum, decode_bech32_lnurl_utf8, is_uniform_ascii_case,
    parse_bolt11_amount_msat, MAX_BOLT11_AMOUNT_SATS,
};
use crate::ssrf::{is_valid_public_fqdn, validate_lnurl_https_url};
use core_ports::ExchangeRateSnapshot;
use core_redaction::contains_gps_pattern;
use core_types::{
    BitcoinNetwork, CommunityRole, DomainError, ErrorCode, ListingType, MarketFulfillmentMode,
    MarketListingStatus, MarketPaymentPreference, MarketStockMode, NostrEventEnvelope,
    RateFreshnessBand, WalletBackupState, DEFAULT_MARKET_P2P_EXPIRY_DAYS,
    EXCHANGE_RATE_MAX_DIVERGENCE_BPS, EXCHANGE_RATE_STALE_SECONDS, EXCHANGE_RATE_SUPPRESS_SECONDS,
    L1_DUST_MIN_SATS, L1_EXIT_FEE_RATIO_WARN_BPS, MARKET_LISTING_MAX_CATEGORY_LEN,
    MARKET_LISTING_MAX_CUSTOM_CATEGORIES, MARKET_LISTING_MAX_PHOTOS, MARKET_LISTING_MAX_TAGS,
    MAX_MARKET_P2P_EXPIRY_DAYS, MERCHANT_BROADCAST_MAX_PER_24H,
    MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS, MERCHANT_MAX_ACTIVE_DISCOUNTS,
    MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS, MIN_MARKET_P2P_EXPIRY_DAYS, QUICK_ZAP_CAP_SATS,
    QUICK_ZAP_MAX_CONFIG_SATS, SECONDS_PER_DAY,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canonical `LocalPersistencePort` namespace for zero-PII customer-side merchant payout pins (`SEC-P4S6-SPEC-04`).
pub const NS_MERCHANT_PAYOUT_PINS: &str = "merchant_payout_pins";

/// Mandatory schema version for [`MerchantPayoutPinRecord`].
pub const MERCHANT_PAYOUT_PIN_SCHEMA_VERSION: u8 = 1;

/// Canonical 12-item circular-economy default category allowlist for `kind: 30402` community market listings.
pub const MARKET_LISTING_CATEGORIES: &[&str] = &[
    "Food & Groceries",
    "Fresh Produce",
    "Clothing & Shoes",
    "Goods",
    "Home & Living",
    "Electronics",
    "Tools & Hardware",
    "Services",
    "Crafts",
    "Health & Beauty",
    "Bikes & Transport",
    "Other",
];

/// Returns the 12 canonical default circular-economy community market categories as owned strings.
#[must_use]
pub fn default_market_listing_categories() -> Vec<String> {
    MARKET_LISTING_CATEGORIES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Maximum satoshi price permitted for a `kind: 30402` community market listing (`1 BTC`).
pub const MARKET_LISTING_MAX_SATS: u64 = 100_000_000;

const MARKET_LISTING_MAX_TITLE_CHARS: usize = 80;
const MARKET_LISTING_MAX_DESC_CHARS: usize = 500;
const MARKET_LISTING_MAX_DISCOUNT_CHARS: usize = 28;
const MARKET_LISTING_MAX_D_LEN: usize = 64;
const MARKET_LISTING_MAX_IMAGE_REF_BYTES: usize = 256;
const MARKET_LISTING_MAX_PICKUP_AREA_CHARS: usize = 48;
const MARKET_LISTING_TAG_MIN_LEN: usize = 2;
const MARKET_LISTING_TAG_MAX_LEN: usize = 24;
const MARKET_LISTING_MIN_CATEGORY_LEN: usize = 2;

/// Reserved trust/governance keywords rejected case-insensitively inside `member_p2p` `discount`
/// labels (`SEC-FT2-05`).
const RESERVED_DISCOUNT_TRUST_KEYWORDS: &[&str] = &[
    "verified",
    "official",
    "steward",
    "admin",
    "moderator",
];

/// Decision A2 Hard Wallet-Activation Backup Gate: blocks BOTH Receive and Send until `Active` (`NEG-09`).
pub fn require_wallet_backup_active(
    state: WalletBackupState,
    trace_id: &str,
) -> Result<(), DomainError> {
    if state != WalletBackupState::Active {
        return Err(DomainError::new(
            ErrorCode::WalletBackupRequired,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("Decision A2: complete 12-word + 3-word quiz before Receive or Send"));
    }
    Ok(())
}

/// Hard HTTPS-only LNURL check (`NEG-03`).
pub fn validate_lnurl_endpoint_https(url: &str, trace_id: &str) -> Result<(), DomainError> {
    if !url.starts_with("https://") {
        return Err(DomainError::new(
            ErrorCode::WalletPlaintextHttpLnurlBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("plaintext http:// LNURL blocked fail-closed"));
    }
    Ok(())
}

/// Anti-swap check for merchant payout target changes (`72h` window evaluated strictly via `ClockPort` — `SEC-P3-05`).
pub fn check_merchant_payout_target_change(
    pinned_owner_target: &str,
    presented_target: &str,
    target_updated_at_unix: i64,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<(), DomainError> {
    if !pinned_owner_target.eq_ignore_ascii_case(presented_target) {
        return Err(DomainError::new(
            ErrorCode::WalletPaymentTargetMismatch,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("presented payment target does not match Owner-pinned payout target"));
    }

    // Fail-safe on future-dated update (`age < 0` due to backward clock drift) OR `<= 72h` (`SEC-P4S0-07`)
    let age = clock_now_unix.saturating_sub(target_updated_at_unix);
    if age < 0 || (age as u64) <= MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS {
        return Err(DomainError::new(
            ErrorCode::WalletPayoutTargetRecentlyChanged,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("merchant payout target changed within the last 72h (or future-dated)"));
    }

    Ok(())
}

/// Customer-side payout target classification separating persistent reusable merchant targets from
/// single-use ephemeral BOLT11 invoices (`SEC-P4S6-SPEC-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayoutTargetClass {
    /// Reusable merchant target pinned in `LocalPersistencePort` (`merchant_payout_pins`):
    /// - `LightningAddress` (`local@domain`) AND `LnurlHttps` (`https://domain[:443]/.well-known/lnurlp/local[/]`)
    ///   BOTH canonicalize identically to `https://{domain_lower}/.well-known/lnurlp/{local_lower}`.
    /// - Static `SparkAddress` (`spark1...`): trimmed + ASCII lowercase.
    /// - Static L1 Bitcoin address: trimmed + ASCII lowercase for Bech32/Bech32m (`bc1...`),
    ///   exact case-preserved for Base58 (`1...`/`3...`).
    ///
    /// Digest: `lower_hex(SHA-256("pca:payout-target:v1:" || canonical_target))`.
    ReusableMerchantTarget { target_sha256: String },

    /// Single-use ephemeral mainnet BOLT11 invoice (`lnbc...`):
    /// - MUST STILL enforce the 72h warning on `relay_payout_target_updated_at_unix` using
    ///   `lower_hex(SHA-256("pca:payout-target:v1:bolt11:" || invoice_lower))`.
    /// - MUST NEVER be hashed into or overwrite `merchant_payout_pins[merchant_pubkey]`!
    EphemeralBolt11Mainnet { challenge_target_sha256: String },
}

impl PayoutTargetClass {
    /// Returns the canonical 64-hex target digest used for target-bound single-use confirmations.
    #[must_use]
    pub fn challenge_sha256(&self) -> &str {
        match self {
            Self::ReusableMerchantTarget { target_sha256 } => target_sha256.as_str(),
            Self::EphemeralBolt11Mainnet {
                challenge_target_sha256,
            } => challenge_target_sha256.as_str(),
        }
    }
}

/// Zero-PII persistent customer-side merchant payout pin stored in `LocalPersistencePort`
/// under namespace `merchant_payout_pins` (`SEC-P4S6-SPEC-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerchantPayoutPinRecord {
    pub schema_version: u8,
    pub merchant_pubkey_hex64: String,
    pub target_sha256: String,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub last_changed_unix: Option<i64>,
}

/// Decoded persistence row state passed into [`evaluate_customer_payout_pin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredPayoutPinState {
    Missing,
    Valid(MerchantPayoutPinRecord),
    Corrupt,
}

/// Deterministic decision returned by [`evaluate_customer_payout_pin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayoutPinDecision {
    /// Payment may proceed; persist `next_record` ONLY AFTER wallet settlement succeeds!
    Allow { next_record: MerchantPayoutPinRecord },
    /// Payment MUST abort fail-closed with `ErrorCode::WalletPayoutTargetRecentlyChanged`
    /// and issue a volatile target-bound confirmation challenge for `expected_target_sha256`.
    RequireConfirmation {
        expected_target_sha256: String,
        reason: &'static str,
    },
}

/// Domain-separated SHA-256 digest for reusable payout targets (`SEC-P4S6-SPEC-04`).
#[must_use]
pub fn hash_payout_target_v1(canonical_target: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pca:payout-target:v1:");
    hasher.update(canonical_target.as_bytes());
    hex::encode(hasher.finalize())
}

/// Domain-separated SHA-256 digest for ephemeral mainnet BOLT11 confirmation challenges (`SEC-P4S6-SPEC-04`).
#[must_use]
pub fn hash_ephemeral_bolt11_v1(invoice_lower: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pca:payout-target:v1:bolt11:");
    hasher.update(invoice_lower.as_bytes());
    hex::encode(hasher.finalize())
}

/// Returns `true` if `ts_unix` is within the 72h warning window OR future-dated (`clock_now < ts`).
#[must_use]
pub fn is_timestamp_within_72h_or_future(ts_unix: i64, clock_now_unix: i64) -> bool {
    let age = clock_now_unix.saturating_sub(ts_unix);
    age < 0 || (age as u64) <= MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS
}

fn is_valid_lnurl_local_handle(local_lower: &str) -> bool {
    !local_lower.is_empty()
        && local_lower.len() <= 64
        && !local_lower.starts_with('.')
        && !local_lower.ends_with('.')
        && !local_lower.contains("..")
        && local_lower.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b'+')
        })
}

/// Canonicalizes a `SendNip57Zap` recipient target accepting BOTH `local@domain` AND
/// `https://domain[:443]/.well-known/lnurlp/local[/]`, returning
/// `(recipient_domain_lower, canonical_lnurlp_url, target_sha256)` (`SEC-P4S6-SPEC-04`, `SEC-P4S6-SPEC-09`).
///
/// - `http://` -> `ErrorCode::WalletPlaintextHttpLnurlBlocked`
/// - non-public domain / IP literal / non-443 / `@` userinfo / Punycode / malformed URL -> `ErrorCode::WalletLnurlSsrfBlocked`
/// - malformed local handle -> `ErrorCode::HandleFormatInvalid`
pub fn canonicalize_lnurl_recipient(
    raw: &str,
    trace_id: &str,
) -> Result<(String, String, String), DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("malformed LNURL recipient identifier"));
    }

    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        return Err(DomainError::new(
            ErrorCode::WalletPlaintextHttpLnurlBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("plaintext http:// LNURL blocked fail-closed"));
    }

    if trimmed.contains("://") {
        let validated = validate_lnurl_https_url(trimmed, trace_id)?;
        let stripped_path = validated.path_and_query.trim_end_matches('/');
        let prefix = "/.well-known/lnurlp/";
        if stripped_path.len() <= prefix.len()
            || !stripped_path[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("LNURL recipient URL must use /.well-known/lnurlp/<handle> path"));
        }
        let local_raw = &stripped_path[prefix.len()..];
        if local_raw.contains('/') || local_raw.contains('?') {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("unexpected extra path/query segments in LNURL recipient URL"));
        }
        let local_lower = local_raw.to_ascii_lowercase();
        if !is_valid_lnurl_local_handle(&local_lower) {
            return Err(DomainError::new(
                ErrorCode::HandleFormatInvalid,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("invalid LNURL local handle"));
        }
        let canonical_url = format!("https://{}/.well-known/lnurlp/{local_lower}", validated.fqdn);
        let digest = hash_payout_target_v1(&canonical_url);
        return Ok((validated.fqdn, canonical_url, digest));
    }

    if trimmed.contains('/') || trimmed.contains('?') {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("malformed Lightning Address containing path/query characters"));
    }

    let lower = trimmed.to_ascii_lowercase();
    let Some((local, domain)) = lower.split_once('@') else {
        return Err(DomainError::new(
            ErrorCode::HandleFormatInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("recipient_lud16 must be user@domain or https://.../.well-known/lnurlp/user"));
    };

    if domain.contains('@') || !is_valid_public_fqdn(domain) {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("recipient_lud16 domain must be a valid public FQDN"));
    }

    if !is_valid_lnurl_local_handle(local) {
        return Err(DomainError::new(
            ErrorCode::HandleFormatInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("invalid recipient_lud16 local handle"));
    }

    let canonical_url = format!("https://{domain}/.well-known/lnurlp/{local}");
    let digest = hash_payout_target_v1(&canonical_url);
    Ok((domain.to_string(), canonical_url, digest))
}

/// Classifies and hashes any Bitcoin-only payment target for a specific [`BitcoinNetwork`]
/// into [`PayoutTargetClass`] (`SEC-P4S6-SPEC-04`, `SEC-M23-01`).
///
/// Guarantees that `local@domain` and `https://domain[:443]/.well-known/lnurlp/local[/]`
/// ALWAYS produce the exact same `ReusableMerchantTarget { target_sha256 }` digest, and
/// rejects cross-network prefixes fail-closed with `WalletInvoiceMalformed`.
pub fn classify_and_hash_payout_target_for_network(
    raw_target: &str,
    network: BitcoinNetwork,
    trace_id: &str,
) -> Result<PayoutTargetClass, DomainError> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(DomainError::new(
            ErrorCode::WalletInvoiceMalformed,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("empty or malformed payment target"));
    }

    let lower = trimmed.to_ascii_lowercase();

    // 1. Plaintext http:// strictly blocked fail-closed (`NEG-03`)
    if lower.starts_with("http://") {
        return Err(DomainError::new(
            ErrorCode::WalletPlaintextHttpLnurlBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("plaintext http:// LNURL blocked fail-closed"));
    }

    // 2. HTTPS LNURL endpoint -> unify /.well-known/lnurlp/<local>[/] identically with local@domain!
    if lower.starts_with("https://") {
        let validated = validate_lnurl_https_url(trimmed, trace_id)?;
        let stripped = validated.path_and_query.trim_end_matches('/');
        let prefix = "/.well-known/lnurlp/";
        let canonical = if stripped.len() > prefix.len()
            && stripped[..prefix.len()].eq_ignore_ascii_case(prefix)
            && !stripped[prefix.len()..].contains('/')
            && !stripped[prefix.len()..].contains('?')
        {
            let local_lower = stripped[prefix.len()..].to_ascii_lowercase();
            format!("https://{}/.well-known/lnurlp/{local_lower}", validated.fqdn)
        } else if stripped.is_empty() {
            format!("https://{}", validated.fqdn)
        } else {
            format!("https://{}{stripped}", validated.fqdn)
        };
        return Ok(PayoutTargetClass::ReusableMerchantTarget {
            target_sha256: hash_payout_target_v1(&canonical),
        });
    }

    // 3. Lightning Address (`local@domain`) -> canonicalizes IDENTICALLY to `https://domain/.well-known/lnurlp/local`
    if trimmed.contains('@') {
        let (_, _, target_sha256) = canonicalize_lnurl_recipient(trimmed, trace_id)?;
        return Ok(PayoutTargetClass::ReusableMerchantTarget { target_sha256 });
    }

    // 4–6. Network-locked BOLT11, Spark, and Bitcoin L1 targets (cross-network prefixes fail closed!)
    match network {
        BitcoinNetwork::Mainnet => {
            if lower.starts_with("lnbc") && !lower.starts_with("lnbcrt") {
                return Ok(PayoutTargetClass::EphemeralBolt11Mainnet {
                    challenge_target_sha256: hash_ephemeral_bolt11_v1(&lower),
                });
            }
            if lower.starts_with("spark1") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
            if lower.starts_with("bc1q") || lower.starts_with("bc1p") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
            if trimmed.starts_with('1') || trimmed.starts_with('3') {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(trimmed),
                });
            }
        }
        BitcoinNetwork::Regtest => {
            if lower.starts_with("lnbcrt") {
                return Ok(PayoutTargetClass::EphemeralBolt11Mainnet {
                    challenge_target_sha256: hash_ephemeral_bolt11_v1(&lower),
                });
            }
            if lower.starts_with("sparkrt1") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
            if lower.starts_with("bcrt1q") || lower.starts_with("bcrt1p") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
        }
        BitcoinNetwork::Testnet => {
            if lower.starts_with("lntb") && !lower.starts_with("lntbs") {
                return Ok(PayoutTargetClass::EphemeralBolt11Mainnet {
                    challenge_target_sha256: hash_ephemeral_bolt11_v1(&lower),
                });
            }
            if lower.starts_with("sparkt1") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
            if lower.starts_with("tb1q") || lower.starts_with("tb1p") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
            if trimmed.starts_with('m') || trimmed.starts_with('n') || trimmed.starts_with('2') {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(trimmed),
                });
            }
        }
        BitcoinNetwork::Signet => {
            if lower.starts_with("lntbs") {
                return Ok(PayoutTargetClass::EphemeralBolt11Mainnet {
                    challenge_target_sha256: hash_ephemeral_bolt11_v1(&lower),
                });
            }
            if lower.starts_with("sparks1") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
            if lower.starts_with("tb1q") || lower.starts_with("tb1p") {
                return Ok(PayoutTargetClass::ReusableMerchantTarget {
                    target_sha256: hash_payout_target_v1(&lower),
                });
            }
        }
    }

    Err(DomainError::new(
        ErrorCode::WalletInvoiceMalformed,
        "core-protocol-engine::commerce",
        trace_id,
    )
    .with_detail("unsupported or cross-network payment target for payout pin classification"))
}

/// Classifies and hashes any Mainnet Bitcoin-only payment target into [`PayoutTargetClass`] (`SEC-P4S6-SPEC-04`).
///
/// Guarantees that `local@domain` and `https://domain[:443]/.well-known/lnurlp/local[/]`
/// ALWAYS produce the exact same `ReusableMerchantTarget { target_sha256 }` digest!
pub fn classify_and_hash_payout_target_v1(
    raw_target: &str,
    trace_id: &str,
) -> Result<PayoutTargetClass, DomainError> {
    classify_and_hash_payout_target_for_network(raw_target, BitcoinNetwork::Mainnet, trace_id)
}

/// Strictly decodes and validates a `LocalPersistencePort` `merchant_payout_pins` row (`SEC-P4S6-SPEC-04`).
/// Any JSON error, schema version mismatch, key mismatch, or invalid `target_sha256` returns `Err`
/// so callers fail closed as Row 9 (Corrupt Row).
pub fn decode_and_verify_payout_pin_record(
    bytes: &[u8],
    queried_pk: &str,
) -> Result<MerchantPayoutPinRecord, &'static str> {
    if !is_canonical_hex64(queried_pk) {
        return Err("queried merchant_pubkey is not canonical 64-char lowercase hex");
    }
    let rec: MerchantPayoutPinRecord =
        serde_json::from_slice(bytes).map_err(|_| "corrupt merchant payout pin JSON")?;
    if rec.schema_version != MERCHANT_PAYOUT_PIN_SCHEMA_VERSION {
        return Err("unsupported merchant payout pin schema_version");
    }
    if rec.merchant_pubkey_hex64 != queried_pk {
        return Err("merchant payout pin pubkey mismatch");
    }
    if !is_canonical_hex64(&rec.target_sha256) {
        return Err("merchant payout pin target_sha256 is not canonical 64-char lowercase hex");
    }
    Ok(rec)
}

/// Pure 9-row customer-side 72h anti-swap decision engine (`SEC-P4S6-SPEC-04`, Contract §2.4).
///
/// Strictly uses injected `clock_now_unix` (`ClockPort`, `SEC-P3-05`) and requires caller-verified
/// single-use target-bound confirmation (`confirmation_verified_and_consumed`) before allowing
/// recently-changed, swapped, or corrupted pins.
pub fn evaluate_customer_payout_pin(
    merchant_pubkey_hex64: &str,
    presented_target_sha256: &str,
    stored_state: &StoredPayoutPinState,
    relay_payout_target_updated_at_unix: Option<i64>,
    confirmation_verified_and_consumed: bool,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<PayoutPinDecision, DomainError> {
    if !is_canonical_hex64(merchant_pubkey_hex64) {
        return Err(DomainError::new(
            ErrorCode::ProfileMetadataInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("merchant_pubkey must be canonical 64-char lowercase hex"));
    }
    if !is_canonical_hex64(presented_target_sha256) {
        return Err(DomainError::new(
            ErrorCode::WalletInvoiceMalformed,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("presented_target_sha256 must be canonical 64-char lowercase hex"));
    }

    match stored_state {
        // Rows 1, 2, 3: First Sighting (`None`)
        StoredPayoutPinState::Missing => {
            if let Some(relay_ts) = relay_payout_target_updated_at_unix {
                if is_timestamp_within_72h_or_future(relay_ts, clock_now_unix) {
                    if !confirmation_verified_and_consumed {
                        return Ok(PayoutPinDecision::RequireConfirmation {
                            expected_target_sha256: presented_target_sha256.to_string(),
                            reason: "merchant payout target changed within 72h (or future-dated) on first sighting",
                        });
                    }
                    return Ok(PayoutPinDecision::Allow {
                        next_record: MerchantPayoutPinRecord {
                            schema_version: MERCHANT_PAYOUT_PIN_SCHEMA_VERSION,
                            merchant_pubkey_hex64: merchant_pubkey_hex64.to_string(),
                            target_sha256: presented_target_sha256.to_string(),
                            first_seen_unix: clock_now_unix,
                            last_seen_unix: clock_now_unix,
                            last_changed_unix: Some(relay_ts),
                        },
                    });
                }
            }
            Ok(PayoutPinDecision::Allow {
                next_record: MerchantPayoutPinRecord {
                    schema_version: MERCHANT_PAYOUT_PIN_SCHEMA_VERSION,
                    merchant_pubkey_hex64: merchant_pubkey_hex64.to_string(),
                    target_sha256: presented_target_sha256.to_string(),
                    first_seen_unix: clock_now_unix,
                    last_seen_unix: clock_now_unix,
                    last_changed_unix: relay_payout_target_updated_at_unix,
                },
            })
        }

        // Rows 4, 5, 6 (same target) & Rows 7, 8 (SWAP DETECTED!)
        StoredPayoutPinState::Valid(existing) => {
            if existing.target_sha256 == presented_target_sha256 {
                let effective_changed =
                    match (existing.last_changed_unix, relay_payout_target_updated_at_unix) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                if let Some(ts) = effective_changed {
                    if is_timestamp_within_72h_or_future(ts, clock_now_unix) {
                        if !confirmation_verified_and_consumed {
                            return Ok(PayoutPinDecision::RequireConfirmation {
                                expected_target_sha256: presented_target_sha256.to_string(),
                                reason: "pinned merchant payout target changed within last 72h (or future-dated)",
                            });
                        }
                        return Ok(PayoutPinDecision::Allow {
                            next_record: MerchantPayoutPinRecord {
                                schema_version: MERCHANT_PAYOUT_PIN_SCHEMA_VERSION,
                                merchant_pubkey_hex64: merchant_pubkey_hex64.to_string(),
                                target_sha256: existing.target_sha256.clone(),
                                first_seen_unix: existing.first_seen_unix,
                                last_seen_unix: clock_now_unix,
                                last_changed_unix: Some(ts),
                            },
                        });
                    }
                }
                // Row 4: unchanged and > 72h (or None) -> preserve first_seen & last_changed, update last_seen
                Ok(PayoutPinDecision::Allow {
                    next_record: MerchantPayoutPinRecord {
                        schema_version: MERCHANT_PAYOUT_PIN_SCHEMA_VERSION,
                        merchant_pubkey_hex64: merchant_pubkey_hex64.to_string(),
                        target_sha256: existing.target_sha256.clone(),
                        first_seen_unix: existing.first_seen_unix,
                        last_seen_unix: clock_now_unix,
                        last_changed_unix: existing.last_changed_unix,
                    },
                })
            } else {
                // Rows 7 & 8: DIFFERENT target_sha256 -> SWAP DETECTED regardless of relay_ts!
                if !confirmation_verified_and_consumed {
                    return Ok(PayoutPinDecision::RequireConfirmation {
                        expected_target_sha256: presented_target_sha256.to_string(),
                        reason: "merchant payout target differs from customer-pinned target (swap detected)",
                    });
                }
                Ok(PayoutPinDecision::Allow {
                    next_record: MerchantPayoutPinRecord {
                        schema_version: MERCHANT_PAYOUT_PIN_SCHEMA_VERSION,
                        merchant_pubkey_hex64: merchant_pubkey_hex64.to_string(),
                        target_sha256: presented_target_sha256.to_string(),
                        first_seen_unix: existing.first_seen_unix,
                        last_seen_unix: clock_now_unix,
                        last_changed_unix: Some(clock_now_unix),
                    },
                })
            }
        }

        // Row 9: Corrupted row -> fail closed until explicit confirmation, self-heal with last_changed = Some(now)!
        StoredPayoutPinState::Corrupt => {
            if !confirmation_verified_and_consumed {
                return Ok(PayoutPinDecision::RequireConfirmation {
                    expected_target_sha256: presented_target_sha256.to_string(),
                    reason: "corrupted local merchant payout pin record requires confirmation",
                });
            }
            Ok(PayoutPinDecision::Allow {
                next_record: MerchantPayoutPinRecord {
                    schema_version: MERCHANT_PAYOUT_PIN_SCHEMA_VERSION,
                    merchant_pubkey_hex64: merchant_pubkey_hex64.to_string(),
                    target_sha256: presented_target_sha256.to_string(),
                    first_seen_unix: clock_now_unix,
                    last_seen_unix: clock_now_unix,
                    last_changed_unix: Some(clock_now_unix),
                },
            })
        }
    }
}

/// Parses & enforces `NIP-99` `listing_type` discriminator, Decision A1 `shop_manager` anti-swap
/// cross-check (`SEC-P2-004`), and Decision A5 quotas/30-day `NIP-40` expiry (`NEG-08`, `NEG-11`).
#[allow(clippy::too_many_arguments)]
pub fn validate_nip99_marketplace_event(
    event: &NostrEventEnvelope,
    signer_roles: &[CommunityRole],
    owner_pinned_payout_target: Option<&str>,
    delegation_active: bool,
    active_discount_count: usize,
    broadcasts_in_last_24h: usize,
    is_townsquare_promo_broadcast: bool,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<ListingType, DomainError> {
    let listing_types = event.tag_values("listing_type");
    if listing_types.len() != 1 {
        return Err(DomainError::new(
            ErrorCode::MarketplaceListingTypeInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    let raw_type = listing_types[0];

    let listing_type = match raw_type {
        "verified_merchant_discount" => ListingType::VerifiedMerchantDiscount,
        "verified_merchant" => ListingType::VerifiedMerchant,
        "member_p2p" => ListingType::MemberP2p,
        _ => {
            return Err(DomainError::new(
                ErrorCode::MarketplaceListingTypeInvalid,
                "core-protocol-engine::commerce",
                trace_id,
            ));
        }
    };

    if listing_type == ListingType::MemberP2p {
        if signer_roles.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "core-protocol-engine::commerce",
                trace_id,
            ));
        }
        if !signer_roles.iter().any(|r| *r != CommunityRole::Tourist) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("tourist role cannot publish member_p2p marketplace listings"));
        }
        return Ok(ListingType::MemberP2p);
    }

    // Verified Merchant (permanent catalog or time-boxed discount) gate
    let is_owner = signer_roles.contains(&CommunityRole::VerifiedMerchant);
    let is_manager = signer_roles.contains(&CommunityRole::ShopManager);
    let is_cashier = signer_roles.contains(&CommunityRole::CashierPos);

    if is_cashier && !is_owner && !is_manager {
        return Err(DomainError::new(
            ErrorCode::MerchantPosDiscountForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    if !is_owner && !is_manager {
        return Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    if is_manager && !is_owner {
        if !delegation_active {
            return Err(DomainError::new(
                ErrorCode::MerchantDelegationRevoked,
                "core-protocol-engine::commerce",
                trace_id,
            ));
        }
        if event.first_tag_value("shop").is_none()
            || event.first_tag_value("delegation_ref").is_none()
        {
            return Err(DomainError::new(
                ErrorCode::MerchantDelegationRevoked,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("shop_manager listing requires shop and delegation_ref tags"));
        }
    }

    if listing_type == ListingType::VerifiedMerchant {
        return Ok(ListingType::VerifiedMerchant);
    }

    // Mandatory single NIP-40 expiration (strictly in (now, now + 30d]; overflow-proof `abs_diff`)
    let exp_tags = event.tag_values("expiration");
    if exp_tags.len() != 1 {
        return Err(DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    let exp_unix: i64 = exp_tags[0].parse::<i64>().map_err(|_| {
        DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        )
    })?;

    if exp_unix <= clock_now_unix
        || exp_unix.abs_diff(clock_now_unix) > MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS
    {
        return Err(DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    // Mandatory single HTTPS payout_target matching Owner's pinned target (`SEC-P2-004` + `SEC-P4S0-07`)
    let payout_targets = event.tag_values("payout_target");
    if payout_targets.len() != 1 {
        return Err(DomainError::new(
            ErrorCode::MerchantManagerPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("verified_merchant_discount requires exactly one payout_target tag"));
    }
    let event_target = payout_targets[0];
    validate_lnurl_endpoint_https(event_target, trace_id)?;

    // Fail-closed: delegated shop_manager MUST ALWAYS be verified against Owner-pinned payout target!
    if is_manager && !is_owner && owner_pinned_payout_target.is_none() {
        return Err(DomainError::new(
            ErrorCode::MerchantManagerPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("shop_manager listing requires Owner-pinned payout target for cross-verification"));
    }

    if let Some(pinned) = owner_pinned_payout_target {
        if !pinned.eq_ignore_ascii_case(event_target) {
            return Err(DomainError::new(
                ErrorCode::MerchantManagerPayoutEditForbidden,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("event payout_target disagrees with Owner-pinned payout target"));
        }
    }

    // Decision A5 caps
    if active_discount_count >= MERCHANT_MAX_ACTIVE_DISCOUNTS {
        return Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("MERCHANT_MAX_ACTIVE_DISCOUNTS exceeded"));
    }
    if is_townsquare_promo_broadcast && broadcasts_in_last_24h >= MERCHANT_BROADCAST_MAX_PER_24H {
        return Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("MERCHANT_BROADCAST_MAX_PER_24H exceeded"));
    }

    Ok(ListingType::VerifiedMerchantDiscount)
}

/// Evaluates Decision A1 staff capability boundaries (`NEG-06` & `NEG-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerchantOperation {
    GeneratePosInvoice,
    PublishDiscount,
    EditPayoutTarget,
    SpendTreasury,
    ManageStaff,
}

pub fn check_merchant_staff_operation(
    role: CommunityRole,
    delegation_active: bool,
    op: MerchantOperation,
    trace_id: &str,
) -> Result<(), DomainError> {
    if role == CommunityRole::VerifiedMerchant {
        return Ok(());
    }
    if !delegation_active {
        return Err(DomainError::new(
            ErrorCode::MerchantDelegationRevoked,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    match (role, op) {
        (CommunityRole::CashierPos, MerchantOperation::GeneratePosInvoice) => Ok(()),
        (CommunityRole::CashierPos, MerchantOperation::SpendTreasury) => Err(DomainError::new(
            ErrorCode::MerchantPosSpendForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::CashierPos, MerchantOperation::EditPayoutTarget) => Err(DomainError::new(
            ErrorCode::MerchantPosPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::CashierPos, MerchantOperation::PublishDiscount)
        | (CommunityRole::CashierPos, MerchantOperation::ManageStaff) => Err(DomainError::new(
            ErrorCode::MerchantPosDiscountForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::ShopManager, MerchantOperation::GeneratePosInvoice)
        | (CommunityRole::ShopManager, MerchantOperation::PublishDiscount) => Ok(()),
        (CommunityRole::ShopManager, MerchantOperation::SpendTreasury) => Err(DomainError::new(
            ErrorCode::MerchantManagerSpendForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::ShopManager, MerchantOperation::EditPayoutTarget) => Err(DomainError::new(
            ErrorCode::MerchantManagerPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::ShopManager, MerchantOperation::ManageStaff) => Err(DomainError::new(
            ErrorCode::MerchantManagerStaffMgmtForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        _ => Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            "core-protocol-engine::commerce",
            trace_id,
        )),
    }
}

/// Evaluates whether a `merchant_owner` may pause/delete a `staff_pubkey`-authored `kind:30402/30403`
/// event tagged `["shop", owner_shop_pubkey]` (`SEC-P2-004` / `NEG-08`).
#[must_use]
pub fn can_owner_override_staff_listing(
    owner_shop_pubkey: &str,
    staff_event: &NostrEventEnvelope,
) -> bool {
    matches!(staff_event.kind, 30402 | 30403)
        && staff_event.first_tag_value("shop") == Some(owner_shop_pubkey)
}

/// Pure fixed-point `SatsFiatCalculator` & Exchange-Rate Staleness / Divergence Engine (`FE-04`, `NEG-03`).
/// Evaluates staleness strictly via `ClockPort` (`clock_now_unix` — NEVER `last_verified_relay_time_unix`).
#[must_use]
pub fn classify_rate_freshness(fetched_at_unix: i64, clock_now_unix: i64) -> RateFreshnessBand {
    let age = clock_now_unix.saturating_sub(fetched_at_unix);
    if age < 0 {
        RateFreshnessBand::SuppressedSatsOnly24h
    } else if (age as u64) <= EXCHANGE_RATE_STALE_SECONDS {
        RateFreshnessBand::Fresh
    } else if (age as u64) <= EXCHANGE_RATE_SUPPRESS_SECONDS {
        RateFreshnessBand::StaleAmberWarn
    } else {
        RateFreshnessBand::SuppressedSatsOnly24h
    }
}

/// Pure fixed-point normalization converting a Breez Spark fiat rate (`fiat major units per 1 BTC`)
/// into integer `sats_per_major_unit_x100` (`ARCH-M2S3-001` §2.1).
///
/// Rejects `NaN`, `±inf`, `<= 0.0`, or out-of-range values fail-closed with `ExchangeRateUnavailable`.
/// Example: `1 BTC = 10_000_000.0 KES` -> `1 KES = 10.00 sats` -> `1_000`.
pub fn fiat_major_per_btc_to_sats_per_major_x100(
    fiat_per_btc: f64,
    trace_id: &str,
) -> Result<u64, DomainError> {
    if !fiat_per_btc.is_finite() || fiat_per_btc <= 0.0 {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("fiat_per_btc rate must be finite and > 0"));
    }
    let raw = ((100_000_000.0_f64 * 100.0_f64) / fiat_per_btc).round();
    if !raw.is_finite() || raw < 1.0 || raw > (u64::MAX as f64) {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("normalized sats_per_major_unit_x100 out of valid integer bounds"));
    }
    Ok(raw as u64)
}

/// Validates a configurable Quick-Zap default satoshi amount (`1..=QUICK_ZAP_MAX_CONFIG_SATS`)
/// and returns `requires_pin` (`true` strictly when `amount_sats > QUICK_ZAP_CAP_SATS`, `ARCH-M2S3-001` §5.3).
pub fn validate_quick_zap_default_sats(
    amount_sats: u64,
    trace_id: &str,
) -> Result<bool, DomainError> {
    if amount_sats == 0 || amount_sats > QUICK_ZAP_MAX_CONFIG_SATS {
        return Err(DomainError::new(
            ErrorCode::WalletInvoiceMalformed,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("quick_zap_default_sats must be within 1..=5_000 sats"));
    }
    Ok(amount_sats > QUICK_ZAP_CAP_SATS)
}

/// Unified Smart Send target classification kind (`ARCH-M2S3-001` §5.1 & §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartSendTargetKind {
    Bolt11,
    LightningAddress,
    LnurlHttps,
    SparkAddress,
    BitcoinL1,
}

/// Deterministic Smart Send classification result (`ARCH-M2S3-001` §5.1 & §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSendTargetClassification {
    pub target_kind: SmartSendTargetKind,
    pub canonical_target: String,
    pub embedded_amount_sats: Option<u64>,
    pub requires_pin: bool,
}

fn is_valid_base58_char(b: u8) -> bool {
    matches!(
        b,
        b'1'..=b'9'
            | b'A'..=b'H'
            | b'J'..=b'N'
            | b'P'..=b'Z'
            | b'a'..=b'k'
            | b'm'..=b'z'
    )
}

fn strip_optional_payment_uri_prefix(raw: &str) -> &str {
    if raw.len() > 10 && raw[..10].eq_ignore_ascii_case("lightning:") {
        &raw[10..]
    } else if raw.len() > 8 && raw[..8].eq_ignore_ascii_case("bitcoin:") {
        let rest = &raw[8..];
        if !rest.contains('?') {
            rest
        } else {
            raw
        }
    } else {
        raw
    }
}

/// Pure Bitcoin-only Smart Send classifier accepting BOLT11, Lightning Address (`user@domain`),
/// `https://` LNURL / Bech32 `lnurl1...`, Spark Address (`spark1...`/`sparkrt1...`), and
/// On-Chain Bitcoin L1 (`bc1...`/`1...`/`3...` on Mainnet; `bcrt1...` on Regtest).
///
/// Fails closed on `http://` (`WalletPlaintextHttpLnurlBlocked`), cross-network prefixes,
/// malformed Bech32 checksums, and all non-Bitcoin/token strings (`ARCH-M2S3-001` §5.1).
pub fn classify_smart_send_target(
    raw: &str,
    active_network: BitcoinNetwork,
    trace_id: &str,
) -> Result<SmartSendTargetClassification, DomainError> {
    let trimmed_outer = raw.trim();
    if trimmed_outer.is_empty()
        || !trimmed_outer.is_ascii()
        || has_forbidden_control_or_bidi(trimmed_outer, false)
        || trimmed_outer
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(DomainError::new(
            ErrorCode::WalletInvoiceMalformed,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("empty or malformed payment target"));
    }

    let trimmed = strip_optional_payment_uri_prefix(trimmed_outer);
    let lower = trimmed.to_ascii_lowercase();

    // 1. Plaintext http:// hard-blocked fail-closed (`NEG-03`)
    if lower.starts_with("http://") {
        return Err(DomainError::new(
            ErrorCode::WalletPlaintextHttpLnurlBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("plaintext http:// LNURL blocked fail-closed"));
    }

    // 2. Bech32 `lnurl1...` -> decode to UTF-8 URL and enforce HTTPS-only + SSRF public FQDN
    if lower.starts_with("lnurl1") {
        let decoded_url = decode_bech32_lnurl_utf8(trimmed).ok_or_else(|| {
            DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("malformed Bech32 lnurl1 payload or checksum")
        })?;
        let decoded_trimmed = decoded_url.trim();
        let decoded_lower = decoded_trimmed.to_ascii_lowercase();
        if decoded_lower.starts_with("http://") {
            return Err(DomainError::new(
                ErrorCode::WalletPlaintextHttpLnurlBlocked,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("decoded lnurl1 points to plaintext http:// (blocked fail-closed)"));
        }
        let validated = validate_lnurl_https_url(decoded_trimmed, trace_id)?;
        let canonical_target = format!("https://{}{}", validated.fqdn, validated.path_and_query);
        return Ok(SmartSendTargetClassification {
            target_kind: SmartSendTargetKind::LnurlHttps,
            canonical_target,
            embedded_amount_sats: None,
            requires_pin: false,
        });
    }

    // 3. Direct HTTPS LNURL endpoint
    if lower.starts_with("https://") {
        let validated = validate_lnurl_https_url(trimmed, trace_id)?;
        let canonical_target = format!("https://{}{}", validated.fqdn, validated.path_and_query);
        return Ok(SmartSendTargetClassification {
            target_kind: SmartSendTargetKind::LnurlHttps,
            canonical_target,
            embedded_amount_sats: None,
            requires_pin: false,
        });
    }

    // 4. Lightning Address (`user@public.fqdn`)
    if trimmed.contains('@') {
        let _ = canonicalize_lnurl_recipient(trimmed, trace_id)?;
        return Ok(SmartSendTargetClassification {
            target_kind: SmartSendTargetKind::LightningAddress,
            canonical_target: lower,
            embedded_amount_sats: None,
            requires_pin: false,
        });
    }

    // 5. BOLT11 Invoice (`lnbc...`, `lnbcrt...`, `lntb...`, `lntbs...`)
    if lower.starts_with("lnbc") || lower.starts_with("lntb") {
        if trimmed.len() < 20 || trimmed.len() > 2_048 || !is_uniform_ascii_case(trimmed) {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("BOLT11 invoice failed length or uniform ASCII case check"));
        }
        let Some((hrp, data_part)) = lower.rsplit_once('1') else {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("BOLT11 missing Bech32 separator '1'"));
        };
        if data_part.len() < 12 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("BOLT11 data payload shorter than minimum length"));
        }
        let expected_prefix = match active_network {
            BitcoinNetwork::Mainnet => "lnbc",
            BitcoinNetwork::Regtest => "lnbcrt",
            BitcoinNetwork::Testnet => "lntb",
            BitcoinNetwork::Signet => "lntbs",
        };
        // Reject cross-network prefixes explicitly (e.g., `lnbcrt` on Mainnet, `lnbc` on Regtest)
        let is_regtest_hrp = hrp.starts_with("lnbcrt");
        let is_signet_hrp = hrp.starts_with("lntbs");
        let network_matches = match active_network {
            BitcoinNetwork::Mainnet => hrp.starts_with("lnbc") && !is_regtest_hrp,
            BitcoinNetwork::Regtest => is_regtest_hrp,
            BitcoinNetwork::Testnet => hrp.starts_with("lntb") && !is_signet_hrp,
            BitcoinNetwork::Signet => is_signet_hrp,
        };
        if !network_matches {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("BOLT11 network HRP does not match active Bitcoin network"));
        }

        let mut data_fe5 = Vec::with_capacity(data_part.len());
        for b in data_part.bytes() {
            data_fe5.push(bech32_char_to_fe5(b).ok_or_else(|| {
                DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "core-protocol-engine::commerce",
                    trace_id,
                )
                .with_detail("invalid Bech32 character in BOLT11")
            })?);
        }
        if !bech32_verify_checksum(hrp, &data_fe5) {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("BOLT11 BIP-173 Bech32 checksum verification failed"));
        }

        let amount_part = &hrp[expected_prefix.len()..];
        let parsed_msat = parse_bolt11_amount_msat(amount_part).ok_or_else(|| {
            DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("invalid BOLT11 HRP amount specification")
        })?;
        let embedded_amount_sats = match parsed_msat {
            None => None,
            Some(msat) => {
                if msat < 1_000 || msat % 1_000 != 0 {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "core-protocol-engine::commerce",
                        trace_id,
                    )
                    .with_detail("BOLT11 sub-satoshi msat amount rejected"));
                }
                let sats = msat / 1_000;
                if sats == 0 || sats > MAX_BOLT11_AMOUNT_SATS {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "core-protocol-engine::commerce",
                        trace_id,
                    )
                    .with_detail("BOLT11 amount outside 1..=100_000_000 sats"));
                }
                Some(sats)
            }
        };

        return Ok(SmartSendTargetClassification {
            target_kind: SmartSendTargetKind::Bolt11,
            canonical_target: lower,
            embedded_amount_sats,
            requires_pin: embedded_amount_sats.is_some_and(|s| s > QUICK_ZAP_CAP_SATS),
        });
    }

    // 6. Spark Address (`spark1...`, `sparkrt1...`, `sparkt1...`, `sparks1...`)
    if lower.starts_with("spark1")
        || lower.starts_with("sparkrt1")
        || lower.starts_with("sparkt1")
        || lower.starts_with("sparks1")
    {
        let expected_prefix = match active_network {
            BitcoinNetwork::Mainnet => "spark1",
            BitcoinNetwork::Regtest => "sparkrt1",
            BitcoinNetwork::Testnet => "sparkt1",
            BitcoinNetwork::Signet => "sparks1",
        };
        if !lower.starts_with(expected_prefix)
            || !is_uniform_ascii_case(trimmed)
            || lower.len() < 16
            || lower.len() > 256
        {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("Spark address prefix or format does not match active Bitcoin network"));
        }
        let data_part = &lower[expected_prefix.len()..];
        if data_part.len() < 8 || !data_part.bytes().all(|b| bech32_char_to_fe5(b).is_some()) {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("invalid Bech32 payload characters in Spark address"));
        }
        return Ok(SmartSendTargetClassification {
            target_kind: SmartSendTargetKind::SparkAddress,
            canonical_target: lower,
            embedded_amount_sats: None,
            requires_pin: false,
        });
    }

    // 7. On-Chain Bitcoin L1 (`bc1q`/`bc1p`/`1`/`3` on Mainnet; `bcrt1q`/`bcrt1p` on Regtest; `tb1` on Testnet/Signet)
    let looks_like_bech32_l1 =
        lower.starts_with("bc1") || lower.starts_with("bcrt1") || lower.starts_with("tb1");
    let looks_like_base58_l1 = (26..=35).contains(&trimmed.len())
        && (trimmed.starts_with('1')
            || trimmed.starts_with('3')
            || trimmed.starts_with('m')
            || trimmed.starts_with('n')
            || trimmed.starts_with('2'))
        && trimmed.bytes().all(is_valid_base58_char);
    if looks_like_bech32_l1 || looks_like_base58_l1 {
        let candidate = if looks_like_bech32_l1 {
            if !is_uniform_ascii_case(trimmed) {
                return Err(DomainError::new(
                    ErrorCode::WalletOnchainAddressInvalid,
                    "core-protocol-engine::commerce",
                    trace_id,
                )
                .with_detail("mixed-case Bech32 Bitcoin L1 address rejected"));
            }
            lower.as_str()
        } else {
            trimmed
        };
        validate_l1_address_network(candidate, active_network, trace_id)?;
        return Ok(SmartSendTargetClassification {
            target_kind: SmartSendTargetKind::BitcoinL1,
            canonical_target: candidate.to_string(),
            embedded_amount_sats: None,
            requires_pin: true,
        });
    }

    // 8. Anything else (tokens, EVM 0x..., Solana, arbitrary strings) fails closed (`SEC-P3-05`)
    Err(DomainError::new(
        ErrorCode::WalletInvoiceMalformed,
        "core-protocol-engine::commerce",
        trace_id,
    )
    .with_detail("unrecognized or non-Bitcoin payment target rejected fail-closed"))
}

/// Multi-source exchange-rate divergence guard (`> 5%` = `> 500 bps` holds prior known-good median — `NEG-03`).
pub fn select_rate_with_divergence_guard(
    source_a_sats_per_major_x100: u64,
    source_b_sats_per_major_x100: u64,
    prior_known_good_x100: u64,
    trace_id: &str,
) -> Result<u64, (ErrorCode, u64, DomainError)> {
    if source_a_sats_per_major_x100 == 0 || source_b_sats_per_major_x100 == 0 {
        return Err((
            ErrorCode::ExchangeRateUnavailable,
            prior_known_good_x100,
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                "core-protocol-engine::commerce",
                trace_id,
            ),
        ));
    }

    let min_v = source_a_sats_per_major_x100.min(source_b_sats_per_major_x100) as u128;
    let max_v = source_a_sats_per_major_x100.max(source_b_sats_per_major_x100) as u128;
    let diff = max_v - min_v;
    // Strict inequality: diff / min > 500 / 10_000  <=>  diff * 10_000 > min * 500
    if diff * 10_000 > min_v * (EXCHANGE_RATE_MAX_DIVERGENCE_BPS as u128) {
        return Err((
            ErrorCode::ExchangeRateDivergenceGuard,
            prior_known_good_x100,
            DomainError::new(
                ErrorCode::ExchangeRateDivergenceGuard,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("inter-source rate divergence exceeded 5%; holding prior median"),
        ));
    }

    Ok(((min_v + max_v) / 2) as u64)
}

/// Pure integer `sats -> minor fiat units` (e.g., cents) conversion enforcing `> 24h` suppression.
pub fn convert_sats_to_fiat_minor(
    sats: u64,
    snapshot: &ExchangeRateSnapshot,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<(u64, RateFreshnessBand), DomainError> {
    let band = classify_rate_freshness(snapshot.fetched_at_unix, clock_now_unix);
    if band == RateFreshnessBand::SuppressedSatsOnly24h {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateSuppressed24h,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("fiat rate older than 24h; Sats-Only safety mode active"));
    }
    if snapshot.sats_per_major_unit_x100 == 0 {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    // sats_per_major_unit_x100 = sats per (1.00 major * 1/100) -> minor units (cents) = (sats * 10_000) / rate_x100
    let minor = ((sats as u128) * 10_000) / (snapshot.sats_per_major_unit_x100 as u128);
    Ok((minor as u64, band))
}

/// Validates L1 Bitcoin address prefix for the active network (`ADR-0003` §4.1 & `SEC-EXP-05`).
pub fn validate_l1_address_network(
    address: &str,
    network: BitcoinNetwork,
    trace_id: &str,
) -> Result<(), DomainError> {
    let addr = address.trim();
    if addr.len() < 26 || addr.len() > 90 || !addr.is_ascii() {
        return Err(DomainError::new(
            ErrorCode::WalletOnchainAddressInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    let valid_prefix = match network {
        BitcoinNetwork::Mainnet => {
            addr.starts_with("bc1q")
                || addr.starts_with("bc1p")
                || addr.starts_with('1')
                || addr.starts_with('3')
        }
        BitcoinNetwork::Testnet | BitcoinNetwork::Signet => {
            addr.starts_with("tb1q")
                || addr.starts_with("tb1p")
                || addr.starts_with('m')
                || addr.starts_with('n')
                || addr.starts_with('2')
        }
        BitcoinNetwork::Regtest => addr.starts_with("bcrt1q") || addr.starts_with("bcrt1p"),
    };
    if !valid_prefix {
        return Err(DomainError::new(
            ErrorCode::WalletOnchainAddressInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("L1 address prefix does not match active Bitcoin network"));
    }
    Ok(())
}

/// Formats a full Bitcoin L1 address into non-truncated 4-character LTR confirmation chunks (`SEC-EXP-05`).
#[must_use]
pub fn format_chunked_l1_address(address: &str) -> String {
    let chars: Vec<char> = address.trim().chars().collect();
    chars
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Evaluates L1 withdraw dust floor (`< 546 sats`), `> 20%` dust-exit warning (`SEC-P1-007`),
/// and Spend PIN mandatory rule (`L1` withdraw NEVER bypasses Spend PIN via `QUICK_ZAP_CAP_SATS`).
pub fn evaluate_l1_withdraw_safety(
    balance_sats: u64,
    amount_sats: u64,
    estimated_fee_sats: u64,
    spend_pin_unlocked: bool,
    trace_id: &str,
) -> Result<bool, DomainError> {
    if !spend_pin_unlocked {
        return Err(DomainError::new(
            ErrorCode::PinLockedCooldown,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("L1 on-chain withdraw always requires fresh Spend PIN / Biometric"));
    }
    if amount_sats < L1_DUST_MIN_SATS {
        return Err(DomainError::new(
            ErrorCode::WalletOnchainDustBelowMin,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    if amount_sats.saturating_add(estimated_fee_sats) > balance_sats {
        return Err(DomainError::new(
            ErrorCode::WalletInsufficientBalance,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    Ok(is_dust_exit_warning(balance_sats, estimated_fee_sats))
}

/// Pure dust-exit warning formula (`PHASE_2_INTEGRATION_CONTRACTS.md` `INT-04` / `NEG-09`):
/// `dust_exit_warning = (balance > 0) && ((fee / balance > 0.20) || (balance < fee + 546))`
/// Strict `> 20%`: `0.20` does NOT warn, `0.21` warns!
#[must_use]
pub fn is_dust_exit_warning(balance_sats: u64, estimated_exit_fee_sats: u64) -> bool {
    if balance_sats == 0 {
        return false;
    }
    let ratio_exceeds_20pct = (estimated_exit_fee_sats as u128) * 10_000
        > (balance_sats as u128) * (L1_EXIT_FEE_RATIO_WARN_BPS as u128);
    let below_fee_plus_dust = balance_sats < estimated_exit_fee_sats.saturating_add(L1_DUST_MIN_SATS);
    ratio_exceeds_20pct || below_fee_plus_dust
}

/// Checks if a Lightning payment requires Spend PIN unlock (`> QUICK_ZAP_CAP_SATS`, non-community target, or active warning).
#[must_use]
pub fn requires_spend_pin(
    amount_sats: u64,
    is_verified_community_quick_zap: bool,
    has_active_warning: bool,
    user_quick_zap_cap_sats: Option<u64>,
) -> bool {
    let cap = user_quick_zap_cap_sats.unwrap_or(QUICK_ZAP_CAP_SATS);
    has_active_warning || !is_verified_community_quick_zap || amount_sats > cap || cap == 0
}

/// Returns `true` if `s` contains disallowed ASCII control chars or ANY Unicode BiDi / invisible
/// formatting codepoint (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200B..=U+200F`, `U+FEFF`,
/// `U+061C` Arabic Letter Mark, `U+2060` Word Joiner, or `U+00AD` Soft Hyphen — `SEC-FT2-04`).
#[must_use]
fn has_forbidden_listing_control_or_bidi(s: &str, allow_newline: bool) -> bool {
    has_forbidden_control_or_bidi(s, allow_newline)
        || s.chars()
            .any(|ch| matches!(ch, '\u{061C}' | '\u{2060}' | '\u{00AD}'))
}

fn listing_invalid(trace_id: &str, detail: &'static str) -> DomainError {
    DomainError::new(
        ErrorCode::MarketplaceListingTypeInvalid,
        "core-protocol-engine::commerce",
        trace_id,
    )
    .with_detail(detail)
}

fn validate_listing_plain_text(
    text: &str,
    allow_newline: bool,
    trace_id: &str,
) -> Result<(), DomainError> {
    if contains_gps_pattern(&text.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("GPS coordinate or map URL forbidden in kind:30402 listing"));
    }
    if text.contains('<')
        || text.contains('>')
        || reject_raw_html_or_script(text, trace_id).is_err()
    {
        return Err(listing_invalid(
            trace_id,
            "HTML, script, or angle brackets forbidden in kind:30402 listing",
        ));
    }
    if has_forbidden_listing_control_or_bidi(text, allow_newline) {
        return Err(listing_invalid(
            trace_id,
            "forbidden control or Unicode BiDi/invisible character in kind:30402 listing",
        ));
    }
    Ok(())
}

fn validate_market_listing_d_slug(slug: &str, trace_id: &str) -> Result<(), DomainError> {
    if slug.is_empty()
        || slug.len() > MARKET_LISTING_MAX_D_LEN
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 d-tag slug must be 1..=64 lowercase ASCII [a-z0-9_-]",
        ));
    }
    Ok(())
}

/// Validates `^[1-9][0-9]{0,11}(\.[0-9]{1,2})?$`.
fn is_valid_price_amount_str(raw: &str) -> bool {
    if !raw.is_ascii() || raw.is_empty() {
        return false;
    }
    let (int_part, frac_part) = match raw.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return false;
            }
            (i, Some(f))
        }
        None => (raw, None),
    };
    let int_bytes = int_part.as_bytes();
    if int_bytes.is_empty()
        || int_bytes.len() > 12
        || !(b'1'..=b'9').contains(&int_bytes[0])
        || !int_bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    if let Some(frac) = frac_part {
        let frac_bytes = frac.as_bytes();
        if frac_bytes.is_empty()
            || frac_bytes.len() > 2
            || !frac_bytes.iter().all(u8::is_ascii_digit)
        {
            return false;
        }
    }
    true
}

fn is_valid_listing_currency(currency: &str) -> bool {
    currency.len() == 3 && currency.bytes().all(|b| b.is_ascii_uppercase())
}

/// Strictly validates a `kind: 30402` `["image", ref]` value (`SEC-FT2-04`):
/// - `<= 256` bytes, zero `?`/`#`/`\`/`@`/`<`/`>`/whitespace/control/BiDi/`U+061C`/`U+2060`/`U+00AD`.
/// - Permits ONLY:
///   1. `blossom://<64-lower-hex>` (exact 74 bytes), OR
///   2. `https://<pinned-community-blossom-host>/blossom/<64-lower-hex>` (failing closed whenever
///      `community_blossom_origin` is `None`!).
pub fn validate_market_listing_image_ref(
    raw_ref: &str,
    community_blossom_origin: Option<&str>,
    trace_id: &str,
) -> Result<String, DomainError> {
    if raw_ref.is_empty()
        || raw_ref.len() > MARKET_LISTING_MAX_IMAGE_REF_BYTES
        || has_forbidden_listing_control_or_bidi(raw_ref, false)
        || raw_ref.chars().any(char::is_whitespace)
        || raw_ref
            .bytes()
            .any(|b| matches!(b, b'?' | b'#' | b'\\' | b'@' | b'<' | b'>' | b'%'))
        || reject_raw_html_or_script(raw_ref, trace_id).is_err()
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 image_ref contains forbidden characters or exceeds 256 bytes",
        ));
    }

    if contains_gps_pattern(&raw_ref.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("GPS pattern forbidden in kind:30402 image_ref"));
    }

    if let Some(hex_hash) = raw_ref.strip_prefix("blossom://") {
        if raw_ref.len() == 74 && is_canonical_hex64(hex_hash) {
            return Ok(raw_ref.to_string());
        }
        return Err(listing_invalid(
            trace_id,
            "blossom:// image_ref must carry canonical 64-char lowercase hex sha256",
        ));
    }

    if raw_ref.starts_with("https://") {
        let Some(origin) = community_blossom_origin else {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref rejected fail-closed without pinned community_blossom_origin",
            ));
        };
        let (pinned_host, _) = validate_public_https_url(origin, trace_id).map_err(|err| {
            if err.code == ErrorCode::ZeroGpsViolation {
                err
            } else {
                listing_invalid(trace_id, "invalid community_blossom_origin URL")
            }
        })?;
        let (media_host, _) = validate_public_https_url(raw_ref, trace_id).map_err(|err| {
            if err.code == ErrorCode::ZeroGpsViolation {
                err
            } else {
                listing_invalid(trace_id, "invalid https:// image_ref URL")
            }
        })?;
        if media_host != pinned_host {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref host does not match pinned community_blossom_origin",
            ));
        }
        let expected_prefix = format!("https://{pinned_host}/blossom/");
        let Some(hex_hash) = raw_ref.strip_prefix(&expected_prefix) else {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref must match https://<pinned-host>/blossom/<64-lower-hex>",
            ));
        };
        if !is_canonical_hex64(hex_hash) {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref path hash must be canonical 64-char lowercase hex",
            ));
        }
        return Ok(raw_ref.to_string());
    }

    Err(listing_invalid(
        trace_id,
        "kind:30402 image_ref must use blossom://<64hex> or pinned community https:// origin",
    ))
}

/// Validates community `p2p_listing_expiry_days` strictly within `1..=365` days.
pub fn validate_market_p2p_expiry_days(days: u32, trace_id: &str) -> Result<u32, DomainError> {
    if !(MIN_MARKET_P2P_EXPIRY_DAYS..=MAX_MARKET_P2P_EXPIRY_DAYS).contains(&days) {
        return Err(DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("p2p_listing_expiry_days must be within 1..=365"));
    }
    Ok(days)
}

/// Validates a free search tag for `kind: 30402`: ASCII lowercase `[a-z0-9-]`, `2..=24` chars,
/// no leading/trailing hyphen, rejecting reserved trust keywords & HTML/BiDi/GPS.
pub fn validate_market_search_tag(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    validate_listing_plain_text(raw, false, trace_id)?;
    let bytes = raw.as_bytes();
    if bytes.len() < MARKET_LISTING_TAG_MIN_LEN
        || bytes.len() > MARKET_LISTING_TAG_MAX_LEN
        || raw.starts_with('-')
        || raw.ends_with('-')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        || !bytes
            .iter()
            .any(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 search tag must be 2..=24 ASCII lowercase [a-z0-9-]",
        ));
    }
    if RESERVED_DISCOUNT_TRUST_KEYWORDS
        .iter()
        .any(|kw| raw.contains(kw))
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 search tag cannot contain reserved trust/governance keywords",
        ));
    }
    Ok(raw.to_string())
}

/// Validates an optional `["location", pickup_area]` coarse pickup area label (`1..=48` chars,
/// zero HTML/BiDi/control chars, hard-rejecting any GPS coordinate or map URL with `ZeroGpsViolation`).
pub fn validate_market_pickup_area(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let lower = raw.to_ascii_lowercase();
    if contains_gps_pattern(&lower)
        || lower.contains("geo:")
        || lower.contains("maps.google.com")
        || lower.contains("openstreetmap.org")
    {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("coordinate or map URL forbidden in kind:30402 location tag"));
    }
    validate_listing_plain_text(raw, false, trace_id)?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw.chars().count() > MARKET_LISTING_MAX_PICKUP_AREA_CHARS
        || trimmed.chars().count() > MARKET_LISTING_MAX_PICKUP_AREA_CHARS
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 pickup_area must be 1..=48 Unicode scalar chars",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates a single market category label (`2..=32` Unicode scalar chars, plain text,
/// zero HTML/BiDi/control/invisible chars/GPS/map URLs, zero reserved trust/governance keywords).
fn validate_single_market_category_label(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let lower_raw = raw.to_ascii_lowercase();
    if contains_gps_pattern(&lower_raw)
        || lower_raw.contains("geo:")
        || lower_raw.contains("maps.google.com")
        || lower_raw.contains("openstreetmap.org")
    {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("GPS coordinate or map URL forbidden in community market category"));
    }
    validate_listing_plain_text(raw, false, trace_id)?;
    let trimmed = raw.trim();
    let trimmed_chars = trimmed.chars().count();
    if !(MARKET_LISTING_MIN_CATEGORY_LEN..=MARKET_LISTING_MAX_CATEGORY_LEN)
        .contains(&trimmed_chars)
        || raw.chars().count() > MARKET_LISTING_MAX_CATEGORY_LEN
    {
        return Err(listing_invalid(
            trace_id,
            "community market category must be 2..=32 Unicode scalar chars",
        ));
    }
    let lower = trimmed.to_lowercase();
    if RESERVED_DISCOUNT_TRUST_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
    {
        return Err(listing_invalid(
            trace_id,
            "community market category cannot contain reserved trust/governance keywords",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates a community's custom NIP-11 `market_categories` allowlist:
/// - `1..=20` (`MARKET_LISTING_MAX_CUSTOM_CATEGORIES`) unique non-empty categories (case-insensitive uniqueness)
/// - `2..=32` (`MARKET_LISTING_MAX_CATEGORY_LEN`) Unicode scalar chars each
/// - plain text: zero HTML/script/angle brackets, zero BiDi/control/invisible chars, zero GPS/map URLs
/// - zero reserved trust/governance keywords (`verified`, `official`, `steward`, `admin`, `moderator`).
pub fn validate_community_market_categories(
    raw: &[String],
    trace_id: &str,
) -> Result<Vec<String>, DomainError> {
    if raw.is_empty() || raw.len() > MARKET_LISTING_MAX_CUSTOM_CATEGORIES {
        return Err(listing_invalid(
            trace_id,
            "community market_categories must contain 1..=20 unique categories",
        ));
    }
    let mut validated = Vec::with_capacity(raw.len());
    let mut seen_lower: Vec<String> = Vec::with_capacity(raw.len());
    for item in raw {
        let clean = validate_single_market_category_label(item, trace_id)?;
        let key = clean.to_lowercase();
        if seen_lower.contains(&key) {
            return Err(listing_invalid(
                trace_id,
                "duplicate category forbidden in community market_categories",
            ));
        }
        seen_lower.push(key);
        validated.push(clean);
    }
    Ok(validated)
}

/// Validates a listing's category against an optional community custom category allowlist,
/// falling back to the 12 canonical [`MARKET_LISTING_CATEGORIES`] when `custom_categories` is `None`.
pub fn validate_market_category_with_allowlist(
    category: &str,
    custom_categories: Option<&[String]>,
    trace_id: &str,
) -> Result<String, DomainError> {
    let clean = validate_single_market_category_label(category, trace_id)?;
    match custom_categories {
        Some(custom) => {
            let validated_allowlist = validate_community_market_categories(custom, trace_id)?;
            if validated_allowlist.iter().any(|allowed| allowed == &clean) {
                Ok(clean)
            } else {
                Err(listing_invalid(
                    trace_id,
                    "kind:30402 category is not in the active community's allowed categories",
                ))
            }
        }
        None => {
            if MARKET_LISTING_CATEGORIES.contains(&clean.as_str()) {
                Ok(clean)
            } else {
                Err(listing_invalid(
                    trace_id,
                    "kind:30402 category is not in the default allowed market categories",
                ))
            }
        }
    }
}

/// Shared zero-I/O validator for NIP-99 `kind: 30402` Community Market Listings invoked identically
/// by `crates/app-runtime` (pre-sign) and `services/relay-server` (ingest) (`SEC-FT2-02`,
/// `SEC-FT2-04`, `SEC-FT2-05`, `NEG-05`).
pub fn validate_market_listing_30402(
    event: &NostrEventEnvelope,
    community_blossom_origin: Option<&str>,
    trace_id: &str,
) -> Result<ListingType, DomainError> {
    validate_market_listing_30402_with_categories(event, community_blossom_origin, None, trace_id)
}

/// Shared zero-I/O validator for NIP-99 `kind: 30402` Community Market Listings supporting an
/// optional community custom category allowlist (falling back to [`MARKET_LISTING_CATEGORIES`]
/// when `custom_categories` is `None`).
pub fn validate_market_listing_30402_with_categories(
    event: &NostrEventEnvelope,
    community_blossom_origin: Option<&str>,
    custom_categories: Option<&[String]>,
    trace_id: &str,
) -> Result<ListingType, DomainError> {
    if event.kind != 30402 {
        return Err(listing_invalid(trace_id, "expected kind:30402 market listing"));
    }

    // 1. Strict NIP-70 `["-"]`: exact count == 1 AND exact tag array length == 1 (`SEC-FT2-02`)
    let dash_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("-"))
        .collect();
    if dash_tags.len() != 1 || dash_tags[0].len() != 1 {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("kind:30402 requires exactly one NIP-70 ['-'] tag of length 1"));
    }

    // 2. Tightened Zero-GPS (`NEG-05`) & HTML/BiDi hygiene across ALL kind:30402 events
    if contains_gps_pattern(&event.content.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("GPS coordinate or map URL forbidden in kind:30402 content"));
    }
    if event.content.chars().count() > MARKET_LISTING_MAX_DESC_CHARS {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 content exceeds 500 characters",
        ));
    }
    validate_listing_plain_text(&event.content, true, trace_id)?;

    let mut image_tag_count = 0usize;
    let mut location_tag_count = 0usize;
    for tag in &event.tags {
        let Some(key) = tag.first().map(String::as_str) else {
            return Err(listing_invalid(trace_id, "empty tag array in kind:30402"));
        };
        if key == "g" {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("geohash g-tag of any length forbidden on kind:30402"));
        }
        if key == "location" {
            location_tag_count += 1;
            if location_tag_count > 1 || tag.len() != 2 {
                return Err(listing_invalid(
                    trace_id,
                    "kind:30402 allows at most one ['location', pickup_area] tag",
                ));
            }
            let _ = validate_market_pickup_area(&tag[1], trace_id)?;
            continue;
        }
        if key == "image" {
            image_tag_count += 1;
            if image_tag_count > MARKET_LISTING_MAX_PHOTOS || tag.len() != 2 {
                return Err(listing_invalid(
                    trace_id,
                    "kind:30402 allows at most 4 ['image', ref] tags",
                ));
            }
            let _ = validate_market_listing_image_ref(&tag[1], community_blossom_origin, trace_id)?;
            continue;
        }
        let allow_newline = key == "summary";
        for val in tag.iter().skip(1) {
            validate_listing_plain_text(val, allow_newline, trace_id)?;
        }
    }

    // 3. Required single `["listing_type", "member_p2p" | "verified_merchant" | "verified_merchant_discount"]`
    let listing_type_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("listing_type"))
        .collect();
    if listing_type_tags.len() != 1 || listing_type_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 requires exactly one ['listing_type', type] tag",
        ));
    }
    let listing_type = match listing_type_tags[0][1].as_str() {
        "member_p2p" => ListingType::MemberP2p,
        "verified_merchant" => ListingType::VerifiedMerchant,
        "verified_merchant_discount" => ListingType::VerifiedMerchantDiscount,
        _ => {
            return Err(listing_invalid(
                trace_id,
                "unknown kind:30402 listing_type value",
            ));
        }
    };

    // 4. Single `["d", slug]` tag check (required for `member_p2p` & `verified_merchant`,
    // optional 0..=1 for minimal `verified_merchant_discount` preserving `NEG-08` compatibility)
    let d_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("d"))
        .collect();
    if d_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "duplicate 'd' tags forbidden on kind:30402",
        ));
    }
    if let Some(d_tag) = d_tags.first() {
        if d_tag.len() != 2 {
            return Err(listing_invalid(
                trace_id,
                "kind:30402 'd' tag must have exact form ['d', slug]",
            ));
        }
        validate_market_listing_d_slug(&d_tag[1], trace_id)?;
    } else if listing_type != ListingType::VerifiedMerchantDiscount {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 catalog listing requires exactly one ['d', slug] tag",
        ));
    }

    if listing_type == ListingType::VerifiedMerchantDiscount {
        return Ok(ListingType::VerifiedMerchantDiscount);
    }

    // 5. Full catalog schema strictly enforced for `member_p2p` and `verified_merchant`
    let title_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("title"))
        .collect();
    if title_tags.len() != 1 || title_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 listing requires exactly one ['title', title] tag",
        ));
    }
    let title = &title_tags[0][1];
    let title_trimmed = title.trim();
    if title_trimmed.is_empty()
        || title.chars().count() > MARKET_LISTING_MAX_TITLE_CHARS
        || title_trimmed.chars().count() > MARKET_LISTING_MAX_TITLE_CHARS
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 title must be 1..=80 Unicode scalar chars",
        ));
    }

    let summary_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("summary"))
        .collect();
    if summary_tags.len() != 1 || summary_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 listing requires exactly one ['summary', description] tag",
        ));
    }
    if summary_tags[0][1].chars().count() > MARKET_LISTING_MAX_DESC_CHARS {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 summary exceeds 500 Unicode scalar chars",
        ));
    }

    let price_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("price"))
        .collect();
    if price_tags.len() != 1 || price_tags[0].len() != 3 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 listing requires exactly one ['price', amount, currency] tag",
        ));
    }
    let price_amount_str = &price_tags[0][1];
    let price_currency = &price_tags[0][2];
    if !is_valid_price_amount_str(price_amount_str) || !is_valid_listing_currency(price_currency) {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 price amount or 3-letter uppercase currency invalid",
        ));
    }

    let sats_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("sats"))
        .collect();
    if sats_tags.len() != 1 || sats_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 listing requires exactly one ['sats', u64] tag",
        ));
    }
    let sats_str = &sats_tags[0][1];
    let sats_val: u64 = sats_str
        .parse::<u64>()
        .map_err(|_| listing_invalid(trace_id, "kind:30402 sats tag must be valid integer"))?;
    if sats_val == 0
        || sats_val > MARKET_LISTING_MAX_SATS
        || sats_val.to_string() != *sats_str
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 sats must be canonical integer in 1..=100_000_000",
        ));
    }
    if price_currency == "SAT" && price_amount_str != sats_str {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 price amount must equal sats when currency is SAT",
        ));
    }

    // Optional `["t", ...]` tags: 0..=1 category allowlist (backward-compatible for historical events)
    // + 0..=5 free search tags.
    let validated_custom_categories = match custom_categories {
        Some(custom) => Some(validate_community_market_categories(custom, trace_id)?),
        None => None,
    };
    let t_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("t"))
        .collect();
    let mut category_count = 0usize;
    let mut seen_search_tags: Vec<&str> = Vec::new();
    for t_tag in t_tags {
        if t_tag.len() != 2 {
            return Err(listing_invalid(
                trace_id,
                "kind:30402 't' tag must have exact form ['t', value]",
            ));
        }
        let val = t_tag[1].as_str();
        let is_allowed_category = match validated_custom_categories.as_deref() {
            Some(custom) => custom.iter().any(|c| c == val),
            None => MARKET_LISTING_CATEGORIES.contains(&val),
        };
        if is_allowed_category {
            category_count += 1;
            if category_count > 1 {
                return Err(listing_invalid(
                    trace_id,
                    "kind:30402 listing allows at most one category ['t', category] tag",
                ));
            }
        } else {
            let _ = validate_market_search_tag(val, trace_id)?;
            if seen_search_tags.contains(&val) {
                return Err(listing_invalid(
                    trace_id,
                    "duplicate search tag forbidden on kind:30402",
                ));
            }
            seen_search_tags.push(val);
            if seen_search_tags.len() > MARKET_LISTING_MAX_TAGS {
                return Err(listing_invalid(
                    trace_id,
                    "kind:30402 listing allows at most 5 free search tags",
                ));
            }
        }
    }

    // Optional `["discount", label]` (0..=1, 1..=28 chars, anti-impersonation reserved keywords)
    let discount_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("discount"))
        .collect();
    if discount_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 listing allows at most one ['discount', label] tag",
        ));
    }
    if let Some(disc_tag) = discount_tags.first() {
        if disc_tag.len() != 2 {
            return Err(listing_invalid(
                trace_id,
                "kind:30402 discount tag must have exact form ['discount', label]",
            ));
        }
        let disc = &disc_tag[1];
        let disc_trimmed = disc.trim();
        if disc_trimmed.is_empty()
            || disc.chars().count() > MARKET_LISTING_MAX_DISCOUNT_CHARS
            || disc_trimmed.chars().count() > MARKET_LISTING_MAX_DISCOUNT_CHARS
        {
            return Err(listing_invalid(
                trace_id,
                "kind:30402 discount label must be 1..=28 Unicode scalar chars",
            ));
        }
        let disc_lower = disc.to_lowercase();
        if RESERVED_DISCOUNT_TRUST_KEYWORDS
            .iter()
            .any(|kw| disc_lower.contains(kw))
        {
            return Err(listing_invalid(
                trace_id,
                "kind:30402 discount label cannot contain reserved trust/governance keywords",
            ));
        }
    }

    // Optional `["stock", mode]` (0..=1)
    let stock_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("stock"))
        .collect();
    if stock_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 allows at most one ['stock', mode] tag",
        ));
    }
    if let Some(st) = stock_tags.first() {
        if st.len() != 2 || MarketStockMode::from_tag_str(&st[1]).is_none() {
            return Err(listing_invalid(
                trace_id,
                "invalid kind:30402 ['stock', mode] tag value",
            ));
        }
    }

    // Optional `["fulfillment", mode]` (0..=1)
    let fulfillment_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("fulfillment"))
        .collect();
    if fulfillment_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 allows at most one ['fulfillment', mode] tag",
        ));
    }
    if let Some(ft) = fulfillment_tags.first() {
        if ft.len() != 2 || MarketFulfillmentMode::from_tag_str(&ft[1]).is_none() {
            return Err(listing_invalid(
                trace_id,
                "invalid kind:30402 ['fulfillment', mode] tag value",
            ));
        }
    }

    // Optional `["payment", preference]` (0..=1)
    let payment_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("payment"))
        .collect();
    if payment_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 allows at most one ['payment', preference] tag",
        ));
    }
    if let Some(pt) = payment_tags.first() {
        if pt.len() != 2 || MarketPaymentPreference::from_tag_str(&pt[1]).is_none() {
            return Err(listing_invalid(
                trace_id,
                "invalid kind:30402 ['payment', preference] tag value",
            ));
        }
    }

    // Optional `["status", status]` (0..=1)
    let status_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("status"))
        .collect();
    if status_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 allows at most one ['status', status] tag",
        ));
    }
    if let Some(st) = status_tags.first() {
        if st.len() != 2 || MarketListingStatus::from_tag_str(&st[1]).is_none() {
            return Err(listing_invalid(
                trace_id,
                "invalid kind:30402 ['status', status] tag value",
            ));
        }
    }

    // Optional NIP-40 `["expiration", unix]` (0..=1, strictly positive canonical i64)
    let exp_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("expiration"))
        .collect();
    if exp_tags.len() > 1 {
        return Err(DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("kind:30402 allows at most one ['expiration', unix] tag"));
    }
    if let Some(et) = exp_tags.first() {
        if et.len() != 2 {
            return Err(DomainError::new(
                ErrorCode::MarketplaceExpiryOutOfBounds,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("kind:30402 expiration tag must have exact form ['expiration', unix]"));
        }
        let parsed = et[1].parse::<i64>().map_err(|_| {
            DomainError::new(
                ErrorCode::MarketplaceExpiryOutOfBounds,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("kind:30402 expiration must be a valid integer timestamp")
        })?;
        if parsed <= 0 || parsed.to_string() != et[1] {
            return Err(DomainError::new(
                ErrorCode::MarketplaceExpiryOutOfBounds,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("kind:30402 expiration must be a positive canonical Unix timestamp"));
        }
    }

    Ok(listing_type)
}

/// Structured input for building an unsigned `kind: 30402` community market listing event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketListing30402Input {
    pub listing_id: String,
    pub listing_type: ListingType,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub price_sats: u64,
    pub price_amount_str: String,
    pub currency: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub discount_label: Option<String>,
    #[serde(default)]
    pub image_ref: Option<String>,
    #[serde(default)]
    pub image_refs: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub stock_mode: MarketStockMode,
    #[serde(default)]
    pub fulfillment_mode: MarketFulfillmentMode,
    #[serde(default)]
    pub payment_preference: MarketPaymentPreference,
    #[serde(default)]
    pub status: MarketListingStatus,
    #[serde(default)]
    pub pickup_area: Option<String>,
    #[serde(default)]
    pub expires_at_unix: Option<i64>,
}

/// Validated parsed view of a `kind: 30402` community market listing event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMarketListing30402 {
    pub listing_id: String,
    pub listing_type: ListingType,
    pub title: String,
    pub description: String,
    pub price_sats: u64,
    pub price_amount_str: String,
    pub currency: String,
    pub category: Option<String>,
    pub discount_label: Option<String>,
    pub image_ref: Option<String>,
    pub image_refs: Vec<String>,
    pub tags: Vec<String>,
    pub stock_mode: MarketStockMode,
    pub fulfillment_mode: MarketFulfillmentMode,
    pub payment_preference: MarketPaymentPreference,
    pub status: MarketListingStatus,
    pub pickup_area: Option<String>,
    pub expires_at_unix: Option<i64>,
    pub created_at_unix: i64,
}

/// Builds and validates an unsigned `kind: 30402` community market listing event with standard
/// NIP-99 + NIP-70 + NIP-40 tags (`["image", ...]`, `["t", ...]`, `["stock", ...]`,
/// `["fulfillment", ...]`, `["payment", ...]`, `["status", ...]`, `["location", ...]`,
/// `["expiration", ...]`), enforcing a mandatory non-empty `category` from [`MARKET_LISTING_CATEGORIES`].
pub fn build_market_listing_30402_event(
    input: &MarketListing30402Input,
    author_pubkey_hex64: &str,
    created_at_unix: i64,
    p2p_expiry_days: Option<u32>,
    community_blossom_origin: Option<&str>,
    trace_id: &str,
) -> Result<(NostrEventEnvelope, ParsedMarketListing30402), DomainError> {
    build_market_listing_30402_event_with_categories(
        input,
        author_pubkey_hex64,
        created_at_unix,
        p2p_expiry_days,
        community_blossom_origin,
        None,
        trace_id,
    )
}

/// Builds and validates an unsigned `kind: 30402` community market listing event with standard
/// NIP-99 + NIP-70 + NIP-40 tags, enforcing a mandatory non-empty `category` validated against
/// `custom_categories` (falling back to [`MARKET_LISTING_CATEGORIES`] when `None`).
pub fn build_market_listing_30402_event_with_categories(
    input: &MarketListing30402Input,
    author_pubkey_hex64: &str,
    created_at_unix: i64,
    p2p_expiry_days: Option<u32>,
    community_blossom_origin: Option<&str>,
    custom_categories: Option<&[String]>,
    trace_id: &str,
) -> Result<(NostrEventEnvelope, ParsedMarketListing30402), DomainError> {
    if input.listing_type == ListingType::VerifiedMerchantDiscount {
        return Err(listing_invalid(
            trace_id,
            "build_market_listing_30402_event supports member_p2p and verified_merchant catalog listings",
        ));
    }

    let raw_category = input.category.as_deref().ok_or_else(|| {
        listing_invalid(
            trace_id,
            "kind:30402 listing requires a non-empty valid category",
        )
    })?;
    let norm_category =
        validate_market_category_with_allowlist(raw_category, custom_categories, trace_id)?;

    let norm_listing_id = input.listing_id.trim().to_ascii_lowercase();
    let norm_title = input.title.trim().to_string();
    let norm_desc = input.description.trim().to_string();
    let norm_currency = {
        let trimmed = input.currency.trim();
        if trimmed.is_empty() {
            "SAT".to_string()
        } else {
            trimmed.to_ascii_uppercase()
        }
    };
    let norm_price_amount = {
        let trimmed = input.price_amount_str.trim();
        if trimmed.is_empty() {
            input.price_sats.to_string()
        } else {
            trimmed.to_string()
        }
    };
    let norm_discount = input
        .discount_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let norm_pickup_area = input
        .pickup_area
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    // Sync legacy single `image_ref` seamlessly with `image_refs[0]`
    let mut merged_images: Vec<String> = Vec::new();
    for raw in &input.image_refs {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            merged_images.push(trimmed.to_string());
        }
    }
    if merged_images.is_empty() {
        if let Some(single) = input
            .image_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            merged_images.push(single.to_string());
        }
    }

    // Normalize & deduplicate free search tags while preserving order
    let mut norm_tags: Vec<String> = Vec::new();
    for raw in &input.tags {
        let trimmed = raw.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && trimmed != norm_category && !norm_tags.contains(&trimmed) {
            norm_tags.push(trimmed);
        }
    }

    // Compute NIP-40 expiry: P2P defaults to created_at + expiry_days * 86_400; VerifiedMerchant is permanent (None)
    let resolved_expires_at: Option<i64> = match input.listing_type {
        ListingType::MemberP2p => {
            if let Some(explicit_exp) = input.expires_at_unix {
                Some(explicit_exp)
            } else {
                let days = validate_market_p2p_expiry_days(
                    p2p_expiry_days.unwrap_or(DEFAULT_MARKET_P2P_EXPIRY_DAYS),
                    trace_id,
                )?;
                let delta = i64::from(days).saturating_mul(SECONDS_PER_DAY as i64);
                Some(created_at_unix.saturating_add(delta))
            }
        }
        ListingType::VerifiedMerchant => None,
        ListingType::VerifiedMerchantDiscount => unreachable!(),
    };

    let listing_type_str = match input.listing_type {
        ListingType::MemberP2p => "member_p2p",
        ListingType::VerifiedMerchant => "verified_merchant",
        ListingType::VerifiedMerchantDiscount => "verified_merchant_discount",
    };

    let mut tags: Vec<Vec<String>> = vec![
        vec!["-".to_string()],
        vec!["d".to_string(), norm_listing_id],
        vec!["listing_type".to_string(), listing_type_str.to_string()],
        vec!["title".to_string(), norm_title],
        vec!["summary".to_string(), norm_desc.clone()],
        vec!["price".to_string(), norm_price_amount, norm_currency],
        vec!["sats".to_string(), input.price_sats.to_string()],
        vec!["t".to_string(), norm_category],
    ];
    for tag in norm_tags {
        tags.push(vec!["t".to_string(), tag]);
    }
    if let Some(disc) = norm_discount {
        tags.push(vec!["discount".to_string(), disc]);
    }
    for img in merged_images {
        tags.push(vec!["image".to_string(), img]);
    }
    tags.push(vec![
        "stock".to_string(),
        input.stock_mode.as_tag_str().to_string(),
    ]);
    tags.push(vec![
        "fulfillment".to_string(),
        input.fulfillment_mode.as_tag_str().to_string(),
    ]);
    tags.push(vec![
        "payment".to_string(),
        input.payment_preference.as_tag_str().to_string(),
    ]);
    tags.push(vec![
        "status".to_string(),
        input.status.as_tag_str().to_string(),
    ]);
    if let Some(area) = norm_pickup_area {
        tags.push(vec!["location".to_string(), area]);
    }
    if let Some(exp) = resolved_expires_at {
        tags.push(vec!["expiration".to_string(), exp.to_string()]);
    }

    let candidate = NostrEventEnvelope {
        id: String::new(),
        pubkey: author_pubkey_hex64.to_string(),
        created_at: created_at_unix,
        kind: 30402,
        tags,
        content: norm_desc,
        sig: String::new(),
    };
    let parsed = parse_market_listing_30402_event_with_categories(
        &candidate,
        community_blossom_origin,
        custom_categories,
        trace_id,
    )?;
    Ok((candidate, parsed))
}

/// Validates and parses a `kind: 30402` community market listing event into [`ParsedMarketListing30402`].
/// Backward-compatible with legacy `kind: 30402` events lacking optional `stock`/`fulfillment`/`payment`/`status`/`location`/`expiration` tags.
pub fn parse_market_listing_30402_event(
    event: &NostrEventEnvelope,
    community_blossom_origin: Option<&str>,
    trace_id: &str,
) -> Result<ParsedMarketListing30402, DomainError> {
    parse_market_listing_30402_event_with_categories(
        event,
        community_blossom_origin,
        None,
        trace_id,
    )
}

/// Validates and parses a `kind: 30402` community market listing event into [`ParsedMarketListing30402`],
/// resolving the listing's category against `custom_categories` (falling back to [`MARKET_LISTING_CATEGORIES`]
/// when `None`).
pub fn parse_market_listing_30402_event_with_categories(
    event: &NostrEventEnvelope,
    community_blossom_origin: Option<&str>,
    custom_categories: Option<&[String]>,
    trace_id: &str,
) -> Result<ParsedMarketListing30402, DomainError> {
    let listing_type = validate_market_listing_30402_with_categories(
        event,
        community_blossom_origin,
        custom_categories,
        trace_id,
    )?;
    if listing_type == ListingType::VerifiedMerchantDiscount {
        return Err(listing_invalid(
            trace_id,
            "verified_merchant_discount minimal events are not catalog market listings",
        ));
    }

    let listing_id = event
        .first_tag_value("d")
        .ok_or_else(|| listing_invalid(trace_id, "missing d-tag"))?
        .to_string();
    let title = event
        .first_tag_value("title")
        .ok_or_else(|| listing_invalid(trace_id, "missing title tag"))?
        .to_string();
    let description = event
        .first_tag_value("summary")
        .unwrap_or(event.content.as_str())
        .to_string();
    let price_tag = event
        .tags
        .iter()
        .find(|t| t.first().map(String::as_str) == Some("price") && t.len() == 3)
        .ok_or_else(|| listing_invalid(trace_id, "missing price tag"))?;
    let price_amount_str = price_tag[1].clone();
    let currency = price_tag[2].clone();
    let price_sats = event
        .first_tag_value("sats")
        .ok_or_else(|| listing_invalid(trace_id, "missing sats tag"))?
        .parse::<u64>()
        .map_err(|_| listing_invalid(trace_id, "invalid sats tag"))?;

    let validated_custom_categories = match custom_categories {
        Some(custom) => Some(validate_community_market_categories(custom, trace_id)?),
        None => None,
    };
    let mut category: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    for t_val in event.tag_values("t") {
        let is_cat = match validated_custom_categories.as_deref() {
            Some(custom) => custom.iter().any(|c| c == t_val),
            None => MARKET_LISTING_CATEGORIES.contains(&t_val),
        };
        if is_cat {
            category = Some(t_val.to_string());
        } else {
            tags.push(t_val.to_string());
        }
    }

    let discount_label = event.first_tag_value("discount").map(ToString::to_string);
    let image_refs: Vec<String> = event
        .tag_values("image")
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let image_ref = image_refs.first().cloned();

    let stock_mode = event
        .first_tag_value("stock")
        .and_then(MarketStockMode::from_tag_str)
        .unwrap_or_default();
    let fulfillment_mode = event
        .first_tag_value("fulfillment")
        .and_then(MarketFulfillmentMode::from_tag_str)
        .unwrap_or_default();
    let payment_preference = event
        .first_tag_value("payment")
        .and_then(MarketPaymentPreference::from_tag_str)
        .unwrap_or_default();
    let status = event
        .first_tag_value("status")
        .and_then(MarketListingStatus::from_tag_str)
        .unwrap_or_default();
    let pickup_area = event
        .first_tag_value("location")
        .map(|s| s.trim().to_string());
    let expires_at_unix = match listing_type {
        ListingType::VerifiedMerchant => None,
        ListingType::MemberP2p => event
            .first_tag_value("expiration")
            .and_then(|raw| raw.parse::<i64>().ok()),
        ListingType::VerifiedMerchantDiscount => unreachable!(),
    };

    Ok(ParsedMarketListing30402 {
        listing_id,
        listing_type,
        title,
        description,
        price_sats,
        price_amount_str,
        currency,
        category,
        discount_label,
        image_ref,
        image_refs,
        tags,
        stock_mode,
        fulfillment_mode,
        payment_preference,
        status,
        pickup_area,
        expires_at_unix,
        created_at_unix: event.created_at,
    })
}

/// Pure fixed-point resolved display price for a `kind: 30402` community market listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketResolvedPrice {
    pub display_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_fiat_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_fiat_str: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fiat_currency: Option<String>,
    pub is_sats_anchored: bool,
    pub used_fallback_sats: bool,
}

fn parse_decimal_amount_to_minor_units(amount_str: &str) -> Option<u64> {
    let trimmed = amount_str.trim();
    if !is_valid_price_amount_str(trimmed) {
        return None;
    }
    let (int_str, frac_str) = match trimmed.split_once('.') {
        Some((i, f)) => (i, f),
        None => (trimmed, ""),
    };
    let major: u128 = int_str.parse().ok()?;
    let minor_frac: u128 = match frac_str.len() {
        0 => 0,
        1 => frac_str.parse::<u128>().ok()?.checked_mul(10)?,
        2 => frac_str.parse::<u128>().ok()?,
        _ => return None,
    };
    let total = major.checked_mul(100)?.checked_add(minor_frac)?;
    u64::try_from(total).ok()
}

fn format_minor_units_decimal(minor: u64) -> String {
    format!("{}.{:02}", minor / 100, minor % 100)
}

/// Pure fixed-point price-anchor resolver for `kind: 30402` market listings:
/// - When listing currency is `"SAT"`: `display_sats` stays fixed at `fallback_price_sats`,
///   and fiat is dynamically computed from `sats_per_fiat_major_x100` (or `None` when suppressed).
/// - When listing currency matches `active_fiat_currency` (e.g. `"KES"`): fiat stays fixed at
///   `price_amount_str`, and `display_sats` dynamically adjusts via `sats_per_fiat_major_x100`
///   (falling back safely to `fallback_price_sats` when rate is suppressed `> 24h` or unavailable).
#[must_use]
pub fn resolve_market_listing_display_price(
    price_amount_str: &str,
    currency: &str,
    fallback_price_sats: u64,
    active_fiat_currency: &str,
    sats_per_fiat_major_x100: u64,
    rate_freshness: RateFreshnessBand,
) -> MarketResolvedPrice {
    let listing_ccy = currency.trim().to_ascii_uppercase();
    let active_ccy = active_fiat_currency.trim().to_ascii_uppercase();
    let rate_usable = rate_freshness != RateFreshnessBand::SuppressedSatsOnly24h
        && sats_per_fiat_major_x100 > 0
        && !active_ccy.is_empty()
        && active_ccy != "SATS_ONLY"
        && active_ccy != "SAT";

    if listing_ccy == "SAT" {
        if rate_usable {
            let minor_u128 =
                (u128::from(fallback_price_sats) * 10_000) / u128::from(sats_per_fiat_major_x100);
            if let Ok(minor) = u64::try_from(minor_u128) {
                return MarketResolvedPrice {
                    display_sats: fallback_price_sats,
                    display_fiat_minor: Some(minor),
                    display_fiat_str: Some(format_minor_units_decimal(minor)),
                    fiat_currency: Some(active_ccy),
                    is_sats_anchored: true,
                    used_fallback_sats: false,
                };
            }
        }
        return MarketResolvedPrice {
            display_sats: fallback_price_sats,
            display_fiat_minor: None,
            display_fiat_str: None,
            fiat_currency: None,
            is_sats_anchored: true,
            used_fallback_sats: false,
        };
    }

    let fixed_fiat_minor = parse_decimal_amount_to_minor_units(price_amount_str);
    let fixed_fiat_str = {
        let trimmed = price_amount_str.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    };
    let fixed_fiat_ccy = if listing_ccy.is_empty() {
        None
    } else {
        Some(listing_ccy.clone())
    };

    if rate_usable && listing_ccy == active_ccy {
        if let Some(minor) = fixed_fiat_minor {
            // sats = round((minor * sats_per_fiat_major_x100) / 10_000)
            let sats_u128 =
                (u128::from(minor) * u128::from(sats_per_fiat_major_x100) + 5_000) / 10_000;
            let clamped = sats_u128.max(1);
            if let Ok(sats) = u64::try_from(clamped) {
                return MarketResolvedPrice {
                    display_sats: sats,
                    display_fiat_minor: Some(minor),
                    display_fiat_str: fixed_fiat_str,
                    fiat_currency: fixed_fiat_ccy,
                    is_sats_anchored: false,
                    used_fallback_sats: false,
                };
            }
        }
    }

    MarketResolvedPrice {
        display_sats: fallback_price_sats,
        display_fiat_minor: fixed_fiat_minor,
        display_fiat_str: fixed_fiat_str,
        fiat_currency: fixed_fiat_ccy,
        is_sats_anchored: false,
        used_fallback_sats: true,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod market_listing_30402_tests {
    use super::*;

    fn valid_p2p_event() -> NostrEventEnvelope {
        NostrEventEnvelope {
            id: "a".repeat(64),
            pubkey: "b".repeat(64),
            created_at: 1_700_000_120,
            kind: 30402,
            tags: vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "lst_a1b2c3d4e5f60718".to_string()],
                vec!["listing_type".to_string(), "member_p2p".to_string()],
                vec!["title".to_string(), "Fresh Hass Avocados (6 pcs)".to_string()],
                vec![
                    "summary".to_string(),
                    "Picked this morning at Kimbo Stall #4.\nInstant sats accepted.".to_string(),
                ],
                vec!["price".to_string(), "300".to_string(), "KES".to_string()],
                vec!["sats".to_string(), "3000".to_string()],
                vec!["t".to_string(), "Food & Groceries".to_string()],
                vec!["discount".to_string(), "-10% Sats Deal".to_string()],
                vec!["image".to_string(), format!("blossom://{}", "4".repeat(64))],
            ],
            content: "Picked this morning at Kimbo Stall #4.\nInstant sats accepted.".to_string(),
            sig: "c".repeat(128),
        }
    }

    #[test]
    fn valid_member_p2p_and_minimal_verified_merchant_discount_pass() {
        let ev = valid_p2p_event();
        assert_eq!(
            validate_market_listing_30402(&ev, Some("https://media.kimbo.example"), "t-ok")
                .unwrap(),
            ListingType::MemberP2p
        );

        // Pinned HTTPS image ref passes when origin matches
        let mut ev_https = valid_p2p_event();
        ev_https.tags.pop();
        ev_https.tags.push(vec![
            "image".to_string(),
            format!("https://media.kimbo.example/blossom/{}", "f".repeat(64)),
        ]);
        assert_eq!(
            validate_market_listing_30402(&ev_https, Some("https://media.kimbo.example"), "t-https")
                .unwrap(),
            ListingType::MemberP2p
        );

        // Minimal verified_merchant_discount fixture (NEG-08 compatibility) passes
        let vmd = NostrEventEnvelope {
            id: "d".repeat(64),
            pubkey: "e".repeat(64),
            created_at: 1_700_000_120,
            kind: 30402,
            tags: vec![
                vec!["-".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["expiration".to_string(), "1700086520".to_string()],
                vec![
                    "payout_target".to_string(),
                    "https://shop.example/lnurlp/owner".to_string(),
                ],
            ],
            content: "15% off chapati".to_string(),
            sig: "c".repeat(128),
        };
        assert_eq!(
            validate_market_listing_30402(&vmd, None, "t-vmd").unwrap(),
            ListingType::VerifiedMerchantDiscount
        );
    }

    #[test]
    fn nip70_dash_tag_count_and_length_strictly_enforced() {
        let mut missing = valid_p2p_event();
        missing.tags.remove(0);
        assert_eq!(
            validate_market_listing_30402(&missing, None, "t-nodash")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        let mut junk = valid_p2p_event();
        junk.tags[0] = vec!["-".to_string(), "junk".to_string()];
        assert_eq!(
            validate_market_listing_30402(&junk, None, "t-junk")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        let mut dup = valid_p2p_event();
        dup.tags.push(vec!["-".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&dup, None, "t-dup")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );
    }

    #[test]
    fn zero_gps_bidi_html_image_pinning_and_anti_impersonation_fail_closed() {
        // Coarse 3-char geohash rejected
        let mut ev_g = valid_p2p_event();
        ev_g.tags.push(vec!["g".to_string(), "kzf".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&ev_g, None, "t-g").unwrap_err().code,
            ErrorCode::ZeroGpsViolation
        );

        // Location with GPS or maps URL rejected
        let mut ev_loc = valid_p2p_event();
        ev_loc
            .tags
            .push(vec!["location".to_string(), "geo:-1.2921,36.8219".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&ev_loc, None, "t-loc").unwrap_err().code,
            ErrorCode::ZeroGpsViolation
        );

        // BiDi & invisible chars U+202E, U+061C, U+2060, U+00AD rejected
        for ch in ['\u{202E}', '\u{061C}', '\u{2060}', '\u{00AD}', '\u{2066}', '\u{200B}'] {
            let mut ev_bidi = valid_p2p_event();
            ev_bidi.tags[3][1] = format!("Fresh{ch}Avocados");
            assert_eq!(
                validate_market_listing_30402(&ev_bidi, None, "t-bidi")
                    .unwrap_err()
                    .code,
                ErrorCode::MarketplaceListingTypeInvalid
            );
        }

        // HTML / script / angle brackets rejected
        let mut ev_html = valid_p2p_event();
        ev_html.content = "<b>Promo</b>".to_string();
        assert_eq!(
            validate_market_listing_30402(&ev_html, None, "t-html")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        // Image ref pinning: fail closed on None origin, external host, non-/blossom path, data:, javascript:
        let valid_https = format!("https://media.kimbo.example/blossom/{}", "a".repeat(64));
        assert_eq!(
            validate_market_listing_image_ref(&valid_https, None, "t-nopin")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );
        for bad_img in [
            format!("https://evil.example/blossom/{}", "a".repeat(64)),
            format!("https://media.kimbo.example/other/{}", "a".repeat(64)),
            format!("https://media.kimbo.example/blossom/{}?track=1", "a".repeat(64)),
            "data:image/png;base64,iVBORw0KGgo=".to_string(),
            "javascript:alert(1)".to_string(),
            "blossom://nothex".to_string(),
        ] {
            assert_eq!(
                validate_market_listing_image_ref(
                    &bad_img,
                    Some("https://media.kimbo.example"),
                    "t-badimg"
                )
                .unwrap_err()
                .code,
                ErrorCode::MarketplaceListingTypeInvalid,
                "expected reject for {bad_img}"
            );
        }

        // member_p2p discount anti-impersonation reserved keywords
        for bad_disc in [
            "Verified Deal",
            "OFFICIAL Promo",
            "Steward Pick",
            "Admin Special",
            "Moderator Fav",
        ] {
            let mut ev_d = valid_p2p_event();
            ev_d.tags[8][1] = bad_disc.to_string();
            assert_eq!(
                validate_market_listing_30402(&ev_d, None, "t-imp")
                    .unwrap_err()
                    .code,
                ErrorCode::MarketplaceListingTypeInvalid,
                "expected reject for {bad_disc}"
            );
        }

        // SAT currency requires price amount == sats
        let mut ev_sat = valid_p2p_event();
        ev_sat.tags[5] = vec!["price".to_string(), "2500".to_string(), "SAT".to_string()];
        ev_sat.tags[6] = vec!["sats".to_string(), "3000".to_string()];
        assert_eq!(
            validate_market_listing_30402(&ev_sat, None, "t-sat-mismatch")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        // Duplicate d-tag rejected
        let mut ev_dup_d = valid_p2p_event();
        ev_dup_d
            .tags
            .push(vec!["d".to_string(), "lst_second".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&ev_dup_d, None, "t-dupd")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );
    }

    #[test]
    fn payout_target_canonicalization_unifies_lud16_and_https_lnurlp_and_separates_bolt11() {
        let a = classify_and_hash_payout_target_v1("Mama.Grace@Kijiji.App", "t-1").unwrap();
        let b = classify_and_hash_payout_target_v1(
            "https://kijiji.app/.well-known/lnurlp/mama.grace",
            "t-2",
        )
        .unwrap();
        let c = classify_and_hash_payout_target_v1(
            "https://KIJIJI.APP:443/.well-known/lnurlp/MAMA.GRACE/",
            "t-3",
        )
        .unwrap();
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert!(matches!(a, PayoutTargetClass::ReusableMerchantTarget { .. }));

        // Ephemeral BOLT11 separated cleanly
        let b11 = classify_and_hash_payout_target_v1("LNBC100N1PFAKEINVOICE", "t-4").unwrap();
        assert!(matches!(
            b11,
            PayoutTargetClass::EphemeralBolt11Mainnet { .. }
        ));
        assert_ne!(a.challenge_sha256(), b11.challenge_sha256());

        // Plaintext HTTP blocked
        assert_eq!(
            classify_and_hash_payout_target_v1("http://kijiji.app/.well-known/lnurlp/grace", "t-5")
                .unwrap_err()
                .code,
            ErrorCode::WalletPlaintextHttpLnurlBlocked
        );

        // Base58 preserves case while Bech32/Spark lowercase
        let b58_a =
            classify_and_hash_payout_target_v1("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "t-6").unwrap();
        let b58_b =
            classify_and_hash_payout_target_v1("1a1zp1ep5qgefi2dmptftl5slmv7divfna", "t-7").unwrap();
        assert_ne!(b58_a, b58_b);

        let sp_a =
            classify_and_hash_payout_target_v1("spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l", "t-8")
                .unwrap();
        let sp_b =
            classify_and_hash_payout_target_v1("SPARK1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", "t-9")
                .unwrap();
        assert_eq!(sp_a, sp_b);
    }

    #[test]
    fn evaluate_customer_payout_pin_covers_all_9_contract_rows_and_corrupt_decode() {
        let pk = "a".repeat(64);
        let h1 = hash_payout_target_v1("https://kijiji.app/.well-known/lnurlp/grace");
        let h2 = hash_payout_target_v1("https://evil.example/.well-known/lnurlp/attacker");
        let now: i64 = 1_700_500_000;
        let old_ts = now - (MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS as i64) - 1;
        let recent_ts = now - 3_600;
        let future_ts = now + 600;

        // Row 1: First sighting, relay_ts None or >72h -> ALLOW
        let r1 = evaluate_customer_payout_pin(
            &pk,
            &h1,
            &StoredPayoutPinState::Missing,
            Some(old_ts),
            false,
            now,
            "r1",
        )
        .unwrap();
        let pinned_r1 = match r1 {
            PayoutPinDecision::Allow { next_record } => {
                assert_eq!(next_record.first_seen_unix, now);
                assert_eq!(next_record.last_seen_unix, now);
                assert_eq!(next_record.last_changed_unix, Some(old_ts));
                next_record
            }
            other => panic!("Row 1 expected Allow, got {other:?}"),
        };

        // Row 2: First sighting, recent or future relay_ts, unconfirmed -> BLOCK
        for ts in [recent_ts, future_ts] {
            let r2 = evaluate_customer_payout_pin(
                &pk,
                &h1,
                &StoredPayoutPinState::Missing,
                Some(ts),
                false,
                now,
                "r2",
            )
            .unwrap();
            assert!(matches!(
                r2,
                PayoutPinDecision::RequireConfirmation {
                    expected_target_sha256,
                    ..
                } if expected_target_sha256 == h1
            ));
        }

        // Row 3: First sighting, recent relay_ts, confirmed -> ALLOW with last_changed = Some(recent_ts)
        let r3 = evaluate_customer_payout_pin(
            &pk,
            &h1,
            &StoredPayoutPinState::Missing,
            Some(recent_ts),
            true,
            now,
            "r3",
        )
        .unwrap();
        assert!(matches!(
            r3,
            PayoutPinDecision::Allow { next_record } if next_record.last_changed_unix == Some(recent_ts)
        ));

        // Row 4: Existing same target, >72h -> ALLOW preserving first_seen & last_changed
        let r4 = evaluate_customer_payout_pin(
            &pk,
            &h1,
            &StoredPayoutPinState::Valid(pinned_r1.clone()),
            None,
            false,
            now + 100,
            "r4",
        )
        .unwrap();
        assert!(matches!(
            r4,
            PayoutPinDecision::Allow { next_record }
                if next_record.first_seen_unix == now
                    && next_record.last_seen_unix == now + 100
                    && next_record.last_changed_unix == Some(old_ts)
        ));

        // Row 5 & 6: Existing same target, recent effective_changed -> BLOCK unconfirmed, ALLOW confirmed
        let r5 = evaluate_customer_payout_pin(
            &pk,
            &h1,
            &StoredPayoutPinState::Valid(pinned_r1.clone()),
            Some(recent_ts),
            false,
            now + 100,
            "r5",
        )
        .unwrap();
        assert!(matches!(r5, PayoutPinDecision::RequireConfirmation { .. }));
        let r6 = evaluate_customer_payout_pin(
            &pk,
            &h1,
            &StoredPayoutPinState::Valid(pinned_r1.clone()),
            Some(recent_ts),
            true,
            now + 100,
            "r6",
        )
        .unwrap();
        assert!(matches!(
            r6,
            PayoutPinDecision::Allow { next_record } if next_record.last_changed_unix == Some(recent_ts)
        ));

        // Row 7 & 8: Swap detected (h2 != h1) even when relay_ts is None or >72h old!
        let r7 = evaluate_customer_payout_pin(
            &pk,
            &h2,
            &StoredPayoutPinState::Valid(pinned_r1.clone()),
            None,
            false,
            now + 200,
            "r7",
        )
        .unwrap();
        assert!(matches!(
            r7,
            PayoutPinDecision::RequireConfirmation {
                expected_target_sha256,
                ..
            } if expected_target_sha256 == h2
        ));
        let r8 = evaluate_customer_payout_pin(
            &pk,
            &h2,
            &StoredPayoutPinState::Valid(pinned_r1.clone()),
            None,
            true,
            now + 200,
            "r8",
        )
        .unwrap();
        assert!(matches!(
            r8,
            PayoutPinDecision::Allow { next_record }
                if next_record.target_sha256 == h2
                    && next_record.first_seen_unix == now
                    && next_record.last_seen_unix == now + 200
                    && next_record.last_changed_unix == Some(now + 200)
        ));

        // Row 9: Corrupt row -> BLOCK unconfirmed; ALLOW confirmed with last_changed_unix = Some(now)!
        let r9_blk = evaluate_customer_payout_pin(
            &pk,
            &h1,
            &StoredPayoutPinState::Corrupt,
            None,
            false,
            now + 300,
            "r9-blk",
        )
        .unwrap();
        assert!(matches!(
            r9_blk,
            PayoutPinDecision::RequireConfirmation { .. }
        ));
        let r9_ok = evaluate_customer_payout_pin(
            &pk,
            &h1,
            &StoredPayoutPinState::Corrupt,
            None,
            true,
            now + 300,
            "r9-ok",
        )
        .unwrap();
        assert!(matches!(
            r9_ok,
            PayoutPinDecision::Allow { next_record }
                if next_record.target_sha256 == h1
                    && next_record.first_seen_unix == now + 300
                    && next_record.last_changed_unix == Some(now + 300)
        ));

        // Strict decode validation
        let good_bytes = serde_json::to_vec(&pinned_r1).unwrap();
        assert_eq!(
            decode_and_verify_payout_pin_record(&good_bytes, &pk).unwrap(),
            pinned_r1
        );
        assert!(decode_and_verify_payout_pin_record(b"{bad json", &pk).is_err());
        assert!(decode_and_verify_payout_pin_record(&good_bytes, &"b".repeat(64)).is_err());
        let mut bad_ver = pinned_r1;
        bad_ver.schema_version = 2;
        assert!(
            decode_and_verify_payout_pin_record(&serde_json::to_vec(&bad_ver).unwrap(), &pk)
                .is_err()
        );
    }

    #[test]
    fn fiat_rate_normalization_quick_zap_bounds_and_smart_send_classifier_enforce_invariants() {
        // 1. Fixed-point fiat normalization (`1 BTC = 10_000_000 KES` -> `1_000` x100 sats/KES)
        assert_eq!(
            fiat_major_per_btc_to_sats_per_major_x100(10_000_000.0, "t-rate-1").unwrap(),
            1_000
        );
        assert_eq!(
            fiat_major_per_btc_to_sats_per_major_x100(100_000.0, "t-rate-2").unwrap(),
            100_000
        );
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e20] {
            assert_eq!(
                fiat_major_per_btc_to_sats_per_major_x100(bad, "t-rate-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::ExchangeRateUnavailable
            );
        }

        // Future-dated rate fails closed to SuppressedSatsOnly24h
        assert_eq!(
            classify_rate_freshness(2_000, 1_900),
            RateFreshnessBand::SuppressedSatsOnly24h
        );

        // 2. Quick-Zap default bounds (`1..=5_000`, `requires_pin = amount > 1_000`)
        assert_eq!(
            validate_quick_zap_default_sats(0, "t-qz-0").unwrap_err().code,
            ErrorCode::WalletInvoiceMalformed
        );
        assert!(!validate_quick_zap_default_sats(21, "t-qz-21").unwrap());
        assert!(!validate_quick_zap_default_sats(1_000, "t-qz-1000").unwrap());
        assert!(validate_quick_zap_default_sats(1_001, "t-qz-1001").unwrap());
        assert!(validate_quick_zap_default_sats(5_000, "t-qz-5000").unwrap());
        assert_eq!(
            validate_quick_zap_default_sats(5_001, "t-qz-5001").unwrap_err().code,
            ErrorCode::WalletInvoiceMalformed
        );

        // 3. Smart Send classifier across all 5 rails + cross-network & http:// blocks
        let mainnet_bolt11 = crate::nip57::encode_deterministic_bolt11_for_nip57(
            Some(2_100_000),
            1_700_000_000,
            3_600,
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 65],
        );
        let c_bolt = classify_smart_send_target(&mainnet_bolt11, BitcoinNetwork::Mainnet, "t-b11")
            .unwrap();
        assert_eq!(c_bolt.target_kind, SmartSendTargetKind::Bolt11);
        assert_eq!(c_bolt.embedded_amount_sats, Some(2_100));
        assert!(c_bolt.requires_pin); // 2_100 > 1_000 cap

        // Mainnet BOLT11 rejected on Regtest
        assert_eq!(
            classify_smart_send_target(&mainnet_bolt11, BitcoinNetwork::Regtest, "t-b11-cross")
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );

        // Lightning Address
        let c_lud16 =
            classify_smart_send_target("Grace@rindingvijk.com", BitcoinNetwork::Regtest, "t-lud")
                .unwrap();
        assert_eq!(c_lud16.target_kind, SmartSendTargetKind::LightningAddress);
        assert_eq!(c_lud16.canonical_target, "grace@rindingvijk.com");

        // HTTPS LNURL accepted; HTTP LNURL blocked fail-closed (`NEG-03`)
        let c_https = classify_smart_send_target(
            "https://rindingvijk.com/.well-known/lnurlp/grace",
            BitcoinNetwork::Regtest,
            "t-https",
        )
        .unwrap();
        assert_eq!(c_https.target_kind, SmartSendTargetKind::LnurlHttps);
        assert_eq!(
            classify_smart_send_target(
                "http://rindingvijk.com/.well-known/lnurlp/grace",
                BitcoinNetwork::Regtest,
                "t-http"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletPlaintextHttpLnurlBlocked
        );

        // Spark Address network-locked
        let c_spark_rt = classify_smart_send_target(
            "sparkrt1pgssx8q9z4y2v6w3n5k8h2c6m7u4a9l0p2q3r4",
            BitcoinNetwork::Regtest,
            "t-spark-rt",
        )
        .unwrap();
        assert_eq!(c_spark_rt.target_kind, SmartSendTargetKind::SparkAddress);
        assert_eq!(
            classify_smart_send_target(
                "spark1pgssx8q9z4y2v6w3n5k8h2c6m7u4a9l0p2q3r4",
                BitcoinNetwork::Regtest,
                "t-spark-cross"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletInvoiceMalformed
        );

        // On-chain Bitcoin L1 network-locked and ALWAYS requires_pin = true
        let c_l1_rt = classify_smart_send_target(
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            BitcoinNetwork::Regtest,
            "t-l1-rt",
        )
        .unwrap();
        assert_eq!(c_l1_rt.target_kind, SmartSendTargetKind::BitcoinL1);
        assert!(c_l1_rt.requires_pin);
        assert_eq!(
            classify_smart_send_target(
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                BitcoinNetwork::Regtest,
                "t-l1-cross"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletOnchainAddressInvalid
        );

        // Non-Bitcoin / token / EVM address fails closed
        for bad in [
            "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
            "usdt:TRC20:abcdef",
            "not-a-bitcoin-target",
        ] {
            assert_eq!(
                classify_smart_send_target(bad, BitcoinNetwork::Regtest, "t-nonbtc")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );
        }
    }

    #[test]
    fn classify_payout_target_for_network_accepts_matching_and_rejects_cross_network() {
        // Regtest: lnbcrt is ephemeral; sparkrt1, bcrt1, lud16, https:// are reusable merchant targets
        assert!(matches!(
            classify_and_hash_payout_target_for_network(
                "lnbcrt100u1p3example",
                BitcoinNetwork::Regtest,
                "t-rt-b11"
            )
            .unwrap(),
            PayoutTargetClass::EphemeralBolt11Mainnet { .. }
        ));
        assert!(matches!(
            classify_and_hash_payout_target_for_network(
                "sparkrt1pgssx8q9z4y2v6w3n5k8h2c6m7u4a9l0p2q3r4",
                BitcoinNetwork::Regtest,
                "t-rt-spark"
            )
            .unwrap(),
            PayoutTargetClass::ReusableMerchantTarget { .. }
        ));
        assert!(matches!(
            classify_and_hash_payout_target_for_network(
                "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                BitcoinNetwork::Regtest,
                "t-rt-l1"
            )
            .unwrap(),
            PayoutTargetClass::ReusableMerchantTarget { .. }
        ));
        let lud = classify_and_hash_payout_target_for_network(
            "shop@rindingvijk.com",
            BitcoinNetwork::Regtest,
            "t-rt-lud",
        )
        .unwrap();
        let https = classify_and_hash_payout_target_for_network(
            "https://rindingvijk.com/.well-known/lnurlp/shop",
            BitcoinNetwork::Regtest,
            "t-rt-https",
        )
        .unwrap();
        assert_eq!(lud, https);

        // Regtest rejects Mainnet & Testnet prefixes fail-closed
        for cross in [
            "lnbc100u1p3example",
            "lntb100u1p3example",
            "spark1pgssx8q9z4y2v6w3n5k8h2c6m7u4a9l0p2q3r4",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        ] {
            assert_eq!(
                classify_and_hash_payout_target_for_network(
                    cross,
                    BitcoinNetwork::Regtest,
                    "t-rt-cross"
                )
                .unwrap_err()
                .code,
                ErrorCode::WalletInvoiceMalformed,
                "cross-network target {cross} must fail closed on Regtest"
            );
        }

        // Mainnet rejects Regtest & Testnet prefixes fail-closed
        for cross in [
            "lnbcrt100u1p3example",
            "lntb100u1p3example",
            "sparkrt1pgssx8q9z4y2v6w3n5k8h2c6m7u4a9l0p2q3r4",
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        ] {
            assert_eq!(
                classify_and_hash_payout_target_for_network(
                    cross,
                    BitcoinNetwork::Mainnet,
                    "t-mn-cross"
                )
                .unwrap_err()
                .code,
                ErrorCode::WalletInvoiceMalformed,
                "cross-network target {cross} must fail closed on Mainnet"
            );
        }

        // Plaintext http:// always returns WalletPlaintextHttpLnurlBlocked on all networks
        assert_eq!(
            classify_and_hash_payout_target_for_network(
                "http://rindingvijk.com/.well-known/lnurlp/shop",
                BitcoinNetwork::Regtest,
                "t-rt-http"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletPlaintextHttpLnurlBlocked
        );
    }

    #[test]
    fn market_redesign_build_parse_multi_photo_tags_pickup_expiry_and_merchant_catalog() {
        let blossom_origin = "https://media.kimbo.example";
        let pk = "b".repeat(64);
        let now = 1_700_000_000i64;
        let imgs = vec![
            format!("blossom://{}", "1".repeat(64)),
            format!("blossom://{}", "2".repeat(64)),
            format!("https://media.kimbo.example/blossom/{}", "3".repeat(64)),
            format!("blossom://{}", "4".repeat(64)),
        ];

        // 1. P2P listing with 4 photos, 5 tags, pickup_area, custom modes, default 30d expiry
        let p2p_input = MarketListing30402Input {
            listing_id: "lst_redesign_p2p".to_string(),
            listing_type: ListingType::MemberP2p,
            title: "Fresh Organic Mangoes".to_string(),
            description: "Harvested this morning.".to_string(),
            price_sats: 3_000,
            price_amount_str: "300".to_string(),
            currency: "KES".to_string(),
            category: Some("Food & Groceries".to_string()),
            discount_label: Some("-10% Sats".to_string()),
            image_ref: None,
            image_refs: imgs.clone(),
            tags: vec![
                "organic".to_string(),
                "fresh".to_string(),
                "same-day".to_string(),
                "kimbo".to_string(),
                "fruit-2026".to_string(),
            ],
            stock_mode: MarketStockMode::InStock,
            fulfillment_mode: MarketFulfillmentMode::PickupOrDelivery,
            payment_preference: MarketPaymentPreference::Both,
            status: MarketListingStatus::Reserved,
            pickup_area: Some("Kimbo Stage Near Market".to_string()),
            expires_at_unix: None,
        };
        let (ev, parsed) = build_market_listing_30402_event(
            &p2p_input,
            &pk,
            now,
            None,
            Some(blossom_origin),
            "t-redesign-p2p",
        )
        .unwrap();
        assert_eq!(parsed.listing_type, ListingType::MemberP2p);
        assert_eq!(parsed.image_refs, imgs);
        assert_eq!(parsed.image_ref.as_deref(), Some(imgs[0].as_str()));
        assert_eq!(parsed.tags.len(), 5);
        assert_eq!(parsed.category.as_deref(), Some("Food & Groceries"));
        assert_eq!(parsed.stock_mode, MarketStockMode::InStock);
        assert_eq!(
            parsed.fulfillment_mode,
            MarketFulfillmentMode::PickupOrDelivery
        );
        assert_eq!(parsed.payment_preference, MarketPaymentPreference::Both);
        assert_eq!(parsed.status, MarketListingStatus::Reserved);
        assert_eq!(
            parsed.pickup_area.as_deref(),
            Some("Kimbo Stage Near Market")
        );
        assert_eq!(parsed.expires_at_unix, Some(now + 30 * 86_400));
        assert_eq!(
            ev.first_tag_value("expiration"),
            Some((now + 30 * 86_400).to_string().as_str())
        );

        // Round-trip parse matches
        let reparsed =
            parse_market_listing_30402_event(&ev, Some(blossom_origin), "t-reparse").unwrap();
        assert_eq!(reparsed, parsed);

        // 2. Legacy single `image_ref` syncs into `image_refs[0]`
        let legacy_input = MarketListing30402Input {
            listing_id: "lst_legacy_img".to_string(),
            listing_type: ListingType::MemberP2p,
            title: "Used Bicycle".to_string(),
            description: "Good brakes".to_string(),
            price_sats: 15_000,
            price_amount_str: "15000".to_string(),
            currency: "SAT".to_string(),
            category: Some("Goods".to_string()),
            discount_label: None,
            image_ref: Some(format!("blossom://{}", "9".repeat(64))),
            image_refs: vec![],
            tags: vec![],
            stock_mode: MarketStockMode::SingleItem,
            fulfillment_mode: MarketFulfillmentMode::Pickup,
            payment_preference: MarketPaymentPreference::PayAtPickup,
            status: MarketListingStatus::Available,
            pickup_area: None,
            expires_at_unix: None,
        };
        let (_, legacy_parsed) = build_market_listing_30402_event(
            &legacy_input,
            &pk,
            now,
            Some(14),
            Some(blossom_origin),
            "t-legacy",
        )
        .unwrap();
        assert_eq!(
            legacy_parsed.image_refs,
            vec![format!("blossom://{}", "9".repeat(64))]
        );
        assert_eq!(
            legacy_parsed.image_ref.as_deref(),
            Some(format!("blossom://{}", "9".repeat(64)).as_str())
        );
        assert_eq!(legacy_parsed.expires_at_unix, Some(now + 14 * 86_400));

        // 3. VerifiedMerchant listing is permanent (`expires_at_unix == None`, zero expiration tag)
        let mut shop_input = p2p_input.clone();
        shop_input.listing_id = "lst_shop_catalog".to_string();
        shop_input.listing_type = ListingType::VerifiedMerchant;
        shop_input.status = MarketListingStatus::Available;
        let (shop_ev, shop_parsed) = build_market_listing_30402_event(
            &shop_input,
            &pk,
            now,
            Some(30),
            Some(blossom_origin),
            "t-shop",
        )
        .unwrap();
        assert_eq!(shop_parsed.listing_type, ListingType::VerifiedMerchant);
        assert_eq!(shop_parsed.expires_at_unix, None);
        assert!(shop_ev.first_tag_value("expiration").is_none());
        assert_eq!(
            validate_nip99_marketplace_event(
                &shop_ev,
                &[CommunityRole::VerifiedMerchant],
                None,
                false,
                3, // does not collide with discount cap
                1, // does not collide with 24h promo cap
                false,
                now,
                "t-nip99-vm"
            )
            .unwrap(),
            ListingType::VerifiedMerchant
        );
        assert_eq!(
            validate_nip99_marketplace_event(
                &shop_ev,
                &[CommunityRole::Neighbor],
                None,
                false,
                0,
                0,
                false,
                now,
                "t-nip99-vm-deny"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayMembershipDenied
        );

        // 4. Reject > 4 photos, > 5 tags, reserved trust keywords in tags, GPS or >48 chars in pickup_area, bad expiry days
        let mut five_photos = p2p_input.clone();
        five_photos
            .image_refs
            .push(format!("blossom://{}", "5".repeat(64)));
        assert_eq!(
            build_market_listing_30402_event(
                &five_photos,
                &pk,
                now,
                None,
                Some(blossom_origin),
                "t-5img"
            )
            .unwrap_err()
            .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        let mut six_tags = p2p_input.clone();
        six_tags.tags.push("extra-tag".to_string());
        assert_eq!(
            build_market_listing_30402_event(
                &six_tags,
                &pk,
                now,
                None,
                Some(blossom_origin),
                "t-6tags"
            )
            .unwrap_err()
            .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        for bad_tag in [
            "verified",
            "official-shop",
            "steward",
            "admin1",
            "moderator",
            "a",
            "-leading",
            "trailing-",
            "<b>tag</b>",
        ] {
            let mut bad_t = p2p_input.clone();
            bad_t.tags = vec![bad_tag.to_string()];
            assert_eq!(
                build_market_listing_30402_event(
                    &bad_t,
                    &pk,
                    now,
                    None,
                    Some(blossom_origin),
                    "t-badtag"
                )
                .unwrap_err()
                .code,
                ErrorCode::MarketplaceListingTypeInvalid,
                "expected reject for tag {bad_tag}"
            );
        }

        let mut gps_area = p2p_input.clone();
        gps_area.pickup_area = Some("Meet at -1.2921, 36.8219".to_string());
        assert_eq!(
            build_market_listing_30402_event(
                &gps_area,
                &pk,
                now,
                None,
                Some(blossom_origin),
                "t-gps-area"
            )
            .unwrap_err()
            .code,
            ErrorCode::ZeroGpsViolation
        );

        let mut long_area = p2p_input.clone();
        long_area.pickup_area = Some("A".repeat(49));
        assert_eq!(
            build_market_listing_30402_event(
                &long_area,
                &pk,
                now,
                None,
                Some(blossom_origin),
                "t-long-area"
            )
            .unwrap_err()
            .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        assert!(validate_market_p2p_expiry_days(1, "t-e1").is_ok());
        assert!(validate_market_p2p_expiry_days(30, "t-e30").is_ok());
        assert!(validate_market_p2p_expiry_days(365, "t-e365").is_ok());
        assert_eq!(
            validate_market_p2p_expiry_days(0, "t-e0").unwrap_err().code,
            ErrorCode::MarketplaceExpiryOutOfBounds
        );
        assert_eq!(
            validate_market_p2p_expiry_days(366, "t-e366")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceExpiryOutOfBounds
        );
    }

    #[test]
    fn resolve_market_listing_display_price_handles_sats_anchor_fiat_anchor_and_suppression() {
        // 1 KES = 10.00 sats => sats_per_fiat_major_x100 = 1_000
        let sat_fresh = resolve_market_listing_display_price(
            "3000",
            "SAT",
            3_000,
            "KES",
            1_000,
            RateFreshnessBand::Fresh,
        );
        assert_eq!(sat_fresh.display_sats, 3_000);
        assert_eq!(sat_fresh.display_fiat_minor, Some(30_000));
        assert_eq!(sat_fresh.display_fiat_str.as_deref(), Some("300.00"));
        assert_eq!(sat_fresh.fiat_currency.as_deref(), Some("KES"));
        assert!(sat_fresh.is_sats_anchored);
        assert!(!sat_fresh.used_fallback_sats);

        // SAT-anchored when rate is suppressed (>24h): sats fixed, fiat None
        let sat_suppressed = resolve_market_listing_display_price(
            "3000",
            "SAT",
            3_000,
            "KES",
            1_000,
            RateFreshnessBand::SuppressedSatsOnly24h,
        );
        assert_eq!(sat_suppressed.display_sats, 3_000);
        assert_eq!(sat_suppressed.display_fiat_minor, None);
        assert_eq!(sat_suppressed.display_fiat_str, None);
        assert_eq!(sat_suppressed.fiat_currency, None);
        assert!(sat_suppressed.is_sats_anchored);

        // Fiat-anchored ("KES") when rate shifts (BTC doubles => 1 KES = 5.00 sats => rate_x100 = 500):
        // fiat stays fixed at "300" KES, display_sats dynamically adjusts to 1_500!
        let kes_shifted = resolve_market_listing_display_price(
            "300",
            "KES",
            3_000,
            "KES",
            500,
            RateFreshnessBand::Fresh,
        );
        assert_eq!(kes_shifted.display_sats, 1_500);
        assert_eq!(kes_shifted.display_fiat_minor, Some(30_000));
        assert_eq!(kes_shifted.display_fiat_str.as_deref(), Some("300"));
        assert_eq!(kes_shifted.fiat_currency.as_deref(), Some("KES"));
        assert!(!kes_shifted.is_sats_anchored);
        assert!(!kes_shifted.used_fallback_sats);

        // Fiat-anchored ("KES") when rate is suppressed (>24h): falls back safely to fallback_price_sats!
        let kes_suppressed = resolve_market_listing_display_price(
            "300",
            "KES",
            3_000,
            "KES",
            500,
            RateFreshnessBand::SuppressedSatsOnly24h,
        );
        assert_eq!(kes_suppressed.display_sats, 3_000);
        assert_eq!(kes_suppressed.display_fiat_minor, Some(30_000));
        assert_eq!(kes_suppressed.display_fiat_str.as_deref(), Some("300"));
        assert_eq!(kes_suppressed.fiat_currency.as_deref(), Some("KES"));
        assert!(!kes_suppressed.is_sats_anchored);
        assert!(kes_suppressed.used_fallback_sats);

        // Fiat-anchored currency mismatch ("EUR" listing while active is "KES") falls back safely
        let eur_mismatch = resolve_market_listing_display_price(
            "12.50",
            "EUR",
            18_000,
            "KES",
            1_000,
            RateFreshnessBand::Fresh,
        );
        assert_eq!(eur_mismatch.display_sats, 18_000);
        assert_eq!(eur_mismatch.display_fiat_minor, Some(1_250));
        assert_eq!(eur_mismatch.display_fiat_str.as_deref(), Some("12.50"));
        assert_eq!(eur_mismatch.fiat_currency.as_deref(), Some("EUR"));
        assert!(eur_mismatch.used_fallback_sats);
    }

    #[test]
    fn market_categories_12_defaults_custom_allowlist_and_mandatory_build_validation() {
        // 1. All 12 canonical default circular-economy categories exist & pass validation
        assert_eq!(MARKET_LISTING_CATEGORIES.len(), 12);
        let expected_defaults = [
            "Food & Groceries",
            "Fresh Produce",
            "Clothing & Shoes",
            "Goods",
            "Home & Living",
            "Electronics",
            "Tools & Hardware",
            "Services",
            "Crafts",
            "Health & Beauty",
            "Bikes & Transport",
            "Other",
        ];
        assert_eq!(MARKET_LISTING_CATEGORIES, expected_defaults);
        let defaults_owned = default_market_listing_categories();
        assert_eq!(
            validate_community_market_categories(&defaults_owned, "t-def-cats").unwrap(),
            defaults_owned
        );
        for cat in MARKET_LISTING_CATEGORIES {
            assert_eq!(
                validate_market_category_with_allowlist(cat, None, "t-def-each").unwrap(),
                *cat
            );
        }

        // 2. validate_community_market_categories enforces 1..=20 unique, 2..=32 chars, plain text, no reserved trust words/GPS
        assert_eq!(
            validate_community_market_categories(&[], "t-empty")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );
        let twenty: Vec<String> = (1..=20).map(|i| format!("Category {i:02}")).collect();
        assert_eq!(
            validate_community_market_categories(&twenty, "t-20")
                .unwrap()
                .len(),
            20
        );
        let twenty_one: Vec<String> = (1..=21).map(|i| format!("Category {i:02}")).collect();
        assert_eq!(
            validate_community_market_categories(&twenty_one, "t-21")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        // Reject duplicates (case-insensitive / trimmed)
        assert_eq!(
            validate_community_market_categories(
                &["Solar".to_string(), "solar".to_string()],
                "t-dup"
            )
            .unwrap_err()
            .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        // Reject <2 chars, >32 chars, HTML, BiDi/control, reserved trust words
        for bad in [
            "",
            "   ",
            "A",
            &"X".repeat(33),
            "<b>Produce</b>",
            "Solar\u{202E}Power",
            "Solar\u{061C}Power",
            "Line1\nLine2",
            "Verified Shops",
            "Official Goods",
            "Steward Picks",
            "Admin Tools",
            "Moderator Favs",
        ] {
            assert_eq!(
                validate_community_market_categories(&[bad.to_string()], "t-bad-cat")
                    .unwrap_err()
                    .code,
                ErrorCode::MarketplaceListingTypeInvalid,
                "expected reject for category {bad:?}"
            );
        }

        // Reject GPS / map URLs with ZeroGpsViolation
        for gps in ["-1.2921, 36.8219", "geo:1.0,2.0", "maps.google.com/x"] {
            assert_eq!(
                validate_community_market_categories(&[gps.to_string()], "t-gps-cat")
                    .unwrap_err()
                    .code,
                ErrorCode::ZeroGpsViolation,
                "expected ZeroGpsViolation for category {gps:?}"
            );
        }

        // 3. Custom allowlist overrides defaults and enforces fail-closed membership
        let custom = vec!["Solar & Energy".to_string(), "Livestock".to_string()];
        assert_eq!(
            validate_market_category_with_allowlist("Solar & Energy", Some(&custom), "t-cust-ok")
                .unwrap(),
            "Solar & Energy"
        );
        assert_eq!(
            validate_market_category_with_allowlist("Food & Groceries", Some(&custom), "t-cust-no")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );
        assert_eq!(
            validate_market_category_with_allowlist("Solar & Energy", None, "t-def-no")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        // 4. build_market_listing_30402_event enforces mandatory non-empty valid category
        let pk = "b".repeat(64);
        let now = 1_700_000_000i64;
        let base_input = MarketListing30402Input {
            listing_id: "lst_cat_check".to_string(),
            listing_type: ListingType::MemberP2p,
            title: "Solar Panel 50W".to_string(),
            description: "Clean monocrystalline panel.".to_string(),
            price_sats: 25_000,
            price_amount_str: "25000".to_string(),
            currency: "SAT".to_string(),
            category: Some("Fresh Produce".to_string()),
            discount_label: None,
            image_ref: None,
            image_refs: vec![],
            tags: vec!["solar".to_string()],
            stock_mode: MarketStockMode::SingleItem,
            fulfillment_mode: MarketFulfillmentMode::Pickup,
            payment_preference: MarketPaymentPreference::Both,
            status: MarketListingStatus::Available,
            pickup_area: None,
            expires_at_unix: None,
        };
        let (_, ok_default) =
            build_market_listing_30402_event(&base_input, &pk, now, None, None, "t-b-def").unwrap();
        assert_eq!(ok_default.category.as_deref(), Some("Fresh Produce"));

        for missing_or_bad in [
            None,
            Some(String::new()),
            Some("   ".to_string()),
            Some("Unlisted Category".to_string()),
        ] {
            let mut bad_in = base_input.clone();
            bad_in.category = missing_or_bad.clone();
            assert_eq!(
                build_market_listing_30402_event(&bad_in, &pk, now, None, None, "t-b-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::MarketplaceListingTypeInvalid,
                "expected reject for category {missing_or_bad:?}"
            );
        }

        // Custom community category build + round-trip parse
        let mut custom_in = base_input;
        custom_in.category = Some("Solar & Energy".to_string());
        let (ev_cust, parsed_cust) = build_market_listing_30402_event_with_categories(
            &custom_in,
            &pk,
            now,
            None,
            None,
            Some(&custom),
            "t-b-cust",
        )
        .unwrap();
        assert_eq!(parsed_cust.category.as_deref(), Some("Solar & Energy"));
        let reparsed = parse_market_listing_30402_event_with_categories(
            &ev_cust,
            None,
            Some(&custom),
            "t-p-cust",
        )
        .unwrap();
        assert_eq!(reparsed, parsed_cust);

        // SEC-T3-03: Tourist role MUST be denied from publishing MemberP2p listings
        assert_eq!(
            validate_nip99_marketplace_event(
                &ev_cust,
                &[CommunityRole::Tourist],
                None,
                false,
                0,
                0,
                false,
                now,
                "t-tourist-p2p",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayChannelAclDenied
        );
    }
}
