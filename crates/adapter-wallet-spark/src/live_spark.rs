//! Tier-1 Opt-In Bitcoin-Only `breez-sdk-spark` `0.29.0` Adapter (`crates/adapter-wallet-spark/src/live_spark.rs`).
//!
//! Governed by `ADR-0003` §4.1 #2 Addendum (`2026-12-15`, Option B-1) + Fase C Rev-2 (`2026-12-28`)
//! and `ADR-0006` §18:
//! - Sole module in the entire workspace permitted to import `breez_sdk_spark` (strictly behind
//!   `#[cfg(feature = "live-spark-sdk")]`; `default = []` compiles zero Spark SDK crates).
//! - Staging builds (`--features live-spark-sdk`) hard-lock `Network::Regtest` (`0` real Mainnet sats);
//!   `Network::Mainnet` is compile-time gated behind opt-in `live-spark-mainnet`.
//! - Runtime `PCA_BREEZ_API_KEY` hygiene (`CR-P3-07`): zero committed keys, redacted `fmt::Debug`,
//!   `Zeroizing<String>` memory hygiene, `None` allowed on Regtest, fail-closed on Mainnet when unset.
//! - Hard-locks all 6 unconditional non-Bitcoin / sovereignty `breez_sdk_spark::Config` fields,
//!   validates optional `lnurl_domain` exclusively via [`validate_optional_spark_lnurl_domain`]
//!   (banning `breez.tips`/`.example`/`.test`/`.invalid`), enforces crash-safe per-slot SQLite
//!   write-ahead payment idempotency (`SEC-FC-02`), and enforces pre-broadcast fee quotes,
//!   hard `max_fee_sats` caps, and `> 20%` L1 cooperative-exit confirmation (`SEC-FC-06`).

use crate::{
    base58_digit, decode_base58check_25, is_uniform_ascii_case, parse_bolt11_hrp_amount_sats,
    Bolt11Bech32, MAX_BOLT11_LEN,
};
#[cfg(any(test, feature = "live-spark-sdk"))]
use crate::{validate_idempotency_key, MAX_INVOICE_SATS};
use bech32::primitives::decode::CheckedHrpstring;
use core_ports::{LocalPersistencePort, PaymentReceipt};
#[cfg(any(test, feature = "live-spark-sdk"))]
use core_protocol_engine::commerce::require_wallet_backup_active;
use core_protocol_engine::{
    commerce::{is_dust_exit_warning, validate_l1_address_network, validate_lnurl_endpoint_https},
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    nip57::parse_bolt11_for_nip57_for_network,
    ssrf::is_valid_public_fqdn,
};
#[cfg(feature = "live-spark-mainnet")]
use core_types::DEFAULT_PLATFORM_LNURL_DOMAIN;
#[cfg(any(test, feature = "live-spark-sdk"))]
use core_types::WalletBackupState;
use core_types::{
    BitcoinNetwork, DomainError, ErrorCode, NostrEventEnvelope, PaymentStatus, ProfileSlot,
    L1_DUST_MIN_SATS, L1_EXIT_FEE_RATIO_WARN_BPS, PAYMENT_DUPLICATE_WINDOW_SECONDS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Component, PathBuf};
#[cfg(feature = "live-spark-sdk")]
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

const MODULE_BOUNDARY: &str = "adapter-wallet-spark::live_spark";

/// Runtime environment variable carrying an optional Breez Spark API key (`CR-P3-07`).
/// Never committed to Git; allowed to be unset on `Regtest`, required on `Mainnet`.
pub const ENV_BREEZ_API_KEY: &str = "PCA_BREEZ_API_KEY";

/// Persisted encrypted SQLite `NS_APP_STATE` key for `ProfileSlot::Personal` payment idempotency (`SEC-FC-02`).
pub const PAYMENT_IDEMPOTENCY_PERSONAL_KEY: &str = "payment_idempotency_personal_v1";
/// Persisted encrypted SQLite `NS_APP_STATE` key for `ProfileSlot::Shop` payment idempotency (`SEC-FC-02`).
pub const PAYMENT_IDEMPOTENCY_SHOP_KEY: &str = "payment_idempotency_shop_v1";
/// Bounded per-slot maximum entries retained in `payment_idempotency_{personal,shop}_v1` (`128` per slot = `256` total).
pub const MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT: usize = 128;

/// Returns the canonical per-slot `NS_APP_STATE` persistence key for payment idempotency records (`SEC-FC-02`).
#[must_use]
pub const fn payment_idempotency_storage_key(slot: ProfileSlot) -> &'static str {
    match slot {
        ProfileSlot::Personal => PAYMENT_IDEMPOTENCY_PERSONAL_KEY,
        ProfileSlot::Shop => PAYMENT_IDEMPOTENCY_SHOP_KEY,
    }
}

/// Maximum displayed character count for a sanitized payment memo (`Sprint M4`).
pub const MAX_PAYMENT_MEMO_CHARS: usize = 140;

#[must_use]
fn is_unicode_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// Sanitizes an untrusted payment memo / description / sender comment (`Sprint M4`, `LOW-SM-03`):
/// - Strips control characters, Unicode BiDi override codepoints, and HTML angle brackets (`<`, `>`).
/// - Collapses whitespace runs to single ASCII spaces and trims.
/// - Rejects empty strings, raw JSON payloads (`{...}` / `[...]`), and generic boilerplate
///   (`"Kijiji"`, `"Kijiji payment"`, `"Community Bitcoin Payment"`).
/// - Caps output strictly at `140` Unicode scalar values.
#[must_use]
pub fn sanitize_payment_memo(raw: &str) -> Option<String> {
    let mut collapsed = String::with_capacity(raw.len().min(MAX_PAYMENT_MEMO_CHARS));
    let mut prev_space = true;
    for ch in raw.chars() {
        if is_unicode_bidi_override(ch) || matches!(ch, '<' | '>') {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        collapsed.push(ch);
        prev_space = false;
    }
    let trimmed = collapsed.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.eq_ignore_ascii_case("kijiji")
        || trimmed.eq_ignore_ascii_case("kijiji payment")
        || trimmed.eq_ignore_ascii_case("community bitcoin payment")
    {
        return None;
    }
    let capped: String = trimmed.chars().take(MAX_PAYMENT_MEMO_CHARS).collect();
    let final_trimmed = capped.trim();
    if final_trimmed.is_empty() {
        None
    } else {
        Some(final_trimmed.to_string())
    }
}

/// Cryptographically verifies a JSON-encoded `NIP-57` `kind: 9734` Zap Request and extracts
/// `(sender_pubkey_hex64, sanitized_content_memo)` (`Sprint M4`, `SEC-SM-01`):
/// 1. Parses `zap_request_json` strictly as [`NostrEventEnvelope`] and asserts `kind == 9734`
///    and canonical lowercase 64-hex `pubkey`.
/// 2. Enforces `verify_sig(&envelope)` (caller MUST verify canonical NIP-01 `id` + BIP-340
///    Schnorr signature via `core_custody::verify_nostr_event_signature`).
/// 3. Enforces `p`-tag recipient binding (`t.len() >= 2 && t[0] == "p" && t[1].eq_ignore_ascii_case(own_slot_pubkey_hex64)`),
///    preventing cross-recipient replay of a third party's genuine public zap.
/// 4. Parses `bolt11_invoice` strictly on `network` (`parse_bolt11_for_nip57_for_network` —
///    full Bech32 checksum + network HRP + exact single-occurrence 32-byte `h` tag) and requires
///    `sha256(zap_request_json.as_bytes()) == bolt11.description_hash`.
///
/// Fails closed to `(None, None)` on ANY mismatch or malformed input.
#[must_use]
pub fn extract_nip57_zap_sender_and_content<F>(
    zap_request_json: &str,
    own_slot_pubkey_hex64: &str,
    bolt11_invoice: &str,
    network: BitcoinNetwork,
    verify_sig: &F,
) -> (Option<String>, Option<String>)
where
    F: Fn(&NostrEventEnvelope) -> bool + ?Sized,
{
    if !is_canonical_hex64(own_slot_pubkey_hex64) {
        return (None, None);
    }
    let trimmed_inv = bolt11_invoice.trim();
    if trimmed_inv.is_empty() {
        return (None, None);
    }
    let Ok(envelope) = serde_json::from_str::<NostrEventEnvelope>(zap_request_json) else {
        return (None, None);
    };
    if envelope.kind != 9734 || !is_canonical_hex64(&envelope.pubkey) {
        return (None, None);
    }
    if !verify_sig(&envelope) {
        return (None, None);
    }
    let has_matching_recipient = envelope.tags.iter().any(|t| {
        t.len() >= 2 && t[0] == "p" && t[1].eq_ignore_ascii_case(own_slot_pubkey_hex64)
    });
    if !has_matching_recipient {
        return (None, None);
    }
    let Ok(parsed_inv) =
        parse_bolt11_for_nip57_for_network(trimmed_inv, network, "sec-sm-01-bolt11")
    else {
        return (None, None);
    };
    let expected_h_hex = hex::encode(Sha256::digest(zap_request_json.as_bytes()));
    if !parsed_inv
        .description_hash_hex
        .eq_ignore_ascii_case(&expected_h_hex)
    {
        return (None, None);
    }
    (
        Some(envelope.pubkey),
        sanitize_payment_memo(&envelope.content),
    )
}

/// Cryptographically verifies a JSON-encoded `NIP-57` `kind: 9735` Zap Receipt's
/// `["description", "<kind_9734_json>"]` tag into `(sender_pubkey_hex64, sanitized_content_memo)`
/// (`Sprint M4`, `SEC-SM-01`):
/// 1. Parses the outer receipt strictly as [`NostrEventEnvelope`], asserts `kind == 9735` and
///    canonical lowercase 64-hex `pubkey`, and verifies `verify_sig(&outer)`.
/// 2. If any `["bolt11", ...]` tag is present on the receipt, requires exact case-insensitive
///    match with `bolt11_invoice`.
/// 3. Requires exactly one `["description", "<json>"]` tag and delegates full inner `kind: 9734`
///    + BIP-340 + `p`-tag + BOLT11 `h`-tag verification to [`extract_nip57_zap_sender_and_content`].
#[must_use]
pub fn extract_nip57_from_zap_receipt<F>(
    zap_receipt_json: &str,
    own_slot_pubkey_hex64: &str,
    bolt11_invoice: &str,
    network: BitcoinNetwork,
    verify_sig: &F,
) -> (Option<String>, Option<String>)
where
    F: Fn(&NostrEventEnvelope) -> bool + ?Sized,
{
    let trimmed_inv = bolt11_invoice.trim();
    if trimmed_inv.is_empty() {
        return (None, None);
    }
    let Ok(outer) = serde_json::from_str::<NostrEventEnvelope>(zap_receipt_json) else {
        return (None, None);
    };
    if outer.kind != 9735 || !is_canonical_hex64(&outer.pubkey) {
        return (None, None);
    }
    if !verify_sig(&outer) {
        return (None, None);
    }
    for tag in &outer.tags {
        if tag.len() >= 2
            && tag[0] == "bolt11"
            && !tag[1].trim().eq_ignore_ascii_case(trimmed_inv)
        {
            return (None, None);
        }
    }
    let mut desc_iter = outer
        .tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "description")
        .map(|t| t[1].as_str());
    let Some(inner_json) = desc_iter.next() else {
        return (None, None);
    };
    if desc_iter.next().is_some() {
        return (None, None);
    }
    extract_nip57_zap_sender_and_content(
        inner_json,
        own_slot_pubkey_hex64,
        trimmed_inv,
        network,
        verify_sig,
    )
}

/// Validates a printable non-whitespace ASCII on-chain/Spark address (`1..=128` bytes, `Sprint M4`).
#[must_use]
pub fn sanitize_counterparty_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Strictly validates a custom Spark `lnurl_domain` (`ADR-0003` §4.1 #2 Rev-2, `SEC-FC-08`):
/// - Trims leading/trailing ASCII whitespace and lowercases ASCII strictly.
/// - Rejects empty/oversized (`> 253` bytes), embedded whitespace, non-ASCII, control/BiDi chars,
///   backslash `\`, trailing dot `.`, scheme `://`, path `/`, query `?`, fragment `#`, userinfo `@`, or port `:`.
/// - Enforces [`is_valid_public_fqdn`] (no IP literals, Punycode, `.localhost`, `.local`, `.internal`, `.onion`, etc.).
/// - Explicitly hard-bans `breez.tips`, `*.breez.tips`, `.example`, `.test`, `.invalid`,
///   `example.{com,net,org}`, and `*.example.{com,net,org}`.
/// - Any violation fails closed with [`ErrorCode::WalletLnurlSsrfBlocked`].
pub fn validate_spark_lnurl_domain(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let blocked = |detail: &'static str| {
        DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail(detail)
    };

    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed.is_ascii()
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed.ends_with('.')
        || trimmed.contains("://")
        || trimmed.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(b, b'\\' | b'/' | b'?' | b'#' | b'@' | b':')
        })
    {
        return Err(blocked(
            "Spark lnurl_domain failed strict public FQDN hygiene check",
        ));
    }

    let normalized = trimmed.to_ascii_lowercase();
    if !is_valid_public_fqdn(&normalized) {
        return Err(blocked(
            "Spark lnurl_domain must be a valid public lowercase FQDN",
        ));
    }

    let is_forbidden_domain = normalized == "breez.tips"
        || normalized.ends_with(".breez.tips")
        || normalized.ends_with(".example")
        || normalized.ends_with(".test")
        || normalized.ends_with(".invalid")
        || matches!(
            normalized.as_str(),
            "example.com" | "example.net" | "example.org"
        )
        || normalized.ends_with(".example.com")
        || normalized.ends_with(".example.net")
        || normalized.ends_with(".example.org");
    if is_forbidden_domain {
        return Err(blocked(
            "Spark lnurl_domain rejected forbidden third-party or reserved example/test domain",
        ));
    }

    Ok(normalized)
}

/// Validates an optional custom Spark `lnurl_domain` (`None` or empty whitespace -> `Ok(None)`).
pub fn validate_optional_spark_lnurl_domain(
    raw: Option<&str>,
    trace_id: &str,
) -> Result<Option<String>, DomainError> {
    match raw {
        None => Ok(None),
        Some(val) if val.trim().is_empty() => Ok(None),
        Some(val) => validate_spark_lnurl_domain(val, trace_id).map(Some),
    }
}

/// Fixed RFC 4122 namespace UUID bytes for deterministic Spark payment idempotency keys.
const UUID_V5_SPARK_NAMESPACE: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

#[cfg(feature = "live-spark-sdk")]
const BOLT11_DEFAULT_EXPIRY_SECS: u32 = 3_600;
#[cfg(feature = "live-spark-sdk")]
const LIVE_SDK_CALL_TIMEOUT_SECS: u64 = 30;

/// Indicates whether opt-in `breez-sdk-spark` (`live-spark-sdk`) is compiled in.
/// Always `false` under default offline R3 CI builds (`ADR-0003` §4.1 #2).
#[must_use]
pub const fn is_live_spark_sdk_enabled() -> bool {
    cfg!(feature = "live-spark-sdk")
}

/// Indicates whether opt-in Mainnet Spark support (`live-spark-mainnet`) is compiled in.
/// Always `false` under default and Staging builds (`ARCH-P5S3-001` §6).
#[must_use]
pub const fn is_live_spark_mainnet_enabled() -> bool {
    cfg!(feature = "live-spark-mainnet")
}

/// Compile-time-gated Spark network enum locking Staging strictly to `Regtest` (`ARCH-P5S3-001` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LiveSparkNetwork {
    Regtest,
    #[cfg(feature = "live-spark-mainnet")]
    Mainnet,
}

impl TryFrom<BitcoinNetwork> for LiveSparkNetwork {
    type Error = DomainError;

    fn try_from(net: BitcoinNetwork) -> Result<Self, Self::Error> {
        match net {
            BitcoinNetwork::Regtest => Ok(Self::Regtest),
            #[cfg(feature = "live-spark-mainnet")]
            BitcoinNetwork::Mainnet => Ok(Self::Mainnet),
            #[cfg(not(feature = "live-spark-mainnet"))]
            BitcoinNetwork::Mainnet => Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-network",
            )
            .with_detail("Mainnet Spark wallet requires explicit live-spark-mainnet feature")),
            BitcoinNetwork::Testnet | BitcoinNetwork::Signet => Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-network",
            )
            .with_detail("unsupported Spark network; use Regtest in Staging")),
        }
    }
}

impl From<LiveSparkNetwork> for BitcoinNetwork {
    fn from(net: LiveSparkNetwork) -> Self {
        match net {
            LiveSparkNetwork::Regtest => BitcoinNetwork::Regtest,
            #[cfg(feature = "live-spark-mainnet")]
            LiveSparkNetwork::Mainnet => BitcoinNetwork::Mainnet,
        }
    }
}

/// Runtime configuration for [`LiveSparkWalletAdapter`] (`CR-P3-07`, `ARCH-P5S3-001` §7.2, `SEC-FC-08`).
/// - `api_key` is stored in `Zeroizing<String>` and unconditionally redacted in `fmt::Debug`.
/// - `storage_dir` must be a non-empty app-private directory without `..` traversal or `/tmp`.
/// - `lnurl_domain` defaults to `None` on `Regtest` and `Some("getkijiji.com")` on `Mainnet`.
#[derive(Clone)]
pub struct LiveSparkConfig {
    pub network: LiveSparkNetwork,
    pub api_key: Option<Zeroizing<String>>,
    pub storage_dir: PathBuf,
    pub lnurl_domain: Option<String>,
}

impl fmt::Debug for LiveSparkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = self.api_key.as_ref().map(|_| "<REDACTED_SECRET>");
        f.debug_struct("LiveSparkConfig")
            .field("network", &self.network)
            .field("api_key", &redacted)
            .field("storage_dir", &self.storage_dir)
            .field("lnurl_domain", &self.lnurl_domain)
            .finish()
    }
}

impl LiveSparkConfig {
    /// Constructs a [`LiveSparkConfig`], trimming `api_key` and treating empty strings as `None`.
    /// Defaults `lnurl_domain` to `None` on `Regtest` and `Some(DEFAULT_PLATFORM_LNURL_DOMAIN)` on `Mainnet`.
    #[must_use]
    pub fn new(
        network: LiveSparkNetwork,
        api_key: Option<Zeroizing<String>>,
        storage_dir: PathBuf,
    ) -> Self {
        let normalized_key = api_key.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(Zeroizing::new(trimmed.to_string()))
            }
        });
        let default_lnurl_domain = match network {
            LiveSparkNetwork::Regtest => None,
            #[cfg(feature = "live-spark-mainnet")]
            LiveSparkNetwork::Mainnet => Some(DEFAULT_PLATFORM_LNURL_DOMAIN.to_string()),
        };
        Self {
            network,
            api_key: normalized_key,
            storage_dir,
            lnurl_domain: default_lnurl_domain,
        }
    }

    /// Sets an explicit optional custom `lnurl_domain` override (empty/whitespace normalized to `None`;
    /// strictly validated fail-closed via [`validate_optional_spark_lnurl_domain`] during `validate()`).
    #[must_use]
    pub fn with_lnurl_domain(mut self, lnurl_domain: Option<String>) -> Self {
        self.lnurl_domain = lnurl_domain.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        self
    }

    /// Loads `api_key` strictly from runtime environment variable `PCA_BREEZ_API_KEY` (`CR-P3-07`).
    /// Scoped `#[allow(clippy::disallowed_methods)]`: explicit Tier-1 adapter edge loader; callers
    /// in pure core/tests should inject config directly via [`Self::new`].
    #[must_use]
    #[allow(clippy::disallowed_methods)]
    pub fn from_env(network: LiveSparkNetwork, storage_dir: PathBuf) -> Self {
        let env_key = std::env::var(ENV_BREEZ_API_KEY)
            .ok()
            .map(Zeroizing::new);
        Self::new(network, env_key, storage_dir)
    }

    /// Validates storage path isolation and `CR-P3-07` network-scoped API key requirements.
    pub fn validate(&self, trace_id: &str) -> Result<(), DomainError> {
        if self.storage_dir.as_os_str().is_empty() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark storage_dir must not be empty"));
        }

        let Some(raw_path) = self.storage_dir.to_str() else {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark storage_dir must be valid UTF-8"));
        };
        if raw_path.trim().is_empty()
            || raw_path != raw_path.trim()
            || raw_path.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark storage_dir contains forbidden control characters or whitespace"));
        }

        let mut norm_posix = raw_path.replace('\\', "/");
        while norm_posix.contains("//") {
            norm_posix = norm_posix.replace("//", "/");
        }
        if self
            .storage_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
            || norm_posix.split('/').any(|seg| seg == "..")
        {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark storage_dir must not contain '..' path traversal"));
        }

        let norm_bytes = norm_posix.as_bytes();
        let is_windows_drive_abs = norm_bytes.len() >= 3
            && norm_bytes[0].is_ascii_alphabetic()
            && norm_bytes[1] == b':'
            && norm_bytes[2] == b'/';
        if !(norm_posix.starts_with('/') || is_windows_drive_abs) {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark storage_dir must be an absolute app-private directory"));
        }

        const FORBIDDEN_STORAGE_PREFIXES: &[&str] = &[
            "/tmp",
            "/var/tmp",
            "/private/tmp",
            "/private/var/tmp",
            "/dev/shm",
            "/sdcard",
            "/storage/emulated",
            "/mnt/sdcard",
            "c:/windows/temp",
            "c:/temp",
            "c:/tmp",
        ];
        let norm_lower = norm_posix.to_ascii_lowercase();
        let trimmed_norm = norm_lower.trim_end_matches('/');
        let is_forbidden_shared_dir = FORBIDDEN_STORAGE_PREFIXES.iter().copied().any(|prefix| {
            trimmed_norm == prefix
                || trimmed_norm
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        if is_forbidden_shared_dir {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail(
                "Spark storage_dir must be an app-private directory, never shared temp or external storage",
            ));
        }

        let _ = validate_optional_spark_lnurl_domain(self.lnurl_domain.as_deref(), trace_id)?;

        #[cfg(feature = "live-spark-mainnet")]
        if self.network == LiveSparkNetwork::Mainnet
            && self
                .api_key
                .as_deref()
                .is_none_or(|k| k.trim().is_empty())
        {
            return Err(DomainError::new(
                ErrorCode::WalletSspUnreachable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Breez runtime API key not configured; use NWC or supply API key"));
        }

        Ok(())
    }
}

/// Canonical Bitcoin-only payment rail discriminator for pre-broadcast quotes (`SEC-FC-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentQuoteRail {
    Lightning,
    Spark,
    OnchainL1,
}

impl PaymentQuoteRail {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lightning => "lightning",
            Self::Spark => "spark",
            Self::OnchainL1 => "onchain_l1",
        }
    }
}

/// Pre-broadcast Bitcoin-only fee quote summary (`ADR-0006` §18.2 #4, `SEC-FC-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkPaymentQuote {
    pub rail: PaymentQuoteRail,
    pub amount_sats: u64,
    pub estimated_fee_sats: u64,
    pub fee_ratio_bps: u64,
    pub dust_exit_warning: bool,
    pub max_fee_sats_default: u64,
    pub l1_address_chunks: Vec<String>,
    pub available_balance_sats: u64,
    pub fee_is_upper_bound_estimate: bool,
}

/// Default Lightning/Spark fee ceiling (`max(25, ceil(amount_sats * 2 / 100))` — `SEC-FC-06`).
#[must_use]
pub const fn default_max_fee_sats(amount_sats: u64) -> u64 {
    let pct_ceil = amount_sats.saturating_mul(2).saturating_add(99) / 100;
    if pct_ceil > 25 {
        pct_ceil
    } else {
        25
    }
}

/// Computes integer ceiling fee ratio in basis points: `ceil(estimated_fee_sats * 10_000 / max(amount_sats, 1))`,
/// saturating at `u64::MAX` (`SEC-FC-06`).
#[must_use]
pub const fn compute_fee_ratio_bps(amount_sats: u64, estimated_fee_sats: u64) -> u64 {
    let denom = if amount_sats == 0 {
        1u128
    } else {
        amount_sats as u128
    };
    let numer = (estimated_fee_sats as u128).saturating_mul(10_000);
    let ceil_bps = numer.div_ceil(denom);
    if ceil_bps > u64::MAX as u128 {
        u64::MAX
    } else {
        ceil_bps as u64
    }
}

/// Splits an L1 Bitcoin address into 4-character confirmation chunks for RTL-safe visual verification (`SEC-EXP-05`).
#[must_use]
pub fn chunk_l1_address_4(addr: &str) -> Vec<String> {
    let chars: Vec<char> = addr.trim().chars().collect();
    chars
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect()
}

/// Enforces all pre-broadcast fee ceiling, balance coverage, and `> 20%` L1 cooperative-exit guards
/// (`ADR-0006` §18.2 #4, `SEC-FC-06`). Returns the effective `max_fee_sats` ceiling on pass.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_payment_fee_guard(
    rail: PaymentQuoteRail,
    amount_sats: u64,
    estimated_fee_sats: u64,
    available_balance_sats: u64,
    max_fee_sats: Option<u64>,
    confirmed_dust_exit_warning: bool,
    trace_id: &str,
) -> Result<u64, DomainError> {
    // 1. On-Chain L1 requires an explicit user-approved quote ceiling (`max_fee_sats: None` fails closed!).
    let effective_max_fee_sats = match rail {
        PaymentQuoteRail::OnchainL1 => max_fee_sats.ok_or_else(|| {
            DomainError::new(ErrorCode::WalletFeeExceedsCap, MODULE_BOUNDARY, trace_id)
                .with_detail("On-Chain L1 send requires explicit max_fee_sats quote ceiling")
        })?,
        PaymentQuoteRail::Lightning | PaymentQuoteRail::Spark => {
            max_fee_sats.unwrap_or_else(|| default_max_fee_sats(amount_sats))
        }
    };

    // 2. Balance must cover `amount_sats + estimated_fee_sats` without overflow.
    let actual_total = amount_sats.checked_add(estimated_fee_sats).ok_or_else(|| {
        DomainError::new(
            ErrorCode::WalletInsufficientBalance,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("payment amount + estimated fee overflowed u64")
    })?;
    if actual_total > available_balance_sats {
        return Err(DomainError::new(
            ErrorCode::WalletInsufficientBalance,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("available sats balance cannot cover payment amount plus fee"));
    }

    // 3. For On-Chain L1, balance must also cover `amount_sats + max_fee_sats`.
    if rail == PaymentQuoteRail::OnchainL1 {
        let cap_total = amount_sats
            .checked_add(effective_max_fee_sats)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::WalletInsufficientBalance,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("L1 payment amount + max_fee_sats overflowed u64")
            })?;
        if cap_total > available_balance_sats {
            return Err(DomainError::new(
                ErrorCode::WalletInsufficientBalance,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("available sats balance cannot cover L1 amount plus max_fee_sats ceiling"));
        }

        // 4. L1 > 20% fee ratio OR dust-floor warning requires explicit user confirmation.
        let fee_ratio_bps = compute_fee_ratio_bps(amount_sats, estimated_fee_sats);
        let dust_warn = fee_ratio_bps > L1_EXIT_FEE_RATIO_WARN_BPS
            || is_dust_exit_warning(available_balance_sats, estimated_fee_sats);
        if dust_warn && !confirmed_dust_exit_warning {
            return Err(DomainError::new(
                ErrorCode::WalletDustExitWarning,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail(
                "L1 cooperative exit fee exceeds 20% or dust floor; explicit confirmation required",
            ));
        }
    }

    // 5. Actual/re-prepared fee must never exceed the approved ceiling.
    if estimated_fee_sats > effective_max_fee_sats {
        return Err(DomainError::new(
            ErrorCode::WalletFeeExceedsCap,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("estimated or re-prepared fee exceeds approved max_fee_sats ceiling"));
    }

    Ok(effective_max_fee_sats)
}

/// Computes canonical lowercase 64-hex SHA-256 hash of a normalized payment target (zero PII on disk).
#[must_use]
pub fn sha256_target_hex(canonical_target: &str) -> String {
    hex::encode(Sha256::digest(canonical_target.as_bytes()))
}

/// Canonical persisted status for crash-safe per-slot encrypted SQLite payment idempotency (`SEC-FC-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistedIdempotencyStatus {
    PendingVerification,
    Settled,
    Failed,
}

impl PersistedIdempotencyStatus {
    #[must_use]
    pub const fn to_payment_status(self) -> PaymentStatus {
        match self {
            Self::PendingVerification => PaymentStatus::PendingVerification,
            Self::Settled => PaymentStatus::Settled,
            Self::Failed => PaymentStatus::DefinitelyFailed,
        }
    }

    #[must_use]
    pub const fn from_payment_status(status: PaymentStatus) -> Self {
        match status {
            PaymentStatus::PendingVerification => Self::PendingVerification,
            PaymentStatus::Settled => Self::Settled,
            PaymentStatus::DefinitelyFailed => Self::Failed,
        }
    }
}

/// Single zero-PII persisted payment idempotency record (`NS_APP_STATE / payment_idempotency_{personal,shop}_v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentIdempotencyRecord {
    pub slot: ProfileSlot,
    pub idempotency_key: String,
    pub payment_uuid: String,
    pub target_sha256: String,
    pub amount_sats: u64,
    pub max_fee_sats: u64,
    pub status: PersistedIdempotencyStatus,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

impl PaymentIdempotencyRecord {
    #[must_use]
    pub fn receipt(&self) -> PaymentReceipt {
        PaymentReceipt {
            idempotency_key: self.idempotency_key.clone(),
            status: self.status.to_payment_status(),
            amount_sats: self.amount_sats,
        }
    }

    fn zeroize_fields(&mut self) {
        self.idempotency_key.zeroize();
        self.payment_uuid.zeroize();
        self.target_sha256.zeroize();
        self.amount_sats = 0;
        self.max_fee_sats = 0;
        self.created_at_unix = 0;
        self.updated_at_unix = 0;
    }
}

/// Outcome returned when checking/staging an outbound payment in [`PaymentIdempotencyStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyStageOutcome {
    Replay(PaymentReceipt),
    Staged { payment_uuid: String },
}

/// Bounded (`<= 128` entries/slot) crash-safe per-slot encrypted SQLite payment idempotency store (`SEC-FC-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentIdempotencyStore {
    pub schema_version: u32,
    pub slot: ProfileSlot,
    pub entries: Vec<PaymentIdempotencyRecord>,
}

impl PaymentIdempotencyStore {
    pub const SCHEMA_VERSION: u32 = 1;

    #[must_use]
    pub const fn new(slot: ProfileSlot) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            slot,
            entries: Vec::new(),
        }
    }

    /// Hydrates `payment_idempotency_{personal,shop}_v1` from encrypted `LocalPersistencePort`.
    pub fn load_from_persistence(
        slot: ProfileSlot,
        persistence: &dyn LocalPersistencePort,
        namespace: &str,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let key = payment_idempotency_storage_key(slot);
        let Some(raw) = persistence.get(namespace, key)? else {
            return Ok(Self::new(slot));
        };
        let parsed: Self = serde_json::from_slice(&raw).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed decoding persisted payment_idempotency store")
        })?;
        if parsed.schema_version != Self::SCHEMA_VERSION
            || parsed.slot != slot
            || parsed.entries.len() > MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT
        {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("persisted payment_idempotency store violated schema or slot bounds"));
        }
        for rec in &parsed.entries {
            if rec.slot != slot
                || rec.idempotency_key.trim().is_empty()
                || (!rec.target_sha256.is_empty() && !is_canonical_hex64(&rec.target_sha256))
            {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("persisted payment_idempotency record failed integrity validation"));
            }
        }
        Ok(parsed)
    }

    /// Persists the entire per-slot table atomically into encrypted `LocalPersistencePort`.
    pub fn save_to_persistence(
        &self,
        persistence: &dyn LocalPersistencePort,
        namespace: &str,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let bytes = serde_json::to_vec(self).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed encoding payment_idempotency store")
        })?;
        persistence
            .put(namespace, payment_idempotency_storage_key(self.slot), bytes)
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("write-ahead persistence failed for payment_idempotency store")
            })
    }

    /// Total locally reserved sats across all `PendingVerification` entries (`amount_sats + max_fee_sats`).
    #[must_use]
    pub fn pending_reserved_sats(&self) -> u64 {
        self.entries
            .iter()
            .filter(|rec| rec.status == PersistedIdempotencyStatus::PendingVerification)
            .fold(0u64, |acc, rec| {
                acc.saturating_add(rec.amount_sats.saturating_add(rec.max_fee_sats))
            })
    }

    /// Looks up a persisted record by `idempotency_key`.
    #[must_use]
    pub fn lookup(&self, idempotency_key: &str) -> Option<&PaymentIdempotencyRecord> {
        self.entries
            .iter()
            .find(|rec| rec.idempotency_key == idempotency_key)
    }

    /// Read-only preflight check for replay, failed-key reuse, `120 s` duplicate-payment guard,
    /// and `128`-entry `PendingVerification` saturation (zero mutation).
    pub fn check_preflight(
        &self,
        idempotency_key: &str,
        target_sha256: &str,
        amount_sats: u64,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<Option<PaymentReceipt>, DomainError> {
        if let Some(existing) = self.lookup(idempotency_key) {
            if existing.target_sha256 != target_sha256 || existing.amount_sats != amount_sats {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("idempotency_key reused with mismatched target or amount"));
            }
            return match existing.status {
                PersistedIdempotencyStatus::PendingVerification
                | PersistedIdempotencyStatus::Settled => Ok(Some(existing.receipt())),
                PersistedIdempotencyStatus::Failed => Err(DomainError::new(
                    ErrorCode::WalletDuplicatePaymentGuard,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("failed idempotency_key cannot be reused; generate a fresh key")),
            };
        }

        // 120s duplicate-payment guard (`NEG-07`) preserved across cold restart
        for rec in &self.entries {
            if rec.target_sha256 == target_sha256
                && rec.amount_sats == amount_sats
                && matches!(
                    rec.status,
                    PersistedIdempotencyStatus::Settled
                        | PersistedIdempotencyStatus::PendingVerification
                )
            {
                let elapsed = now_unix.saturating_sub(rec.created_at_unix);
                if elapsed < 0 || (elapsed as u64) <= PAYMENT_DUPLICATE_WINDOW_SECONDS {
                    return Err(DomainError::new(
                        ErrorCode::WalletDuplicatePaymentGuard,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "identical target and amount sent within 120s duplicate guard window",
                    ));
                }
            }
        }

        // Fail closed if all 128 slot entries are PendingVerification (never evicting PendingVerification!)
        if self.entries.len() >= MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT
            && !self.entries.iter().any(|rec| {
                matches!(
                    rec.status,
                    PersistedIdempotencyStatus::Settled | PersistedIdempotencyStatus::Failed
                )
            })
        {
            return Err(DomainError::new(
                ErrorCode::WalletPendingVerification,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail(
                "all 128 payment idempotency slots are pending verification; reconcile before sending",
            ));
        }

        Ok(None)
    }

    /// Atomically checks replay/duplicate/saturation and stages a `PendingVerification` entry
    /// (evicting ONLY oldest terminal `Settled`/`Failed` entries if at `128`).
    #[allow(clippy::too_many_arguments)]
    pub fn stage_pending(
        &mut self,
        idempotency_key: &str,
        target_sha256: &str,
        amount_sats: u64,
        max_fee_sats: u64,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<IdempotencyStageOutcome, DomainError> {
        if let Some(replay) =
            self.check_preflight(idempotency_key, target_sha256, amount_sats, now_unix, trace_id)?
        {
            return Ok(IdempotencyStageOutcome::Replay(replay));
        }

        while self.entries.len() >= MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT {
            let oldest_terminal_idx = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, rec)| {
                    matches!(
                        rec.status,
                        PersistedIdempotencyStatus::Settled | PersistedIdempotencyStatus::Failed
                    )
                })
                .min_by_key(|(_, rec)| (rec.updated_at_unix, rec.created_at_unix))
                .map(|(idx, _)| idx);
            let Some(evict_idx) = oldest_terminal_idx else {
                return Err(DomainError::new(
                    ErrorCode::WalletPendingVerification,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "all 128 payment idempotency slots are pending verification; reconcile before sending",
                ));
            };
            let mut removed = self.entries.remove(evict_idx);
            removed.zeroize_fields();
        }

        let payment_uuid = derive_payment_idempotency_uuid_v5(self.slot, idempotency_key);
        self.entries.push(PaymentIdempotencyRecord {
            slot: self.slot,
            idempotency_key: idempotency_key.to_string(),
            payment_uuid: payment_uuid.clone(),
            target_sha256: target_sha256.to_string(),
            amount_sats,
            max_fee_sats,
            status: PersistedIdempotencyStatus::PendingVerification,
            created_at_unix: now_unix,
            updated_at_unix: now_unix,
        });

        Ok(IdempotencyStageOutcome::Staged { payment_uuid })
    }

    /// Removes and zeroizes a newly staged entry when write-ahead persistence or pre-broadcast fails.
    pub fn rollback_staged(&mut self, idempotency_key: &str) {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|rec| rec.idempotency_key == idempotency_key)
        {
            let mut removed = self.entries.remove(pos);
            removed.zeroize_fields();
        }
    }

    /// Updates status & `updated_at_unix` (and optional SDK payment ID / verified amount) post-broadcast.
    pub fn mark_status(
        &mut self,
        idempotency_key: &str,
        payment_uuid_override: Option<String>,
        verified_amount_sats: Option<u64>,
        status: PersistedIdempotencyStatus,
        updated_at_unix: i64,
    ) -> Option<PaymentReceipt> {
        let rec = self
            .entries
            .iter_mut()
            .find(|r| r.idempotency_key == idempotency_key)?;
        if let Some(pid) = payment_uuid_override {
            if !pid.is_empty() {
                rec.payment_uuid = pid;
            }
        }
        if let Some(amt) = verified_amount_sats {
            rec.amount_sats = amt;
        }
        rec.status = status;
        rec.updated_at_unix = updated_at_unix;
        Some(rec.receipt())
    }

    /// Updates or hydrates a reconciled record after confirmed SDK lookup.
    pub fn hydrate_or_update_reconciled(
        &mut self,
        idempotency_key: &str,
        payment_uuid: String,
        verified_amount_sats: u64,
        status: PersistedIdempotencyStatus,
        now_unix: i64,
    ) {
        if self
            .mark_status(
                idempotency_key,
                Some(payment_uuid.clone()),
                Some(verified_amount_sats),
                status,
                now_unix,
            )
            .is_some()
        {
            return;
        }
        if self.entries.len() >= MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT {
            if let Some(evict_idx) = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, rec)| {
                    matches!(
                        rec.status,
                        PersistedIdempotencyStatus::Settled | PersistedIdempotencyStatus::Failed
                    )
                })
                .min_by_key(|(_, rec)| (rec.updated_at_unix, rec.created_at_unix))
                .map(|(idx, _)| idx)
            {
                let mut removed = self.entries.remove(evict_idx);
                removed.zeroize_fields();
            } else {
                return;
            }
        }
        self.entries.push(PaymentIdempotencyRecord {
            slot: self.slot,
            idempotency_key: idempotency_key.to_string(),
            payment_uuid,
            target_sha256: String::new(),
            amount_sats: verified_amount_sats,
            max_fee_sats: 0,
            status,
            created_at_unix: now_unix,
            updated_at_unix: now_unix,
        });
    }

    /// Clean crash-before-broadcast recovery (`SEC-FC-02`): called STRICTLY after `sdk.sync_wallet()`
    /// succeeded and `sdk.get_payment(payment_uuid)` confirmed `NotFound` (never on transport errors!).
    /// Transitions a tracked `PendingVerification` entry to `Failed` so the wallet is never wedged.
    pub fn recover_not_found_after_sync(
        &mut self,
        idempotency_key: &str,
        now_unix: i64,
    ) -> Option<PaymentReceipt> {
        let rec = self
            .entries
            .iter_mut()
            .find(|r| r.idempotency_key == idempotency_key)?;
        if rec.status == PersistedIdempotencyStatus::PendingVerification {
            rec.status = PersistedIdempotencyStatus::Failed;
            rec.updated_at_unix = now_unix;
        }
        Some(rec.receipt())
    }

    /// Zeroizes and clears volatile RAM copy (preserving encrypted SQLite on `LockAndWipeSession`).
    pub fn zeroize_and_clear(&mut self) {
        for rec in &mut self.entries {
            rec.zeroize_fields();
        }
        self.entries.clear();
    }
}

/// Canonical Bitcoin-only target classification for [`LiveSparkWalletAdapter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LiveSparkTargetKind {
    Bolt11,
    SparkAddress,
    BitcoinL1,
}

/// Validated, network-scoped Bitcoin-only target for live Spark sends (`SEC-P3-05`, `ARCH-P5S3-001` §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLiveSparkTarget {
    pub kind: LiveSparkTargetKind,
    pub canonical_target: String,
}

/// Derives a deterministic canonical RFC 4122 UUID v5 string (`8-4-4-4-12` lowercase hex) scoped
/// to `(slot, idempotency_key)` strictly via workspace `sha2` (zero extra crate dependencies).
#[must_use]
pub fn derive_payment_idempotency_uuid_v5(slot: ProfileSlot, idempotency_key: &str) -> String {
    let slot_tag: &[u8] = match slot {
        ProfileSlot::Personal => b"personal",
        ProfileSlot::Shop => b"shop",
    };
    let mut hasher = Sha256::new();
    hasher.update(UUID_V5_SPARK_NAMESPACE);
    hasher.update(b"pca:spark:payment:v1:");
    hasher.update(slot_tag);
    hasher.update(b":");
    hasher.update(idempotency_key.as_bytes());
    let digest = hasher.finalize();

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 (high nibble = 0x5) and variant 1 (top two bits = 0b10).
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let h = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Strictly validates a network-scoped Bitcoin-only payment target for [`LiveSparkWalletAdapter`]:
/// - Under `Regtest`: accepts ONLY Regtest targets (`bcrt1q...`/`bcrt1p...` >= 546 sats,
///   `sparkrt1...`, `lnbcrt...` with BIP-173 Bech32 checksum + HRP amount cross-check); hard-rejects
///   all Mainnet (`bc1`/`1`/`3`, `spark1`, `lnbc`) and Testnet/Signet (`tb1`/`lntb`/`sparks1`) targets.
/// - Under `Mainnet` (`live-spark-mainnet`): delegates to `crate::validate_bitcoin_payment_target`.
pub fn validate_live_spark_target(
    network: LiveSparkNetwork,
    raw_target: &str,
    amount_sats: u64,
    trace_id: &str,
) -> Result<ValidatedLiveSparkTarget, DomainError> {
    match network {
        #[cfg(feature = "live-spark-mainnet")]
        LiveSparkNetwork::Mainnet => {
            let validated = crate::validate_bitcoin_payment_target(raw_target, amount_sats, trace_id)?;
            let kind = match validated.kind {
                crate::PaymentTargetKind::Bolt11Mainnet => LiveSparkTargetKind::Bolt11,
                crate::PaymentTargetKind::SparkAddress => LiveSparkTargetKind::SparkAddress,
                crate::PaymentTargetKind::BitcoinL1Mainnet => LiveSparkTargetKind::BitcoinL1,
                crate::PaymentTargetKind::LnurlHttps | crate::PaymentTargetKind::LightningAddress => {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "LNURL/Lightning Address must be resolved via SSRF-pinned lnurl_http before Spark send",
                    ));
                }
            };
            Ok(ValidatedLiveSparkTarget {
                kind,
                canonical_target: validated.canonical_target,
            })
        }
        LiveSparkNetwork::Regtest => validate_regtest_bitcoin_target(raw_target, amount_sats, trace_id),
    }
}

fn validate_regtest_bitcoin_target(
    raw_target: &str,
    amount_sats: u64,
    trace_id: &str,
) -> Result<ValidatedLiveSparkTarget, DomainError> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("empty or malformed payment target"),
        );
    }

    let lower = trimmed.to_ascii_lowercase();

    // Plaintext http:// strictly blocked fail-closed (`NEG-03`).
    if lower.starts_with("http://") {
        validate_lnurl_endpoint_https(&lower, trace_id)?;
    }

    // Hard-reject Mainnet, Testnet, and Signet L1 / Spark / BOLT11 prefixes on Regtest (`ARCH-P5S3-001` §6).
    if lower.starts_with("bc1") || lower.starts_with("tb1") {
        return Err(DomainError::new(
            ErrorCode::WalletOnchainAddressInvalid,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("non-Regtest Bech32 L1 address rejected on Staging Regtest"));
    }
    if trimmed.starts_with('1')
        || trimmed.starts_with('3')
        || trimmed.starts_with('m')
        || trimmed.starts_with('n')
        || trimmed.starts_with('2')
    {
        let looks_like_base58_l1 = decode_base58check_25(trimmed).is_some()
            || ((26..=35).contains(&trimmed.len())
                && trimmed.bytes().all(|b| base58_digit(b).is_some()));
        if looks_like_base58_l1 {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("non-Regtest Base58Check L1 address rejected on Staging Regtest"));
        }
    }
    if lower.starts_with("spark1") || lower.starts_with("sparkt1") || lower.starts_with("sparks1") {
        return Err(DomainError::new(
            ErrorCode::WalletInvoiceMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("non-Regtest Spark address rejected on Staging Regtest"));
    }
    if (lower.starts_with("lnbc") && !lower.starts_with("lnbcrt"))
        || lower.starts_with("lntb")
        || lower.starts_with("lntbs")
    {
        return Err(DomainError::new(
            ErrorCode::WalletInvoiceMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("non-Regtest BOLT11 invoice rejected on Staging Regtest"));
    }

    // 1. Regtest BOLT11 (`lnbcrt...`) with real BIP-173 Bech32 checksum + HRP amount cross-check.
    if lower.starts_with("lnbcrt") {
        if !is_uniform_ascii_case(trimmed) || trimmed.len() < 20 || trimmed.len() > MAX_BOLT11_LEN {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("malformed Regtest BOLT11 invoice"));
        }
        let checked = CheckedHrpstring::new::<Bolt11Bech32>(trimmed).map_err(|_| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid Regtest BOLT11 Bech32 encoding or BIP-173 checksum")
        })?;
        if checked.data_part_ascii_no_checksum().len() < 6 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Regtest BOLT11 payload shorter than minimum length"));
        }
        let hrp_lower = checked.hrp().as_str().to_ascii_lowercase();
        let Some(amount_part) = hrp_lower.strip_prefix("lnbcrt") else {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("BOLT11 must use Bitcoin Regtest lnbcrt HRP"));
        };
        if let Some(decoded_sats) = parse_bolt11_hrp_amount_sats(amount_part, trace_id)? {
            if decoded_sats != amount_sats {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "Regtest BOLT11 invoice HRP amount disagrees with requested amount_sats",
                ));
            }
        }
        return Ok(ValidatedLiveSparkTarget {
            kind: LiveSparkTargetKind::Bolt11,
            canonical_target: lower,
        });
    }

    // 2. Regtest Spark address (`sparkrt1...`).
    if let Some(payload) = lower.strip_prefix("sparkrt1") {
        if !is_uniform_ascii_case(trimmed) || lower.len() < 18 || lower.len() > 256 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("malformed Regtest Spark address"));
        }
        if payload.len() < 10
            || !payload
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid Regtest Spark address payload"));
        }
        return Ok(ValidatedLiveSparkTarget {
            kind: LiveSparkTargetKind::SparkAddress,
            canonical_target: lower,
        });
    }

    // 3. Regtest Bitcoin L1 SegWit v0 (`bcrt1q...`) / Taproot v1 (`bcrt1p...`) with real Bech32/Bech32m checksum + 546-sat dust floor.
    if lower.starts_with("bcrt1") {
        if !is_uniform_ascii_case(trimmed)
            || !(lower.starts_with("bcrt1q") || lower.starts_with("bcrt1p"))
        {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Regtest L1 address must be uniform-case bcrt1q or bcrt1p"));
        }
        validate_l1_address_network(&lower, BitcoinNetwork::Regtest, trace_id)?;
        let (hrp, witness_version, witness_program) =
            bech32::segwit::decode(trimmed).map_err(|_| {
                DomainError::new(
                    ErrorCode::WalletOnchainAddressInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("invalid Regtest L1 Bech32/Bech32m address or checksum")
            })?;
        let valid_regtest_segwit = hrp == bech32::hrp::BCRT
            && ((witness_version == bech32::segwit::VERSION_0
                && (witness_program.len() == 20 || witness_program.len() == 32))
                || (witness_version == bech32::segwit::VERSION_1
                    && witness_program.len() == 32));
        if !valid_regtest_segwit {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Regtest L1 address must be bcrt1q (v0 20/32B) or bcrt1p (v1 32B)"));
        }
        if amount_sats < L1_DUST_MIN_SATS {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainDustBelowMin,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("L1 on-chain withdrawal below 546 sats dust floor"));
        }
        return Ok(ValidatedLiveSparkTarget {
            kind: LiveSparkTargetKind::BitcoinL1,
            canonical_target: lower,
        });
    }

    Err(
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("unsupported or non-Bitcoin Regtest payment target"),
    )
}

/// Verifies that a BOLT11 invoice returned by the live Spark receive path matches the active
/// [`LiveSparkNetwork`] HRP prefix (`lnbcrt` on Regtest; `lnbc` and NOT `lnbcrt` on Mainnet)
/// (`SEC-P5S3B-03`).
pub fn validate_received_bolt11_prefix(
    network: LiveSparkNetwork,
    invoice: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    let trimmed = invoice.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("Spark receive returned empty or malformed BOLT11 invoice"),
        );
    }
    let lower = trimmed.to_ascii_lowercase();
    let prefix_ok = match network {
        LiveSparkNetwork::Regtest => lower.starts_with("lnbcrt"),
        #[cfg(feature = "live-spark-mainnet")]
        LiveSparkNetwork::Mainnet => lower.starts_with("lnbc") && !lower.starts_with("lnbcrt"),
    };
    if !prefix_ok {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("Spark receive BOLT11 invoice prefix mismatches active network"),
        );
    }
    Ok(trimmed.to_string())
}

#[cfg(feature = "live-spark-sdk")]
const MAX_SEEN_ZAP_PAYMENT_IDS: usize = 1_024;

#[cfg(any(test, feature = "live-spark-sdk"))]
struct LiveSparkGuardState {
    backup_state: WalletBackupState,
    wiped: bool,
    idempotency_store: PaymentIdempotencyStore,
    seen_zap_payment_ids: Vec<String>,
}

#[cfg(any(test, feature = "live-spark-sdk"))]
impl LiveSparkGuardState {
    #[cfg(test)]
    fn new(slot: ProfileSlot, backup_state: WalletBackupState) -> Self {
        Self {
            backup_state,
            wiped: false,
            idempotency_store: PaymentIdempotencyStore::new(slot),
            seen_zap_payment_ids: Vec::new(),
        }
    }

    #[cfg(feature = "live-spark-sdk")]
    fn with_hydrated_store(
        backup_state: WalletBackupState,
        idempotency_store: PaymentIdempotencyStore,
    ) -> Self {
        Self {
            backup_state,
            wiped: false,
            idempotency_store,
            seen_zap_payment_ids: Vec::new(),
        }
    }

    #[cfg(feature = "live-spark-sdk")]
    fn preflight_active_backup(
        &self,
        now_unix: Option<i64>,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if self.wiped {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark wallet session state has been wiped"));
        }
        require_wallet_backup_active(self.backup_state, trace_id)?;
        if let Some(ts) = now_unix {
            if ts <= 0 {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("timestamp must be > 0"));
            }
        }
        Ok(())
    }

    #[cfg(feature = "live-spark-sdk")]
    fn mark_zap_payment_seen(&mut self, payment_id: &str) -> bool {
        if self.seen_zap_payment_ids.iter().any(|id| id == payment_id) {
            return false;
        }
        if self.seen_zap_payment_ids.len() >= MAX_SEEN_ZAP_PAYMENT_IDS {
            let mut evicted = self.seen_zap_payment_ids.remove(0);
            evicted.zeroize();
        }
        self.seen_zap_payment_ids.push(payment_id.to_string());
        true
    }

    fn preflight_receive(
        &self,
        amount_sats: u64,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if self.wiped {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark wallet session state has been wiped"));
        }
        require_wallet_backup_active(self.backup_state, trace_id)?;
        if amount_sats == 0 || amount_sats > MAX_INVOICE_SATS {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("receive invoice amount must be within 1..=100_000_000 sats"));
        }
        if now_unix <= 0 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("receive invoice timestamp must be > 0"));
        }
        Ok(())
    }

    /// Validates pre-send preconditions and runs read-only replay/duplicate/saturation checks
    /// against `idempotency_store` without mutating state.
    #[allow(clippy::too_many_arguments)]
    fn preflight_send(
        &self,
        network: LiveSparkNetwork,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        spend_auth_token: Option<&str>,
        now_unix: i64,
    ) -> Result<PreflightCheckOutcome, DomainError> {
        let key = validate_idempotency_key(idempotency_key)?;
        if self.wiped {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                key,
            )
            .with_detail("Spark wallet session state has been wiped"));
        }
        require_wallet_backup_active(self.backup_state, key)?;
        if amount_sats == 0 || amount_sats > MAX_INVOICE_SATS {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                key,
            )
            .with_detail("payment amount must be within 1..=100_000_000 sats"));
        }
        if now_unix <= 0 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                key,
            )
            .with_detail("payment timestamp must be > 0"));
        }
        let token_present = spend_auth_token.is_some_and(|tok| !tok.trim().is_empty());
        if !token_present {
            return Err(DomainError::new(
                ErrorCode::PinLockedCooldown,
                MODULE_BOUNDARY,
                key,
            )
            .with_detail("spend_auth_token required for outbound payment"));
        }

        let validated = validate_live_spark_target(network, target, amount_sats, key)?;
        let target_sha256 = sha256_target_hex(&validated.canonical_target);

        if let Some(replay) = self.idempotency_store.check_preflight(
            key,
            &target_sha256,
            amount_sats,
            now_unix,
            key,
        )? {
            return Ok(PreflightCheckOutcome::Replay(replay));
        }

        Ok(PreflightCheckOutcome::Checked {
            canonical_key: key.to_string(),
            target_sha256,
            validated,
        })
    }

    /// Performs preflight validation, replay/duplicate/saturation guards, and atomically stages
    /// an in-flight `PendingVerification` entry in `idempotency_store` (`SEC-P5S3B-01`, `SEC-FC-02`, `NEG-07`).
    #[allow(clippy::too_many_arguments)]
    fn reserve_send_with_fee(
        &mut self,
        network: LiveSparkNetwork,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        max_fee_sats: u64,
        spend_auth_token: Option<&str>,
        now_unix: i64,
    ) -> Result<PreflightSendOutcome, DomainError> {
        let checked = self.preflight_send(
            network,
            idempotency_key,
            target,
            amount_sats,
            spend_auth_token,
            now_unix,
        )?;
        let (canonical_key, target_sha256, validated) = match checked {
            PreflightCheckOutcome::Replay(receipt) => {
                return Ok(PreflightSendOutcome::Replay(receipt));
            }
            PreflightCheckOutcome::Checked {
                canonical_key,
                target_sha256,
                validated,
            } => (canonical_key, target_sha256, validated),
        };

        match self.idempotency_store.stage_pending(
            &canonical_key,
            &target_sha256,
            amount_sats,
            max_fee_sats,
            now_unix,
            &canonical_key,
        )? {
            IdempotencyStageOutcome::Replay(receipt) => Ok(PreflightSendOutcome::Replay(receipt)),
            IdempotencyStageOutcome::Staged { payment_uuid } => Ok(PreflightSendOutcome::Proceed {
                canonical_key,
                payment_uuid,
                validated,
            }),
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn reserve_send(
        &mut self,
        network: LiveSparkNetwork,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        spend_auth_token: Option<&str>,
        now_unix: i64,
    ) -> Result<PreflightSendOutcome, DomainError> {
        self.reserve_send_with_fee(
            network,
            idempotency_key,
            target,
            amount_sats,
            default_max_fee_sats(amount_sats),
            spend_auth_token,
            now_unix,
        )
    }

    /// Removes and zeroizes an in-flight reservation when write-ahead persist or pre-broadcast fails.
    fn rollback_pre_broadcast(&mut self, canonical_key: &str) {
        self.idempotency_store.rollback_staged(canonical_key);
    }

    /// Finalizes a reserved payment after a verified `send_payment` response.
    fn finalize_send_ok(
        &mut self,
        canonical_key: &str,
        payment_id: String,
        verified_amount_sats: u64,
        status: PaymentStatus,
        now_unix: i64,
    ) -> core_ports::PaymentReceipt {
        let persisted_status = PersistedIdempotencyStatus::from_payment_status(status);
        if let Some(receipt) = self.idempotency_store.mark_status(
            canonical_key,
            Some(payment_id),
            Some(verified_amount_sats),
            persisted_status,
            now_unix,
        ) {
            return receipt;
        }
        core_ports::PaymentReceipt {
            idempotency_key: canonical_key.to_string(),
            status,
            amount_sats: verified_amount_sats,
        }
    }

    /// Finalizes a reserved payment after `send_payment` returns an error:
    /// - Ambiguous transport/timeout (`WalletSspUnreachable`): retains `PendingVerification` and
    ///   returns `Ok(PaymentReceipt { status: PendingVerification, .. })` per `NEG-07`.
    /// - Definite rejections: marks `Failed` (`DefinitelyFailed`) and returns `Err(err)`.
    fn finalize_send_err(
        &mut self,
        canonical_key: &str,
        amount_sats: u64,
        now_unix: i64,
        err: DomainError,
    ) -> Result<core_ports::PaymentReceipt, DomainError> {
        if err.code == ErrorCode::WalletSspUnreachable {
            if let Some(receipt) = self.idempotency_store.mark_status(
                canonical_key,
                None,
                None,
                PersistedIdempotencyStatus::PendingVerification,
                now_unix,
            ) {
                return Ok(receipt);
            }
            return Ok(core_ports::PaymentReceipt {
                idempotency_key: canonical_key.to_string(),
                status: PaymentStatus::PendingVerification,
                amount_sats,
            });
        }
        let _ = self.idempotency_store.mark_status(
            canonical_key,
            None,
            None,
            PersistedIdempotencyStatus::Failed,
            now_unix,
        );
        Err(err)
    }

    /// Validates reconcile preconditions and returns `(canonical_key, payment_id, expected_amount_opt)`.
    /// Falls back to deterministic slot-bound UUID v5 derivation when local state is absent (`NEG-07`).
    fn prepare_reconcile(
        &self,
        idempotency_key: &str,
    ) -> Result<(String, String, Option<u64>), DomainError> {
        let key = validate_idempotency_key(idempotency_key)?;
        if self.wiped {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                key,
            )
            .with_detail("Spark wallet session state has been wiped"));
        }
        require_wallet_backup_active(self.backup_state, key)?;

        if let Some(rec) = self.idempotency_store.lookup(key) {
            Ok((
                key.to_string(),
                rec.payment_uuid.clone(),
                Some(rec.amount_sats),
            ))
        } else {
            Ok((
                key.to_string(),
                derive_payment_idempotency_uuid_v5(self.idempotency_store.slot, key),
                None,
            ))
        }
    }

    /// Updates or hydrates a reconciled payment record after verified `get_payment`.
    fn hydrate_reconciled(
        &mut self,
        canonical_key: &str,
        payment_id: String,
        verified_amount_sats: u64,
        next_status: PaymentStatus,
        created_at_unix: i64,
    ) {
        if self.wiped {
            return;
        }
        self.idempotency_store.hydrate_or_update_reconciled(
            canonical_key,
            payment_id,
            verified_amount_sats,
            PersistedIdempotencyStatus::from_payment_status(next_status),
            created_at_unix,
        );
    }

    fn wipe(&mut self) {
        self.idempotency_store.zeroize_and_clear();
        for id in &mut self.seen_zap_payment_ids {
            id.zeroize();
        }
        self.seen_zap_payment_ids.clear();
        self.wiped = true;
        self.backup_state = WalletBackupState::LockedUnbacked;
    }
}

#[cfg(any(test, feature = "live-spark-sdk"))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreflightCheckOutcome {
    Replay(core_ports::PaymentReceipt),
    Checked {
        canonical_key: String,
        target_sha256: String,
        validated: ValidatedLiveSparkTarget,
    },
}

#[cfg(any(test, feature = "live-spark-sdk"))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreflightSendOutcome {
    Replay(core_ports::PaymentReceipt),
    Proceed {
        canonical_key: String,
        payment_uuid: String,
        validated: ValidatedLiveSparkTarget,
    },
}

// -----------------------------------------------------------------------------
// Opt-in `breez-sdk-spark` `0.29.0` Live Implementation (`#[cfg(feature = "live-spark-sdk")]`)
// -----------------------------------------------------------------------------

#[cfg(feature = "live-spark-sdk")]
mod sdk_bridge {
    use super::*;
    use core_ports::{
        ActivityDirection, FiatRateQuote, LiveSparkBalanceSnapshot, PaymentReceipt,
        WalletActivityRecord, WalletPaymentPort,
    };
    use core_protocol_engine::{
        commerce::fiat_major_per_btc_to_sats_per_major_x100,
        handles_and_profiles::{normalize_and_validate_handle, validate_lud16_format},
    };
    use core_types::NostrEventEnvelope;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::Duration;

    /// Builds a hardened Bitcoin-only `breez_sdk_spark::Config` locking all 6 unconditional
    /// non-Bitcoin / sovereignty fields and validating optional `lnurl_domain` exclusively via
    /// [`validate_optional_spark_lnurl_domain`] (`ADR-0003` §4.1 #2 Rev-2, `SEC-FC-08`, `CR-P3-07`).
    pub fn build_bitcoin_only_spark_config(
        cfg: &LiveSparkConfig,
        trace_id: &str,
    ) -> Result<breez_sdk_spark::Config, DomainError> {
        cfg.validate(trace_id)?;

        let sdk_network = match cfg.network {
            LiveSparkNetwork::Regtest => breez_sdk_spark::Network::Regtest,
            #[cfg(feature = "live-spark-mainnet")]
            LiveSparkNetwork::Mainnet => breez_sdk_spark::Network::Mainnet,
        };

        let mut config = breez_sdk_spark::default_config(sdk_network);
        config.api_key = cfg.api_key.as_deref().map(ToOwned::to_owned);
        // Sprint L1: Prefer zero-fee instant Spark transfers when paying Spark-capable BOLT11 invoices.
        config.prefer_spark_over_lightning = true;
        // Validated custom lnurl_domain (banning breez.tips/.example/.test/.invalid) + 6 unconditional locks:
        config.lnurl_domain =
            validate_optional_spark_lnurl_domain(cfg.lnurl_domain.as_deref(), trace_id)?;
        config.stable_balance_config = None;
        config.cross_chain_config = None;
        config.token_optimization_config.auto_enabled = false;
        config.use_default_external_input_parsers = false;
        config.external_input_parsers = None;
        config.real_time_sync_server_url = None;

        Ok(config)
    }

    /// Extracts `(counterparty_address, counterparty_pubkey, memo)` strictly from Bitcoin-only
    /// `breez_sdk_spark::Payment` details (`Sprint M4`, `SEC-SM-01`), enforcing full cryptographic
    /// verification (`kind: 9735`/`9734` BIP-340 sig + `p`-tag recipient binding + BOLT11 `h`
    /// `description_hash` binding) on incoming NIP-57 Zaps and stripping BiDi/control/`<`/`>` chars.
    pub fn extract_payment_counterparty_and_memo<F>(
        payment: &breez_sdk_spark::Payment,
        own_slot_pubkey_hex64: &str,
        network: BitcoinNetwork,
        verify_sig: &F,
    ) -> (Option<String>, Option<String>, Option<String>)
    where
        F: Fn(&NostrEventEnvelope) -> bool + ?Sized,
    {
        match payment.details.as_ref() {
            Some(breez_sdk_spark::PaymentDetails::Lightning {
                description,
                invoice,
                lnurl_pay_info,
                lnurl_receive_metadata,
                ..
            }) => {
                let mut counterparty_address: Option<String> = None;
                let mut counterparty_pubkey: Option<String> = None;
                let mut memo: Option<String> = None;

                if let Some(info) = lnurl_pay_info {
                    counterparty_address = info
                        .ln_address
                        .as_deref()
                        .and_then(|raw| validate_lud16_format(raw, "extract-meta").ok())
                        .or_else(|| {
                            info.domain.as_deref().and_then(|d| {
                                let lower = d.trim().to_ascii_lowercase();
                                is_valid_public_fqdn(&lower).then_some(lower)
                            })
                        });
                    memo = info
                        .comment
                        .as_deref()
                        .and_then(sanitize_payment_memo)
                        .or_else(|| {
                            info.extract_description()
                                .as_deref()
                                .and_then(sanitize_payment_memo)
                        })
                        .or_else(|| description.as_deref().and_then(sanitize_payment_memo));
                }

                if let Some(meta) = lnurl_receive_metadata {
                    let verified_zap = meta
                        .nostr_zap_request
                        .as_deref()
                        .map(|req| {
                            extract_nip57_zap_sender_and_content(
                                req,
                                own_slot_pubkey_hex64,
                                invoice,
                                network,
                                verify_sig,
                            )
                        })
                        .filter(|(pk, _)| pk.is_some())
                        .or_else(|| {
                            meta.nostr_zap_receipt.as_deref().map(|rcpt| {
                                extract_nip57_from_zap_receipt(
                                    rcpt,
                                    own_slot_pubkey_hex64,
                                    invoice,
                                    network,
                                    verify_sig,
                                )
                            })
                        })
                        .unwrap_or((None, None));
                    counterparty_pubkey = verified_zap.0;
                    let zap_memo = verified_zap.1;
                    if memo.is_none() {
                        memo = meta
                            .sender_comment
                            .as_deref()
                            .and_then(sanitize_payment_memo)
                            .or(zap_memo)
                            .or_else(|| description.as_deref().and_then(sanitize_payment_memo));
                    }
                }

                if memo.is_none() && lnurl_pay_info.is_none() && lnurl_receive_metadata.is_none() {
                    memo = description.as_deref().and_then(sanitize_payment_memo);
                }

                (counterparty_address, counterparty_pubkey, memo)
            }
            Some(breez_sdk_spark::PaymentDetails::Spark {
                invoice_details, ..
            }) => {
                let memo = invoice_details
                    .as_ref()
                    .and_then(|d| d.description.as_deref())
                    .and_then(sanitize_payment_memo);
                (None, None, memo)
            }
            Some(breez_sdk_spark::PaymentDetails::Withdraw {
                destination_address,
                ..
            }) => (
                sanitize_counterparty_address(destination_address),
                None,
                None,
            ),
            _ => (None, None, None),
        }
    }

    /// Extracts `(rail, estimated_fee_sats, fee_is_upper_bound_estimate)` strictly from a
    /// Bitcoin-only `PrepareSendPaymentResponse` (`SEC-FC-06`; fails closed on `Token`/cross-chain).
    pub fn extract_prepare_fee_and_rail(
        resp: &breez_sdk_spark::PrepareSendPaymentResponse,
        trace_id: &str,
    ) -> Result<(PaymentQuoteRail, u64, bool), DomainError> {
        reject_non_bitcoin_prepare_response(resp, trace_id)?;
        match &resp.payment_method {
            breez_sdk_spark::SendPaymentMethod::SparkAddress {
                fee,
                token_identifier: None,
                ..
            }
            | breez_sdk_spark::SendPaymentMethod::SparkInvoice {
                fee,
                token_identifier: None,
                ..
            } => {
                let fee_u64 = u64::try_from(*fee).map_err(|_| {
                    DomainError::new(
                        ErrorCode::WalletFeeExceedsCap,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("Spark transfer fee overflowed u64")
                })?;
                Ok((PaymentQuoteRail::Spark, fee_u64, false))
            }
            breez_sdk_spark::SendPaymentMethod::Bolt11Invoice {
                spark_transfer_fee_sats: Some(spark_fee),
                ..
            } => Ok((PaymentQuoteRail::Spark, *spark_fee, false)),
            breez_sdk_spark::SendPaymentMethod::Bolt11Invoice {
                spark_transfer_fee_sats: None,
                lightning_fee_sats,
                ..
            } => Ok((PaymentQuoteRail::Lightning, *lightning_fee_sats, true)),
            breez_sdk_spark::SendPaymentMethod::BitcoinAddress { fee_quote, .. } => {
                let fee_sats = fee_quote
                    .speed_medium
                    .user_fee_sat
                    .saturating_add(fee_quote.speed_medium.l1_broadcast_fee_sat);
                Ok((PaymentQuoteRail::OnchainL1, fee_sats, fee_quote.is_estimate))
            }
            _ => Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("non-Bitcoin send payment method rejected")),
        }
    }

    /// Verifies that the re-prepared SDK payment target hash matches the original normalized target
    /// (`SEC-FC-06` TOCTOU target binding guard).
    fn verify_prepare_target_binding(
        expected_target_sha256: &str,
        resp: &breez_sdk_spark::PrepareSendPaymentResponse,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let prepared_target_norm = match &resp.payment_method {
            breez_sdk_spark::SendPaymentMethod::SparkAddress { address, .. } => {
                Some(address.trim().to_ascii_lowercase())
            }
            breez_sdk_spark::SendPaymentMethod::Bolt11Invoice { invoice_details, .. } => {
                Some(invoice_details.invoice.bolt11.trim().to_ascii_lowercase())
            }
            breez_sdk_spark::SendPaymentMethod::BitcoinAddress { address, .. } => {
                let trimmed = address.address.trim();
                if trimmed.starts_with('1') || trimmed.starts_with('3') {
                    Some(trimmed.to_string())
                } else {
                    Some(trimmed.to_ascii_lowercase())
                }
            }
            breez_sdk_spark::SendPaymentMethod::SparkInvoice { .. } => None,
            _ => {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("non-Bitcoin send payment method rejected"));
            }
        };
        if let Some(norm) = prepared_target_norm {
            if sha256_target_hex(&norm) != expected_target_sha256 {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("re-prepared Spark payment target mismatches requested target"));
            }
        }
        Ok(())
    }

    /// Distinguishes confirmed local SQLite `NotFound` after a successful `sdk.sync_wallet()`
    /// from transient SSP/network transport errors (`SEC-FC-02`).
    pub(crate) fn is_sdk_payment_not_found(err: &breez_sdk_spark::SdkError) -> bool {
        match err {
            breez_sdk_spark::SdkError::InvalidInput(msg) => {
                msg.to_ascii_lowercase().contains("not found")
            }
            breez_sdk_spark::SdkError::StorageError(msg) => {
                let lower = msg.to_ascii_lowercase();
                lower.contains("not found") || lower.contains("query returned no rows")
            }
            _ => false,
        }
    }

    /// Fail-closed allowlist guard verifying a `PrepareSendPaymentResponse` represents strictly a
    /// Bitcoin payment (zero token identifier, zero conversion estimate, zero cross-chain route).
    pub fn reject_non_bitcoin_prepare_response(
        resp: &breez_sdk_spark::PrepareSendPaymentResponse,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if resp.token_identifier.is_some() || resp.conversion_estimate.is_some() {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("non-Bitcoin token or conversion prepare response rejected"));
        }

        match &resp.payment_method {
            breez_sdk_spark::SendPaymentMethod::BitcoinAddress { .. }
            | breez_sdk_spark::SendPaymentMethod::Bolt11Invoice { .. }
            | breez_sdk_spark::SendPaymentMethod::SparkAddress {
                token_identifier: None,
                ..
            }
            | breez_sdk_spark::SendPaymentMethod::SparkInvoice {
                token_identifier: None,
                ..
            } => Ok(()),
            // Fail closed on token-bearing SparkAddress/SparkInvoice, CrossChainAddress, or any future non-Bitcoin variant.
            _ => Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("non-Bitcoin send payment method rejected")),
        }
    }

    /// Fail-closed allowlist guard verifying a `breez_sdk_spark::Payment` represents strictly a
    /// Bitcoin payment (rejects `PaymentMethod::Token`, `PaymentMethod::Unknown`, `conversion_details`,
    /// `PaymentDetails::Token`, any `conversion_info`, and `is_conversion_child()`).
    pub fn reject_non_bitcoin_payment(
        payment: &breez_sdk_spark::Payment,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if payment.conversion_details.is_some() || payment.is_conversion_child() {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("non-Bitcoin conversion payment rejected"));
        }

        match payment.method {
            breez_sdk_spark::PaymentMethod::Lightning
            | breez_sdk_spark::PaymentMethod::Spark
            | breez_sdk_spark::PaymentMethod::Deposit
            | breez_sdk_spark::PaymentMethod::Withdraw => {}
            // Fail closed on Token, Unknown, or any future non-Bitcoin method.
            _ => {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("non-Bitcoin payment method rejected"));
            }
        }

        if let Some(ref details) = payment.details {
            match details {
                breez_sdk_spark::PaymentDetails::Spark {
                    conversion_info: None,
                    ..
                }
                | breez_sdk_spark::PaymentDetails::Lightning {
                    conversion_info: None,
                    ..
                }
                | breez_sdk_spark::PaymentDetails::Withdraw { .. }
                | breez_sdk_spark::PaymentDetails::Deposit { .. } => {}
                // Fail closed on Token details or any conversion_info != None.
                _ => {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("non-Bitcoin payment details rejected"));
                }
            }
        }

        Ok(())
    }

    /// Verifies that a `PrepareSendPaymentResponse` is strictly Bitcoin-only, matches the
    /// pre-validated [`LiveSparkTargetKind`] rail, and matches the exact requested `amount_sats`
    /// (`CR-P5S3B-02`).
    pub fn verify_prepare_rail_and_amount(
        expected_kind: LiveSparkTargetKind,
        expected_amount_sats: u64,
        resp: &breez_sdk_spark::PrepareSendPaymentResponse,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        reject_non_bitcoin_prepare_response(resp, trace_id)?;
        if resp.amount != u128::from(expected_amount_sats) {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark prepare response amount mismatches requested sats"));
        }

        let rail_matches = matches!(
            (expected_kind, &resp.payment_method),
            (
                LiveSparkTargetKind::BitcoinL1,
                breez_sdk_spark::SendPaymentMethod::BitcoinAddress { .. }
            ) | (
                LiveSparkTargetKind::Bolt11,
                breez_sdk_spark::SendPaymentMethod::Bolt11Invoice { .. }
            ) | (
                LiveSparkTargetKind::SparkAddress,
                breez_sdk_spark::SendPaymentMethod::SparkAddress {
                    token_identifier: None,
                    ..
                } | breez_sdk_spark::SendPaymentMethod::SparkInvoice {
                    token_identifier: None,
                    ..
                }
            )
        );
        if !rail_matches {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark prepare response rail mismatches validated Bitcoin target kind"));
        }
        Ok(())
    }

    /// Verifies that a settled/reconciled `breez_sdk_spark::Payment` is strictly Bitcoin-only,
    /// has `PaymentType::Send`, carries a valid `u64` amount in `1..=MAX_INVOICE_SATS`, and
    /// matches `expected_amount_sats` when tracked locally (`CR-P5S3B-02`).
    pub fn verify_settled_payment_integrity(
        payment: &breez_sdk_spark::Payment,
        expected_amount_sats: Option<u64>,
        trace_id: &str,
    ) -> Result<u64, DomainError> {
        reject_non_bitcoin_payment(payment, trace_id)?;
        if payment.payment_type != breez_sdk_spark::PaymentType::Send {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark payment type must be Send for outbound verification"));
        }
        let verified_amount = u64::try_from(payment.amount).map_err(|_| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("Spark payment amount exceeds u64 sats range")
        })?;
        if !(1..=MAX_INVOICE_SATS).contains(&verified_amount) {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark payment amount outside allowed Bitcoin sats bounds"));
        }
        if expected_amount_sats.is_some_and(|expected| verified_amount != expected) {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark payment amount mismatches requested sats"));
        }
        Ok(verified_amount)
    }

    /// Maps `breez_sdk_spark::PaymentStatus` into canonical `core_types::PaymentStatus`.
    #[must_use]
    pub fn map_sdk_payment_status(status: breez_sdk_spark::PaymentStatus) -> PaymentStatus {
        match status {
            breez_sdk_spark::PaymentStatus::Completed => PaymentStatus::Settled,
            breez_sdk_spark::PaymentStatus::Pending => PaymentStatus::PendingVerification,
            breez_sdk_spark::PaymentStatus::Failed => PaymentStatus::DefinitelyFailed,
        }
    }

    /// Maps any upstream `breez_sdk_spark::SdkError` strictly to a static sanitized `DomainError`
    /// (zero upstream error string, API key, seed, or peer metadata reflection).
    fn sanitize_sdk_error(err: &breez_sdk_spark::SdkError, trace_id: &str) -> DomainError {
        match err {
            breez_sdk_spark::SdkError::InsufficientFunds { .. } => DomainError::new(
                ErrorCode::WalletInsufficientBalance,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("insufficient available sats balance in Spark wallet"),
            breez_sdk_spark::SdkError::InvalidInput(_)
            | breez_sdk_spark::SdkError::InvalidUuid(_) => DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark SDK rejected invalid payment input"),
            breez_sdk_spark::SdkError::Signer(_) => DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark SDK local signer operation failed"),
            breez_sdk_spark::SdkError::StorageError(_) => DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark SDK encrypted local storage operation failed"),
            _ => DomainError::new(
                ErrorCode::WalletSspUnreachable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Spark SDK operator or SSP operation failed"),
        }
    }

    /// Owned Tokio runtime wrapper whose `Drop` always executes `shutdown_background()`,
    /// ensuring dropping inside an active Tokio async runtime (including early-return error
    /// paths in [`LiveSparkWalletAdapter::connect`]) NEVER panics (`CR-P5S3B-01`).
    pub(super) struct BackgroundShutdownRuntime(Option<tokio::runtime::Runtime>);

    impl BackgroundShutdownRuntime {
        pub(super) fn new(trace_id: &str) -> Result<Self, DomainError> {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::WalletSspUnreachable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("failed initializing Spark async runtime")
                })?;
            Ok(Self(Some(rt)))
        }

        fn runtime(&self, trace_id: &str) -> Result<&tokio::runtime::Runtime, DomainError> {
            self.0.as_ref().ok_or_else(|| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Spark async runtime has been shut down")
            })
        }
    }

    impl Drop for BackgroundShutdownRuntime {
        fn drop(&mut self) {
            if let Some(rt) = self.0.take() {
                rt.shutdown_background();
            }
        }
    }

    /// Tier-1 Live Non-Custodial Bitcoin-Only Spark Wallet Adapter implementing [`WalletPaymentPort`].
    pub struct LiveSparkWalletAdapter {
        sdk: Option<breez_sdk_spark::BreezSdk>,
        runtime: BackgroundShutdownRuntime,
        config: LiveSparkConfig,
        persistence: Option<(Arc<dyn LocalPersistencePort>, String)>,
        state: Mutex<LiveSparkGuardState>,
    }

    impl fmt::Debug for LiveSparkWalletAdapter {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let (backup_state, tracked_payments) = self
                .state
                .lock()
                .map(|g| (g.backup_state, g.idempotency_store.entries.len()))
                .unwrap_or((WalletBackupState::LockedUnbacked, 0));
            f.debug_struct("LiveSparkWalletAdapter")
                .field("config", &self.config)
                .field("backup_state", &backup_state)
                .field("tracked_payments", &tracked_payments)
                .field("secrets", &"<REDACTED_LIVE_SPARK_WALLET>")
                .finish()
        }
    }

    impl Drop for LiveSparkWalletAdapter {
        fn drop(&mut self) {
            self.wipe_session_state();
            // Explicitly drop BreezSdk BEFORE BackgroundShutdownRuntime::drop invokes shutdown_background().
            let _ = self.sdk.take();
        }
    }

    impl LiveSparkWalletAdapter {
        /// Connects to Spark operators with a Bitcoin-only `Config`, BIP-39 mnemonic, and app-private
        /// SQLite storage (hydrating volatile in-memory idempotency store).
        pub fn connect(
            config: LiveSparkConfig,
            mnemonic: Zeroizing<String>,
            backup_state: WalletBackupState,
            trace_id: &str,
        ) -> Result<Self, DomainError> {
            Self::connect_with_persistence(
                ProfileSlot::Personal,
                config,
                mnemonic,
                backup_state,
                None,
                trace_id,
            )
        }

        /// Connects to Spark operators with per-slot crash-safe encrypted SQLite idempotency
        /// hydration (`NS_APP_STATE / payment_idempotency_{personal,shop}_v1`, `SEC-FC-02`).
        pub fn connect_with_persistence(
            slot: ProfileSlot,
            config: LiveSparkConfig,
            mut mnemonic: Zeroizing<String>,
            backup_state: WalletBackupState,
            persistence: Option<(Arc<dyn LocalPersistencePort>, String)>,
            trace_id: &str,
        ) -> Result<Self, DomainError> {
            let sdk_cfg = build_bitcoin_only_spark_config(&config, trace_id)?;
            if mnemonic.trim().is_empty() {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("wallet mnemonic must not be empty"));
            }
            let storage_dir_str = config
                .storage_dir
                .to_str()
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("Spark storage_dir must be valid UTF-8")
                })?
                .to_string();

            // Hydrate per-slot crash-safe payment idempotency records BEFORE accepting any command (`SEC-FC-02`).
            let hydrated_store = match &persistence {
                Some((port, ns)) => PaymentIdempotencyStore::load_from_persistence(
                    slot,
                    port.as_ref(),
                    ns,
                    trace_id,
                )?,
                None => PaymentIdempotencyStore::new(slot),
            };

            let runtime = BackgroundShutdownRuntime::new(trace_id)?;

            // SEC-P5S3B-06: move mnemonic string out of Zeroizing<String> without extra heap clone.
            let seed = breez_sdk_spark::Seed::Mnemonic {
                mnemonic: std::mem::take(&mut *mnemonic),
                passphrase: None,
            };
            let sdk = run_on_owned_runtime(
                &runtime,
                async move {
                    breez_sdk_spark::SdkBuilder::new(sdk_cfg, seed)
                        .with_default_storage(storage_dir_str)
                        .build()
                        .await
                },
                trace_id,
            )?;

            Ok(Self {
                sdk: Some(sdk),
                runtime,
                config,
                persistence,
                state: Mutex::new(LiveSparkGuardState::with_hydrated_store(
                    backup_state,
                    hydrated_store,
                )),
            })
        }

        /// Returns the validated `lnurl_domain` pinned on this live Spark adapter instance.
        #[must_use]
        pub fn lnurl_domain(&self) -> Option<&str> {
            self.config.lnurl_domain.as_deref()
        }

        fn persist_idempotency_snapshot(
            &self,
            snapshot: &PaymentIdempotencyStore,
            trace_id: &str,
        ) -> Result<(), DomainError> {
            if let Some((ref port, ref ns)) = self.persistence {
                snapshot.save_to_persistence(port.as_ref(), ns, trace_id)?;
            }
            Ok(())
        }

        fn sdk_ref(&self, trace_id: &str) -> Result<&breez_sdk_spark::BreezSdk, DomainError> {
            self.sdk.as_ref().ok_or_else(|| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Spark SDK instance is unavailable")
            })
        }

        fn rollback_pre_broadcast_state(&self, canonical_key: &str) {
            if let Ok(mut guard) = self.state.lock() {
                guard.rollback_pre_broadcast(canonical_key);
            }
        }

        /// Updates the Decision A2 wallet backup activation state (e.g., after backup quiz completion).
        /// Ignored once the session has been wiped (`wipe_session_state`).
        pub fn set_backup_state(&self, backup_state: WalletBackupState) {
            if let Ok(mut guard) = self.state.lock() {
                if !guard.wiped {
                    guard.backup_state = backup_state;
                }
            }
        }

        /// Returns the current Decision A2 wallet backup state.
        #[must_use]
        pub fn backup_state(&self) -> WalletBackupState {
            self.state
                .lock()
                .map(|g| g.backup_state)
                .unwrap_or(WalletBackupState::LockedUnbacked)
        }

        /// Zeroizes and clears volatile in-memory payment tracking state (poisoned-lock safe).
        pub fn wipe_session_state(&self) {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.wipe();
        }

        /// Gracefully disconnects the underlying `BreezSdk` background tasks.
        pub fn disconnect(&self, trace_id: &str) -> Result<(), DomainError> {
            let sdk = self.sdk_ref(trace_id)?;
            run_on_owned_runtime(&self.runtime, sdk.disconnect(), trace_id)
        }

        /// Fetches native Breez Spark fiat currencies & exchange rates (`ARCH-M2S3-001` §1.3 & §2.1)
        /// and normalizes every finite positive quote into integer `sats_per_major_unit_x100`.
        pub fn fetch_fiat_rates(
            &self,
            now_unix: i64,
            trace_id: &str,
        ) -> Result<Vec<FiatRateQuote>, DomainError> {
            let sdk = self.sdk_ref(trace_id)?;
            let currencies_resp =
                run_on_owned_runtime(&self.runtime, sdk.list_fiat_currencies(), trace_id)?;
            let rates_resp = run_on_owned_runtime(&self.runtime, sdk.list_fiat_rates(), trace_id)?;

            let mut fraction_by_id: BTreeMap<String, u32> = BTreeMap::new();
            for c in currencies_resp.currencies {
                fraction_by_id.insert(c.id.to_ascii_uppercase(), c.info.fraction_size);
            }

            let mut quotes = Vec::new();
            for rate in rates_resp.rates {
                let code = rate.coin.trim().to_ascii_uppercase();
                if code.is_empty() || code.len() > 8 {
                    continue;
                }
                if let Ok(sats_x100) =
                    fiat_major_per_btc_to_sats_per_major_x100(rate.value, trace_id)
                {
                    let fraction_size = fraction_by_id.get(&code).copied().unwrap_or(2);
                    quotes.push(FiatRateQuote {
                        currency_code: code,
                        sats_per_major_unit_x100: sats_x100,
                        fetched_at_unix: now_unix,
                        fraction_size,
                    });
                }
            }
            if quotes.is_empty() {
                return Err(DomainError::new(
                    ErrorCode::ExchangeRateUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Spark SDK returned zero valid positive fiat rates"));
            }
            quotes.sort_by(|a, b| a.currency_code.cmp(&b.currency_code));
            Ok(quotes)
        }

        /// Syncs Bitcoin-only wallet balance and payment activity from Spark (`ARCH-M2S3-001` §1.3,
        /// `CR-FC-B4`). Enforces Decision A2 `Active`, runs `sdk.sync_wallet()` FIRST (failing closed
        /// with `WalletSspUnreachable` on `last_sync_error`), and filters every payment through
        /// `reject_non_bitcoin_payment` so zero token/conversion entries cross `WalletPaymentPort`.
        pub fn sync_balance_and_payments<F>(
            &self,
            own_slot_pubkey_hex64: &str,
            verify_zap_sig: F,
            trace_id: &str,
        ) -> Result<LiveSparkBalanceSnapshot, DomainError>
        where
            F: Fn(&NostrEventEnvelope) -> bool,
        {
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(None, trace_id)?;
            }
            let sdk = self.sdk_ref(trace_id)?;
            let sync_resp = run_on_owned_runtime(
                &self.runtime,
                sdk.sync_wallet(breez_sdk_spark::SyncWalletRequest {}),
                trace_id,
            )?;
            if sync_resp.last_sync_error.is_some() {
                return Err(DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "Spark wallet sync reported last_sync_error; refusing stale balance snapshot",
                ));
            }
            let info = run_on_owned_runtime(
                &self.runtime,
                sdk.get_info(breez_sdk_spark::GetInfoRequest {
                    ensure_synced: Some(false),
                }),
                trace_id,
            )?;
            let payments_resp = run_on_owned_runtime(
                &self.runtime,
                sdk.list_payments(breez_sdk_spark::ListPaymentsRequest {
                    asset_filter: Some(breez_sdk_spark::AssetFilter::Bitcoin),
                    limit: Some(50),
                    sort_ascending: Some(false),
                    ..Default::default()
                }),
                trace_id,
            )?;

            let mut activities = Vec::new();
            let mut pending_outbound_sats = 0u64;
            for payment in payments_resp.payments {
                if reject_non_bitcoin_payment(&payment, trace_id).is_err() {
                    continue;
                }
                let Ok(amount_sats) = u64::try_from(payment.amount) else {
                    continue;
                };
                let direction = match payment.payment_type {
                    breez_sdk_spark::PaymentType::Send => ActivityDirection::Send,
                    breez_sdk_spark::PaymentType::Receive => ActivityDirection::Receive,
                };
                let status = map_sdk_payment_status(payment.status);
                if direction == ActivityDirection::Send
                    && status == PaymentStatus::PendingVerification
                {
                    pending_outbound_sats = pending_outbound_sats.saturating_add(amount_sats);
                }
                let label = match (direction, payment.method) {
                    (ActivityDirection::Receive, breez_sdk_spark::PaymentMethod::Lightning) => {
                        "Lightning Receive"
                    }
                    (ActivityDirection::Send, breez_sdk_spark::PaymentMethod::Lightning) => {
                        "Lightning Send"
                    }
                    (ActivityDirection::Receive, breez_sdk_spark::PaymentMethod::Spark) => {
                        "Spark Receive"
                    }
                    (ActivityDirection::Send, breez_sdk_spark::PaymentMethod::Spark) => {
                        "Spark Transfer"
                    }
                    (_, breez_sdk_spark::PaymentMethod::Deposit) => "Bitcoin On-Chain Deposit",
                    (_, breez_sdk_spark::PaymentMethod::Withdraw) => "Bitcoin On-Chain Withdraw",
                    _ => "Bitcoin Payment",
                }
                .to_string();
                let bitcoin_network = BitcoinNetwork::from(self.config.network);
                let (counterparty_address, counterparty_pubkey, memo) =
                    extract_payment_counterparty_and_memo(
                        &payment,
                        own_slot_pubkey_hex64,
                        bitcoin_network,
                        &verify_zap_sig,
                    );
                activities.push(WalletActivityRecord {
                    idempotency_key: payment.id,
                    direction,
                    label,
                    amount_sats,
                    status,
                    timestamp_unix: i64::try_from(payment.timestamp).unwrap_or(0),
                    counterparty_address,
                    counterparty_pubkey,
                    memo,
                });
            }

            let local_pending_reserved_sats = self
                .state
                .lock()
                .map(|g| g.idempotency_store.pending_reserved_sats())
                .unwrap_or(0);
            let total_reserved_sats = pending_outbound_sats.max(local_pending_reserved_sats);

            Ok(LiveSparkBalanceSnapshot {
                balance_sats: info.balance_sats,
                available_balance_sats: info.balance_sats.saturating_sub(total_reserved_sats),
                activities,
                last_synced_at_unix: sync_resp
                    .last_synced_at
                    .or(info.last_synced_at)
                    .and_then(|v| i64::try_from(v).ok()),
            })
        }

        /// Queries an exact Bitcoin-only pre-broadcast payment fee quote (`ADR-0006` §18.2 #4, `SEC-FC-06`).
        pub fn prepare_payment_quote(
            &self,
            target: &str,
            amount_sats_opt: Option<u64>,
            now_unix: i64,
            trace_id: &str,
        ) -> Result<SparkPaymentQuote, DomainError> {
            let local_pending_reserved_sats = {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(Some(now_unix), trace_id)?;
                guard.idempotency_store.pending_reserved_sats()
            };

            let trimmed = target.trim();
            if trimmed.is_empty() {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("quote target must not be empty"));
            }

            let resolved_amount = match amount_sats_opt {
                Some(amt) => {
                    if amt == 0 || amt > MAX_INVOICE_SATS {
                        return Err(DomainError::new(
                            ErrorCode::WalletInvoiceMalformed,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("quote amount_sats must be within 1..=100_000_000 sats"));
                    }
                    amt
                }
                None => {
                    let lower = trimmed.to_ascii_lowercase();
                    let (expected_prefix, matches_network_bolt11) = match self.config.network {
                        LiveSparkNetwork::Regtest => ("lnbcrt", lower.starts_with("lnbcrt")),
                        #[cfg(feature = "live-spark-mainnet")]
                        LiveSparkNetwork::Mainnet => (
                            "lnbc",
                            lower.starts_with("lnbc") && !lower.starts_with("lnbcrt"),
                        ),
                    };
                    if matches_network_bolt11 {
                        let checked = CheckedHrpstring::new::<Bolt11Bech32>(trimmed).map_err(|_| {
                            DomainError::new(
                                ErrorCode::WalletInvoiceMalformed,
                                MODULE_BOUNDARY,
                                trace_id,
                            )
                            .with_detail("invalid BOLT11 Bech32 checksum")
                        })?;
                        let hrp_lower = checked.hrp().as_str().to_ascii_lowercase();
                        let amt_part = hrp_lower.strip_prefix(expected_prefix).ok_or_else(|| {
                            DomainError::new(
                                ErrorCode::WalletInvoiceMalformed,
                                MODULE_BOUNDARY,
                                trace_id,
                            )
                        })?;
                        parse_bolt11_hrp_amount_sats(amt_part, trace_id)?.ok_or_else(|| {
                            DomainError::new(
                                ErrorCode::WalletInvoiceMalformed,
                                MODULE_BOUNDARY,
                                trace_id,
                            )
                            .with_detail("amount_sats required for amountless BOLT11 invoice")
                        })?
                    } else {
                        return Err(DomainError::new(
                            ErrorCode::WalletInvoiceMalformed,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("amount_sats required for non-invoice payment target"));
                    }
                }
            };

            let validated =
                validate_live_spark_target(self.config.network, trimmed, resolved_amount, trace_id)?;
            let sdk = self.sdk_ref(trace_id)?;
            let info = run_on_owned_runtime(
                &self.runtime,
                sdk.get_info(breez_sdk_spark::GetInfoRequest {
                    ensure_synced: Some(false),
                }),
                trace_id,
            )?;
            let available_balance_sats = info
                .balance_sats
                .saturating_sub(local_pending_reserved_sats);

            let prepare_req = breez_sdk_spark::PrepareSendPaymentRequest {
                payment_request: breez_sdk_spark::PaymentRequest::Input {
                    input: validated.canonical_target.clone(),
                },
                amount: Some(u128::from(resolved_amount)),
                token_identifier: None,
                conversion_options: None,
                fee_policy: Some(breez_sdk_spark::FeePolicy::FeesExcluded),
            };
            let prepare_resp = run_on_owned_runtime(
                &self.runtime,
                sdk.prepare_send_payment(prepare_req),
                trace_id,
            )?;
            verify_prepare_rail_and_amount(validated.kind, resolved_amount, &prepare_resp, trace_id)?;
            let (rail, estimated_fee_sats, fee_is_upper_bound_estimate) =
                extract_prepare_fee_and_rail(&prepare_resp, trace_id)?;

            let fee_ratio_bps = compute_fee_ratio_bps(resolved_amount, estimated_fee_sats);
            let dust_exit_warning = rail == PaymentQuoteRail::OnchainL1
                && (fee_ratio_bps > L1_EXIT_FEE_RATIO_WARN_BPS
                    || is_dust_exit_warning(available_balance_sats, estimated_fee_sats));
            let l1_address_chunks = if rail == PaymentQuoteRail::OnchainL1 {
                chunk_l1_address_4(&validated.canonical_target)
            } else {
                Vec::new()
            };

            Ok(SparkPaymentQuote {
                rail,
                amount_sats: resolved_amount,
                estimated_fee_sats,
                fee_ratio_bps,
                dust_exit_warning,
                max_fee_sats_default: default_max_fee_sats(resolved_amount),
                l1_address_chunks,
                available_balance_sats,
                fee_is_upper_bound_estimate,
            })
        }

        /// Executes an outbound Bitcoin-only payment with atomic re-prepare TOCTOU guard,
        /// hard `max_fee_sats` ceiling, `> 20%` L1 cooperative-exit gate, and write-ahead
        /// encrypted SQLite idempotency barrier strictly BEFORE `sdk.send_payment(...)`
        /// (`SEC-FC-02`, `SEC-FC-06`).
        #[allow(clippy::too_many_arguments)]
        pub fn execute_payment_with_fee_guard(
            &self,
            idempotency_key: &str,
            target: &str,
            amount_sats: u64,
            spend_auth_token: Option<&str>,
            max_fee_sats: Option<u64>,
            confirmed_dust_exit_warning: bool,
            now_unix: i64,
        ) -> Result<PaymentReceipt, DomainError> {
            // 1. Read-only preflight check (backup Active, PIN token, target validity, replay/duplicate/saturation).
            let (canonical_key, target_sha256, validated, local_pending_reserved_sats) = {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        MODULE_BOUNDARY,
                        "spark-live-send",
                    )
                })?;
                match guard.preflight_send(
                    self.config.network,
                    idempotency_key,
                    target,
                    amount_sats,
                    spend_auth_token,
                    now_unix,
                )? {
                    PreflightCheckOutcome::Replay(receipt) => return Ok(receipt),
                    PreflightCheckOutcome::Checked {
                        canonical_key,
                        target_sha256,
                        validated,
                    } => (
                        canonical_key,
                        target_sha256,
                        validated,
                        guard.idempotency_store.pending_reserved_sats(),
                    ),
                }
            };

            // GC5-05 / SEC-FC-06: Fail closed with `0` SSP roundtrips when an L1 cooperative exit
            // omits an explicit user-approved `max_fee_sats` ceiling!
            if validated.kind == LiveSparkTargetKind::BitcoinL1 && max_fee_sats.is_none() {
                return Err(DomainError::new(
                    ErrorCode::WalletFeeExceedsCap,
                    MODULE_BOUNDARY,
                    &canonical_key,
                )
                .with_detail(
                    "L1 cooperative exit requires an explicit user-approved max_fee_sats ceiling",
                ));
            }

            let sdk = self.sdk_ref(&canonical_key)?;

            // 2. Atomic re-prepare immediately BEFORE write-ahead & broadcast (`SEC-FC-06`).
            let prepare_req = breez_sdk_spark::PrepareSendPaymentRequest {
                payment_request: breez_sdk_spark::PaymentRequest::Input {
                    input: validated.canonical_target.clone(),
                },
                amount: Some(u128::from(amount_sats)),
                token_identifier: None,
                conversion_options: None,
                fee_policy: Some(breez_sdk_spark::FeePolicy::FeesExcluded),
            };
            let prepare_resp = run_on_owned_runtime(
                &self.runtime,
                sdk.prepare_send_payment(prepare_req),
                &canonical_key,
            )?;
            verify_prepare_rail_and_amount(
                validated.kind,
                amount_sats,
                &prepare_resp,
                &canonical_key,
            )?;
            verify_prepare_target_binding(&target_sha256, &prepare_resp, &canonical_key)?;
            let (rail, re_prepared_fee_sats, _is_est) =
                extract_prepare_fee_and_rail(&prepare_resp, &canonical_key)?;

            let info = run_on_owned_runtime(
                &self.runtime,
                sdk.get_info(breez_sdk_spark::GetInfoRequest {
                    ensure_synced: Some(false),
                }),
                &canonical_key,
            )?;
            let available_balance_sats = info
                .balance_sats
                .saturating_sub(local_pending_reserved_sats);

            let effective_max_fee_sats = evaluate_payment_fee_guard(
                rail,
                amount_sats,
                re_prepared_fee_sats,
                available_balance_sats,
                max_fee_sats,
                confirmed_dust_exit_warning,
                &canonical_key,
            )?;

            let options = match &prepare_resp.payment_method {
                breez_sdk_spark::SendPaymentMethod::BitcoinAddress { .. } => {
                    Some(breez_sdk_spark::SendPaymentOptions::BitcoinAddress {
                        confirmation_speed: breez_sdk_spark::OnchainConfirmationSpeed::Medium,
                    })
                }
                breez_sdk_spark::SendPaymentMethod::Bolt11Invoice { .. } => {
                    Some(breez_sdk_spark::SendPaymentOptions::Bolt11Invoice {
                        prefer_spark: true,
                        completion_timeout_secs: Some(15),
                    })
                }
                breez_sdk_spark::SendPaymentMethod::SparkAddress { .. } => {
                    Some(breez_sdk_spark::SendPaymentOptions::SparkAddress {
                        htlc_options: None,
                    })
                }
                breez_sdk_spark::SendPaymentMethod::SparkInvoice { .. } => None,
                _ => {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        MODULE_BOUNDARY,
                        &canonical_key,
                    )
                    .with_detail("non-Bitcoin send payment method rejected"));
                }
            };

            // 3. Atomic stage + WRITE-AHEAD PERSISTENCE BARRIER strictly BEFORE sdk.send_payment (`SEC-FC-02`)!
            let (payment_uuid, store_snapshot) = {
                let mut guard = self.state.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        MODULE_BOUNDARY,
                        &canonical_key,
                    )
                })?;
                match guard.reserve_send_with_fee(
                    self.config.network,
                    &canonical_key,
                    target,
                    amount_sats,
                    effective_max_fee_sats,
                    spend_auth_token,
                    now_unix,
                )? {
                    PreflightSendOutcome::Replay(receipt) => return Ok(receipt),
                    PreflightSendOutcome::Proceed { payment_uuid, .. } => {
                        (payment_uuid, guard.idempotency_store.clone())
                    }
                }
            };

            if let Err(persist_err) =
                self.persist_idempotency_snapshot(&store_snapshot, &canonical_key)
            {
                self.rollback_pre_broadcast_state(&canonical_key);
                return Err(persist_err);
            }

            // 4. Broadcast strictly after write-ahead SQLite barrier succeeded!
            let send_req = breez_sdk_spark::SendPaymentRequest {
                prepare_response: prepare_resp,
                options,
                idempotency_key: Some(payment_uuid.clone()),
            };
            let send_res = run_on_owned_runtime(
                &self.runtime,
                sdk.send_payment(send_req),
                &canonical_key,
            );

            match send_res {
                Ok(send_resp) => {
                    let verified_amount = verify_settled_payment_integrity(
                        &send_resp.payment,
                        Some(amount_sats),
                        &canonical_key,
                    )?;
                    let status = map_sdk_payment_status(send_resp.payment.status);
                    let final_payment_id = if send_resp.payment.id.is_empty() {
                        payment_uuid
                    } else {
                        send_resp.payment.id
                    };
                    let (receipt, post_snapshot) = if let Ok(mut guard) = self.state.lock() {
                        let r = guard.finalize_send_ok(
                            &canonical_key,
                            final_payment_id,
                            verified_amount,
                            status,
                            now_unix,
                        );
                        (r, Some(guard.idempotency_store.clone()))
                    } else {
                        (
                            PaymentReceipt {
                                idempotency_key: canonical_key.clone(),
                                status,
                                amount_sats: verified_amount,
                            },
                            None,
                        )
                    };
                    if let Some(snap) = post_snapshot {
                        let _ = self.persist_idempotency_snapshot(&snap, &canonical_key);
                    }
                    Ok(receipt)
                }
                Err(err) => {
                    let (outcome, post_snapshot) = if let Ok(mut guard) = self.state.lock() {
                        let res = guard.finalize_send_err(&canonical_key, amount_sats, now_unix, err);
                        (res, Some(guard.idempotency_store.clone()))
                    } else if err.code == ErrorCode::WalletSspUnreachable {
                        (
                            Ok(PaymentReceipt {
                                idempotency_key: canonical_key.clone(),
                                status: PaymentStatus::PendingVerification,
                                amount_sats,
                            }),
                            None,
                        )
                    } else {
                        (Err(err), None)
                    };
                    if let Some(snap) = post_snapshot {
                        let _ = self.persist_idempotency_snapshot(&snap, &canonical_key);
                    }
                    outcome
                }
            }
        }

        /// Creates a network-validated Bitcoin L1 on-chain receive address (`ARCH-M2S3-001` §1.3).
        /// Strictly enforces Decision A2 (`WALLET_BACKUP_REQUIRED`) and `bcrt1...` on Regtest.
        pub fn create_onchain_receive_address(
            &self,
            now_unix: i64,
            trace_id: &str,
        ) -> Result<String, DomainError> {
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(Some(now_unix), trace_id)?;
            }
            let sdk = self.sdk_ref(trace_id)?;
            let req = breez_sdk_spark::ReceivePaymentRequest {
                payment_method: breez_sdk_spark::ReceivePaymentMethod::BitcoinAddress {
                    new_address: Some(false),
                },
            };
            let resp = run_on_owned_runtime(&self.runtime, sdk.receive_payment(req), trace_id)?;
            if resp.cross_chain_info.is_some() {
                return Err(DomainError::new(
                    ErrorCode::WalletOnchainAddressInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("non-Bitcoin cross-chain receive response rejected"));
            }
            let addr = resp.payment_request.trim().to_string();
            let expected_btc_net = match self.config.network {
                LiveSparkNetwork::Regtest => BitcoinNetwork::Regtest,
                #[cfg(feature = "live-spark-mainnet")]
                LiveSparkNetwork::Mainnet => BitcoinNetwork::Mainnet,
            };
            validate_l1_address_network(&addr, expected_btc_net, trace_id)?;
            Ok(addr)
        }

        /// Creates a network-validated Spark receive address (`ARCH-M2S3-001` §1.3).
        /// Strictly enforces Decision A2 (`WALLET_BACKUP_REQUIRED`) and `sparkrt1...` on Regtest.
        pub fn create_spark_receive_address(
            &self,
            now_unix: i64,
            trace_id: &str,
        ) -> Result<String, DomainError> {
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(Some(now_unix), trace_id)?;
            }
            let sdk = self.sdk_ref(trace_id)?;
            let req = breez_sdk_spark::ReceivePaymentRequest {
                payment_method: breez_sdk_spark::ReceivePaymentMethod::SparkAddress,
            };
            let resp = run_on_owned_runtime(&self.runtime, sdk.receive_payment(req), trace_id)?;
            if resp.cross_chain_info.is_some() {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("non-Bitcoin cross-chain receive response rejected"));
            }
            let addr = resp.payment_request.trim().to_ascii_lowercase();
            let prefix_ok = match self.config.network {
                LiveSparkNetwork::Regtest => addr.starts_with("sparkrt1"),
                #[cfg(feature = "live-spark-mainnet")]
                LiveSparkNetwork::Mainnet => addr.starts_with("spark1"),
            };
            if !prefix_ok || addr.len() < 16 || addr.len() > 256 {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Spark receive address prefix mismatches active network"));
            }
            Ok(addr)
        }

        /// Checks Lightning Address username availability after Decision A2 backup activation.
        pub fn check_lightning_address_available(
            &self,
            handle: &str,
            trace_id: &str,
        ) -> Result<bool, DomainError> {
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(None, trace_id)?;
            }
            let norm = normalize_and_validate_handle(handle, trace_id)?;
            let sdk = self.sdk_ref(trace_id)?;
            let req = breez_sdk_spark::CheckLightningAddressRequest { username: norm };
            run_on_owned_runtime(
                &self.runtime,
                sdk.check_lightning_address_available(req),
                trace_id,
            )
        }

        /// Registers a Lightning Address on an active backed-up Spark wallet.
        pub fn register_lightning_address(
            &self,
            handle: &str,
            description: Option<&str>,
            trace_id: &str,
        ) -> Result<String, DomainError> {
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(None, trace_id)?;
            }
            let norm = normalize_and_validate_handle(handle, trace_id)?;
            let sdk = self.sdk_ref(trace_id)?;
            let req = breez_sdk_spark::RegisterLightningAddressRequest {
                username: norm,
                description: description.map(ToString::to_string),
            };
            let info = run_on_owned_runtime(
                &self.runtime,
                sdk.register_lightning_address(req),
                trace_id,
            )?;
            validate_lud16_format(&info.lightning_address, trace_id)
        }

        /// Returns the currently registered Lightning Address on the Spark wallet, if any.
        pub fn get_lightning_address(&self, trace_id: &str) -> Result<Option<String>, DomainError> {
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(None, trace_id)?;
            }
            let sdk = self.sdk_ref(trace_id)?;
            let info_opt =
                run_on_owned_runtime(&self.runtime, sdk.get_lightning_address(), trace_id)?;
            match info_opt {
                Some(info) => Ok(Some(validate_lud16_format(&info.lightning_address, trace_id)?)),
                None => Ok(None),
            }
        }

        /// Returns the live SDK `payment.id` recorded for `idempotency_key` in the per-slot
        /// idempotency store, if known (`Sprint M4` outgoing counterparty metadata indexing).
        #[must_use]
        pub fn recorded_payment_id_for_key(&self, idempotency_key: &str) -> Option<String> {
            let key = idempotency_key.trim();
            self.state.lock().ok().and_then(|g| {
                g.idempotency_store
                    .lookup(key)
                    .map(|r| r.payment_uuid.clone())
                    .filter(|id| !id.is_empty())
            })
        }

        /// Extracts newly received signed `NIP-57` `kind: 9735` Zap Receipts from completed
        /// incoming Spark Lightning payments with bounded RAM dedup (`ARCH-M2S3-001` §1.3 #6).
        pub fn drain_received_zap_receipts(
            &self,
            trace_id: &str,
        ) -> Result<Vec<NostrEventEnvelope>, DomainError> {
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_active_backup(None, trace_id)?;
            }
            let sdk = self.sdk_ref(trace_id)?;
            let resp = run_on_owned_runtime(
                &self.runtime,
                sdk.list_payments(breez_sdk_spark::ListPaymentsRequest {
                    type_filter: Some(vec![breez_sdk_spark::PaymentType::Receive]),
                    status_filter: Some(vec![breez_sdk_spark::PaymentStatus::Completed]),
                    asset_filter: Some(breez_sdk_spark::AssetFilter::Bitcoin),
                    limit: Some(50),
                    sort_ascending: Some(false),
                    ..Default::default()
                }),
                trace_id,
            )?;

            let mut drained = Vec::new();
            let mut guard = self.state.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            })?;
            for payment in resp.payments {
                if reject_non_bitcoin_payment(&payment, trace_id).is_err() {
                    continue;
                }
                let Some(breez_sdk_spark::PaymentDetails::Lightning {
                    lnurl_receive_metadata: Some(meta),
                    conversion_info: None,
                    ..
                }) = payment.details
                else {
                    continue;
                };
                let Some(receipt_json) = meta.nostr_zap_receipt else {
                    continue;
                };
                let Ok(envelope) = serde_json::from_str::<NostrEventEnvelope>(&receipt_json) else {
                    continue;
                };
                if envelope.kind != 9735 {
                    continue;
                }
                if guard.mark_zap_payment_seen(&payment.id) {
                    drained.push(envelope);
                }
            }
            Ok(drained)
        }
    }

    pub(super) enum RawSdkOutcome<T> {
        Ok(T),
        SdkErr(breez_sdk_spark::SdkError),
        BoundaryErr(DomainError),
    }

    pub(super) fn run_on_owned_runtime_raw_with_timeout<F, T>(
        runtime: &BackgroundShutdownRuntime,
        fut: F,
        timeout: Duration,
        trace_id: &str,
    ) -> RawSdkOutcome<T>
    where
        F: std::future::Future<Output = Result<T, breez_sdk_spark::SdkError>> + Send,
        T: Send,
    {
        let rt = match runtime.runtime(trace_id) {
            Ok(rt) => rt,
            Err(err) => return RawSdkOutcome::BoundaryErr(err),
        };
        // GC5-05: Construct `tokio::time::timeout(...)` strictly INSIDE `rt.block_on(async move { ... })`
        // so synchronous non-Tokio callers (e.g. Dart/C-ABI FFI threads with no ambient Tokio reactor)
        // never panic with "there is no reactor running"!
        let exec = || match rt.block_on(async move { tokio::time::timeout(timeout, fut).await }) {
            Ok(Ok(val)) => RawSdkOutcome::Ok(val),
            Ok(Err(sdk_err)) => RawSdkOutcome::SdkErr(sdk_err),
            Err(_) => RawSdkOutcome::BoundaryErr(
                DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Spark SDK operation exceeded bounded timeout"),
            ),
        };

        if tokio::runtime::Handle::try_current().is_err() {
            exec()
        } else {
            std::thread::scope(|scope| {
                scope.spawn(exec).join().unwrap_or_else(|_| {
                    RawSdkOutcome::BoundaryErr(
                        DomainError::new(
                            ErrorCode::WalletSspUnreachable,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("Spark SDK worker thread terminated unexpectedly"),
                    )
                })
            })
        }
    }

    pub(super) fn run_on_owned_runtime_raw<F, T>(
        runtime: &BackgroundShutdownRuntime,
        fut: F,
        trace_id: &str,
    ) -> RawSdkOutcome<T>
    where
        F: std::future::Future<Output = Result<T, breez_sdk_spark::SdkError>> + Send,
        T: Send,
    {
        run_on_owned_runtime_raw_with_timeout(
            runtime,
            fut,
            Duration::from_secs(LIVE_SDK_CALL_TIMEOUT_SECS),
            trace_id,
        )
    }

    fn run_on_owned_runtime<F, T>(
        runtime: &BackgroundShutdownRuntime,
        fut: F,
        trace_id: &str,
    ) -> Result<T, DomainError>
    where
        F: std::future::Future<Output = Result<T, breez_sdk_spark::SdkError>> + Send,
        T: Send,
    {
        match run_on_owned_runtime_raw(runtime, fut, trace_id) {
            RawSdkOutcome::Ok(val) => Ok(val),
            RawSdkOutcome::SdkErr(sdk_err) => Err(sanitize_sdk_error(&sdk_err, trace_id)),
            RawSdkOutcome::BoundaryErr(err) => Err(err),
        }
    }

    impl WalletPaymentPort for LiveSparkWalletAdapter {
        fn create_receive_invoice(
            &self,
            amount_sats: u64,
            now_unix: i64,
        ) -> Result<String, DomainError> {
            let trace_id = "spark-live-receive";
            {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard.preflight_receive(amount_sats, now_unix, trace_id)?;
            }

            let sdk = self.sdk_ref(trace_id)?;
            let req = breez_sdk_spark::ReceivePaymentRequest {
                payment_method: breez_sdk_spark::ReceivePaymentMethod::Bolt11Invoice {
                    description: "Community Bitcoin Payment".to_string(),
                    amount_sats: Some(amount_sats),
                    expiry_secs: Some(BOLT11_DEFAULT_EXPIRY_SECS),
                    payment_hash: None,
                    receiver_identity_public_key: None,
                    preimage: None,
                },
            };
            let resp = run_on_owned_runtime(&self.runtime, sdk.receive_payment(req), trace_id)?;
            if resp.cross_chain_info.is_some() {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("non-Bitcoin cross-chain receive response rejected"));
            }
            validate_received_bolt11_prefix(self.config.network, &resp.payment_request, trace_id)
        }

        fn execute_payment(
            &self,
            idempotency_key: &str,
            target: &str,
            amount_sats: u64,
            spend_auth_token: Option<&str>,
            now_unix: i64,
        ) -> Result<PaymentReceipt, DomainError> {
            self.execute_payment_with_fee_guard(
                idempotency_key,
                target,
                amount_sats,
                spend_auth_token,
                None,
                false,
                now_unix,
            )
        }

        fn reconcile_pending_payment(
            &self,
            idempotency_key: &str,
        ) -> Result<PaymentReceipt, DomainError> {
            let (canonical_key, payment_id, expected_amount_opt) = {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        MODULE_BOUNDARY,
                        "spark-live-reconcile",
                    )
                })?;
                guard.prepare_reconcile(idempotency_key)?
            };

            let sdk = self.sdk_ref(&canonical_key)?;
            // SEC-FC-02: Sync with Spark operators FIRST and require ZERO `last_sync_error` before
            // treating a local `NotFound` as confirmed crash-before-broadcast recovery (otherwise
            // keep `PendingVerification` fail-closed -> `WalletSspUnreachable`!).
            let sync_resp = run_on_owned_runtime(
                &self.runtime,
                sdk.sync_wallet(breez_sdk_spark::SyncWalletRequest {}),
                &canonical_key,
            )?;
            if sync_resp.last_sync_error.is_some() {
                return Err(DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    &canonical_key,
                )
                .with_detail(
                    "Spark wallet sync failed to confirm operator state; keeping PendingVerification",
                ));
            }

            match run_on_owned_runtime_raw(
                &self.runtime,
                sdk.get_payment(breez_sdk_spark::GetPaymentRequest {
                    payment_id: payment_id.clone(),
                }),
                &canonical_key,
            ) {
                RawSdkOutcome::Ok(resp) => {
                    let verified_amount = verify_settled_payment_integrity(
                        &resp.payment,
                        expected_amount_opt,
                        &canonical_key,
                    )?;
                    let next_status = map_sdk_payment_status(resp.payment.status);
                    let final_payment_id = if resp.payment.id.is_empty() {
                        payment_id
                    } else {
                        resp.payment.id
                    };
                    let created_at_unix = i64::try_from(resp.payment.timestamp).unwrap_or(0);
                    let post_snapshot = if let Ok(mut guard) = self.state.lock() {
                        guard.hydrate_reconciled(
                            &canonical_key,
                            final_payment_id,
                            verified_amount,
                            next_status,
                            created_at_unix,
                        );
                        Some(guard.idempotency_store.clone())
                    } else {
                        None
                    };
                    if let Some(snap) = post_snapshot {
                        let _ = self.persist_idempotency_snapshot(&snap, &canonical_key);
                    }
                    Ok(PaymentReceipt {
                        idempotency_key: canonical_key,
                        status: next_status,
                        amount_sats: verified_amount,
                    })
                }
                RawSdkOutcome::SdkErr(sdk_err) if is_sdk_payment_not_found(&sdk_err) => {
                    // Confirmed NotFound AFTER sdk.sync_wallet() succeeded -> clean crash-before-broadcast recovery!
                    let recovered = {
                        let mut guard = self.state.lock().map_err(|_| {
                            DomainError::new(
                                ErrorCode::KeystoreUnavailable,
                                MODULE_BOUNDARY,
                                &canonical_key,
                            )
                        })?;
                        let fallback_ts = guard
                            .idempotency_store
                            .lookup(&canonical_key)
                            .map(|r| r.updated_at_unix.saturating_add(1))
                            .unwrap_or(1);
                        let rec = guard
                            .idempotency_store
                            .recover_not_found_after_sync(&canonical_key, fallback_ts);
                        (rec, guard.idempotency_store.clone())
                    };
                    if let Some(receipt) = recovered.0 {
                        let _ = self.persist_idempotency_snapshot(&recovered.1, &canonical_key);
                        Ok(receipt)
                    } else {
                        Err(DomainError::new(
                            ErrorCode::WalletInvoiceMalformed,
                            MODULE_BOUNDARY,
                            &canonical_key,
                        )
                        .with_detail("payment not found in Spark wallet after full sync"))
                    }
                }
                RawSdkOutcome::SdkErr(sdk_err) => Err(sanitize_sdk_error(&sdk_err, &canonical_key)),
                RawSdkOutcome::BoundaryErr(err) => Err(err),
            }
        }
    }
}

#[cfg(feature = "live-spark-sdk")]
pub use core_ports::LiveSparkBalanceSnapshot;
#[cfg(feature = "live-spark-sdk")]
pub use sdk_bridge::{
    build_bitcoin_only_spark_config, extract_payment_counterparty_and_memo,
    extract_prepare_fee_and_rail, map_sdk_payment_status, reject_non_bitcoin_payment,
    reject_non_bitcoin_prepare_response, verify_prepare_rail_and_amount,
    verify_settled_payment_integrity, LiveSparkWalletAdapter,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use bech32::{Bech32, ByteIterExt, Fe32, Fe32IterExt, Hrp};

    fn make_valid_regtest_bolt11(hrp_str: &str) -> String {
        let hrp = Hrp::parse(hrp_str).unwrap();
        let mut data_fe5: Vec<Fe32> = Vec::with_capacity(27);
        data_fe5.push(Fe32::P);
        data_fe5.extend([0x42u8; 16].into_iter().bytes_to_fes());
        data_fe5
            .into_iter()
            .with_checksum::<Bech32>(&hrp)
            .chars()
            .collect()
    }

    fn make_valid_regtest_bech32_p2wpkh() -> String {
        bech32::segwit::encode(bech32::hrp::BCRT, bech32::segwit::VERSION_0, &[0x11u8; 20])
            .unwrap()
    }

    fn make_valid_mainnet_bech32_p2wpkh() -> String {
        bech32::segwit::encode(bech32::hrp::BC, bech32::segwit::VERSION_0, &[0x11u8; 20]).unwrap()
    }

    #[test]
    fn feature_flags_and_network_conversion_enforce_staging_regtest_lock() {
        assert_eq!(is_live_spark_sdk_enabled(), cfg!(feature = "live-spark-sdk"));
        assert_eq!(
            is_live_spark_mainnet_enabled(),
            cfg!(feature = "live-spark-mainnet")
        );

        assert_eq!(
            LiveSparkNetwork::try_from(BitcoinNetwork::Regtest).unwrap(),
            LiveSparkNetwork::Regtest
        );
        assert_eq!(
            LiveSparkNetwork::try_from(BitcoinNetwork::Testnet)
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );
        assert_eq!(
            LiveSparkNetwork::try_from(BitcoinNetwork::Signet)
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );

        #[cfg(not(feature = "live-spark-mainnet"))]
        assert_eq!(
            LiveSparkNetwork::try_from(BitcoinNetwork::Mainnet)
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );
        #[cfg(feature = "live-spark-mainnet")]
        assert_eq!(
            LiveSparkNetwork::try_from(BitcoinNetwork::Mainnet).unwrap(),
            LiveSparkNetwork::Mainnet
        );
    }

    #[test]
    fn live_spark_config_redacts_api_key_and_validates_storage_dir_and_network_policy() {
        let cfg_with_key = LiveSparkConfig::new(
            LiveSparkNetwork::Regtest,
            Some(Zeroizing::new("synthetic-test-key-never-log-me".to_string())),
            PathBuf::from("/var/lib/pca-wallet/spark-regtest"),
        );
        let dbg = format!("{cfg_with_key:?}");
        assert!(dbg.contains("<REDACTED_SECRET>"));
        assert!(!dbg.contains("synthetic-test-key-never-log-me"));
        cfg_with_key.validate("t-cfg-ok").unwrap();

        // Regtest allows api_key: None (CR-P3-07 FOSS / Staging parity).
        let cfg_no_key = LiveSparkConfig::new(
            LiveSparkNetwork::Regtest,
            None,
            PathBuf::from("/var/lib/pca/wallet"),
        );
        assert!(format!("{cfg_no_key:?}").contains("api_key: None"));
        cfg_no_key.validate("t-cfg-regtest-nokey").unwrap();

        // Valid Windows absolute app-private directory also passes on all platforms.
        let cfg_win_abs = LiveSparkConfig::new(
            LiveSparkNetwork::Regtest,
            None,
            PathBuf::from("C:/Users/example/AppData/Local/pca-wallet"),
        );
        cfg_win_abs.validate("t-cfg-win-abs").unwrap();

        // Reject empty, relative, whitespace-padded, traversal (`..`), and shared/external temp directories.
        for bad_dir in [
            "",
            "   ",
            " /var/lib/pca/wallet",
            "./spark",
            "spark-relative",
            "C:relative/pca",
            "/var/lib/pca/../escape",
            "C:\\tmp\\..\\escape",
            "/tmp",
            "/tmp/pca-wallet",
            "//tmp/pca",
            "/var/tmp/pca-wallet",
            "/private/tmp/pca-wallet",
            "/private/var/tmp/pca-wallet",
            "/dev/shm/pca",
            "/sdcard/pca",
            "/storage/emulated/0/pca",
            "/mnt/sdcard/pca",
            "C:\\Windows\\Temp\\pca",
            "C:\\Temp\\pca",
            "C:\\tmp\\pca",
        ] {
            let bad = LiveSparkConfig::new(LiveSparkNetwork::Regtest, None, PathBuf::from(bad_dir));
            assert_eq!(
                bad.validate("t-cfg-bad-dir").unwrap_err().code,
                ErrorCode::KeystoreUnavailable,
                "expected KeystoreUnavailable for storage_dir={bad_dir:?}"
            );
        }

        // Mainnet without API key fails closed with exact CR-P3-07 message.
        #[cfg(feature = "live-spark-mainnet")]
        {
            let main_no_key = LiveSparkConfig::new(
                LiveSparkNetwork::Mainnet,
                None,
                PathBuf::from("/var/lib/pca-wallet/spark-mainnet"),
            );
            let err = main_no_key.validate("t-cfg-main-nokey").unwrap_err();
            assert_eq!(err.code, ErrorCode::WalletSspUnreachable);
            assert_eq!(
                err.safe_detail.as_deref(),
                Some("Breez runtime API key not configured; use NWC or supply API key")
            );
        }
    }

    #[test]
    fn regtest_target_validation_accepts_regtest_and_rejects_mainnet_testnet_and_dust() {
        let reg_l1 = make_valid_regtest_bech32_p2wpkh();
        let main_l1 = make_valid_mainnet_bech32_p2wpkh();
        let reg_inv = make_valid_regtest_bolt11("lnbcrt10000n");
        let main_inv = make_valid_regtest_bolt11("lnbc10000n");
        let reg_spark = "sparkrt1pgss8u24594d9087x234567890abcdef";

        // Valid Regtest targets
        assert_eq!(
            validate_live_spark_target(LiveSparkNetwork::Regtest, &reg_l1, 546, "t-reg-l1")
                .unwrap()
                .kind,
            LiveSparkTargetKind::BitcoinL1
        );
        assert_eq!(
            validate_live_spark_target(LiveSparkNetwork::Regtest, &reg_inv, 1_000, "t-reg-inv")
                .unwrap()
                .kind,
            LiveSparkTargetKind::Bolt11
        );
        assert_eq!(
            validate_live_spark_target(LiveSparkNetwork::Regtest, reg_spark, 1_000, "t-reg-sp")
                .unwrap()
                .kind,
            LiveSparkTargetKind::SparkAddress
        );

        // Dust floor (< 546 sats) rejected on Regtest L1
        assert_eq!(
            validate_live_spark_target(LiveSparkNetwork::Regtest, &reg_l1, 545, "t-reg-dust")
                .unwrap_err()
                .code,
            ErrorCode::WalletOnchainDustBelowMin
        );

        // Regtest BOLT11 amount mismatch rejected
        assert_eq!(
            validate_live_spark_target(LiveSparkNetwork::Regtest, &reg_inv, 2_000, "t-reg-mis")
                .unwrap_err()
                .code,
            ErrorCode::WalletPaymentTargetMismatch
        );

        // Cross-network Mainnet & Testnet targets hard-rejected on Regtest
        assert_eq!(
            validate_live_spark_target(LiveSparkNetwork::Regtest, &main_l1, 1_000, "t-cross-l1")
                .unwrap_err()
                .code,
            ErrorCode::WalletOnchainAddressInvalid
        );
        assert_eq!(
            validate_live_spark_target(
                LiveSparkNetwork::Regtest,
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                1_000,
                "t-cross-b58"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletOnchainAddressInvalid
        );
        assert_eq!(
            validate_live_spark_target(LiveSparkNetwork::Regtest, &main_inv, 1_000, "t-cross-inv")
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );
        assert_eq!(
            validate_live_spark_target(
                LiveSparkNetwork::Regtest,
                "spark1pgss8u24594d9087x234567890abcdef",
                1_000,
                "t-cross-sp"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletInvoiceMalformed
        );
        assert_eq!(
            validate_live_spark_target(
                LiveSparkNetwork::Regtest,
                "sparks1pgss8u24594d9087x234567890abcdef",
                1_000,
                "t-cross-sig"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletInvoiceMalformed
        );
        assert_eq!(
            validate_live_spark_target(
                LiveSparkNetwork::Regtest,
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                1_000,
                "t-cross-tb1"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletOnchainAddressInvalid
        );
        assert_eq!(
            validate_live_spark_target(
                LiveSparkNetwork::Regtest,
                "http://pay.example.org/lnurl",
                1_000,
                "t-http"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletPlaintextHttpLnurlBlocked
        );
    }

    #[test]
    fn received_bolt11_prefix_validation_enforces_active_network() {
        assert_eq!(
            validate_received_bolt11_prefix(
                LiveSparkNetwork::Regtest,
                "lnbcrt1000n1testinvoice",
                "t-rcv-reg-ok"
            )
            .unwrap(),
            "lnbcrt1000n1testinvoice"
        );
        assert_eq!(
            validate_received_bolt11_prefix(
                LiveSparkNetwork::Regtest,
                "LNBCRT1000N1TESTINVOICE",
                "t-rcv-reg-upper"
            )
            .unwrap(),
            "LNBCRT1000N1TESTINVOICE"
        );
        for bad_reg in ["", "   ", "lnbc1000n1mainnet", "lntb1000n1testnet", "sparkrt1abc"] {
            assert_eq!(
                validate_received_bolt11_prefix(LiveSparkNetwork::Regtest, bad_reg, "t-rcv-reg-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed,
                "expected WalletInvoiceMalformed for regtest invoice={bad_reg:?}"
            );
        }

        #[cfg(feature = "live-spark-mainnet")]
        {
            assert_eq!(
                validate_received_bolt11_prefix(
                    LiveSparkNetwork::Mainnet,
                    "lnbc1000n1mainnetinvoice",
                    "t-rcv-main-ok"
                )
                .unwrap(),
                "lnbc1000n1mainnetinvoice"
            );
            for bad_main in ["", "lnbcrt1000n1regtest", "lntb1000n1testnet", "spark1abc"] {
                assert_eq!(
                    validate_received_bolt11_prefix(
                        LiveSparkNetwork::Mainnet,
                        bad_main,
                        "t-rcv-main-bad"
                    )
                    .unwrap_err()
                    .code,
                    ErrorCode::WalletInvoiceMalformed,
                    "expected WalletInvoiceMalformed for mainnet invoice={bad_main:?}"
                );
            }
        }
    }

    #[test]
    fn deterministic_uuid_v5_and_atomic_reservation_rollback_and_reconcile_guards_work() {
        let u1 = derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "idem-order-42");
        let u2 = derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "idem-order-42");
        let u3 = derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "idem-order-43");
        let u_shop = derive_payment_idempotency_uuid_v5(ProfileSlot::Shop, "idem-order-42");
        assert_eq!(u1, u2);
        assert_ne!(u1, u3);
        assert_ne!(u1, u_shop);
        assert_eq!(u1.len(), 36);
        assert_eq!(&u1[14..15], "5"); // RFC 4122 version 5 nibble
        assert!(matches!(&u1[19..20], "8" | "9" | "a" | "b")); // RFC 4122 variant 1

        let reg_spark = "sparkrt1pgss8u24594d9087x234567890abcdef";
        let mut guards =
            LiveSparkGuardState::new(ProfileSlot::Personal, WalletBackupState::LockedUnbacked);

        // Decision A2 blocks Receive, Send, and Reconcile while LockedUnbacked
        assert_eq!(
            guards
                .preflight_receive(1_000, 1_700_000_000, "t-a2-rcv")
                .unwrap_err()
                .code,
            ErrorCode::WalletBackupRequired
        );
        assert_eq!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k1",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_000
                )
                .unwrap_err()
                .code,
            ErrorCode::WalletBackupRequired
        );
        assert_eq!(
            guards.prepare_reconcile("k1").unwrap_err().code,
            ErrorCode::WalletBackupRequired
        );

        // Activate backup -> missing Spend PIN token still blocked
        guards.backup_state = WalletBackupState::Active;
        guards
            .preflight_receive(1_000, 1_700_000_000, "t-a2-rcv-ok")
            .unwrap();
        assert_eq!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k1",
                    reg_spark,
                    1_000,
                    None,
                    1_700_000_000
                )
                .unwrap_err()
                .code,
            ErrorCode::PinLockedCooldown
        );

        // 1. Atomic in-flight reservation (`SEC-P5S3B-01`): immediately inserts PendingVerification
        let outcome = guards
            .reserve_send(
                LiveSparkNetwork::Regtest,
                "k1",
                reg_spark,
                1_000,
                Some("pin-ok"),
                1_700_000_000,
            )
            .unwrap();
        let PreflightSendOutcome::Proceed {
            canonical_key,
            payment_uuid,
            ..
        } = outcome
        else {
            panic!("expected Proceed");
        };
        assert_eq!(
            payment_uuid,
            derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "k1")
        );
        assert_eq!(
            guards.idempotency_store.lookup("k1").unwrap().status,
            PersistedIdempotencyStatus::PendingVerification
        );

        // Concurrent same-key caller immediately observes Replay(PendingVerification) without double-send
        let replay = guards
            .reserve_send(
                LiveSparkNetwork::Regtest,
                "k1",
                reg_spark,
                1_000,
                Some("pin-ok"),
                1_700_000_005,
            )
            .unwrap();
        assert_eq!(
            replay,
            PreflightSendOutcome::Replay(core_ports::PaymentReceipt {
                idempotency_key: "k1".to_string(),
                status: PaymentStatus::PendingVerification,
                amount_sats: 1_000,
            })
        );

        // Concurrent distinct-key caller with same target+amount while in-flight is blocked (NEG-07)
        assert_eq!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k-race",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_005
                )
                .unwrap_err()
                .code,
            ErrorCode::WalletDuplicatePaymentGuard
        );

        // 2. Pre-broadcast rollback removes reservation cleanly so retry succeeds
        guards.rollback_pre_broadcast(&canonical_key);
        assert!(guards.idempotency_store.lookup("k1").is_none());
        assert!(matches!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k1",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_006
                )
                .unwrap(),
            PreflightSendOutcome::Proceed { .. }
        ));

        // 3. Definite pre-broadcast rejection marks Failed (DefinitelyFailed), rejects failed-key reuse,
        //    and does NOT trip 120s duplicate guard for a fresh key
        let err_insuff = guards
            .finalize_send_err(
                "k1",
                1_000,
                1_700_000_007,
                DomainError::new(ErrorCode::WalletInsufficientBalance, MODULE_BOUNDARY, "k1"),
            )
            .unwrap_err();
        assert_eq!(err_insuff.code, ErrorCode::WalletInsufficientBalance);
        assert_eq!(
            guards.idempotency_store.lookup("k1").unwrap().status,
            PersistedIdempotencyStatus::Failed
        );
        assert_eq!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k1",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_008
                )
                .unwrap_err()
                .code,
            ErrorCode::WalletDuplicatePaymentGuard
        );

        // Distinct key can safely retry after a Failed attempt
        assert!(matches!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k-ambig",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_010
                )
                .unwrap(),
            PreflightSendOutcome::Proceed { .. }
        ));

        // 4. Ambiguous transport/timeout error retains PendingVerification and returns Ok(PendingVerification) (`NEG-07`)
        let pending_receipt = guards
            .finalize_send_err(
                "k-ambig",
                1_000,
                1_700_000_011,
                DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, "k-ambig"),
            )
            .unwrap();
        assert_eq!(pending_receipt.status, PaymentStatus::PendingVerification);
        assert_eq!(pending_receipt.amount_sats, 1_000);

        // Distinct key within 120s of PendingVerification fails closed (NEG-07)
        assert_eq!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k-dup",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_130
                )
                .unwrap_err()
                .code,
            ErrorCode::WalletDuplicatePaymentGuard
        );

        // Transition PendingVerification -> Settled via finalize_send_ok
        let settled_receipt = guards.finalize_send_ok(
            "k-ambig",
            "sdk-pay-99".to_string(),
            1_000,
            PaymentStatus::Settled,
            1_700_000_012,
        );
        assert_eq!(settled_receipt.status, PaymentStatus::Settled);
        assert_eq!(
            guards.prepare_reconcile("k-ambig").unwrap(),
            ("k-ambig".to_string(), "sdk-pay-99".to_string(), Some(1_000))
        );

        // At 121s after Settled, distinct key passes cleanly
        assert!(matches!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k-after-window",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_131
                )
                .unwrap(),
            PreflightSendOutcome::Proceed { .. }
        ));

        // 5. Crash/restart reconciliation fallback derives deterministic UUID v5 for unknown key (`NEG-07`)
        assert_eq!(
            guards.prepare_reconcile("k-crashed-restart").unwrap(),
            (
                "k-crashed-restart".to_string(),
                derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "k-crashed-restart"),
                None
            )
        );
        guards.hydrate_reconciled(
            "k-crashed-restart",
            derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "k-crashed-restart"),
            2_500,
            PaymentStatus::Settled,
            1_700_000_200,
        );
        assert_eq!(
            guards.prepare_reconcile("k-crashed-restart").unwrap(),
            (
                "k-crashed-restart".to_string(),
                derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "k-crashed-restart"),
                Some(2_500)
            )
        );

        // 6. Session wipe zeroizes volatile state and fails closed on all subsequent calls
        guards.wipe();
        assert!(guards.idempotency_store.entries.is_empty());
        assert_eq!(guards.backup_state, WalletBackupState::LockedUnbacked);
        assert_eq!(
            guards
                .preflight_receive(1_000, 1_700_000_300, "t-wiped-rcv")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );
        assert_eq!(
            guards
                .reserve_send(
                    LiveSparkNetwork::Regtest,
                    "k-wiped",
                    reg_spark,
                    1_000,
                    Some("pin-ok"),
                    1_700_000_300
                )
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );
        assert_eq!(
            guards.prepare_reconcile("k-ambig").unwrap_err().code,
            ErrorCode::KeystoreUnavailable
        );
    }

    #[test]
    fn sec_fc_08_validate_spark_lnurl_domain_matrix_accepts_getkijiji_and_bans_breez_tips_and_reserved() {
        // Accepted cases
        assert_eq!(validate_optional_spark_lnurl_domain(None, "t-none").unwrap(), None);
        assert_eq!(
            validate_optional_spark_lnurl_domain(Some("   "), "t-empty").unwrap(),
            None
        );
        assert_eq!(
            validate_optional_spark_lnurl_domain(Some("getkijiji.com"), "t-kijiji").unwrap(),
            Some("getkijiji.com".to_string())
        );
        assert_eq!(
            validate_optional_spark_lnurl_domain(Some("  GETKIJIJI.COM  "), "t-case").unwrap(),
            Some("getkijiji.com".to_string())
        );
        assert_eq!(
            validate_spark_lnurl_domain("pay.bitcoinbabies.org", "t-modeb").unwrap(),
            "pay.bitcoinbabies.org"
        );

        // Rejected cases -> strictly WalletLnurlSsrfBlocked
        for bad in [
            "breez.tips",
            "BREEZ.TIPS",
            "sub.breez.tips",
            "example.com",
            "sub.example.com",
            "example.net",
            "sub.example.net",
            "example.org",
            "sub.example.org",
            "foo.example",
            "foo.test",
            "bar.invalid",
            "getkijiji.com.",
            "get\\kijiji.com",
            "127.0.0.1",
            "[::1]",
            "xn--bcher-kva.example",
            "xn--bcher-kva.de",
            "getkijiji.com:443",
            "https://getkijiji.com",
            "getkijiji.com/path",
            "user@getkijiji.com",
            "localhost",
            "relay.local",
            "relay.internal",
            "hidden.onion",
        ] {
            assert_eq!(
                validate_spark_lnurl_domain(bad, "t-bad-dom").unwrap_err().code,
                ErrorCode::WalletLnurlSsrfBlocked,
                "expected WalletLnurlSsrfBlocked for domain={bad:?}"
            );
            let bad_cfg = LiveSparkConfig::new(
                LiveSparkNetwork::Regtest,
                None,
                PathBuf::from("/var/lib/pca/wallet"),
            )
            .with_lnurl_domain(Some(bad.to_string()));
            assert_eq!(
                bad_cfg.validate("t-cfg-bad-dom").unwrap_err().code,
                ErrorCode::WalletLnurlSsrfBlocked,
                "expected config.validate fail for domain={bad:?}"
            );
        }
    }

    #[test]
    fn sec_fc_06_fee_helpers_and_evaluate_payment_fee_guard_enforce_caps_and_l1_dust_exit() {
        assert_eq!(default_max_fee_sats(100), 25);
        assert_eq!(default_max_fee_sats(1_000), 25);
        assert_eq!(default_max_fee_sats(1_250), 25);
        assert_eq!(default_max_fee_sats(1_251), 26); // ceil(1251*2/100) = ceil(25.02) = 26
        assert_eq!(default_max_fee_sats(5_000), 100);

        assert_eq!(compute_fee_ratio_bps(5_000, 18), 36);
        assert_eq!(compute_fee_ratio_bps(1_000, 200), 2_000);
        assert_eq!(compute_fee_ratio_bps(1_000, 201), 2_010);
        assert_eq!(compute_fee_ratio_bps(1_001, 201), 2_008);
        assert_eq!(chunk_l1_address_4("bc1q0123456789"), vec!["bc1q", "0123", "4567", "89"]);

        // OnChainL1 with max_fee_sats: None fails closed with WalletFeeExceedsCap
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::OnchainL1,
                5_000,
                300,
                50_000,
                None,
                true,
                "t-l1-none"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletFeeExceedsCap
        );

        // amount + fee > available -> WalletInsufficientBalance
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::Lightning,
                1_000,
                20,
                1_010,
                Some(25),
                false,
                "t-insuff"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletInsufficientBalance
        );

        // OnChainL1: amount + max_fee_sats > available -> WalletInsufficientBalance
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::OnchainL1,
                5_000,
                200,
                5_300,
                Some(400),
                false,
                "t-l1-cap-insuff"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletInsufficientBalance
        );

        // OnChainL1 > 20% fee ratio without confirm -> WalletDustExitWarning
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::OnchainL1,
                1_000,
                250,
                50_000,
                Some(300),
                false,
                "t-l1-ratio"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletDustExitWarning
        );

        // OnChainL1: amount=550, fee=100, avail=700 (18.18% <= 20%, avail >= 646) passes cleanly
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::OnchainL1,
                550,
                100,
                700,
                Some(120),
                false,
                "t-l1-safe-below-20"
            )
            .unwrap(),
            120
        );
        // OnChainL1: amount=546, fee=110 (20.15% > 20%), avail=700 without confirm -> WalletDustExitWarning
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::OnchainL1,
                546,
                110,
                700,
                Some(120),
                false,
                "t-l1-dust-bal"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletDustExitWarning
        );

        // Confirmed L1 dust exit passes when re-prepared fee <= cap
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::OnchainL1,
                1_000,
                250,
                50_000,
                Some(300),
                true,
                "t-l1-ok"
            )
            .unwrap(),
            300
        );

        // TOCTOU fee spike above approved ceiling -> WalletFeeExceedsCap
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::OnchainL1,
                1_000,
                350,
                50_000,
                Some(300),
                true,
                "t-l1-spike"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletFeeExceedsCap
        );

        // Lightning default cap rejects fee > default_max_fee_sats(1_000) == 25
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::Lightning,
                1_000,
                26,
                50_000,
                None,
                false,
                "t-ln-cap"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletFeeExceedsCap
        );
        assert_eq!(
            evaluate_payment_fee_guard(
                PaymentQuoteRail::Lightning,
                1_000,
                25,
                50_000,
                None,
                false,
                "t-ln-ok"
            )
            .unwrap(),
            25
        );
    }

    #[test]
    fn sec_fc_02_payment_idempotency_store_persistence_saturation_eviction_and_not_found_recovery() {
        use std::sync::Mutex;

        struct MockPersistence {
            fail_puts: Mutex<bool>,
            data: Mutex<std::collections::BTreeMap<(String, String), Vec<u8>>>,
        }
        impl LocalPersistencePort for MockPersistence {
            fn put(&self, ns: &str, key: &str, value: Vec<u8>) -> Result<(), DomainError> {
                if *self.fail_puts.lock().unwrap() {
                    return Err(DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "mock-persist",
                        "put",
                    ));
                }
                self.data
                    .lock()
                    .unwrap()
                    .insert((ns.to_string(), key.to_string()), value);
                Ok(())
            }
            fn get(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
                Ok(self
                    .data
                    .lock()
                    .unwrap()
                    .get(&(ns.to_string(), key.to_string()))
                    .cloned())
            }
            fn delete(&self, ns: &str, key: &str) -> Result<(), DomainError> {
                self.data
                    .lock()
                    .unwrap()
                    .remove(&(ns.to_string(), key.to_string()));
                Ok(())
            }
            fn list_keys(&self, ns: &str) -> Result<Vec<String>, DomainError> {
                Ok(self
                    .data
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|(n, _)| n == ns)
                    .map(|(_, k)| k.clone())
                    .collect())
            }
            fn wipe_namespace(&self, ns: &str) -> Result<(), DomainError> {
                self.data.lock().unwrap().retain(|(n, _), _| n != ns);
                Ok(())
            }
        }

        let db = MockPersistence {
            fail_puts: Mutex::new(false),
            data: Mutex::new(std::collections::BTreeMap::new()),
        };

        let target_a = sha256_target_hex("sparkrt1aaaaaaaaaaaaaaaaaaaa");
        let target_b = sha256_target_hex("sparkrt1bbbbbbbbbbbbbbbbbbbb");
        let mut store = PaymentIdempotencyStore::new(ProfileSlot::Personal);

        // Stage + persist write-ahead
        assert!(matches!(
            store
                .stage_pending("k-wa-1", &target_a, 1_000, 25, 1_700_000_000, "t1")
                .unwrap(),
            IdempotencyStageOutcome::Staged { .. }
        ));
        assert_eq!(store.pending_reserved_sats(), 1_025);
        store.save_to_persistence(&db, "app_state", "t-save").unwrap();

        // Simulate cold restart: hydrate from SQLite
        let mut hydrated = PaymentIdempotencyStore::load_from_persistence(
            ProfileSlot::Personal,
            &db,
            "app_state",
            "t-load",
        )
        .unwrap();
        assert_eq!(hydrated.pending_reserved_sats(), 1_025);

        // Replay target/amount mismatch -> WalletPaymentTargetMismatch
        assert_eq!(
            hydrated
                .stage_pending("k-wa-1", &target_b, 1_000, 25, 1_700_000_005, "t-mis")
                .unwrap_err()
                .code,
            ErrorCode::WalletPaymentTargetMismatch
        );

        // Cold-restart 120s duplicate guard blocks distinct key with same target+amount
        assert_eq!(
            hydrated
                .stage_pending("k-dup-cold", &target_a, 1_000, 25, 1_700_000_060, "t-dup")
                .unwrap_err()
                .code,
            ErrorCode::WalletDuplicatePaymentGuard
        );

        // Write-ahead persistence failure triggers rollback cleanly
        *db.fail_puts.lock().unwrap() = true;
        assert!(matches!(
            hydrated
                .stage_pending("k-wa-fail", &target_b, 500, 25, 1_700_000_061, "t-f")
                .unwrap(),
            IdempotencyStageOutcome::Staged { .. }
        ));
        assert_eq!(
            hydrated
                .save_to_persistence(&db, "app_state", "t-f")
                .unwrap_err()
                .code,
            ErrorCode::KeystoreUnavailable
        );
        hydrated.rollback_staged("k-wa-fail");
        assert!(hydrated.lookup("k-wa-fail").is_none());
        *db.fail_puts.lock().unwrap() = false;

        // Crash-before-broadcast NotFound recovery transitions PendingVerification -> Failed
        let rec = hydrated
            .recover_not_found_after_sync("k-wa-1", 1_700_000_070)
            .unwrap();
        assert_eq!(rec.status, PaymentStatus::DefinitelyFailed);
        assert_eq!(hydrated.pending_reserved_sats(), 0);
        // Reusing a failed key is rejected with WalletDuplicatePaymentGuard
        assert_eq!(
            hydrated
                .stage_pending("k-wa-1", &target_a, 1_000, 25, 1_700_000_071, "t-reuse-fail")
                .unwrap_err()
                .code,
            ErrorCode::WalletDuplicatePaymentGuard
        );

        // Saturation test: 128 PendingVerification entries fail closed with WalletPendingVerification
        let mut full = PaymentIdempotencyStore::new(ProfileSlot::Shop);
        for i in 0..MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT {
            let t_hash = sha256_target_hex(&format!("sparkrt1target{i:04}"));
            full.stage_pending(
                &format!("k-pend-{i}"),
                &t_hash,
                100 + i as u64,
                25,
                1_700_001_000 + i as i64,
                "t-sat",
            )
            .unwrap();
        }
        assert_eq!(full.entries.len(), MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT);
        let t_extra = sha256_target_hex("sparkrt1target_extra");
        assert_eq!(
            full.stage_pending("k-overflow", &t_extra, 999, 25, 1_700_002_000, "t-ovf")
                .unwrap_err()
                .code,
            ErrorCode::WalletPendingVerification
        );

        // Settling one entry allows terminal oldest-first eviction while preserving all 127 PendingVerification!
        full.mark_status(
            "k-pend-5",
            None,
            None,
            PersistedIdempotencyStatus::Settled,
            1_700_001_500,
        );
        assert!(matches!(
            full.stage_pending("k-overflow", &t_extra, 999, 25, 1_700_002_001, "t-evict")
                .unwrap(),
            IdempotencyStageOutcome::Staged { .. }
        ));
        assert_eq!(full.entries.len(), MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT);
        assert!(full.lookup("k-pend-5").is_none());
        assert!(full.lookup("k-pend-0").is_some());
        assert!(full.lookup("k-overflow").is_some());
    }

    #[cfg(feature = "live-spark-sdk")]
    mod live_sdk_unit_tests {
        use super::*;

        #[test]
        fn build_bitcoin_only_spark_config_locks_all_7_sovereignty_fields_on_regtest() {
            let cfg = LiveSparkConfig::new(
                LiveSparkNetwork::Regtest,
                None,
                PathBuf::from("/var/lib/pca-wallet/spark-regtest"),
            );
            let sdk_cfg = build_bitcoin_only_spark_config(&cfg, "t-sdk-cfg").unwrap();

            assert_eq!(sdk_cfg.network, breez_sdk_spark::Network::Regtest);
            assert!(sdk_cfg.api_key.is_none());
            assert!(sdk_cfg.lnurl_domain.is_none());
            assert!(sdk_cfg.stable_balance_config.is_none());
            assert!(sdk_cfg.cross_chain_config.is_none());
            assert!(!sdk_cfg.token_optimization_config.auto_enabled);
            assert!(!sdk_cfg.use_default_external_input_parsers);
            assert!(sdk_cfg.external_input_parsers.is_none());
            assert!(sdk_cfg.real_time_sync_server_url.is_none());
            assert!(sdk_cfg.exit_chain_auto_fetch_enabled);
            assert!(sdk_cfg.prefer_spark_over_lightning);
        }

        #[test]
        fn reject_non_bitcoin_prepare_response_and_payment_block_tokens_and_conversions() {
            // 1. Clean Bitcoin SparkAddress prepare response passes
            let clean_prepare = breez_sdk_spark::PrepareSendPaymentResponse {
                payment_method: breez_sdk_spark::SendPaymentMethod::SparkAddress {
                    address: "sparkrt1pgss8u24594d9087x234567890abcdef".to_string(),
                    fee: 0,
                    token_identifier: None,
                },
                amount: 1_000,
                token_identifier: None,
                conversion_estimate: None,
                fee_policy: breez_sdk_spark::FeePolicy::FeesExcluded,
            };
            reject_non_bitcoin_prepare_response(&clean_prepare, "t-prep-ok").unwrap();

            // 2. Top-level token_identifier rejected
            let mut bad_tok_top = clean_prepare.clone();
            bad_tok_top.token_identifier = Some("btkn1usdbexample".to_string());
            assert_eq!(
                reject_non_bitcoin_prepare_response(&bad_tok_top, "t-prep-tok1")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            // 3. Method-level token_identifier rejected
            let bad_tok_method = breez_sdk_spark::PrepareSendPaymentResponse {
                payment_method: breez_sdk_spark::SendPaymentMethod::SparkAddress {
                    address: "sparkrt1pgss8u24594d9087x234567890abcdef".to_string(),
                    fee: 0,
                    token_identifier: Some("btkn1usdbexample".to_string()),
                },
                amount: 1_000,
                token_identifier: None,
                conversion_estimate: None,
                fee_policy: breez_sdk_spark::FeePolicy::FeesExcluded,
            };
            assert_eq!(
                reject_non_bitcoin_prepare_response(&bad_tok_method, "t-prep-tok2")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            // 4. Non-None conversion_estimate rejected
            let mut bad_conv = clean_prepare;
            bad_conv.conversion_estimate = Some(breez_sdk_spark::ConversionEstimate {
                options: breez_sdk_spark::ConversionOptions {
                    conversion_type: breez_sdk_spark::ConversionType::FromBitcoin,
                    max_slippage_bps: Some(10),
                    completion_timeout_secs: Some(30),
                },
                amount_in: 1_000,
                amount_out: 1_000,
                fee: 5,
                amount_adjustment: None,
            });
            assert_eq!(
                reject_non_bitcoin_prepare_response(&bad_conv, "t-prep-conv")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            // 5. Clean Bitcoin Payment passes; Token, Unknown, conversion_details, and AMM child fail closed
            let clean_payment = breez_sdk_spark::Payment {
                id: derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "k-btc-1"),
                payment_type: breez_sdk_spark::PaymentType::Send,
                status: breez_sdk_spark::PaymentStatus::Completed,
                amount: 1_000,
                fees: 0,
                timestamp: 1_700_000_000,
                method: breez_sdk_spark::PaymentMethod::Spark,
                details: Some(breez_sdk_spark::PaymentDetails::Spark {
                    invoice_details: None,
                    htlc_details: None,
                    conversion_info: None,
                }),
                conversion_details: None,
            };
            reject_non_bitcoin_payment(&clean_payment, "t-pay-ok").unwrap();
            assert_eq!(
                map_sdk_payment_status(clean_payment.status),
                PaymentStatus::Settled
            );
            assert_eq!(
                map_sdk_payment_status(breez_sdk_spark::PaymentStatus::Pending),
                PaymentStatus::PendingVerification
            );
            assert_eq!(
                map_sdk_payment_status(breez_sdk_spark::PaymentStatus::Failed),
                PaymentStatus::DefinitelyFailed
            );

            let mut tok_method_pay = clean_payment.clone();
            tok_method_pay.method = breez_sdk_spark::PaymentMethod::Token;
            assert_eq!(
                reject_non_bitcoin_payment(&tok_method_pay, "t-pay-tok")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            let mut unknown_method_pay = clean_payment.clone();
            unknown_method_pay.method = breez_sdk_spark::PaymentMethod::Unknown;
            assert_eq!(
                reject_non_bitcoin_payment(&unknown_method_pay, "t-pay-unk")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            let mut conv_details_pay = clean_payment.clone();
            conv_details_pay.conversion_details = Some(breez_sdk_spark::ConversionDetails {
                status: breez_sdk_spark::ConversionStatus::Completed,
                conversions: Vec::new(),
            });
            assert_eq!(
                reject_non_bitcoin_payment(&conv_details_pay, "t-pay-conv")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            let mut amm_child_pay = clean_payment.clone();
            amm_child_pay.details = Some(breez_sdk_spark::PaymentDetails::Spark {
                invoice_details: None,
                htlc_details: None,
                conversion_info: Some(breez_sdk_spark::ConversionInfo::Amm {
                    pool_id: "pool-1".to_string(),
                    conversion_id: "conv-1".to_string(),
                    status: breez_sdk_spark::ConversionStatus::Completed,
                    fee: Some(5),
                    purpose: None,
                    amount_adjustment: None,
                    degradation: None,
                }),
            });
            assert!(amm_child_pay.is_conversion_child());
            assert_eq!(
                reject_non_bitcoin_payment(&amm_child_pay, "t-pay-amm")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            let mut tok_details_pay = clean_payment;
            tok_details_pay.details = Some(breez_sdk_spark::PaymentDetails::Token {
                metadata: breez_sdk_spark::PaymentTokenMetadata {
                    identifier: "btkn1usdb".to_string(),
                    issuer_public_key: "02".repeat(33),
                    name: "USD".to_string(),
                    ticker: "USDB".to_string(),
                    decimals: 6,
                    max_supply: 1_000_000,
                    is_freezable: false,
                },
                tx_hash: "ab".repeat(32),
                tx_type: breez_sdk_spark::TokenTransactionType::Transfer,
                invoice_details: None,
                conversion_info: None,
            });
            assert_eq!(
                reject_non_bitcoin_payment(&tok_details_pay, "t-pay-tokdet")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );
        }

        #[cfg(feature = "live-spark-mainnet")]
        #[test]
        fn build_bitcoin_only_spark_config_pins_mainnet_getkijiji_domain_and_locks_all_6_fields() {
            let cfg = LiveSparkConfig::new(
                LiveSparkNetwork::Mainnet,
                Some(Zeroizing::new("synthetic-mainnet-key".to_string())),
                PathBuf::from("/var/lib/pca/wallet-mainnet"),
            );
            let sdk_cfg = build_bitcoin_only_spark_config(&cfg, "t-sdk-main-cfg").unwrap();

            assert_eq!(sdk_cfg.network, breez_sdk_spark::Network::Mainnet);
            assert_eq!(sdk_cfg.api_key.as_deref(), Some("synthetic-mainnet-key"));
            assert_eq!(sdk_cfg.lnurl_domain.as_deref(), Some("getkijiji.com"));
            assert!(sdk_cfg.stable_balance_config.is_none());
            assert!(sdk_cfg.cross_chain_config.is_none());
            assert!(!sdk_cfg.token_optimization_config.auto_enabled);
            assert!(!sdk_cfg.use_default_external_input_parsers);
            assert!(sdk_cfg.external_input_parsers.is_none());
            assert!(sdk_cfg.real_time_sync_server_url.is_none());
            assert!(sdk_cfg.prefer_spark_over_lightning);
        }

        #[test]
        fn extract_prepare_fee_and_rail_prefers_spark_transfer_fee_on_bolt11_when_present() {
            let make_bolt11_prepare = |spark_fee: Option<u64>, ln_fee: u64| {
                breez_sdk_spark::PrepareSendPaymentResponse {
                    payment_method: breez_sdk_spark::SendPaymentMethod::Bolt11Invoice {
                        invoice_details: breez_sdk_spark::Bolt11InvoiceDetails {
                            amount_msat: Some(1_000_000),
                            description: None,
                            description_hash: None,
                            expiry: 3_600,
                            invoice: breez_sdk_spark::Bolt11Invoice {
                                bolt11: "lnbcrt10000n1test".to_string(),
                                source: breez_sdk_spark::PaymentRequestSource::default(),
                            },
                            min_final_cltv_expiry_delta: 40,
                            network: breez_sdk_spark::BitcoinNetwork::Regtest,
                            payee_pubkey: "02".repeat(33),
                            payment_hash: "aa".repeat(32),
                            payment_secret: "bb".repeat(32),
                            routing_hints: Vec::new(),
                            timestamp: 1_700_000_000,
                        },
                        spark_transfer_fee_sats: spark_fee,
                        lightning_fee_sats: ln_fee,
                    },
                    amount: 1_000,
                    token_identifier: None,
                    conversion_estimate: None,
                    fee_policy: breez_sdk_spark::FeePolicy::FeesExcluded,
                }
            };

            let spark_routed = make_bolt11_prepare(Some(0), 15);
            assert_eq!(
                extract_prepare_fee_and_rail(&spark_routed, "t-bolt11-spark").unwrap(),
                (PaymentQuoteRail::Spark, 0, false)
            );

            let ln_routed = make_bolt11_prepare(None, 15);
            assert_eq!(
                extract_prepare_fee_and_rail(&ln_routed, "t-bolt11-ln").unwrap(),
                (PaymentQuoteRail::Lightning, 15, true)
            );
        }

        #[test]
        fn verify_prepare_rail_and_amount_enforces_rail_parity_and_exact_sats() {
            let spark_prepare = breez_sdk_spark::PrepareSendPaymentResponse {
                payment_method: breez_sdk_spark::SendPaymentMethod::SparkAddress {
                    address: "sparkrt1pgss8u24594d9087x234567890abcdef".to_string(),
                    fee: 0,
                    token_identifier: None,
                },
                amount: 1_000,
                token_identifier: None,
                conversion_estimate: None,
                fee_policy: breez_sdk_spark::FeePolicy::FeesExcluded,
            };
            verify_prepare_rail_and_amount(
                LiveSparkTargetKind::SparkAddress,
                1_000,
                &spark_prepare,
                "t-rail-sp-ok",
            )
            .unwrap();
            assert_eq!(
                verify_prepare_rail_and_amount(
                    LiveSparkTargetKind::BitcoinL1,
                    1_000,
                    &spark_prepare,
                    "t-rail-sp-mismatch"
                )
                .unwrap_err()
                .code,
                ErrorCode::WalletInvoiceMalformed
            );
            assert_eq!(
                verify_prepare_rail_and_amount(
                    LiveSparkTargetKind::SparkAddress,
                    999,
                    &spark_prepare,
                    "t-rail-amt-mismatch"
                )
                .unwrap_err()
                .code,
                ErrorCode::WalletInvoiceMalformed
            );

            let l1_prepare = breez_sdk_spark::PrepareSendPaymentResponse {
                payment_method: breez_sdk_spark::SendPaymentMethod::BitcoinAddress {
                    address: breez_sdk_spark::BitcoinAddressDetails {
                        address: make_valid_regtest_bech32_p2wpkh(),
                        network: breez_sdk_spark::BitcoinNetwork::Regtest,
                        source: breez_sdk_spark::PaymentRequestSource::default(),
                    },
                    fee_quote: breez_sdk_spark::SendOnchainFeeQuote {
                        id: "quote-1".to_string(),
                        expires_at: 1_700_000_999,
                        speed_fast: breez_sdk_spark::SendOnchainSpeedFeeQuote {
                            user_fee_sat: 100,
                            l1_broadcast_fee_sat: 100,
                        },
                        speed_medium: breez_sdk_spark::SendOnchainSpeedFeeQuote {
                            user_fee_sat: 50,
                            l1_broadcast_fee_sat: 50,
                        },
                        speed_slow: breez_sdk_spark::SendOnchainSpeedFeeQuote {
                            user_fee_sat: 20,
                            l1_broadcast_fee_sat: 20,
                        },
                        is_estimate: false,
                    },
                },
                amount: 2_000,
                token_identifier: None,
                conversion_estimate: None,
                fee_policy: breez_sdk_spark::FeePolicy::FeesExcluded,
            };
            verify_prepare_rail_and_amount(
                LiveSparkTargetKind::BitcoinL1,
                2_000,
                &l1_prepare,
                "t-rail-l1-ok",
            )
            .unwrap();
            assert_eq!(
                verify_prepare_rail_and_amount(
                    LiveSparkTargetKind::Bolt11,
                    2_000,
                    &l1_prepare,
                    "t-rail-l1-mismatch"
                )
                .unwrap_err()
                .code,
                ErrorCode::WalletInvoiceMalformed
            );

            let bolt11_prepare = breez_sdk_spark::PrepareSendPaymentResponse {
                payment_method: breez_sdk_spark::SendPaymentMethod::Bolt11Invoice {
                    invoice_details: breez_sdk_spark::Bolt11InvoiceDetails {
                        amount_msat: Some(1_000_000),
                        description: None,
                        description_hash: None,
                        expiry: 3_600,
                        invoice: breez_sdk_spark::Bolt11Invoice {
                            bolt11: "lnbcrt10000n1test".to_string(),
                            source: breez_sdk_spark::PaymentRequestSource::default(),
                        },
                        min_final_cltv_expiry_delta: 40,
                        network: breez_sdk_spark::BitcoinNetwork::Regtest,
                        payee_pubkey: "02".repeat(33),
                        payment_hash: "aa".repeat(32),
                        payment_secret: "bb".repeat(32),
                        routing_hints: Vec::new(),
                        timestamp: 1_700_000_000,
                    },
                    spark_transfer_fee_sats: None,
                    lightning_fee_sats: 10,
                },
                amount: 1_000,
                token_identifier: None,
                conversion_estimate: None,
                fee_policy: breez_sdk_spark::FeePolicy::FeesExcluded,
            };
            verify_prepare_rail_and_amount(
                LiveSparkTargetKind::Bolt11,
                1_000,
                &bolt11_prepare,
                "t-rail-ln-ok",
            )
            .unwrap();
            assert_eq!(
                verify_prepare_rail_and_amount(
                    LiveSparkTargetKind::SparkAddress,
                    1_000,
                    &bolt11_prepare,
                    "t-rail-ln-mismatch"
                )
                .unwrap_err()
                .code,
                ErrorCode::WalletInvoiceMalformed
            );
        }

        #[test]
        fn verify_settled_payment_integrity_rejects_overflow_zero_mismatch_and_receive_type() {
            let base = breez_sdk_spark::Payment {
                id: derive_payment_idempotency_uuid_v5(ProfileSlot::Personal, "k-integrity"),
                payment_type: breez_sdk_spark::PaymentType::Send,
                status: breez_sdk_spark::PaymentStatus::Completed,
                amount: 1_500,
                fees: 0,
                timestamp: 1_700_000_000,
                method: breez_sdk_spark::PaymentMethod::Spark,
                details: Some(breez_sdk_spark::PaymentDetails::Spark {
                    invoice_details: None,
                    htlc_details: None,
                    conversion_info: None,
                }),
                conversion_details: None,
            };
            assert_eq!(
                verify_settled_payment_integrity(&base, Some(1_500), "t-int-ok").unwrap(),
                1_500
            );
            assert_eq!(
                verify_settled_payment_integrity(&base, None, "t-int-reconcile").unwrap(),
                1_500
            );

            // u128 overflow past u64::MAX
            let mut overflow_pay = base.clone();
            overflow_pay.amount = u128::from(u64::MAX) + 1;
            assert_eq!(
                verify_settled_payment_integrity(&overflow_pay, None, "t-int-u128")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            // Zero sats
            let mut zero_pay = base.clone();
            zero_pay.amount = 0;
            assert_eq!(
                verify_settled_payment_integrity(&zero_pay, None, "t-int-zero")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            // Exceeds MAX_INVOICE_SATS
            let mut huge_pay = base.clone();
            huge_pay.amount = u128::from(MAX_INVOICE_SATS) + 1;
            assert_eq!(
                verify_settled_payment_integrity(&huge_pay, None, "t-int-max")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            // Amount mismatch against tracked request
            assert_eq!(
                verify_settled_payment_integrity(&base, Some(1_501), "t-int-mismatch")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );

            // Inbound Receive payment rejected on outbound Send verification/reconciliation
            let mut receive_pay = base;
            receive_pay.payment_type = breez_sdk_spark::PaymentType::Receive;
            assert_eq!(
                verify_settled_payment_integrity(&receive_pay, Some(1_500), "t-int-recv")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed
            );
        }

        #[tokio::test]
        async fn background_shutdown_runtime_and_failing_connect_do_not_panic_in_async_context() {
            // CR-P5S3B-01: Dropping an owned multi-thread Tokio runtime inside an active Tokio
            // runtime must call shutdown_background() and never panic.
            let rt = sdk_bridge::BackgroundShutdownRuntime::new("t-async-rt-drop").unwrap();
            drop(rt);

            let bad_dir_cfg = LiveSparkConfig::new(
                LiveSparkNetwork::Regtest,
                None,
                PathBuf::from("/tmp/forbidden-in-async"),
            );
            let bad_dir_err = LiveSparkWalletAdapter::connect(
                bad_dir_cfg,
                Zeroizing::new("synthetic test words".to_string()),
                WalletBackupState::Active,
                "t-async-bad-dir",
            )
            .unwrap_err();
            assert_eq!(bad_dir_err.code, ErrorCode::KeystoreUnavailable);

            let empty_mnemonic_cfg = LiveSparkConfig::new(
                LiveSparkNetwork::Regtest,
                None,
                PathBuf::from("/var/lib/pca/wallet"),
            );
            let empty_err = LiveSparkWalletAdapter::connect(
                empty_mnemonic_cfg,
                Zeroizing::new(String::new()),
                WalletBackupState::Active,
                "t-async-empty-mnemonic",
            )
            .unwrap_err();
            assert_eq!(empty_err.code, ErrorCode::KeystoreUnavailable);
        }

        #[test]
        fn gc5_05_run_on_owned_runtime_raw_works_on_plain_non_tokio_sync_thread() {
            // Must execute on a plain synchronous OS thread (identical to Flutter C-ABI FFI)
            // with NO ambient Tokio reactor!
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "test must run outside any ambient Tokio runtime"
            );
            let rt = sdk_bridge::BackgroundShutdownRuntime::new("t-gc5-sync-rt").unwrap();

            // 1. Immediate Ok returns cleanly without panicking.
            let ok_res = sdk_bridge::run_on_owned_runtime_raw(
                &rt,
                async { Ok::<u64, breez_sdk_spark::SdkError>(42) },
                "t-gc5-sync-ok",
            );
            assert!(matches!(ok_res, sdk_bridge::RawSdkOutcome::Ok(42)));

            // 2. Immediate SdkError propagates cleanly without panicking.
            let err_res = sdk_bridge::run_on_owned_runtime_raw(
                &rt,
                async {
                    Err::<u64, breez_sdk_spark::SdkError>(breez_sdk_spark::SdkError::InvalidInput(
                        "synthetic-sync-err".to_string(),
                    ))
                },
                "t-gc5-sync-err",
            );
            assert!(matches!(
                err_res,
                sdk_bridge::RawSdkOutcome::SdkErr(breez_sdk_spark::SdkError::InvalidInput(_))
            ));

            // 3. Bounded timeout executes inside `rt.block_on(async move { ... })` without
            //    panicking and fails closed with `WalletSspUnreachable`.
            let timeout_res = sdk_bridge::run_on_owned_runtime_raw_with_timeout(
                &rt,
                async {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    Ok::<u64, breez_sdk_spark::SdkError>(99)
                },
                std::time::Duration::from_millis(25),
                "t-gc5-sync-timeout",
            );
            assert!(matches!(
                timeout_res,
                sdk_bridge::RawSdkOutcome::BoundaryErr(ref err)
                    if err.code == ErrorCode::WalletSspUnreachable
            ));
        }

        #[test]
        fn sprint_m4_extract_payment_counterparty_and_memo_covers_lnurl_zap_spark_and_withdraw() {
            use core_protocol_engine::nip57::encode_deterministic_bolt11_for_nip57_for_network;

            let sender_pk = "a".repeat(64);
            let own_pk = "b".repeat(64);
            let other_pk = "c".repeat(64);
            let lnurl_srv_pk = "d".repeat(64);
            let valid_sig = "e".repeat(128);
            let forged_sig = "f".repeat(128);

            let make_test_envelope = |pubkey: &str,
                                      kind: u16,
                                      tags: Vec<Vec<String>>,
                                      content: &str,
                                      sig: &str| {
                let created_at = 1_767_200_000i64;
                let serialized =
                    serde_json::json!([0, pubkey, created_at, kind, tags, content]).to_string();
                let id = hex::encode(Sha256::digest(serialized.as_bytes()));
                NostrEventEnvelope {
                    id,
                    pubkey: pubkey.to_string(),
                    created_at,
                    kind,
                    tags,
                    content: content.to_string(),
                    sig: sig.to_string(),
                }
            };
            // Deterministic verifier checking canonical NIP-01 id SHA-256 + expected signature token
            // (real k256 BIP-340 Schnorr verification is tested end-to-end in `app-runtime`!).
            let verify_test_sig = |ev: &NostrEventEnvelope| -> bool {
                let serialized = serde_json::json!([
                    0,
                    ev.pubkey,
                    ev.created_at,
                    ev.kind,
                    ev.tags,
                    ev.content
                ])
                .to_string();
                let expected_id = hex::encode(Sha256::digest(serialized.as_bytes()));
                ev.id == expected_id && ev.sig == valid_sig
            };

            let make_bolt11_for_json = |json_str: &str| -> String {
                let desc_hash: [u8; 32] = Sha256::digest(json_str.as_bytes()).into();
                encode_deterministic_bolt11_for_nip57_for_network(
                    BitcoinNetwork::Regtest,
                    Some(2_100_000),
                    1_767_200_000,
                    3_600,
                    &[0x11u8; 32],
                    &desc_hash,
                    &[0x22u8; 65],
                )
            };

            let make_payment = |details: Option<breez_sdk_spark::PaymentDetails>| {
                breez_sdk_spark::Payment {
                    id: "pay-m4-1".to_string(),
                    payment_type: breez_sdk_spark::PaymentType::Receive,
                    status: breez_sdk_spark::PaymentStatus::Completed,
                    amount: 2_100,
                    fees: 0,
                    timestamp: 1_767_200_000,
                    method: breez_sdk_spark::PaymentMethod::Lightning,
                    details,
                    conversion_details: None,
                }
            };
            let dummy_htlc = breez_sdk_spark::SparkHtlcDetails {
                payment_hash: "11".repeat(32),
                preimage: None,
                expiry_time: 1_767_203_600,
                status: breez_sdk_spark::SparkHtlcStatus::PreimageShared,
            };

            // 1. Outgoing LNURL Pay with ln_address + comment (with BiDi, control, `<`/`>` stripped!)
            let lnurl_out = make_payment(Some(breez_sdk_spark::PaymentDetails::Lightning {
                description: Some("Kijiji payment".to_string()),
                invoice: "lnbcrt1test".to_string(),
                destination_pubkey: "02".repeat(33),
                htlc_details: dummy_htlc.clone(),
                lnurl_pay_info: Some(breez_sdk_spark::LnurlPayInfo {
                    ln_address: Some("Alice@GetKijiji.com".to_string()),
                    comment: Some("Fresh \u{202E}<b>produce</b>\n  today!".to_string()),
                    domain: Some("getkijiji.com".to_string()),
                    metadata: None,
                    processed_success_action: None,
                    raw_success_action: None,
                }),
                lnurl_withdraw_info: None,
                lnurl_receive_metadata: None,
                conversion_info: None,
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &lnurl_out,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (
                    Some("alice@getkijiji.com".to_string()),
                    None,
                    Some("Fresh bproduce/b today!".to_string()),
                )
            );

            // 2. Outgoing LNURL Pay falling back to domain + metadata text/plain
            let lnurl_domain_fallback =
                make_payment(Some(breez_sdk_spark::PaymentDetails::Lightning {
                    description: Some("{\"raw\":\"json\"}".to_string()),
                    invoice: "lnbcrt1test".to_string(),
                    destination_pubkey: "02".repeat(33),
                    htlc_details: dummy_htlc.clone(),
                    lnurl_pay_info: Some(breez_sdk_spark::LnurlPayInfo {
                        ln_address: None,
                        comment: None,
                        domain: Some("shop.coop-town.org".to_string()),
                        metadata: Some(
                            serde_json::json!([["text/plain", "Coffee & Pastry"]]).to_string(),
                        ),
                        processed_success_action: None,
                        raw_success_action: None,
                    }),
                    lnurl_withdraw_info: None,
                    lnurl_receive_metadata: None,
                    conversion_info: None,
                }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &lnurl_domain_fallback,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (
                    Some("shop.coop-town.org".to_string()),
                    None,
                    Some("Coffee & Pastry".to_string()),
                )
            );

            // 3. Valid Incoming NIP-57 Zap Request (verified kind:9734 + p-tag + BOLT11 h-tag)
            let valid_zap_req = make_test_envelope(
                &sender_pk,
                9734,
                vec![vec!["p".to_string(), own_pk.clone()]],
                "Great community post!",
                &valid_sig,
            );
            let zap_req_json = serde_json::to_string(&valid_zap_req).unwrap();
            let valid_bolt11 = make_bolt11_for_json(&zap_req_json);
            let zap_in = make_payment(Some(breez_sdk_spark::PaymentDetails::Lightning {
                description: Some("{\"kind\":9734}".to_string()),
                invoice: valid_bolt11.clone(),
                destination_pubkey: "02".repeat(33),
                htlc_details: dummy_htlc.clone(),
                lnurl_pay_info: None,
                lnurl_withdraw_info: None,
                lnurl_receive_metadata: Some(breez_sdk_spark::LnurlReceiveMetadata {
                    nostr_zap_request: Some(zap_req_json.clone()),
                    nostr_zap_receipt: None,
                    sender_comment: None,
                    lightning_address: Some("member1@getkijiji.com".to_string()),
                }),
                conversion_info: None,
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &zap_in,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (
                    None,
                    Some(sender_pk.clone()),
                    Some("Great community post!".to_string()),
                )
            );

            // 4. Valid Incoming Zap Receipt fallback (kind:9735 wrapping verified 9734) + sender_comment priority
            let valid_zap_rcpt = make_test_envelope(
                &lnurl_srv_pk,
                9735,
                vec![
                    vec!["p".to_string(), own_pk.clone()],
                    vec!["bolt11".to_string(), valid_bolt11.clone()],
                    vec!["description".to_string(), zap_req_json.clone()],
                ],
                "",
                &valid_sig,
            );
            let zap_rcpt_json = serde_json::to_string(&valid_zap_rcpt).unwrap();
            let zap_rcpt_in = make_payment(Some(breez_sdk_spark::PaymentDetails::Lightning {
                description: Some("Kijiji".to_string()),
                invoice: valid_bolt11.clone(),
                destination_pubkey: "02".repeat(33),
                htlc_details: dummy_htlc.clone(),
                lnurl_pay_info: None,
                lnurl_withdraw_info: None,
                lnurl_receive_metadata: Some(breez_sdk_spark::LnurlReceiveMetadata {
                    nostr_zap_request: None,
                    nostr_zap_receipt: Some(zap_rcpt_json),
                    sender_comment: Some("From neighbor Alex".to_string()),
                    lightning_address: None,
                }),
                conversion_info: None,
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &zap_rcpt_in,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (
                    None,
                    Some(sender_pk.clone()),
                    Some("From neighbor Alex".to_string()),
                )
            );

            // 5. SEC-SM-01 fail-closed checks: forged sig / wrong p-tag / wrong BOLT11 h-tag ->
            //    counterparty_pubkey == None & zap content stripped (while separate sender_comment stays unauthenticated)!
            let forged_zap = make_test_envelope(
                &sender_pk,
                9734,
                vec![vec!["p".to_string(), own_pk.clone()]],
                "Spoofed admin message",
                &forged_sig,
            );
            let forged_json = serde_json::to_string(&forged_zap).unwrap();
            let forged_inv = make_bolt11_for_json(&forged_json);
            let forged_in = make_payment(Some(breez_sdk_spark::PaymentDetails::Lightning {
                description: Some("{\"kind\":9734}".to_string()),
                invoice: forged_inv,
                destination_pubkey: "02".repeat(33),
                htlc_details: dummy_htlc.clone(),
                lnurl_pay_info: None,
                lnurl_withdraw_info: None,
                lnurl_receive_metadata: Some(breez_sdk_spark::LnurlReceiveMetadata {
                    nostr_zap_request: Some(forged_json),
                    nostr_zap_receipt: None,
                    sender_comment: Some("Plain LNURL note".to_string()),
                    lightning_address: None,
                }),
                conversion_info: None,
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &forged_in,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (None, None, Some("Plain LNURL note".to_string()))
            );

            // Cross-recipient replay (`p` != own_pk) rejected even with valid sig + matching h-tag!
            let wrong_recipient_in = make_payment(Some(breez_sdk_spark::PaymentDetails::Lightning {
                description: None,
                invoice: valid_bolt11,
                destination_pubkey: "02".repeat(33),
                htlc_details: dummy_htlc.clone(),
                lnurl_pay_info: None,
                lnurl_withdraw_info: None,
                lnurl_receive_metadata: Some(breez_sdk_spark::LnurlReceiveMetadata {
                    nostr_zap_request: Some(zap_req_json.clone()),
                    nostr_zap_receipt: None,
                    sender_comment: None,
                    lightning_address: None,
                }),
                conversion_info: None,
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &wrong_recipient_in,
                    &other_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (None, None, None)
            );

            // BOLT11 lacking `h` tag rejected even with valid sig + matching `p` tag!
            let no_h_inv = make_valid_regtest_bolt11("lnbcrt21u");
            let no_h_in = make_payment(Some(breez_sdk_spark::PaymentDetails::Lightning {
                description: None,
                invoice: no_h_inv,
                destination_pubkey: "02".repeat(33),
                htlc_details: dummy_htlc,
                lnurl_pay_info: None,
                lnurl_withdraw_info: None,
                lnurl_receive_metadata: Some(breez_sdk_spark::LnurlReceiveMetadata {
                    nostr_zap_request: Some(zap_req_json),
                    nostr_zap_receipt: None,
                    sender_comment: None,
                    lightning_address: None,
                }),
                conversion_info: None,
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &no_h_in,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (None, None, None)
            );

            // 6. Spark invoice description memo
            let spark_inv = make_payment(Some(breez_sdk_spark::PaymentDetails::Spark {
                invoice_details: Some(breez_sdk_spark::SparkInvoicePaymentDetails {
                    description: Some("  Table #4   lunch ".to_string()),
                    invoice: "spark1test".to_string(),
                }),
                htlc_details: None,
                conversion_info: None,
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &spark_inv,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (None, None, Some("Table #4 lunch".to_string()))
            );

            // 7. On-chain Withdraw destination address
            let l1_addr = make_valid_regtest_bech32_p2wpkh();
            let withdraw = make_payment(Some(breez_sdk_spark::PaymentDetails::Withdraw {
                tx_id: "cc".repeat(32),
                vout: 0,
                destination_address: l1_addr.clone(),
            }));
            assert_eq!(
                extract_payment_counterparty_and_memo(
                    &withdraw,
                    &own_pk,
                    BitcoinNetwork::Regtest,
                    &verify_test_sig,
                ),
                (Some(l1_addr), None, None)
            );
        }
    }

    #[test]
    fn sprint_m4_memo_sanitization_and_nip57_zap_extraction_handles_bidi_json_and_fallback() {
        use core_protocol_engine::nip57::encode_deterministic_bolt11_for_nip57_for_network;

        // BiDi, control chars, and `<`/`>` angle brackets stripped; whitespace collapsed; 140-char cap enforced
        assert_eq!(
            sanitize_payment_memo("  Hello\u{202E}\u{200F}\t\nWorld\u{0007}!  ").as_deref(),
            Some("Hello World!")
        );
        let stripped_html = sanitize_payment_memo("<script>hi</script>").unwrap();
        assert!(!stripped_html.contains('<') && !stripped_html.contains('>'));
        assert!(sanitize_payment_memo("<<<>>>").is_none());
        assert_eq!(
            sanitize_payment_memo("One   two\tthree").as_deref(),
            Some("One two three")
        );
        let long_in = "x".repeat(200);
        assert_eq!(
            sanitize_payment_memo(&long_in).unwrap().chars().count(),
            MAX_PAYMENT_MEMO_CHARS
        );
        // Raw JSON & boilerplate rejected
        assert!(sanitize_payment_memo("{\"kind\":9734}").is_none());
        assert!(sanitize_payment_memo("[[\"text/plain\",\"hi\"]]").is_none());
        assert!(sanitize_payment_memo("Kijiji").is_none());
        assert!(sanitize_payment_memo("kijiji payment").is_none());
        assert!(sanitize_payment_memo("   ").is_none());

        // SEC-SM-01: Cryptographically bound NIP-57 kind:9734 + kind:9735 verification matrix
        let sender_pk = "b".repeat(64);
        let own_pk = "c".repeat(64);
        let other_pk = "d".repeat(64);
        let srv_pk = "a".repeat(64);
        let good_sig = "1".repeat(128);
        let bad_sig = "2".repeat(128);
        let make_ev = |pk: &str, kind: u16, tags: Vec<Vec<String>>, content: &str, sig: &str| {
            let created_at = 1_767_200_000i64;
            let ser = serde_json::json!([0, pk, created_at, kind, tags, content]).to_string();
            let id = hex::encode(Sha256::digest(ser.as_bytes()));
            NostrEventEnvelope {
                id,
                pubkey: pk.to_string(),
                created_at,
                kind,
                tags,
                content: content.to_string(),
                sig: sig.to_string(),
            }
        };
        let verify_sig = |ev: &NostrEventEnvelope| -> bool {
            let ser = serde_json::json!([
                0,
                ev.pubkey,
                ev.created_at,
                ev.kind,
                ev.tags,
                ev.content
            ])
            .to_string();
            hex::encode(Sha256::digest(ser.as_bytes())) == ev.id && ev.sig == good_sig
        };
        let make_inv = |net: BitcoinNetwork, raw_json: &str| {
            let h: [u8; 32] = Sha256::digest(raw_json.as_bytes()).into();
            encode_deterministic_bolt11_for_nip57_for_network(
                net,
                Some(1_000_000),
                1_767_200_000,
                3_600,
                &[0x33u8; 32],
                &h,
                &[0x44u8; 65],
            )
        };

        // (a) Valid signed kind:9734 with matching p-tag and matching BOLT11 h-tag -> accepted
        let req_ev = make_ev(
            &sender_pk,
            9734,
            vec![vec!["p".to_string(), own_pk.clone()]],
            "Sats for \u{202E}<coffee>",
            &good_sig,
        );
        let req_json = serde_json::to_string(&req_ev).unwrap();
        let inv = make_inv(BitcoinNetwork::Regtest, &req_json);
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &req_json,
                &own_pk,
                &inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (Some(sender_pk.clone()), Some("Sats for coffee".to_string()))
        );

        // (b) Valid kind:9735 receipt wrapping valid signed kind:9734 -> accepted
        let rcpt_ev = make_ev(
            &srv_pk,
            9735,
            vec![
                vec!["p".to_string(), own_pk.clone()],
                vec!["bolt11".to_string(), inv.clone()],
                vec!["description".to_string(), req_json.clone()],
            ],
            "",
            &good_sig,
        );
        let rcpt_json = serde_json::to_string(&rcpt_ev).unwrap();
        assert_eq!(
            extract_nip57_from_zap_receipt(
                &rcpt_json,
                &own_pk,
                &inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (Some(sender_pk.clone()), Some("Sats for coffee".to_string()))
        );

        // (c) Forged sig or tampered content -> rejected
        let mut tampered = req_ev.clone();
        tampered.content = "Tampered".to_string();
        let tampered_json = serde_json::to_string(&tampered).unwrap();
        let tampered_inv = make_inv(BitcoinNetwork::Regtest, &tampered_json);
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &tampered_json,
                &own_pk,
                &tampered_inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (None, None)
        );
        let bad_sig_ev = make_ev(
            &sender_pk,
            9734,
            vec![vec!["p".to_string(), own_pk.clone()]],
            "Forged",
            &bad_sig,
        );
        let bad_sig_json = serde_json::to_string(&bad_sig_ev).unwrap();
        let bad_sig_inv = make_inv(BitcoinNetwork::Regtest, &bad_sig_json);
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &bad_sig_json,
                &own_pk,
                &bad_sig_inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (None, None)
        );

        // (d) Wrong inner kind != 9734 OR wrong outer kind != 9735 -> rejected
        let wrong_inner = make_ev(
            &sender_pk,
            1,
            vec![vec!["p".to_string(), own_pk.clone()]],
            "not a zap",
            &good_sig,
        );
        let wrong_inner_json = serde_json::to_string(&wrong_inner).unwrap();
        let wrong_inner_inv = make_inv(BitcoinNetwork::Regtest, &wrong_inner_json);
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &wrong_inner_json,
                &own_pk,
                &wrong_inner_inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (None, None)
        );
        let wrong_outer = make_ev(
            &srv_pk,
            1,
            vec![vec!["description".to_string(), req_json.clone()]],
            "",
            &good_sig,
        );
        let wrong_outer_json = serde_json::to_string(&wrong_outer).unwrap();
        assert_eq!(
            extract_nip57_from_zap_receipt(
                &wrong_outer_json,
                &own_pk,
                &inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (None, None)
        );

        // (e) Valid 9734 replayed to a different `own_slot_pubkey_hex64` -> rejected
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &req_json,
                &other_pk,
                &inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (None, None)
        );

        // (f) BOLT11 with mismatched `h`-tag, missing `h`-tag, or wrong network -> rejected
        let wrong_h_inv = make_inv(BitcoinNetwork::Regtest, "{\"different\":true}");
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &req_json,
                &own_pk,
                &wrong_h_inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (None, None)
        );
        let no_h_inv = make_valid_regtest_bolt11("lnbcrt10u");
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &req_json,
                &own_pk,
                &no_h_inv,
                BitcoinNetwork::Regtest,
                &verify_sig,
            ),
            (None, None)
        );
        assert_eq!(
            extract_nip57_zap_sender_and_content(
                &req_json,
                &own_pk,
                &inv,
                BitcoinNetwork::Mainnet,
                &verify_sig,
            ),
            (None, None)
        );

        // Address sanitization rejects whitespace and >128 chars
        assert!(sanitize_counterparty_address("bad addr").is_none());
        assert!(sanitize_counterparty_address(&"a".repeat(129)).is_none());
        assert_eq!(
            sanitize_counterparty_address("  bc1qtest  ").as_deref(),
            Some("bc1qtest")
        );
    }
}
