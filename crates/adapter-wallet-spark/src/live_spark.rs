//! Tier-1 Opt-In Bitcoin-Only `breez-sdk-spark` `0.29.0` Adapter (`crates/adapter-wallet-spark/src/live_spark.rs`).
//!
//! Governed by `ADR-0003` §4.1 #2 Addendum (`2026-12-15`, Option B-1) and `ARCH-P5S3-001` Part B:
//! - Sole module in the entire workspace permitted to import `breez_sdk_spark` (strictly behind
//!   `#[cfg(feature = "live-spark-sdk")]`; `default = []` compiles zero Spark SDK crates).
//! - Staging builds (`--features live-spark-sdk`) hard-lock `Network::Regtest` (`0` real Mainnet sats);
//!   `Network::Mainnet` is compile-time gated behind opt-in `live-spark-mainnet`.
//! - Runtime `PCA_BREEZ_API_KEY` hygiene (`CR-P3-07`): zero committed keys, redacted `fmt::Debug`,
//!   `Zeroizing<String>` memory hygiene, `None` allowed on Regtest, fail-closed on Mainnet when unset.
//! - Hard-locks all 7 Bitcoin-only / sovereignty `breez_sdk_spark::Config` fields and enforces strict
//!   Bitcoin-only allowlist guards on prepare responses and settled payments at the `WalletPaymentPort` boundary.

use crate::{
    base58_digit, decode_base58check_25, is_uniform_ascii_case, parse_bolt11_hrp_amount_sats,
    Bolt11Bech32, MAX_BOLT11_LEN,
};
#[cfg(any(test, feature = "live-spark-sdk"))]
use crate::{validate_idempotency_key, MAX_INVOICE_SATS};
use bech32::primitives::decode::CheckedHrpstring;
#[cfg(any(test, feature = "live-spark-sdk"))]
use core_protocol_engine::commerce::require_wallet_backup_active;
use core_protocol_engine::commerce::{validate_l1_address_network, validate_lnurl_endpoint_https};
use core_types::{BitcoinNetwork, DomainError, ErrorCode, L1_DUST_MIN_SATS};
#[cfg(any(test, feature = "live-spark-sdk"))]
use core_types::{PaymentStatus, WalletBackupState, PAYMENT_DUPLICATE_WINDOW_SECONDS};
use sha2::{Digest, Sha256};
#[cfg(any(test, feature = "live-spark-sdk"))]
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, PathBuf};
#[cfg(any(test, feature = "live-spark-sdk"))]
use zeroize::Zeroize;
use zeroize::Zeroizing;

const MODULE_BOUNDARY: &str = "adapter-wallet-spark::live_spark";

/// Runtime environment variable carrying an optional Breez Spark API key (`CR-P3-07`).
/// Never committed to Git; allowed to be unset on `Regtest`, required on `Mainnet`.
pub const ENV_BREEZ_API_KEY: &str = "PCA_BREEZ_API_KEY";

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

/// Runtime configuration for [`LiveSparkWalletAdapter`] (`CR-P3-07`, `ARCH-P5S3-001` §7.2).
/// - `api_key` is stored in `Zeroizing<String>` and unconditionally redacted in `fmt::Debug`.
/// - `storage_dir` must be a non-empty app-private directory without `..` traversal or `/tmp`.
#[derive(Clone)]
pub struct LiveSparkConfig {
    pub network: LiveSparkNetwork,
    pub api_key: Option<Zeroizing<String>>,
    pub storage_dir: PathBuf,
}

impl fmt::Debug for LiveSparkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = self.api_key.as_ref().map(|_| "<REDACTED_SECRET>");
        f.debug_struct("LiveSparkConfig")
            .field("network", &self.network)
            .field("api_key", &redacted)
            .field("storage_dir", &self.storage_dir)
            .finish()
    }
}

impl LiveSparkConfig {
    /// Constructs a [`LiveSparkConfig`], trimming `api_key` and treating empty strings as `None`.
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
        Self {
            network,
            api_key: normalized_key,
            storage_dir,
        }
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

/// Derives a deterministic canonical RFC 4122 UUID v5 string (`8-4-4-4-12` lowercase hex) from an
/// application `idempotency_key` strictly via workspace `sha2` (zero extra crate dependencies).
#[must_use]
pub fn derive_payment_idempotency_uuid_v5(idempotency_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(UUID_V5_SPARK_NAMESPACE);
    hasher.update(b"pca:spark:payment:v1:");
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

#[cfg(any(test, feature = "live-spark-sdk"))]
#[derive(Debug, Clone)]
struct LivePaymentRecord {
    idempotency_key: String,
    payment_id: String,
    canonical_target: String,
    amount_sats: u64,
    status: PaymentStatus,
    created_at_unix: i64,
}

#[cfg(any(test, feature = "live-spark-sdk"))]
impl LivePaymentRecord {
    fn receipt(&self) -> core_ports::PaymentReceipt {
        core_ports::PaymentReceipt {
            idempotency_key: self.idempotency_key.clone(),
            status: self.status,
            amount_sats: self.amount_sats,
        }
    }

    fn zeroize_fields(&mut self) {
        self.idempotency_key.zeroize();
        self.payment_id.zeroize();
        self.canonical_target.zeroize();
        self.amount_sats = 0;
        self.created_at_unix = 0;
    }
}

#[cfg(feature = "live-spark-sdk")]
const MAX_SEEN_ZAP_PAYMENT_IDS: usize = 1_024;

#[cfg(any(test, feature = "live-spark-sdk"))]
struct LiveSparkGuardState {
    backup_state: WalletBackupState,
    wiped: bool,
    payments_by_key: BTreeMap<String, LivePaymentRecord>,
    seen_zap_payment_ids: Vec<String>,
}

#[cfg(any(test, feature = "live-spark-sdk"))]
impl LiveSparkGuardState {
    fn new(backup_state: WalletBackupState) -> Self {
        Self {
            backup_state,
            wiped: false,
            payments_by_key: BTreeMap::new(),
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

    /// Performs preflight validation, replay/duplicate guards, and atomically inserts an in-flight
    /// `PendingVerification` reservation before releasing the guard lock (`SEC-P5S3B-01`, `NEG-07`).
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

        // 1. Idempotent replay on identical idempotency_key (fail closed on mismatched target/amount).
        if let Some(existing) = self.payments_by_key.get(key) {
            if existing.canonical_target != validated.canonical_target
                || existing.amount_sats != amount_sats
            {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    MODULE_BOUNDARY,
                    key,
                )
                .with_detail("idempotency_key reused with mismatched target or amount"));
            }
            return Ok(PreflightSendOutcome::Replay(existing.receipt()));
        }

        // 2. 120s duplicate-payment guard (`NEG-07`) across distinct idempotency keys for active/settled sends.
        for rec in self.payments_by_key.values() {
            if rec.canonical_target == validated.canonical_target
                && rec.amount_sats == amount_sats
                && matches!(
                    rec.status,
                    PaymentStatus::Settled | PaymentStatus::PendingVerification
                )
            {
                let elapsed = now_unix.saturating_sub(rec.created_at_unix);
                if elapsed < 0 || (elapsed as u64) <= PAYMENT_DUPLICATE_WINDOW_SECONDS {
                    return Err(DomainError::new(
                        ErrorCode::WalletDuplicatePaymentGuard,
                        MODULE_BOUNDARY,
                        key,
                    )
                    .with_detail(
                        "identical target and amount sent within 120s duplicate guard window",
                    ));
                }
            }
        }

        // 3. Atomically reserve in-flight payment while lock is held (eliminates concurrent double-spend race).
        let canonical_key = key.to_string();
        let payment_uuid = derive_payment_idempotency_uuid_v5(key);
        self.payments_by_key.insert(
            canonical_key.clone(),
            LivePaymentRecord {
                idempotency_key: canonical_key.clone(),
                payment_id: payment_uuid.clone(),
                canonical_target: validated.canonical_target.clone(),
                amount_sats,
                status: PaymentStatus::PendingVerification,
                created_at_unix: now_unix,
            },
        );

        Ok(PreflightSendOutcome::Proceed {
            canonical_key,
            payment_uuid,
            validated,
        })
    }

    /// Removes and zeroizes an in-flight reservation when pre-broadcast preparation fails.
    fn rollback_pre_broadcast(&mut self, canonical_key: &str) {
        if let Some(mut rec) = self.payments_by_key.remove(canonical_key) {
            rec.zeroize_fields();
        }
    }

    /// Finalizes a reserved payment after a verified `send_payment` response.
    fn finalize_send_ok(
        &mut self,
        canonical_key: &str,
        payment_id: String,
        verified_amount_sats: u64,
        status: PaymentStatus,
    ) -> core_ports::PaymentReceipt {
        if let Some(rec) = self.payments_by_key.get_mut(canonical_key) {
            if !payment_id.is_empty() {
                rec.payment_id = payment_id;
            }
            rec.amount_sats = verified_amount_sats;
            rec.status = status;
            return rec.receipt();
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
    /// - Definite pre-broadcast rejections: marks `DefinitelyFailed` and returns `Err(err)`.
    fn finalize_send_err(
        &mut self,
        canonical_key: &str,
        amount_sats: u64,
        err: DomainError,
    ) -> Result<core_ports::PaymentReceipt, DomainError> {
        if err.code == ErrorCode::WalletSspUnreachable {
            if let Some(rec) = self.payments_by_key.get_mut(canonical_key) {
                rec.status = PaymentStatus::PendingVerification;
                return Ok(rec.receipt());
            }
            return Ok(core_ports::PaymentReceipt {
                idempotency_key: canonical_key.to_string(),
                status: PaymentStatus::PendingVerification,
                amount_sats,
            });
        }
        if let Some(rec) = self.payments_by_key.get_mut(canonical_key) {
            rec.status = PaymentStatus::DefinitelyFailed;
        }
        Err(err)
    }

    /// Validates reconcile preconditions and returns `(canonical_key, payment_id, expected_amount_opt)`.
    /// Falls back to deterministic UUID v5 derivation when local in-memory state was lost on restart (`NEG-07`).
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

        if let Some(rec) = self.payments_by_key.get(key) {
            Ok((key.to_string(), rec.payment_id.clone(), Some(rec.amount_sats)))
        } else {
            Ok((
                key.to_string(),
                derive_payment_idempotency_uuid_v5(key),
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
        if let Some(rec) = self.payments_by_key.get_mut(canonical_key) {
            if !payment_id.is_empty() {
                rec.payment_id = payment_id;
            }
            rec.amount_sats = verified_amount_sats;
            rec.status = next_status;
        } else {
            self.payments_by_key.insert(
                canonical_key.to_string(),
                LivePaymentRecord {
                    idempotency_key: canonical_key.to_string(),
                    payment_id,
                    canonical_target: String::new(),
                    amount_sats: verified_amount_sats,
                    status: next_status,
                    created_at_unix,
                },
            );
        }
    }

    fn wipe(&mut self) {
        for (_, mut rec) in std::mem::take(&mut self.payments_by_key) {
            rec.zeroize_fields();
        }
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
    use std::sync::Mutex;
    use std::time::Duration;

    /// Builds a hardened Bitcoin-only `breez_sdk_spark::Config` locking all 7 sovereignty fields
    /// (`ADR-0003` §4.1 #2 Addendum, `ARCH-P5S3-001` §5.1 & §7.1, `CR-P3-07`).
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
        // Hard-lock all 7 sovereignty / Bitcoin-only fields (`SEC-P3-05` Option B-1):
        config.lnurl_domain = None;
        config.stable_balance_config = None;
        config.cross_chain_config = None;
        config.token_optimization_config.auto_enabled = false;
        config.use_default_external_input_parsers = false;
        config.external_input_parsers = None;
        config.real_time_sync_server_url = None;

        Ok(config)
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
        state: Mutex<LiveSparkGuardState>,
    }

    impl fmt::Debug for LiveSparkWalletAdapter {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let (backup_state, tracked_payments) = self
                .state
                .lock()
                .map(|g| (g.backup_state, g.payments_by_key.len()))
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
        /// Connects to Spark operators with a Bitcoin-only `Config`, BIP-39 mnemonic, and app-private SQLite storage.
        pub fn connect(
            config: LiveSparkConfig,
            mut mnemonic: Zeroizing<String>,
            backup_state: WalletBackupState,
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
                state: Mutex::new(LiveSparkGuardState::new(backup_state)),
            })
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

        /// Syncs Bitcoin-only wallet balance and payment activity from Spark (`ARCH-M2S3-001` §1.3).
        /// Filters every payment through `reject_non_bitcoin_payment` so zero token/conversion
        /// entries ever cross the `WalletPaymentPort` boundary.
        pub fn sync_balance_and_payments(
            &self,
            trace_id: &str,
        ) -> Result<LiveSparkBalanceSnapshot, DomainError> {
            let sdk = self.sdk_ref(trace_id)?;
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
                activities.push(WalletActivityRecord {
                    idempotency_key: payment.id,
                    direction,
                    label,
                    amount_sats,
                    status,
                    timestamp_unix: i64::try_from(payment.timestamp).unwrap_or(0),
                });
            }

            Ok(LiveSparkBalanceSnapshot {
                balance_sats: info.balance_sats,
                available_balance_sats: info.balance_sats.saturating_sub(pending_outbound_sats),
                activities,
                last_synced_at_unix: info.last_synced_at.and_then(|v| i64::try_from(v).ok()),
            })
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

    fn run_on_owned_runtime<F, T>(
        runtime: &BackgroundShutdownRuntime,
        fut: F,
        trace_id: &str,
    ) -> Result<T, DomainError>
    where
        F: std::future::Future<Output = Result<T, breez_sdk_spark::SdkError>> + Send,
        T: Send,
    {
        let rt = runtime.runtime(trace_id)?;
        let timeout = Duration::from_secs(LIVE_SDK_CALL_TIMEOUT_SECS);
        let exec = || {
            rt.block_on(tokio::time::timeout(timeout, fut))
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::WalletSspUnreachable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("Spark SDK operation exceeded bounded timeout")
                })?
                .map_err(|e| sanitize_sdk_error(&e, trace_id))
        };

        if tokio::runtime::Handle::try_current().is_err() {
            exec()
        } else {
            std::thread::scope(|scope| {
                scope
                    .spawn(exec)
                    .join()
                    .unwrap_or_else(|_| {
                        Err(DomainError::new(
                            ErrorCode::WalletSspUnreachable,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("Spark SDK worker thread terminated unexpectedly"))
                    })
            })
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
            // SEC-P5S3B-01: Single mutex acquisition performs preflight + atomic in-flight reservation.
            let preflight = {
                let mut guard = self.state.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        MODULE_BOUNDARY,
                        "spark-live-send",
                    )
                })?;
                guard.reserve_send(
                    self.config.network,
                    idempotency_key,
                    target,
                    amount_sats,
                    spend_auth_token,
                    now_unix,
                )?
            };

            let (canonical_key, payment_uuid, validated) = match preflight {
                PreflightSendOutcome::Replay(receipt) => return Ok(receipt),
                PreflightSendOutcome::Proceed {
                    canonical_key,
                    payment_uuid,
                    validated,
                } => (canonical_key, payment_uuid, validated),
            };

            let sdk = self.sdk_ref(&canonical_key).inspect_err(|_| {
                self.rollback_pre_broadcast_state(&canonical_key);
            })?;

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
            )
            .inspect_err(|_| {
                self.rollback_pre_broadcast_state(&canonical_key);
            })?;
            verify_prepare_rail_and_amount(
                validated.kind,
                amount_sats,
                &prepare_resp,
                &canonical_key,
            )
            .inspect_err(|_| {
                self.rollback_pre_broadcast_state(&canonical_key);
            })?;

            let options = match &prepare_resp.payment_method {
                breez_sdk_spark::SendPaymentMethod::BitcoinAddress { .. } => {
                    Some(breez_sdk_spark::SendPaymentOptions::BitcoinAddress {
                        confirmation_speed: breez_sdk_spark::OnchainConfirmationSpeed::Medium,
                    })
                }
                breez_sdk_spark::SendPaymentMethod::Bolt11Invoice { .. } => {
                    Some(breez_sdk_spark::SendPaymentOptions::Bolt11Invoice {
                        prefer_spark: false,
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
                    self.rollback_pre_broadcast_state(&canonical_key);
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        MODULE_BOUNDARY,
                        &canonical_key,
                    )
                    .with_detail("non-Bitcoin send payment method rejected"));
                }
            };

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
                    let receipt = if let Ok(mut guard) = self.state.lock() {
                        guard.finalize_send_ok(
                            &canonical_key,
                            final_payment_id,
                            verified_amount,
                            status,
                        )
                    } else {
                        PaymentReceipt {
                            idempotency_key: canonical_key,
                            status,
                            amount_sats: verified_amount,
                        }
                    };
                    Ok(receipt)
                }
                Err(err) => {
                    if let Ok(mut guard) = self.state.lock() {
                        guard.finalize_send_err(&canonical_key, amount_sats, err)
                    } else if err.code == ErrorCode::WalletSspUnreachable {
                        Ok(PaymentReceipt {
                            idempotency_key: canonical_key,
                            status: PaymentStatus::PendingVerification,
                            amount_sats,
                        })
                    } else {
                        Err(err)
                    }
                }
            }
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
            let resp = run_on_owned_runtime(
                &self.runtime,
                sdk.get_payment(breez_sdk_spark::GetPaymentRequest {
                    payment_id: payment_id.clone(),
                }),
                &canonical_key,
            )?;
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
            if let Ok(mut guard) = self.state.lock() {
                guard.hydrate_reconciled(
                    &canonical_key,
                    final_payment_id,
                    verified_amount,
                    next_status,
                    created_at_unix,
                );
            }

            Ok(PaymentReceipt {
                idempotency_key: canonical_key,
                status: next_status,
                amount_sats: verified_amount,
            })
        }
    }
}

#[cfg(feature = "live-spark-sdk")]
pub use sdk_bridge::{
    build_bitcoin_only_spark_config, map_sdk_payment_status, reject_non_bitcoin_payment,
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
        let u1 = derive_payment_idempotency_uuid_v5("idem-order-42");
        let u2 = derive_payment_idempotency_uuid_v5("idem-order-42");
        let u3 = derive_payment_idempotency_uuid_v5("idem-order-43");
        assert_eq!(u1, u2);
        assert_ne!(u1, u3);
        assert_eq!(u1.len(), 36);
        assert_eq!(&u1[14..15], "5"); // RFC 4122 version 5 nibble
        assert!(matches!(&u1[19..20], "8" | "9" | "a" | "b")); // RFC 4122 variant 1

        let reg_spark = "sparkrt1pgss8u24594d9087x234567890abcdef";
        let mut guards = LiveSparkGuardState::new(WalletBackupState::LockedUnbacked);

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
        assert_eq!(payment_uuid, derive_payment_idempotency_uuid_v5("k1"));
        assert_eq!(
            guards.payments_by_key.get("k1").unwrap().status,
            PaymentStatus::PendingVerification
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
        assert!(!guards.payments_by_key.contains_key("k1"));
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

        // 3. Definite pre-broadcast rejection marks DefinitelyFailed and does NOT trip 120s duplicate guard
        let err_insuff = guards
            .finalize_send_err(
                "k1",
                1_000,
                DomainError::new(ErrorCode::WalletInsufficientBalance, MODULE_BOUNDARY, "k1"),
            )
            .unwrap_err();
        assert_eq!(err_insuff.code, ErrorCode::WalletInsufficientBalance);
        assert_eq!(
            guards.payments_by_key.get("k1").unwrap().status,
            PaymentStatus::DefinitelyFailed
        );

        // Distinct key can safely retry after a DefinitelyFailed attempt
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
        let settled_receipt =
            guards.finalize_send_ok("k-ambig", "sdk-pay-99".to_string(), 1_000, PaymentStatus::Settled);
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
                derive_payment_idempotency_uuid_v5("k-crashed-restart"),
                None
            )
        );
        guards.hydrate_reconciled(
            "k-crashed-restart",
            derive_payment_idempotency_uuid_v5("k-crashed-restart"),
            2_500,
            PaymentStatus::Settled,
            1_700_000_200,
        );
        assert_eq!(
            guards.prepare_reconcile("k-crashed-restart").unwrap(),
            (
                "k-crashed-restart".to_string(),
                derive_payment_idempotency_uuid_v5("k-crashed-restart"),
                Some(2_500)
            )
        );

        // 6. Session wipe zeroizes volatile state and fails closed on all subsequent calls
        guards.wipe();
        assert!(guards.payments_by_key.is_empty());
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
                id: derive_payment_idempotency_uuid_v5("k-btc-1"),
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
        fn build_bitcoin_only_spark_config_kills_mainnet_lnurl_domain_and_locks_all_7_fields() {
            let cfg = LiveSparkConfig::new(
                LiveSparkNetwork::Mainnet,
                Some(Zeroizing::new("synthetic-mainnet-key".to_string())),
                PathBuf::from("/var/lib/pca/wallet-mainnet"),
            );
            let sdk_cfg = build_bitcoin_only_spark_config(&cfg, "t-sdk-main-cfg").unwrap();

            assert_eq!(sdk_cfg.network, breez_sdk_spark::Network::Mainnet);
            assert_eq!(sdk_cfg.api_key.as_deref(), Some("synthetic-mainnet-key"));
            assert!(sdk_cfg.lnurl_domain.is_none());
            assert!(sdk_cfg.stable_balance_config.is_none());
            assert!(sdk_cfg.cross_chain_config.is_none());
            assert!(!sdk_cfg.token_optimization_config.auto_enabled);
            assert!(!sdk_cfg.use_default_external_input_parsers);
            assert!(sdk_cfg.external_input_parsers.is_none());
            assert!(sdk_cfg.real_time_sync_server_url.is_none());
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
                id: derive_payment_idempotency_uuid_v5("k-integrity"),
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
    }
}
