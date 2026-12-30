//! Tier-1 Non-Custodial Bitcoin-Only Spark Wallet Adapter (`crates/adapter-wallet-spark`, `BC-03`).
//!
//! Implements [`core_ports::WalletPaymentPort`] with strict Bitcoin-only target validation
//! (`SEC-P3-05`), checked integer balance accounting (zero underflow/overflow), `120s`
//! duplicate-payment protection (`NEG-07`), idempotent `PENDING_VERIFICATION` reconciliation,
//! L1 dust-floor (`< 546 sats`) & `> 20%` fee-warning helpers, redacted `Debug` output, and
//! zeroized session-wipe support (`DAG-01`, `DAG-05`).
//!
//! Opt-in Phase 5 live-network feature gates (`default = []` for 100% offline-deterministic R3 CI):
//! - `live-tls`: activates pure-Rust TLS 1.3+ pinned SNI/X.509 connector in [`lnurl_http`].
//! - `live-spark-sdk`: activates Bitcoin-only `breez-sdk-spark` adapter (`ADR-0003` §4.1, runtime API key injection).

pub mod live_spark;
pub mod lnurl_http;

use bech32::{
    primitives::{checksum::Checksum, decode::CheckedHrpstring},
    Bech32, ByteIterExt, Fe32, Fe32IterExt, Hrp,
};
use core_ports::{PaymentReceipt, WalletPaymentPort};
use core_protocol_engine::{
    commerce::{
        require_wallet_backup_active, validate_l1_address_network, validate_lnurl_endpoint_https,
    },
    handles_and_profiles::{
        is_valid_public_fqdn, normalize_and_validate_handle, validate_lud16_format,
    },
};
use core_types::{
    ActiveLightningAddressSource, BitcoinNetwork, CommunityLnurlMode, DomainError, ErrorCode,
    LightningAddressState, PaymentStatus, ProfileSlot, WalletBackupState,
    DEFAULT_HANDLE_RESERVATION_TTL_SECONDS, DEFAULT_PLATFORM_LNURL_DOMAIN, L1_DUST_MIN_SATS,
    L1_EXIT_FEE_RATIO_WARN_BPS, PAYMENT_DUPLICATE_WINDOW_SECONDS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use zeroize::Zeroize;

pub use core_ports::{ActivityDirection, WalletActivityRecord};
pub use core_protocol_engine::commerce::is_dust_exit_warning;
pub use live_spark::{
    chunk_l1_address_4, compute_fee_ratio_bps, default_max_fee_sats,
    derive_payment_idempotency_uuid_v5, evaluate_payment_fee_guard, is_live_spark_mainnet_enabled,
    is_live_spark_sdk_enabled, payment_idempotency_storage_key, sha256_target_hex,
    validate_optional_spark_lnurl_domain, validate_spark_lnurl_domain, IdempotencyStageOutcome,
    PaymentIdempotencyRecord, PaymentIdempotencyStore, PaymentQuoteRail,
    PersistedIdempotencyStatus, SparkPaymentQuote, MAX_PAYMENT_IDEMPOTENCY_ENTRIES_PER_SLOT,
    PAYMENT_IDEMPOTENCY_PERSONAL_KEY, PAYMENT_IDEMPOTENCY_SHOP_KEY,
};
pub use lnurl_http::is_live_tls_enabled;
#[cfg(feature = "live-tls")]
pub use lnurl_http::RustlsPinnedTlsConnector;

const MODULE_BOUNDARY: &str = "adapter-wallet-spark";
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
const MAX_LABEL_LEN: usize = 120;
pub(crate) const MAX_INVOICE_SATS: u64 = 100_000_000;
pub(crate) const MAX_BOLT11_LEN: usize = 2048;

/// BIP-173 Bech32 checksum profile extended strictly to BOLT11's `2048`-char ceiling
/// (`bech32::Bech32::CODE_LENGTH` caps SegWit addresses at 1023, while real multi-hop BOLT11
/// invoices can span up to 2048 chars with identical BIP-173 polymod generators & residue).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Bolt11Bech32 {}

impl Checksum for Bolt11Bech32 {
    type MidstateRepr = <Bech32 as Checksum>::MidstateRepr;
    const CODE_LENGTH: usize = MAX_BOLT11_LEN;
    const CHECKSUM_LENGTH: usize = Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = Bech32::TARGET_RESIDUE;
}

/// Metadata recorded when a Spark/BOLT11 receive invoice is generated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInvoiceRecord {
    pub invoice: String,
    pub amount_sats: u64,
    pub created_at_unix: i64,
}

/// Deterministic offline wallet-bound Lightning Address state per `ProfileSlot` (`Personal` / `Shop`).
/// Supports dual-active bindings (`permanent_lud16` + optional `community_alias_lud16`) simultaneously
/// without overwriting each other (`ADR-0006` §8 Amendment 1, `ARCH-M2S3-001` §1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundLightningAddressRecord {
    pub slot: ProfileSlot,
    pub handle: String,
    pub domain: String,
    pub lud16: String,
    pub state: LightningAddressState,
    pub address_rail_mode: CommunityLnurlMode,
    pub reserved_until_unix: Option<i64>,
    pub updated_at_unix: i64,
    pub payout_target_changed_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_community_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permanent_lud16: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_alias_lud16: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_alias_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_alias_mode: Option<CommunityLnurlMode>,
    #[serde(default)]
    pub active_address_source: ActiveLightningAddressSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_notice: Option<String>,
}

/// Deterministic settlement behavior hook for offline rail & crash-reconciliation tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SparkSettlementMode {
    #[default]
    Immediate,
    PendingThenSettle,
    PendingThenFail,
}

/// Canonical Bitcoin-only payment rail classification (`SEC-P3-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PaymentTargetKind {
    Bolt11Mainnet,
    SparkAddress,
    LnurlHttps,
    LightningAddress,
    BitcoinL1Mainnet,
}

/// Validated & normalized Bitcoin-only payment target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPaymentTarget {
    pub kind: PaymentTargetKind,
    pub canonical_target: String,
}

struct StoredPaymentRecord {
    idempotency_key: String,
    canonical_target: String,
    amount_sats: u64,
    status: PaymentStatus,
    created_at_unix: i64,
    settle_on_reconcile: bool,
}

impl StoredPaymentRecord {
    fn receipt(&self) -> PaymentReceipt {
        PaymentReceipt {
            idempotency_key: self.idempotency_key.clone(),
            status: self.status,
            amount_sats: self.amount_sats,
        }
    }
}

struct StoredIncomingRecord {
    idempotency_key: String,
    amount_sats: u64,
}

#[derive(Default)]
struct SparkWalletState {
    balance_sats: u64,
    invoice_seq: u64,
    settlement_mode: SparkSettlementMode,
    simulated_quote_fee_sats: Option<u64>,
    pending_invoices: Vec<PendingInvoiceRecord>,
    payments_by_key: BTreeMap<String, StoredPaymentRecord>,
    incoming_by_key: BTreeMap<String, StoredIncomingRecord>,
    activities: Vec<WalletActivityRecord>,
    bound_addresses: BTreeMap<ProfileSlot, BoundLightningAddressRecord>,
}

impl SparkWalletState {
    fn pending_outbound_sats(&self) -> u64 {
        self.payments_by_key
            .values()
            .filter(|rec| rec.status == PaymentStatus::PendingVerification)
            .fold(0u64, |acc, rec| acc.saturating_add(rec.amount_sats))
    }

    fn available_balance_sats(&self) -> u64 {
        self.balance_sats.saturating_sub(self.pending_outbound_sats())
    }
}

/// Tier-1 Non-Custodial Bitcoin-Only Spark Wallet Adapter (`BC-03`, `SEC-P3-05`).
pub struct SparkWalletAdapter {
    state: Mutex<SparkWalletState>,
}

impl fmt::Debug for SparkWalletAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (balance_sats, invoice_count, activity_count) = self
            .state
            .lock()
            .map(|g| (g.balance_sats, g.pending_invoices.len(), g.activities.len()))
            .unwrap_or((0, 0, 0));
        f.debug_struct("SparkWalletAdapter")
            .field("balance_sats", &balance_sats)
            .field("invoice_count", &invoice_count)
            .field("activity_count", &activity_count)
            .field("secrets", &"<REDACTED_WALLET_ADAPTER>")
            .finish()
    }
}

impl Default for SparkWalletAdapter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Drop for SparkWalletAdapter {
    fn drop(&mut self) {
        self.wipe_session_state();
    }
}

impl SparkWalletAdapter {
    /// Creates a new deterministic Bitcoin-only Spark wallet adapter with `initial_balance_sats`.
    #[must_use]
    pub fn new(initial_balance_sats: u64) -> Self {
        Self {
            state: Mutex::new(SparkWalletState {
                balance_sats: initial_balance_sats,
                ..SparkWalletState::default()
            }),
        }
    }

    /// Returns the current settled balance in satoshis.
    #[must_use]
    pub fn balance_sats(&self) -> u64 {
        self.state.lock().map(|g| g.balance_sats).unwrap_or(0)
    }

    /// Returns spendable balance in satoshis (`balance_sats` minus active `PendingVerification` sends).
    #[must_use]
    pub fn available_balance_sats(&self) -> u64 {
        self.state
            .lock()
            .map(|g| g.available_balance_sats())
            .unwrap_or(0)
    }

    /// Returns recorded pending receive invoices in creation order.
    #[must_use]
    pub fn pending_invoices(&self) -> Vec<PendingInvoiceRecord> {
        self.state
            .lock()
            .map(|g| g.pending_invoices.clone())
            .unwrap_or_default()
    }

    /// Returns deterministic ledger activities in newest-first order.
    #[must_use]
    pub fn activities(&self) -> Vec<WalletActivityRecord> {
        self.state
            .lock()
            .map(|g| g.activities.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the currently reserved or active wallet-bound Lightning Address for `slot`.
    #[must_use]
    pub fn bound_address(&self, slot: ProfileSlot) -> Option<BoundLightningAddressRecord> {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.bound_addresses.get(&slot).cloned())
    }

    /// Hydrates a persisted or live-reconciled [`BoundLightningAddressRecord`] into `slot` (Sprint M1):
    /// strictly validates canonical `lud16` format, `handle`/`domain` consistency, optional
    /// `permanent_lud16` / `community_alias_lud16` format, and zeroizes any replaced record.
    pub fn hydrate_bound_address(
        &self,
        mut record: BoundLightningAddressRecord,
    ) -> Result<(), DomainError> {
        let trace_id = "hydrate-bound-address";
        let canonical_lud16 = validate_lud16_format(&record.lud16, trace_id)?;
        let (expected_handle, expected_domain) =
            canonical_lud16.split_once('@').ok_or_else(|| {
                DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("bound Lightning address missing @ separator")
            })?;
        if !record.handle.trim().eq_ignore_ascii_case(expected_handle)
            || !record.domain.trim().eq_ignore_ascii_case(expected_domain)
        {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("bound Lightning address handle/domain inconsistent with lud16"));
        }
        record.handle = expected_handle.to_string();
        record.domain = expected_domain.to_string();
        record.lud16 = canonical_lud16;

        if let Some(ref raw_perm) = record.permanent_lud16 {
            record.permanent_lud16 = Some(validate_lud16_format(raw_perm, trace_id)?);
        }
        if let Some(ref raw_alias) = record.community_alias_lud16 {
            let clean_alias = validate_lud16_format(raw_alias, trace_id)?;
            let alias_domain = clean_alias
                .split_once('@')
                .map(|(_, d)| d.to_string())
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                })?;
            if let Some(ref raw_dom) = record.community_alias_domain {
                if !raw_dom.trim().eq_ignore_ascii_case(&alias_domain) {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "community_alias_domain inconsistent with community_alias_lud16",
                    ));
                }
            }
            record.community_alias_lud16 = Some(clean_alias);
            record.community_alias_domain = Some(alias_domain);
        } else if let Some(ref raw_dom) = record.community_alias_domain {
            let dom_lower = raw_dom.trim().to_ascii_lowercase();
            if !is_valid_public_fqdn(&dom_lower) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("community_alias_domain must be a valid public FQDN"));
            }
            record.community_alias_domain = Some(dom_lower);
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;
        if let Some(mut replaced) = guard.bound_addresses.insert(record.slot, record) {
            zeroize_bound_address(&mut replaced);
        }
        Ok(())
    }

    /// Reserves or activates a wallet-bound Lightning Handle for `slot` (`Personal` or `Shop`).
    /// Strictly respects Decision A2 (`NEG-09`): while `LockedUnbacked`, stores
    /// `ReservedPendingBackup` with `DEFAULT_HANDLE_RESERVATION_TTL_SECONDS` (7d) instead of activating;
    /// when `Active`, activates `ActiveSparkBound` immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_lightning_handle(
        &self,
        slot: ProfileSlot,
        handle: &str,
        domain: &str,
        mode: CommunityLnurlMode,
        now_unix: i64,
        backup_state: WalletBackupState,
        trace_id: &str,
    ) -> Result<BoundLightningAddressRecord, DomainError> {
        let norm_handle = normalize_and_validate_handle(handle, trace_id)?;
        let domain_lower = domain.trim().to_ascii_lowercase();
        if !is_valid_public_fqdn(&domain_lower) {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("LNURL domain must be a valid public lowercase FQDN"),
            );
        }
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("handle reservation timestamp must be > 0"),
            );
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;

        let lud16 = format!("{norm_handle}@{domain_lower}");
        let existing_rec = guard.bound_addresses.get(&slot).cloned();
        let prior_changed_at = existing_rec
            .as_ref()
            .and_then(|r| r.payout_target_changed_at_unix);
        let prior_active_lud16 = existing_rec
            .as_ref()
            .filter(|r| {
                matches!(
                    r.state,
                    LightningAddressState::ActiveSparkBound
                        | LightningAddressState::ActiveByoOverride
                )
            })
            .map(|r| r.lud16.clone());

        let (state, reserved_until_unix, payout_target_changed_at_unix) = match backup_state {
            WalletBackupState::LockedUnbacked => (
                LightningAddressState::ReservedPendingBackup,
                Some(now_unix.saturating_add(DEFAULT_HANDLE_RESERVATION_TTL_SECONDS as i64)),
                prior_changed_at,
            ),
            WalletBackupState::Active => {
                let changed_at = if slot == ProfileSlot::Shop
                    && prior_active_lud16.as_deref().is_some_and(|prev| prev != lud16)
                {
                    Some(now_unix)
                } else {
                    prior_changed_at
                };
                (LightningAddressState::ActiveSparkBound, None, changed_at)
            }
        };

        let is_platform_domain = domain_lower.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN)
            || mode == CommunityLnurlMode::SharedFallbackDomain;
        let permanent_lud16 = if is_platform_domain {
            if state == LightningAddressState::ActiveSparkBound {
                Some(lud16.clone())
            } else {
                existing_rec.as_ref().and_then(|r| r.permanent_lud16.clone())
            }
        } else {
            existing_rec.as_ref().and_then(|r| r.permanent_lud16.clone())
        };
        let community_alias_lud16 = if !is_platform_domain {
            if state == LightningAddressState::ActiveSparkBound {
                Some(lud16.clone())
            } else {
                existing_rec
                    .as_ref()
                    .and_then(|r| r.community_alias_lud16.clone())
            }
        } else {
            existing_rec
                .as_ref()
                .and_then(|r| r.community_alias_lud16.clone())
        };
        let community_alias_domain = if !is_platform_domain {
            Some(domain_lower.clone())
        } else {
            existing_rec
                .as_ref()
                .and_then(|r| r.community_alias_domain.clone())
        };
        let community_alias_mode = if !is_platform_domain {
            Some(mode)
        } else {
            existing_rec.as_ref().and_then(|r| r.community_alias_mode)
        };
        let active_address_source = if is_platform_domain {
            ActiveLightningAddressSource::PermanentKijiji
        } else {
            ActiveLightningAddressSource::CommunityAlias
        };

        let record = BoundLightningAddressRecord {
            slot,
            handle: norm_handle.clone(),
            domain: domain_lower,
            lud16,
            state,
            address_rail_mode: mode,
            reserved_until_unix,
            updated_at_unix: now_unix,
            payout_target_changed_at_unix,
            prior_community_handle: Some(norm_handle),
            permanent_lud16,
            community_alias_lud16,
            community_alias_domain,
            community_alias_mode,
            active_address_source,
            fallback_notice: None,
        };
        if let Some(mut old) = guard.bound_addresses.insert(slot, record.clone()) {
            zeroize_bound_address(&mut old);
        }
        Ok(record)
    }

    /// Atomically promotes all non-expired `ReservedPendingBackup` handles to `ActiveSparkBound`
    /// upon Decision A2 backup quiz completion (`LockedUnbacked -> Active`).
    pub fn promote_reserved_handles_on_backup_active(
        &self,
        now_unix: i64,
    ) -> Vec<BoundLightningAddressRecord> {
        let Ok(mut guard) = self.state.lock() else {
            return Vec::new();
        };
        let mut promoted = Vec::new();
        for rec in guard.bound_addresses.values_mut() {
            if rec.state == LightningAddressState::ReservedPendingBackup
                && rec
                    .reserved_until_unix
                    .is_none_or(|until| now_unix <= until)
            {
                rec.state = LightningAddressState::ActiveSparkBound;
                rec.reserved_until_unix = None;
                rec.updated_at_unix = now_unix;
                let is_platform = rec.domain.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN)
                    || rec.address_rail_mode == CommunityLnurlMode::SharedFallbackDomain;
                if is_platform {
                    rec.permanent_lud16 = Some(rec.lud16.clone());
                    rec.active_address_source = ActiveLightningAddressSource::PermanentKijiji;
                } else {
                    rec.community_alias_lud16 = Some(rec.lud16.clone());
                    rec.community_alias_domain = Some(rec.domain.clone());
                    rec.community_alias_mode = Some(rec.address_rail_mode);
                    rec.active_address_source = ActiveLightningAddressSource::CommunityAlias;
                }
                promoted.push(rec.clone());
            }
        }
        promoted
    }

    /// Claims an optional Mode A/B Community LNURL Alias alongside the permanent Kijiji address
    /// without overwriting `permanent_lud16` (`ADR-0006` §8 Amendment 1, `ARCH-M2S3-001` §1.4).
    #[allow(clippy::too_many_arguments)]
    pub fn claim_community_lnurl_alias(
        &self,
        slot: ProfileSlot,
        handle: &str,
        community_domain: &str,
        mode: CommunityLnurlMode,
        set_active: bool,
        backup_state: WalletBackupState,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<BoundLightningAddressRecord, DomainError> {
        require_wallet_backup_active(backup_state, trace_id)?;
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("community alias claim timestamp must be > 0"),
            );
        }
        let norm_handle = normalize_and_validate_handle(handle, trace_id)?;
        let domain_lower = community_domain.trim().to_ascii_lowercase();
        if mode == CommunityLnurlMode::SharedFallbackDomain
            || !is_valid_public_fqdn(&domain_lower)
            || domain_lower.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN)
        {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("active community does not advertise an optional Mode A/B alias domain"),
            );
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;

        let alias_lud16 = format!("{norm_handle}@{domain_lower}");
        let existing = guard.bound_addresses.get(&slot).cloned();
        let permanent_lud16 = existing
            .as_ref()
            .and_then(|r| r.permanent_lud16.clone())
            .or_else(|| {
                existing
                    .as_ref()
                    .filter(|r| {
                        r.state == LightningAddressState::ActiveSparkBound
                            && r.domain.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN)
                    })
                    .map(|r| r.lud16.clone())
            })
            .unwrap_or_else(|| format!("{norm_handle}@{DEFAULT_PLATFORM_LNURL_DOMAIN}"));

        let prior_active_lud16 = existing
            .as_ref()
            .filter(|r| {
                matches!(
                    r.state,
                    LightningAddressState::ActiveSparkBound
                        | LightningAddressState::ActiveByoOverride
                )
            })
            .map(|r| r.lud16.clone());
        let prior_changed_at = existing
            .as_ref()
            .and_then(|r| r.payout_target_changed_at_unix);

        let record = if set_active {
            let changed_at = if slot == ProfileSlot::Shop
                && prior_active_lud16.as_deref() != Some(alias_lud16.as_str())
            {
                Some(now_unix)
            } else {
                prior_changed_at
            };
            BoundLightningAddressRecord {
                slot,
                handle: norm_handle.clone(),
                domain: domain_lower.clone(),
                lud16: alias_lud16.clone(),
                state: LightningAddressState::ActiveSparkBound,
                address_rail_mode: mode,
                reserved_until_unix: None,
                updated_at_unix: now_unix,
                payout_target_changed_at_unix: changed_at,
                prior_community_handle: existing
                    .as_ref()
                    .and_then(|r| r.prior_community_handle.clone())
                    .or(Some(norm_handle)),
                permanent_lud16: Some(permanent_lud16),
                community_alias_lud16: Some(alias_lud16),
                community_alias_domain: Some(domain_lower),
                community_alias_mode: Some(mode),
                active_address_source: ActiveLightningAddressSource::CommunityAlias,
                fallback_notice: None,
            }
        } else if let Some(mut cur) = existing {
            if cur.permanent_lud16.is_none() {
                cur.permanent_lud16 = Some(permanent_lud16);
            }
            cur.community_alias_lud16 = Some(alias_lud16);
            cur.community_alias_domain = Some(domain_lower);
            cur.community_alias_mode = Some(mode);
            cur.updated_at_unix = now_unix;
            cur
        } else {
            BoundLightningAddressRecord {
                slot,
                handle: norm_handle.clone(),
                domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
                lud16: permanent_lud16.clone(),
                state: LightningAddressState::ActiveSparkBound,
                address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
                reserved_until_unix: None,
                updated_at_unix: now_unix,
                payout_target_changed_at_unix: prior_changed_at,
                prior_community_handle: Some(norm_handle),
                permanent_lud16: Some(permanent_lud16),
                community_alias_lud16: Some(alias_lud16),
                community_alias_domain: Some(domain_lower),
                community_alias_mode: Some(mode),
                active_address_source: ActiveLightningAddressSource::PermanentKijiji,
                fallback_notice: None,
            }
        };

        if let Some(mut old) = guard.bound_addresses.insert(slot, record.clone()) {
            zeroize_bound_address(&mut old);
        }
        Ok(record)
    }

    /// Switches `slot`'s active Lightning Address between `PermanentKijiji` and `CommunityAlias`
    /// while keeping both addresses live on the Spark wallet (`ARCH-M2S3-001` §1.4 & §6.2).
    pub fn select_active_lightning_address(
        &self,
        slot: ProfileSlot,
        source: ActiveLightningAddressSource,
        backup_state: WalletBackupState,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<BoundLightningAddressRecord, DomainError> {
        require_wallet_backup_active(backup_state, trace_id)?;
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("address selection timestamp must be > 0"),
            );
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;
        let Some(existing) = guard.bound_addresses.get(&slot).cloned() else {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("no bound Lightning Address exists for this slot"),
            );
        };

        let (target_lud16, target_mode) = match source {
            ActiveLightningAddressSource::PermanentKijiji => {
                let perm = existing.permanent_lud16.clone().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("permanent Kijiji address is not provisioned for this slot")
                })?;
                (perm, CommunityLnurlMode::SharedFallbackDomain)
            }
            ActiveLightningAddressSource::CommunityAlias => {
                let alias = existing.community_alias_lud16.clone().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("no community LNURL alias has been claimed for this slot")
                })?;
                let mode = existing
                    .community_alias_mode
                    .unwrap_or(CommunityLnurlMode::BreezManagedCustomDomain);
                (alias, mode)
            }
            ActiveLightningAddressSource::CustomByo => {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("use set_custom_byo_lightning_address for BYO overrides"));
            }
        };

        let (new_handle, new_domain) = target_lud16
            .split_once('@')
            .map(|(h, d)| (h.to_string(), d.to_string()))
            .ok_or_else(|| {
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
            })?;

        let payout_target_changed_at_unix = if slot == ProfileSlot::Shop
            && existing.lud16 != target_lud16
        {
            Some(now_unix)
        } else {
            existing.payout_target_changed_at_unix
        };

        let updated = BoundLightningAddressRecord {
            slot,
            handle: new_handle,
            domain: new_domain,
            lud16: target_lud16,
            state: LightningAddressState::ActiveSparkBound,
            address_rail_mode: target_mode,
            reserved_until_unix: None,
            updated_at_unix: now_unix,
            payout_target_changed_at_unix,
            prior_community_handle: existing.prior_community_handle,
            permanent_lud16: existing.permanent_lud16,
            community_alias_lud16: existing.community_alias_lud16,
            community_alias_domain: existing.community_alias_domain,
            community_alias_mode: existing.community_alias_mode,
            active_address_source: source,
            fallback_notice: None,
        };
        if let Some(mut old) = guard.bound_addresses.insert(slot, updated.clone()) {
            zeroize_bound_address(&mut old);
        }
        Ok(updated)
    }

    /// Automatic Safe Fallback (`ADR-0006` §8 Amendment 1, `ARCH-M2S3-001` §1.4):
    /// Whenever `slot`'s active address is a `CommunityAlias` whose domain no longer matches the
    /// active community's available alias domain (e.g., after leaving/switching communities or
    /// domain revocation), restores `permanent_lud16` automatically and surfaces one calm notice.
    pub fn apply_automatic_safe_fallback_if_needed(
        &self,
        slot: ProfileSlot,
        active_community_alias_domain: Option<&str>,
        now_unix: i64,
    ) -> Option<BoundLightningAddressRecord> {
        let Ok(mut guard) = self.state.lock() else {
            return None;
        };
        let rec = guard.bound_addresses.get_mut(&slot)?;
        if rec.active_address_source != ActiveLightningAddressSource::CommunityAlias {
            return None;
        }
        let alias_still_matches = match (
            rec.community_alias_domain.as_deref(),
            active_community_alias_domain,
        ) {
            (Some(bound_dom), Some(active_dom)) => bound_dom.eq_ignore_ascii_case(active_dom),
            _ => false,
        };
        if alias_still_matches {
            return None;
        }
        let perm = rec.permanent_lud16.clone()?;
        let (perm_handle, perm_domain) = perm.split_once('@')?;
        let changed = rec.lud16 != perm;
        rec.handle = perm_handle.to_string();
        rec.domain = perm_domain.to_string();
        rec.lud16 = perm.clone();
        rec.state = LightningAddressState::ActiveSparkBound;
        rec.address_rail_mode = CommunityLnurlMode::SharedFallbackDomain;
        rec.active_address_source = ActiveLightningAddressSource::PermanentKijiji;
        rec.updated_at_unix = now_unix;
        if slot == ProfileSlot::Shop && changed {
            rec.payout_target_changed_at_unix = Some(now_unix);
        }
        rec.fallback_notice = Some(format!(
            "Active Lightning Address restored to your permanent Kijiji address ({perm})."
        ));
        Some(rec.clone())
    }

    /// Generates a deterministic Bitcoin-only L1 or Spark receive address for offline/default builds,
    /// strictly enforcing Decision A2 (`WALLET_BACKUP_REQUIRED`) and network prefix parity.
    pub fn create_deterministic_receive_address(
        &self,
        slot: ProfileSlot,
        rail: &str,
        network: BitcoinNetwork,
        now_unix: i64,
        backup_state: WalletBackupState,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        require_wallet_backup_active(backup_state, trace_id)?;
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("receive address timestamp must be > 0"),
            );
        }
        let seq = {
            let mut guard = self.state.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            })?;
            guard.invoice_seq = guard.invoice_seq.saturating_add(1);
            guard.invoice_seq
        };
        let mut hasher = Sha256::new();
        hasher.update(b"pca:offline-receive-addr:v1:");
        hasher.update(match slot {
            ProfileSlot::Personal => b"personal" as &[u8],
            ProfileSlot::Shop => b"shop" as &[u8],
        });
        hasher.update(rail.as_bytes());
        hasher.update(seq.to_le_bytes());
        hasher.update(now_unix.to_le_bytes());
        let digest = hasher.finalize();

        match rail.trim().to_ascii_lowercase().as_str() {
            "bitcoin_l1" => {
                let hrp_str = match network {
                    BitcoinNetwork::Mainnet => "bc",
                    BitcoinNetwork::Regtest => "bcrt",
                    BitcoinNetwork::Testnet | BitcoinNetwork::Signet => "tb",
                };
                let hrp = Hrp::parse(hrp_str).map_err(|_| {
                    DomainError::new(
                        ErrorCode::WalletOnchainAddressInvalid,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                })?;
                let mut fe5_payload: Vec<Fe32> = Vec::with_capacity(33);
                fe5_payload.push(Fe32::Q); // witness version 0 (P2WPKH)
                fe5_payload.extend(digest[..20].iter().copied().bytes_to_fes());
                let encoded = fe5_payload
                    .into_iter()
                    .with_checksum::<Bech32>(&hrp)
                    .chars()
                    .collect::<String>();
                validate_l1_address_network(&encoded, network, trace_id)?;
                Ok(encoded)
            }
            "spark" => {
                let hrp_str = match network {
                    BitcoinNetwork::Mainnet => "spark",
                    BitcoinNetwork::Regtest => "sparkrt",
                    BitcoinNetwork::Testnet => "sparkt",
                    BitcoinNetwork::Signet => "sparks",
                };
                let hrp = Hrp::parse(hrp_str).map_err(|_| {
                    DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                })?;
                let encoded = digest[..24]
                    .iter()
                    .copied()
                    .bytes_to_fes()
                    .with_checksum::<Bech32>(&hrp)
                    .chars()
                    .collect::<String>();
                Ok(encoded)
            }
            _ => Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("receive rail must be 'bitcoin_l1' or 'spark'"),
            ),
        }
    }

    /// Overrides `slot`'s Lightning Address with a verified BYO public-FQDN `lud16`.
    /// Unconditionally enforces Decision A2 (`WALLET_BACKUP_REQUIRED`, `SEC-P4S5-04`) and stamps
    /// `payout_target_changed_at_unix` for `ProfileSlot::Shop` (`72h` anti-swap warning!).
    pub fn set_byo_lightning_address(
        &self,
        slot: ProfileSlot,
        lud16: &str,
        backup_state: WalletBackupState,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<BoundLightningAddressRecord, DomainError> {
        require_wallet_backup_active(backup_state, trace_id)?;
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("BYO Lightning Address timestamp must be > 0"),
            );
        }
        let canonical_lud16 = validate_lud16_format(lud16, trace_id)?;
        let (handle, domain) = canonical_lud16
            .split_once('@')
            .map(|(u, d)| (u.to_string(), d.to_string()))
            .ok_or_else(|| {
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
            })?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;

        let existing_rec = guard.bound_addresses.get(&slot).cloned();
        let existing_mode = existing_rec
            .as_ref()
            .map(|r| r.address_rail_mode)
            .unwrap_or(CommunityLnurlMode::SharedFallbackDomain);

        let prior_community_handle = existing_rec.as_ref().and_then(|r| {
            if r.prior_community_handle.is_some() {
                r.prior_community_handle.clone()
            } else if matches!(
                r.state,
                LightningAddressState::ActiveSparkBound
                    | LightningAddressState::ReservedPendingBackup
            ) && !r.handle.is_empty()
            {
                Some(r.handle.clone())
            } else {
                None
            }
        });

        let record = BoundLightningAddressRecord {
            slot,
            handle,
            domain,
            lud16: canonical_lud16,
            state: LightningAddressState::ActiveByoOverride,
            address_rail_mode: existing_mode,
            reserved_until_unix: None,
            updated_at_unix: now_unix,
            payout_target_changed_at_unix: if slot == ProfileSlot::Shop {
                Some(now_unix)
            } else {
                None
            },
            prior_community_handle,
            permanent_lud16: existing_rec.as_ref().and_then(|r| r.permanent_lud16.clone()),
            community_alias_lud16: existing_rec
                .as_ref()
                .and_then(|r| r.community_alias_lud16.clone()),
            community_alias_domain: existing_rec
                .as_ref()
                .and_then(|r| r.community_alias_domain.clone()),
            community_alias_mode: existing_rec.as_ref().and_then(|r| r.community_alias_mode),
            active_address_source: ActiveLightningAddressSource::CustomByo,
            fallback_notice: None,
        };
        if let Some(mut old) = guard.bound_addresses.insert(slot, record.clone()) {
            zeroize_bound_address(&mut old);
        }
        Ok(record)
    }

    /// Reverts `slot` from an external BYO Lightning Address back to the app-managed community
    /// Spark wallet address (`SEC-FT2-03`).
    /// - When `prior_community_handle` exists, restores `ActiveSparkBound` with
    ///   `<prior_community_handle>@<community_domain>`.
    /// - When `prior_community_handle` is `None`, transitions cleanly to `Unclaimed` while still
    ///   stamping `payout_target_changed_at_unix = Some(now_unix)` on `ProfileSlot::Shop` (72h anti-swap!).
    pub fn reset_to_community_lightning_address(
        &self,
        slot: ProfileSlot,
        community_domain: &str,
        mode: CommunityLnurlMode,
        backup_state: WalletBackupState,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<BoundLightningAddressRecord, DomainError> {
        require_wallet_backup_active(backup_state, trace_id)?;
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("Lightning Address reset timestamp must be > 0"),
            );
        }
        let domain_lower = community_domain.trim().to_ascii_lowercase();
        if !is_valid_public_fqdn(&domain_lower) {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("community LNURL domain must be a valid public lowercase FQDN"),
            );
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;

        let existing_rec = guard.bound_addresses.get(&slot).cloned();
        let existing_prior = existing_rec.as_ref().and_then(|r| {
            r.prior_community_handle.clone().or_else(|| {
                if matches!(
                    r.state,
                    LightningAddressState::ActiveSparkBound
                        | LightningAddressState::ReservedPendingBackup
                ) && !r.handle.is_empty()
                {
                    Some(r.handle.clone())
                } else {
                    None
                }
            })
        });

        let payout_target_changed_at_unix = if slot == ProfileSlot::Shop {
            Some(now_unix)
        } else {
            None
        };

        let record = if let Some(raw_prior) = existing_prior {
            let prior_h = normalize_and_validate_handle(&raw_prior, trace_id)?;
            let lud16 = format!("{prior_h}@{domain_lower}");
            let is_platform = domain_lower.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN)
                || mode == CommunityLnurlMode::SharedFallbackDomain;
            BoundLightningAddressRecord {
                slot,
                handle: prior_h.clone(),
                domain: domain_lower,
                lud16: lud16.clone(),
                state: LightningAddressState::ActiveSparkBound,
                address_rail_mode: mode,
                reserved_until_unix: None,
                updated_at_unix: now_unix,
                payout_target_changed_at_unix,
                prior_community_handle: Some(prior_h),
                permanent_lud16: if is_platform {
                    Some(lud16)
                } else {
                    existing_rec.as_ref().and_then(|r| r.permanent_lud16.clone())
                },
                community_alias_lud16: existing_rec
                    .as_ref()
                    .and_then(|r| r.community_alias_lud16.clone()),
                community_alias_domain: existing_rec
                    .as_ref()
                    .and_then(|r| r.community_alias_domain.clone()),
                community_alias_mode: existing_rec.as_ref().and_then(|r| r.community_alias_mode),
                active_address_source: if is_platform {
                    ActiveLightningAddressSource::PermanentKijiji
                } else {
                    ActiveLightningAddressSource::CommunityAlias
                },
                fallback_notice: None,
            }
        } else {
            BoundLightningAddressRecord {
                slot,
                handle: String::new(),
                domain: domain_lower,
                lud16: String::new(),
                state: LightningAddressState::Unclaimed,
                address_rail_mode: mode,
                reserved_until_unix: None,
                updated_at_unix: now_unix,
                payout_target_changed_at_unix,
                prior_community_handle: None,
                permanent_lud16: None,
                community_alias_lud16: existing_rec
                    .as_ref()
                    .and_then(|r| r.community_alias_lud16.clone()),
                community_alias_domain: existing_rec
                    .as_ref()
                    .and_then(|r| r.community_alias_domain.clone()),
                community_alias_mode: existing_rec.as_ref().and_then(|r| r.community_alias_mode),
                active_address_source: ActiveLightningAddressSource::PermanentKijiji,
                fallback_notice: None,
            }
        };

        if let Some(mut old) = guard.bound_addresses.insert(slot, record.clone()) {
            zeroize_bound_address(&mut old);
        }
        Ok(record)
    }

    /// Sets deterministic settlement behavior for offline rail & crash-reconciliation tests.
    /// Strictly gated behind `#[cfg(any(test, feature = "test-fault-injection"))]` (`SEC-P4S3-01`).
    #[cfg(any(test, feature = "test-fault-injection"))]
    pub fn set_settlement_mode(&self, mode: SparkSettlementMode) {
        if let Ok(mut guard) = self.state.lock() {
            guard.settlement_mode = mode;
        }
    }

    /// Overrides the deterministic offline fee quote in sats for TOCTOU / fee-cap / dust-exit tests.
    #[cfg(any(test, feature = "test-fault-injection"))]
    pub fn set_simulated_quote_fee_sats(&self, fee_sats: Option<u64>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.simulated_quote_fee_sats = fee_sats;
        }
    }

    /// Computes a deterministic offline pre-broadcast [`SparkPaymentQuote`] for default/R3 test builds
    /// using the exact same Bitcoin-only rail validation, fee-ratio, dust-exit, and 4-char L1 chunking
    /// logic enforced on the live Spark path (`SEC-FC-06`).
    pub fn prepare_offline_payment_quote(
        &self,
        raw_target: &str,
        amount_sats_opt: Option<u64>,
        pending_reserved_extra_sats: u64,
        trace_id: &str,
    ) -> Result<SparkPaymentQuote, DomainError> {
        let trimmed = raw_target.trim();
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
                // Allow amount-bearing mainnet BOLT11 invoices to omit explicit amount_sats.
                if trimmed.to_ascii_lowercase().starts_with("lnbc") {
                    validate_mainnet_bolt11(trimmed, trace_id)?.ok_or_else(|| {
                        DomainError::new(
                            ErrorCode::WalletInvoiceMalformed,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("amount_sats is required for amountless BOLT11 invoice")
                    })?
                } else {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("amount_sats is required for non-invoice payment target"));
                }
            }
        };

        let validated = validate_bitcoin_payment_target(trimmed, resolved_amount, trace_id)?;
        let (available_balance_sats, fee_override) = {
            let guard = self.state.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
            })?;
            let avail = guard
                .available_balance_sats()
                .saturating_sub(pending_reserved_extra_sats);
            (avail, guard.simulated_quote_fee_sats)
        };

        let (rail, default_fee_sats, fee_is_upper_bound_estimate, l1_address_chunks) =
            match validated.kind {
                PaymentTargetKind::SparkAddress => (PaymentQuoteRail::Spark, 0u64, false, Vec::new()),
                PaymentTargetKind::Bolt11Mainnet
                | PaymentTargetKind::LnurlHttps
                | PaymentTargetKind::LightningAddress => {
                    let est = if resolved_amount >= 100 { 10 } else { 1 };
                    (PaymentQuoteRail::Lightning, est, true, Vec::new())
                }
                PaymentTargetKind::BitcoinL1Mainnet => (
                    PaymentQuoteRail::OnchainL1,
                    350u64,
                    true,
                    chunk_l1_address_4(&validated.canonical_target),
                ),
            };
        let estimated_fee_sats = fee_override.unwrap_or(default_fee_sats);
        let fee_ratio_bps = compute_fee_ratio_bps(resolved_amount, estimated_fee_sats);
        let dust_exit_warning = rail == PaymentQuoteRail::OnchainL1
            && (fee_ratio_bps > L1_EXIT_FEE_RATIO_WARN_BPS
                || is_dust_exit_warning(available_balance_sats, estimated_fee_sats));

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

    /// Credits an incoming settled payment idempotently using checked integer addition.
    pub fn credit_incoming_payment(
        &self,
        idempotency_key: &str,
        label: &str,
        amount_sats: u64,
        now_unix: i64,
    ) -> Result<PaymentReceipt, DomainError> {
        let key = validate_idempotency_key(idempotency_key)?;
        if amount_sats == 0 || now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, key)
                    .with_detail("incoming credit requires amount_sats > 0 and now_unix > 0"),
            );
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, key)
        })?;

        if guard.payments_by_key.contains_key(key) {
            return Err(DomainError::new(
                ErrorCode::WalletPaymentTargetMismatch,
                MODULE_BOUNDARY,
                key,
            )
            .with_detail("idempotency_key already bound to an outbound payment"));
        }

        if let Some(existing) = guard.incoming_by_key.get(key) {
            if existing.amount_sats != amount_sats {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    MODULE_BOUNDARY,
                    key,
                )
                .with_detail("incoming idempotency_key reused with different amount"));
            }
            return Ok(PaymentReceipt {
                idempotency_key: existing.idempotency_key.clone(),
                status: PaymentStatus::Settled,
                amount_sats: existing.amount_sats,
            });
        }

        let next_balance = guard.balance_sats.checked_add(amount_sats).ok_or_else(|| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, key)
                .with_detail("wallet balance u64 overflow prevented")
        })?;
        guard.balance_sats = next_balance;

        let clean_label = sanitize_activity_label(label, "Received Sats");
        guard.incoming_by_key.insert(
            key.to_string(),
            StoredIncomingRecord {
                idempotency_key: key.to_string(),
                amount_sats,
            },
        );
        guard.activities.push(WalletActivityRecord {
            idempotency_key: key.to_string(),
            direction: ActivityDirection::Receive,
            label: clean_label,
            amount_sats,
            status: PaymentStatus::Settled,
            timestamp_unix: now_unix,
            counterparty_address: None,
            counterparty_pubkey: None,
            memo: None,
        });

        Ok(PaymentReceipt {
            idempotency_key: key.to_string(),
            status: PaymentStatus::Settled,
            amount_sats,
        })
    }

    /// Executes a Bitcoin-only outbound payment with an optional display label for the activity ledger.
    pub fn execute_payment_with_label(
        &self,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        label: &str,
        spend_auth_token: Option<&str>,
        now_unix: i64,
    ) -> Result<PaymentReceipt, DomainError> {
        let key = validate_idempotency_key(idempotency_key)?;
        if amount_sats == 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, key)
                    .with_detail("payment amount must be > 0 sats"),
            );
        }
        if now_unix <= 0 {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, key)
                    .with_detail("payment timestamp must be > 0"),
            );
        }

        // Enforce non-empty Spend PIN authorization token BEFORE touching state or probing idempotency keys.
        let token_present = spend_auth_token.is_some_and(|tok| !tok.trim().is_empty());
        if !token_present {
            return Err(
                DomainError::new(ErrorCode::PinLockedCooldown, MODULE_BOUNDARY, key)
                    .with_detail("spend_auth_token required for outbound payment"),
            );
        }

        let validated = validate_bitcoin_payment_target(target, amount_sats, key)?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, key)
        })?;

        if guard.incoming_by_key.contains_key(key) {
            return Err(DomainError::new(
                ErrorCode::WalletPaymentTargetMismatch,
                MODULE_BOUNDARY,
                key,
            )
            .with_detail("idempotency_key already bound to an incoming payment"));
        }

        // 1. Idempotent replay on identical idempotency_key (fails closed if target/amount differ).
        if let Some(existing) = guard.payments_by_key.get(key) {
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
            return Ok(existing.receipt());
        }

        // 2. 120s duplicate-payment guard (`NEG-07`) across distinct idempotency keys.
        for rec in guard.payments_by_key.values() {
            if rec.canonical_target == validated.canonical_target
                && rec.amount_sats == amount_sats
                && rec.status != PaymentStatus::DefinitelyFailed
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

        // 3. Checked available-balance check preventing overdraft across pending sends.
        if amount_sats > guard.available_balance_sats() {
            return Err(
                DomainError::new(ErrorCode::WalletInsufficientBalance, MODULE_BOUNDARY, key)
                    .with_detail("insufficient available sats balance"),
            );
        }

        // 4. Determine immediate vs PENDING_VERIFICATION state strictly via adapter settlement mode.
        let (status, settle_on_reconcile) = match guard.settlement_mode {
            SparkSettlementMode::Immediate => {
                let next_bal = guard.balance_sats.checked_sub(amount_sats).ok_or_else(|| {
                    DomainError::new(ErrorCode::WalletInsufficientBalance, MODULE_BOUNDARY, key)
                })?;
                guard.balance_sats = next_bal;
                (PaymentStatus::Settled, true)
            }
            SparkSettlementMode::PendingThenSettle => (PaymentStatus::PendingVerification, true),
            SparkSettlementMode::PendingThenFail => (PaymentStatus::PendingVerification, false),
        };

        let default_label = match validated.kind {
            PaymentTargetKind::Bolt11Mainnet => "Lightning Invoice",
            PaymentTargetKind::SparkAddress => "Spark Transfer",
            PaymentTargetKind::LnurlHttps | PaymentTargetKind::LightningAddress => {
                "Lightning Address Payment"
            }
            PaymentTargetKind::BitcoinL1Mainnet => "Bitcoin On-Chain Withdraw",
        };
        let clean_label = sanitize_activity_label(label, default_label);

        guard.payments_by_key.insert(
            key.to_string(),
            StoredPaymentRecord {
                idempotency_key: key.to_string(),
                canonical_target: validated.canonical_target,
                amount_sats,
                status,
                created_at_unix: now_unix,
                settle_on_reconcile,
            },
        );
        guard.activities.push(WalletActivityRecord {
            idempotency_key: key.to_string(),
            direction: ActivityDirection::Send,
            label: clean_label,
            amount_sats,
            status,
            timestamp_unix: now_unix,
            counterparty_address: None,
            counterparty_pubkey: None,
            memo: None,
        });

        Ok(PaymentReceipt {
            idempotency_key: key.to_string(),
            status,
            amount_sats,
        })
    }

    /// Zeroizes and clears all volatile in-memory wallet session data (poisoned-lock safe).
    pub fn wipe_session_state(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for inv in &mut guard.pending_invoices {
            inv.invoice.zeroize();
            inv.amount_sats = 0;
            inv.created_at_unix = 0;
        }
        guard.pending_invoices.clear();

        for (_, mut rec) in std::mem::take(&mut guard.payments_by_key) {
            rec.idempotency_key.zeroize();
            rec.canonical_target.zeroize();
            rec.amount_sats = 0;
            rec.created_at_unix = 0;
        }
        for (_, mut inc) in std::mem::take(&mut guard.incoming_by_key) {
            inc.idempotency_key.zeroize();
            inc.amount_sats = 0;
        }
        for act in &mut guard.activities {
            act.idempotency_key.zeroize();
            act.label.zeroize();
            act.amount_sats = 0;
            act.timestamp_unix = 0;
            if let Some(ref mut v) = act.counterparty_address {
                v.zeroize();
            }
            act.counterparty_address = None;
            if let Some(ref mut v) = act.counterparty_pubkey {
                v.zeroize();
            }
            act.counterparty_pubkey = None;
            if let Some(ref mut v) = act.memo {
                v.zeroize();
            }
            act.memo = None;
        }
        guard.activities.clear();
        for (_, mut addr) in std::mem::take(&mut guard.bound_addresses) {
            zeroize_bound_address(&mut addr);
        }
        guard.balance_sats = 0;
        guard.invoice_seq = 0;
        guard.settlement_mode = SparkSettlementMode::Immediate;
        guard.simulated_quote_fee_sats = None;
    }
}

impl WalletPaymentPort for SparkWalletAdapter {
    fn create_receive_invoice(
        &self,
        amount_sats: u64,
        now_unix: i64,
    ) -> Result<String, DomainError> {
        if amount_sats == 0 || amount_sats > MAX_INVOICE_SATS {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-receive",
            )
            .with_detail("receive invoice amount must be within 1..=100_000_000 sats"));
        }
        if now_unix <= 0 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-receive",
            )
            .with_detail("receive invoice timestamp must be > 0"));
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                "spark-receive",
            )
        })?;

        let seq = guard.invoice_seq.checked_add(1).ok_or_else(|| {
            DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-receive",
            )
            .with_detail("invoice sequence overflow")
        })?;
        guard.invoice_seq = seq;

        let nano = amount_sats.checked_mul(10).ok_or_else(|| {
            DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-receive",
            )
            .with_detail("invoice nano-BTC conversion overflow")
        })?;
        let hrp = Hrp::parse(&format!("lnbc{nano}n")).map_err(|_| {
            DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-receive",
            )
            .with_detail("invalid BOLT11 HRP")
        })?;

        let preimage = format!("spark-invoice-v1:{seq}:{amount_sats}:{now_unix}");
        let digest = Sha256::digest(preimage.as_bytes());
        let mut data_fe5: Vec<Fe32> = Vec::with_capacity(27);
        data_fe5.push(Fe32::P);
        data_fe5.extend(digest[..16].iter().copied().bytes_to_fes());
        let invoice: String = data_fe5
            .into_iter()
            .with_checksum::<Bech32>(&hrp)
            .chars()
            .collect();

        guard.pending_invoices.push(PendingInvoiceRecord {
            invoice: invoice.clone(),
            amount_sats,
            created_at_unix: now_unix,
        });

        Ok(invoice)
    }

    fn execute_payment(
        &self,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        spend_auth_token: Option<&str>,
        now_unix: i64,
    ) -> Result<PaymentReceipt, DomainError> {
        self.execute_payment_with_label(
            idempotency_key,
            target,
            amount_sats,
            "",
            spend_auth_token,
            now_unix,
        )
    }

    fn reconcile_pending_payment(
        &self,
        idempotency_key: &str,
    ) -> Result<PaymentReceipt, DomainError> {
        let key = validate_idempotency_key(idempotency_key)?;
        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, key)
        })?;

        let (current_status, amount_sats, settle_on_reconcile) = match guard.payments_by_key.get(key)
        {
            Some(rec) => (rec.status, rec.amount_sats, rec.settle_on_reconcile),
            None => {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    key,
                )
                .with_detail("unknown idempotency_key for reconciliation"));
            }
        };

        let next_status = if current_status == PaymentStatus::PendingVerification {
            if settle_on_reconcile {
                let next_bal = guard.balance_sats.checked_sub(amount_sats).ok_or_else(|| {
                    DomainError::new(ErrorCode::WalletInsufficientBalance, MODULE_BOUNDARY, key)
                        .with_detail("insufficient balance during pending reconciliation")
                })?;
                guard.balance_sats = next_bal;
                PaymentStatus::Settled
            } else {
                PaymentStatus::DefinitelyFailed
            }
        } else {
            current_status
        };

        if let Some(rec) = guard.payments_by_key.get_mut(key) {
            rec.status = next_status;
        }
        if next_status != current_status {
            for act in &mut guard.activities {
                if act.idempotency_key == key && act.direction == ActivityDirection::Send {
                    act.status = next_status;
                }
            }
        }

        Ok(PaymentReceipt {
            idempotency_key: key.to_string(),
            status: next_status,
            amount_sats,
        })
    }
}

/// Pure L1 fee-ratio warning helper (`SEC-P1-007` / `FE-04`):
/// returns `true` iff `fee_sats` is strictly `> 20%` of `amount_sats` (`fee_sats * 5 > amount_sats`).
/// Uses overflow-safe `u128` fixed-point math against `L1_EXIT_FEE_RATIO_WARN_BPS` (`2000` bps).
#[must_use]
pub fn is_l1_fee_warning(amount_sats: u64, fee_sats: u64) -> bool {
    if amount_sats == 0 {
        return false;
    }
    (fee_sats as u128) * 10_000 > (amount_sats as u128) * (L1_EXIT_FEE_RATIO_WARN_BPS as u128)
}

/// Strictly validates a Bitcoin-only payment target (`SEC-P3-05`), rejecting plaintext `http://`
/// LNURL, testnet/signet/regtest prefixes, L1 on-chain dust (`< 546 sats`), non-Bitcoin assets,
/// and malformed inputs.
pub fn validate_bitcoin_payment_target(
    raw_target: &str,
    amount_sats: u64,
    trace_id: &str,
) -> Result<ValidatedPaymentTarget, DomainError> {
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

    // 1. Plaintext HTTP LNURL strictly blocked fail-closed (`NEG-03`).
    if lower.starts_with("http://") {
        validate_lnurl_endpoint_https(&lower, trace_id)?;
    }

    // 2. HTTPS LNURL-pay endpoint (`https://...` with valid public domain & default port 443).
    if lower.starts_with("https://") {
        let canonical = validate_https_lnurl_target(trimmed, trace_id)?;
        return Ok(ValidatedPaymentTarget {
            kind: PaymentTargetKind::LnurlHttps,
            canonical_target: canonical,
        });
    }

    // 3. Explicit fail-closed rejection of Bitcoin testnet/signet/regtest prefixes BEFORE mainnet checks.
    if lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        validate_l1_address_network(trimmed, BitcoinNetwork::Mainnet, trace_id)?;
    }
    if lower.starts_with("lntb") || lower.starts_with("lnbcrt") || lower.starts_with("lntbs") {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("non-mainnet BOLT11 invoice rejected (Bitcoin mainnet only)"),
        );
    }
    if lower.starts_with("sparkt1")
        || lower.starts_with("sparkrt1")
        || lower.starts_with("sparks1")
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("non-mainnet Spark address rejected (Bitcoin mainnet only)"),
        );
    }

    // 4. Mainnet BOLT11 (`lnbc...`) with real BIP-173 Bech32 polymod & HRP amount cross-check (`SEC-FT2-01`).
    if lower.starts_with("lnbc") {
        if let Some(decoded_sats) = validate_mainnet_bolt11(trimmed, trace_id)? {
            if decoded_sats != amount_sats {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "BOLT11 invoice HRP amount disagrees with requested payment amount_sats",
                ));
            }
        }
        return Ok(ValidatedPaymentTarget {
            kind: PaymentTargetKind::Bolt11Mainnet,
            canonical_target: lower,
        });
    }

    // 5. Mainnet Spark address (`spark1...`).
    if lower.starts_with("spark1") {
        validate_mainnet_spark_address(trimmed, &lower, trace_id)?;
        return Ok(ValidatedPaymentTarget {
            kind: PaymentTargetKind::SparkAddress,
            canonical_target: lower,
        });
    }

    // 6. Mainnet Bitcoin L1 SegWit v0 (`bc1q...`, Bech32) / Taproot v1 (`bc1p...`, Bech32m)
    // with canonical checksum verification and mandatory 546-sat dust floor.
    if lower.starts_with("bc1") {
        if !is_uniform_ascii_case(trimmed)
            || !(lower.starts_with("bc1q") || lower.starts_with("bc1p"))
        {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("L1 address must be uniform-case mainnet bc1q or bc1p"));
        }
        validate_l1_address_network(&lower, BitcoinNetwork::Mainnet, trace_id)?;
        let (hrp, witness_version, witness_program) =
            bech32::segwit::decode(trimmed).map_err(|_| {
                DomainError::new(
                    ErrorCode::WalletOnchainAddressInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("invalid mainnet L1 Bech32/Bech32m address or checksum")
            })?;
        let valid_mainnet_segwit = hrp == bech32::hrp::BC
            && ((witness_version == bech32::segwit::VERSION_0
                && (witness_program.len() == 20 || witness_program.len() == 32))
                || (witness_version == bech32::segwit::VERSION_1
                    && witness_program.len() == 32));
        if !valid_mainnet_segwit {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("L1 address must be mainnet bc1q (v0 20/32B) or bc1p (v1 32B)"));
        }
        if amount_sats < L1_DUST_MIN_SATS {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainDustBelowMin,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("L1 on-chain withdrawal below 546 sats dust floor"));
        }
        return Ok(ValidatedPaymentTarget {
            kind: PaymentTargetKind::BitcoinL1Mainnet,
            canonical_target: lower,
        });
    }

    // 7. Lightning Address (`user@domain`).
    if trimmed.contains('@') {
        validate_lightning_address(&lower, trace_id)?;
        return Ok(ValidatedPaymentTarget {
            kind: PaymentTargetKind::LightningAddress,
            canonical_target: lower,
        });
    }

    // 8. Mainnet Bitcoin L1 Base58Check P2PKH (`1...`, version 0x00) / P2SH (`3...`, version 0x05)
    // with canonical double-SHA256 checksum verification & 546-sat dust floor (`CR-P4S3-08`).
    if trimmed.starts_with('1') || trimmed.starts_with('3') {
        validate_l1_address_network(trimmed, BitcoinNetwork::Mainnet, trace_id)?;
        let Some(decoded) = decode_base58check_25(trimmed) else {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid mainnet L1 Base58Check address or checksum"));
        };
        let version = decoded[0];
        let valid_mainnet_version = (trimmed.starts_with('1') && version == 0x00)
            || (trimmed.starts_with('3') && version == 0x05);
        if !valid_mainnet_version {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Base58Check version byte must be mainnet P2PKH (0x00) or P2SH (0x05)"));
        }
        if amount_sats < L1_DUST_MIN_SATS {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainDustBelowMin,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("L1 on-chain withdrawal below 546 sats dust floor"));
        }
        return Ok(ValidatedPaymentTarget {
            kind: PaymentTargetKind::BitcoinL1Mainnet,
            canonical_target: trimmed.to_string(),
        });
    }

    // 9. Explicit fail-closed rejection of Bitcoin testnet/signet Base58Check L1 (`m`/`n` 0x6f, `2` 0xc4).
    if trimmed.starts_with('m') || trimmed.starts_with('n') || trimmed.starts_with('2') {
        let is_testnet_base58 = decode_base58check_25(trimmed)
            .is_some_and(|d| matches!(d[0], 0x6f | 0xc4))
            || ((26..=35).contains(&trimmed.len())
                && trimmed.bytes().all(|b| base58_digit(b).is_some()));
        if is_testnet_base58 {
            return Err(DomainError::new(
                ErrorCode::WalletOnchainAddressInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("non-mainnet Base58Check L1 address rejected (Bitcoin mainnet only)"));
        }
    }

    Err(
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("unsupported or non-Bitcoin payment target"),
    )
}

/// Panic-free pure-Rust Bitcoin Base58Check 25-byte decoder (`CR-P4S3-08`).
/// Verifies `1B version + 20B payload + 4B double-SHA256 checksum` in constant time.
pub(crate) fn decode_base58check_25(input: &str) -> Option<[u8; 25]> {
    if input.is_empty() || input.len() > 64 {
        return None;
    }

    let leading_zeros = input.bytes().take_while(|&b| b == b'1').count();
    let mut digits: Vec<u8> = Vec::with_capacity(input.len());

    for b in input.bytes() {
        let mut carry = u32::from(base58_digit(b)?);
        for slot in &mut digits {
            carry += u32::from(*slot) * 58;
            *slot = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            digits.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }

    if leading_zeros.checked_add(digits.len())? != 25 {
        return None;
    }

    let mut out = [0u8; 25];
    for (dst, src) in out[leading_zeros..].iter_mut().zip(digits.into_iter().rev()) {
        *dst = src;
    }

    let payload = &out[..21];
    let checksum = &out[21..25];
    let first = Sha256::digest(payload);
    let second = Sha256::digest(first);
    if !ct_eq_4(checksum, &second[..4]) {
        return None;
    }

    Some(out)
}

fn ct_eq_4(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 4 || b.len() != 4 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..4 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

pub(crate) const fn base58_digit(b: u8) -> Option<u8> {
    match b {
        b'1'..=b'9' => Some(b - b'1'),
        b'A'..=b'H' => Some(b - b'A' + 9),
        b'J'..=b'N' => Some(b - b'J' + 17),
        b'P'..=b'Z' => Some(b - b'P' + 22),
        b'a'..=b'k' => Some(b - b'a' + 33),
        b'm'..=b'z' => Some(b - b'm' + 44),
        _ => None,
    }
}

pub(crate) fn validate_idempotency_key(key: &str) -> Result<&str, DomainError> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(DomainError::new(
            ErrorCode::WalletInvoiceMalformed,
            MODULE_BOUNDARY,
            "spark-invalid-key",
        )
        .with_detail("idempotency_key must be 1..=128 printable non-whitespace ASCII bytes"));
    }
    Ok(trimmed)
}

fn sanitize_activity_label(raw: &str, default_label: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_LEN)
        .collect();
    if cleaned.is_empty() {
        default_label.to_string()
    } else {
        cleaned
    }
}

pub(crate) fn is_uniform_ascii_case(s: &str) -> bool {
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    !(has_upper && has_lower)
}

fn zeroize_bound_address(addr: &mut BoundLightningAddressRecord) {
    addr.handle.zeroize();
    addr.domain.zeroize();
    addr.lud16.zeroize();
    if let Some(ref mut prior) = addr.prior_community_handle {
        prior.zeroize();
    }
    addr.prior_community_handle = None;
    if let Some(ref mut perm) = addr.permanent_lud16 {
        perm.zeroize();
    }
    addr.permanent_lud16 = None;
    if let Some(ref mut alias) = addr.community_alias_lud16 {
        alias.zeroize();
    }
    addr.community_alias_lud16 = None;
    if let Some(ref mut dom) = addr.community_alias_domain {
        dom.zeroize();
    }
    addr.community_alias_domain = None;
    addr.community_alias_mode = None;
    if let Some(ref mut notice) = addr.fallback_notice {
        notice.zeroize();
    }
    addr.fallback_notice = None;
    addr.updated_at_unix = 0;
    addr.reserved_until_unix = None;
    addr.payout_target_changed_at_unix = None;
}

/// Validates a mainnet BOLT11 invoice via real BIP-173 Bech32 polymod checksum (`bech32 = "0.11"`),
/// uniform case, length `<= 2048`, mainnet `lnbc` HRP, and strict integer satoshi HRP decoding
/// (`1..=100_000_000` sats, rejecting leading zeros, unknown multipliers, or sub-satoshi fractions).
/// Returns `Ok(Some(sats))` for explicit-amount invoices or `Ok(None)` for amountless `lnbc1...`.
fn validate_mainnet_bolt11(raw: &str, trace_id: &str) -> Result<Option<u64>, DomainError> {
    if !is_uniform_ascii_case(raw) || raw.len() < 20 || raw.len() > MAX_BOLT11_LEN {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("malformed BOLT11 mainnet invoice"),
        );
    }

    let checked = CheckedHrpstring::new::<Bolt11Bech32>(raw).map_err(|_| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("invalid BOLT11 Bech32 encoding or BIP-173 checksum")
    })?;

    if checked.data_part_ascii_no_checksum().len() < 6 {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("BOLT11 payload shorter than minimum length"),
        );
    }

    let hrp_lower = checked.hrp().as_str().to_ascii_lowercase();
    let Some(amount_part) = hrp_lower.strip_prefix("lnbc") else {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("BOLT11 must use Bitcoin mainnet lnbc HRP"),
        );
    };

    parse_bolt11_hrp_amount_sats(amount_part, trace_id)
}

pub(crate) fn parse_bolt11_hrp_amount_sats(
    amount_part: &str,
    trace_id: &str,
) -> Result<Option<u64>, DomainError> {
    if amount_part.is_empty() {
        return Ok(None);
    }

    let bytes = amount_part.as_bytes();
    let (digits_str, mult) = match bytes.last().copied() {
        Some(m @ (b'm' | b'u' | b'n' | b'p')) => (&amount_part[..bytes.len() - 1], Some(m)),
        Some(b'0'..=b'9') => (amount_part, None),
        _ => {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid BOLT11 HRP amount multiplier"));
        }
    };

    let digit_bytes = digits_str.as_bytes();
    if digit_bytes.is_empty()
        || digit_bytes.len() > 15
        || !(b'1'..=b'9').contains(&digit_bytes[0])
        || !digit_bytes.iter().all(u8::is_ascii_digit)
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid BOLT11 HRP digits or forbidden leading zero"),
        );
    }

    let value: u128 = digits_str.parse::<u128>().map_err(|_| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("BOLT11 HRP amount parse overflow")
    })?;

    let sats_u128 = match mult {
        None => value.checked_mul(100_000_000),
        Some(b'm') => value.checked_mul(100_000),
        Some(b'u') => value.checked_mul(100),
        Some(b'n') => {
            if value % 10 != 0 {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("sub-satoshi nano-BTC BOLT11 invoice rejected"));
            }
            Some(value / 10)
        }
        Some(b'p') => {
            if value % 10_000 != 0 {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("sub-satoshi pico-BTC BOLT11 invoice rejected"));
            }
            Some(value / 10_000)
        }
        Some(_) => None,
    }
    .ok_or_else(|| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("BOLT11 HRP satoshi conversion overflow")
    })?;

    if sats_u128 == 0 || sats_u128 > u128::from(MAX_INVOICE_SATS) {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("BOLT11 HRP amount out of bounds (must be 1..=100_000_000 sats)"),
        );
    }

    Ok(Some(sats_u128 as u64))
}

fn validate_mainnet_spark_address(
    raw: &str,
    lower: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    if !is_uniform_ascii_case(raw) || lower.len() < 16 || lower.len() > 256 {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("malformed Spark address"),
        );
    }
    let payload = &lower["spark1".len()..];
    if payload.len() < 10
        || !payload
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid Spark address payload"),
        );
    }
    Ok(())
}

fn validate_https_lnurl_target(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    if raw.contains('#') {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("URL fragment '#' forbidden in HTTPS LNURL target"),
        );
    }

    // Reject mixed-case scheme tricks cleanly while normalizing scheme+host
    let rest = raw
        .get(8..)
        .filter(|_| raw.len() > 8 && raw[..8].eq_ignore_ascii_case("https://"))
        .ok_or_else(|| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid https:// LNURL target")
        })?;

    let (authority, raw_path) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let normalized_path = if raw_path == "/" { "" } else { raw_path };

    if authority.is_empty() || authority.contains('@') {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("empty host or embedded credentials forbidden in LNURL"),
        );
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            if h.contains(':') {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("invalid host/port in HTTPS LNURL"));
            }
            let p = p_str.parse::<u16>().map_err(|_| {
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("invalid port in HTTPS LNURL")
            })?;
            (h, p)
        }
        None => (authority, 443),
    };

    if port != 443 {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("only default HTTPS port 443 allowed for LNURL"),
        );
    }

    let host_lower = host.to_ascii_lowercase();
    if !is_valid_public_domain(&host_lower) {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL host must be a valid public domain"),
        );
    }

    let normalized = format!("https://{host_lower}{normalized_path}");
    validate_lnurl_endpoint_https(&normalized, trace_id)?;
    Ok(normalized)
}

fn validate_lightning_address(lower: &str, trace_id: &str) -> Result<(), DomainError> {
    if lower.contains("://") || lower.contains('/') || lower.contains('?') || lower.contains('#') {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("malformed Lightning address"),
        );
    }
    let Some((user, domain)) = lower.split_once('@') else {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("missing @ in Lightning address"),
        );
    };
    if domain.contains('@')
        || user.is_empty()
        || user.len() > 64
        || user.starts_with('.')
        || user.ends_with('.')
        || user.contains("..")
        || !user.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b'+')
        })
        || !is_valid_public_domain(domain)
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid Lightning address user or domain"),
        );
    }
    Ok(())
}

fn is_valid_public_domain(domain: &str) -> bool {
    is_valid_public_fqdn(domain)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod bolt11_and_reset_tests {
    use super::*;

    fn encode_test_bolt11(hrp_str: &str) -> String {
        let hrp = Hrp::parse(hrp_str).unwrap();
        let data: Vec<Fe32> = std::iter::once(Fe32::P)
            .chain([0x42u8; 16].iter().copied().bytes_to_fes())
            .collect();
        data.into_iter().with_checksum::<Bech32>(&hrp).chars().collect()
    }

    #[test]
    fn bolt11_bech32_checksum_sanity_and_hrp_cross_check() {
        Bolt11Bech32::sanity_check();

        let wallet = SparkWalletAdapter::new(500_000);
        // Out-of-bounds (> 1 BTC) invoice creation rejected
        assert_eq!(
            wallet
                .create_receive_invoice(100_000_001, 1_700_000_000)
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );

        let inv = wallet.create_receive_invoice(2_500, 1_700_000_000).unwrap();
        assert!(inv.starts_with("lnbc25000n1p"));
        // Verify with standard bech32::Bech32 decoder
        let checked = CheckedHrpstring::new::<Bech32>(&inv).unwrap();
        assert_eq!(checked.hrp().as_str(), "lnbc25000n");

        // Exact amount passes (both lowercase and uniform uppercase)
        assert_eq!(
            validate_bitcoin_payment_target(&inv, 2_500, "t-ok")
                .unwrap()
                .kind,
            PaymentTargetKind::Bolt11Mainnet
        );
        assert_eq!(
            validate_bitcoin_payment_target(&inv.to_ascii_uppercase(), 2_500, "t-upper")
                .unwrap()
                .kind,
            PaymentTargetKind::Bolt11Mainnet
        );

        // Mismatched amount_sats fails closed with WalletPaymentTargetMismatch
        assert_eq!(
            validate_bitcoin_payment_target(&inv, 2_501, "t-mismatch")
                .unwrap_err()
                .code,
            ErrorCode::WalletPaymentTargetMismatch
        );

        // Tampered checksum character fails closed with WalletInvoiceMalformed
        let mut tampered = inv.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'q' { 'p' } else { 'q' });
        assert_eq!(
            validate_bitcoin_payment_target(&tampered, 2_500, "t-badck")
                .unwrap_err()
                .code,
            ErrorCode::WalletInvoiceMalformed
        );

        // Valid amountless BOLT11 accepted
        let amountless = encode_test_bolt11("lnbc");
        assert_eq!(
            validate_bitcoin_payment_target(&amountless, 1_234, "t-amtless")
                .unwrap()
                .kind,
            PaymentTargetKind::Bolt11Mainnet
        );

        // Sub-satoshi, leading zero, zero amount, and > 1 BTC rejected
        for bad_hrp in ["lnbc15n", "lnbc500p", "lnbc0500n", "lnbc0n", "lnbc2", "lnbc1001m"] {
            let bad = encode_test_bolt11(bad_hrp);
            assert_eq!(
                validate_bitcoin_payment_target(&bad, 1_000, "t-badhrp")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletInvoiceMalformed,
                "expected reject for HRP {bad_hrp}"
            );
        }
    }

    #[test]
    fn reset_to_community_lightning_address_restores_prior_or_unclaimed_and_stamps_shop_antiswap() {
        let wallet = SparkWalletAdapter::new(0);
        let now = 1_700_000_000;

        // 1. Reserve Personal community handle -> BYO override -> second BYO override -> reset restores original handle
        let res = wallet
            .reserve_lightning_handle(
                ProfileSlot::Personal,
                "mama_grace",
                "kijiji.app",
                CommunityLnurlMode::SharedFallbackDomain,
                now,
                WalletBackupState::Active,
                "t-res",
            )
            .unwrap();
        assert_eq!(res.prior_community_handle.as_deref(), Some("mama_grace"));

        let byo1 = wallet
            .set_byo_lightning_address(
                ProfileSlot::Personal,
                "grace@blink.sv",
                WalletBackupState::Active,
                now + 10,
                "t-byo1",
            )
            .unwrap();
        assert_eq!(byo1.state, LightningAddressState::ActiveByoOverride);
        assert_eq!(byo1.prior_community_handle.as_deref(), Some("mama_grace"));

        let byo2 = wallet
            .set_byo_lightning_address(
                ProfileSlot::Personal,
                "grace2@getalby.com",
                WalletBackupState::Active,
                now + 20,
                "t-byo2",
            )
            .unwrap();
        assert_eq!(byo2.prior_community_handle.as_deref(), Some("mama_grace"));

        let restored = wallet
            .reset_to_community_lightning_address(
                ProfileSlot::Personal,
                "kimbo.example",
                CommunityLnurlMode::BreezManagedCustomDomain,
                WalletBackupState::Active,
                now + 30,
                "t-rst",
            )
            .unwrap();
        assert_eq!(restored.state, LightningAddressState::ActiveSparkBound);
        assert_eq!(restored.handle, "mama_grace");
        assert_eq!(restored.lud16, "mama_grace@kimbo.example");
        assert_eq!(restored.payout_target_changed_at_unix, None);

        // 2. Shop with NO prior community handle -> BYO override -> reset transitions to Unclaimed AND stamps 72h anti-swap!
        let _ = wallet
            .set_byo_lightning_address(
                ProfileSlot::Shop,
                "stall@pay.kimbo.example",
                WalletBackupState::Active,
                now + 40,
                "t-shop-byo",
            )
            .unwrap();
        let shop_unclaimed = wallet
            .reset_to_community_lightning_address(
                ProfileSlot::Shop,
                "kijiji.app",
                CommunityLnurlMode::SharedFallbackDomain,
                WalletBackupState::Active,
                now + 100,
                "t-shop-rst",
            )
            .unwrap();
        assert_eq!(shop_unclaimed.state, LightningAddressState::Unclaimed);
        assert!(shop_unclaimed.handle.is_empty());
        assert!(shop_unclaimed.lud16.is_empty());
        assert_eq!(shop_unclaimed.payout_target_changed_at_unix, Some(now + 100));

        // 3. Decision A2 enforced fail-closed
        assert_eq!(
            wallet
                .reset_to_community_lightning_address(
                    ProfileSlot::Personal,
                    "kijiji.app",
                    CommunityLnurlMode::SharedFallbackDomain,
                    WalletBackupState::LockedUnbacked,
                    now + 120,
                    "t-locked",
                )
                .unwrap_err()
                .code,
            ErrorCode::WalletBackupRequired
        );
    }
}
