//! Tier-1 Non-Custodial Bitcoin-Only Spark Wallet Adapter (`crates/adapter-wallet-spark`, `BC-03`).
//!
//! Implements [`core_ports::WalletPaymentPort`] with strict Bitcoin-only target validation
//! (`SEC-P3-05`), checked integer balance accounting (zero underflow/overflow), `120s`
//! duplicate-payment protection (`NEG-07`), idempotent `PENDING_VERIFICATION` reconciliation,
//! L1 dust-floor (`< 546 sats`) & `> 20%` fee-warning helpers, redacted `Debug` output, and
//! zeroized session-wipe support (`DAG-01`, `DAG-05`).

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
    BitcoinNetwork, CommunityLnurlMode, DomainError, ErrorCode, LightningAddressState,
    PaymentStatus, ProfileSlot, WalletBackupState, DEFAULT_HANDLE_RESERVATION_TTL_SECONDS,
    L1_DUST_MIN_SATS, L1_EXIT_FEE_RATIO_WARN_BPS, PAYMENT_DUPLICATE_WINDOW_SECONDS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use zeroize::Zeroize;

pub use core_ports::{ActivityDirection, WalletActivityRecord};
pub use core_protocol_engine::commerce::is_dust_exit_warning;

const MODULE_BOUNDARY: &str = "adapter-wallet-spark";
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
const MAX_LABEL_LEN: usize = 120;

/// Metadata recorded when a Spark/BOLT11 receive invoice is generated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInvoiceRecord {
    pub invoice: String,
    pub amount_sats: u64,
    pub created_at_unix: i64,
}

/// Deterministic offline wallet-bound Lightning Address state per `ProfileSlot` (`Personal` / `Shop`).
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
        let prior_changed_at = guard
            .bound_addresses
            .get(&slot)
            .and_then(|r| r.payout_target_changed_at_unix);
        let prior_active_lud16 = guard
            .bound_addresses
            .get(&slot)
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

        let record = BoundLightningAddressRecord {
            slot,
            handle: norm_handle,
            domain: domain_lower,
            lud16,
            state,
            address_rail_mode: mode,
            reserved_until_unix,
            updated_at_unix: now_unix,
            payout_target_changed_at_unix,
        };
        guard.bound_addresses.insert(slot, record.clone());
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
                promoted.push(rec.clone());
            }
        }
        promoted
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

        let existing_mode = guard
            .bound_addresses
            .get(&slot)
            .map(|r| r.address_rail_mode)
            .unwrap_or(CommunityLnurlMode::SharedFallbackDomain);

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
        };
        guard.bound_addresses.insert(slot, record.clone());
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
        }
        guard.activities.clear();
        for (_, mut addr) in std::mem::take(&mut guard.bound_addresses) {
            addr.handle.zeroize();
            addr.domain.zeroize();
            addr.lud16.zeroize();
            addr.updated_at_unix = 0;
            addr.reserved_until_unix = None;
            addr.payout_target_changed_at_unix = None;
        }
        guard.balance_sats = 0;
        guard.invoice_seq = 0;
        guard.settlement_mode = SparkSettlementMode::Immediate;
    }
}

impl WalletPaymentPort for SparkWalletAdapter {
    fn create_receive_invoice(
        &self,
        amount_sats: u64,
        now_unix: i64,
    ) -> Result<String, DomainError> {
        if amount_sats == 0 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                "spark-receive",
            )
            .with_detail("receive invoice amount must be > 0 sats"));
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

        let preimage = format!("spark-invoice-v1:{seq}:{amount_sats}:{now_unix}");
        let digest = Sha256::digest(preimage.as_bytes());
        let prefix_hex = hex::encode(&digest[..16]);
        let invoice = format!("lnbc{amount_sats}n1p{prefix_hex}");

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

    // 4. Mainnet BOLT11 (`lnbc...`).
    if lower.starts_with("lnbc") {
        validate_mainnet_bolt11(trimmed, &lower, trace_id)?;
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
fn decode_base58check_25(input: &str) -> Option<[u8; 25]> {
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

const fn base58_digit(b: u8) -> Option<u8> {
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

fn validate_idempotency_key(key: &str) -> Result<&str, DomainError> {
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

fn is_uniform_ascii_case(s: &str) -> bool {
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    !(has_upper && has_lower)
}

fn validate_mainnet_bolt11(raw: &str, lower: &str, trace_id: &str) -> Result<(), DomainError> {
    if !is_uniform_ascii_case(raw) || lower.len() < 20 || lower.len() > 2048 {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("malformed BOLT11 mainnet invoice"),
        );
    }

    let rem = &lower[4..];
    let digits_end = rem.bytes().take_while(|b| b.is_ascii_digit()).count();

    let payload = if digits_end > 0 {
        let sep_pos = match rem.as_bytes().get(digits_end) {
            Some(b'm' | b'u' | b'n' | b'p') => digits_end + 1,
            _ => digits_end,
        };
        if rem.as_bytes().get(sep_pos) == Some(&b'1') {
            &rem[sep_pos + 1..]
        } else if digits_end == 1 && rem.starts_with('1') {
            // Amountless BOLT11 (`lnbc1<payload>`)
            &rem[1..]
        } else {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid BOLT11 amount/separator format"));
        }
    } else {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("missing BOLT11 separator '1'"),
        );
    };

    if payload.len() < 12
        || !payload
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid BOLT11 payload characters or length"),
        );
    }

    Ok(())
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
