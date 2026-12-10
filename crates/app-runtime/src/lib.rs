//! Tier-1 Single Application Runtime & Future `flutter_rust_bridge` v2 FFI Entrypoint (`crates/app-runtime/src/lib.rs`).
//!
//! Injects `Arc<dyn ClockPort>` strictly inside the runtime (`SEC-P4S1-03`) so untrusted UI/FFI
//! callers can NEVER spoof Spend PIN or rate-freshness timestamps.

pub mod ffi_cabi;
pub mod queries;
pub mod security;

#[cfg(feature = "test-ffi-harness")]
use adapter_wallet_spark::SparkSettlementMode;
use adapter_wallet_spark::SparkWalletAdapter;
use core_ports::{ClockPort, EntropyPort, PaymentReceipt, WalletPaymentPort};
use core_types::{DomainError, ErrorCode, WalletBackupState, WALLET_BACKUP_QUIZ_WORDS};
use queries::{
    build_home_snapshot, build_wallet_snapshot, CityWeatherCode, HomeSnapshotDto, WalletSnapshotDto,
};
use security::{RuntimeSecurityBoundary, RuntimeWebAuthMode};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DEFAULT_COMMUNITY_NAME: &str = "Bitcoin Babies · Kimbo, Ruiru";
const DEFAULT_FIAT_CURRENCY: &str = "KES";
const DEFAULT_SATS_PER_FIAT_MAJOR_X100: u64 = 1_000;

/// Zeroizing Spend PIN wrapper that unconditionally wipes RAM on drop and redacts `Debug` output (`SEC-P4S3-03`, `SEC-P4S3-04`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedPin(String);

impl RedactedPin {
    #[must_use]
    pub fn new(pin: impl Into<String>) -> Self {
        Self(pin.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for RedactedPin {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for RedactedPin {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for RedactedPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED_PIN>")
    }
}

/// Canonical JSON command envelope for FFI / host-parity dispatch across Flutter and Rust.
/// Zero caller-supplied clock parameters (`SEC-P4S1-03`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum RuntimeCommand {
    RequestReceiveInvoice {
        amount_sats: u64,
    },
    RequestSendPayment {
        amount_sats: u64,
    },
    CreateReceiveInvoice {
        amount_sats: u64,
    },
    ExecuteSendPayment {
        idempotency_key: String,
        target: String,
        amount_sats: u64,
        #[serde(default)]
        label: String,
    },
    ReconcilePendingPayment {
        idempotency_key: String,
    },
    UnlockSpendPin {
        pin: RedactedPin,
    },
    PairWebNip46 {
        encryption_scheme: String,
    },
    ConnectWebNip07 {
        extension_present: bool,
    },
    LockAndWipeSession,
}

impl fmt::Debug for RuntimeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestReceiveInvoice { amount_sats } => f
                .debug_struct("RequestReceiveInvoice")
                .field("amount_sats", amount_sats)
                .finish(),
            Self::RequestSendPayment { amount_sats } => f
                .debug_struct("RequestSendPayment")
                .field("amount_sats", amount_sats)
                .finish(),
            Self::CreateReceiveInvoice { amount_sats } => f
                .debug_struct("CreateReceiveInvoice")
                .field("amount_sats", amount_sats)
                .finish(),
            Self::ExecuteSendPayment {
                idempotency_key,
                amount_sats,
                ..
            } => f
                .debug_struct("ExecuteSendPayment")
                .field("idempotency_key", idempotency_key)
                .field("target", &"<REDACTED_TARGET>")
                .field("amount_sats", amount_sats)
                .field("label", &"<REDACTED_LABEL>")
                .finish(),
            Self::ReconcilePendingPayment { idempotency_key } => f
                .debug_struct("ReconcilePendingPayment")
                .field("idempotency_key", idempotency_key)
                .finish(),
            Self::UnlockSpendPin { pin } => f
                .debug_struct("UnlockSpendPin")
                .field("pin", pin)
                .finish(),
            Self::PairWebNip46 { encryption_scheme } => f
                .debug_struct("PairWebNip46")
                .field("encryption_scheme", encryption_scheme)
                .finish(),
            Self::ConnectWebNip07 { extension_present } => f
                .debug_struct("ConnectWebNip07")
                .field("extension_present", extension_present)
                .finish(),
            Self::LockAndWipeSession => f.write_str("LockAndWipeSession"),
        }
    }
}

/// Canonical JSON response envelope preserving typed `ErrorCode` across the Rust↔Dart boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RuntimeCommandResponse {
    Ok { message: String },
    Err { error: DomainError },
}

/// Single runtime entrypoint instantiated by Flutter (Mobile/Desktop/Web) and headless parity tests.
pub struct AppRuntime {
    security: RuntimeSecurityBoundary,
    wallet: SparkWalletAdapter,
    rate_fetched_at_unix: i64,
}

impl AppRuntime {
    #[must_use]
    pub fn new(is_web_surface: bool, clock: Arc<dyn ClockPort>) -> Self {
        let rate_fetched_at_unix = clock.now_unix();
        Self {
            security: RuntimeSecurityBoundary::new(is_web_surface, clock),
            wallet: SparkWalletAdapter::new(0),
            rate_fetched_at_unix,
        }
    }

    #[must_use]
    pub fn security(&self) -> &RuntimeSecurityBoundary {
        &self.security
    }

    #[must_use]
    pub(crate) fn wallet(&self) -> &SparkWalletAdapter {
        &self.wallet
    }

    /// Test-harness-only settlement mode setter for deterministic offline pending/reconciliation tests.
    /// Strictly gated behind `#[cfg(feature = "test-ffi-harness")]` (`SEC-P4S3-01`).
    #[cfg(feature = "test-ffi-harness")]
    pub fn set_wallet_settlement_mode_for_test(&self, mode: SparkSettlementMode) {
        self.wallet.set_settlement_mode(mode);
    }

    #[must_use]
    pub const fn is_web_surface(&self) -> bool {
        self.security.is_web_surface()
    }

    #[must_use]
    pub fn web_auth_mode(&self) -> RuntimeWebAuthMode {
        self.security.web_auth_mode()
    }

    pub fn provision_native_account(
        &self,
        entropy: &dyn EntropyPort,
        initial_spend_pin: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security
            .provision_native_vault(entropy, initial_spend_pin, trace_id)
    }

    pub fn complete_backup_quiz(
        &self,
        word_indices: [usize; WALLET_BACKUP_QUIZ_WORDS],
        user_words: [&str; WALLET_BACKUP_QUIZ_WORDS],
        trace_id: &str,
    ) -> Result<WalletBackupState, DomainError> {
        self.security
            .verify_wallet_backup_quiz(word_indices, user_words, trace_id)
    }

    /// Credits a settled incoming payment into the embedded Bitcoin-only Spark wallet adapter,
    /// strictly guarded by Decision A2 + native-surface enforcement.
    pub fn credit_settled_receive(
        &self,
        idempotency_key: &str,
        label: &str,
        amount_sats: u64,
        trace_id: &str,
    ) -> Result<PaymentReceipt, DomainError> {
        self.security.guard_wallet_receive(amount_sats, trace_id)?;
        self.wallet
            .credit_incoming_payment(idempotency_key, label, amount_sats, self.security.now_unix())
            .map_err(|err| stamp_trace(err, trace_id))
    }

    /// Projects a read-only Wallet Snapshot DTO with strictly Zero-GPS city-level weather metadata
    /// and authoritative Rust `ClockPort` timestamps (`SEC-P4S3-02`).
    #[must_use]
    pub fn query_wallet_snapshot(&self) -> WalletSnapshotDto {
        build_wallet_snapshot(
            self.security.wallet_backup_state(),
            self.wallet.balance_sats(),
            self.wallet.available_balance_sats(),
            DEFAULT_FIAT_CURRENCY,
            DEFAULT_SATS_PER_FIAT_MAJOR_X100,
            self.rate_fetched_at_unix,
            self.security.now_unix(),
            DEFAULT_COMMUNITY_NAME,
            CityWeatherCode::Rainy,
            self.wallet.activities(),
        )
    }

    /// Executes a typed FFI command and returns a structured result with canonical `ErrorCode`.
    pub fn execute_command(&self, cmd: RuntimeCommand, trace_id: &str) -> RuntimeCommandResponse {
        let outcome = match cmd {
            RuntimeCommand::RequestReceiveInvoice { amount_sats } => self
                .security
                .guard_wallet_receive(amount_sats, trace_id)
                .map(|()| format!("receive-allowed-{amount_sats}")),
            RuntimeCommand::RequestSendPayment { amount_sats } => self
                .security
                .guard_wallet_send(amount_sats, trace_id)
                .map(|()| format!("send-allowed-{amount_sats}")),
            RuntimeCommand::CreateReceiveInvoice { amount_sats } => self
                .security
                .guard_wallet_receive(amount_sats, trace_id)
                .and_then(|()| {
                    self.wallet
                        .create_receive_invoice(amount_sats, self.security.now_unix())
                        .map_err(|err| stamp_trace(err, trace_id))
                }),
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key,
                mut target,
                amount_sats,
                mut label,
            } => {
                let outcome = self
                    .security
                    .guard_wallet_send(amount_sats, trace_id)
                    .and_then(|()| {
                        let now = self.security.now_unix();
                        let spend_auth = Zeroizing::new(format!("runtime-spend-auth-{now}"));
                        let receipt = self
                            .wallet
                            .execute_payment_with_label(
                                &idempotency_key,
                                &target,
                                amount_sats,
                                &label,
                                Some(spend_auth.as_str()),
                                now,
                            )
                            .map_err(|err| stamp_trace(err, trace_id))?;
                        encode_receipt(&receipt, trace_id)
                    });
                target.zeroize();
                label.zeroize();
                outcome
            }
            RuntimeCommand::ReconcilePendingPayment { idempotency_key } => self
                .security
                .guard_wallet_native_active(trace_id)
                .and_then(|()| {
                    let receipt = self
                        .wallet
                        .reconcile_pending_payment(&idempotency_key)
                        .map_err(|err| stamp_trace(err, trace_id))?;
                    encode_receipt(&receipt, trace_id)
                }),
            RuntimeCommand::UnlockSpendPin { pin } => {
                self.security.unlock_spend_pin(pin.as_str(), trace_id)
            }
            RuntimeCommand::PairWebNip46 { encryption_scheme } => self
                .security
                .pair_web_via_nip46(&encryption_scheme, trace_id)
                .map(|m| format!("{m:?}")),
            RuntimeCommand::ConnectWebNip07 { extension_present } => self
                .security
                .connect_web_nip07(extension_present, trace_id)
                .map(|m| format!("{m:?}")),
            RuntimeCommand::LockAndWipeSession => {
                self.security.lock_and_wipe_session();
                self.wallet.wipe_session_state();
                Ok("session-wiped".to_string())
            }
        };

        match outcome {
            Ok(message) => RuntimeCommandResponse::Ok { message },
            Err(error) => RuntimeCommandResponse::Err { error },
        }
    }

    /// Projects a deterministic Home Snapshot DTO aligned with Dart `AppRuntimeFacade`.
    #[allow(clippy::too_many_arguments)]
    pub fn query_home_snapshot(
        &self,
        community_name: &str,
        balance_sats: u64,
        fiat_currency: &str,
        sats_per_fiat_major_x100: u64,
        rate_fetched_at_unix: i64,
        is_merchant_or_staff: bool,
        shop_name: &str,
        next_event_title: &str,
        latest_news_title: &str,
        trace_id: &str,
    ) -> Result<HomeSnapshotDto, DomainError> {
        build_home_snapshot(
            community_name,
            self.security.wallet_backup_state(),
            balance_sats,
            fiat_currency,
            sats_per_fiat_major_x100,
            rate_fetched_at_unix,
            self.security.now_unix(),
            is_merchant_or_staff,
            shop_name,
            next_event_title,
            latest_news_title,
            trace_id,
        )
    }
}

fn stamp_trace(mut err: DomainError, trace_id: &str) -> DomainError {
    err.trace_id = trace_id.to_string();
    err
}

fn encode_receipt(receipt: &PaymentReceipt, trace_id: &str) -> Result<String, DomainError> {
    serde_json::to_string(receipt).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            .with_detail("failed to encode PaymentReceipt JSON")
    })
}
