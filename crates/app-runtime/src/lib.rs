//! Tier-1 Single Application Runtime & Future `flutter_rust_bridge` v2 FFI Entrypoint (`crates/app-runtime/src/lib.rs`).
//!
//! Injects `Arc<dyn ClockPort>` strictly inside the runtime (`SEC-P4S1-03`) so untrusted UI/FFI
//! callers can NEVER spoof Spend PIN or rate-freshness timestamps.

pub mod ffi_cabi;
pub mod queries;
pub mod security;

use core_ports::{ClockPort, EntropyPort};
use core_types::{DomainError, WalletBackupState, WALLET_BACKUP_QUIZ_WORDS};
use queries::{build_home_snapshot, HomeSnapshotDto};
use security::{RuntimeSecurityBoundary, RuntimeWebAuthMode};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroize;

/// Canonical JSON command envelope for FFI / host-parity dispatch across Flutter and Rust.
/// Zero caller-supplied clock parameters (`SEC-P4S1-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum RuntimeCommand {
    RequestReceiveInvoice {
        amount_sats: u64,
    },
    RequestSendPayment {
        amount_sats: u64,
    },
    UnlockSpendPin {
        pin: String,
    },
    PairWebNip46 {
        encryption_scheme: String,
    },
    ConnectWebNip07 {
        extension_present: bool,
    },
    LockAndWipeSession,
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
}

impl AppRuntime {
    #[must_use]
    pub fn new(is_web_surface: bool, clock: Arc<dyn ClockPort>) -> Self {
        Self {
            security: RuntimeSecurityBoundary::new(is_web_surface, clock),
        }
    }

    #[must_use]
    pub fn security(&self) -> &RuntimeSecurityBoundary {
        &self.security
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
            RuntimeCommand::UnlockSpendPin { mut pin } => {
                let res = self.security.unlock_spend_pin(&pin, trace_id);
                pin.zeroize();
                res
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
