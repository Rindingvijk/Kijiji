//! Tier-1 Single Application Runtime & Future `flutter_rust_bridge` v2 FFI Entrypoint (`crates/app-runtime/src/lib.rs`).
//!
//! Injects `Arc<dyn ClockPort>` strictly inside the runtime (`SEC-P4S1-03`) so untrusted UI/FFI
//! callers can NEVER spoof Spend PIN or rate-freshness timestamps.

pub mod ffi_cabi;
pub mod queries;
pub mod security;

pub use adapter_merchant_delegation::ActiveDelegationSnapshot;
use adapter_merchant_delegation::{MerchantDelegationAdapter, MerchantOperation};
#[cfg(feature = "test-ffi-harness")]
use adapter_wallet_spark::SparkSettlementMode;
use adapter_wallet_spark::SparkWalletAdapter;
use core_custody::NIP49_MIN_EXPORT_LOG_N;
use core_ports::{
    ClockPort, EntropyPort, MerchantDelegationPort, PaymentReceipt, WalletPaymentPort,
};
use core_types::{
    CommunityRole, DomainError, ErrorCode, NostrEventEnvelope, RelayScope, WalletBackupState,
    WALLET_BACKUP_QUIZ_WORDS,
};
use queries::{
    build_home_snapshot, build_wallet_snapshot, CityWeatherCode, HomeSnapshotDto, WalletSnapshotDto,
};
use security::{RuntimeSecurityBoundary, RuntimeWebAuthMode};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DEFAULT_COMMUNITY_NAME: &str = "Bitcoin Babies · Kimbo, Ruiru";
const DEFAULT_FIAT_CURRENCY: &str = "KES";
const DEFAULT_SATS_PER_FIAT_MAJOR_X100: u64 = 1_000;
const MAX_TOWNSQUARE_POST_BYTES: usize = 4_096;
const MAX_CHANNEL_H_LEN: usize = 64;

/// OS CSPRNG entropy provider backed strictly by `getrandom` (aborts fail-closed on OS RNG failure).
pub(crate) struct OsCsprngEntropy;

impl EntropyPort for OsCsprngEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        if getrandom::getrandom(dest).is_err() {
            std::process::abort();
        }
    }
}

/// Parses `RelayScope` accepting both canonical `SCREAMING_SNAKE_CASE` and `snake_case` wire forms.
#[must_use]
pub(crate) fn parse_relay_scope_compat(raw: &str) -> Option<RelayScope> {
    match raw.trim() {
        "local_community" | "LOCAL_COMMUNITY" => Some(RelayScope::LocalCommunity),
        "public_international" | "PUBLIC_INTERNATIONAL" => Some(RelayScope::PublicInternational),
        _ => None,
    }
}

fn deserialize_relay_scope_compat<'de, D>(deserializer: D) -> Result<RelayScope, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    parse_relay_scope_compat(&raw).ok_or_else(|| {
        serde::de::Error::custom(
            "expected RelayScope: local_community, LOCAL_COMMUNITY, public_international, or PUBLIC_INTERNATIONAL",
        )
    })
}

fn deserialize_opt_relay_scope_compat<'de, D>(
    deserializer: D,
) -> Result<Option<RelayScope>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) => parse_relay_scope_compat(&raw).map(Some).ok_or_else(|| {
            serde::de::Error::custom(
                "expected RelayScope: local_community, LOCAL_COMMUNITY, public_international, or PUBLIC_INTERNATIONAL",
            )
        }),
    }
}

fn deserialize_community_role_compat<'de, D>(deserializer: D) -> Result<CommunityRole, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim() {
        "merchant_owner" | "verified_merchant" => Ok(CommunityRole::VerifiedMerchant),
        "shop_manager" => Ok(CommunityRole::ShopManager),
        "cashier_pos" => Ok(CommunityRole::CashierPos),
        "owner" => Ok(CommunityRole::Owner),
        "board_admin" => Ok(CommunityRole::BoardAdmin),
        "moderator" => Ok(CommunityRole::Moderator),
        "educator" => Ok(CommunityRole::Educator),
        "program_member" => Ok(CommunityRole::ProgramMember),
        "neighbor" => Ok(CommunityRole::Neighbor),
        "probation_member" => Ok(CommunityRole::ProbationMember),
        _ => Err(serde::de::Error::custom("unknown CommunityRole wire value")),
    }
}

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
    GenerateBackupQuizIndices,
    ExportNostrBackupCard {
        passphrase: RedactedPin,
    },
    PublishTownsquarePost {
        #[serde(deserialize_with = "deserialize_relay_scope_compat")]
        scope: RelayScope,
        #[serde(default)]
        channel_h: String,
        content: String,
        #[serde(default)]
        discount_percent: Option<u8>,
        #[serde(default, deserialize_with = "deserialize_opt_relay_scope_compat")]
        origin_scope: Option<RelayScope>,
    },
    IssueStaffPairing {
        shop_pubkey: String,
        #[serde(deserialize_with = "deserialize_community_role_compat")]
        role: CommunityRole,
    },
    ClaimStaffPairing {
        pairing_code: String,
        staff_pubkey: String,
    },
    RevokeStaffDelegation {
        shop_pubkey: String,
        staff_pubkey: String,
        auto_pause_offers: bool,
    },
    CreatePosInvoice {
        shop_pubkey: String,
        #[serde(deserialize_with = "deserialize_community_role_compat")]
        actor_role: CommunityRole,
        #[serde(default)]
        staff_pubkey: Option<String>,
        amount_sats: u64,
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
            Self::GenerateBackupQuizIndices => f.write_str("GenerateBackupQuizIndices"),
            Self::ExportNostrBackupCard { .. } => f
                .debug_struct("ExportNostrBackupCard")
                .field("passphrase", &"<REDACTED_PASSPHRASE>")
                .finish(),
            Self::PublishTownsquarePost {
                scope,
                channel_h,
                discount_percent,
                origin_scope,
                ..
            } => f
                .debug_struct("PublishTownsquarePost")
                .field("scope", scope)
                .field("channel_h", channel_h)
                .field("content", &"<REDACTED_CONTENT>")
                .field("discount_percent", discount_percent)
                .field("origin_scope", origin_scope)
                .finish(),
            Self::IssueStaffPairing { role, .. } => f
                .debug_struct("IssueStaffPairing")
                .field("shop_pubkey", &"<REDACTED_PUBKEY>")
                .field("role", role)
                .finish(),
            Self::ClaimStaffPairing { .. } => f
                .debug_struct("ClaimStaffPairing")
                .field("pairing_code", &"<REDACTED_PAIRING_CODE>")
                .field("staff_pubkey", &"<REDACTED_PUBKEY>")
                .finish(),
            Self::RevokeStaffDelegation {
                auto_pause_offers, ..
            } => f
                .debug_struct("RevokeStaffDelegation")
                .field("shop_pubkey", &"<REDACTED_PUBKEY>")
                .field("staff_pubkey", &"<REDACTED_PUBKEY>")
                .field("auto_pause_offers", auto_pause_offers)
                .finish(),
            Self::CreatePosInvoice {
                actor_role,
                amount_sats,
                ..
            } => f
                .debug_struct("CreatePosInvoice")
                .field("shop_pubkey", &"<REDACTED_PUBKEY>")
                .field("actor_role", actor_role)
                .field("staff_pubkey", &"<REDACTED_PUBKEY>")
                .field("amount_sats", amount_sats)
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
    merchant_delegation: MerchantDelegationAdapter,
    townsquare_feed: Mutex<Vec<(RelayScope, NostrEventEnvelope)>>,
    entropy: Arc<dyn EntropyPort>,
    rate_fetched_at_unix: i64,
}

impl Drop for AppRuntime {
    fn drop(&mut self) {
        self.security.lock_and_wipe_session();
        self.wallet.wipe_session_state();
        self.merchant_delegation.wipe_session_state();
        self.wipe_townsquare_feed();
    }
}

impl AppRuntime {
    #[must_use]
    pub fn new(is_web_surface: bool, clock: Arc<dyn ClockPort>) -> Self {
        Self::new_with_entropy(is_web_surface, clock, Arc::new(OsCsprngEntropy))
    }

    #[must_use]
    pub fn new_with_entropy(
        is_web_surface: bool,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
    ) -> Self {
        let rate_fetched_at_unix = clock.now_unix();
        Self {
            security: RuntimeSecurityBoundary::new(is_web_surface, clock),
            wallet: SparkWalletAdapter::new(0),
            merchant_delegation: MerchantDelegationAdapter::new(entropy.clone()),
            townsquare_feed: Mutex::new(Vec::new()),
            entropy,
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

    #[must_use]
    pub(crate) fn merchant_delegation(&self) -> &MerchantDelegationAdapter {
        &self.merchant_delegation
    }

    /// Read-only delegation snapshot for `(shop_pubkey, staff_pubkey)` (`SEC-P4S4-02`).
    #[must_use]
    pub fn merchant_delegation_snapshot(
        &self,
        shop_pubkey: &str,
        staff_pubkey: &str,
    ) -> Option<ActiveDelegationSnapshot> {
        self.merchant_delegation
            .delegation_snapshot(shop_pubkey, staff_pubkey)
    }

    /// Registers an active discount offer for `(shop_pubkey, staff_pubkey)` strictly verifying
    /// native active wallet state AND that the loaded vault pubkey matches either `shop_pubkey`
    /// or `staff_pubkey` (`SEC-P4S4-02`).
    pub fn register_active_staff_offer(
        &self,
        shop_pubkey: &str,
        staff_pubkey: &str,
        trace_id: &str,
    ) -> Result<usize, DomainError> {
        self.security.guard_wallet_native_active(trace_id)?;
        let caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        if caller_pk != shop_pubkey && caller_pk != staff_pubkey {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("caller vault pubkey cannot register offers for another shop or staff"));
        }
        self.merchant_delegation
            .register_staff_offer(shop_pubkey, staff_pubkey)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    /// Returns signed Townsquare events strictly isolated to `scope` in chronological order.
    #[must_use]
    pub fn query_townsquare_feed(&self, scope: RelayScope) -> Vec<NostrEventEnvelope> {
        self.townsquare_feed
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|(ev_scope, _)| *ev_scope == scope)
                    .map(|(_, ev)| ev.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Zeroizes and clears all volatile in-memory Townsquare events (poisoned-lock safe).
    pub fn wipe_townsquare_feed(&self) {
        let mut guard = self
            .townsquare_feed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, ev) in guard.iter_mut() {
            ev.id.zeroize();
            ev.pubkey.zeroize();
            ev.created_at = 0;
            ev.kind = 0;
            for tag in &mut ev.tags {
                for item in tag.iter_mut() {
                    item.zeroize();
                }
            }
            ev.tags.clear();
            ev.content.zeroize();
            ev.sig.zeroize();
        }
        guard.clear();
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
            RuntimeCommand::GenerateBackupQuizIndices => self
                .security
                .generate_backup_quiz_indices(self.entropy.as_ref(), trace_id)
                .and_then(|indices| {
                    serde_json::to_string(&indices).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("failed to encode backup quiz indices JSON")
                    })
                }),
            RuntimeCommand::ExportNostrBackupCard { passphrase } => self
                .security
                .export_nostr_backup_card(
                    passphrase.as_str(),
                    self.entropy.as_ref(),
                    NIP49_MIN_EXPORT_LOG_N,
                    trace_id,
                ),
            RuntimeCommand::PublishTownsquarePost {
                scope,
                channel_h,
                mut content,
                discount_percent,
                origin_scope,
            } => {
                let outcome = self.publish_townsquare_post_inner(
                    scope,
                    &channel_h,
                    &content,
                    discount_percent,
                    origin_scope,
                    trace_id,
                );
                content.zeroize();
                outcome
            }
            RuntimeCommand::IssueStaffPairing { shop_pubkey, role } => self
                .security
                .guard_wallet_native_active(trace_id)
                .and_then(|()| self.security.guard_vault_owner_pubkey(&shop_pubkey, trace_id))
                .and_then(|()| {
                    self.merchant_delegation
                        .issue_staff_pairing(&shop_pubkey, role, self.security.now_unix())
                        .map_err(|err| stamp_trace(err, trace_id))
                }),
            RuntimeCommand::ClaimStaffPairing {
                mut pairing_code,
                staff_pubkey,
            } => {
                let outcome = self
                    .security
                    .guard_native_loaded_vault(trace_id)
                    .and_then(|()| self.security.loaded_vault_pubkey(trace_id))
                    .and_then(|caller_pk| {
                        self.merchant_delegation
                            .claim_staff_pairing_checked(
                                &pairing_code,
                                &staff_pubkey,
                                &caller_pk,
                                self.security.now_unix(),
                            )
                            .map_err(|err| stamp_trace(err, trace_id))
                    });
                pairing_code.zeroize();
                outcome
            }
            RuntimeCommand::RevokeStaffDelegation {
                shop_pubkey,
                staff_pubkey,
                auto_pause_offers,
            } => self
                .security
                .guard_wallet_native_active(trace_id)
                .and_then(|()| self.security.guard_vault_owner_pubkey(&shop_pubkey, trace_id))
                .and_then(|()| {
                    self.merchant_delegation
                        .revoke_staff_delegation(&shop_pubkey, &staff_pubkey, auto_pause_offers)
                        .map(|paused| paused.to_string())
                        .map_err(|err| stamp_trace(err, trace_id))
                }),
            RuntimeCommand::CreatePosInvoice {
                shop_pubkey,
                actor_role,
                staff_pubkey,
                amount_sats,
            } => self
                .security
                .guard_wallet_receive(amount_sats, trace_id)
                .and_then(|()| self.security.loaded_vault_pubkey(trace_id))
                .and_then(|caller_pk| {
                    if actor_role == CommunityRole::VerifiedMerchant {
                        if caller_pk != shop_pubkey {
                            return Err(DomainError::new(
                                ErrorCode::RelayMembershipDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail(
                                "merchant_owner POS invoice requires caller vault to match shop_pubkey",
                            ));
                        }
                    } else if actor_role.is_merchant_staff()
                        && caller_pk != shop_pubkey
                        && staff_pubkey.as_deref() != Some(caller_pk.as_str())
                    {
                        return Err(DomainError::new(
                            ErrorCode::RelayMembershipDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "staff POS invoice requires staff_pubkey to match caller vault pubkey",
                        ));
                    }
                    self.merchant_delegation.authorize_pos_operation(
                        &shop_pubkey,
                        actor_role,
                        staff_pubkey.as_deref(),
                        MerchantOperation::GeneratePosInvoice,
                        trace_id,
                    )
                })
                .and_then(|()| {
                    self.wallet
                        .create_receive_invoice(amount_sats, self.security.now_unix())
                        .map_err(|err| stamp_trace(err, trace_id))
                }),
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
                self.merchant_delegation.wipe_session_state();
                self.wipe_townsquare_feed();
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

    fn publish_townsquare_post_inner(
        &self,
        scope: RelayScope,
        channel_h: &str,
        content: &str,
        discount_percent: Option<u8>,
        origin_scope: Option<RelayScope>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let trimmed_content = content.trim();
        if trimmed_content.is_empty() || trimmed_content.len() > MAX_TOWNSQUARE_POST_BYTES {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                    .with_detail("Townsquare post content must be 1..=4096 bytes"),
            );
        }

        if let Some(pct) = discount_percent {
            if scope == RelayScope::PublicInternational {
                return Err(DomainError::new(
                    ErrorCode::MarketplaceListingTypeInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("merchant discounts are strictly restricted to LocalCommunity scope"));
            }
            if !(1..=90).contains(&pct) {
                return Err(DomainError::new(
                    ErrorCode::MarketplaceListingTypeInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("discount_percent must be strictly within 1..=90"));
            }
        }

        let mut tags: Vec<Vec<String>> = match scope {
            RelayScope::LocalCommunity => {
                let clean_channel = channel_h.trim().trim_start_matches('#');
                if clean_channel.is_empty()
                    || clean_channel.len() > MAX_CHANNEL_H_LEN
                    || !clean_channel.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                    })
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("invalid LocalCommunity channel_h identifier"));
                }
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), clean_channel.to_string()],
                ]
            }
            RelayScope::PublicInternational => Vec::new(),
        };

        if let Some(pct) = discount_percent {
            tags.push(vec!["t".to_string(), "discount".to_string()]);
            tags.push(vec!["discount_pct".to_string(), pct.to_string()]);
        }

        let effective_origin = origin_scope.unwrap_or(scope);
        let envelope = self.security.sign_and_validate_egress_event(
            effective_origin,
            scope,
            &[],
            1,
            tags,
            trimmed_content.to_string(),
            self.entropy.as_ref(),
            trace_id,
        )?;

        {
            let mut feed = self.townsquare_feed.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            feed.push((scope, envelope.clone()));
        }

        serde_json::to_string(&envelope).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode NostrEventEnvelope JSON")
        })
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
