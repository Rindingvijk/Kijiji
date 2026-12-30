//! Twelve Canonical Domain Integration Ports (`INT-01`–`INT-09` & `FE-01`–`FE-05`).
//! Strictly 11 MVP 1.0 Domain Ports + 1 Reserved Release 1.1 Domain Port (`AiAssistantPort`).

use core_types::{
    AiContextRef, CircularEconomyNip11V1, CommunityRole, DirectoryCard7Fields, DomainError,
    MediaClass, NostrEventEnvelope, PaymentStatus, RelayScope, ReportCategory, WalletBackupState,
};
use serde::{Deserialize, Serialize};

/// 1. `SignerAndKeyCustodyPort` (`INT-01`, `FE-04`, `FE-06`) — Tier 1 Immutable.
pub trait SignerAndKeyCustodyPort: Send + Sync {
    fn wallet_backup_state(&self) -> WalletBackupState;
    fn verify_wallet_backup_quiz(
        &self,
        word_indices: [usize; 3],
        user_words: [&str; 3],
    ) -> Result<WalletBackupState, DomainError>;
    fn verify_spend_pin(&self, pin: &str, now_unix: i64) -> Result<String, DomainError>;
    fn sign_nip42_auth(
        &self,
        connected_relay_url: &str,
        declared_relay_url: &str,
        challenge: &str,
        now_unix: i64,
    ) -> Result<NostrEventEnvelope, DomainError>;
}

/// 2. `AdmissionPort` (`INT-01`) — Tier 1 Immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionResult {
    pub role: CommunityRole,
    pub auto_joined_channels: Vec<String>,
    pub steward_pubkeys: Vec<String>,
}

pub trait AdmissionPort: Send + Sync {
    fn redeem_invite(
        &self,
        relay_url: &str,
        claimant_pubkey: &str,
        claim_code: &str,
        now_unix: i64,
    ) -> Result<AdmissionResult, DomainError>;

    fn submit_neighbor_vouch(
        &self,
        relay_url: &str,
        voucher_pubkey: &str,
        target_pubkey: &str,
        now_unix: i64,
    ) -> Result<CommunityRole, DomainError>;
}

/// 3. `CommunityDirectoryPort` (`INT-01`, `INT-08`, `INT-09`) — Tier 1/2 Hybrid.
pub trait CommunityDirectoryPort: Send + Sync {
    fn fetch_directory_index(&self) -> Result<Vec<DirectoryCard7Fields>, DomainError>;
    fn fetch_relay_nip11(&self, relay_https_url: &str)
        -> Result<CircularEconomyNip11V1, DomainError>;
}

/// 4. `PushNotificationPort` (`INT-02`) — Tier 1 Allowlist + SSRF Guard / Tier 2 Coalesce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindWakeFrame {
    pub r#type: String,
    pub wake_id: String,
    pub issued_at_bucket: i64,
}

pub trait PushNotificationPort: Send + Sync {
    fn register_endpoint(
        &self,
        member_pubkey: &str,
        endpoint_url: &str,
        now_unix: i64,
    ) -> Result<(), DomainError>;

    fn unregister_endpoint(&self, member_pubkey: &str) -> Result<(), DomainError>;

    fn enqueue_blind_wake(
        &self,
        member_pubkey: &str,
        sender_pubkey: &str,
        now_unix: i64,
    ) -> Result<Option<BlindWakeFrame>, DomainError>;
}

/// 5. `MediaBlobPort` (`INT-03`, `INT-06`, `FE-02`) — Tier 1 Security Pipeline / Tier 2 Cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobDescriptor {
    pub sha256: String,
    pub size_bytes: u64,
    pub mime: String,
    pub storage_class: MediaClass,
    /// MUST be `None` (`null`) for `MediaClass::ClassB2` (`SEC-P2-002` Vector B).
    pub uploader_pubkey: Option<String>,
    pub created_at_unix: i64,
}

pub trait MediaBlobPort: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn upload_blob(
        &self,
        class: MediaClass,
        bytes: &[u8],
        declared_mime: &str,
        uploader_pubkey: &str,
        is_classroom_surface: bool,
        is_educator: bool,
        delete_token_hash_hex: Option<&str>,
        now_unix: i64,
    ) -> Result<BlobDescriptor, DomainError>;

    fn fetch_blob(
        &self,
        sha256: &str,
        class: MediaClass,
        authenticated_member: Option<&str>,
    ) -> Result<Vec<u8>, DomainError>;

    fn delete_class_b2_with_token(
        &self,
        sha256: &str,
        raw_delete_token: &[u8; 32],
    ) -> Result<(), DomainError>;

    fn purge_and_denylist(&self, sha256: &str) -> Result<(), DomainError>;
}

/// 6. `WalletPaymentPort` (`INT-04`, `INT-09`, `FE-04`) — Tier 1 Immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentReceipt {
    pub idempotency_key: String,
    pub status: PaymentStatus,
    pub amount_sats: u64,
}

/// Direction of a wallet activity ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityDirection {
    Receive,
    Send,
}

/// Deterministic ledger entry projected to the Wallet & Home activity timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletActivityRecord {
    pub idempotency_key: String,
    pub direction: ActivityDirection,
    pub label: String,
    pub amount_sats: u64,
    pub status: PaymentStatus,
    pub timestamp_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
}

pub trait WalletPaymentPort: Send + Sync {
    fn create_receive_invoice(&self, amount_sats: u64, now_unix: i64)
        -> Result<String, DomainError>;

    fn execute_payment(
        &self,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        spend_auth_token: Option<&str>,
        now_unix: i64,
    ) -> Result<PaymentReceipt, DomainError>;

    fn reconcile_pending_payment(&self, idempotency_key: &str)
        -> Result<PaymentReceipt, DomainError>;
}

/// Sub-port of #6 `WalletPaymentPort` (`BC-03` Tier 1 Immutable — `SEC-P4S5-CODE-06` (c)).
/// Strict SSRF-pinned HTTPS JSON GET transport for LNURL-pay (`LUD-06`/`LUD-16`/`NIP-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LnurlHttpResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
}

pub trait LnurlHttpClientPort: Send + Sync {
    /// Fetches a bounded (`<= 32 KiB`) HTTP 200 `application/json` HTTPS payload with `0` redirects,
    /// `<= 5s` total timeout, post-DNS global-unicast IP filtering, and socket-level IP+SNI pinning.
    fn get_https_json(&self, url: &str, trace_id: &str) -> Result<LnurlHttpResponse, DomainError>;
}

/// Primary fiat exchange rate quote normalized from Spark (`breez-sdk-spark::list_fiat_rates()`, `ARCH-M2S3-001` §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiatRateQuote {
    pub currency_code: String,
    pub sats_per_major_unit_x100: u64,
    pub fetched_at_unix: i64,
    pub fraction_size: u32,
}

/// Read-only live Spark balance & Bitcoin-only activity snapshot (`ARCH-M2S3-001` §1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSparkBalanceSnapshot {
    pub balance_sats: u64,
    pub available_balance_sats: u64,
    pub activities: Vec<WalletActivityRecord>,
    pub last_synced_at_unix: Option<i64>,
}

/// Deterministic fault categories for isolated ESC/POS receipt printing (`ARCH-M2S3-001` §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrinterFaultKind {
    BluetoothDisabled,
    PrinterDisconnected,
    PaperOut,
    WriteTimeout,
}

/// Sub-port of #6 `WalletPaymentPort` (`BC-03` — `ADR-0006` §4.5 #2, `INV-M23-05`).
/// Targets strictly OS-paired Classic BT SPP/RFCOMM (`0` `BLUETOOTH_SCAN`, `0` GPS/location).
/// Printer failures MUST NEVER roll back or fail a settled payment.
pub trait ReceiptPrinterPort: Send + Sync {
    fn is_printer_paired(&self) -> bool;
    fn print_escpos(&self, bytes: &[u8], trace_id: &str) -> Result<(), DomainError>;
}

/// 7. `MerchantDelegationPort` (`INT-04`, `INT-05`) — Tier 1 Immutable (Decision A1).
pub trait MerchantDelegationPort: Send + Sync {
    fn issue_staff_pairing(
        &self,
        shop_pubkey: &str,
        role: CommunityRole,
        now_unix: i64,
    ) -> Result<String, DomainError>;

    fn claim_staff_pairing(
        &self,
        pairing_code: &str,
        staff_pubkey: &str,
        now_unix: i64,
    ) -> Result<String, DomainError>;

    fn revoke_staff_delegation(
        &self,
        shop_pubkey: &str,
        staff_pubkey: &str,
        auto_pause_offers: bool,
    ) -> Result<usize, DomainError>;
}

/// 8. `ExchangeRatePort` (`INT-04`, `FE-04`) — Tier 2 Core Domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeRateSnapshot {
    pub currency_code: String,
    /// Fixed-point: satoshis per 100 minor fiat units (e.g. per 1.00 major unit * 1000 scaling = milli-units).
    /// Specifically: `sats_per_major_unit_x100` (e.g. 1 KES = 10.50 sats -> `1050`).
    pub sats_per_major_unit_x100: u64,
    pub fetched_at_unix: i64,
    pub divergence_guard_active: bool,
}

pub trait ExchangeRatePort: Send + Sync {
    fn get_rate(&self, currency_code: &str) -> Result<ExchangeRateSnapshot, DomainError>;
}

/// 9. `RelayTransportPort` (`INT-05`, `INT-08`, `FE-01`..`FE-03`) — Tier 1 Policy / Tier 2 Sync.
pub trait RelayTransportPort: Send + Sync {
    fn publish_event(
        &self,
        target_pool: RelayScope,
        event: &NostrEventEnvelope,
        now_unix: i64,
    ) -> Result<(), DomainError>;

    fn query_events(
        &self,
        target_pool: RelayScope,
        caller_pubkey: Option<&str>,
        channel_h_filter: Option<&str>,
    ) -> Result<Vec<NostrEventEnvelope>, DomainError>;
}

/// 10. `ClassroomSyncPort` (`INT-05`, `FE-02`) — Tier 1 Verify / Tier 2 Mirror.
pub trait ClassroomSyncPort: Send + Sync {
    fn check_upstream_translation_stale(
        &self,
        canonical_event: &NostrEventEnvelope,
        local_translation_event: &NostrEventEnvelope,
    ) -> Result<bool, DomainError>;
}

/// 11. `ModerationSafetyPort` (`INT-06`) — Tier 1 Immutable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaScanVerdict {
    Clean,
    Quarantined,
    MatchBlocked,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidentialReportEnvelope {
    pub report_nonce: String,
    pub category: ReportCategory,
    pub target_ref: String,
    pub gift_wrap_recipient_pubkeys: Vec<String>,
    pub raw_wire_json: String,
}

pub trait ModerationSafetyPort: Send + Sync {
    fn submit_confidential_report(
        &self,
        reporter_pubkey: &str,
        steward_pubkeys: &[String],
        category: ReportCategory,
        target_ref: &str,
        now_unix: i64,
    ) -> Result<ConfidentialReportEnvelope, DomainError>;

    fn scan_blob(
        &self,
        blob_sha256: &str,
        storage_class: MediaClass,
    ) -> Result<MediaScanVerdict, DomainError>;
}

/// 12. `AiAssistantPort` (`FE-05`) — **RESERVED RELEASE 1.1 ONLY (Disabled in MVP 1.0)**.
///
/// Strictly isolated from Custody, Wallet, Moderation, DM, and Homework ports (`DAG-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAssistantRequest {
    pub trace_id: String,
    pub language_code: String,
    pub user_prompt: String,
    pub opt_in_context_refs: Vec<AiContextRef>,
    pub max_tokens: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAssistantResponse {
    /// Rendered strictly non-clickable plain text in UI (`SEC-EXP-03`).
    pub answer_plain_text: String,
    pub cited_context_refs: Vec<String>,
}

pub trait AiAssistantPort: Send + Sync {
    fn query_community_assistant(
        &self,
        request: &AiAssistantRequest,
    ) -> Result<AiAssistantResponse, DomainError>;
}

/// Privacy-First OSM Raster Tile Proxy Upstream Port (`ADR-0007` §4.2, `QA-ADR07-02`).
/// Strictly fetches bounded (`<= 256 KiB`) PNG tile bytes from a pinned HTTPS port-443 upstream
/// (`0` `reqwest`, `max_redirects = 0`, identifying `User-Agent`, stripped client headers).
pub trait TileUpstreamPort: Send + Sync {
    fn fetch_tile_png(
        &self,
        z: u8,
        x: u32,
        y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError>;
}
